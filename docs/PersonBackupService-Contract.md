# Person Backup Service contract

Status: current contract for the independent Person Backup Service (backup v2,
Track A). It supersedes the legacy single-envelope v1 contract. New flows use
the v2 collection/catalog/object API below. v1 read compatibility, v1-to-v2
conversion, and v1 envelope semantics are not provided or accepted by these
routes. Legacy v1 single-envelope routes are **not mounted**: requests to the
old `/person-backups/{backup_id}`, `/revisions`, and `/retire` paths return
404. Existing v1 payload tables (`backups`, `backup_revisions`) remain only as
inert operator-retained data and are never read or written by v2; see
[Operator disposition](#storage-compatibility-and-operator-disposition).

The service is a separate deployment: package and binary
`person-backup-service`, its own TOML config and its own SQLite file. It does
not link `chain-owner-sdk` or `centralized-chain-service`, does not read
chain-owner `State`, anchors, anchor DB, audit, or snapshot data, and has no
chain state hash. It never requests, derives, receives, or logs a recovery
passphrase or key, and never decrypts backup content.

Cryptographic types and validation come from did-sdk `backup_v2` at commit
`26983fc29184b206112c9ee6faf10bfb578678be`: `BackupCatalog`, `IdentitySnapshot`,
`PrivateDataBlock`, their structure validators, catalog digest/signature, and
object reference rules. The did-sdk docs are authoritative for the underlying
payload/AAD/KDF details; this document defines the service API and storage
semantics.

## Run and configuration

```bash
cargo run --locked -p person-backup-service -- --config /path/to/config.toml
```

The checked-in example is [configs/person-backup-service.toml.example](../configs/person-backup-service.toml.example).
`[service].enabled` defaults to `false`; the binary refuses to bind unless it
is `true`. Defaults/settings:

- `service.enabled=false`, `service.listen="127.0.0.1:18092"`,
  `service.request_skew_secs=300`;
- `storage.path` is the service-owned SQLite file (`data/person-backups.sqlite`
  in the example), never the chain-owner database;
- `limits.max_identity_bytes=1048576`, `limits.max_full_bytes=67108864`; the
  HTTP body limit for **all** routes is `max(max_identity_bytes,max_full_bytes)`
  (the larger of the two);
- Legacy v1 fields `limits.max_revisions_per_backup=16` and
  `limits.revision_retention=8` remain for config compatibility and are not
  used by v2;
- `service.rate_limit_v2_requests_per_window=120`,
  `service.rate_limit_v2_window_secs=60`, and
  `service.rate_limit_v2_max_signers=4096` configure the post-authentication
  per-signer fixed-window limiter and bounded bucket table (see below);
- v2 collection counts (per backup_set_id):
  `limits.max_v2_catalog_revisions=4096`,
  `limits.max_v2_identity_snapshots=1024`, and
  `limits.max_v2_private_blocks=16384`. Exceeding a quota returns 409
  (`catalog_revision_quota_exceeded`, `identity_snapshot_quota_exceeded`, or
  `private_block_quota_exceeded`). Quotas bound new catalog revisions and new
  object rows only; replacing an unreferenced orphan and all reads remain
  available;
- v2 per-object raw HTTP body caps:
  `limits.max_v2_identity_object_bytes=1048576` and
  `limits.max_v2_private_block_bytes=16777216`. They are checked against the
  actual raw PUT body byte length (`body.len()`), never the client-supplied
  did-sdk `size` metadata. Exceeding returns 413
  (`identity_snapshot_too_large` or `private_block_too_large`) before parsing
  or any write; the effective cap is also bounded by the service-wide HTTP body
  limit above;
- v2 per-collection stored-byte quota:
  `limits.max_v2_collection_total_bytes=268435456`. The service computes the
  current amount with SQLite `LENGTH(CAST(... AS BLOB))` over stored
  `backup_v2_catalogs.catalog_json` history plus
  `backup_v2_identity_snapshots.object_json` and
  `backup_v2_private_blocks.object_json` (the duplicate latest-catalog cache on
  the collection row is excluded). Client `size` metadata is not used. An
  upload that would exceed it returns 409
  `collection_storage_quota_exceeded` before the first write/commit. Orphan
  replacement projects `current - old_row_bytes + new_object_bytes` and does
  not consume a new count slot. There is no automatic v2 retention pruning.

Limits are operator configuration, not a trust root. `/health` is an
unauthenticated liveness endpoint that exposes no backup data: `api_version` is
`"v2"`, `profile` is `"did-ddk.person-backup-catalog/v2"`, and
`object_profile` is `"did-ddk.person-backup-object/v2"`. It no longer reports
the v1 envelope profile.

## Request authentication

Every v2 request uses the P3 signed-request transport model. This is the
unchanged transport-auth domain (the literal `v1` in its domain string is not
a v1 envelope compatibility path). Four headers are required:

| header | value |
| --- | --- |
| `x-person-backup-signer` | signer Ed25519 did:key |
| `x-person-backup-timestamp` | unix seconds; within `request_skew_secs` (default ±300) |
| `x-person-backup-nonce` | 32 lowercase hex chars = 16 random bytes |
| `x-person-backup-signature` | 128 lowercase hex chars = 64-byte Ed25519 signature |

Sign the exact UTF-8 bytes below with no trailing newline:

```text
aimail.person-backup.request/v1
<METHOD>
<exact request target: path plus optional ?query>
<signer did:key>
<timestamp>
<nonce>
<sha256 hex of the raw HTTP request body>
```

`METHOD` is uppercase (`PUT`, `GET`, `POST`). `sha256 hex` is 64 lowercase hex
with no prefix; an empty body hashes the zero-byte string. The request target
is the exact path/query sent (it binds the backup_set_id, object path, and
query). A signature for a different method, target, signer, timestamp, nonce,
or body is rejected. Nonces are one-time per signer and persisted; replay is
409 `request_replay`. Missing/invalid auth is 401; expired timestamps are 401
`request_expired`. No anonymous read or write is allowed.

Signer roles are collection-wide:

- **Read (GET catalog and objects):** pinned `owner_authority`, pinned
  `recovery_authority` (if present), or pinned read-only
  `backup_access_authority`.
- **Write (PUT/POST catalog and PUT objects):** pinned owner or pinned recovery
  authority only. The passphrase-derived `backup_access_authority` is
  read-only and receives 403 for writes.
- **First catalog creation:** the request signer must equal
  `owner_authority`, and the catalog must carry a valid **owner** signature.
  Recovery alone is not accepted for initial creation.

The authorities, `person_id`, `created_at`, and collection `kdf` are pinned
from the first catalog. A later catalog changing any pinned field is rejected
before any revision/append processing (403).

### Authenticated request rate limiting

After the Ed25519 request signature and timestamp have been verified, every v2
request is charged to a fixed-window bucket keyed by the verified signer DID.
The window defaults to 60 seconds with a budget of 120 authenticated requests
per signer (config above). Requests beyond the budget return 429
`rate_limited` with a `Retry-After` header in seconds until the signer's
window ends. Requests with a missing or invalid signature/timestamp are 401
and do not reach the limiter. There is no global bucket in this slice and the
bucket is in-process memory only (reset on restart, not shared across HA
replicas). At most `rate_limit_v2_max_signers` signer buckets are retained:
expired buckets are pruned on each authenticated check and, if the table is
full, a new signer receives 429 with Retry-After until a bucket expires.
`/health` is unauthenticated and never rate-limited; unmounted v1 paths
remain 404.

## Catalog endpoints

A catalog body is the raw did-sdk `BackupCatalog` JSON object (profile
`did-ddk.person-backup-catalog/v2`), including its lowercase-hex
`owner_signature`. It is not wrapped and must use the exact did-sdk fields:
`profile`, `backup_set_id`, `person_id`, `catalog_revision`, `created_at`,
`updated_at`, `identity`, `identity_latest`, `private_blocks`,
`owner_authority`, optional `recovery_authority`,
`backup_access_authority`, `kdf`, optional `previous_catalog_digest`, and
`owner_signature`. Catalog metadata is not encrypted (per did-sdk v2).

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/catalog` | publish; revision is in the catalog body |
| `PUT /person-backups/{backup_set_id}/catalog/{catalog_revision}` | publish; path revision must equal body `catalog_revision` |
| `POST /person-backups/{backup_set_id}/catalog/publish` | publish; revision is in the catalog body |
| `GET /person-backups/{backup_set_id}/catalog` | latest catalog; optional `?revision=latest&#124;N` |
| `GET /person-backups/{backup_set_id}/catalog/{catalog_revision}` | specific catalog |

The service calls `did_sdk::backup_v2::BackupCatalog::open(body)` before
accepting a catalog: exact structure/references and the owner/recovery
signature must validate. It also validates the catalog chain against the
stored collection as follows.

- Revision 1 must be empty (`identity=[]`, `private_blocks=[]`) and have
  `previous_catalog_digest=null`; it establishes the collection and pins.
- A later revision must equal `latest_revision + 1`, its
  `previous_catalog_digest` must equal the digest of the latest accepted
  catalog, and the complete previous `identity` and `private_blocks` arrays
  must be exact prefixes of the new arrays (no replacement, removal, or
  reorder).
- Exactly one reference must be appended per catalog revision: one new
  identity snapshot or one private block. The appended reference must have
  `catalog_revision` equal to the new catalog revision and must exactly match
  the already-uploaded object's current bytes (host/version/parent, or
  date/sequence/timezone, plus `created_at`, digest, size, and canonical
  `snapshot_ref`/`block_ref`).
- Lower catalog revision → 409 `catalog_rollback`; same revision with a
  different digest → 409 `catalog_revision_conflict`; gap →
  409 `catalog_revision_gap`; previous-digest mismatch →
  409 `catalog_previous_digest_mismatch`; prefix/count/reference violations →
  409 codes listed below.
- Re-uploading the exact same revision/content/signature is idempotent
  (200 OK); an accepted new revision is 201. Invalid signatures are 401
  `catalog_signature_invalid`; structurally invalid catalogs are 422
  `invalid_catalog`.

Catalog signature/domain details from did-sdk `backup_v2`:

```text
catalog_digest = "blake2b:" + lowercase_hex(blake2b256(canonical_json(catalog without owner_signature)))
```

`canonical_json` is did-sdk canonical JSON (object keys lexicographically
sorted, array order preserved, compact UTF-8). The canonical owner input is
UTF-8, every line LF-terminated including the last:

```text
PersonBackupCatalog-v2-owner
{backup_set_id}
{catalog_revision}
{catalog_digest}
{owner_authority}
```

`owner_signature` is the lowercase-hex Ed25519 signature over those bytes and
may be produced by the owner or registered recovery authority (first creation
must use the owner). `BackupCatalog::open` verifies the owner-or-recovery
signature. The read-only access authority never signs catalogs or writes.

PUT returns 201 for a new revision (200 for an identical same-revision retry)
with this summary JSON:

```json
{"backup_set_id":"...","catalog_revision":2,
 "catalog_digest":"blake2b:...","owner_authority":"did:key:...",
 "recovery_authority":"did:key:...","backup_access_authority":"did:key:...",
 "identity_count":1,"private_block_count":0}
```

GET returns the raw catalog JSON body.

## Identity snapshot endpoints

Bodies and responses are the raw did-sdk `IdentitySnapshot` JSON object
(profile `did-ddk.person-backup-object/v2`): `profile`, `backup_set_id`,
`person_id`, `host_id`, `identity_version`, `parent_version`,
`catalog_revision`, `created_at`, `digest`, `size`, `nonce`, `ciphertext`.

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}` | upload snapshot (immutable once referenced) |
| `GET /person-backups/{backup_set_id}/identity/{host_id}` | latest by default; `?version=latest&#124;N` |
| `GET /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}` | specific snapshot |

PUT requirements: object `backup_set_id` equals the path and collection;
`host_id` and `identity_version` equal the path; `person_id` equals the
collection; `catalog_revision` equals the collection's current
`latest_revision + 1`; for a first version for a host, identity_version must
be 1 and `parent_version=null`; a later version must be current latest+1 with
`parent_version` naming that previous latest.
`IdentitySnapshot::validate_structure` validates field shapes. Re-uploading
identical content is 200. If different content already exists at this path it
is 409 `object_conflict` once the path is referenced by a published catalog.
If the path is an unreferenced orphan — absent from the latest signed catalog,
which by append-only invariants contains every published reference — an
authenticated owner/recovery PUT replaces it with the newly sealed bytes
(200). A PUT returns metadata including
`object_type="identity_snapshot"`, canonical `object_ref`, `host_id`,
`identity_version`, `parent_version`, `catalog_revision`, `created_at`,
`digest`, and `size`.

The did-sdk v2 core does not define a per-object signature field. The service
therefore relies on signed request authentication, `validate_structure`, and
exact signed-catalog reference binding (`digest`, `size`, `created_at`,
`parent_version`, `catalog_revision`, canonical reference) at publication. It
never decrypts the ciphertext; plaintext digest verification is the client's
job when opening the object with the passphrase and signed catalog.

GET resolves the identity version through the latest catalog's
`identity_latest` (or validates explicit `version` against
`identity_ref`) and returns the stored object only if a matching latest-catalog
reference exists. History remains in the catalog, so older host versions stay
addressable. Pending objects not yet referenced by a catalog are not
GET-visible.

## Private data block endpoints

Bodies and responses are the raw did-sdk `PrivateDataBlock` JSON object (same
object profile): `profile`, `backup_set_id`, `person_id`, `date`, `timezone`,
`sequence`, `catalog_revision`, `created_at`, `digest`, `size`, `nonce`,
`ciphertext`.

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/private/{date}/{sequence}` | upload block (immutable once referenced) |
| `GET /person-backups/{backup_set_id}/private/{date}` | latest for date by default; `?sequence=latest&#124;N` |
| `GET /person-backups/{backup_set_id}/private/{date}/{sequence}` | specific block |

PUT requires path date/sequence to equal object fields, object
`backup_set_id`/`person_id` to match the collection, `catalog_revision =
latest + 1`, and sequence strictly greater than the prior maximum for that
date; all blocks for one date must use the same timezone (did-sdk enforces
date/sequence canonical forms). Identical retry is 200; different content at
the same path is replaceable under the same unreferenced-orphan rule as
identity snapshots and otherwise 409 `object_conflict` once referenced. The
PUT summary includes
`object_type="private_data_block"`, `object_ref`, `block_id`, date/timezone,
sequence, catalog_revision, created_at, digest, and size.

GET resolves by date/sequence against the latest catalog's `private_blocks`,
including all retained historical blocks, and only returns a matching stored
object. Like identity snapshots, these blocks are independent: a client can
fetch one day/block without fetching identity snapshots, and fetch an identity
snapshot without any private block. Pending blocks are not GET-visible.

## Publication flow

1. Owner builds `BackupCatalog::build(...)`, signs revision 1, and PUTs it
   (owner signer required).
2. Owner/recovery seals the next object using the current catalog (`seal_identity_snapshot`
   or `seal_private_block`; its `catalog_revision` is current+1) and PUTs the
   object at its canonical path.
3. Owner/recovery signs the catalog returned by did-sdk
   `append_identity_snapshot`/`append_private_block` and PUTs it, publishing
   that reference at the next catalog revision.
4. Owner, recovery, or access authority GETs the catalog and then any referenced
   identity snapshot or private block independently.

A missing object at catalog publication is rejected (409
`catalog_object_missing`); an object whose fields don't match the new
reference is 409 `catalog_reference_mismatch`. A pending object can remain
stored if no catalog references it, but is not served by GET. v2 stores only
opaque ciphertext and the did-sdk metadata/refs; it derives no KDF key.

### Orphan recovery and immutability

An object PUT can succeed while the following catalog PUT fails (or never
happens), leaving an unreferenced object behind. Until a signed catalog
references that path, owner/recovery may PUT newly sealed bytes
for the same object path; this replaces the orphan atomically and returns 200.
The exact same object content remains a 200 idempotent retry. If the old bytes
were referenced by the ordered catalog publication first, the replace returns
409 `object_conflict` and the referenced bytes stay immutable. Append-only
catalog validation means the latest catalog lists every reference ever
published, so absence from the latest catalog is authoritative for orphan
status. GET never exposes an unreferenced orphan (404); it becomes downloadable
only after a matching catalog revision is accepted.

The orphan reference check and the row overwrite happen inside one SQLite
transaction while holding the service's single DB-connection mutex, the same
critical section used to validate and publish a catalog. A catalog publication
therefore cannot interleave between checking orphan status and overwriting the
old bytes. This guarantee is **single-node / single service process** only: a
multi-process or HA deployment sharing the SQLite file would need its own
coordination/exclusive database locking (not provided by this service).

## Storage, compatibility, and operator disposition

The service uses four active v2 SQLite tables: `backup_v2_collections`,
`backup_v2_catalogs`, `backup_v2_identity_snapshots`, and
`backup_v2_private_blocks`, plus the shared `used_request_nonces` replay table
(which remains active for v2 request replay protection). The v2 tables are
created with `CREATE TABLE IF NOT EXISTS` when the service starts. Catalog
revisions and object rows are retained; objects are immutable after reference
by a published catalog, while an unreferenced orphan can be replaced as
described above. This track provides no v2 delete/retire endpoint or tombstone
store, no batch (multiple-object) catalog revision, and no catalog encryption.
Those remain out of scope.

The database may also contain the old v1 payload tables `backups` and
`backup_revisions` (including the previously added nullable
`backup_access_authority` column). Existing rows are **not deleted, migrated,
or rewritten** by this release. V1 routes are not mounted and v2 never reads
or writes those payload rows. Startup still performs the idempotent legacy
schema bootstrap/column migration so the existing file stays structurally
intact; that does not serve v1 data. The old v1 single-envelope API is not
part of this contract.

**Operator disposition:** by default take no action — treat the legacy
`backups`/`backup_revisions` rows as an inert archive and leave them in place
until the normal data-retention/approval process says otherwise. Take a
normal SQLite-file backup before any out-of-band disposal. Do not delete
`used_request_nonces`: v2 still uses it for replay protection. If an operator
later chooses to remove legacy payload rows/tables with the service stopped,
that is an explicit manual retention action, not a service migration; this
release performs no automatic cleanup/drop. The legacy schema bootstrap is
still applied at startup, so a manually dropped legacy payload table can be
re-created empty at the next start; prefer archiving the full file if the
data must be disposed of.

## Errors

Errors are JSON `{"error":"<code>","message":"..."}`. Main v2 codes:

- **400:** `invalid_request`, `invalid_json`, `invalid_backup_id`.
- **401:** `missing_request_auth`, `invalid_request_nonce`,
  `invalid_request_timestamp`, `invalid_request_signature`,
  `invalid_request_signer`, `request_expired`, `catalog_signature_invalid`.
- **403:** `not_authorized_for_backup_set` (including access-authority writes),
  `owner_authority_mismatch`, `recovery_authority_mismatch`,
  `backup_access_authority_mismatch`, `person_id_mismatch`, `kdf_mismatch`,
  `collection_created_at_mismatch`.
- **404:** `backup_set_not_found`, `catalog_revision_not_found`,
  `identity_snapshot_not_found`, `private_block_not_found`.
- **409:** `request_replay`, `catalog_rollback`, `catalog_revision_conflict`,
  `catalog_revision_gap`, `catalog_revision_mismatch`,
  `catalog_backup_set_mismatch`, `catalog_previous_digest_mismatch`,
  `catalog_append_only_violation`, `catalog_append_object_count_invalid`,
  `catalog_revision_quota_exceeded`, `catalog_object_missing`,
  `catalog_reference_mismatch`, `object_conflict`, `object_path_mismatch`,
  `object_backup_set_mismatch`, `object_catalog_revision_conflict`,
  `identity_version_conflict`, `identity_parent_mismatch`,
  `private_sequence_conflict`, `private_timezone_mismatch`,
  `identity_snapshot_quota_exceeded`, `private_block_quota_exceeded`,
  `collection_storage_quota_exceeded`.
- **413:** configured HTTP body limit, `identity_snapshot_too_large`,
  `private_block_too_large`.
- **422:** `invalid_catalog`, `invalid_identity_snapshot`,
  `invalid_private_block`, `invalid_initial_catalog`.
- **429:** `rate_limited` (with `Retry-After` seconds).
- **500:** `storage_error`, `invalid_configuration`.

Remaining SEC-15 gaps in this slice: catalog metadata (backup_set_id,
host_ids, dates, digests and refs) is still visible to the storage backend and
the catalog is not encrypted; there is no v2 delete/retire endpoint or
retention/tombstone storage; byte and rate quotas are per service process/node
and do not provide HA or distributed coordination.

No anonymous download is possible. The service has no Person ledger, no
plaintext index, no anchor lookup, and no chain-owner state.
