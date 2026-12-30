# Person Backup Service contract

Status: current contract for the independent Person Backup Service (backup v2,
Track A). It supersedes the legacy single-envelope v1 contract. New flows use
the v2 collection/catalog/object API below. v1 read compatibility, v1-to-v2
conversion, and v1 envelope semantics are not provided or accepted by these
routes. Any legacy v1 routes/tables still present from the prior delivery are
not part of this contract and are not read by v2.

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
- `limits.max_revisions_per_backup=16` and `limits.revision_retention=8` are
  legacy v1 settings and are not applied to v2; v2 stores catalog history in
  full and has no separate retention/quota policy in this implementation.

Limits are operator configuration, not a trust root. `/health` remains an
unauthenticated liveness endpoint and exposes no backup data.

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
  an already-uploaded immutable object (host/version/parent, or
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
| `PUT /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}` | upload immutable snapshot |
| `GET /person-backups/{backup_set_id}/identity/{host_id}` | latest by default; `?version=latest&#124;N` |
| `GET /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}` | specific snapshot |

PUT requirements: object `backup_set_id` equals the path and collection;
`host_id` and `identity_version` equal the path; `person_id` equals the
collection; `catalog_revision` equals the collection's current
`latest_revision + 1`; for a first version for a host, identity_version must
be 1 and `parent_version=null`; a later version must be current latest+1 with
`parent_version` naming that previous latest.
`IdentitySnapshot::validate_structure` validates field shapes. Re-uploading identical content is
200; different content at an already-stored path is 409 `object_conflict`
(objects are immutable). A PUT returns metadata including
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
| `PUT /person-backups/{backup_set_id}/private/{date}/{sequence}` | upload immutable block |
| `GET /person-backups/{backup_set_id}/private/{date}` | latest for date by default; `?sequence=latest&#124;N` |
| `GET /person-backups/{backup_set_id}/private/{date}/{sequence}` | specific block |

PUT requires path date/sequence to equal object fields, object
`backup_set_id`/`person_id` to match the collection, `catalog_revision =
latest + 1`, and sequence strictly greater than the prior maximum for that
date; all blocks for one date must use the same timezone (did-sdk enforces
date/sequence canonical forms). Identical retry is 200; different content at
the same path is 409 `object_conflict`. The PUT summary includes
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

## Storage and compatibility

V2 uses four new SQLite tables: `backup_v2_collections`, `backup_v2_catalogs`,
`backup_v2_identity_snapshots`, and `backup_v2_private_blocks`. They are
created with `CREATE TABLE IF NOT EXISTS` when the service starts. V2 never
reads or writes v1 tables, and old v1 data need not be migrated or deleted.
Catalog revisions and object rows are retained; objects are immutable. This
track provides no v2 delete/retire endpoint or tombstone store, no batch
(multiple-object) catalog revision, and no catalog encryption. Those remain
out of scope.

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
  `catalog_object_missing`, `catalog_reference_mismatch`, `object_conflict`,
  `object_path_mismatch`, `object_backup_set_mismatch`,
  `object_catalog_revision_conflict`, `identity_version_conflict`,
  `identity_parent_mismatch`, `private_sequence_conflict`,
  `private_timezone_mismatch`.
- **413:** configured HTTP body limit.
- **422:** `invalid_catalog`, `invalid_identity_snapshot`,
  `invalid_private_block`, `invalid_initial_catalog`.
- **500:** `storage_error`, `invalid_configuration`.

No anonymous download is possible. The service has no Person ledger, no
plaintext index, no anchor lookup, and no chain-owner state.
