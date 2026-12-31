# Person Backup Service contract

Status: current contract for the independent Person Backup Service. It exposes
one collection/catalog/object format built on did-sdk `backup_v2`; there is no
old/new format branch and no v1-to-current conversion. Legacy single-envelope
routes are **not mounted**: requests to the old `/person-backups/{backup_id}`,
`/revisions`, and `/retire` paths return 404.

The service is a separate deployment: package and binary
`person-backup-service`, its own TOML config and its own SQLite file. It does
not link `chain-owner-sdk` or `centralized-chain-service`, does not read
chain-owner `State`, anchors, anchor DB, audit, or snapshot data, and has no
chain state hash. It never requests, derives, receives, or logs a recovery
passphrase, `K_unlock`, or head authority, and never decrypts backup content.
Every **write** additionally requires an online current-Host check over HTTP
against chain-owner; **reads** are capability-only and do not require a Host
operation or chain-owner availability.

Cryptographic types and validation come from did-sdk
`backup_v2`/`person_control` at commit
`7cfe52d0049bb9eca9f1450ac0ce9234f5c40062`: `BackupCatalog`,
`IdentitySnapshot`, `PrivateDataBlock`, `CollectionKeyMaterial`,
`HostOperation`, `HostOperationVerification`, and their validators. The
did-sdk docs are authoritative for the payload, signature, object-key, AAD,
and key-schedule details; this document defines the service API, the online
Host check, and storage semantics.

## Run and configuration

```bash
cargo run --locked -p person-backup-service -- --config /path/to/config.toml
```

The checked-in example is [configs/person-backup-service.toml.example](../configs/person-backup-service.toml.example).
`[service].enabled` defaults to `false`; the binary refuses to bind unless it
is `true`. Unknown configuration fields are rejected, including removed
legacy fields `limits.max_revisions_per_backup` and
`limits.revision_retention`.

Settings:

- `service.enabled=false`, `service.listen="127.0.0.1:18092"`,
  `service.request_skew_secs=300`;
- `storage.path` is the service-owned SQLite file
  (`data/person-backups.sqlite` in the example), never the chain-owner
  database;
- `limits.max_identity_bytes=1048576`, `limits.max_full_bytes=67108864`; the
  HTTP body limit for **all** routes is
  `max(max_identity_bytes,max_full_bytes)` (the larger of the two);
- `service.rate_limit_v2_requests_per_window=120`,
  `service.rate_limit_v2_window_secs=60`, and
  `service.rate_limit_v2_max_signers=4096` configure the post-authentication
  per-signer fixed-window limiter and bounded bucket table (see below);
- collection counts (per `backup_set_id`):
  `limits.max_v2_catalog_revisions=4096`,
  `limits.max_v2_identity_snapshots=1024`, and
  `limits.max_v2_private_blocks=16384`. Exceeding a quota returns 409
  (`catalog_revision_quota_exceeded`, `identity_snapshot_quota_exceeded`, or
  `private_block_quota_exceeded`). Quotas bound new catalog revisions and new
  object rows only; replacing an unreferenced orphan and all reads remain
  available;
- per-object raw HTTP body caps:
  `limits.max_v2_identity_object_bytes=1048576` and
  `limits.max_v2_private_block_bytes=16777216`. They are checked against the
  actual raw PUT body byte length (`body.len()`), never the client-supplied
  did-sdk `size` metadata. Exceeding returns 413
  (`identity_snapshot_too_large` or `private_block_too_large`) before parsing
  or any write; the effective cap is also bounded by the service-wide HTTP body
  limit above;
- per-collection stored-byte quota:
  `limits.max_v2_collection_total_bytes=268435456`. The service computes the
  current amount with SQLite `LENGTH(CAST(... AS BLOB))` over stored
  `backup_v2_catalogs.catalog_json` history plus
  `backup_v2_identity_snapshots.object_json` and
  `backup_v2_private_blocks.object_json` (the duplicate latest-catalog cache on
  the collection row is excluded). Client `size` metadata is not used. An
  upload that would exceed it returns 409
  `collection_storage_quota_exceeded` before the first write/commit. Orphan
  replacement projects `current - old_row_bytes + new_object_bytes` and does
  not consume a new count slot. There is no automatic retention pruning.

### Pinned chain-owner verification configuration

`[chain_owner]` configures the mandatory online current-Host check:

- `endpoint` is the chain-owner HTTP API base URL (http or https; no embedded
  credentials, query, or fragment). Writes call
  `POST {endpoint}/host-operations/verify`.
- `attestation_trust_root` is the Ed25519 `did:key` trust root used to verify
  chain-owner attestations. It is pinned from this config only and is never
  accepted from a request, response, header, QR, or PCS record.
- `timeout_ms` bounds each verification call; default `5000`, range
  `1..=60000`.

When `service.enabled=true`, both `endpoint` and `attestation_trust_root` must
be present and valid; startup rejects missing or malformed values. The values
must also be configured together (or both absent while disabled). When they
are absent, every write fails closed with
`host_verification_unavailable`; reads are unaffected.

Limits are operator configuration, not a trust root. `/health` is an
unauthenticated liveness endpoint that exposes no backup data:
`profile` is `"aimail.person-backup.catalog"` and `object_profile` is
`"aimail.person-backup.object"`. It does not expose a product version label.

## Request authentication

Every request uses the signed-request transport model. Four headers are
required:

| header | value |
| --- | --- |
| `x-person-backup-signer` | signer Ed25519 did:key |
| `x-person-backup-timestamp` | unix seconds; within `request_skew_secs` (default ±300) |
| `x-person-backup-nonce` | 32 lowercase hex chars = 16 random bytes |
| `x-person-backup-signature` | 128 lowercase hex chars = 64-byte Ed25519 signature |

Sign the exact UTF-8 bytes below with no trailing newline:

```text
aimail.person-backup.request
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

Signer roles are collection-wide and come from the pinned catalog fields:

- **Read (GET catalog and objects):** pinned `owner_authority`, pinned
  `recovery_authority`, or pinned read-only `backup_access_authority`.
- **Write (PUT/POST catalog and PUT objects):** pinned owner or pinned recovery
  authority only. Both authorities are required and distinct in the catalog.
  The collection-material-derived `backup_access_authority` is read-only and receives
  403 for writes.
- **First catalog creation:** the request signer must equal
  `owner_authority`, and the catalog must carry a valid **owner** signature.
  Recovery alone is not accepted for initial creation.

The authorities, `person_id`, `created_at`, and `catalog_salt` are pinned from
the first catalog. A later catalog changing any pinned field is rejected
before any revision/append processing (403, including
`recovery_authority_mismatch` and `catalog_salt_mismatch`). There is no KDF
parameter field or KDF parameter quota in the service; the client derives
collection material with `CollectionKeyMaterial::derive`/
`derive_existing` from the typed passphrase, `K_unlock`, canonical nickname,
and the 16-byte catalog salt.

### Authenticated request rate limiting

After the Ed25519 request signature and timestamp have been verified, every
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
`/health` is unauthenticated and never rate-limited; unmounted legacy paths
remain 404. A request that fails the Host operation check still counts against
its signer's request budget because rate accounting happens immediately after
request-signature verification.

## Required online current-Host check for writes

Every write route requires both the collection capability request signature
above and an online current-Host check:

- `PUT /person-backups/{backup_set_id}/catalog`
- `PUT /person-backups/{backup_set_id}/catalog/{catalog_revision}`
- `POST /person-backups/{backup_set_id}/catalog/publish`
- `PUT /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}`
- `PUT /person-backups/{backup_set_id}/private/{date}/{sequence}`

The check is required even when the request signer is the owner or recovery
authority. It does not replace the capability checks.

### Host operation header

Writes must send a single additional write-only header:

| header | value |
| --- | --- |
| `x-person-backup-host-operation` | canonical unpadded base64url of the JSON-serialized `did_sdk::person_control::HostOperation` (nested `body` + `host_signature`) |

The encoded value must be 1..#=4096 characters and must decode with the shared
canonical base64url decoder (no padding, no alternate encoding). The service
parses it and calls `HostOperationBody::validate` before any database
mutation. Missing header → 401 `missing_host_operation`; duplicated, malformed,
or oversized header → 400 `invalid_host_operation`.

The operation `body` must bind the exact request:

- `body.method` equals the actual HTTP method (`PUT` or `POST`);
- `body.target` equals the exact request target (path plus query);
- `body.backup_set_id` equals the collection handle in the path;
- `body.request_digest` equals
  `did_sdk::person_control::host_operation_request_digest(method, target, raw_body)`;
- `body.nonce` equals the `x-person-backup-nonce` request-auth nonce, so the
  existing single-use nonce ledger protects Host operation replay;
- `body.issued_at` is fresh within `HOST_OPERATION_MAX_AGE_SECS` (300 seconds).

The App sets the same nonce in both the request-auth header and the
HostOperation. A mismatch, wrong method, wrong target, wrong collection,
wrong body digest, or stale operation is rejected with 403
`host_operation_rejected` before any DB mutation and before any nonce is
consumed.

### Online verification with chain-owner

For each write, the service sends the operation JSON to the configured
chain-owner at `POST {chain_owner.endpoint}/host-operations/verify`. The call
does **not** send participant-auth headers, does **not** follow redirects, and
is bounded by the configured timeout. Any missing/invalid header, wrong
binding, invalid HostKey signature/result, stale timestamp, chain-owner
401/403/404/422, chain-owner 5xx, timeout, unavailable chain-owner, or
untrusted attestation signer rejects the write; there is no cache or reuse of
results and no fallback to `HostCurrentCredential`, cached HIA/anchor state,
or a local currentness comparison. Reads never call chain-owner.

Chain-owner returns an `AttestedHostOperationVerification` (exact
`verification_json` plus `AnchorProof`). The service verifies it with
`did_sdk::person_control::verify_attested_host_operation_verification` using
the pinned `attestation_trust_root`, the original operation, and the current
time. The shared verifier checks the attestation signature, nonce, freshness
window, operation binding, operation freshness, and that the HostKey signature
in the operation matches the verified current Host. The service additionally
requires the verified result to bind the same Person, collection, method,
target, request digest, and nonce as the request.

Person and collection binding is checked against service state:

- for an existing collection, `operation.body.person_id` must equal the
  stored collection `person_id`;
- for a first catalog (collection does not exist yet),
  `operation.body.person_id` must equal `catalog.person_id`.

A Host operation for Person A therefore cannot authorize a write to Person B's
collection, even when Person A's Host is current. Verification happens before
the SQLite write transaction; failures perform no collection/catalog/object
write and do not consume the request nonce. Successful writes consume the
request nonce exactly once, as before. A per-request verification result is
never stored or reused.

Failure mapping:

- 401 `missing_host_operation` — header absent;
- 400 `invalid_host_operation` — duplicate, malformed, non-canonical, invalid
  JSON, invalid fields, or encoded length above 4096;
- 403 `host_operation_rejected` — operation does not bind this request,
  operation is stale, chain-owner rejects it (including 401/403/404/422), the
  attestation is invalid/untrusted/stale, the result does not bind the
  operation, the HostKey is not the verified current Host, or the Person does
  not match the collection/first catalog;
- 502 `host_verification_invalid` — chain-owner response is malformed or
  oversized;
- 503 `host_verification_unavailable` — chain-owner is unreachable, times out,
  returns a redirect or 5xx, or verification is not configured.

The accepted N-3 residual remains: verification is performed immediately
before the SQLite commit, but it is not a distributed transaction with
chain-owner or with the App's later head anchor. A Host that passed
verification just before a recovery transition may still complete an in-flight
write against the old collection. A new collection uses the new access
authority and new collection key material, and the service does not store or
claim head authority; this residual is not eliminated.

## Catalog endpoints

A catalog body is the raw did-sdk `BackupCatalog` JSON object, including its
lowercase-hex `owner_signature`. It is not wrapped and must use the exact
did-sdk fields: `profile`, `backup_set_id` (the 43-character unpadded base64url
collection handle), `person_id`, `catalog_revision`, `created_at`,
`updated_at`, `identity`, `identity_latest`, `private_blocks`,
`owner_authority`, **required** `recovery_authority`, `backup_access_authority`,
`catalog_salt`, optional `previous_catalog_digest`, and `owner_signature`.
Catalog metadata is not encrypted (per did-sdk).

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/catalog` | publish; revision is in the catalog body |
| `PUT /person-backups/{backup_set_id}/catalog/{catalog_revision}` | publish; path revision must equal body `catalog_revision` |
| `POST /person-backups/{backup_set_id}/catalog/publish` | publish; revision is in the catalog body |
| `GET /person-backups/{backup_set_id}/catalog` | latest catalog; optional `?revision=latest&#124;N` |
| `GET /person-backups/{backup_set_id}/catalog/{catalog_revision}` | specific catalog |

`backup_set_id` path segments are validated against the shared did-sdk
43-character unpadded base64url collection handle rule; any other value is 400
`invalid_backup_id`. The service calls
`did_sdk::backup_v2::BackupCatalog::open(body)` before accepting a catalog:
exact structure/references and the owner/recovery signature must validate. It
also validates the catalog chain against the stored collection as follows.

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

Catalog signature/domain details are defined by did-sdk `backup_v2` (the
service does not define a parallel catalog signature format):

```text
catalog_digest = "blake2b:" + lowercase_hex(blake2b256(canonical_json(catalog without owner_signature)))
```

`canonical_json` is did-sdk canonical JSON (object keys lexicographically
sorted, array order preserved, compact UTF-8). The canonical authority signing
input is UTF-8, every line LF-terminated including the last:

```text
aimail.person-backup.catalog-signature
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

Bodies and responses are the raw did-sdk `IdentitySnapshot` JSON object:
`profile`, `backup_set_id`, `person_id`, `host_id`, `identity_version`,
`parent_version`, `catalog_revision`, `created_at`, `digest`, `size`,
`nonce`, `ciphertext`.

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
`parent_version` naming that previous latest. `IdentitySnapshot::validate_structure`
validates field shapes. Re-uploading identical content is 200. If different
content already exists at this path it is 409 `object_conflict` once the path
is referenced by a published catalog. If the path is an unreferenced orphan —
absent from the latest signed catalog, which by append-only invariants
contains every published reference — an authenticated owner/recovery PUT with a
valid Host operation replaces it with the newly sealed bytes (200). A PUT
returns metadata including `object_type="identity_snapshot"`, canonical
`object_ref`, `host_id`, `identity_version`, `parent_version`,
`catalog_revision`, `created_at`, `digest`, and `size`.

The did-sdk core does not define a per-object signature field. The service
therefore relies on signed request authentication and the online current-Host
check, `validate_structure`, and exact signed-catalog reference binding
(`digest`, `size`, `created_at`, `parent_version`, `catalog_revision`,
canonical reference) at publication. It never decrypts the ciphertext;
plaintext digest verification is the client's job when opening the object with
the collection material and signed catalog.

GET resolves the identity version through the latest catalog's
`identity_latest` (or validates explicit `version` against `identity_ref`) and
returns the stored object only if a matching latest-catalog reference exists.
History remains in the catalog, so older host versions stay addressable.
Pending objects not yet referenced by a catalog are not GET-visible.

## Private data block endpoints

Bodies and responses are the raw did-sdk `PrivateDataBlock` JSON object:
`profile`, `backup_set_id`, `person_id`, `date`, `timezone`, `sequence`,
`catalog_revision`, `created_at`, `digest`, `size`, `nonce`, `ciphertext`.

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
PUT summary includes `object_type="private_data_block"`, `object_ref`,
`block_id`, date/timezone, sequence, catalog_revision, created_at, digest, and
size.

GET resolves by date/sequence against the latest catalog's `private_blocks`,
including all retained historical blocks, and only returns a matching stored
object. Like identity snapshots, these blocks are independent: a client can
fetch one day/block without fetching identity snapshots, and fetch an identity
snapshot without any private block. Pending blocks are not GET-visible.

## Publication flow

1. The owner derives `CollectionKeyMaterial::derive` from the canonical
   nickname, typed new-Profile passphrase, `K_unlock`, and the 16-byte catalog
   salt, then builds `BackupCatalog::build(...)` with that material and salt,
   signs revision 1, and PUTs it (owner signer plus a valid Host operation
   required).
2. Owner/recovery seals the next object using the current catalog
   (`seal_identity_snapshot` or `seal_private_block`; its `catalog_revision` is
   current+1) and PUTs the object at its canonical path with a valid Host
   operation.
3. Owner/recovery signs the catalog returned by did-sdk
   `append_identity_snapshot`/`append_private_block` and PUTs it with a valid
   Host operation, publishing that reference at the next catalog revision.
4. Owner, recovery, or access authority GETs the catalog and then any
   referenced identity snapshot or private block independently. Reads require
   only capability request auth.

A missing object at catalog publication is rejected (409
`catalog_object_missing`); an object whose fields don't match the new
reference is 409 `catalog_reference_mismatch`. A pending object can remain
stored if no catalog references it, but is not served by GET. The service
stores only opaque ciphertext and the did-sdk metadata/refs; it derives no
collection key and never sees `K_unlock`. A successful write is not a head
anchor or a completed recovery.

### Orphan recovery and immutability

An object PUT can succeed while the following catalog PUT fails (or never
happens), leaving an unreferenced object behind. Until a signed catalog
references that path, owner/recovery may PUT newly sealed bytes for the same
object path with a valid Host operation; this replaces the orphan atomically
and returns 200. The exact same object content remains a 200 idempotent retry.
If the old bytes were referenced by the ordered catalog publication first, the
replace returns 409 `object_conflict` and the referenced bytes stay immutable.
Append-only catalog validation means the latest catalog lists every reference
ever published, so absence from the latest catalog is authoritative for orphan
status. GET never exposes an unreferenced orphan (404); it becomes downloadable
only after a matching catalog revision is accepted.

The orphan reference check, Host verification, and row overwrite happen while
holding the service's single DB-connection mutex; the online Host verification
is awaited before the write transaction is opened. A catalog publication
therefore cannot interleave between checking orphan status and overwriting the
old bytes. This guarantee is **single-node / single service process** only: a
multi-process or HA deployment sharing the SQLite file would need its own
coordination/exclusive database locking (not provided by this service).

## Storage, schema, and removed legacy data

The service uses four active collection tables:
`backup_v2_collections`, `backup_v2_catalogs`,
`backup_v2_identity_snapshots`, and `backup_v2_private_blocks`, plus the shared
`used_request_nonces` replay table. They are created with `CREATE TABLE IF NOT
EXISTS` when the service starts. `backup_v2_collections` stores the required
`recovery_authority` as `NOT NULL` and the pinned `catalog_salt`; there is no
`kdf_json` column, no KDF parameter record, and no product-version selector.
Catalog revisions and object rows are retained; objects are immutable after
reference by a published catalog, while an unreferenced orphan can be replaced
as described above. This contract provides no delete/retire endpoint or
tombstone store, no batch (multiple-object) catalog revision, and no catalog
encryption.

The old single-envelope payload tables `backups` and `backup_revisions`,
their schema bootstrap, and the additive legacy column migration have been
removed. The service does not create, read, or migrate those tables. Earlier
pre-release database files are not migrated to this schema: discard the old
pre-release SQLite file and start with a fresh `storage.path` (the service is
pre-release and old test data is discarded). Do not delete
`used_request_nonces`: it remains active for request replay protection.

## Errors

Errors are JSON `{"error":"<code>","message":"..."}`. Main codes:

- **400:** `invalid_request`, `invalid_json`, `invalid_backup_id`,
  `invalid_host_operation`.
- **401:** `missing_request_auth`, `invalid_request_nonce`,
  `invalid_request_timestamp`, `invalid_request_signature`,
  `invalid_request_signer`, `request_expired`, `catalog_signature_invalid`,
  `missing_host_operation`.
- **403:** `not_authorized_for_backup_set` (including access-authority writes),
  `owner_authority_mismatch`, `recovery_authority_mismatch`,
  `backup_access_authority_mismatch`, `person_id_mismatch`,
  `collection_created_at_mismatch`, `catalog_salt_mismatch`,
  `host_operation_rejected`.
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
- **502:** `host_verification_invalid`.
- **503:** `host_verification_unavailable`, `service_disabled`.

Remaining SEC-15 gaps in this slice: catalog metadata (backup_set_id,
host_ids, dates, digests and refs) is still visible to the storage backend and
the catalog is not encrypted; there is no delete/retire endpoint or
retention/tombstone storage; byte and rate quotas are per service process/node
and do not provide HA or distributed coordination. The N-3 verification/commit
race and the chain-owner availability boundary remain residual as described
above.

No anonymous download is possible. The service has no Person ledger, no
plaintext index, no anchor lookup, no local currentness state, and no
chain-owner database read. It performs only the explicit, per-write HTTP
current-Host verification described above.
