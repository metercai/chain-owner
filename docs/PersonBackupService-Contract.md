# Person Backup Service (P3) contract


> **Status:** this is the legacy single-envelope v1 contract. New backup flows use the Track A backup v2 collection API in [PersonBackupService-V2-Track.md](PersonBackupService-V2-Track.md); v2 does not read v1 data or provide a v1 compatibility path.

This is an independent deployment: package `person-backup-service`, binary
`person-backup-service`, its own TOML config and its own SQLite file. It does
not link `chain-owner-sdk` or `centralized-chain-service`, does not read
chain-owner `State`, anchors, anchor DB, audit, or snapshot data, and does not
have a chain state hash. It stores only opaque ciphertext and transport metadata.
It never requests, derives, receives or logs a recovery passphrase or key.

The did-sdk contract (`DidSdk-Identity-Backup-Host-Migration-Contract` §5–6)
defines the encrypted envelope; this document defines the P3 storage API. P3
accepts the exact did-sdk `PersonBackupEnvelope` wire type (did-sdk commit
`c1a0736` on branch `aimail-phase1`) and calls did-sdk's
own `validate_structure`, `verify_digest`, `owner_signing_input` and
`verify_owner_signature_with` functions. It uses **no service-specific digest
or signature domain**.

## Run

```bash
cargo run --locked -p person-backup-service -- --config /path/to/config.toml
```

`[service].enabled` defaults to `false`; the binary refuses to bind unless it
is `true`. Defaults are in [config example](../configs/person-backup-service.toml.example):
`max_identity_bytes=1048576`, `max_full_bytes=67108864`,
`max_revisions_per_backup=16`, `revision_retention=8`,
`request_skew_secs=300`, listen `127.0.0.1:18092`.
`max_identity_bytes`/`max_full_bytes` are maximum raw serialized envelope JSON
body bytes for that `scope` (the router-wide body limit is the larger of the
two). `max_revisions_per_backup` is the highest allowed revision number.
`revision_retention` is the number of most-recent revisions whose envelopes are
kept; older revisions are pruned (metadata gone, GET gives `revision_not_found`).
Limits are configuration, not a trust root.

## Envelope accepted on PUT (did-sdk `PersonBackupEnvelope`)

`PUT /person-backups/{backup_id}` takes one did-sdk `PersonBackupEnvelope` JSON
object (no wrapper, no plaintext, no unknown fields):

```
profile = "did-ddk.person-backup-envelope/v1"
backup_id, revision, created_at (RFC 3339), scope = "identity" | "full"
kdf, aead
ciphertext?   (identity only: one base64url ciphertext)
chunks?       (full only: ordered {index, ciphertext} AEAD chunks)
digest        ("blake2b:<64 lowercase hex>")
owner_authority? / owner_signature? / recovery_authority? / backup_access_authority?
```

`kdf`, `aead`, ciphertext/chunk encodings, chunk ordering and all other envelope
fields are validated by did-sdk `PersonBackupEnvelope::validate_structure` and
`verify_digest`. This service does not derive a KDF key, decrypt, parse
plaintext or reinterpret ciphertext. Did-sdk marks `owner_authority` and
`owner_signature` optional; **P3 always requires both**. `recovery_authority`
and `backup_access_authority` are optional (omitted or `null`) and are pinned
on first upload. When present each must be a distinct Ed25519 did:key
(did-sdk enforces the distinct rule).

`backup_access_authority` is the did-sdk passphrase-derived read credential for
this backup_id (did-sdk derives it from the recovery passphrase and backup_id
during sealing). P3 never derives it, never sees the passphrase, and treats it
only as an opaque public did:key. It is a **read-only** authority: it may sign
GET/list requests but must never authorize PUT, DELETE, retire, or an
`owner_signature`. It is bound by the owner signature.

`owner_authority` is the Person authority DID and stays that DID on every later
revision, including revisions whose `owner_signature` is produced by the
registered recovery authority. A recovery signer never replaces
`owner_authority`.

### did-sdk digest (no service-specific hash)

`digest` is the did-sdk Blake2b digest, not a service-defined SHA-256 digest.
The exact did-sdk algorithm (`PersonBackupEnvelope::header_digest` +
`verify_digest`) is:

1. Build the header object `{profile, backup_id, revision, created_at, scope,
   kdf, aead}` and serialize with did-sdk canonical JSON (sorted object keys,
   array order preserved, compact UTF-8). `header_digest = "blake2b:" + lowercase
   hex(blake2b256(canonical_json(header)))`.
2. Build `{header_digest, ciphertext, chunks}` where `ciphertext` is the
   identity string or `null`, and `chunks` is the ordered full-backup chunk
   array (empty for identity). `digest = "blake2b:" + lowercase
   hex(blake2b256(canonical_json(this object)))`.
3. The service calls `did_sdk::PersonBackupEnvelope::verify_digest()`; a
   mismatch returns 422 `envelope_digest_mismatch`.

Do not compute a service-specific canonical-envelope hash. If this summary and
the linked did-sdk implementation ever differ, the did-sdk implementation is
authoritative.

### did-sdk owner signature input (exact bytes)

`owner_signature` is lowercase hex of the Ed25519 signature over
`did_sdk::PersonBackupEnvelope::owner_signing_input(owner_authority)`. The
domain line and one line per field are (all line endings `\n`, including a final
newline after the last line):

```text
PersonBackupEnvelope-v1-owner\n
<profile>\n
<backup_id>\n
<revision>\n
<scope>\n
<digest>\n
<owner_authority>\n
<recovery_authority or "-">\n
<backup_access_authority or "-">\n
```

The bytes are the same for an owner-signed or recovery-authority-signed
revision. For a recovery-signed revision, keep `owner_authority` equal to the
pinned Person authority, keep `recovery_authority` equal to the pinned
recovery DID, set `owner_signature` to the recovery key's signature of the
above bytes, and verify it with `verify_owner_signature_with(recovery_authority)`.
Do not replace `owner_authority` with the recovery DID. The final
`backup_access_authority` line is also owner-signed (or `-` when absent); it
binds the read-only access credential, but that credential never signs
`owner_signature` itself. Authority rules:

- **First upload** (`backup_id` unseen): revision must be 1; `owner_authority`
  and `owner_signature` must be present; the request signer must equal
  `owner_authority`; and the signature must verify for that owner authority.
  The owner, optional `recovery_authority`, and optional
  `backup_access_authority` are all pinned.
- **Later uploads**: `owner_authority`, `recovery_authority`, and
  `backup_access_authority` must exactly match the pinned values (null/absent
  counts as a value); `owner_signature` must verify under the pinned owner OR
  the pinned recovery authority (same canonical input above); the request
  signer must be one of those two write authorities. Owner, recovery, and
  access authority cannot be changed. Recovery-signed revisions retain the
  pinned `owner_authority` field. An access authority can never authorize a
  PUT.
- **GET/list**: request signer must be the pinned `owner_authority`, the pinned
  `recovery_authority`, or the pinned `backup_access_authority` (if present).
  A signed access-authority request can read the envelope and revision list.
- **DELETE/retire**: request signer must be the pinned owner or pinned recovery
  authority. The read-only `backup_access_authority` is rejected (403) for
  DELETE and retire. Random knowledge of `backup_id` is not auth.
- `revision` must be 1 on first upload, then exactly `latest_revision + 1`.
  Same/lower revision is 409 `revision_conflict`; gaps 409
  `revision_sequence_mismatch`. Revisions are immutable. `scope` cannot change
  for a backup_id (`scope_mismatch`).
- Rejection never changes prior state. The service never logs envelope bodies or
  signature material.

**Path** `backup_id` is an opaque did-sdk identifier (non-empty, at most 512
bytes), used as one URL path segment (no control characters or `/`). It must
equal `envelope.backup_id`.

## Request authentication — all endpoints (no anonymous reads)

Every request, including GET/list/DELETE/retire, carries all four headers:

| header | value |
| --- | --- |
| `x-person-backup-signer` | signer Ed25519 did:key |
| `x-person-backup-timestamp` | unix seconds (must be within `request_skew_secs`, default ±300) |
| `x-person-backup-nonce` | 32 lowercase hex chars = 16 random bytes |
| `x-person-backup-signature` | 128 lowercase hex chars = 64-byte Ed25519 signature |

Sign the exact UTF-8 bytes of the following canonical text (no trailing newline):
```
aimail.person-backup.request/v1
<METHOD>
<exact request target: path plus optional ?query>
<signer did:key>
<timestamp>
<nonce>
<sha256 hex of the raw HTTP request body>
```
`METHOD` is uppercase (`PUT`, `GET`, `DELETE`, `POST`). `sha256 hex` is 64
lowercase hex with no prefix; empty bodies use the SHA-256 of zero bytes.
A signature for a different method, path/query, signer, timestamp, nonce or body
is rejected. Nonces are one-time per signer and persisted in the service DB
(replay → 409 `request_replay`). Timestamps outside the skew → 401
`request_expired`. Missing/invalid auth → 401. This request-auth domain is
separate from the did-sdk envelope signature and remains P3's own transport
authentication.

## Endpoints / response schema

All JSON responses use `Content-Type: application/json`. Errors are
`{"error":"<snake_case>","message":"..."}`.

### PUT `/person-backups/{backup_id}` → 201
Body = did-sdk envelope above. Only the pinned owner or recovery authority may
PUT. Success response is flat metadata:
```json
{"backup_id":"...","revision":1,"latest_revision":1,"scope":"identity",
 "digest":"blake2b:...","ciphertext_len":123,"envelope_bytes":456,
 "created_at":"2026-12-29T00:00:00Z","received_at":1790000000,
 "owner_authority":"did:key:...","recovery_authority":"did:key:...",
 "backup_access_authority":"did:key:..."}
```
`ciphertext_len` = total encoded-string length of the identity `ciphertext` or
of all full `chunks[].ciphertext` values (chunk metadata excluded).
`envelope_bytes` = raw PUT body bytes (the quota value).
`recovery_authority` and `backup_access_authority` are `null` if absent.

### GET `/person-backups/{backup_id}[?revision=N]` → 200 (authenticated)
Default returns latest. Owner, recovery, or pinned backup access authority may
read. Response has `envelope` plus metadata:
```json
{"backup_id":"...","revision":1,"latest_revision":1,"scope":"identity",
 "digest":"blake2b:...","ciphertext_len":123,"envelope_bytes":456,
 "created_at":"...","received_at":1790000000,
 "owner_authority":"did:key:...","recovery_authority":null,
 "backup_access_authority":"did:key:...",
 "envelope":{ "...exact stored envelope..." }}
```
Retired backup → 410 `backup_retired`; missing → 404 `backup_not_found`;
missing/pruned revision → 404 `revision_not_found`.

### GET `/person-backups/{backup_id}/revisions` → 200 (authenticated)
Owner, recovery, or pinned backup access authority may list. Metadata only (no
`envelope`), oldest first:
```json
{"backup_id":"...","owner_authority":"...","recovery_authority":null,
 "backup_access_authority":"did:key:...",
 "latest_revision":2,"created_at":1790000000,"updated_at":1790000002,
 "revisions":[
  {"backup_id":"...","revision":1,"scope":"identity","digest":"blake2b:...",
   "ciphertext_len":123,"envelope_bytes":456,"created_at":"...","received_at":1790000000}
 ]}
```

### DELETE `/person-backups/{backup_id}` or POST `/person-backups/{backup_id}/retire`
Authenticated; empty body; only the pinned owner or recovery authority may
retire (access authority → 403). Soft-retires the backup (keeps rows/history
for operator retention; no new writes) and returns:
```json
{"backup_id":"...","retired_at":1790000042,"latest_revision":2,
 "owner_authority":"...","recovery_authority":null,
 "backup_access_authority":"did:key:..."}
```
Idempotent when already retired. After retirement GET/list → 410
`backup_retired`, PUT → 409 `backup_retired`.

### GET `/health`
Unauthenticated liveness only: `{"status":"ok","service":"person-backup-service","profile":"did-ddk.person-backup-envelope/v1"}`.

## Limits and error codes

- 400: `invalid_request`, `invalid_backup_id`, `invalid_json`, `invalid_request_nonce`.
- 401: `missing_request_auth`, `invalid_request_signature`, `invalid_request_timestamp`,
  `invalid_request_signer`, `request_expired`, `envelope_signature_invalid`.
- 403: `not_authorized_for_backup`, `owner_authority_mismatch`,
  `recovery_authority_mismatch`, `backup_access_authority_mismatch`.
- 404: `backup_not_found`, `revision_not_found`.
- 409: `revision_conflict`, `revision_sequence_mismatch`, `scope_mismatch`,
  `backup_retired`, `request_replay`, `max_revisions_reached`.
- 410: `backup_retired`.
- 413: `payload_too_large` (or the router's body-limit rejection for a body
  larger than the configured maximum).
- 422: `invalid_envelope`, `unsupported_envelope_profile`,
  `envelope_digest_mismatch`, `owner_signature_required`.
- 500: `storage_error`, `invalid_configuration`.

No anonymous download is possible. The service has no Person ledger, no
plaintext index, no anchor lookup and no chain-owner state. It stores only the
opaque envelope plus the metadata above in its own `backups`,
`backup_revisions` and `used_request_nonces` SQLite tables.

`backups.backup_access_authority` is an additive nullable column. Opening an
existing P3 database runs `ALTER TABLE backups ADD COLUMN backup_access_authority
TEXT` if the column is missing; no rows or revisions are deleted. Legacy backup
rows have NULL access authority and therefore remain owner/recovery-only. The
first owner-signed upload for a backup pins the optional access authority for
all its later revisions.
