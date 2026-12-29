# Person Backup Service (P3) contract

This is an independent deployment: package `person-backup-service`, binary
`person-backup-service`, its own TOML config and its own SQLite file. It does
not link `chain-owner-sdk` or `centralized-chain-service`, does not read
chain-owner `State`, anchors, anchor DB, audit, or snapshot data, and does not
have a chain state hash. It stores only opaque ciphertext and transport metadata.
It never requests, derives, receives or logs a recovery passphrase or key.

The did-sdk contract (`DidSdk-Identity-Backup-Host-Migration-Contract` §5–6)
defines the encrypted envelope; this document defines the P3 storage API.

## Run

```bash
cargo run --locked -p person-backup-service -- --config /path/to/config.toml
```

`[service].enabled` defaults to `false`; the binary refuses to bind unless it
is `true`. Defaults are in [config example](../configs/person-backup-service.toml.example):
`max_identity_bytes=1048576`, `max_full_bytes=67108864`,
`max_revisions_per_backup=16`, `revision_retention=8`,
`request_skew_secs=300`, listen `127.0.0.1:18092`.
`max_identity_bytes`/`max_full_bytes` are maximum serialized envelope JSON body
bytes for that `scope` (the router-wide body limit is the larger of the two).
`max_revisions_per_backup` is the highest allowed revision number.
`revision_retention` is the number of most-recent revisions whose envelopes are
kept; older revisions are pruned (metadata gone, GET gives `revision_not_found`).
Limits are configuration, not a trust root.

## Envelope accepted on PUT

`PUT /person-backups/{backup_id}` takes one `PersonBackupEnvelope` JSON object
(no wrapper, no plaintext). It requires:

```json
{
  "profile": "did-ddk.person-backup-envelope/v1",
  "backup_id": "opaque-...",
  "revision": 1,
  "created_at": "2026-12-29T00:00:00Z",
  "scope": "identity",
  "kdf": {"alg": "argon2id", "...": "..."},
  "aead": {"alg": "xchacha20poly1305", "mode": "single", "...": "..."},
  "ciphertext": "opaque ciphertext value (single or chunked representation)",
  "owner_authority": "did:key:...",
  "recovery_authority": "did:key:...",
  "digest": "sha256:<64 lowercase hex>",
  "owner_signature": "<128 lowercase hex>"
}
```

`recovery_authority` may be omitted or `null` on first upload. To pin one,
include it in the first envelope. `owner_authority` and `recovery_authority` are
Ed25519 did:key public keys. They are part of the envelope and are covered by
both digest and signature. `kdf`/`aead` must be objects; this service does not
interpret crypto parameters or decrypt `ciphertext`. Extra envelope fields are
allowed and are covered by digest/signature.

**Canonical JSON** means recursively lexicographically sorted object keys with
array order preserved and compact UTF-8 output (chain-sdk
`canonical_json`; floating-point numbers are rejected).

**Digest** (absolute, lowercase):
```
digest = "sha256:" + hex(SHA-256(canonical_json(envelope without "digest" and "owner_signature")))
```
**Envelope authority signature** (`owner_signature`, lowercase hex of the
64-byte Ed25519 signature):
```
aimail.person-backup.envelope/v1\n
<canonical_json(envelope without "owner_signature")>
```
(one `\n` after the domain line; no trailing newline). This covers backup_id,
revision, scope, digest, owner_authority, recovery_authority, kdf/aead and
ciphertext in one signature.

**Path** `backup_id` is opaque, 1–256 ASCII letters/digits/`-`/`_`/`.` and cannot
start with `.`. It must equal `envelope.backup_id`.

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
`request_expired`. Missing/invalid auth → 401.

Authority rules:
- **First upload** (`backup_id` unseen): revision must be 1, request signer must
  equal `envelope.owner_authority`, and `owner_signature` must verify under that
  owner. The verified owner is pinned; optional recovery authority is pinned.
- **Later uploads**: `owner_authority` and `recovery_authority` must exactly
  match the pinned values; `owner_signature` must verify under the pinned owner
  or registered recovery authority; the request signer must be the authority
  that signed the envelope. Owner/recovery cannot be changed.
- **Read/list/delete/retire**: request signer must be the pinned owner or the
  pinned recovery authority. Random knowledge of `backup_id` is not auth.
- `revision` must be 1 on first upload, then exactly `latest_revision + 1`.
  Same/lower revision is 409 `revision_conflict`; gaps 409
  `revision_sequence_mismatch`. Revisions are immutable. `scope` cannot change
  for a backup_id (`scope_mismatch`).
- Rejection never changes prior state. The service never logs envelope bodies or
  signature material.

## Endpoints / response schema

All JSON responses use `Content-Type: application/json`. Errors are
`{"error":"<snake_case>","message":"..."}`.

### PUT `/person-backups/{backup_id}` → 201
Body = envelope above. Success response is flat metadata:
```json
{"backup_id":"...","revision":1,"latest_revision":1,"scope":"identity",
 "digest":"sha256:...","ciphertext_len":123,"envelope_bytes":456,
 "created_at":"2026-12-29T00:00:00Z","received_at":1790000000,
 "owner_authority":"did:key:...","recovery_authority":"did:key:..."}
```
`ciphertext_len` = byte length of serialized `ciphertext`; `envelope_bytes` =
raw PUT body bytes (the quota value). `recovery_authority` is `null` if none.

### GET `/person-backups/{backup_id}[?revision=N]` → 200 (authenticated)
Default returns latest. Response has `envelope` plus metadata:
```json
{"backup_id":"...","revision":1,"latest_revision":1,"scope":"identity",
 "digest":"sha256:...","ciphertext_len":123,"envelope_bytes":456,
 "created_at":"...","received_at":1790000000,
 "owner_authority":"did:key:...","recovery_authority":null,
 "envelope":{ "...exact stored envelope..." }}
```
Retired backup → 410 `backup_retired`; missing → 404 `backup_not_found`;
missing/pruned revision → 404 `revision_not_found`.

### GET `/person-backups/{backup_id}/revisions` → 200 (authenticated)
Metadata only (no `envelope`), oldest first:
```json
{"backup_id":"...","owner_authority":"...","recovery_authority":null,
 "latest_revision":2,"created_at":1790000000,"updated_at":1790000002,
 "revisions":[
  {"backup_id":"...","revision":1,"scope":"identity","digest":"sha256:...",
   "ciphertext_len":123,"envelope_bytes":456,"created_at":"...","received_at":1790000000}
 ]}
```

### DELETE `/person-backups/{backup_id}` or POST `/person-backups/{backup_id}/retire`
Authenticated; empty body. Soft-retires the backup (keeps rows/history for
operator retention; no new writes) and returns:
```json
{"backup_id":"...","retired_at":1790000042,"latest_revision":2,
 "owner_authority":"...","recovery_authority":null}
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
  `recovery_authority_mismatch`.
- 404: `backup_not_found`, `revision_not_found`.
- 409: `revision_conflict`, `revision_sequence_mismatch`, `scope_mismatch`,
  `backup_retired`, `request_replay`, `max_revisions_reached`.
- 410: `backup_retired`.
- 413: `payload_too_large` (or the router's body-limit rejection for a body
  larger than the configured maximum).
- 422: `invalid_envelope`, `unsupported_envelope_profile`, `unsupported_scope`,
  `envelope_digest_mismatch`.
- 500: `storage_error`, `invalid_configuration`.

No anonymous download is possible. The service has no Person ledger, no
plaintext index, no anchor lookup and no chain-owner state. It stores only the
opaque envelope plus the metadata above in its own `backups`,
`backup_revisions` and `used_request_nonces` SQLite tables.
