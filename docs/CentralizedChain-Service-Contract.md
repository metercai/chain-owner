# Centralized Chain Service Interface Contract (v0.1, frozen at M1)

| Item | Value |
|---|---|
| Package | `centralized-chain-service` v0.1.0; binary `centralized-state-service` |
| Status | Contract frozen at M1; M4/M5 implemented; C16 deferred |
| Design inputs | DID+VC trust-chain architecture, centralized simulation-chain specification |
| Compatibility | `chain-sdk` v0.1.1 `Centralized` clients; `did-sdk` v0.2.1 DID reads; `chain-owner-sdk` governance calls |
| Endpoint | A single HTTP/WS endpoint (default `127.0.0.1:8080`) |

## 1. Design Principles

1. Semantics mirror `pallet-anchor`, `pallet-participant` and `pallet-did`.
2. The wire protocol is byte-compatible with `chain-sdk`.
3. Every write is signed, permission-checked and audited.
4. A single endpoint; switching `Mock/Centralized/Chain` only changes configuration.
5. State can be exported in chain-genesis form.
6. The service embeds `chain-owner-sdk` governance logic in-process; there is no HTTP loopback.

## 2. Wire Protocol

### 2.1 Write-request signature (chain-sdk compatible)

```text
payload = op || "\n" || chain_sdk::canonical_json(body)
headers:
  x-chain-signer:    chain-account/<SS58>
  x-chain-signature: lowercase hex(sr25519 signature)
  x-chain-op:        <op>
```

- Parse `x-chain-signer` as SS58, then AccountId32, then look up `account_participant`.
- Verify with `keyvault_core::crypto::sr25519::verify`.
- `op` is the operation name (`create_anchor`, `renew_anchor`, etc.).
- Body fallback: if no `x-chain-*` headers are present and the body contains `signature`,
  verify `op || "\n" || canonical_json(body without signature)`. Headers take precedence.

### 2.2 Error body

```json
{"code":"ANCHOR_PERMANENT","message":"...","request_id":"...","details":{}}
```

Status codes: 400 invalid argument/format, 401 unauthenticated, 403 role/root failure,
404 not found, 409 state conflict, 422 invalid/expired proof, 500 internal, 503 unavailable.
The error body read limit is 16 KiB.

### 2.3 Events

WebSocket `/events` sends one JSON object per frame. Frames are a **superset**:

```json
{
  "event_name":"AnchorCreated",
  "anchor_id":"0x...",
  "participant_id":0,
  "block_number":17,
  "payload":{},
  "event":"AnchorCreated",
  "data":{},
  "timestamp":1765144656
}
```

`chain-sdk::EventData` can deserialize the frame; specification consumers can use
`event`/`data`/`timestamp`. Delivery is best-effort and has no replay in v0.1.

## 3. API

### 3.1 Anchors

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| GET | `/anchors/{id}` | Public | — | `AnchorRecord`; 404 |
| GET | `/anchors?anchor_type=&type=&submitter_id=&issuer_did=` | Public | — | `Vec<AnchorRecord>` |
| POST | `/anchors` | Issuer/ChainOwner | `{anchor_type, payload_hash, valid_until, issuer_did?}` | `{anchor_id}` 201 |
| POST | `/anchors/{id}/revoke` | Submitter or ChainOwner | `{}` | 200 |
| POST | `/anchors/{id}/renew` | Submitter or ChainOwner | `{valid_until}` / `{new_valid_until}` | 200 |

- `create_anchor`: `submitter_id = signer`, `issuer_did = signer.controller_did`,
  `delegated_by_did = null`. A different body `issuer_did` returns 403; an unregistered
  type returns 409 `ANCHOR_TYPE_NOT_REGISTERED`.
- `renew`: revoked anchor → 409 `ANCHOR_REVOKED`; permanent anchor → 409
  `ANCHOR_PERMANENT`; `new_valid_until == 0` → 400.

### 3.2 Participants

| Method | Path | Permission | Request |
|---|---|---|---|
| GET | `/participants/{id}` | Public | — |
| GET | `/participants/by-did/{did}` | Public | — |
| GET | `/participants/by-operator/{operator}` | Public | — |
| GET | `/participants` | Public | — |
| GET | `/participants/next-id` | Public | — |
| POST | `/participants` | root | `{controller_did, operator, chain_role, business_types, authorized_domains, did_signature}` |
| POST | `/participants/{id}/deactivate` | root | `{}` |
| POST | `/participants/{id}/domains` | self or root | `{domains}` |
| POST | `/participants/{id}/controller-did` | self or root | `{controller_did}` / `{new_controller_did}` + optional proof |
| POST | `/participants/{id}/operator` | root | `{new_operator, new_operator_signature}` |
| POST | `/participants/{id}/force-controller-did` | root | `{new_controller_did, new_did_signature}` |

Misses return 404. Registration checks run in this order:

```text
1. Verify the request signature and root (operator == root_controller and ChainOwner).
2. Decode did_signature hex into GovernanceProof; participant_id == next_participant_id.
3. Verify ParticipantRegistration-v1 with the did:key.
4. Check controller_did / operator are not already bound.
5. Write ParticipantRecord + both indexes + next id + audit in one transaction.
```

Genesis participants do not require `did_signature`.

### 3.3 Types

| Method | Path | Permission | Request |
|---|---|---|---|
| POST | `/anchor-types` | root | `{anchor_type}` |
| POST | `/business-types` | root | `{business_type}` |

Registering an already-known type is idempotent and returns 200.

### 3.4 DIDs

| Method | Path | Permission | Request |
|---|---|---|---|
| GET | `/dids/{did}` | Public | — → `DidRecord` superset including `method` |
| POST | `/dids` | owner or root | `{did, doc_hash}` |
| POST | `/dids/{did}/update` | owner or root | `{doc_hash}` / `{new_hash}` |
| POST | `/dids/{did}/delete` | owner or root | — |

Example response:

```json
{"did":"did:web:mail.example.com:issuer","method":"web","doc_hash":"blake2b:...","owner":"...","block_number":42}
```

`chain-sdk` ignores `method`; `did-sdk` requires it.

### 3.5 Delegated Anchors

| Method | Path | Permission | Request |
|---|---|---|---|
| POST | `/delegated-anchors` | root | `{issuer_did, subject_did, vc_type, vc_hash, authorization_signature, valid_until}` |

Server behavior:

1. Verify the request signature and root.
2. Decode `authorization_signature` (hex) with
   `did_sdk::DelegationAuthorization::from_bytes`.
3. Independently verify with the `signer_did` did:key.
4. Validate signer, `vc_hash`, delegate DID/operator and timestamp.
5. Compute the D4 `payload_hash`.
6. Write `AnchorRecord`: `IssuedVc`, `submitter_id = root`, `issuer_did = A_did`,
   `delegated_by_did = root_did`.
7. Return `anchor_id`.

### 3.6 Administration

| Method | Path | Description |
|---|---|---|
| GET | `/health` | `{healthy, block_number, detail?, version, next_participant_id, audit_head, state_hash}` |
| WS | `/events` | Event stream |
| GET | `/audit-log?from=&to=&limit=&after_id=` | Public audit query |
| GET | `/audit-log/head` | Hash-chain head |
| POST | `/snapshot` | Export a snapshot (admin) |
| POST | `/restore` | Restore a snapshot (admin) |
| GET | `/metrics` | Prometheus text |
| GET | `/genesis` | Chain-genesis format export |

Admin endpoints use `Authorization: Bearer $CENTRALIZED_ADMIN_TOKEN`; if the token is not
configured they return 503.

## 4. Permission Matrix

| Operation | Requirement |
|---|---|
| Reads | Public |
| Anchor writes | Active; Issuer/ChainOwner |
| revoke/renew | Submitter or ChainOwner |
| domains/controller-did | Self or root |
| register/deactivate/operator/force-DID | root |
| anchor-types/business-types | root |
| delegated-anchors | root |
| snapshot/restore | Admin token |

`root_controller` must be an active `ChainOwner` participant at startup; otherwise the
service fails to start. `business_types` is not consulted.

## 5. State and Audit

- State: `participants`, `anchors`, `account_participant`, `did_participant`, `dids`,
  `anchor_types`, `business_types`, `next_participant_id`, `next_anchor_seq`.
- Storage: SQLite (WAL). v0.1 stores one canonical state document plus `audit` and `meta`
  tables; each write updates them in one transaction. Normalized tables are v0.2 work.
- `anchor_id = "0x" + 64 hex` (monotonic sequence).
- Audit entry:
  `{id,timestamp,operation,operator,operator_did,params,result,state_hash_before,
  state_hash_after,prev_hash,hash}`.
- `hash = sha256(canonical_json(entry without hash))`. The chain is verified when a
  snapshot is restored; a full startup re-verification is v0.2 work.
- Snapshot: `{version, exported_at, state, state_hash, audit_head, audit}`.
  Restore verifies `state_hash`, the audit chain (when included), indexes and ids, then
  replaces state in one transaction and appends a `restore` audit entry.
- Genesis export:
  `{participants, account_participant, did_participant, next_participant_id, anchors,
  anchor_types}` via `GET /genesis`.

## 6. Acceptance

| ID | Status | Notes |
|---|---|---|
| C1 Anchor API | ✅ | Read/write/revoke/renew |
| C2 Participant API | ✅ | Complete |
| C3 DID API | ✅ | Superset `method` |
| C4 Delegated anchors | ✅ | Root only; three fields |
| C5 Error codes | ✅ | Structured error body |
| C6 Events | ✅ | Superset frames; WebSocket e2e |
| C7 Permissions | ✅ | See §4 |
| C8 Bidirectional indexes | ✅ | Registration/rotation/restore |
| C9 `business_types` | ✅ | Not used for authorization |
| C10 Genesis | ✅ | `participant_id=0` ChainOwner |
| C11 Audit | ✅ | Hash chain + restore verification |
| C12 Snapshot | ✅ | Includes indexes + `state_hash` |
| C13 Restore | ✅ | Verifies state/audit + appends restore entry |
| C14 Single endpoint | ✅ | SDKs use one endpoint |
| C15 Consistency | ✅ | Mock/service e2e; cross-backend semantics |
| C16 HA | ⏭️ v1.1 | PostgreSQL/multi-instance deferred |
| C17 Chain migration | ✅ | `GET /genesis` format; chain not started |
