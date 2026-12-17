# Centralized Chain Service Interface Contract (v0.1 current; M3 target v0.2 in §7)

| Item | Value |
|---|---|
| Package | `centralized-chain-service` v0.3.0; binary `centralized-state-service` |
| Status | v0.1 historical baseline (M1/M2 not production); M3 target v0.2.0 draft in §7; M3 Self Identity supplement in §8 (2026-12-17) |
| Design inputs | DID+VC trust-chain architecture, centralized simulation-chain specification |
| Compatibility | M1/M2 not production; M3 target uses `chain-sdk` v0.3.0 / did-sdk 0.4.0; no old-state compatibility |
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

---

## 7. M3 Target (v0.2.0 — implemented in working tree)

The service remains the **centralized** backend in M3; real chain/HA/decentralized governance is M4.
Target dependency line: `chain-sdk` v0.2.0 / `did-sdk` 0.3.0 / `keyvault-core` 0.3.0.

Planned changes:

1. **Nesting/dependencies**: consume `did-sdk`/`keyvault-core` types through `chain-sdk` re-exports;
   remove direct dependencies from the service (current service directly depends on
   `keyvault-core`; chain-owner-sdk directly depends on did-sdk/keyvault). See ChainOwnerSdk §10
   O-G1.
2. **Anchor payload**: accept/return optional `public_payload` on anchors; support
   `KeyEncryption` as a registered first-class chain-sdk type.
3. **Read proof (G8, decision = A)**: return an `AttestedAnchor` (nonce-bound). Add a dedicated
   Ed25519 service attestation key and a read endpoint for `anchor_json` + proof; the gateway
   forwards the SDK nonce; unsigned GET remains internal/admin. See ChainOwnerSdk §10 O-G3.
   `[attestation]` supports `key_vault_path` plus password env/file; when set, the service
   loads/generates an Ed25519 participant key and signs through `KeyVault::sign_checked`.
   Seed fields remain for local/test configuration.
4. **Domain scope (G9, decision = A)**: accept typed `AnchorSubject` for EmailBinding/KeyEncryption
   (email) and DomainControl (domain); persist it; reject outside issuer `authorized_domains`
   with `DOMAIN_NOT_AUTHORIZED`. See ChainOwnerSdk §10 O-G4.
5. **Onboarding**: participant/anchor-type bootstrap scripts and test genesis; current service
   has config examples but no onboarding automation.
6. **Version**: v0.2.0, still single-instance SQLite; HA remains deferred.

M1/M2 have no production users; v0.2.0 is a fresh M3 schema/service. No M1/M2 anchor import/alias,
legacy ID compatibility or v0.1 API freeze is required. M3 target endpoints/types are added to the
API table when implemented.

### 7.1 Target endpoints (v0.2.0 draft)

| Method | Path | Permission | Request/response |
|---|---|---|---|
| GET | `/anchors/{id}/attested?nonce=<base64url>` | Public | → `AttestedAnchor {anchor_json, proof}`; nonce mandatory for SDK-safe reads |
| POST | `/anchors` | Issuer/ChainOwner | `{anchor_type, payload_hash, valid_until, public_payload?, subject?}` (subject = `{"kind":"Email","value":"..."}` / `{"kind":"Domain","value":"..."}`) |

## 8. M3 Self Identity supplement (normative)

This supplement is part of the M3 target v0.2.0. It freezes the service-registry API and the
did:key/service_id integration required by the Self Identity M3 supplement. It does not add HA.

### 8.1 Service registry model

The service is the authoritative service registry (D7); chain-owner-sdk wraps it and
chain-sdk reads/verifies through its registry adapter.

- Authority: root/governance approves platform authorities by SS58 chain account (D3).
- Platform authority: may register/revoke service identities and bindings within an approved
  `service_kind`/`scope_id`.
- ServiceID: existing system_id/platform_id/service_id mapping (D13).
- Binding credential: the single `SelfIdentityBinding-v1` format defined in
  ChainSdk §15.4; no second credential format.
- ServiceDID and IssuerDID are distinct roles/keys; an IssuerDID cannot be used as a
  ServiceDID and vice versa.
- Registry writes and revocations are audited; history is retained for old anchors.

### 8.2 Target endpoints

| Method | Path | Permission | Request / response |
|---|---|---|---|
| POST | `/service-authorities` | root | `{operator, service_kind, scope_id, authority_signature}` → `ServiceAuthorityRecord` |
| GET | `/service-authorities/{operator}` | public/SDK | → `ServiceAuthorityRecord` |
| POST | `/services` | root or platform authority | `{service_id, service_kind}` → `ServiceRegistryRecord` |
| GET | `/services/{service_id}` | public/SDK | → `ServiceIdentity` (active + historical bindings as applicable) |
| POST | `/services/{service_id}/dids` | root or platform authority | `{did, role, credential}` → new binding |
| POST | `/services/{service_id}/dids/{did}/revoke` | root or platform authority | `{}` → binding state revoked |
| POST | `/services/{service_id}/revoke` | root | `{}` → service state revoked |
| GET | `/services/{service_id}/history` | public/SDK | → ordered service/binding history |

`authority_signature` and `credential` are lowercase-hex SS58 signatures; `credential` is the
JSON form of `SelfIdentityBinding-v1` (chain-sdk §15.4). The service validates authority,
service, role, scope, epoch, validity and revocation before writing. Unauthorized scope returns
403; unregistered authority/service returns 404/403 per the existing error model; conflicts
return 409.

### 8.3 Anchor integration

- `POST /anchors` accepts optional `service_id`; it is required for AIMail M3
  `EmailBinding`/`KeyEncryption`/`DomainControl` anchors.
- `GET /anchors` and anchor JSON responses include `service_id`.
- `service_id` is validated against the issuer/authority service registry; unregistered or
  revoked service bindings are rejected.
- `service_id` is metadata in the anchor JSON and is covered by G8 attestation; it does not
  change payload preimage/hash semantics in this version (D11).
- `AnchorRecord` and `AnchorCreateOptions` in chain-sdk §15.5 are the canonical SDK view.

### 8.4 Participant and G8 rules

- Participant `controller_did` may be `did:web` or `did:key`; AIMail service participants use
  did:key/IssuerDID. There is no AIMail old did:web compatibility path (D10); generic
  non-AIMail did:web participant support may remain.
- G8 attestation signer is an independent did:key in the `Attestation` namespace, separate from
  root/chain-account/IssuerDID/ServiceDID/participant controller DID (D6).
- G8 attestation uses the existing AttestedAnchor endpoint/proof; its trust root is the
  dedicated signer DID and must be pinned/rotated explicitly.

### 8.5 Scope

HA/multiple active ServiceDID execution and client-service binding migration are **not
implemented** in this supplement (D8/D16). The data structures/interfaces are frozen in
chain-sdk §15.7 only.

### 8.6 Acceptance

- root/platform-authority permission and SS58 credential tests for service registry endpoints;
- service registry register/revoke/history/audit tests;
- `AnchorRecord.service_id` create/read/G8 tests;
- did:key participant tests with no AIMail did:web compatibility;
- independent G8 did:key/trust-root tests;
- no HA/client-binding execution endpoints delivered.
