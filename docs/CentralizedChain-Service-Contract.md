# Centralized Chain Service Contract (v0.5.1)

| Item | Value |
|---|---|
| Package | `centralized-chain-service` v0.5.1; binary `centralized-state-service` |
| Position | Single-process HTTP/WS chain service; applies `chain-owner-sdk` governance rules in-process |
| Dependencies | `chain-sdk` v0.5.1; `chain-owner-sdk` v0.5.1; `did-sdk` v0.6.0 through `chain-sdk` re-exports |
| Listener | One HTTP/WS endpoint, default `127.0.0.1:8080` |
| Storage | Single-instance SQLite (WAL) with an in-process state mirror |
| Trust model | [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.md) is authoritative for the cross-contract concepts of Principal, Key, Role, Credential, Anchor, VC and Proof. This contract remains authoritative for the centralized service interface. |

**Trust-model position.** The service is the chain-owner authority/proof source: it stores
authority state (participants, services, anchor records, types, DIDs), signs G8 Proofs and
enforces governance Roles. A `root_controller` is an operator key of an active ChainOwner
Participant; root is that Participant's Role. The G8 signer is an attestation key of this
service, not a Participant. Anchor records are Anchor Credentials; G8 attestations are Proofs;
the service does not store VC bodies.

## 1. Position and Boundaries

The centralized chain service is one HTTP/WS process that implements the chain
service for `chain-sdk` Centralized clients and other wire clients. It:

- owns HTTP and WebSocket routing, request authentication, permissions, persistence,
  audit, event delivery, snapshots/restores, the admin surface, metrics and process
  shape;
- embeds `chain-owner-sdk` governance and proof rules in-process; it does not call
  governance over HTTP loopback;
- owns the anchor-attestation (G8) signer, the attested-anchor response and trust-root
  handling;
- stores cumulative state in a single-instance SQLite database; see §8.

It does not implement `chain-sdk` APIs as a library. `chain-sdk` owns client-facing SDK
behavior; this service exposes the wire routes consumed by its Centralized client and
by other clients.

Layer ownership:

- `chain-owner-sdk` owns governance rules, proof validation and signing-input rules.
- The service owns transport, request-signature authentication, root/platform
  permissions, persistence, audit, events, snapshots and process shape.
- `chain-sdk` owns client-facing SDK behavior and its client wire compatibility.

chain-owner v0.5.1 pins chain-sdk v0.5.1 / did-sdk v0.6.0. The service's wire routes,
anchor/participant/service record formats, attestation payloads, snapshot format and
governance behavior are unchanged by the 0.5.x dependency updates. The chain-sdk
stable-ServiceID change applies to local ServiceDID/IssuerDID self-identity lifecycle
APIs, which this service does not manage.

Service state is in one running process. Multi-instance operation, leader election
and HA are not implemented. The service signs anchor, participant and service-registry
records (§7) and implements create-anchor idempotency (§4.1).

## 2. Identity, Startup and Configuration

The binary loads configuration from `--config <path>`, or from `CENTRALIZED_CONFIG`, or
`./centralized-chain.toml`. Relevant sections:

| Section | Used fields |
|---|---|
| `[service]` | `listen`, `profile`, `root_controller`, `admin_token_env`, `max_body_bytes` (enforced by the router) |
| `[storage]` | `backend` (must be `sqlite`), `url`, `busy_timeout_ms` |
| `[genesis]` | `root_controller`, `mode`, `participants`, `anchor_types` |
| `[policy]` | `allow_all_issuers`, `allowed_vc_types` |
| `[audit]` | `enabled` and `hash_chain` must be `true`; `log_failures`, `max_query_limit` |
| `[events]` | `buffer` |
| `[snapshot]` | `include_audit` |
| `[attestation]` | signer configuration (`seed_hex`, `seed_env`, `key_vault_path`, `key_id`, password fields) (§7) |

The root **authority** is the role of the active `ChainOwner` participant whose operator equals
`[service].root_controller`. It must be present as an active `ChainOwner` in the
genesis configuration and in the effective state; startup fails otherwise. Root is not a
separate Principal type, and the operator is a key used by that Participant.
`[genesis].root_controller` must equal `[service].root_controller`.

`[service].profile` is `development` (default) or `production`. The example
configuration is development-only (it uses the public Substrate `//Alice` operator).
The production profile:

- rejects the known Substrate dev-account roots (`//Alice` through `//Ferdie`);
- requires a configured attestation signer (seed or FileKeystore);
- for FileKeystore, requires an explicit `attestation.key_id` in the
  `attestation/` namespace and rejects both automatic key selection/generation and
  automatic password generation.

For file-backed SQLite, startup also takes an exclusive lock on `<database>.lock`
and fails if another service instance holds it; in-memory databases skip this lock.

On startup the service verifies the persisted audit chain/head, recomputes the stored
state hash, checks the state/audit hash linkage and validates root/index/sequence
invariants before serving. If no state exists it initializes state from
`[genesis].participants` and `[genesis].anchor_types` unless `genesis.mode = "never"`
(which then fails). `genesis.mode = "always"` reinitializes state from genesis and, when
replacing persisted state, appends a `genesis_reset` audit entry; `if-empty` initializes
only missing state. The genesis participant operator/DID indexes are built with the
participants.

The state hash includes `anchor_idempotency` and the root-signed
`ServiceAuthorityRecord.platform_authority_delegation` credential. There is no old
state-hash migration in this pre-release: a state document whose stored shape/hash
predates these fields fails startup fail-closed until it is reset/migrated explicitly.

The admin token is read from the environment variable named by
`[service].admin_token_env` (default `CENTRALIZED_ADMIN_TOKEN`). If it is unset or
empty, admin snapshot/restore calls return 503. A missing or wrong `Authorization:
Bearer <token>` on those routes returns 401.

`[policy]` controls which VC types delegated anchors may carry; if
`allow_all_issuers` is true any VC type is allowed, otherwise only
`allowed_vc_types`. The service does not check a delegated issuer against an issuer
allowlist.

## 3. Wire Protocol

### 3.1 Write-request signature (v2)

Every authenticated write route is authenticated by an sr25519 signature made with
the participant's chain-account key. The signed preimage is:

```text
ChainOwnerRequest-v2
{method}
{path_and_query}
{op}
{timestamp}
{nonce}
{canonical_json(body)}
```

There is no trailing newline after the canonical body. `method` is uppercase
`POST` for the current write routes, `path_and_query` is the exact request target,
`timestamp` is Unix seconds, and `nonce` is a 32-lowercase-hex-character 128-bit
value generated by the client.

Headers:

```text
x-chain-version:   2
x-chain-timestamp: <Unix seconds>
x-chain-nonce:     <32 ASCII hex characters>
x-chain-signer:    chain-account/<SS58>
x-chain-signature: lowercase hex(sr25519 signature)
x-chain-op:        <operation name>
```

Verification:

1. Parse the body as JSON (malformed 400), canonicalize the full body, require all
   headers, require `x-chain-version == 2`, require `x-chain-op` to equal the
   handler operation, and parse the timestamp.
2. Reject timestamps outside ±300 seconds with 401 `REQUEST_EXPIRED`; reject malformed
   nonces with 401 `INVALID_REQUEST_NONCE`.
3. Verify the signature over the actual request method/path/query, operation, timestamp,
   nonce and canonical body. A signature made for another target fails because the
   server reconstructs the preimage with the target it actually received.
4. Consume `(x-chain-signer, x-chain-nonce)` in SQLite with an expiry greater than the
   acceptance window; a duplicate returns 409 `REQUEST_REPLAY`. The nonce is consumed
   only after successful signature verification and before participant lookup.
5. Resolve the operator through `account_participant`; the participant must be active
   (inactive is 409 `PARTICIPANT_INACTIVE`).

There is no body `signature` fallback and v1 requests are not accepted. Missing
headers, an operation mismatch, an invalid SS58/signature or an unregistered signer is
401 `UNAUTHORIZED`; an unsupported version is 401
`REQUEST_AUTH_VERSION_UNSUPPORTED`. Reads do not require these headers.

Operation names are the names used by the clients: anchor operations
`create_anchor`, `revoke_anchor`, `renew_anchor`; participant operations
`register_participant`, `deactivate_participant`, `update_authorized_domains`,
`update_controller_did`, `update_operator`, `force_update_controller_did`; type
operations `register_anchor_type`, `register_business_type`; delegated anchoring
`submit_delegated_anchor`; DID operations `create_did`, `update_did`, `delete_did`;
service-registry operations `approve_platform_authority`, `register_service`,
`register_service_did`, `revoke_service_did`, `revoke_service`. Snapshot and restore
use the admin token, not this signature protocol.

### 3.2 Errors

Error bodies contain:

```json
{"code":"ANCHOR_PERMANENT","message":"...","details":null}
```

`details` is null or a structured object. The service does not emit a `request_id`
field. Authentication/authorization failures keep the stable top-level
`UNAUTHORIZED` code and add structured details (`header`, `expected_op`, `reason`,
`required_role`, `auth`, etc.) so clients can distinguish causes without a new
top-level code. Status/code handling:

| Status | Code or condition |
|---|---|
| 400 | `INVALID_ARGUMENT`: malformed JSON/query/argument or missing required input |
| 401 | `UNAUTHORIZED`: missing/invalid request signature or headers; `REQUEST_EXPIRED`, `INVALID_REQUEST_NONCE`, `REQUEST_AUTH_VERSION_UNSUPPORTED` |
| 403 | `UNAUTHORIZED`: authenticated signer lacks the required role or root permission; `DOMAIN_NOT_AUTHORIZED` for scoped anchor domains |
| 404 | Resource-specific code: `ANCHOR_NOT_FOUND`, `PARTICIPANT_NOT_FOUND`, `DID_NOT_FOUND`, `SERVICE_NOT_FOUND`, `SERVICE_AUTHORITY_NOT_FOUND`, `SERVICE_BINDING_NOT_FOUND` |
| 409 | State conflict: for example `ANCHOR_REVOKED`, `ANCHOR_PERMANENT`, `ANCHOR_TYPE_NOT_REGISTERED`, `DID_ALREADY_BOUND`, `DID_ALREADY_EXISTS`, `PARTICIPANT_ID_MISMATCH`, `PARTICIPANT_INACTIVE`, `REQUEST_REPLAY`, `SERVICE_ALREADY_EXISTS`, `SERVICE_NOT_ACTIVE`, `SNAPSHOT_HEAD_REGRESSION`, `BINDING_ID_REPLAY` |
| 422 | Proof or credential validation: `INVALID_DID_SIGNATURE`, `INVALID_OPERATOR_SIGNATURE`, `INVALID_DELEGATION_SIGNATURE`, `INVALID_AUTHORITY_DELEGATION`, `INVALID_SNAPSHOT_SIGNATURE`, `PROOF_EXPIRED`, `PROOF_REPLAY`, `INVALID_PROOF`, `INVALID_SERVICE_BINDING` |
| 500 | `INTERNAL` or `CONFIG` |
| 503 | `UNAVAILABLE` (admin token not configured), `ATTESTATION_UNAVAILABLE` (no attestation signer), or `DID_WEB_RESOLUTION_FAILED` (did:web resolution failed during proof binding) |

### 3.3 Events

`GET /events` is a WebSocket upgrade. Delivery is best-effort broadcast with no
replay or persistence. Each frame is a JSON object that is a superset of
`chain-sdk::EventData`:

```json
{
  "event_name": "AnchorCreated",
  "anchor_id": "0x...",
  "participant_id": 0,
  "block_number": 0,
  "payload": {},
  "event": "AnchorCreated",
  "data": {},
  "timestamp": 1765144656
}
```

`event_name` and `event` are the event name, `payload` and `data` are the payload,
and `timestamp` is the delivery time. Emitted names include `AnchorCreated`,
`AnchorRevoked`, `AnchorRenewed`, `ParticipantRegistered`, `ParticipantDeactivated`,
`ParticipantUpdated`, `ControllerDidUpdated`, `OperatorUpdated`,
`AnchorTypeRegistered`, `BusinessTypeRegistered`, `DidUpdated`, `DidDeleted`,
`ServiceAuthorityApproved`, `ServiceRegistered`, `ServiceDidRegistered`,
`ServiceDidRevoked` and `ServiceRevoked`. Events are emitted after successful writes;
reads, failed writes, snapshots/restores and DID creation do not emit events.

## 4. API

`root` means an authenticated active participant whose chain role is `ChainOwner` and
whose operator equals `[service].root_controller`. `ChainOwner` means any active
participant with the `ChainOwner` role. `self` means the actor's participant id equals
the target participant id. `DID self` means the actor's controller DID equals the
target DID. Reads are public unless noted.

### 4.1 Anchors

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| GET | `/anchors` | Public | Query: `subject` (required); optional `anchor_type` or `type`, `submitter_id`, `issuer_did` | JSON array of live, subject-scoped anchor views |
| GET | `/anchors/{anchor_id}` | Public | — | `AnchorRecord`; 404 |
| POST | `/anchors` | Issuer or ChainOwner | `{anchor_type, payload_hash, valid_until, issuer_did?, subject?, public_payload?, service_id?, idempotency_key?}`; `service_id` required for scoped types | 201 `{anchor_id}`; 200 on idempotent replay |
| GET | `/anchors/{anchor_id}/attested?nonce=<...>` | Public | — | `AttestedAnchor`; 400 without nonce; 503 without signer |
| POST | `/anchors/{anchor_id}/revoke` | Issuer/ChainOwner who is submitter or any ChainOwner | `{}` | 200 |
| POST | `/anchors/{anchor_id}/renew` | Issuer/ChainOwner who is submitter or any ChainOwner | `{valid_until}` or `{new_valid_until}` | 200 |

`GET /anchors` requires the `subject` filter. `anchor_type` (or its alias `type`)
matches the anchor type string, `submitter_id` is a participant id, and `issuer_did`
is an exact DID string. The subject match is case-insensitive for Email and Domain
subjects. The result excludes revoked anchors and anchors whose `valid_until` is
non-zero and not in the future. Each view contains `anchor_id`, `anchor_type`,
`issuer_did`, `payload_hash`, `revoked`, `created_at`, `valid_until`, `subject` and
`public_payload`; it does not contain `submitter_id`, `delegated_by_did` or
`service_id`.

`POST /anchors` requires a registered anchor type (409 `ANCHOR_TYPE_NOT_REGISTERED`
otherwise) and a non-empty `payload_hash`. If the body supplies `issuer_did`, it must
equal the signer's controller DID (403 otherwise). The anchor's submitter is the
signer and its issuer/submitter DID is the signer's controller DID. `valid_until = 0`
means permanent; creation does not check that a non-zero `valid_until` is in the
future. Validation of `subject`, `public_payload` and `service_id` is described in §6.

For `EmailBinding` and `KeyEncryption` anchors, the service enforces address ownership
across services. All live anchors (not revoked and not expired) for the same
case-insensitive, trimmed Email subject must carry the same `service_id`. Creation and
renewal run this check inside the state commit lock; a different `service_id` returns
409 `ADDRESS_ISSUER_CONFLICT` without writing an anchor, advancing the anchor sequence,
or appending audit state. Multiple live anchors under the same `service_id` (including
issuer rotation within that service) are allowed. Revoked and expired anchors do not
block a new owner, but an expired anchor cannot be renewed after another service has
taken ownership. The error `details` contain `anchor_type`, the normalized Email
`subject`, `existing_anchor_id`, `existing_service_id` and `requested_service_id`.
Domain-level ownership (`DomainControl`) is not part of this rule.

Create-anchor idempotency:

- `idempotency_key` is optional for compatibility and, when present, must be 1..=128
  printable ASCII characters; otherwise 400 `INVALID_IDEMPOTENCY_KEY`. Agents such as
  chain-sdk send a stable 64-hex key.
- The scope is `(participant_id, idempotency_key)`. The fingerprint covers the effective
  `issuer_did`, `anchor_type`, `payload_hash`, `valid_until`, `subject`,
  `public_payload` and `service_id`.
- The first valid request creates one anchor, increments `next_anchor_seq`, appends an
  `AnchorCreated` event/audit entry and returns 201 `{anchor_id}`. A repeat with the
  same key and fingerprint returns 200 `{anchor_id}` with no new anchor, sequence
  increment, event or audit entry. A repeat with a different fingerprint returns 409
  `IDEMPOTENCY_KEY_CONFLICT`. A revoked original anchor still returns its original id.
- Authentication, role checks and the request signature run before the idempotency
  lookup. Failed requests do not consume a key.
- The mapping is persisted in state, is part of the state hash and is preserved by
  restart and snapshot/restore. It has no cleanup because anchors are not deleted.

`revoke` fails with 404 for an unknown anchor and 409 `ANCHOR_REVOKED` if already
revoked. `renew` fails with 404 for unknown, 409 `ANCHOR_REVOKED` if revoked, 409
`ANCHOR_PERMANENT` if `valid_until` is 0, and 400 if the supplied new value is 0. Both
require the signer's role to be Issuer or ChainOwner before the submitter/ChainOwner
check. For address fact anchors, `renew` also enforces the same service-ownership
check as creation.

### 4.2 Participants

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| GET | `/participants` | Public | — | `Vec<ParticipantRecord>` |
| GET | `/participants/{participant_id}` | Public | — | `ParticipantRecord`; 404 |
| GET | `/participants/by-did/{did}` | Public | — | `ParticipantRecord`; 404 |
| GET | `/participants/by-operator/{operator}` | Public | — | `ParticipantRecord`; 404 |
| GET | `/participants/{participant_id}/attested?nonce=<nonce>` | Public | — | `{participant_json, proof}`; 404/503 |
| GET | `/participants/by-did/{did}/attested?nonce=<nonce>` | Public | — | `{participant_json, proof}`; 404/503 |
| GET | `/participants/next-id` | Public | — | `{participant_id}` |
| POST | `/participants` | root | `{controller_did, operator, chain_role, business_types, authorized_domains, did_signature}` | 201 `{participant_id}` |
| POST | `/participants/{participant_id}/deactivate` | root | `{}` | 200 |
| POST | `/participants/{participant_id}/domains` | root | `{domains}` | 200; 403 for non-root |
| POST | `/participants/{participant_id}/controller-did` | self or root | `{controller_did?}`/`{new_controller_did?}`, required `new_did_signature` | 200 |
| POST | `/participants/{participant_id}/operator` | root | `{new_operator, new_operator_signature}` | 200; 409 for the configured root participant |
| POST | `/participants/{participant_id}/force-controller-did` | root | `{new_controller_did, new_did_signature}` | 200 |

`did_signature`, `new_operator_signature` and `new_did_signature` are lowercase hex
proof bytes. Participant registration runs these checks:

1. Authenticate the request and require root.
2. Decode `did_signature` as a `GovernanceProof` and verify it against the expected
   next participant id and the registration fields, including the participant DID
   signature and proof timestamp.
   For a `did:web` controller, resolve the controller document through the service's
   hardened `did:web` resolver and require the proof signer to be the did:key form
   of an authorized `authentication` verification method. Resolution failures are
   503 `DID_WEB_RESOLUTION_FAILED`; a mismatched document/signer or a document with
   no usable authenticated Ed25519 method is 422 `INVALID_DID_SIGNATURE`.
3. In the write transaction, require the participant id still to equal the next id,
   and that the controller DID and operator are not already bound.
4. Write the participant record, both indexes and the incremented next id, and append
   the audit entry.

`by-did` and `by-operator` require the corresponding index. Deactivation of the root
signer returns 400. Every controller-DID update requires a `new_did_signature`
governance proof, including self updates. Its `new_controller_did` must match, and a
did:web target is resolved and checked for controller key binding in the same way as
registration. Controller-DID and operator updates reject an already
bound value (409 `DID_ALREADY_BOUND`/`OPERATOR_ALREADY_BOUND`) and inactive
participants (409 `PARTICIPANT_INACTIVE`). Domain updates replace the stored
`authorized_domains` list; only the root `ChainOwner` may change them. The operator and controller-DID proofs use the
`GovernanceProof` checks owned by `chain-owner-sdk`.

A successful state change consumes the exact governance proof bytes in the same
SQLite transaction as state and audit: the service stores a hash in
`consumed_governance_proofs`. Reusing that proof returns 422 `PROOF_REPLAY` and does
not mutate state. Failed authorization/policy checks do not consume the proof.
Consumed identities are retained for at least 600 seconds (longer than the ±300 s
proof time window), survive restart, and are not cleared by snapshot restore. The
table is outside `state_hash` and snapshots.

The attested participant reads return the current participant record in the form
described in §7. A root operator rotation for the participant whose operator equals
`[service].root_controller` is rejected with 409
`ROOT_OPERATOR_ROTATION_FORBIDDEN`; changing the configured root requires an
out-of-band config/identity change. Controller changes require the new-controller
proof, and governance proof replay is consumed persistently. Remaining deployment and
lifecycle limits are listed in §10.

### 4.3 Types

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| POST | `/anchor-types` | root | `{anchor_type}` | 200 |
| POST | `/business-types` | root | `{business_type}` | 200 |

Both operations insert into their registered-type sets; repeating a registration does
not change the set. Types are chain-sdk `AnchorType`/`BusinessType` values.
`business_types` is stored but is never consulted for authorization. There is no
public read route for either type set.

### 4.4 DIDs

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| GET | `/dids/{did}` | Public | — | DID record with `method`; 404 |
| POST | `/dids` | DID self or root | `{did, doc_hash?, owner?}` | 200 |
| POST | `/dids/{did}/update` | DID self or root | `{doc_hash?}` or `{new_hash?}` | 200; 404 |
| POST | `/dids/{did}/delete` | DID self or root | `{}` | 200; 404 |

The GET response is `{did, method, doc_hash, owner, block_number}`, where `method` is
derived from the DID prefix (`key` for `did:key:`, `peer` for `did:peer:`, otherwise
`web`). The DID-write permission compares the signer's controller DID with the target
DID: a write for a different DID requires root. For creation, `owner` defaults to the
signer's controller DID. Creating an existing DID returns 409 `DID_ALREADY_EXISTS`.
The stored `owner` field is not consulted for this permission check. Update requires
`doc_hash` or `new_hash`. Deletion removes the stored DID record.

### 4.5 Delegated Anchors

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| POST | `/delegated-anchors` | root | `{issuer_did, subject_did, vc_type, vc_hash, authorization_signature, valid_until}` | 201 `{anchor_id}` |

`authorization_signature` is the lowercase hex of
`DelegationAuthorization::to_bytes()`. The service decodes it and independently
verifies it with the signer's DID, requiring the signer DID to equal `issuer_did`,
`vc_hash` to match, the delegate DID/operator to equal the root actor's DID/operator,
and the timestamp to be within the ±300-second window. It then validates the anchor
fields and policy, requires the `IssuedVc` anchor type to be registered, and writes
the anchor with `submitter_id` = root, `issuer_did` = the delegated issuer (a
`did:key`), `delegated_by_did` = the root signer's controller DID, and the
delegated-anchor payload hash. The payload hash is:

```text
input = IssuedVc-v1(issuer_did, subject_did, vc_type, vc_hash)
payload_hash = "blake2b:" + hex(BLAKE2b-256(input))
```

The delegated issuer must be a `did:key`, the subject and VC type must be non-empty,
`vc_hash` must be `blake2b:<64 hex>`, and the VC type must be allowed by `[policy]`.
A disallowed VC type is 403. The decoded delegation authorization is consumed like
the governance proofs above; replay returns 422 `PROOF_REPLAY`.

### 4.6 Service Registry

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| POST | `/service-authorities` | root | `{operator, service_kind, scope_id, authority_signature}` | 201 `ServiceAuthorityRecord` |
| GET | `/service-authorities/{operator}` | Public | — | `ServiceAuthorityRecord`; 404 |
| POST | `/services` | root, or approved platform authority for that kind/service | `{service_id, service_kind}` | 201 `ServiceRegistryRecord`; 409 if it exists |
| GET | `/services/{service_id}` | Public | — | chain-sdk `ServiceIdentity`; 404 |
| GET | `/services/{service_id}/attested?nonce=<nonce>` | Public | — | `{service_json, proof}`; 404/503 |
| POST | `/services/{service_id}/dids` | root, or approved platform authority for that service | `{did, role, credential}` | 201 `{"registered":true}` |
| POST | `/services/{service_id}/dids/{did}/revoke` | root, or approved platform authority for that service | `{}` | 200 |
| POST | `/services/{service_id}/revoke` | root | `{}` | 200 |
| GET | `/services/{service_id}/history` | Public | — | `Vec<ServiceDidBinding>` (empty if no history) |

`credential` is the JSON form of the chain-sdk `SelfIdentityBinding`; the service
verifies its signature and validity window. Service-registry semantics are in §9.

### 4.7 Administration and Observability

| Method | Path | Permission | Response |
|---|---|---|---|
| GET | `/health` | Public | `{healthy, mode, detail, block_number, version, next_participant_id, audit_head, state_hash, attestation_signer}` |
| GET | `/events` | Public | WebSocket event stream (§3.3) |
| GET | `/audit-log?from=&to=&limit=&after_id=` | Public | `{entries, head, next_after_id}` |
| GET | `/audit-log/head` | Public | `{head}` |
| GET | `/genesis` | Public | `{participants, account_participant, did_participant, next_participant_id, anchors, anchor_types}` |
| POST | `/snapshot` | Admin bearer token | Snapshot document (§8) |
| POST | `/restore` | Admin bearer token | 200 |
| GET | `/metrics` | Public | Prometheus text |

`/audit-log` returns entries with `id` greater than `after_id` (when supplied), with
Unix-second `from`/`to` bounds. It defaults to 100 entries and clamps the limit to
`[1, audit.max_query_limit]`. `next_after_id` is the id of the last returned entry.
`/health` reports `block_number` as the audit count minus one,
`version` from the package, `attestation_signer` as the signer DID or null, and the
state/audit hashes. `/genesis` is the chain-genesis projection; it does not include
DID records, business types or the service registry. `/metrics` exposes
`chain_owner_anchors_total`, `chain_owner_participants_total` and
`chain_owner_audit_head_info{head="..."}`.

`/snapshot` and `/restore` require `Authorization: Bearer <token>`. The token comes
from `[service].admin_token_env`; if it is not configured both routes return 503 and
a missing/wrong token returns 401.

Public-by-design routes are `/health`, `/metrics`, `/audit-log`, `/audit-log/head`,
`/genesis`, `/events`, public anchor/DID/service reads, service history and attested
reads. They are not protected by the service beyond the checks described for each
route. A production deployment must place them behind its deployment/gateway policy
(reverse proxy authentication, IP allowlist, private network, or rate limiting) when
they are not intended for public consumption; `/audit-log`, `/genesis`, `/metrics`
and `/events` in particular expose operational or registry data. Only `/snapshot`
and `/restore` use the admin bearer token.

## 5. Permission Matrix

| Operation | Requirement |
|---|---|
| Anchor/participant/service reads and attested reads, DID read, service history, health, audit queries, genesis, metrics, events | Public |
| Create anchor | Active `Issuer` or `ChainOwner`; subject/domain checks apply, and scoped types require an active service issuer binding |
| Revoke/renew anchor | Active `Issuer` or `ChainOwner`, and submitter or any `ChainOwner` |
| Register/deactivate participant, rotate operator, force controller DID | `root` |
| Update participant domains | `root` |
| Update participant controller DID | Self or `root`; governance proof required |
| Register anchor types or business types | `root` |
| Create/update/delete DID | DID self or `root` |
| Submit delegated anchor | `root` |
| Approve service authority | `root` |
| Register service | `root`, or an active platform authority matching the service kind and service id |
| Register/revoke service DID | `root`, or an active platform authority matching the service kind and service id; DID registration also checks credential authority |
| Revoke service | `root` |
| Snapshot/restore | Admin bearer token |

`root` requires both the `ChainOwner` role and the configured `root_controller`
operator. The service rejects a signer that is not an active participant (409 after a
valid signature), and role failures are 403.

## 6. Anchor Field Rules

`subject` is a typed object, `{"kind":"Email","value":"..."}` or
`{"kind":"Domain","value":"..."}`. For `EmailBinding` and `KeyEncryption` anchors the
subject is required and must be an Email; for `DomainControl` it is required and must
be a Domain. The subject's domain (the part after `@` for Email, or the Domain value)
must case-insensitively match one of the signer's `authorized_domains`; an empty list
authorizes no scoped anchors. A missing/wrong subject is 400; an unauthorized domain is
403 `DOMAIN_NOT_AUTHORIZED`. Other anchor types may omit `subject`; if supplied, it is
stored without the scoped-type checks. The subject is issuer-declared and is not
validated against VC content.

`public_payload` is optional opaque JSON stored on the anchor and returned by reads;
the service does not parse or validate its contents.

`service_id` is required for `EmailBinding`, `KeyEncryption`, and `DomainControl`
anchors; omitting it is 400 `INVALID_ARGUMENT`. It is optional for other anchor
types. When supplied, the service requires an existing, active service and an active
issuer binding whose DID equals the signer's controller DID; otherwise it returns
403. The request signature still authenticates the signer. The `issuer_did` body field
is optional and, when present, must equal the signer's controller DID.

The shared `service_id` across live EmailBinding/KeyEncryption anchors is the
chain-owner-enforced address ownership rule described in §4.1. This is intentionally
not a host-side issuer allowlist: `authorized_domains` remains a creation-time
authorization prerequisite, while the service-ownership check prevents two services
from holding live address anchors for the same Email.

`GET /anchors` requires the subject filter and returns only the live subject-scoped
projection described in §4.1; it is not a full-state enumeration. An anchor with no
subject is not returned by that list and can be fetched by id.

## 7. Record Attestation (G8)

The service signs anchor, participant and service-registry records with one dedicated
Ed25519 signer. These G8 attestations are Proofs over the exact record JSON: anchor records are
Anchor Credentials, while participant and service records are authoritative registry state.
None of these records is a VC body stored by this service:

- `[attestation].key_vault_path` selects a FileKeystore. In development an empty
  `key_id` selects the first sorted `attestation/` Ed25519 key, or generates one if
  none exists. Production requires an explicit `[attestation].key_id`.
- Otherwise `[attestation].seed_env` (an environment variable) or
  `[attestation].seed_hex` supplies a 32-byte Ed25519 seed.
- If no signer is configured, attestation is disabled in development. Production
  startup fails closed without an explicit signer.

Attested endpoints:

- `GET /anchors/{anchor_id}/attested?nonce=<nonce>` -> `AttestedAnchor`
  (`anchor_json` + `proof`);
- `GET /participants/{participant_id}/attested?nonce=<nonce>` and
  `GET /participants/by-did/{did}/attested?nonce=<nonce>` ->
  `{participant_json, proof}`;
- `GET /services/{service_id}/attested?nonce=<nonce>` -> `{service_json, proof}`.

The anchor response shape is:

```json
{
  "anchor_json": "<exact anchor JSON string>",
  "proof": {
    "version": 1,
    "nonce": "<request nonce>",
    "attested_at": 1765144656,
    "signer": "did:key:...",
    "signature": "<lowercase hex Ed25519 signature>"
  }
}
```

All three use the same proof object and a domain-separated signed message:

```text
AnchorAttestation-v1
{nonce}
{attested_at}
{anchor_json}

ParticipantAttestation-v1
{nonce}
{attested_at}
{participant_json}

ServiceAttestation-v1
{nonce}
{attested_at}
{service_json}
```

The record JSON is serialized once from the current state, signed, and returned as
that exact string. The nonce must be present, non-empty, at most 256 bytes, and must
not contain control characters. It is echoed exactly; there is no server-side nonce
proof cache. Proofs are regenerated from the current state for every request and
include inactive/revoked records as-is.

Missing records return 404 (`PARTICIPANT_NOT_FOUND` or `SERVICE_NOT_FOUND`). A
missing signer returns 503 `ATTESTATION_UNAVAILABLE` and never an unsigned record.
Malformed nonces return 400. The signer DID is also returned by `/health` as
`attestation_signer`; clients must pin it out-of-band and update the pin explicitly
when rotating the signer. `/health` is discovery data, not a trust root. The service
has no trust-root configuration or rotation endpoint.

The same signer and trust root are used for anchor, participant and service
attestations; the distinct domain prefixes prevent cross-record replay. chain-sdk
`v0.5.1` consumes the participant/service attestations (CS-2) for its verified
participant and service-registry reads; the unsigned reads remain discovery/admin only.

## 8. State, Persistence, Audit and Snapshots

The in-memory state is the request-path source of truth. It contains:

- participants, anchors, `account_participant`, `did_participant`, DIDs;
- `anchor_types`, `business_types`;
- `next_participant_id`, `next_anchor_seq`;
- `anchor_idempotency`: participant id -> idempotency key -> original anchor id and
  request fingerprint;
- service authorities, service identities and service binding history.

`state_hash` is `sha256:<hex>` over the canonical JSON projection of the full state
(including idempotency records, the service registry and history). Anchor ids are `0x` followed by 64
lowercase hex digits from `next_anchor_seq`. Participant ids are monotonic and never
reused.

SQLite stores one canonical state document, the audit table and a metadata table with
the current audit head. Successful writes update the state document and append the
audit entry (and head) in one SQLite transaction. `[storage].backend` must be
`sqlite`; there is no multi-instance or HA storage. Startup loads persisted state; it
verifies the stored state hash, the full audit chain/head and basic state invariants
before serving (§2).

A separate `consumed_governance_proofs` table stores proof hashes with their consume
time; another `consumed_request_nonces` table stores `(signer, nonce, expires_at)` for
write-request replay protection. Both are independent of `state_hash` and snapshots.

Each audit entry is:

```text
{id, timestamp, operation, operator, operator_did, params, result,
 state_hash_before, state_hash_after, prev_hash, hash}
```

`result` is `{status:"success"}` or `{status:"error", code, message}`.
`hash = sha256(canonical_json(entry without hash))`; `prev_hash` starts at
`sha256:000...` for the empty chain. Successful writes always append an audit entry.
Idempotent create-anchor replays are not successful writes and append no audit entry.
When `[audit].log_failures` is true (the default), failures inside the write
transaction append an error entry. Authentication, permission and request-validation
failures occur before the write transaction and are not recorded in the audit. The
audit chain and head are verified at startup; a restore also verifies the chain when
entries are included and checks that the final audit state hash equals the snapshot
state hash.

`POST /snapshot` requires the configured G8 attestation signer and returns:

```json
{
  "manifest": {
    "version": "chain-owner-snapshot/2",
    "exported_at": 123,
    "state_hash": "sha256:...",
    "audit_head": "sha256:...",
    "audit_id": 7
  },
  "state": {},
  "audit": [],
  "signer": "did:key:...",
  "signature": "<lowercase hex Ed25519 signature>"
}
```

The signature covers `ChainOwnerSnapshot-v2\n` followed by canonical JSON of the
manifest. The `audit` array is included when `[snapshot].include_audit` is true.
Creating a snapshot raises a persistent monotonic floor to the snapshot's `audit_id`
(in SQLite `meta`, outside state/snapshots).

`POST /restore` requires a configured signer, the exact current signer DID,
`chain-owner-snapshot/2`, a valid manifest signature, matching `state_hash`, an audit
chain check when entries are included (including matching the final audit id/state
hash), and validates the restored state invariants. A manifest whose `audit_id` is
below the persistent floor is rejected with 409 `SNAPSHOT_HEAD_REGRESSION`; a bad
signature is 422 `INVALID_SNAPSHOT_SIGNATURE`. Successful restore raises the floor to
at least the manifest `audit_id`, replaces the state, and appends a `restore` audit
entry authored by `admin`/`service:admin`. `chain-owner-snapshot/1` snapshots are not
accepted. `POST /snapshot` and `/restore` return 503 `ATTESTATION_UNAVAILABLE` when no
signer is configured. `/genesis` exports
participants, both participant indexes, `next_participant_id`, anchors and anchor-type
strings.

## 9. Service Registry Governance

The service is the authoritative registry for service identities. The registry uses
the chain-sdk types `ServiceIdentity`, `ServiceDidBinding`, `ServiceKind`,
`ServiceDidRole` and `SelfIdentityBinding`.

- `POST /service-authorities` approves a platform authority keyed by operator SS58.
  The operator must already resolve to an active participant. `authority_signature`
  is the root controller's sr25519 signature (lowercase hex) over the versioned
  `PlatformAuthorityDelegation-v1` credential containing the root authority,
  operator, service kind and scope id. The service verifies the signature, stores the
  signed credential in the `ServiceAuthorityRecord`, and returns it from both POST and
  GET. An empty/invalid signature is 422 `INVALID_AUTHORITY_DELEGATION`. Version 1 has
  no embedded expiry; the record's `active` state is the online revocation mechanism.
- An active authority is scoped by its `service_kind` and `scope_id`. Root may perform
  all service-registry operations. A platform authority may register a service only
  for its matching kind and service id, and may register/revoke service DIDs only for
  that service.
- A service is registered with `service_id` and `service_kind`; registering an existing
  id is 409. Revoking a service marks the service and all its bindings revoked; there
  is no delete or restore-service operation.
- Service DID registration verifies the `SelfIdentityBinding` signature and validity
  window, requires the service to be active, and requires the credential authority to
  be the acting operator (or, for root, the acting operator or an approved authority
  for that service). The credential's `service_id`, `subject_did`, `subject_kind`,
  `scope_kind` and `scope_id` must match the path/body service, DID, role and service
  kind. The credential `roles` must include `issuer` for an issuer binding and
  `service` for a service binding; a missing role is 422 `INVALID_SERVICE_BINDING`.
  `binding_id` must be non-empty and globally single-use; reuse is 409
  `BINDING_ID_REPLAY`. The credential `epoch` is currently advisory and is not used to
  reject an otherwise valid registration. `ServiceDidRole::Issuer` replaces the current
  issuer binding (the previous one is recorded revoked); `ServiceDidRole::Service` adds
  a service binding.
- An active duplicate DID binding is 409 `DID_ALREADY_BOUND`. Revoking a service DID
  revokes one active binding and records it in history; if none is active the route
  returns 404 `SERVICE_BINDING_NOT_FOUND`. Service revocation marks the service and
  current bindings revoked without adding new history entries.
- `GET /services/{service_id}/history` returns the ordered binding history for the
  service, or an empty array when no history is stored. Registrations, revocations and
  issuer replacements are appended as binding snapshots. The route does not return a
  404 for an unknown service.

## 10. Boundaries and Current Limits

- `chain-owner-sdk` owns governance proof validation and rules; the service applies
  those rules in-process and does not route governance through HTTP.
- The service owns transport, request authentication, root/platform permissions,
  persistence, audit, events, snapshots and the process shape.
- `chain-sdk` owns client-facing SDK behavior and the client under
  `chain-sdk::ChainSdk`. This service exposes wire routes rather than implementing
  chain-sdk as a library.
- Single-instance SQLite; no HA, multi-instance coordination or external chain process.
- Anchor, participant and service attestation are available when a signer is
  configured; chain-sdk `v0.5.1` consumes participant/service attestation in its
  verification paths. Create-anchor idempotency is implemented in the service and
  chain-sdk may send stable keys. There is no event replay and no server-side
  attestation nonce cache.
- `GET /anchors` requires a subject query parameter and returns a projection; clients
  that omit it receive 400. chain-sdk's unscoped legacy `list_anchors` method is
  deprecated and cannot satisfy this service; chain-owner clients must use
  `list_anchors_by_subject`. No unscoped enumeration is added.
- Create-anchor responses return only `{anchor_id}`; there is no service-signed write
  receipt in this release. A client that needs evidence should read the anchor and,
  via chain-sdk's existing attested anchor readback (`get_anchor_for_verification` /
  `get_anchor_attested`); the service itself does not add a separate signed create
  receipt.

Known limits and deferred follow-ups (outside R3 interface closure):

- service-side governance proof/delegation replay is consumed persistently; the
  chain-owner-sdk Mock consumes proofs only process-locally, the Embedded engine
  delegates durable/atomic consumption to its host `GovernanceState::consume_proof`
  hook, and the registration signing input still does not cover its timestamp; local
  Mock/Embedded engines require a host-injected did:web resolver and do not perform
  network resolution themselves (the authoritative service uses its hardened resolver);

- snapshots/restores are admin-token authenticated and service-signed with a persistent
  monotonic snapshot floor; rollback to the latest issued snapshot is still possible,
  and the floor is not anchored to an external monitor.
