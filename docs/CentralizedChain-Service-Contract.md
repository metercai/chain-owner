# Centralized Chain Service Contract (v0.9.0)

> Language / 语言: English | [中文](CentralizedChain-Service-Contract.zh-CN.md)

| Item | Value |
|---|---|
| Package | `centralized-chain-service` v0.9.0; binary `centralized-state-service` |
| Position | Single-process HTTP/WS chain-owner service; applies `chain-owner-sdk` governance rules in-process |
| Dependencies | `chain-sdk` v0.8.0, `chain-owner-sdk` v0.9.0, `did-sdk` v0.8.0 through chain-sdk re-exports |
| Storage | Single-instance SQLite (WAL) with an in-process state mirror |
| Trust model | [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.en.md) is the lead for cross-contract concepts; this contract is authoritative for this service's interface |
| Baseline | v0.9.0, 2026-12-28 |

The service is the chain-owner authority and record-proof source. It owns participants, anchors,
service identities, service role bindings, Service HostBindings, types, DIDs, audit and snapshots.
It signs AnchorProof and record-attestation evidence with its anchor proof signer and enforces
governance Roles. It stores no VC bodies and holds no service method or Host private keys.
It also owns the v0.9 **Person Provider Registry**, which lists available/default identity
providers and their signing/authentication metadata. The registry is not a Person ledger: it
stores no PersonID, address, PersonIdentityCredential or person profile data.

## 1. Authority and trust boundaries

- **root** is an active `ChainOwner` participant whose operator equals `[service].root_controller`
  (also present in genesis and the effective state). Root is a Role, not a separate Principal.
- **platform authority** is a root-approved `AuthorityDelegation` v2 `platform_record`, scoped by
  `service_kind` and `scope_id`. Approval requires the delegate operator to map to an active
  participant with a matching `delegate_participant_id` and an active participant
  `PrincipalHostBinding`; use requires that binding to remain active. `platform_record` has no
  embedded expiry; the record has an active flag but there is no public deactivate route.
  Revoking/expiring the participant HostBinding disables the authority's platform operations.
  This authority covers service-registry operations only, not HostLicense.
- **Person Provider Registry** (v0.9) is root/ChainOwner-governed Provider discovery state. Its
  records list `provider_id`, `display_name`, `service_id`, `verification_method`, assurance
  values, authentication endpoint/metadata, state, the default flag, revision and validity
  window. It stores no PersonID, address, credential or person profile data. Registry
  availability/default is only an App suggestion; Service trust policy
  (`accepted_provider_ids`, `minimum_assurance`) remains independent.
- **participant** is a root-registered chain role (`Verifier`, `Issuer`, `ChainOwner`).
- **anchor proof signer** is the service's dedicated Ed25519 key from `[attestation]`. It is not a
  participant and is not an `OwnerKeys` key. The `[host]` Host main has its own HostKey and signs
  HostExecutionProof; those roles and proof domains are distinct. When `[host_bindings].enabled`
  is true, the configured anchor proof signer also acts as the Service/Participant HostBinding
  authority signer (same key in this build; the domains remain separate).
- **admin bearer token** authenticates only `/snapshot`, `/restore` and the
  `/platform/service-role-bindings` bootstrap route. It is not an actor.
- **HostID = HostKey's Ed25519 did:key.** Replacing the HostKey creates a new HostID; there is no
  HostID rotation. `HostRef` is exactly `{host_id, host_key_binding_hash}`. The only
  HostIdentityAnchor for a HostID is its initial anchor.

## 2. Startup, configuration and Host identity

`--config <path>`, `CENTRALIZED_CONFIG`, or `./centralized-chain.toml` supplies configuration.
Relevant sections are `[service]` (`listen`, `profile`, `root_controller`, `admin_token_env`,
`max_body_bytes`), `[storage]` (SQLite), `[genesis]`, `[policy]`, `[audit]`, `[events]`,
`[snapshot]`, `[attestation]` (signer key/seed), `[host]`, and `[host_bindings]`.

- `[service].profile = production` rejects development Substrate roots and requires an explicit
  anchor proof signer; FileKeystore needs an explicit key ID and never auto-generates a key.
- `[host]` optionally loads a did-sdk Host main (`home`, `mode = initialize|open`, `store_root`,
  `store_password_env`, `trust_roots_file`). Missing/corrupt state or seed fails closed and is
  never silently recreated. The HostScope store password resolves from its env or
  `<home>/store.password`. On initial boot `trust_roots_file` may supply the did:key signer
  array that did-sdk signs into the initial `host-trust-roots` document (it is not itself a
  signer); an explicit file failure never falls back to a compiled bundle. After first write
  only the HostScope document is read.
- `[host_bindings].enabled` requires a loaded Host and signer; its authority issuer is the anchor
  proof signer DID. `own_service_id` makes startup ensure that ServiceIdentity exists, its own
  Service HostBinding, and its initial HostIdentityAnchor before serving (idempotent). The
  production profile requires both `[host].enabled` and `[host_bindings].enabled`.
- Startup verifies the audit chain/head, state hash and invariants. Genesis modes are `always`,
  `if-empty` and `never`; genesis state comes from `[genesis].participants` and
  `[genesis].anchor_types`. File SQLite takes an exclusive `<database>.lock`.

HostIdentityAnchor is registered only through `POST /host-identity-anchors` (not generic
`POST /anchors`). It is self-signed by the Host and initial-only: the claim contains
`host_key_binding` (v2) and at least one `initial_authority_host_bindings` entry, plus a
`host_proof` v2. Each authority binding must bind the same HostID and pin the current
HostKeyBinding hash and be active at request time. Authority is an active service issuer
(`BaseGateway`/`AdvancedPlatform` for address bindings; `ChainOwner` for service/participant
bindings) or, for service/participant subjects when HostBindings are enabled, the anchor proof
signer acting as HostBinding authority (requiring an active, unexpired `host_bindings` record at
commit). Other subject kinds and non-did:key authority proofs are rejected. A second initial
anchor for the same HostID returns 409 `HOST_IDENTITY_ALREADY_REGISTERED`.

`GET /hosts/{host_id}/identity-status?nonce=<nonce>` returns `AttestedHostIdentityStatus`:
`HostIdentityStatus` profile `host.identity-status/v2` (`host_id`, `host_key_binding_hash`,
`current_anchor_id`, `status`, `issued_at`, `valid_until`) signed over
`HostIdentityStatus-v1\n{nonce}\n{attested_at}\n{status_json}`. Status derives from anchor
revocation plus HostKeyBinding/anchor validity. The response has no roles or authority grants.

## 3. Authentication, errors and operation names

Every authenticated write is signed by the operator's `chain-account/` sr25519 key. The v2
preimage is exactly:

```text
ChainOwnerRequest-v2
{method}
{path_and_query}
{op}
{timestamp}
{nonce}
{canonical_json(body)}
```

There is no trailing newline. `timestamp` is Unix seconds (±300 s); `nonce` is 32 lowercase hex
characters; `nonce` is verified during admission and consumed atomically in the canonical State
when the write commits (a failed or invalid write does not consume it). Headers: `x-chain-version: 2`, `x-chain-timestamp`, `x-chain-nonce`, `x-chain-signer`
(`chain-account/<SS58>`), `x-chain-signature`, `x-chain-op`. An op mismatch, malformed signer or
signature, or absent header is 401 `UNAUTHORIZED`; a duplicate nonce is 409 `REQUEST_REPLAY`;
bad timestamps are 401 `REQUEST_EXPIRED`; unsupported versions are 401
`REQUEST_AUTH_VERSION_UNSUPPORTED`. There is no body-signature fallback. Reads are public unless
stated; only `/snapshot`, `/restore` and `/platform/service-role-bindings` require
`Authorization: Bearer <admin token>` (503 if no token is configured, 401 if missing/wrong).

Signed operation names: anchors `create_anchor`, `revoke_anchor`, `renew_anchor`,
`register_host_identity_anchor`; participants `register_participant`, `deactivate_participant`,
`update_authorized_domains`, `update_controller_did`, `update_operator`,
`force_update_controller_did`; types `register_anchor_type`, `register_business_type`, `register_issuance_policy`, `activate_issuance_policy`, `disable_issuance_policy`;
delegation `submit_delegated_anchor`; DIDs `create_did`, `update_did`, `delete_did`; service
registry `approve_platform_authority`, `register_service`, `register_service_role_binding`,
`revoke_service_role_binding`, `revoke_service`; Service HostBindings
`offer_service_host_binding`, `issue_service_host_binding`, `revoke_service_host_binding`;
Participant HostBindings `offer_participant_host_binding`, `issue_participant_host_binding`,
`revoke_participant_host_binding`; Person Provider Registry `register_person_provider`,
`update_person_provider`, `suspend_person_provider`, `activate_person_provider`,
`revoke_person_provider`, `set_default_person_provider`.

Error bodies are `{code, message, details}`; `details` is null or structured, and there is no
`request_id`. Authorization failures use top-level `UNAUTHORIZED` with details. HTTP status
handling:

| Status | Meaning and important codes |
|---|---|
| 400 | invalid input: `INVALID_ARGUMENT`, `INVALID_IDEMPOTENCY_KEY` |
| 401 | authentication/version/timestamp/nonce errors |
| 403 | missing role/root permission; `DOMAIN_NOT_AUTHORIZED` |
| 404 | missing resource or current evidence: `ANCHOR_NOT_FOUND`, `PARTICIPANT_NOT_FOUND`, `DID_NOT_FOUND`, `SERVICE_NOT_FOUND`, `SERVICE_AUTHORITY_NOT_FOUND`, `SERVICE_BINDING_NOT_FOUND`, `SERVICE_ROLE_BINDING_NOT_FOUND`, `HOST_BINDING_NOT_FOUND`, `HOST_IDENTITY_NOT_FOUND`, `HOST_IDENTITY_REQUIRED`, `HOST_IDENTITY_NOT_CURRENT`, `SERVICE_HOST_BINDING_NOT_ACTIVE`, `PARTICIPANT_HOST_BINDING_NOT_FOUND`, `PERSON_PROVIDER_NOT_FOUND`, `PERSON_PROVIDER_DEFAULT_NOT_FOUND` |
| 409 | state conflicts: e.g. `ANCHOR_REVOKED`, `ANCHOR_PERMANENT`, `ANCHOR_TYPE_NOT_REGISTERED`, `ADDRESS_ISSUER_CONFLICT`, `DID_ALREADY_BOUND`, `DID_ALREADY_EXISTS`, `PARTICIPANT_ID_MISMATCH`, `PARTICIPANT_INACTIVE`, `REQUEST_REPLAY`, `SERVICE_ALREADY_EXISTS`, `SERVICE_NOT_ACTIVE`, `SNAPSHOT_HEAD_REGRESSION`, `BINDING_ID_REPLAY`, `ROLE_BINDING_ALREADY_ACTIVE`, `HOST_BINDING_REVOKED`, `HOST_BINDING_HASH_CONFLICT`, `HOST_IDENTITY_ALREADY_REGISTERED`, `HOST_IDENTITY_AUTHORITY_CHANGED`, `SERVICE_HOST_BINDING_REQUIRED`, `HOST_IDENTITY_REQUIRED`, `HOST_IDENTITY_NOT_CURRENT`, `PERSON_PROVIDER_ALREADY_EXISTS`, `PERSON_PROVIDER_REVISION_CONFLICT`, `PERSON_PROVIDER_REVOKED`, `PERSON_PROVIDER_NOT_ACTIVE` |
| 422 | proof/credential/profile validation: e.g. `INVALID_DID_SIGNATURE`, `INVALID_OPERATOR_SIGNATURE`, `INVALID_DELEGATION_SIGNATURE`, `INVALID_AUTHORITY_DELEGATION`, `INVALID_SNAPSHOT_SIGNATURE`, `PROOF_EXPIRED`, `PROOF_REPLAY`, `INVALID_PROOF`, `INVALID_SERVICE_BINDING`, `INVALID_SERVICE_ID`, `INVALID_SERVICE_NAME`, `INVALID_HOST_BINDING`, `INVALID_HOST_IDENTITY_ANCHOR`, `HOST_IDENTITY_KEY_NOT_ACTIVE`, `HOST_IDENTITY_AUTHORITY_NOT_ACTIVE`, `HOST_BINDING_OFFER_STALE`, `ANCHOR_TYPE_UNSUPPORTED`, `INVALID_PERSON_PROVIDER` |
| 500 | `INTERNAL` or `CONFIG` |
| 503 | `UNAVAILABLE`, `ATTESTATION_UNAVAILABLE`, `HOST_BINDING_AUTHORITY_DISABLED`, `HOST_AUTHORITY_UNAVAILABLE`, `DID_WEB_RESOLUTION_FAILED` |

## 4. Routes and rules

### 4.1 Anchors

- `GET /anchors?subject=...` is discovery projected to live anchors; `subject` is required, and
  optional filters are `anchor_type`/`type`, `submitter_id`, `issuer_did`. `GET /anchors/{anchor_id}`
  returns the raw record. No read is proof-verified.
- `POST /anchors` accepts an active Issuer or ChainOwner. Required: `anchor_type`,
  `payload_hash` (non-empty), `valid_until` (0 = permanent). Optional: `issuer_did` (if present,
  must equal the signer's controller DID), `subject`, `public_payload`, `service_id`, `profile`,
  `issuer_host` (HostRef), `issuer_host_proof`, `subject_host`, `idempotency_key`. The anchor
  type must be registered. `HostIdentityAnchor` is reserved to its dedicated endpoint. `IssuedVc`
  is an opt-in extension.
- `EmailBinding` and `DomainControl` require a subject and `service_id`. Their subject shape is a
  core structural check: EmailBinding needs an `Email` subject with non-empty local part and
  domain; DomainControl needs a non-empty `Domain` subject. With `service_id`, the service must be
  active and have an active issuer `ServiceRoleBinding` with non-empty scope. The domain
  allowlist is **not** a core check: the active issuance policy decides it (built-in v1:
  EmailBinding is structural only and never uses `authorized_domains`; DomainControl still
  requires the subject domain to be in the issuer's `authorized_domains` and returns 403
  `DOMAIN_NOT_AUTHORIZED`). EmailBinding anchors are globally owned per canonical Email:
  creation/renewal returns 409 `ADDRESS_ISSUER_CONFLICT` if another live anchor has a different
  `service_id`. Multiple live anchors for the same service are allowed. Revoked/expired anchors
  do not block a new owner; an expired anchor cannot be renewed after another service takes
  ownership.
- Every `create_anchor` evaluates the active versioned issuance policy for its anchor type after
  structural/proof checks and before inserting the anchor. The context is `anchor_type`, issuer
  participant (role, business types, authorized domains), `subject`, `service_id`, requested
  `valid_until`, optional `profile`, `subject_host` and `public_payload`. A policy decision may
  allow, deny, or set an absolute `max_valid_until`; the effective anchor validity is capped to
  that value (`valid_until=0` permanent becomes the cap, a later requested end is clamped).
  Unknown active `(policy_id, version)`, a scope mismatch, a missing policy for the built-in
  governed types, or a disabled binding fails closed (`ISSUANCE_POLICY_UNAVAILABLE` /
  `ISSUANCE_POLICY_DISABLED`). Other anchor types without an active binding retain their
  structural-only behavior.
- Anchor creation idempotency is scoped to `(participant_id, idempotency_key)` and fingerprints
  the issuer, type, payload hash, validity, subject, public payload, service, profile and Host
  fields. Same key+fingerprint returns 200 with the original id; a different fingerprint is 409
  `IDEMPOTENCY_KEY_CONFLICT`; keys are persistent and part of the state hash.
- `POST /anchors/{anchor_id}/revoke` and `/renew` require Issuer/ChainOwner and submitter-or-ChainOwner;
  renew accepts `{valid_until}` or `{new_valid_until}`, rejects `0`/permanent anchors.
- `GET /anchors/{anchor_id}/attested?nonce=<nonce>` returns `AttestedAnchor {anchor_json, proof}`;
  `nonce` is mandatory (1–256 bytes, no control characters). `POST /host-identity-anchors`
  returns 201 `{anchor_id, attested_anchor}` and requires an active Issuer or ChainOwner; the
  anchor type must be registered. A successful response proof is bound to the write request's
  nonce.
- Record fields carry optional Host-grounded evidence (`issuer_host`, `issuer_host_proof`,
  `subject_host`); chain-owner does not decide the Host proof's trust. Consumers verify through
  the AnchorVerifier claim registry.
- `GET /anchors` is a subject projection, not enumeration. Anchor addresses are `0x` + 64 lowercase
  hex from `next_anchor_seq`; participant ids are monotonic and not reused.

### 4.1.1 Versioned issuance policies (root governance)

Definitions are immutable and keyed by `(policy_id, version)`; each definition has one
anchor-type scope. `GET /issuance-policies` lists effective definitions and per-anchor-type
active bindings. A state without the optional persisted policy field uses built-in v1 defaults,
so pre-policy snapshots deserialize unchanged.

- Built-ins v1: `email-binding-structural@1` (`rule={"kind":"email_binding_structural"}`,
  anchor type `EmailBinding`, subject shape only, no `authorized_domains`);
  `domain-control-authorized-domains@1` (`rule={"kind":"domain_authorized_domains"}`,
  anchor type `DomainControl`).
- `POST /issuance-policies` (root signed op `register_issuance_policy`) adds a definition:
  `{policy_id, version, anchor_type, description?, rule, required_issuer_roles?,
  required_issuer_business_types?, required_attributes?, max_valid_until?}`. Rules:
  `email_binding_structural`, `domain_authorized_domains`, `allow_all`, `deny_all`. Re-adding
  the same `(policy_id, version)` is 409 `ISSUANCE_POLICY_ALREADY_EXISTS`; versions of one
  policy_id must retain the same anchor-type scope. `required_attributes` match the string
  attribute view (`anchor_type`, `issuer_did`, `issuer_participant_id`, `issuer_operator`,
  `issuer_chain_role`, `issuer_business_types`, `subject_kind`, `subject_value`,
  `subject_domain`, `service_id`, `profile`, `subject_host`, `valid_until` and
  `public_payload.<key>` for string payload fields).
- `POST /issuance-policies/activate` (op `activate_issuance_policy`) body
  `{anchor_type, policy_id, version}` selects an existing definition scoped to that anchor type.
  `POST /issuance-policies/disable` (op `disable_issuance_policy`) body `{anchor_type}` sets
  the active binding `enabled=false` while retaining the reference; issuance for that type then
  fails with 403 `ISSUANCE_POLICY_DISABLED` until a new activation. `GET /issuance-policies`
  returns `{definitions:[...], active:{"EmailBinding":{policy_id,version,enabled}, ...}}`.
  Policy add/activate/disable require the root ChainOwner. Missing definitions on activation
  return 404 `ISSUANCE_POLICY_NOT_FOUND`.
- `public_payload`/claim attributes are exposed read-only to the evaluation context; policies
  and proof/structural validation stay separate (no proof bytes are consumed by a policy).

### 4.2 Participants and types

- Public reads: `GET /participants`, `/participants/{participant_id}`,
  `/participants/by-did/{did}`,
  `/participants/by-operator/{operator}`, `/participants/next-id`,
  `/participants/{participant_id}/active-host-binding`, and attested reads at
  `/participants/{participant_id}/attested?nonce=...` and
  `/participants/by-did/{did}/attested?nonce=...`.
- Root writes: `POST /participants` `{controller_did, operator, chain_role, business_types,
  authorized_domains, did_signature}`; `POST /participants/{participant_id}/deactivate`;
  `POST /participants/{participant_id}/domains`; `POST /participants/{participant_id}/operator`;
  `POST /participants/{participant_id}/force-controller-did`. Self-or-root:
  `POST /participants/{participant_id}/controller-did`.
  `did_signature`, `new_operator_signature` and `new_did_signature` are lowercase-hex
  `GovernanceProof` bytes. Controller DIDs may be did:web (resolved with the hardened resolver)
  or did:key. Operator/controller uniqueness conflicts are 409; root-operator rotation is 409
  `ROOT_OPERATOR_ROTATION_FORBIDDEN`; deactivating the root signer is 400. Successful governance
  proofs are consumed in `consumed_governance_proofs` (part of the canonical state hash and snapshots).
- `POST /anchor-types` and `POST /business-types` are root-only and idempotent; `business_types`
  is descriptive and never authorization. No public read route exists for either set. Removed
  types are rejected with 422 `ANCHOR_TYPE_UNSUPPORTED`; historical anchors remain readable.

### 4.3 Service registry and HostIdentity

- `POST /service-authorities` accepts a root-signed `AuthorityDelegation` v2 `platform_record`;
  the operator must map to an active participant with matching `delegate_participant_id` and an
  active participant `PrincipalHostBinding`; stores the full credential. `GET
  /service-authorities/{operator}` returns it. Invalid credentials are 422
  `INVALID_AUTHORITY_DELEGATION`; missing active binding is 409
  `PARTICIPANT_HOST_BINDING_REQUIRED`.
- `POST /services` `{service_id, service_kind, service_name?}` is root or the matching platform
  authority. `service_id` is a canonical bare did:web DID, immutable; `service_name` is optional
  display metadata, 1..=128 trimmed characters without control characters (422
  `INVALID_SERVICE_NAME`). `service_kind` is `base_gateway`/`advanced_platform`/`chain_owner`.
  Response is a `ServiceRegistryRecord`; a new identity has empty `role_bindings` and can sign
  nothing. `GET /services/{service_id}` is discovery; `/services/{service_id}/attested?nonce=`
  returns `{service_json, proof}`.
- `POST /services/{service_id}/role-bindings` accepts `{credential}` (a did-sdk
  `ServiceIdentityBinding`, profile `credential.service-identity-binding/v2`). Claims contain
  `binding_id`, `service_id`, full `verification_method`, `role` (`service`/`issuer`), `scope`,
  `authority_kind` (`chain_account`), `authority` (SS58), `issued_at`, `valid_from`,
  `valid_until` (optional), `epoch` and `issuer_host` (HostRef). The service requires matching
  service_id/verification_method/role/scope, role-scope shape (`service` has no scope, `issuer`
  has a non-empty scope), `authority_kind=chain_account`, and a credential authority equal to
  the acting operator (a non-root actor must also be an approved platform authority for the
  service). It verifies the Host proofs and validity, resolves the live did:web document (id,
  method, controller, and `authentication` for service or `assertionMethod` for issuer),
  requires an active service, and enforces globally single-use `binding_id` (409
  `BINDING_ID_REPLAY`).
  When `[host_bindings].enabled`, there must also be an active Service HostBinding for this exact
  `issuer_host` (host_id and current `host_key_binding_hash`) and a current active
  HostIdentityAnchor (`409 SERVICE_HOST_BINDING_REQUIRED`/`HOST_IDENTITY_REQUIRED`/
  `HOST_IDENTITY_NOT_CURRENT`). The role binding has no host field.
- Revocation is `POST /services/{service_id}/role-bindings/{verification_method}/revoke`; history
  is `GET /services/{service_id}/history`. Multiple active bindings may share role/scope only
  with distinct verification methods; re-registering an active method is 409
  `ROLE_BINDING_ALREADY_ACTIVE`; missing active binding is 404
  `SERVICE_ROLE_BINDING_NOT_FOUND`. `POST /services/{service_id}/revoke` is root-only and
  revokes the service, its active role bindings and active Service HostBindings.
- `POST /platform/service-role-bindings` is the admin-token bootstrap path: it takes claims plus
  an authority proof, signs `issuer_host_proof` with the chain-owner Host, and uses the same
  registration checks. It exists because the Host home is exclusive to this process.
- `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=` returns
  `AttestedServiceHostBinding {binding_json, proof}` only when the Host has a current active
  HostIdentityAnchor and an active Service HostBinding matching the exact `service_id`,
  `host_id`, and current `host_key_binding_hash`. `binding_json` is exact
  `ServiceHostBindingEvidence {service_id, host_id, host_key_binding_hash, binding_hash,
  valid_until}`; proof domain is `ServiceHostBindingAttestation-v1`. Otherwise 404
  `HOST_IDENTITY_REQUIRED`, `HOST_IDENTITY_NOT_CURRENT`, or `SERVICE_HOST_BINDING_NOT_ACTIVE`.
  Consumers use Host anchor proof roots and compare the three fields; unsigned status is
  discovery only.
- `GET /services/{service_id}/host-bindings/{host_id}/attested` is the live
  `ServiceID↔HostID` attestation. `ServiceSigner` requires it on every signature; a role binding
  alone never authorizes a Host.
- DID record routes (`GET /dids/{did}`, `POST /dids`, `/dids/{did}/update`,
  `/dids/{did}/delete`) are auxiliary registry records; they do not establish ServiceID,
  HostID or HostBinding identity.

### 4.4 Service and Participant HostBindings

- Service Subject: `POST /service-host-bindings/offer` with `{service_id, host_id,
  initial_host_key_binding_hash}` → `{claims}`; `POST /service-host-bindings` with
  `{claims, host_acceptance}` → `PrincipalHostBinding`; public `GET
  /service-host-bindings/{binding_hash}/status`; `POST .../revoke`. These are root or the
  matching platform authority. Participant Subject uses the analogous
  `/participant-host-bindings/...` routes; offers/issue/revoke are root-only, and
  `GET /participants/{participant_id}/active-host-binding` returns its active claims.
- Claims fix `subject_kind` (`service` or `participant`), the subject id, and the issuing
  chain-owner Host, with no role/scope/workspace constraint and no expiry. Offers are valid for
  600 seconds. The target Host signs `host_acceptance` over canonical claims input with its
  current HostKeyBinding (HostExecutionProof v2); the service never receives the HostSeed or
  HostKey. Multiple active bindings per subject are allowed (1..N Hosts); revoked claims are
  never revived. Records are in `state.host_bindings`, included in the state hash, snapshots and
  audit. Participant deactivation revokes its Participant HostBindings; Service revocation
  revokes its Service HostBindings. The unsigned status read is discovery only.

### 4.5 Administration and evidence

- `GET /health` reports `{healthy, mode, detail, block_number, version, next_participant_id,
  audit_head, state_hash, attestation_signer}`; `/host-authority` reports `{host_ref}` or 503
  `HOST_AUTHORITY_UNAVAILABLE`; `/genesis` is the genesis projection; `/metrics`, `/audit-log`,
  `/audit-log/head` and `/events` (WebSocket, best-effort broadcast, no replay) are public.
  `/snapshot` and `/restore` use the admin token.
- Record-proof endpoints: `GET /anchors/{anchor_id}/attested?nonce=`, participant attested reads,
  `GET /services/{service_id}/attested?nonce=`, and
  `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=` (see §4.3), plus
  `GET /person-providers/{provider_id}/attested?nonce=`,
  `GET /person-providers/attested?nonce=` and
  `GET /person-providers/default/attested?nonce=` (see §4.6).
- The proof object is `{version: 1, nonce, attested_at, signer, signature}`. The signer is the
  chain-owner anchor proof signer. Distinct domains:

```text
AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}
ParticipantAttestation-v1\n{nonce}\n{attested_at}\n{participant_json}
ServiceAttestation-v1\n{nonce}\n{attested_at}\n{service_json}
ServiceHostBindingAttestation-v1\n{nonce}\n{attested_at}\n{binding_json}
PersonProviderAttestation-v1\n{nonce}\n{attested_at}\n{provider_json}
PersonProviderListAttestation-v1\n{nonce}\n{attested_at}\n{providers_json}
```

The record JSON is serialized once from current state and returned as that exact string. Proofs
are regenerated per request and include inactive/revoked records as-is. A missing signer is 503
`ATTESTATION_UNAVAILABLE` (never unsigned). `/health.attestation_signer` is discovery data and
not a trust root: verifiers must use AnchorProofRoots from the verifying Host's signed
`host-trust-roots` document. The service has no AnchorProof trust-root config and no rotation
endpoint; `[host].trust_roots_file` only bootstraps the chain-owner Host's own document.

### 4.6 Person Provider Registry (v0.9)

A `PersonProviderRecord` is exactly `{provider_id, display_name, service_id,
verification_method, assurance, auth_endpoint, auth_metadata?, state, default, revision,
valid_from, valid_until, created_at, updated_at}`. `state` is `active`, `suspended` or
`revoked`; `default` is the at-most-one default flag; `revision` starts at 1 and increments on
every state-changing write; `valid_until: null` means no expiry. The registry is Provider
discovery metadata, **not** a Person ledger: records never contain PersonID, addresses,
PersonIdentityCredential or person profile data. It also does not define Service trust:
`accepted_provider_ids` and `minimum_assurance` remain Service policy, and the default is only
an App initial suggestion.

- `POST /person-providers` (operation `register_person_provider`) is root/ChainOwner-only and
  returns 201 with the record. The body is `provider_id` plus the metadata fields above
  (without `state`, `default`, `revision` or timestamps). Registration starts active, not
  default, at revision 1 with `created_at = updated_at = block_time`. `provider_id` is a stable
  identifier: a canonical bare did:web ServiceID is recommended; another id is 1..=128 ASCII
  letters/digits with internal `.`, `_` or `-`, and the static route segments `default` and
  `attested` are reserved. `service_id` is a canonical bare did:web ServiceID and
  `verification_method` is a full DID URL under that `service_id`. `display_name` is 1..=128
  trimmed characters; `assurance` is 1..=16 distinct values (1..=64 trimmed characters each,
  normalized sorted); `auth_endpoint` is an absolute http(s) URL of at most 2048 bytes;
  optional `auth_metadata` is a Provider-level JSON object of at most 4096 serialized bytes;
  `valid_from` is required and `valid_until` (when present) must be greater than `valid_from`.
  Invalid metadata is 422 `INVALID_PERSON_PROVIDER`; an existing `provider_id` (active,
  suspended or revoked) is 409 `PERSON_PROVIDER_ALREADY_EXISTS` and is never reused.
- `POST /person-providers/{provider_id}/update` (operation `update_person_provider`, body:
  replacement metadata plus optional `expected_revision`) is root-only and returns the record.
  It replaces the mutable metadata, never `provider_id` or `state`; a revoked provider is 409
  `PERSON_PROVIDER_REVOKED`. An update identical to the current metadata is an unchanged 200
  no-op. Otherwise, when `expected_revision` is present it must equal the current revision or
  the request is 409 `PERSON_PROVIDER_REVISION_CONFLICT`. An update that makes a default
  provider inactive at `block_time` (validity window) clears its default flag atomically.
- `POST /person-providers/{provider_id}/suspend|activate|revoke` (operations
  `suspend_person_provider`, `activate_person_provider`, `revoke_person_provider`; body:
  optional `expected_revision`) are root-only. `suspend` moves active→suspended, clears the
  default flag, and is a no-op when already suspended; `activate` moves suspended→active (active
  is a no-op; revoked is 409 `PERSON_PROVIDER_REVOKED`); `revoke` is terminal, clears the
  default flag and is an unchanged no-op on an already-revoked record. A revoked provider cannot
  be updated, suspended or activated.
- `POST /person-providers/{provider_id}/default` (operation `set_default_person_provider`;
  body: optional `expected_revision`) is root-only. Only a record that is active at
  `block_time` (state active and validity window containing the block time) can become
  default; otherwise 409 `PERSON_PROVIDER_NOT_ACTIVE`. Setting default clears the previous
  default and increments both records' revisions atomically; setting the already-default
  provider is an unchanged no-op.
- All no-op requests return 200 with the unchanged record and do not bump `revision`/`updated_at`,
  persist state, append audit or emit an event. Every state-changing write runs under the single
  state write lock and atomically consumes the request nonce, persists state and audit and emits
  a best-effort event (`PersonProviderRegistered|Updated|Suspended|Activated|Revoked|DefaultSet`).
  `expected_revision` is compare-and-set: concurrent updates based on the same revision
  produce one success and one 409 `PERSON_PROVIDER_REVISION_CONFLICT`; without it, writes are
  still serialized by the lock and the revision shows the committed order.
- Public reads: `GET /person-providers` returns the active records whose validity window
  contains the current time, in stable `provider_id` order; `GET /person-providers/{provider_id}`
  returns any record including suspended/revoked; `GET /person-providers/default` returns the
  active default or 404 `PERSON_PROVIDER_DEFAULT_NOT_FOUND`. Attested reads use the same
  nonce rules as §4.5: `GET /person-providers/{provider_id}/attested?nonce=` returns
  `{provider_json, proof}` for any state with domain `PersonProviderAttestation-v1`;
  `GET /person-providers/attested?nonce=` returns
  `{providers_json, proof}` where `providers_json` is the exact active-record JSON array
  (domain `PersonProviderListAttestation-v1`); `GET /person-providers/default/attested?nonce=`
  returns the active default with domain `PersonProviderAttestation-v1`.

Registry state is in `state.person_providers`, part of the canonical state hash, snapshots and
audit. State invariants require map-key/record-id equality, `revision >= 1`, a nonzero validity
window, at most one default flag and a default record whose state is active.

### 4.7 PersonControlState, recovery and deletion (v0.9)

The chain-owner service holds one attested `PersonControlState` per non-deleted Person in
`state.person_control_states`, keyed by PersonID, plus the latest accepted recovery receipt per
Person in `state.last_recovery_receipts`. The did-sdk contract defines the signed objects, domains
and verification helpers; the routes are the same authority boundary as §4.5 nonce-attested
evidence.

- `POST /person-control-states?nonce=` accepts a Provider-signed `InitialRegistration` (H0
  acceptance plus Provider signature), validates the current HostIdentityAnchor/HostKeyBinding
  evidence and the active Provider, and creates epoch 1. Exact replay of the same registration
  for an existing Person is 200 and does not rewrite the state. A different registration for an
  existing Person is 409 `PERSON_CONTROL_STATE_ALREADY_EXISTS`. A Host that is already
  `active_host.host_id` of another non-deleted Person is 409 `PERSON_CONTROL_HOST_OCCUPIED`.
- `GET /person-control-states/{person_id}?nonce=` returns the attested current state.
  `POST /person-control-states/{person_id}/recovery-transitions` accepts an R0-signed,
  H1-accepted, R1-proof-of-possession `RecoveryTransition`, validates the exact previous
  epoch/state digest, new Host HIA evidence, target-Host exclusivity and all three signatures, and
  atomically replaces the state while freeing its old Host. Exact replay of the last accepted
  transition returns its stored, freshly attested receipt; a different transition for an
  already-consumed epoch conflicts. Transitions to a Host active for another Person are 409
  `PERSON_CONTROL_HOST_OCCUPIED`.
- `POST /person-control-states/{person_id}/deletions?nonce=` accepts the typed `PersonDeletion`
  signed by the current HostKey and current recovery authority under distinct deletion domains.
  The service requires the exact current person/epoch/state digest, fresh `issued_at` (within
  ±300 seconds at first acceptance) and current Host-level evidence, then atomically removes the
  `PersonControlState` (freeing its Host), removes its recovery receipt and writes
  `state.person_deletion_tombstones[person_id] = { person_id, deletion,
  previous_recovery_authority, receipt }`. The response is an attested
  `AttestedPersonDeletionReceipt` whose proof uses the query nonce and whose receipt contains
  `person_id`, `previous_epoch`, `previous_state_digest`, `host_id`, `retired_at` and
  `deletion_digest`. An exact replay of the stored signed deletion returns the stored receipt with
  200 (the query nonce may differ); a different deletion for a tombstoned Person is 409
  `PERSON_CONTROL_STATE_DELETED`. Bad signatures are 401, stale `issued_at` is 401
  `PERSON_DELETION_STALE`, and a wrong epoch/state digest is 409 `PERSON_DELETION_CONFLICT`.
- Re-registration of a tombstoned PersonID is 409 `PERSON_CONTROL_STATE_DELETED`; PCS reads,
  recovery transitions, credential issuance, host-operation verification and backup-head anchors
  for it are 410 Gone with the same code. A missing non-deleted state is 404
  `PERSON_CONTROL_STATE_NOT_FOUND`.
- `PUT /backup-heads/{backup_set_id}`, `POST /host-current-credentials` and
  `POST /host-operations/verify` require the current attested Host/HIA/HostKeyBinding evidence;
  retired Hosts fail currentness. All state changes run under the single state write lock with
  candidate-state commit, audit and event handling.

One Host MUST have at most one active Person. Occupancy is derived from all non-deleted
`person_control_states`; tombstones do not occupy Hosts, so both migration and deletion free a
Host for immediate reuse. Exact registration/transition/deletion replays are evaluated before
occupancy or freshness rules that would otherwise reject them. `state.person_deletion_tombstones`
is part of the canonical state hash and snapshots/restores; state invariants reject duplicate Host
occupancy, malformed tombstones, and any PersonID that is simultaneously active and tombstoned.

## 5. State, snapshots and limits

The in-memory state includes participants and indexes, anchors, anchor types/business types,
idempotency records, service authorities, service identities, role-binding history,
`host_bindings`, `person_providers`, `person_control_states`, `last_recovery_receipts`,
`person_deletion_tombstones`, and replay ledgers (`consumed_request_nonces`,
`consumed_governance_proofs`, `consumed_service_binding_ids`). `state_hash` is `sha256:<hex>` over the canonical JSON of the
full state, including those ledgers. Successful writes update state and audit in one SQLite
transaction; events are emitted best-effort after commit. Startup verifies state hash, full
audit chain/head and invariants. Replay ledgers are part of the state hash and snapshots; only a
successfully committed write consumes a nonce, proof fingerprint or binding id.
`person_providers` and `person_deletion_tombstones` are omitted from the canonical JSON while
empty, so hashes of pre-v0.9 states without them are unchanged; the snapshot manifest version
remains `chain-owner-snapshot/3` and its state JSON carries the optional fields. Tombstones and
the resulting active-Host occupancy survive snapshot/restore; a restore is rejected by
`validate_invariants` if it would place two non-deleted Persons on one Host or an active Person
and its tombstone at the same time.

Snapshot manifest version is `chain-owner-snapshot/3`; the signature covers
`ChainOwnerSnapshot-v3\n` plus canonical manifest JSON. `/snapshot` requires the signer and
raises a monotonic audit floor; `/restore` requires the exact current signer, a valid manifest
and state hash, an audit-chain check when included, and rejects a floor below the snapshot head
(409 `SNAPSHOT_HEAD_REGRESSION`). Older snapshot versions are not accepted. Successful
state-mutating writes append the hash-chained audit entry; idempotent anchor replays do not.

The service is single-instance; there is no HA, multi-instance coordination, external chain
process or event replay. There is no separate service/governance authority key or separate
authority state. HostBindings are part of `host_bindings` in the state hash and snapshots.
Clients that need evidence of a Service HostBinding must use the attested endpoint and verify it
against Host roots; other routes are not alternate sources of trust.

## 6. Six-document core

- [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.en.md) — lead model.
- [ChainOwnerSdk Interface Contract](ChainOwnerSdk-Interface-Contract.md) — governance proof and
  Service Registry/HostBinding administration.
- [chain-sdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md) — service-side reads, ServiceSigner and VC/SD orchestration.
- [did-sdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) — Host runtime, trust roots, AnchorVerifier and local wallet.
- [Identity Backup and Host Migration Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.md) — Person encrypted backup and new-Host migration (normative draft, not implemented).
