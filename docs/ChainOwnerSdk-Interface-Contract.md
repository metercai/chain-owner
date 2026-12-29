# ChainOwnerSdk Interface Contract (v0.9.0)

> Language / 语言: English | [中文](ChainOwnerSdk-Interface-Contract.zh-CN.md)

| Item | Value |
|---|---|
| Package | `chain-owner-sdk` v0.9.0 |
| Position | Governance library above `chain-sdk`; embedded by host services |
| Dependencies | `chain-sdk` v0.8.0; `did-sdk` v0.8.0 (including `keyvault-core`) reached only through chain-sdk re-exports |
| Form | Library crate; no binary, runtime, HTTP server or database |
| Trust model | [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.en.md) is the lead for cross-contract concepts; this contract is authoritative for the chain-owner-sdk interface |
| Baseline | v0.9.0, 2026-12-28 |

`chain-owner-sdk` is the chain owner's governance library. It wraps an `Arc<dyn ChainSdk>` fixed
to role `Issuer` and adds participant governance, anchor-type registration, operator/controller
rotation, delegated anchoring, service-registry governance and governance-proof validation. It
does not own the anchor proof signer, HTTP transport, persistence, audit, snapshots or the VC
wallet. `OwnerKeys` has only the chain-account and participant assertion keys. v0.9 adds the
`PersonProviderRegistryAdmin` governance/read surface and its pure registry rules. The registry
lists Provider metadata only; it is not a Person ledger.

## 1. Position and boundaries

- **Owner rules and proofs** live here: participant registration/deactivation, authorized
  domains, anchor types, operator rotation, forced controller-DID rotation, delegated anchoring,
  the ServiceRegistryAdmin surface, and the PersonProviderRegistryAdmin surface. Pure Person
  Provider validation, revision, default and lifecycle rules live in `person_provider`.
- **Chain operations** go through the wrapped `chain-sdk`: anchors, participants, DIDs, events
  and participant assertions.
- **Host/service interface** belongs to the centralized service contract: routes, request
  signature verification, root/platform permission checks, audit, SQLite state, snapshots and
  events.
- **did-sdk** owns keys, DIDs, VC storage, Host identity and verification primitives. This crate
  neither stores VCs nor defines Host identity or anchor trust roots.

The only backends are `Mock` (in-process) and `Centralized` (calls the HTTP service); there is
no `Chain` backend. Mock service-registry state is process-local, not persisted with chain-sdk
Mock state and not a production authority. Only the Centralized backend enforces the service's
root/platform-authority model.

## 2. Public surfaces

### 2.1 Standalone governance: `ChainOwnerSdk`

`build_chain_owner_sdk(config)` returns `Arc<dyn ChainOwnerSdk>`. `ChainOwnerSdk` has
`ServiceRegistryAdmin` and `PersonProviderRegistryAdmin` as supertraits. In `Centralized` mode
governance calls are owner-signed HTTP requests (the SDK does not implement the server); the
wrapped chain-sdk Centralized client handles reads and self anchors.

`ChainOwnerSdk` methods: `chain_sdk()`, `owner_participant_id()`, `owner_controller_did()`,
`owner_operator()`, `register_participant`, `deactivate_participant`,
`update_authorized_domains`, `register_anchor_type`, `update_operator`,
`force_update_controller_did`, `submit_delegated_anchor`, `next_participant_id`,
`prepare_registration`, `sign_owner_assertion`.

`ServiceRegistryAdmin` methods: `approve_platform_authority`, `register_service(service_id,
service_name: Option<&str>, service_kind)`, `register_service_role_binding`,
`revoke_service_role_binding`, `revoke_service`, `service_identity`,
`offer_service_host_binding(service_id, host_id, initial_host_key_binding_hash)`,
`issue_service_host_binding(claims, host_acceptance)`, `service_host_binding_status`,
`revoke_service_host_binding`, `offer_participant_host_binding(participant_id, host_id,
initial_host_key_binding_hash)`, `issue_participant_host_binding`,
`participant_host_binding_status`, `revoke_participant_host_binding`. HostBinding offers take
only the subject, HostID and `initial_host_key_binding_hash`; HostID is one fixed did:key and
HostKeyBinding is single.

`PersonProviderRegistryAdmin` methods: `register_person_provider(provider_id,
&PersonProviderInput)`, `update_person_provider(provider_id, &PersonProviderInput,
expected_revision)`, `suspend_person_provider(provider_id, expected_revision)`,
`activate_person_provider(provider_id, expected_revision)`,
`revoke_person_provider(provider_id, expected_revision)`,
`set_default_person_provider(provider_id, expected_revision)`, `person_providers()`,
`person_provider(provider_id)` and `default_person_provider()`. `PersonProviderInput` is
`{display_name, service_id, verification_method, assurance, auth_endpoint, auth_metadata?,
valid_from, valid_until}`. `PersonProviderRecord` adds `{state, default, revision, created_at,
updated_at}` and never contains PersonID, address or profile data; `default` is the JSON name
of the `is_default` flag. `PersonProviderState` is `active|suspended|revoked`.

`ServiceRegistryRecord` contains `service_id`, optional `service_name`, `service_kind`, `state`
and `role_bindings`. `ServiceAuthorityRecord` contains `authority_id`, `operator`,
`service_kind`, `scope_id`, `active` and `authority_delegation`. `HostBindingStatus` is
`{binding_hash, state, valid_until, revoked_at}`; `ServiceHostBindingStatus` is a type alias.

### 2.2 Embedded rules: `GovernanceRules`, `AuthorizedEmbedded`, `GovernanceState`

`GovernanceRules<S: GovernanceState>` is the pure rule engine: no I/O, key access, authentication
or default HTTP behavior. A host supplies state, actor authentication, persistence, transactions,
keys, audit and a did:web resolver. `AuthorizedEmbedded<S>` adds a host-supplied
`GovernanceActorProvider` and requires an active `ChainOwner` participant whose operator equals
the configured owner.

The host must inject `GovernanceState::consume_proof(proof_hash)` with durable, atomic semantics
matching the governed mutation; a duplicate returns `ProofReplay`. Hosts that do not inject a
did:web `ControllerDidResolver` fail did:web controller registration/rotation closed.
`GovernanceRules::sign_owner_assertion` returns `Unsupported`; the host signs with its own
KeyVault. The centralized service embeds the same pure rule modules and does not call its own
governance routes over HTTP.

The host must provide `GovernanceState` and the actor provider from an authenticated transport
context; self-reported actor data is never trusted. An Embedded host must also implement durable
proof consumption, authentication, transactions, audit and did:web resolution itself. It is a
library, not a production service.

## 3. Keys, configuration and errors

`OwnerKeys` has `vault: Arc<dyn KeyVault>`, `chain_account: KeyId` under `chain-account/`
(sr25519) and `participant_did: KeyId` under `participant-did/` or `issuer-did/` (ed25519).
`sign_extrinsic` signs governance HTTP/extrinsic payloads; `sign_owner_assertion` signs
chain-owner did:web assertions. Host identity is not a chain-owner key concern: Host runtime keys
are managed by did-sdk and are not `OwnerKeys` entries.

`ChainOwnerConfig` includes mode (`mock`/`centralized`), `owner`, `key_vault`,
`did_vc_storage_path`, `mock_state_path`, `centralized_endpoint`, `chain_endpoint`,
`require_finalized_node`, `cache_ttl_secs`, `policy` and `resolved_password`. It has **no**
scalar trust-root field; the wrapped chain-sdk also has no scalar trust-root setting.
Anchor proof roots come only from the verifying Host's signed `host-trust-roots` document.

`ChainOwnerError` includes `ChainSdk`, `Service {status, code, message}`, `NotChainOwner`,
`InvalidDidSignature`, `DidWebResolution`, `InvalidOperatorSignature`,
`InvalidDelegationSignature`, `InvalidAuthorityDelegation`, `IssuerNotAuthorizedForVcType`,
`ParticipantAlreadyExists`, `KeyNamespaceViolation`, `InvalidArgument`, `OwnerIdentityMismatch`,
`OwnerNotRegistered`, `ParticipantIdMismatch`, `InvalidProof`, `ProofExpired`, `ProofReplay`,
`BindingIdReplay`, `InvalidServiceRoleBinding`, `Unsupported`, `ConfigError`, `SigningFailed`
`PersonProvider {status, code, message}` and `UserRejected`. The Centralized backend maps
known service error codes to these variants;
unknown codes become `Service`. The default proof clock skew is 300 seconds.

## 4. Governance rules

### 4.1 Root and identity

“Owner” is the governance Role of an active `ChainOwner` participant whose operator equals the
service's configured root; it is not a separate Principal class. Construction reads the owner
participant and requires the configured participant id, controller DID and operator to match
(and the role to be `ChainOwner`). Root-managed fields, including `authorized_domains`, use the
root methods; chain-sdk exposes no self-service domain update. The Mock backend acts as the
configured owner and adds no independent caller check beyond proof and state validation; the
Centralized service enforces the caller's signature and root permission.

### 4.2 Governance proofs

`GovernanceProof` is canonical JSON (version 1) and carries a purpose, participant id,
timestamp, optional fields and signature. Purposes and signing inputs:

| Operation | Signing input | Signer |
|---|---|---|
| Participant registration | `ParticipantRegistration-v1`: id, controller DID, operator, role, business types, domains | proof `signer_did` (did:key; did:web controller uses an authenticated method) |
| Operator rotation | `OperatorRotation-v1`: id, new operator, timestamp | new operator (sr25519) |
| Controller DID rotation | `ControllerDidRotation-v1`: id, new controller DID, timestamp | proof `signer_did` for the new controller (same did:web authentication rule) |

Timestamps must be within ±300 seconds. `prepare_registration` returns a normalized challenge
(sorted/deduplicated business types and domains) and the caller must submit that order.
Registration accepts did:web or valid did:key controller DIDs; more than 32 business types or 64
domains is rejected; `business_types` is never authorization. For a did:key controller the proof
`signer_did` must equal the target controller DID. did:web controller resolution
requires the target document's `authentication` relationship; resolution failures map to
`DidWebResolution` and document/signer mismatches to `InvalidDidSignature`. Mock/Embedded
engines do not perform network resolution; a host must inject a controller resolver, otherwise
did:web proofs fail closed. The centralized service consumes successful governance proofs
persistently and atomically with state/audit. Mock keeps a process-local consumed set; Embedded
calls the host's `GovernanceState::consume_proof`. Registration's signing input does not cover
its own timestamp; the proof timestamp is still checked.

### 4.3 Delegated anchoring

Delegated anchoring uses did-sdk `DelegationAuthorization`, not `GovernanceProof`. The chain
owner independently verifies the Ed25519 signature over `DelegationAuthorization-v1`, requires
`issuer_did == signer_did` (did:key), the requested `vc_hash`, timestamp within ±300 seconds,
and delegate DID/operator equal to the owner. It then validates the anchor fields and
`IssuerPolicy` and computes:

```text
input = IssuedVc-v1(issuer_did, subject_did, vc_type, vc_hash)
payload_hash = "blake2b:" + hex(BLAKE2b-256(input))
```

The record is an `IssuedVc` anchor, submitter = chain owner, `issuer_did` = delegated issuer,
`delegated_by_did` = owner controller DID. `IssuerPolicy` checks VC type only (allow-all or an
explicit allowed list), not issuer DID.

## 5. Service registry, role bindings and HostBindings

`ServiceRegistryAdmin` governs stable `did:web` ServiceIDs and their role bindings and
HostBindings. `register_service` accepts an optional display-only `service_name`; it is 1..=128
trimmed characters with no control characters and never enters ServiceID derivation, signing or
authorization. Service registry operations are root or an approved platform authority for the
service kind/service id.

`approve_platform_authority` takes a root-signed `AuthorityDelegation` v2 `platform_record`:
claims name the root/governance SS58 issuer, delegate operator SS58, stable
`delegate_participant_id`, `service_kind` (`base_gateway`/`advanced_platform`/`chain_owner`),
`scope_id` and issuer Host. Centralized verification requires the issuer to equal the configured
root, the participant mapping to match, an active participant `PrincipalHostBinding`, and the
AD B currentness context; it stores the full credential. Platform use also requires an active
participant HostBinding; revoking it disables scoped operations even though the authority record
remains active. `platform_record` has no embedded expiry, the record active flag is the online
revocation state and no public deactivate route exists. Mock verifies credential proofs, root
issuer and `platform_record` mode but not participant/HostBinding state.

`register_service_role_binding` takes a did-sdk `ServiceIdentityBinding` (profile
`credential.service-identity-binding/v2`). Claims carry `binding_id`, `service_id`, full
`verification_method`, `role`, `scope`, `authority_kind`, `authority`, `issued_at`,
`valid_from`, `valid_until`, `epoch` and `issuer_host` (HostRef); proofs cover the chain-account
authority and the issuing Host. `role` is `service` (scope absent) or `issuer` (scope
non-empty). `binding_id` is globally single-use. The verifier checks the credential authority
and Host proofs, the service being active, and resolves the live did:web document (id, method,
controller, relationship) before storing the binding. Several active bindings may share a
role/scope only with distinct verification methods; re-registering an active method is
rejected. When `[host_bindings].enabled`, it also requires an active Service HostBinding for the
credential's exact `issuer_host` (host_id + current `host_key_binding_hash`) and a current active
HostIdentityAnchor; “some host of the service” is not enough. The role binding itself has no
host field. The production profile requires both `[host].enabled` and
`[host_bindings].enabled`.

Service HostBinding methods map to the Centralized routes:

- `offer_service_host_binding` → `POST /service-host-bindings/offer` (operation
  `offer_service_host_binding`), returning unsigned `HostBindingClaims`;
- `issue_service_host_binding` → `POST /service-host-bindings` (`issue_service_host_binding`),
  taking claims and a Host-signed `host_acceptance` and returning the signed
  `PrincipalHostBinding`;
- `service_host_binding_status` → unsigned `GET
  /service-host-bindings/{binding_hash}/status`;
- `revoke_service_host_binding` → `POST /service-host-bindings/{binding_hash}/revoke`;
- participant equivalents use `/participant-host-bindings/...` and the matching operation
  names, and are root-only.

The SDK signs only the request authentication envelope with the owner `chain-account/` key. It
does not sign Host acceptance or the authority proof; the target Host signs acceptance with its
HostContext, and the centralized chain-owner service signs as the HostBinding authority. The
caller must be root or the matching approved platform authority for a Service HostBinding;
Participant issuance/revocation requires root. The Mock backend and backends without this
authority return `ChainOwnerError::Unsupported`. Response/claim types are
`chain_sdk::did_sdk::host::{HostBindingClaims, HostExecutionProof, PrincipalHostBinding}` and
`chain_owner_sdk::HostBindingStatus`. The unsigned status read is discovery; the attestation
endpoint `/services/{service_id}/host-bindings/{host_id}/attested` is defined by the
Centralized contract and is what a signer requires for the exact HostRef.

Mock service registry state is test-only: process-local, not persisted with chain-sdk Mock
state, no root/platform-authority position checks, and no participant HostBinding state. The
Centralized service consumes `binding_id` durably and globally across services and restarts;
the Mock backend consumes it process-locally.

`ServiceRegistryAdmin::service_identity` is an unsigned discovery read. This crate adds no
attestation verification; consumers must use chain-sdk `service_identity_attested` with
explicit `AnchorProofRoots` and did-sdk verification, or `ServiceSigner` (which requires
trust roots, expected authority, positive minimum epoch and HostRef every sign). The two
external contracts define the wire shapes of `ServiceIdentityBinding` and ServiceSigner.

### 5.1 Person Provider Registry (v0.9)

The Person Provider Registry is chain-owner's list of available/default identity providers. It is
**not** a Person ledger and stores no PersonID, addresses, PersonIdentityCredential or profile
data. Service trust stays independent: `accepted_provider_ids`/`minimum_assurance` are Service
policy and are not derived from registry membership or from the default flag. The registry's
shared pure rules live in `chain_owner_sdk::person_provider`; the Mock backend and the
centralized service transition layer call the same rules.

- `provider_id` is a stable identifier: a canonical bare did:web ServiceID is recommended;
  otherwise 1..=128 ASCII letters/digits with internal `.`, `_` or `-` (the static segments
  `default` and `attested` are reserved). `service_id` is a canonical bare did:web ServiceID.
  `verification_method` is a full DID URL under `service_id`. `display_name` is 1..=128 trimmed
  characters; `assurance` is 1..=16 distinct values (normalized sorted); `auth_endpoint` is an
  absolute http(s) URL of at most 2048 bytes; optional `auth_metadata` is a Provider-level JSON
  object of at most 4096 serialized bytes; `valid_until` (when present) must be greater than
  `valid_from`. Validation failures are `INVALID_PERSON_PROVIDER`.
- Registration creates `state=active`, `default=false`, `revision=1` and
  `created_at=updated_at=block_time`. A duplicate `provider_id`, including a revoked one, is
  `PERSON_PROVIDER_ALREADY_EXISTS`; provider identifiers are never reused.
- `revision` starts at 1 and increments by 1 on every state-changing write. `update` replaces
  metadata, never `provider_id` or `state`; `suspend`/`activate` move between active and
  suspended; `revoke` is terminal; `set_default` requires an active provider inside its validity
  window and clears the previous default. Suspend/revoke clear the default flag; an update whose
  validity window makes a default inactive also clears it. At most one record can be default.
- All write methods accept an optional `expected_revision`. It is compare-and-set: when present
  it must equal the current revision for a state-changing write, else
  `PERSON_PROVIDER_REVISION_CONFLICT`. An update identical to the current metadata and a
  lifecycle/default command already in the desired state are unchanged no-ops: revision and
  `updated_at` stay, `expected_revision` is not checked, and the Centralized service skips
  persistence, audit, event and request-nonce consumption.
- `person_providers()` lists only records that are active and currently inside their validity
  window. `person_provider(id)` returns any state. `default_person_provider()` returns `Some`
  only for an active default (the Centralized backend maps 404
  `PERSON_PROVIDER_DEFAULT_NOT_FOUND` to `None`). These SDK reads are unsigned discovery;
  consumers must use the Centralized attestation endpoints (`PersonProviderAttestation-v1`,
  `PersonProviderListAttestation-v1`) and the chain-sdk/chain-owner evidence path with their own
  trusted AnchorProof roots. This crate adds no attestation verification.
- In Centralized mode every write is root/ChainOwner-signed and enforced by the service; state,
  audit, snapshots and invariants are durable. In Mock mode the registry is process-local (not
  persisted with chain-sdk Mock state), the configured owner acts as caller, and the same pure
  validation/revision/default rules apply.

## 6. Wire encoding and limits

In Centralized mode, `did_signature`, `new_operator_signature`, `new_did_signature` and
`authorization_signature` are lowercase hex of proof bytes; `approve_platform_authority` sends
the full `AuthorityDelegation` v2 credential object. `DelegatedAnchorRequest` uses the hex of
`DelegationAuthorization::to_bytes()`. Raw signatures remain bytes in the Rust API; request
signatures and canonical JSON belong to the centralized service contract.

The crate provides no VC storage, HTTP endpoints, persistence, audit, events, snapshots or
process lifecycle. It owns no anchor proof signing or trust roots and does not verify
participant/service attestations. It has no Chain backend; HostBindings are implemented by the
Centralized backend only; Mock returns `Unsupported`. Host identity and its did:key rules
belong to did-sdk. Service-registry and governance state are host responsibilities.

## 7. Six-document core

- [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.en.md) — lead model.
- [Centralized Chain Service Contract](CentralizedChain-Service-Contract.md) — routes, authority,
  wire signatures, record proofs and snapshots.
- [chain-sdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md) — ChainSdk trait, ServiceSigner, attested reads, VC/SD.
- [did-sdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) — Host runtime, trust roots, AnchorVerifier, local wallet.
- [Identity Backup and Host Migration Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.md) — Person encrypted backup and new-Host migration (normative draft, not implemented).
