# ChainOwnerSdk Interface Contract (v0.1 current; M3 target v0.2 in §10)

| Item | Value |
|---|---|
| Package | `chain-owner-sdk` v0.3.0 (M3 target; release candidate) |
| Status | v0.3.0 M3 supplement (M1/M2 not production; no v0.1 compatibility requirement). Progress: direct did-sdk/keyvault dependencies removed (consume chain-sdk re-exports); centralized service supports subject/public_payload and G9 domain checks; G8 attestation endpoint/proof implemented with seed or KeyVault-backed signer. Gateway/trust-root integration remains. M3 Self Identity supplement included (2026-12-17). |
| Dependencies | `chain-sdk` v0.3.0 (did-sdk 0.4.0, keyvault-core 0.3.0; local path during M3 integration) |
| Design inputs | DID+VC trust-chain architecture, ChainOwnerSdk specification |
| Change rule | M3 v0.2.0 may break v0.1 directly (no migration/compat layer); compatibility freeze starts at M3 |

## 1. Scope and Boundaries

`chain-owner-sdk` is a library for the chain owner (identity service provider):

- wraps an `Arc<dyn ChainSdk>` whose role is fixed to `Issuer`, reusing anchor reads/writes,
  participant queries, DID resolution and events;
- adds governance: participant registration/deactivation, anchor-type registration,
  operator rotation, forced controller-DID rotation and delegated anchoring;
- manages the chain owner's `chain-account/` (sr25519), `participant-did/` (ed25519) and
  `attestation/` (ed25519 G8 signer) key namespaces; service/issuer identity keys are managed
  by chain-sdk, not by chain-owner-sdk;
- does not store VCs (VC storage belongs to `did-sdk`);
- does not add governance methods to `chain_sdk::ChainSdk`;
- does not start a runtime or assume a process shape; it can be embedded in the
  centralized service or a future chain-owner node.

Three authorization layers:

1. **SDK/configuration**: the owner participant has `chain_role == ChainOwner` and is active.
2. **Proof**: signatures, timestamps and target ids for the new participant, new operator,
   new controller DID or user A.
3. **Submission**: the service checks `operator == root_controller`; the chain checks the
   extrinsic signer.

`business_types` never participates in any of these checks.

### 1.1 Layer contract (normative, M3)

`chain-owner` is the **chain-anchor side / full set** of the nested stack:

```text
chain-owner / chain-owner-sdk  -> chain-sdk -> did-sdk -> keyvault-core
```

Rules:

1. `chain-owner` contains `chain-sdk`; `chain-owner-sdk` is the governance facade and must not
   duplicate chain access.
2. Direct `did-sdk` / `keyvault-core` dependencies are **not** part of the target architecture:
   types needed by chain-owner must come through `chain-sdk` re-exports. (Current v0.1 has direct
   did-sdk/keyvault dependencies in `chain-owner-sdk` and the centralized service; see §10 gap
   O-G1.)
3. `chain-owner` is the anchor authority/governance side. A gateway is an `Issuer` participant /
   access proxy, not the owner of anchor records.
4. `chain-owner` must not depend on `chain-sdk` internals to bypass its public facade.
5. A user-side SDK does not call chain-owner directly; it reaches it through its gateway's
   chain-sdk access layer.

## 2. Public Trait

```rust
#[async_trait]
pub trait ChainOwnerSdk: Send + Sync {
    fn chain_sdk(&self) -> &Arc<dyn ChainSdk>;

    fn owner_participant_id(&self) -> u32;
    fn owner_controller_did(&self) -> &str;
    fn owner_operator(&self) -> &str;

    async fn register_participant(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
        did_signature: &[u8],
    ) -> Result<u32, ChainOwnerError>;

    async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError>;
    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError>;

    async fn update_operator(
        &self,
        participant_id: u32,
        new_operator: &str,
        new_operator_signature: &[u8],
    ) -> Result<(), ChainOwnerError>;

    async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainOwnerError>;

    /// `authorization_signature` is `did_sdk::DelegationAuthorization::to_bytes()`.
    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError>;

    // v0.1 additive extensions
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;

    async fn prepare_registration(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError>;

    async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError>;
}
```

Factory:

```rust
pub async fn build_chain_owner_sdk(
    config: &ChainOwnerConfig,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;
```

Concrete helpers used by tests and embedders:

```rust
pub fn build_mock_chain_owner_sdk_with_state(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
    state: chain_sdk::MockState,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;

pub async fn build_centralized_chain_owner_sdk_with_vault(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;
```

## 3. Types

### 3.1 `OwnerIdentity`

```rust
pub struct OwnerIdentity {
    pub participant_id: u32,
    pub controller_did: String, // did:web or did:key; AIMail service participants use did:key/IssuerDID
    pub operator: String,       // SS58
}
```

Construction reads the participant record and verifies that the id, controller DID and
operator match, that `chain_role == ChainOwner`, and that the record is active.
Failures: `OwnerIdentityMismatch`, `NotChainOwner`, `OwnerNotRegistered`.

### 3.2 `GovernanceProof` (registration / operator rotation / DID rotation)

```rust
pub struct GovernanceProof {
    pub version: u8,                    // 1
    pub purpose: ProofPurpose,
    pub signer_did: Option<String>,     // did:key for DID-based proofs
    pub participant_id: u32,
    pub timestamp: u64,
    pub controller_did: Option<String>,
    pub new_operator: Option<String>,
    pub new_controller_did: Option<String>,
    pub did_web_doc_hash: Option<String>,
    pub signature: Vec<u8>,
}

pub enum ProofPurpose {
    ParticipantRegistration,
    OperatorRotation,
    ControllerDidRotation,
}
```

Encoding: UTF-8 bytes of `chain_sdk::canonical_json`; use
`GovernanceProof::to_bytes/from_bytes`.

Timestamp window: ±300 seconds by default (service-configurable).

Replay protection: governance requests are timestamped. A persistent consumed-proof
cache is **not implemented in v0.1**; hosts that require strict replay rejection must add
one in v0.2.

### 3.3 `RegistrationFields` / `RegistrationChallenge`

```rust
pub struct RegistrationFields {
    pub participant_id: u32,
    pub controller_did: String,
    pub operator: String,
    pub chain_role: ChainRole,
    pub business_types: Vec<BusinessType>,
    pub authorized_domains: Vec<String>,
}

pub struct RegistrationChallenge {
    pub participant_id: u32,
    pub signing_input: Vec<u8>,
    pub business_types: Vec<BusinessType>,
    pub authorized_domains: Vec<String>,
    pub expires_at: u64,
}
```

`prepare_registration` sorts and deduplicates `business_types` by stable string and
`authorized_domains`; `signing_input` uses the normalized order. The caller must sign the
returned bytes and submit the same order.

### 3.4 Delegation Authorization (`did_sdk::DelegationAuthorization`)

```rust
pub struct DelegationAuthorization {
    pub version: u8,                 // 1
    pub vc_hash: String,             // did_sdk::anchor_payload_hash(&vc)
    pub delegate_did: String,        // chain owner did:web
    pub delegate_operator: String,   // chain owner SS58
    pub timestamp: u64,
    pub signer_did: String,          // user A did:key
    pub signature: Vec<u8>,          // Ed25519 over DelegationAuthorization-v1
}
```

Holder flow:

```text
vc_hash = did_sdk::anchor_payload_hash(&vc)
auth = sdk.sign_delegation_authorization(vc_hash, owner_did, owner_operator, now)
authorization_signature = auth.to_bytes()
```

Chain-owner verification:

1. `DelegationAuthorization::from_bytes`;
2. validate version/fields, `signer_did == issuer_did`, and `vc_hash`;
3. validate `delegate_did == owner.controller_did` and `delegate_operator == owner.operator`;
4. validate the timestamp window;
5. independently verify `DelegationAuthorization-v1` with the `signer_did` key;
6. compute the D4 `payload_hash` and submit the anchor.

## 4. Signing Objects

The only implementation is `keyvault_core::signing_input::*`.

| Operation | Input | Signer |
|---|---|---|
| Registration | `ParticipantRegistration-v1` (id, DID, operator, role, business types, domains) | New participant `did:key` |
| Operator rotation | `OperatorRotation-v1` (id, new operator, timestamp) | New operator sr25519 |
| DID rotation | `ControllerDidRotation-v1` (id, new DID, timestamp) | New DID `did:key` |
| Delegated anchor | `DelegationAuthorization-v1` (vc_hash, delegate DID, delegate operator, timestamp) | User A `did:key` |

Delegated-anchor `payload_hash` (D4):

```text
input = issued_vc_v1(issuer_did, subject_did, vc_type, vc_hash)
payload_hash = "blake2b:" + hex(BLAKE2b-256(input))
```

## 5. Wire Encoding

In HTTP JSON:

- `did_signature`, `new_operator_signature`, `new_did_signature` and
  `authorization_signature` are **lowercase hexadecimal** strings of raw bytes;
- `DelegatedAnchorRequest.authorization_signature` is the hex of
  `DelegationAuthorization::to_bytes()`;
- signatures stored on-chain or in the service remain raw bytes.

## 6. Configuration

```toml
[chain_owner_sdk]
mode = "centralized"          # mock / centralized / chain

[chain_owner_sdk.owner]
participant_id = 0
controller_did = "did:web:identity.example.com:chain-owner"
operator = "5GrwvaEF..."

[chain_owner_sdk.key_vault]
scheme = "file-keystore"
path = "./chain-owner-keys"
password_env = "CHAIN_OWNER_KEYSTORE_PASSWORD"
password_file = "./chain-owner-keys/password"
allow_auto_generate_password = false

[chain_owner_sdk.key_vault.keys]
operator = "chain-account/<SS58>"
participant_did = "participant-did/did_key_<...>"

[chain_owner_sdk.chain_sdk]
cache_ttl_secs = 300
[chain_owner_sdk.chain_sdk.did]
vc_storage_path = "./chain-owner-vc-store"

[chain_owner_sdk.centralized]
endpoint = "http://127.0.0.1:8080"

[chain_owner_sdk.chain]
endpoint = "wss://rpc.identity-chain.com:9944"
require_finalized_node = true

[chain_owner_sdk.policy]
allow_all_issuers = true
```

`build_key_vault` opens the vault exactly once. The inner `Issuer` is built with
`build_*_with_vault`; the Mock backend uses
`build_mock_chain_sdk_with_state_handle_and_vault`. The AccountId32 of
`[owner].operator` must equal the AccountId32 in `key_vault.keys.operator`.

## 7. Backends

| Capability | Mock | Centralized | Chain (v0.1 POC) |
|---|---|---|---|
| `chain_sdk()` reads | Shared `MockStateHandle` | chain-sdk HTTP | subxt health; storage returns `Unsupported` |
| Governance writes | Shared state + `persist()` | Signed HTTP | Role gate, then `Unsupported` |
| Delegated anchor | Shared state | Signed HTTP | `Unsupported` |
| Owner identity check | Auto-seeded when empty; otherwise read | `get_participant` | Trust configuration (`owner_verified=false`) |
| Events | External writes do not emit events | WebSocket | Block events |

## 8. Errors

Defined in `crates/chain-owner-sdk/src/error.rs`. Key mappings:

| Condition | Error |
|---|---|
| Not ChainOwner / root mismatch | `NotChainOwner` |
| DID proof failure | `InvalidDidSignature` |
| Operator proof failure | `InvalidOperatorSignature` |
| Delegation proof failure | `InvalidDelegationSignature` |
| VC type not authorized | `IssuerNotAuthorizedForVcType` |
| Duplicate DID/operator | `ParticipantAlreadyExists` |
| Expired proof | `ProofExpired` |
| Replayed proof | `ProofReplay` |
| Namespace misuse | `KeyNamespaceViolation` |
| Structured service error | `Service { status, code, message }` |
| Chain backend write | not shipped in M3 (M4) |

## 9. Acceptance

| ID | Status | Notes |
|---|---|---|
| O1 Interface completeness | ✅ | Trait, types and errors frozen |
| O2 M3 backends | ✅ | Mock/Centralized; chain backend is M4 |
| O3 Cross-backend semantics | ⚠️ | Mock/Centralized each pass; cross-backend cases in e2e |
| O4 Reuse of chain-sdk | ✅ | Reads and anchor writes delegated |
| O5 Owner identity | ✅ | Mock auto-seed; Centralized startup check |
| O6 Two keys | ✅ | Namespace rejection tests |
| O7 Governance authorization | ✅ | Mock and service permission tests |
| O8 Three-part binding | ✅ | Proof + root + bidirectional indexes |
| O9 Registration fields | ✅ | Five fields + indexes |
| O10 Operator rotation | ✅ | New-operator proof + root |
| O11 Forced DID rotation | ✅ | New-DID proof + root |
| O12 `business_types` not used for authorization | ✅ | Unit + service permission tests |
| O13 Delegation signature | ✅ | did-sdk parsing + independent verification |
| O14 Delegated anchor fields | ✅ | Mock + service e2e |
| O15 Delegation eligibility | ✅ | Configurable allowlist |
| O16 Internal key management | ✅ | No key code in applications |

---

## 10. M3 Target (v0.2.0 — implemented in working tree)

Target: `chain-owner-sdk`/`chain-owner` v0.2.0 on **chain-sdk v0.2.0 / did-sdk 0.3.0 /
keyvault-core 0.3.0**, remaining on the centralized service backend (real chain/HA remains M4).

| ID | Change | Reason / status |
|---|---|---|
| O-G1 | Consume `did-sdk` and `keyvault-core` **only through `chain-sdk` re-exports**; remove direct dependencies from `chain-owner-sdk` and `centralized-chain-service` | Enforce §1.1 nesting and one version line. Current gap: Cargo.toml/lock and README carry direct did-sdk/keyvault dependencies. |
| O-G2 | Upgrade to chain-sdk v0.2.0; support `AnchorType::KeyEncryption` and `AnchorRecord.public_payload` in governance/write paths | AIMail M3 requires KeyEncryption anchors and enc_pub payload (Q31/Q33). Current v0.1 cannot carry public_payload. |
| O-G3 | Implement a verifiable anchor read proof (chain-owner attestation) (G8, decision = A) | **Required.** Add a dedicated Ed25519 service attestation key (keyvault-backed; trust root pinned by SDKs); read API returns `AttestedAnchor { anchor_json, proof }` with nonce binding; gateway passes SDK nonce; unsigned GET remains internal/admin. Gateway cannot alter or replay. |
| O-G4 | Enforce `authorized_domains` for domain-scoped anchors (EmailBinding/DomainControl/KeyEncryption) (G9, decision = A) | **Required.** Add typed `AnchorSubject` (`Email`/`Domain`), persist it on the anchor record, and reject scoped submissions outside the issuer's `authorized_domains` with `DOMAIN_NOT_AUTHORIZED` (empty = no scoped permission). Subject is issuer-declared; preimage content is not parsed (issuer-trust limitation explicit). |
| O-G5 | Provide repeatable onboarding/bootstrap for anchor types and Issuer participants (test genesis + root governance path) | Needed for M3.0b; current repo has runtime scripts but no participant/anchor-type bootstrap. |
| O-G6 | Version line and docs: README/contract headers to chain-sdk v0.2.0 / did-sdk 0.3.0; no second did-sdk version; did-sdk 0.3.0 is the unified base SDK, chain-sdk v0.2.0 is its service-side superset (chain-owner consumes chain-sdk re-exports only) | Current README/contracts still show chain-sdk v0.1.1 / did-sdk v0.2.1. |
| O-G7 | Freeze validation before implementation | Cross-repo compile/wire/integration tests per AIMail M3 spec validation gate (attestation vectors, nonce/replay, domain negative, public_payload). No freeze until evidence passes. |

Acceptance for O-G1–O-G7 is to be added when v0.2.0 is cut. The M3 target is **centralized only**;
`Chain` backend/HA/decentralized governance remains M4.

## 11. M3 Self Identity supplement (normative)

This supplement is part of chain-owner-sdk v0.2.0 / chain-owner v0.2.0. It adds service
identity governance and the did:key participant path decided in the Self Identity M3
supplement. It does not add HA execution.

### 11.1 Registry authority and access

- **chain-owner is the authoritative service registry** (D7). chain-owner-sdk is its governance
  facade.
- `root`/governance approves a platform authority by its existing SS58 chain account/operator
  identity (D3). The platform authority may register/revoke service identities within its scope.
- All service registry mutations are chain-account authorized; delegation/binding credentials use
  the single `SelfIdentityBinding-v1` format defined by chain-sdk (D15).
- Applications access service identity through chain-sdk (runtime/read/verify) or chain-owner-sdk
  (governance); they do not access a private registry. chain-owner-sdk does not directly depend
  on chain-owner internals to bypass chain-sdk's facade.
- ServiceID values remain the existing system_id/platform_id/service_id mapping (D13).

### 11.2 Service registry types

```rust
pub struct ServiceAuthorityRecord {
    pub authority_id: String,
    pub operator: String,       // SS58 chain account approved by root
    pub service_kind: chain_sdk::ServiceKind,
    pub scope_id: String,       // platform_id/system_id scope where applicable
    pub active: bool,
}

pub struct ServiceRegistryRecord {
    pub service_id: String,
    pub service_kind: chain_sdk::ServiceKind,
    pub state: chain_sdk::ServiceIdentityState,
    pub issuer_did: Option<String>,
}
```

The canonical service identity record and binding types are the chain-sdk types
(`ServiceIdentity`, `ServiceDidBinding`, `ServiceKind`, `ServiceDidRole`). chain-owner-sdk
re-exports or references them; it must not define a second service identity model.

### 11.3 Governance operations

```rust
#[async_trait]
pub trait ServiceRegistryAdmin: Send + Sync {
    async fn approve_platform_authority(
        &self,
        operator: &str,
        service_kind: chain_sdk::ServiceKind,
        scope_id: &str,
        authority_signature: &[u8],
    ) -> Result<ServiceAuthorityRecord, ChainOwnerError>;

    async fn register_service(
        &self,
        service_id: &str,
        service_kind: chain_sdk::ServiceKind,
    ) -> Result<ServiceRegistryRecord, ChainOwnerError>;

    async fn register_service_did(
        &self,
        service_id: &str,
        did: &str,
        role: chain_sdk::ServiceDidRole,
        credential: &chain_sdk::SelfIdentityBinding,
    ) -> Result<(), ChainOwnerError>;

    async fn revoke_service_did(
        &self,
        service_id: &str,
        did: &str,
    ) -> Result<(), ChainOwnerError>;

    async fn revoke_service(
        &self,
        service_id: &str,
    ) -> Result<(), ChainOwnerError>;

    async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<chain_sdk::ServiceIdentity, ChainOwnerError>;
}
```

- `ServiceRegistryAdmin` is a supertrait of `ChainOwnerSdk`; the methods are available on the
  normal `Arc<dyn ChainOwnerSdk>` returned by the builders.
- Root may perform all operations; a platform authority may perform operations only within the
  service_kind/scope_id approved by root.
- `register_service_did`/`register_service` validate the SS58 credential signature, authority,
  role, scope, epoch, validity and revocation state before writing; an unregistered/revoked
  authority is rejected.
- IssuerDID uniqueness per active ServiceID is enforced; an IssuerDID and ServiceDID cannot share
  a key or be interchanged.
- Each mutation records the operator/authority, credential id, reason and epoch for audit and
  history; historical issuer records are retained for old anchors.
- `service_identity` is a governance read; runtime reads use chain-sdk
  `ServiceIdentityManager`.

### 11.4 Participant did:key (D5/D10)

- `ParticipantRecord.controller_did` may be `did:web` or `did:key`.
- AIMail service participants use did:key/IssuerDID; D10 provides **no AIMail did:web
  compatibility path**. Generic chain-owner `did:web` support may remain for non-AIMail
  participants.
- `register_participant`, controller-DID rotation and proof validation must accept a valid
  did:key controller and validate the corresponding DID proof; did:key participant registration
  is not a second participant record type.
- chain-account/operator authorization remains separate from the controller DID; root SS58
  signatures remain the governance root (D3).
- G8 attestation signer is a dedicated did:key in `attestation/`, independent of the IssuerDID
  and participant controller DID; it must not be reused for anchor issuance.

### 11.5 ServiceID on anchors (D11)

- chain-owner accepts `AnchorRecord.service_id: Option<String>`.
- For AIMail M3 `EmailBinding`, `KeyEncryption`, and `DomainControl` anchors, chain-owner
  requires `service_id` on create and validates issuer/authority-to-ServiceID authorization.
- Generic anchors may omit `service_id`.
- `service_id` is included in the anchor JSON returned for G8 attestation; it does not change
  chain-sdk payload preimage/hash semantics in this version.
- chain-owner rejects an unregistered, revoked, or scope-mismatched service_id.

### 11.6 G8 signer and trust root

- G8 signer is an independent did:key from the `Attestation` KeyVault namespace.
- It is separate from chain-owner root, chain-account, IssuerDID, ServiceDID, and participant
  controller DID.
- The G8 `attestation_trust_root` is the dedicated signer DID. Rotation requires explicit trust
  root update; signing does not use the IssuerDID.

### 11.7 Reserved HA/client binding interfaces

- The chain-sdk types `ServiceInstanceBinding`, `ClientServiceBinding` and `ServiceBindingState`
  are frozen for future use; chain-owner-sdk does not implement leader/HA/client binding
  migration in this M3 supplement.
- chain-owner retains service/issuer history but does not perform resource migration between
  ServiceIDs.

### 11.8 Acceptance

- root/platform-authority scope and SS58 credential authorization tests;
- service registry register/revoke/history tests;
- did:key and IssuerDID participant registration/validation tests;
- AIMail path has no did:web compatibility;
- service_id required for AIMail anchor types and rejected when unauthorized/revoked;
- independent G8 did:key signer/trust-root tests;
- no HA/client-binding implementation delivered.
