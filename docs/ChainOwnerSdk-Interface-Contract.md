# ChainOwnerSdk Interface Contract (v0.7.0)

| Item | Value |
|---|---|
| Package | `chain-owner-sdk` v0.7.0 |
| Position | Governance library above `chain-sdk`; embedded by host services |
| Dependencies | `chain-sdk` v0.7.0; `did-sdk` v0.7.0 (including its `keyvault-core` module) is reached only through `chain-sdk` re-exports |
| Form | Library crate; no binary, runtime, HTTP server or database |
| Trust model | [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.md) is authoritative for the cross-contract concepts of Principal, Key, Role, Credential, Anchor, VC and Proof. This contract remains authoritative for the chain-owner-sdk interface. |
| Baseline | **v0.7.0, 2026-12-26 v8 baseline** — HostID = HostDID = Ed25519 did:key; HostRef = host_id + host_key_binding_hash; Host-signed `host-trust-roots`; ServiceID = did:web with ServiceRoleBinding and live Service HostBinding; HostLicense v2. Baseline reference: `2026-12-24-did-sdk-store-and-verification-foundation.md` §0.1 (2026-12-26 v8 amendment); execution evidence: `2026-12-25-did-sdk-v8-execution-status.md`. |

**Trust-model position.** A participant is a Principal identified by `participant_id`; its
`controller_did` and `operator` (SS58) are current key expressions used in different Roles.
`root` and `platform authority` are Roles, not additional Principal types. Governance proof
envelopes, operator/controller signatures and platform-authority delegation signatures are
Proofs carried by credentials/requests; they are not themselves Credentials. The independent
anchor proof signer belongs to the centralized service and is not an `OwnerKeys` key.

## 1. Position and Boundaries

`chain-owner-sdk` is the chain owner's governance SDK:

- it wraps an `Arc<dyn ChainSdk>` whose role is fixed to `Issuer`, and reuses that
  instance for chain reads, participant and DID queries, anchors and events;
- it adds chain-owner governance: participant registration and deactivation,
  anchor-type registration, operator rotation, forced controller-DID rotation and
  delegated anchoring;
- it manages the chain owner's two key namespaces: `chain-account/` (sr25519) and
  `participant-did/` (ed25519);
- it adds service-registry governance, governance proof envelopes and a
  host-embeddable governance engine.

The crate does not:

- store verifiable credentials; VC storage belongs to `did-sdk`;
- define HTTP routes, or own request authentication, persistence, audit, events,
  snapshots, service state or process lifecycle;
- duplicate chain access or add governance methods to `chain_sdk::ChainSdk`;
- own the anchor proof signer, endpoint or trust roots. Signing belongs to the centralized
  service and trust roots belong to each verifying Host's signed `host-trust-roots` document;
  `OwnerKeys` has no anchor proof signing key.

Layering:

```text
chain-owner-sdk -> chain-sdk -> did-sdk (including the keyvault-core module)
```

`did-sdk` (and its embedded `keyvault-core` module) is not a direct dependency of this
crate or of the centralized service's architecture. Types are consumed through
`chain_sdk::did_sdk` / `chain_sdk::keyvault_core` and re-exported by this crate.
The only governance backends are Mock and Centralized; there is no Chain backend.

chain-owner-sdk v0.7.0 pins chain-sdk v0.7.0 / did-sdk v0.7.0. The 2026-12-26 v8 baseline
adds did:web ServiceID role bindings (`ServiceRoleBinding`; credential profile
`credential.service-identity-binding/v2`), Service/Participant HostBinding administration,
the attested Service HostBinding read, optional display metadata `service_name`, and
HostID = HostKey did:key HostRef handling. did-sdk v0.7.0 has HostRuntime/HostContext
(HostState v2, HostKeyBinding v2, HostExecutionProof v2, `host-trust-roots`) and no
`SelfIdentity`; this crate does not manage local Host identity state.

The SDK defines governance operations and rules. The host service defines transport,
HTTP request authentication, persistence, audit, events, snapshots, permissions and
process shape; see `CentralizedChain-Service-Contract.md` for those endpoints and
their authorization.

## 2. Two Public Surfaces

### 2.1 Standalone governance API: `ChainOwnerSdk`

`build_chain_owner_sdk` returns `Arc<dyn ChainOwnerSdk>`. Callers use the trait for
governance calls:

- **Mock**: operations run against an in-process `chain-sdk` mock state shared with
  the caller.
- **Centralized**: governance calls are owner-signed HTTP requests to the centralized
  service (the SDK does not implement that server); reads and self anchor writes use
  the wrapped `chain-sdk` Centralized client.

### 2.2 Embedded governance: `GovernanceRules` + `AuthorizedEmbedded` + `GovernanceState`

`GovernanceRules<S: GovernanceState>` runs the shared validation and record-building
rules against a host-supplied state adapter. It is a low-level rule engine: it
performs no I/O, key access, audit or HTTP by default and does not authenticate
callers. A host may inject a `ControllerDidResolver` for did:web controller proof
binding; without one, did:web registration/rotation fails closed. Hosts must enforce
authentication/authorization before invoking its write methods.

`AuthorizedEmbedded<S: GovernanceState>` wraps `GovernanceRules` with a
`GovernanceActorProvider`. Every governed write obtains the current actor from the
provider and verifies, against host state, that it is an active `ChainOwner` whose
operator equals the configured owner operator. The host implements the provider from
its authenticated transport context and must not trust self-reported caller data.
The host still implements `GovernanceState` and owns persistence, transactions, keys,
audit and HTTP. For did:web controller proofs the host injects a resolver with
`GovernanceRules::with_controller_resolver` or
`AuthorizedEmbedded::with_controller_resolver`; without it, did:web registration and
controller rotation fail closed with `DidWebResolution`. `GovernanceState` requires
`consume_proof(proof_hash)`; the rules engine
calls it after cryptographic/authorization checks and before applying a governed
mutation. A duplicate must return `ChainOwnerError::ProofReplay`, and the host must make
consumption durable and atomic with the state mutation. `GovernanceRules::sign_owner_assertion`
returns `Unsupported`; the host must sign with its own KeyVault.

Both surfaces use the same public pure modules (`governance`, `proof`, `types`,
`wire`). The centralized service links this crate and applies those governance/proof
rules in-process; it does not make HTTP calls to its own governance routes.

## 3. Public Surface

### 3.1 Traits

```rust
#[async_trait]
pub trait ServiceRegistryAdmin: Send + Sync {
    async fn approve_platform_authority(
        &self,
        credential: &chain_sdk::did_sdk::AuthorityDelegation,
    ) -> Result<ServiceAuthorityRecord, ChainOwnerError>;

    async fn register_service(
        &self,
        service_id: &str,
        service_name: Option<&str>,
        service_kind: chain_sdk::ServiceKind,
    ) -> Result<ServiceRegistryRecord, ChainOwnerError>;

    async fn register_service_role_binding(
        &self,
        credential: &chain_sdk::did_sdk::ServiceIdentityBinding,
    ) -> Result<chain_sdk::ServiceRoleBinding, ChainOwnerError>;

    async fn revoke_service_role_binding(
        &self,
        service_id: &str,
        verification_method: &str,
    ) -> Result<(), ChainOwnerError>;
    async fn revoke_service(&self, service_id: &str) -> Result<(), ChainOwnerError>;
    async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<chain_sdk::ServiceIdentity, ChainOwnerError>;

    async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainOwnerError>;

    async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainOwnerError>;

    async fn service_host_binding_status(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError>;

    async fn revoke_service_host_binding(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError>;

    async fn offer_participant_host_binding(
        &self,
        participant_id: u32,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainOwnerError>;

    async fn issue_participant_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainOwnerError>;

    async fn participant_host_binding_status(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError>;

    async fn revoke_participant_host_binding(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError>;
}

#[async_trait]
pub trait ChainOwnerSdk: ServiceRegistryAdmin + Send + Sync {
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

    async fn deactivate_participant(&self, participant_id: u32)
        -> Result<(), ChainOwnerError>;
    async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainOwnerError>;
    async fn register_anchor_type(&self, anchor_type: AnchorType)
        -> Result<(), ChainOwnerError>;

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

    /// `authorization_signature` is `chain_sdk::did_sdk::DelegationAuthorization::to_bytes()`.
    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError>;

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

`ServiceRegistryAdmin` is a supertrait of `ChainOwnerSdk`, so all registry methods are
available on the `Arc<dyn ChainOwnerSdk>` returned by the builders. `did_signature`,
`new_operator_signature`, `new_did_signature` and `authorization_signature` carry raw
bytes; wire encodings are described in §5.

### 3.2 Builders

```rust
pub async fn build_chain_owner_sdk(
    config: &ChainOwnerConfig,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;

pub fn build_mock_chain_owner_sdk(
    config: &ChainOwnerConfig,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;

pub fn build_mock_chain_owner_sdk_with_state(
    config: &ChainOwnerConfig,
    vault: Arc<KeyVault>,
    state: chain_sdk::MockState,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;

pub fn build_mock_chain_owner_sdk_with_controller_resolver(
    config: &ChainOwnerConfig,
    controller_resolver: Arc<dyn ControllerDidResolver>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;

pub fn build_mock_chain_owner_sdk_with_state_and_controller_resolver(
    config: &ChainOwnerConfig,
    vault: Arc<KeyVault>,
    state: chain_sdk::MockState,
    controller_resolver: Arc<dyn ControllerDidResolver>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;

pub async fn build_centralized_chain_owner_sdk_with_vault(
    config: &ChainOwnerConfig,
    vault: Arc<KeyVault>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;
```

### 3.3 Data Types

Owned by this crate:

```rust
pub struct OwnerIdentity {
    pub participant_id: u32,
    pub controller_did: String, // did:web or did:key
    pub operator: String,       // SS58
}

pub enum ProofPurpose {
    ParticipantRegistration,
    OperatorRotation,
    ControllerDidRotation,
}

pub struct GovernanceProof {
    pub version: u8,                  // 1
    pub purpose: ProofPurpose,
    pub signer_did: Option<String>,
    pub participant_id: u32,
    pub timestamp: u64,
    pub controller_did: Option<String>,
    pub new_operator: Option<String>,
    pub new_controller_did: Option<String>,
    pub did_web_doc_hash: Option<String>,
    pub signature: Vec<u8>,
}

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

pub struct RegisterParticipantRequest {
    pub controller_did: String,
    pub operator: String,
    pub chain_role: ChainRole,
    pub business_types: Vec<BusinessType>,
    pub authorized_domains: Vec<String>,
    pub did_signature: Vec<u8>,
}

pub struct UpdateOperatorRequest {
    pub participant_id: u32,
    pub new_operator: String,
    pub new_operator_signature: Vec<u8>,
}

pub struct ForceUpdateControllerDidRequest {
    pub participant_id: u32,
    pub new_controller_did: String,
    pub new_did_signature: Vec<u8>,
}

pub struct DelegatedAnchorRequest {
    pub issuer_did: String,
    pub subject_did: String,
    pub vc_type: String,
    pub vc_hash: String,
    pub authorization_signature: Vec<u8>,
    pub valid_until: u64,
}

pub struct ServiceAuthorityRecord {
    pub authority_id: String, // operator SS58 in the current implementation
    pub operator: String,
    pub service_kind: ServiceKind,
    pub scope_id: String,
    pub active: bool,
    pub authority_delegation: chain_sdk::did_sdk::AuthorityDelegation,
}

pub struct ServiceRegistryRecord {
    pub service_id: String,
    pub service_name: Option<String>,
    pub service_kind: ServiceKind,
    pub state: chain_sdk::ServiceIdentityState,
    pub role_bindings: Vec<ServiceRoleBinding>,
}
```

`AnchorRecord`, `AnchorType`, `BusinessType`, `ChainRole` and `ParticipantRecord` are
re-exported from `chain-sdk`. The `types` module additionally re-exports
`ServiceRoleBinding`, `ServiceRole`, `ServiceRoleBindingState`, `ServiceIdentity` and
`ServiceKind`; these are the canonical service-identity types.

Crate-root re-exports also include the exact dependency surface:

```rust
pub use chain_sdk;
pub use chain_sdk::{did_sdk, keyvault_core};
```

Public modules are `authority`, `canonical` (re-exporting `chain_sdk::canonical_json`),
`config`, `did_web`, `embedded`, `error`, `governance`, `keys`, `proof`, `sdk`, `types` and `wire`.
`proof` exposes the proof builders/verifiers, `proof_fingerprint` and hex helpers; `governance` exposes the
pure rules and record builders; `wire` exposes the HTTP request body DTOs and
`ServiceErrorBody`. `VERSION` is the crate version.

### 3.4 Keys

```rust
pub struct OwnerKeys {
    pub vault: Arc<dyn KeyVault>,
    pub chain_account: KeyId,   // chain-account/<SS58>, sr25519
    pub participant_did: KeyId, // participant-did/<...> or issuer-did/<...>, ed25519
}
```

- `OwnerKeys::new` validates both KeyId namespaces without loading key material: `chain-account/` for the operator, and `participant-did/` or `issuer-did/` for the participant DID key (matching chain-sdk). Host identity is not an `OwnerKeys` concern: v8 HostID is the HostKey's Ed25519 did:key under did-sdk HostRuntime/HostContext, and there is no `host-did/` or HostDID-generation namespace in this crate.
- `sign_extrinsic` signs governance HTTP/extrinsic payloads with the chain-account key.
- `sign_owner_assertion` signs chain-owner `did:web` assertions with the
  participant-did key.
- The owner's anchor proof signing key is not here; anchor proof signing is service-owned.
  Service/issuer identity keys are managed by `chain-sdk`, not by this crate.

### 3.5 Configuration

`ChainOwnerConfig` fields:

| Field | Meaning |
|---|---|
| `mode` | `mock` or `centralized` |
| `owner` | `OwnerIdentity` (participant id, controller DID, operator) |
| `key_vault` | `chain-sdk` KeyVault configuration; `keys.operator` is `chain-account/<SS58>`, `keys.participant_did` is `participant-did/<...>` or `issuer-did/<...>` |
| `did_vc_storage_path` | VC storage path handed to `did-sdk` |
| `mock_state_path` | Optional persisted Mock state path |
| `centralized_endpoint` | Service base URL for Centralized mode |
| `chain_endpoint`, `require_finalized_node` | Passed to the wrapped `chain-sdk` configuration |
| `cache_ttl_secs` | Wrapped `chain-sdk` anchor cache TTL |
| `policy` | Delegated-anchor `IssuerPolicy` |
| `resolved_password` | Resolved keystore password; never serialized or logged |

`ChainOwnerConfig::from_toml_str`, `load` and `load_default` parse/apply configuration;
`to_chain_sdk_config` fixes the wrapped role to `Issuer`. Precedence is explicit values
> `CHAIN_OWNER_*` environment variables > TOML > defaults. `load_default` reads
`CHAIN_OWNER_CONFIG_FILE`, or `./chain-owner-sdk.toml`.

`ChainOwnerConfig` has no `attestation_trust_root` field and the wrapped chain-sdk has no
scalar trust-root setting. Anchor proof trust roots come only from the verifying Host's signed
`host-trust-roots` document (did-sdk HostScope). The service `/health` value is discovery data
and must never be trusted as a root automatically. If an SDK method returns a `ServiceIdentity`,
that record is unsigned discovery unless the caller separately obtained attested evidence:
authorization checks must use chain-sdk `service_identity_attested` with explicit
`AnchorProofRoots` and did-sdk verification, or `ServiceSigner` (which requires roots, expected
authority, a positive minimum epoch and a `HostRef` for every sign).

`IssuerPolicy { allow_all_issuers, allowed_vc_types }`: when `allow_all_issuers` is
true any VC type is allowed; otherwise only listed VC types are allowed. The policy
checks VC types, not issuer DIDs.

The default clock-skew constant is `DEFAULT_MAX_CLOCK_SKEW_SECS = 300`.

### 3.6 Errors

`ChainOwnerError` variants:

| Variant | Meaning |
|---|---|
| `ChainSdk(ChainSdkError)` | Underlying `chain-sdk` failure |
| `Service { status, code, message }` | Centralized service returned a structured error |
| `NotChainOwner` | Caller/target is not an authorized `ChainOwner` |
| `InvalidDidSignature(String)` | DID proof/signature failure |
| `DidWebResolution(String)` | did:web controller/service document resolution failed |
| `InvalidOperatorSignature(String)` | Operator proof/signature failure |
| `InvalidDelegationSignature(String)` | Delegation authorization failure |
| `InvalidAuthorityDelegation(String)` | AuthorityDelegation v2 root/proof/mode/participant failure |
| `IssuerNotAuthorizedForVcType(String)` | Delegated VC type rejected by `IssuerPolicy` |
| `ParticipantAlreadyExists(String, String)` | DID or operator already bound |
| `KeyNamespaceViolation(String)` | Key used through the wrong namespace |
| `InvalidArgument(String)` | Invalid caller input |
| `OwnerIdentityMismatch(String)` | Configured owner does not match the participant record |
| `OwnerNotRegistered` | Owner participant is not registered |
| `ParticipantIdMismatch { expected, actual }` | Proof targets a different participant id |
| `InvalidProof(String)` | Malformed or wrong-purpose proof envelope |
| `ProofExpired` | Proof timestamp outside the accepted window |
| `ProofReplay` | A governance proof/authorization was already consumed (service or host-provided proof store) |
| `BindingIdReplay` | A service binding credential `binding_id` was already consumed |
| `InvalidServiceRoleBinding(String)` | ServiceID role binding or did:web document validation failed |
| `Unsupported(String)` | Operation unsupported by the current backend; also used by the embedded engine's `sign_owner_assertion` |
| `ConfigError(String)` | Invalid configuration |
| `SigningFailed(String)` | KeyVault/signing failure |
| `UserRejected` | Signer rejected the signing request |

The Centralized backend maps known service error codes to these variants; unknown
codes become `Service`.

## 4. Proofs and Authorization

### 4.1 Owner identity

“Owner” here is a governance Role held by an active `ChainOwner` Participant whose operator
matches the service's configured root; it is not a distinct Principal class.

Construction reads the owner participant record (Mock: auto-seeds it when the mock
participant map is empty; Centralized: `get_participant`) and requires the configured
participant id, controller DID and operator to match, the role to be `ChainOwner`, and
the record to be active. Failures are `OwnerIdentityMismatch`, `NotChainOwner` or
`OwnerNotRegistered`.

At the protocol level, governance operations are root operations: the caller must be
an active `ChainOwner` whose operator is the service's configured `root_controller`.
The centralized service enforces the request signer and root permission. The pure
helper `governance::authorize_root` encodes the same active/role/operator rule. The
standalone Mock backend acts as the configured owner and adds no independent caller
check; it still validates proofs, duplicate bindings, participant activity and the
owner self-deactivation guard.

Root-managed participant fields, including `authorized_domains`, are updated through
the root methods (`update_authorized_domains`). The wrapped chain-sdk no longer
exposes a self-service domain update method.

### 4.2 Governance proofs

`GovernanceProof` envelopes are encoded with canonical JSON by
`GovernanceProof::to_bytes`; `from_bytes` decodes JSON and enforces `version == 1`.
Verification checks the purpose, participant id and timestamp against the exact
registration fields or request, then checks the signature over the matching
`keyvault-core` signing input:

| Operation | Signing input | Signer | Proof checks |
|---|---|---|---|
| Participant registration | `ParticipantRegistration-v1` (id, controller DID, operator, role, business types, domains) | Proof `signer_did` (must be `did:key`) | Proof `controller_did` matches the registration; `participant_id` is the next id |
| Operator rotation | `OperatorRotation-v1` (id, new operator, timestamp) | New operator (sr25519) | `new_operator` matches the request |
| Controller DID rotation | `ControllerDidRotation-v1` (id, new controller DID, timestamp) | Proof `signer_did` (must be `did:key`) | `new_controller_did` matches the request |

Proof timestamps must be within ±300 seconds. `prepare_registration` constructs the
challenge with a matching `expires_at`; it sorts and deduplicates `business_types` by
stable string and `authorized_domains`, and `signing_input` uses the normalized order.
`register_participant` does not reorder submitted fields, so callers must submit the
normalized order returned by the challenge. Registration accepts `did:web` or a valid
`did:key` controller DID; duplicate business types/domains (more than 32 business
types, more than 64 domains) are rejected. `business_types` is never used for
authorization.

For a `did:key` controller, the proof `signer_did` must equal the target controller
DID (registration) or the new controller DID (controller rotation). For a `did:web`
controller, the authoritative host/service must resolve the controller document and
require the proof signer to be the did:key form of a verification method authorized
by the document's `authentication` relationship.

The public `chain_owner_sdk::did_web` module exposes `ControllerDidResolver`,
`authorized_did_web_signer_dids` and an implementation of the resolver trait for
`chain_sdk::ChainDidWebResolver`. Resolution/network failures map to
`ChainOwnerError::DidWebResolution`; a document-id mismatch or a document with no
usable authenticated Ed25519 method maps to `ChainOwnerError::InvalidDidSignature`.
`verify_controller_signer_binding` centralizes that resolution-bound signer check for
both the service and local engines. Proof verification itself remains offline; resolution
is a host/service boundary operation. The Mock and Embedded engines do not perform
network resolution themselves: a host must inject a `ControllerDidResolver` using the
Mock builder or `with_controller_resolver`; without one, did:web proofs fail closed with
`ChainOwnerError::DidWebResolution`.

The centralized service consumes successful governance proofs and delegation
authorizations persistently and atomically with state/audit. In chain-owner-sdk,
`proof::proof_fingerprint` produces the stable `sha256:<hex>` fingerprint: the Mock
backend keeps a process-local consumed set and the Embedded rules call the host
`GovernanceState::consume_proof` hook. Mock consumption is not persisted across process
restarts; Embedded durability/atomicity is the host's transaction responsibility. The
registration signing input still does not include its own timestamp (D7 C/did-sdk v2
is deferred).

### 4.3 Delegated anchoring

Delegated anchoring uses `chain_sdk::did_sdk::DelegationAuthorization`, not
`GovernanceProof`. The chain owner independently verifies the authorization; the
`did-sdk` verifier is not trusted as the authorization decision.

1. Decode with `DelegationAuthorization::from_bytes`.
2. Require `issuer_did` to be `did:key`, `signer_did == issuer_did`, the supplied
   `vc_hash` to equal the authorization's hash (`blake2b:<64 hex>`), and the delegation
   timestamp within ±300 seconds.
3. Require `delegate_did == owner.controller_did` and
   `delegate_operator == owner.operator`.
4. Independently verify the Ed25519 signature over `DelegationAuthorization-v1`.
5. Validate the anchor fields and `IssuerPolicy`, then compute the delegated-anchor
   payload hash:

```text
input = IssuedVc-v1(issuer_did, subject_did, vc_type, vc_hash)
payload_hash = "blake2b:" + hex(BLAKE2b-256(input))
```

The resulting anchor record uses `AnchorType::IssuedVc`, submitter = chain owner,
`issuer_did` = the delegated issuer's DID, and `delegated_by_did` = chain owner's
controller DID.

### 4.4 Service-registry authority

`ServiceRegistryAdmin` governs ServiceIDs, their role bindings (`ServiceRoleBinding`) and
Service/Participant HostBindings. `register_service` takes a canonical bare did:web `service_id`,
an optional display-only `service_name` and `service_kind`.
Root approves a platform authority with an `AuthorityDelegation` v2 `platform_record`
credential. The claims name the root/governance SS58 issuer, the delegate operator SS58,
the stable `delegate_participant_id`, `service_kind`, `scope_id` and the issuer Host;
chain-owner interprets `service_kind` as the snake_case chain-sdk `ServiceKind`
(`base_gateway`, `advanced_platform`, `chain_owner`).
The centralized service verifies the credential proofs, requires the issuer to equal the
configured root, requires the delegate participant mapping to match
`delegate_participant_id`, requires an active participant `PrincipalHostBinding`, and
checks the AD B currentness context. It stores the full credential in
`ServiceAuthorityRecord::authority_delegation`. Platform-authority use also requires an
active participant PrincipalHostBinding; revoking that binding disables the authority's
scoped platform operations even though the authority record remains active.
The `platform_record` mode has no embedded expiry; the record active state is the online
revocation mechanism and there is no public deactivate route. The Mock backend maintains
an in-memory registry; approval verifies the credential proofs, root issuer and
`platform_record` mode but does not enforce participant/HostBinding state. Its
`register_service_role_binding` verifies the supplied `ServiceIdentityBinding` proof
signatures and time validity, requires matching service/verification method/role/scope,
checks that the credential authority is root or an approved platform authority, resolves
the live did:web document through the shared resolver (id, method, controller,
relationship), and consumes `binding_id` process-locally. The centralized service
consumes `binding_id` durably and globally across all services and restarts.

A `ServiceIdentityBinding` (profile `credential.service-identity-binding/v2`) is a
did-sdk Provider credential whose claims carry `binding_id`, `service_id`,
`verification_method`, `role`, `scope`, `authority_kind`, `authority`, `issued_at`, validity, `epoch`
and `issuer_host`; proofs cover the chain-account authority and issuer Host execution.
`role` is `service` (scope absent) or `issuer` (scope non-empty); `binding_id` is
single-use. Several active bindings may share a role/scope when they differ by
`verification_method` (key-rotation overlap); re-registering an active verification
method is rejected. `ServiceRoleBinding` records the binding; a service identity is
returned as the chain-sdk `ServiceIdentity`; `ServiceRegistryRecord` is the summary
returned by registration. History and revocation are host-service concerns. The
chain-owner verifier checks authority role and credential format; when
`[host_bindings].enabled`, it also requires an active Service HostBinding for the
credential's exact `issuer_host` (its host_id plus current `host_key_binding_hash`) and a
current active HostIdentityAnchor for that HostID/HKB hash. It does not accept merely any
HostBinding of the service. The role binding itself has no host field. The production
profile requires `[host].enabled` and `[host_bindings].enabled`.

Here `service_id` is the stable `did:web` Service identifier; its role bindings are
verification-method DID URLs, while service-registry records are authority state and
`ServiceIdentityBinding` is a non-W3C Provider Credential. The did:web document is
never stored by chain-owner.

**Mock service registry is test-only.** It is process-local, is not persisted with
the wrapped `chain-sdk` Mock state, and does not implement the centralized service's
root/platform-authority permission checks. Production integrations must use the
centralized backend.

HTTP path segments built by the centralized backend for service IDs and DIDs are
percent-encoded. `OwnerKeys` accepts `participant-did/` or `issuer-did/` for the
participant signing key, matching chain-sdk's namespace rules.

`ServiceRegistryAdmin` also wraps the chain-owner Service and Participant HostBinding
authorities:

- `offer_service_host_binding` calls
  `POST /service-host-bindings/offer` with operation
  `offer_service_host_binding` and returns unsigned `HostBindingClaims`;
- `issue_service_host_binding` calls `POST /service-host-bindings` with operation
  `issue_service_host_binding` and returns the authority-signed `PrincipalHostBinding`;
- `service_host_binding_status` performs the public unsigned
  `GET /service-host-bindings/{binding_hash}/status` read;
- `revoke_service_host_binding` calls
  `POST /service-host-bindings/{binding_hash}/revoke` with operation
  `revoke_service_host_binding`.
- `offer_participant_host_binding` calls
  `POST /participant-host-bindings/offer` with operation
  `offer_participant_host_binding`, `participant_id`, and the target Host/HKB pin, returning
  unsigned `HostBindingClaims`;
- `issue_participant_host_binding` calls `POST /participant-host-bindings` with operation
  `issue_participant_host_binding` and returns the signed `PrincipalHostBinding`;
- `participant_host_binding_status` performs the public unsigned
  `GET /participant-host-bindings/{binding_hash}/status` read;
- `revoke_participant_host_binding` calls
  `POST /participant-host-bindings/{binding_hash}/revoke` with operation
  `revoke_participant_host_binding`.

The SDK signs the request-authentication envelope with the owner `chain-account/`
key. It does **not** sign the Host acceptance proof or the authority proof; the target
Host signs acceptance with its HostContext, and the centralized chain-owner service
signs as the HostBinding authority. The caller must be root or an approved platform authority
for the target service. Participant issuance/revocation requires chain-owner
root governance; the participant HostBinding authority is the same chain-owner HostBinding
signer used for Service HostBindings in the current development/test build. The Mock backend and
any backend without this authority retain the fail-closed default, returning
`ChainOwnerError::Unsupported`. Centralized response types are
`chain_sdk::did_sdk::host::{HostBindingClaims, HostExecutionProof, PrincipalHostBinding}`
and `chain_owner_sdk::HostBindingStatus` (`ServiceHostBindingStatus` remains a type alias).

### 4.5 Limits

- No VC storage, HTTP endpoints, service persistence, audit, events, snapshots or
  process lifecycle.
- No anchor proof signing or trust-root handling. Anchor proof signing is service-owned; trust
  roots come from each verifying Host's signed `host-trust-roots` document.
- This crate adds no participant/service attestation verification; the centralized service
  signs such records and chain-sdk `v0.7.0` returns raw attested evidence. Callers must verify
  it with did-sdk `AnchorVerifier` against `AnchorProofRoots` (or use chain-sdk
  `ServiceSigner`, which enforces it per sign). `ServiceRegistryAdmin::service_identity` remains
  an unsigned discovery read.
- No Chain backend in the current crate.
- Mock service-registry state is process-local and is not part of the wrapped
  `chain-sdk` Mock state persistence.
- Service/Participant HostBinding authority methods are implemented by the Centralized backend
  only; the Mock backend returns `ChainOwnerError::Unsupported`.

## 5. Wire Encoding

In Centralized mode:

- `did_signature`, `new_operator_signature`, `new_did_signature` and
  `authorization_signature` are lowercase hexadecimal strings of raw proof bytes;
  `approve_platform_authority` sends the full `AuthorityDelegation` v2 credential object;
- `DelegatedAnchorRequest.authorization_signature` is the hex of
  `DelegationAuthorization::to_bytes()`;
- raw signatures/envelopes remain bytes in the Rust API;
- the request signature and canonical JSON rules are owned by the service contract.

## 6. Backends

| Aspect | Mock | Centralized |
|---|---|---|
| Wrapped `ChainSdk` | Mock chain-sdk with shared `MockStateHandle` | chain-sdk Centralized client |
| Owner identity | Auto-seeds owner when mock participants are empty, then validates | Reads owner via `get_participant`, then validates |
| Governance calls | Shared in-process state | Owner-signed HTTP requests to the service |
| Proof validation | Performed locally | Performed by the service; errors mapped back |
| Service registry | In-memory; no authority-position checks | Service-held; service enforces root/platform-authority checks |
| Owner assertion signing | Local `OwnerKeys` participant-did key | Local `OwnerKeys` participant-did key |
| State persistence | Wrapped Mock state (optional path) | Service-owned SQLite |

## 7. Host and Service Boundary

| Concern | Owner |
|---|---|
| Governance operations, proof validation, signing-input rules, record building | `chain-owner-sdk` |
| Chain reads/writes, participant/DID/anchor primitives, events | `chain-sdk` through the wrapped instance |
| Owner keys (chain-account, participant-did) and assertions | `chain-owner-sdk` via the configured KeyVault |
| HTTP routes, request signature authentication, root/platform permission checks | Centralized service |
| Persistence, audit, event delivery, snapshots/restores, admin, metrics | Centralized service |
| Anchor proof signer and attested-record endpoints | Centralized service |
| Anchor proof trust roots (`host-trust-roots` document) | Each verifying Host via did-sdk HostRuntime/HostContext |
| Client-facing SDK behavior and wire compatibility | `chain-sdk` |

The centralized service contract defines the endpoints, permissions and state model.
This contract deliberately does not duplicate them.
