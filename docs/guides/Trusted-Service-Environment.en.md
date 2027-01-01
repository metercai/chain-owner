# Trusted Service Environment: Overall Trust Model and Specification

> Language / 语言: English | [中文](Trusted-Service-Environment.md)

> Lead document of the trusted-service contract set: this document defines the cross-contract semantics of Principal, Key, Role, Credential, Anchor, VC, Proof and trust roots; the supporting contracts define the fields, wire formats, permissions and errors of their own interfaces. Plans, audits and historical documents do not participate in normative decisions.

| Item | Value |
|---|---|
| Version | v0.9.1 · 2026-12-30 · Phase 1 closure (v2 baseline) |
| Nature | Normative |
| Authority | This document is authoritative for the cross-contract model and decision rules; interface details follow the corresponding supporting contract |
| Supporting contracts | [ChainOwnerSdk](../ChainOwnerSdk-Interface-Contract.md), [Centralized Chain Service](../CentralizedChain-Service-Contract.md), [chain-sdk](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md), [did-sdk](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md), [did-sdk Person Backup and Recovery](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.md), [Person Backup Service (P3)](../PersonBackupService-Contract.md) |
| Audience | Service architects, Gateway/AIMail integrators, chain-owner governance and security auditors |

## 1. Goals and trust boundaries

The system must provide all of the following: attribution to a stable Principal; independent verification by a verifier
using its own trust roots and verifiable evidence; private content with only minimal disclosure in public evidence; and
fail-closed behavior whenever evidence, authority or state is unclear.

Boundaries of the components:

| Component | Owns | Does not own |
|---|---|---|
| `did-sdk` | HostRuntime/HostContext, KeyVault and DidStore, DID/VC/VP/SD, HostKeyBinding, HostExecutionProof, HostKeyAgreement, the Host's `host-trust-roots` document, `AnchorVerifier` | chain access, issuer authorization, credentialStatus, did:web network resolution |
| `chain-sdk` | service-side chain reads/writes, attested raw-evidence reads, `ServiceSigner`, service-identity verification, VC/SD orchestration | chain-owner governance writes, persistent governance state |
| `chain-owner-sdk` | chain-owner governance rules, governance proofs, Service/Participant HostBinding administration, Person Provider Registry rules | HTTP, persistence, audit, process lifecycle |
| `chain-owner` service | authoritative state, AnchorProof record proofs, Service HostBinding proofs, Person Provider Registry state/evidence, SQLite/audit/snapshots | VC bodies, Gateway/AIMail private keys, Person profiles |

**Trust assumptions.** The chain-owner service, its root authority and its AnchorProof signing key are trusted
prerequisites; a verifier must also trust its own Host's HostKey and the `host-trust-roots` document signed by that
Host. The system is not trustless; compromise of the chain-owner service affects both authoritative state and the proof
root.

**Terminology.** A key, DID, SS58 address or HostRef is a Key expression; a Role is a qualification in a particular
interaction or governance context, not a Principal. The stable `ServiceID`, `participant_id` and email are distinct from
rotatable keys. The v8 Host is the only exception: `HostID` is the Host's Ed25519 `did:key`.

## 2. Principals, keys and roles

| Principal | Stable identifier | Key expression | Main attribution evidence |
|---|---|---|---|
| Address | `email` | one mail-signing did:key and an X25519 subkey derived by domain separation from the same seed | EmailBinding anchor v2, EmailBindingVC, Gateway AddressWorkspaceBinding |
| Host | `HostID` = the Ed25519 did:key of the HostKey | fixed HostKey; `HostRef = {host_id, host_key_binding_hash}` | HostState v2 + HostKeyBinding v2, HostExecutionProof v2, HostIdentityAnchor, Service/Participant HostBinding, HostLicense v2 |
| Service | `ServiceID` (stable, bare `did:web`) | verification methods in that ServiceID's DID document (for example `#service`, `#issuer-mail`) | chain-owner ServiceIdentity + ServiceRoleBinding + active Service HostBinding; live did:web document |
| Participant | `participant_id` | `controller_did` (anchor/assertion issuer) and `operator` SS58 (chain writes) | chain-owner ParticipantRecord, registration/rotation proofs |
| Person | `person_id` = random `person:<32 lowercase hex>` | separate Person authority Ed25519 did:key (must differ from HostID) | Provider-issued W3C `PersonIdentityCredential`, `IssuedVc` anchor, Provider policy and `PersonHostBinding` |

- **Host and Service are separate.** A Host is the execution and key-custody instance; a Service is the logical service
  Principal. A ServiceID method and its role/scope are authorized by `ServiceRoleBinding`; the Host that actually
  executes the method must also hold an active `Service HostBinding` covering its exact HostRef. A Service HostBinding
  is not a role binding, and is not the Host identity itself.
- **An address's stable identifier is its email.** Address key rotation creates a new EmailBinding anchor/VC, but the
  Address does not change. `AddressWorkspaceBinding` is Gateway control-plane address↔Host/workspace binding state, not
  an Anchor/VC.
- **A Host has exactly one fixed HostKey.** HostState v2 has exactly one self-signed `HostKeyBinding` v2; replacing the
  HostKey produces a new HostID, and the old HostIdentityAnchor, HostRef relationships, HostBinding and HostLicense all
  become invalid. There is no old→new continuity proof.
- **Rotating a Service key does not change the ServiceID.** A new key must use a new verification method ID: first publish
  the did:web document, then register a same-role/scope overlapping `ServiceRoleBinding`, switch signing, revoke the old
  binding and remove the old method. A method ID must not be reused to replace its public key.
- **Purpose isolation.** Content signing, request signing, VC issuer proofs, chain-write operator keys, Service role
  methods, chain-owner AnchorProof signing, HostKey and HostExecutionProof are different keys/purposes and must not be
  mixed. Private keys exist only inside KeyVault; only the Host main holds HostSeed.
- **Role decisions use current evidence.** participant active, chain role, domain, Service state, role-binding
  state/validity/authority/epoch and the Service HostBinding for the current HostRef must each be checked. Historical
  issuance records do not equal current authority. manager/owner session and similar control-plane roles are not new
  Principals.
- **Person is not a chain ledger entry.** No chain-owner record contains a Person profile, PersonID catalogue or PersonHostBinding. A Person's `person_id` is stable across Hosts, Addresses and Providers; Provider discovery is only the metadata registry in §5.1. Provider acceptance and assurance thresholds are independent Service policy.

## 3. Credentials, Anchors, VCs and Proofs

**CredentialKind has exactly two values: Anchor and Vc.** An Anchor is a public record with minimal disclosure; a Vc is
held by its holder and may contain private content and selective disclosures. A Vc has two formats: W3C VC
(`W3cVc`) and non-W3C/native provider-profile VC (`ProviderVc`). `ServiceIdentityBinding` v2, `PrincipalHostBinding`,
`HostKeyBinding` v2, `AuthorityDelegation` v2, `HostLicense` v2 and `PersonHostBinding` are `ProviderVc` (non-W3C/native)
VCs, verified by provider rules and kept out of the W3C VC wallet. `PersonIdentityCredential`,
`PersonServiceRelationshipVC` and EmailBindingVC are W3C VCs. `HostExecutionProof` v2, `AnchorProof`, HostRef, an
anchor id and a VC hash are proofs or references, not Credentials; there is no third `CredentialKind`.

- **Anchor** records are kept by chain-owner or the corresponding authoritative registry. They record `anchor_id`,
  type/profile, issuer, subject, payload hash, `service_id`, lifecycle and optional Host evidence (`issuer_host`
  HostRef, `issuer_host_proof`, `subject_host`). The current core types are EmailBinding (`anchor.email-binding/v2`,
  containing `keyAgreementPublicKey`), DomainControl (`anchor.domain-control/v1`) and HostIdentityAnchor
  (`host.identity-anchor/v2`); `IssuedVc` is an extension that must be explicitly registered.
- **VC** records are held by the holder. EmailBindingVC has no top-level `anchor_id`; it points at the EmailBinding fact
  anchor through `credentialStatus.anchorId`. Only a VC with an `IssuedVc` anchor references a credential anchor in a
  top-level `anchor_id`. `did-sdk`'s `verify_vc` checks only format, issuer proof and expiry; it does not check issuer
  authority or `credentialStatus`.
- **`HostLicense` v2 is a `ProviderVc` (non-W3C/native Provider VC) issued by an Advanced ServiceID to a HostID**; it is not a DID document,
  Anchor, Service HostBinding or HostID registry. See §6.2.
- **Anchor≠Proof, Anchor≠VC.** chain-owner's `AnchorProof` only proves that its AnchorProof signing key signed the exact
  JSON of a record.
- **Authorization is checked separately.** At anchor creation, chain-owner checks the active participant's
  Issuer/ChainOwner role, subject/domain, and the active service plus its active issuer role binding (non-empty scope).
  Live EmailBinding fact anchors are globally unique per Address across services (a different ServiceID conflicts with
  409 `ADDRESS_ISSUER_CONFLICT`). Host evidence and business semantics must be checked separately by the verifying
  layer.

**The verification order is fixed:**

1. Obtain raw evidence bound to a caller nonce; check proof version, nonce, whether signer is in the Host's
   `AnchorProofRoots`, the signature over the exact JSON and the expected anchor id.
2. Check anchor lifecycle: revoked, `valid_until`, now.
3. Check the claim: rebuild the payload hash, select the claim verifier by `(anchor_type, profile)`, and validate the
   subject, Host evidence, etc.
4. If needed, check the VC issuer proof, the issuer's current role/Service HostBinding, `credentialStatus` and business
   policy.

Only a `Valid` EmailBindingVC can support email-content signatures; `Missing`, `Expired`, `Revoked`, `Invalid`,
`Unknown`, and `Unknown` caused by a missing resolver all fail closed. `IssuedVcClaimVerifier` is an optional verifier
that must be explicitly registered.

**The three hashes/references must not be mixed.** `vc_hash` is the BLAKE2b-256 of the full VC JSON (including proof,
host_proof, credentialStatus and top-level anchor_id) and is the did-sdk local wallet key. `anchor_payload_hash` is the
`blake2b:` hash after removing proof, host_proof and top-level anchor_id, used for IssuedVc. `anchorId` is the
chain-side record address/state reference. `HostRef`'s `host_key_binding_hash` is the HostKeyBinding hash, none of the
above.

## 4. Trust roots and “fresh evidence”

The only AnchorProof trust-root source is the **`host-trust-roots` document signed by the verifier's own Host**
(HostScope store; signed by HostID; `did-ddk/host-trust-roots/v2`). It gives the set of did:key signers for that
chain-owner domain (any-of), with no source selector or threshold. Initial provisioning may explicitly use File or
Compiled: an explicit File failure does not fall back to Compiled; after the first successful write only the Host store
document is read. Only the Host main can atomically replace the whole root set with `replace_trust_roots`; children
cannot change it. There is no scalar trust-root configuration or environment variable.

- Every authorization/acceptance path must explicitly hold `AnchorProofRoots` and verify with did-sdk `AnchorVerifier`
  (`AnchorProofV1Verifier` + claim verifier). Missing roots, a signer outside the roots, or a nonce/claim mismatch all
  fail closed.
- Record proofs use distinct domains: anchor is `AnchorProof-v1`, participant is `ParticipantAttestation-v1`, service is
  `ServiceAttestation-v1`, Service HostBinding is `ServiceHostBindingAttestation-v1`; HostIdentityStatus uses
  `HostIdentityStatus-v1`, and the Host itself uses `HostExecutionProof` v2. One proof cannot substitute for another.
- **raw≠verified.** `GET /anchors/{anchor_id}`, `GET /participants/{participant_id}`, `GET /services/{service_id}`,
  Service HostBinding status and chain-owner `/health` are discovery only. chain-sdk's `get_anchor_attested*`,
  `get_participant_*_attested`, `service_identity_attested` and `service_host_binding_attested` return only nonce-bound
  raw evidence. Convenience methods named `*_for_verification` merely generate a nonce and parse JSON; they do not
  verify a proof and cannot be used for authorization. `ServiceSigner` is the verification-plus-signing entry point for
  the Service role.
- **Freshness.** An anchor `AnchorProof` is bound by a caller nonce (AnchorVerifier does not require an `attested_at` time
  window). The participant/service/Service HostBinding record helpers also require `proof.attested_at` within ±300 s. A
  verifier must generate a new nonce every time; do not check only the timestamp or reuse a nonce. `HostIdentityStatus`
  also requires a caller nonce.
- **Verification has two layers.** `AnchorVerifier`'s proof→lifecycle→claim check does not verify the VC proof, issuer
  authority or business policy; conversely, a VC proof does not prove the anchor valid. Any “verified” conclusion must
  state which layer it covers.
- `/health.attestation_signer` and the HostRef from `/host-authority` are discovery values, not trust roots. After
  chain-owner rotates its AnchorProof signing key, every verifier Host must update its own roots document with
  `replace_trust_roots`.

## 5. ServiceID, ServiceRoleBinding and the live Service HostBinding

`ServiceIdentity` consists of `service_id` (stable did:web), optional `service_name`, `service_kind`, `role_bindings`
and `state`. `service_name` is optional display metadata (1..=128 trimmed characters with no control characters); it
does not participate in ServiceID derivation, signing or authorization. `ServiceIdentityBinding` v2
(`credential.service-identity-binding/v2`) registers role bindings; its claims contain `binding_id`, `service_id`, full
`verification_method`, `role` (`service`/`issuer`), `scope`, `authority_kind=chain_account`, `authority` (SS58),
`issued_at`, `valid_from/valid_until`, `epoch` and `issuer_host` (HostRef), and it is signed by the authority and the
issuer Host. `binding_id` is globally single-use.

`ServiceRoleBinding` fields are `verification_method`, `role`, `scope`, `state`, `authority`, `epoch`, `valid_from` and
`valid_until`; it **is service-level authorization and has no Host field**. A `service` role has no scope and its method
must be in `authentication` in the did:web document; an `issuer` role has a non-empty scope, its method must be in
`assertionMethod`, and the method's controller must equal service_id. Multiple active bindings with the same role/scope
are allowed only when their verification_method differs (key-rotation overlap).

**When registering a role binding**, chain-owner also verifies the credential's authority (root or an approved platform
authority for that service), Host proof, live did:web id/method/controller/relationship, and the Host identity and
HostBinding of the `issuer_host` that issued the credential. The active Service HostBinding must match that service,
host_id and current `host_key_binding_hash`, and `issuer_host` must have a current active HostIdentityAnchor; “any Host
of this service has a binding” is not enough. The related failures are 409 `SERVICE_HOST_BINDING_REQUIRED`, plus
`HOST_IDENTITY_REQUIRED`/`HOST_IDENTITY_NOT_CURRENT`.

**A Service HostBinding is a live ServiceID↔HostID relationship.** `PrincipalHostBinding` claims fix
`subject_kind=service`, `subject_id=ServiceID`, `host_id` and `initial_host_key_binding_hash`, with no
role/scope/workspace or expiry. The service's authority (root or the service's platform authority) offers it (valid for
600 s); the target Host signs the claims with its current HostKey as `HostExecutionProof` v2 `host_acceptance`, and the
authority then issues it. A Service may have multiple Hosts and a Host may belong to multiple Services; a revoked claims
hash is never revived. Service revocation revokes its active Service HostBindings; Participant deactivation revokes its
active Participant HostBindings.

**Runtime evidence.** chain-owner provides `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=...`. It
returns `AttestedServiceHostBinding { binding_json, proof }` only when the Host has a current active HostIdentityAnchor
and an active Service HostBinding matching that `service_id`, `host_id` and current `host_key_binding_hash`.
`binding_json` is the exact `ServiceHostBindingEvidence { service_id, host_id, host_key_binding_hash, binding_hash,
valid_until }`, and the proof domain is `ServiceHostBindingAttestation-v1`. Missing / not current / no active binding
return 404 `HOST_IDENTITY_REQUIRED`/`HOST_IDENTITY_NOT_CURRENT`/`SERVICE_HOST_BINDING_NOT_ACTIVE`. A verifier must
verify the proof with its own Host roots and compare the three key fields; the unsigned status route is discovery only.

**Every `ServiceSigner` `sign` must:** ① use a fresh nonce to fetch the attested ServiceIdentity, require proof.signer
to be in `trust_roots`, and verify `ServiceAttestation-v1`; ② use another fresh nonce to fetch
`service_host_binding_attested(service_id, host_ref.host_id)`, where `None` is failure, require signer to be in roots,
verify the proof, and exactly match `service_id`, `host_id` and `host_key_binding_hash`; ③ resolve live did:web and
require an active identity, a currently valid exact `(verification_method, role, scope)` binding and the document
relationship; ④ require binding.authority to equal `expected_authority` and binding.epoch≥`min_epoch`; ⑤ sign and verify
that the signature matches the published method public key.

`ServiceSigner::new` may only describe the identity, but every sign fails closed with `ConfigError` if any of
`trust_roots`, `expected_authority`, a positive `min_epoch` or `HostRef` is missing. A verifier must not use a
roots-less Service read path or a role binding without a HostBinding for authorization. Role-binding revocation, Service
revocation, HostBinding revocation or HostIdentityAnchor invalidation make subsequent signing fail; they do not
automatically invalidate existing anchors/VCs, which require separate revocation or state checks.

### 5.1 Person Provider Registry (v0.9)

The chain-owner **Person Provider Registry** lists available/default identity providers. It is not a Person ledger
and never stores PersonID, addresses, PersonIdentityCredential or person profile data. A record carries `provider_id`
(a canonical did:web ServiceID is recommended), `display_name`, `service_id`, `verification_method`, the `assurance`
list, `auth_endpoint`/`auth_metadata`, `state` (`active|suspended|revoked`), the at-most-one `default` flag,
`revision`, `valid_from`/`valid_until` and `created_at`/`updated_at`. Root/ChainOwner governance registers, updates,
suspends, activates, revokes and sets the default. Public reads list only active providers inside their validity
window, return the active default, or return a record by id; attested reads use domains
`PersonProviderAttestation-v1`/`PersonProviderListAttestation-v1` and are verified against the verifier's own
AnchorProof roots. A provider that is suspended, revoked or outside its validity window is not available.

Registry availability is not Service trust. A Service independently enforces its `accepted_provider_ids` and
`minimum_assurance` when validating a PersonIdentityCredential, and must check the Provider, its assurance, the
current anchor/credential status and its own policy. An App may choose any active provider the Service accepts; the
default is only an initial preselection suggestion, not a forced choice.

## 6. Host identity, Host currentness and HostLicense v2

### 6.1 Host identity

`HostID` = the Ed25519 `did:key` of the HostKey and is also the HostDID; it has no separate value. HostSeed is the
`HostRoot` secret (`host-root/seed`) in the HostScope KeyVault; HostSeed/HostRootHash derive the one HostKey through
HKDF. HostState is a `did-ddk/host-state/v2` document with fields `schema`, `host_id`, `host_root_scheme`, one
`host_key_binding` and optional `host_instance_id`; there is no binding chain. The Host main initializes/opens the
HostScope store; `host_initialized`/`host_trust_roots` are read-only helpers. Replacing the HostKey produces a new
HostID; old relationships do not continue.

`HostKeyBinding` v2 (`host.key-binding/v2`) is self-signed by the HostID key and contains `host_id`, optional validity,
`host_root_scheme`, `host_fingerprint_provider` and signature; `binding_hash` is a `blake2b:`-prefixed hash.
`HostExecutionProof` v2 (`host.execution-proof/v2`) is signed by the HostID key and binds `purpose`, the exact
`payload_hash`, `host_id`, `host_key_binding_hash`, `issued_at` and `nonce`. `HostRef` has **only** `{host_id,
host_key_binding_hash}`.

`HostIdentityAnchor` (`host.identity-anchor/v2`) is `{claim, host_proof}`: the claim contains `host_key_binding` (v2)
and `initial_authority_host_bindings`; host_proof has purpose `host.identity-anchor`. **It is initial-only**: the claim
carries at least one `PrincipalHostBinding`, and each binds the same HostID, pins the current HostKeyBinding hash and
passes a Host acceptance proof. chain-owner returns 409 `HOST_IDENTITY_ALREADY_REGISTERED` for a second initial anchor
for the same HostID; there is no update path. The authority requires at least one valid initial authority HostBinding
(the authority/constraints for address, service or participant subjects are in the centralized contract), and the
`HostIdentityAnchor` type must be registered.

`HostIdentityStatus` has profile `host.identity-status/v2` and fields `host_id`, `host_key_binding_hash`,
`current_anchor_id`, `status` (active/retired/revoked/expired), `issued_at` and optional `valid_until`. chain-owner's
AnchorProof signing key signs the exact status JSON with domain `HostIdentityStatus-v1`; a verifier must check the
signer with its own Host roots and check nonce, HostID and status/validity. Currentness storage and verification are in
did-sdk; it has no additional pin/rollback state. The currentness check for ServiceHostBinding attestation uses the same
current active HostIdentityAnchor and `host_key_binding_hash`.

### 6.2 HostLicense v2

`HostLicense` is a `ProviderVc` (non-W3C/native Provider VC) issued by the Advanced platform through its own **ServiceID's did:web
verification method** (role `issuer`, scope `mail`), in the format `credential.host-license/v2`; the platform-side grant
is `credential.host-license-grant/v2`. The issuer is `issuer_service_id` + `issuer_verification_method`, not an
independent did:key issuer authority, and it uses neither AuthorityDelegation nor a license issuer binding. Before
issuance, the Advanced `ServiceSigner` checks the chain-owner-attested ServiceIdentity, live did:web, role/scope,
authority, epoch and platform HostRef using Host roots.

The claims contain `issuer_service_id`, `issuer_verification_method`, the licensed Host's
`host_id`/`subject_host`/`issuer_host` (HostRef, `issuer_host.host_id == host_id`), machine pubkey, hostname, admin
email, product, quotas and `expires_at`. The Host is the subject and must sign the same canonical claims signing input
with `HostExecutionProof` v2 (purpose `credential.host-license.issue`) to complete `HostLicenseV2 {profile, claims,
issuer_signature, subject_host_proof}`. The verifier must use its own trusted attested **ServiceIdentity**, live did:web
and expected HostRef to verify the issuer signature (role issuer/scope mail; check method relationship, active binding,
authority/epoch), then verify the subject Host proof, expiry and quotas. `HostLicenseV2::verify_with_context` does not
itself fetch the attested record or trust roots.

### 6.3 HostKeyAgreement and encrypted delivery

HostKeyAgreement is an X25519 subkey derived directly from the HostKey seed via HKDF (not an Ed25519→X25519 conversion).
`HostKeyAgreementBinding` (`host.key-agreement/v1`) is signed by the HostID key and publishes `host_id`,
`host_key_binding_hash`, `key_agreement_public_key`, `issued_at` and optional `valid_until`. A HostLicense v2 issuance
request must carry this binding; after the platform verifies that it matches the current HostRef, it encrypts the grant
to the recipient HostID/HKB/agreement key in a `host.license-delivery/v1` envelope. The envelope fields include
recipient information, an ephemeral public key, nonce and ciphertext; the AAD/encryption binds the recipient and
delivered content. The combination of X25519 ECDH, HKDF and ChaCha20-Poly1305 is defined by did-sdk. API/email delivers
only the encrypted envelope; standalone decrypts it inside the Host main with `HostContext::open_host_license_delivery`.
HostLicense is a `ProviderVc`, and encryption does not change its type. Only the v2 format is usable; HostLicense
v1 and a separate did:key issuer binding are not part of the current trust model.

## 7. Governance authority, proof signing and runtime boundaries

- **root** is the Role of an active `ChainOwner` Participant whose operator equals the chain-owner's configured
  `[service].root_controller`. Root governs participants, anchor types, domains, operator/controller rotation and the
  service registry, including the root-only Person Provider Registry. **platform authority** is an operator approved by root through an `AuthorityDelegation` v2
  `platform_record`, limited by `service_kind`/`scope_id` to specific service-registry operations; approval and every
  use require the delegate participant's Participant HostBinding to remain active. That `platform_record` has no
  embedded expiry, and there is currently no public deactivate/inactive route; revoking the HostBinding disables the
  platform operations. AuthorityDelegation v2 is used only for service-registry platform authorization, not as a
  HostLicense authorization chain.
- The **chain-owner AnchorProof signing key** is the chain-owner service's own Ed25519 key (`[attestation]`), not a
  Participant and not in chain-owner-sdk `OwnerKeys`. It signs anchor/participant/service/Service HostBinding record
  proofs. The `[host]` Host main signs HostExecutionProof with its own HostKey, a different key/role; in the current
  dev/test build, when `[host_bindings].enabled`, the anchor proof signer may also serve as the authority signer for
  Service/Participant HostBindings, while the proof domains remain separate.
- chain-owner is a single-instance SQLite service holding authoritative state such as host_bindings, person_providers, idempotency and
  service authority/state. Its snapshot signature is `chain-owner-snapshot/3`; restore accepts only the current signer
  and a monotonic floor is enforced; there is no multi-instance, HA, chain node or event replay. The admin bearer token
  is used only for snapshot/restore and `/platform/service-role-bindings` bootstrap, not as a Participant identity. The
  service stores no VC body.
- The `GovernanceRules`/`AuthorizedEmbedded` in chain-owner-sdk can run embedded in a host, but the host must provide
  authentication, persistence, transactions, audit, durable `consume_proof` and a did:web resolver itself. The Mock
  backend is test-only, not a production authority.
- Chain-write requests use a v2 signature (`ChainOwnerRequest-v2`) binding method, path/query, op, timestamp, nonce and
  canonical body; the timestamp is ±300 s and the nonce is persisted to prevent replay. Reads are public except for
  specific administrative surfaces, but a public read is not a proof; every security decision must go through §4
  verification. Service permissions: anchor writes require active Issuer/ChainOwner; root operations require root;
  service-registry operations are performed by root or the matching platform authority; Person Provider Registry
  writes require root/ChainOwner.

## 8. End-to-end principles and checklist

1. **The verifier recomputes.** Rebuild hashes, signing inputs and expected claims; do not trust a supplied digest, a
   “verified” boolean or a `/health` discovery value.
2. **Roots, then proof, then claim.** Trust roots come only from the verifier's own Host-signed document; the signer must
   be in the roots; missing roots fail closed.
3. **Separate layers.** anchor proof, lifecycle, claim, VC proof, issuer authority, Service HostBinding, credentialStatus
   and business policy are distinct checks.
4. **Currentness.** Role bindings and Service HostBindings must be currently valid; HostID currentness requires a current
   active HostIdentityAnchor (with the exact HKB hash); replacing a HostKey creates a new HostID.
5. **Roles in context.** A valid signature does not prove a Role; check the Participant, ServiceRoleBinding, Service
   HostBinding and scope.
6. **Failure propagation.** Deactivating a participant/service, revoking a role binding/HostBinding/anchor or replacing a
   HostKey does not automatically invalidate all existing VCs/anchors; revoke anchors, shorten validity, reissue, or
   have the host check state explicitly.
7. **Minimal disclosure and privacy.** A public Anchor publishes only the necessary commitment; VCs and private content
   stay with the holder/its Host; a service does not sign on the subject's behalf.
8. **Canonical bytes.** The canonical form, hashes, signing inputs, anchor bindings, state paths and error decisions for a
   protocol must be defined only by the contract implementation; SDKs must not redefine them.

A typical chain: the Address's did:key and X25519 subkey are registered in an EmailBinding anchor v2 → chain-owner
returns an `AnchorProof` → the verifier verifies it with Host roots via `AnchorVerifier` → Gateway issues and delivers
an EmailBindingVC inline → AIMail confirms `Valid` with the local VC and status resolver → email-content signing is
allowed only then. The VC issuer must equal the anchor issuer.

## 9. Phase 1 Person identity and credential closure (v0.9)

Phase 1 adds Person attribution, credentials, current-Host control and recovery without introducing a Person ledger, new AnchorType
or new AnchorSubject. It closes the identity and credential loop as follows:

- **Person principal.** `person_id` is random `person:<32 lowercase hex>` (16 CSPRNG bytes) and is stable across
  Hosts, Addresses and Providers. `Person { person_id, person_authority }` carries a separate Ed25519 did:key
  Person authority that must differ from the HostID. did-sdk and chain-owner keep no Person registry; a Provider
  Registry record is Provider metadata only (§5.1). Service trust remains `accepted_provider_ids` plus
  `minimum_assurance`, not registry membership or default.
- **Person current-Host authority and recovery.** Chain-owner holds the single attested `PersonControlState`:
  epoch, exact current Host/HIA/HostKeyBinding/Person authority, recovery authority and active backup
  collection/head. Recovery is an R0-signed, H1-accepted and R1-proof-of-possession `RecoveryTransition` at the
  next epoch; chain-owner verifies the exact previous state, applies it atomically and attests a receipt binding
  the previous and current state. Retired Host authority fails currentness. Ordinary operations use a
  short-lived `HostCurrentCredential` paired with a matching HostExecutionProof, never as a bearer token;
  high-risk operations require fresh online chain-owner verification.
  A Host can host at most one non-deleted Person at a time: initial registration and recovery transitions
  reject a Host active for another Person, while exact replays of the same Person's registration or last
  accepted transition remain idempotent and are checked first. A committed transition frees its old Host.
  Permanent deletion is the typed, current-HostKey-signed and current-recovery-authority-signed
  `PersonDeletion`; chain-owner verifies the exact current state and Host evidence, requires fresh
  `issued_at`, removes the `PersonControlState` immediately freeing the Host, and records a durable tombstone
  and attested `PersonDeletionReceipt`. A tombstoned PersonID cannot be registered, recovered, credentialed,
  operated or headed again; an exact replay of the accepted deletion returns its receipt, while any other
  deletion for that Person conflicts. App must migrate or delete the existing Person before binding a new one.
- **PersonIdentityCredential.** The Provider issues the W3C VC `credential.person-identity/v1`. Its subject has
  `person_id`, `person_authority`, `host_id` and `assurance` (optional `display_name`; extra provider attributes
  allowed). It has top-level `anchor_id` on the existing `IssuedVc` anchor and uses the existing
  `anchor_payload_hash`; it introduces no new AnchorType. A Person can hold multiple independently verified
  credentials; the App never self-issues this credential.
- **PersonHostBinding.** This is a `ProviderVc` using the existing `host.principal-binding/v2` wire shape with
  `subject_kind = "person"`; it binds the Person authority, `person_id`, current HostID and HostKeyBinding. It is
  did-sdk/App-scoped and is never written to chain-owner `host_bindings` or HostIdentityAnchor. The complete
  caller-supplied candidate set must have at most one active binding per Person and per Host; inactive bindings do
  not conflict.
- **PersonServiceRelationshipVC.** The current ServiceID issues the W3C VC profile
  `credential.person-service-relationship/v1`; subject claims include `service_id`, `person_id`, `relationship`,
  `scope` (`person` or `address`), `request_id`, `confirmation_hash`, `host_id`, `confirmed_at` and `valid_until`,
  with `address` only for address scope. It uses top-level `anchor_id` on the existing `IssuedVc` anchor and no
  relationship-specific AnchorType. Service request once-ness and `request_id` idempotency are Service duties.
- **Closed verification chain.** `verify_vc` alone remains format/signature/expiry only and never checks anchors.
  `verify_person_identity_chain` checks the typed credential and proof/dates, the `IssuedVc` claim and
  anchor/VC binding, anchor currentness, the Provider policy/identity/assurance, and equality with the complete
  PersonHostBinding chain. Host key currentness, Provider Registry currentness and global uniqueness remain
  explicit caller checks; missing or unverifiable evidence fails closed.
- **Issuance governance and unified issuance v2.** chain-owner's immutable `policy_id@version` definitions
  govern anchor issuance by anchor type. Issuer-side did-sdk `IssuancePolicyRegistry`/`IssuancePolicyContext` v2
  and the shared reissue dispatcher govern Provider/Service/Gateway VC issuance before signing. Every issuance
  request has an `origin`: `Fresh` or `Reissue` (`Renewal` is the only current reissue reason). `Ordinary` is
  the legacy pre-v2 default and v2 never emits it. Reissue is a standard issuance origin with an exact
  predecessor and evidence digest, not a separate recovery bypass. The active versioned policy is mandatory
  and fail-closed; every successful v2 issuance records the fixed nine-field receipt (`profile`, `policy_id`,
  `policy_version`, `issuance_reason`, `predecessor`, `authorization_digest`, `new_credential`, `new_anchor`,
  `effective_valid_until`). Recovery-driven Provider PersonIdentityCredential and Service relationship
  reissues use the current anchored paths with `Ordinary` and purpose-specific issuer-local policy gates, and
  do not emit a v2 receipt.
- **Credential taxonomy.** `CredentialKind` is exactly Anchor or Vc; Vc is `W3cVc` or `ProviderVc`. Anchor and VC
  remain distinct; proof and reference artifacts (`HostExecutionProof`, `HostRef`, AnchorProof, anchor id, VC hash)
  are not credentials and are not a third kind.
- **Person backup and recovery.** A Person backup is a signed append-only **Backup Collection** with a catalog,
  **identity snapshots indexed by host_id and identity_version**, and **private data blocks indexed by date and
  sequence** under the single K_unlock-derived format. Identity snapshots and private blocks are independently
  downloadable authenticated objects; recovery opens only the selected identity snapshot first and downloads
  private blocks later. Collection handle, access authority and root key require canonical nickname, passphrase,
  K_unlock and catalog salt; the recovery QR carries only encrypted K_unlock recovery data. The passphrase is
  never persisted or delivered to the independent Person Backup Service. Recovery uses the PCS and
  RecoveryTransition receipt; Provider/Service recovery reissues bind the current A1/R1 authorities and the
  transition digest. The new generation creates a fresh collection with fresh K_unlock, catalog salt, owner and
  recovery authorities and new QR; the passphrase may be reused only after the current new-Profile policy. The
  source collection remains an archive and is not revoked; old keys/passphrase/K_unlock still decrypt it.

The v1 implementation and acceptance evidence for this phase are retained in the AIMail app repository as historical
acceptance. The v2 implementation results and the unresolved security-review items are recorded in the
[2026-12-30 trusted-model security review](https://github.com/metercai/aimail-app/blob/main/docs/aimail-trusted-model-security-review-2026-12-30.md). v2 has not completed device or multi-device acceptance; the v1 acceptance is not v2 acceptance. This section is the cross-contract summary; field-level definitions follow the corresponding supporting contracts and the P3 service contract.

## 10. The six contracts

The six documents form the single normative loop; other plans, audits and historical documents are for
traceability only and do not decide trust semantics:

- [Centralized Chain Service Contract](../CentralizedChain-Service-Contract.md) — chain-owner authoritative state, HTTP/WS
  wire protocol, permissions, record proofs and snapshots.
- [ChainOwnerSdk Interface Contract](../ChainOwnerSdk-Interface-Contract.md) — governance proofs and the Service
  Registry/HostBinding and Person Provider Registry administration surface.
- [chain-sdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md) —
  service-side chain capability, ServiceSigner, attested reads and VC/SD orchestration.
- [did-sdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) —
  HostRuntime/HostContext, Host trust roots, AnchorVerifier, DID/VC/wallet.
- [Person Backup and Recovery Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.md) —
  encrypted Person backup, PCS/RecoveryTransition authority and recovery-driven credential reissue.


### 10.1 P3 service contract

The [Person Backup Service Contract](../PersonBackupService-Contract.md) defines the fields, routes, permissions and errors of the chain-owner P3 backup service. It is governed by this lead and the did-sdk identity-backup contract. It is listed in the normative index as the service implementation contract but does not change the count of "the six contracts"; where the three conflict, the six contracts prevail and P3 must not relax their security requirements.
