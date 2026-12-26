# ChainOwnerSdk 接口契约（ChainOwnerSdk Interface Contract，v0.8.0）

> 语言 / Language: 中文 | [English](ChainOwnerSdk-Interface-Contract.md)

| 项 | 值 |
|---|---|
| 包 | `chain-owner-sdk` v0.8.0 |
| 位置 | 构建在 `chain-sdk` 之上的治理库；由 host 服务嵌入 |
| 依赖 | `chain-sdk` v0.8.0；`did-sdk` v0.8.0（包括 `keyvault-core`）只经 chain-sdk re-export 到达 |
| 形态 | 库 crate；没有 binary、runtime、HTTP server 或数据库 |
| 信任模型 | [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.md) 是跨契约概念的 lead；本契约对 chain-owner-sdk 接口有权威 |
| 基线 | v0.8.0，2026-12-26 |

`chain-owner-sdk` 是链主的治理库。它包裹一个固定为 `Issuer` 角色的 `Arc<dyn ChainSdk>`，增加参与者治理、anchor type
注册、operator/controller 轮换、委托锚定、service-registry 治理与 governance-proof 校验。它不拥有 anchor proof 签名者、HTTP
传输、持久化、审计、快照或 VC 钱包。`OwnerKeys` 只有 chain-account key 与 participant assertion key。

## 1. 位置与边界

- **owner 规则与 proof** 在本库中：参与者注册/停用、authorized domain、anchor type、operator 轮换、强制 controller-DID
  轮换、委托锚定，以及 ServiceRegistryAdmin 接口。
- **链操作** 通过所包裹的 `chain-sdk` 进行：anchor、participant、DID、event 与 participant assertion。
- **Host/服务接口** 属于 centralized service 契约：路由、请求签名校验、root/platform 权限检查、审计、SQLite state、snapshot 与
  event。
- **did-sdk** 拥有 key、DID、VC 存储、Host 身份与校验原语。本 crate 既不保存 VC，也不定义 Host 身份或 anchor trust root。

仅有的后端是 `Mock`（进程内）与 `Centralized`（调用 HTTP 服务）；没有 `Chain` 后端。Mock service-registry state 是进程内的，不随
chain-sdk Mock state 持久化，也不是生产 authority。只有 Centralized 后端执行服务的 root/platform-authority 模型。

## 2. 公共接口面

### 2.1 Standalone 治理：`ChainOwnerSdk`

`build_chain_owner_sdk(config)` 返回 `Arc<dyn ChainOwnerSdk>`。`ChainOwnerSdk` 的 supertrait 是
`ServiceRegistryAdmin`。在 `Centralized` 模式下，治理调用是 owner 签名的 HTTP 请求（SDK 不实现服务端）；所包裹的 chain-sdk
Centralized client 处理读取与 self anchor。

`ChainOwnerSdk`
方法：`chain_sdk()`、`owner_participant_id()`、`owner_controller_did()`、`owner_operator()`、`register_participant`、`deactivate_participant`、`update_authorized_domains`、`register_anchor_type`、`update_operator`、`force_update_controller_did`、`submit_delegated_anchor`、`next_participant_id`、`prepare_registration`、`sign_owner_assertion`。

`ServiceRegistryAdmin` 方法：`approve_platform_authority`、`register_service(service_id, service_name:
Option<&str>,
service_kind)`、`register_service_role_binding`、`revoke_service_role_binding`、`revoke_service`、`service_identity`、`offer_service_host_binding(service_id,
host_id, initial_host_key_binding_hash)`、`issue_service_host_binding(claims,
host_acceptance)`、`service_host_binding_status`、`revoke_service_host_binding`、`offer_participant_host_binding(participant_id,
host_id,
initial_host_key_binding_hash)`、`issue_participant_host_binding`、`participant_host_binding_status`、`revoke_participant_host_binding`。HostBinding
offer 只接受 subject、HostID 与 `initial_host_key_binding_hash`；HostID 是一个固定的 did:key，HostKeyBinding 是单条。

`ServiceRegistryRecord` 包含 `service_id`、可选 `service_name`、`service_kind`、`state` 与
`role_bindings`。`ServiceAuthorityRecord` 包含
`authority_id`、`operator`、`service_kind`、`scope_id`、`active` 与
`authority_delegation`。`HostBindingStatus` 是 `{binding_hash, state, valid_until,
revoked_at}`；`ServiceHostBindingStatus` 是它的类型别名。

### 2.2 嵌入式规则：`GovernanceRules`、`AuthorizedEmbedded`、`GovernanceState`

`GovernanceRules<S: GovernanceState>` 是纯规则引擎：没有 I/O、key access、认证或默认 HTTP 行为。host 提供 state、actor
认证、持久化、事务、key、审计与 did:web resolver。`AuthorizedEmbedded<S>` 增加 host 提供的
`GovernanceActorProvider`，并要求是 operator 等于配置 owner 的活动 `ChainOwner` participant。

host 必须注入具有持久、原子语义（与受治理写入匹配）的 `GovernanceState::consume_proof(proof_hash)`；重复调用返回 `ProofReplay`。未注入
did:web `ControllerDidResolver` 的 host 会使 did:web controller 注册/轮换 fail
closed。`GovernanceRules::sign_owner_assertion` 返回 `Unsupported`；host 用自己的 KeyVault 签名。centralized
service 嵌入的是同一组纯规则模块，不会通过 HTTP 调自己的治理路由。

host 必须提供 `GovernanceState`，并从已认证的 transport context 提供 actor provider；绝不信任自报 actor 数据。Embedded host
还必须自行实现持久 proof 消费、认证、事务、审计与 did:web 解析。它是库，不是生产服务。

## 3. Keys、配置与错误

`OwnerKeys` 有 `vault: Arc<dyn KeyVault>`、`chain_account: KeyId`（`chain-account/` 下，sr25519）与
`participant_did: KeyId`（`participant-did/` 或 `issuer-did/` 下，ed25519）。`sign_extrinsic` 签治理
HTTP/extrinsic payload；`sign_owner_assertion` 签 chain-owner did:web assertion。Host 身份不是 chain-owner
key 关注点：Host runtime key 由 did-sdk 管理，不是 `OwnerKeys` 条目。

`ChainOwnerConfig` 包含
mode（`mock`/`centralized`）、`owner`、`key_vault`、`did_vc_storage_path`、`mock_state_path`、`centralized_endpoint`、`chain_endpoint`、`require_finalized_node`、`cache_ttl_secs`、`policy`
与 `resolved_password`。它**没有**标量 trust-root 字段；所包裹的 chain-sdk 也没有标量 trust-root 设置。Anchor proof root
只来自验证方 Host 签名的 `host-trust-roots` 文档。

`ChainOwnerError` 包含 `ChainSdk`、`Service {status, code,
message}`、`NotChainOwner`、`InvalidDidSignature`、`DidWebResolution`、`InvalidOperatorSignature`、`InvalidDelegationSignature`、`InvalidAuthorityDelegation`、`IssuerNotAuthorizedForVcType`、`ParticipantAlreadyExists`、`KeyNamespaceViolation`、`InvalidArgument`、`OwnerIdentityMismatch`、`OwnerNotRegistered`、`ParticipantIdMismatch`、`InvalidProof`、`ProofExpired`、`ProofReplay`、`BindingIdReplay`、`InvalidServiceRoleBinding`、`Unsupported`、`ConfigError`、`SigningFailed`
与 `UserRejected`。Centralized 后端将已知服务 error code 映射到这些 variant；未知 code 成为 `Service`。默认 proof 时钟偏差是
300 秒。

## 4. 治理规则

### 4.1 Root 与身份

“Owner”是 operator 等于服务配置 root 的活动 `ChainOwner` participant 的治理 Role；它不是单独的 Principal 类别。构造时读取 owner
participant，要求配置的 participant id、controller DID 与 operator 匹配（且 role 为 `ChainOwner`）。root 管理字段（包括
`authorized_domains`）通过 root 方法修改；chain-sdk 不暴露 self-service domain update。Mock 后端作为配置的 owner 行动，除
proof 与 state 校验外不增加独立 caller 检查；Centralized 服务执行 caller 的签名与 root 权限。

### 4.2 Governance proofs

`GovernanceProof` 是 canonical JSON（version 1），携带 purpose、participant id、timestamp、可选字段与
signature。purpose 与签名输入：

| 操作 | 签名输入 | 签名者 |
|---|---|---|
| Participant 注册 | `ParticipantRegistration-v1`：id、controller DID、operator、role、business types、domains | proof 的 `signer_did`（did:key；did:web controller 使用已认证 method） |
| Operator 轮换 | `OperatorRotation-v1`：id、新 operator、timestamp | 新 operator（sr25519） |
| Controller DID 轮换 | `ControllerDidRotation-v1`：id、新 controller DID、timestamp | 新 controller 的 proof `signer_did`（同样的 did:web 认证规则） |

timestamp 必须在 ±300 秒内。`prepare_registration` 返回规范化的 challenge（排序/去重的 business types 与
domains），调用方必须按该顺序提交。注册接受 did:web 或合法 did:key controller DID；business type 超过 32 个或 domain 超过 64
个会被拒绝；`business_types` 从不是授权。对于 did:key controller，proof 的 `signer_did` 必须等于目标 controller
DID。did:web controller 解析要求目标文档的 `authentication` relationship；解析失败映射到
`DidWebResolution`，文档/签名者不匹配映射到 `InvalidDidSignature`。Mock/Embedded 引擎不进行网络解析；host 必须注入 controller
resolver，否则 did:web proof fail closed。centralized service 将成功的 governance proof 与 state/audit
一起原子、持久地消费。Mock 保留进程内 consumed set；Embedded 调用 host 的 `GovernanceState::consume_proof`。注册的 signing
input 不覆盖它自己的 timestamp；proof timestamp 仍会被检查。

### 4.3 委托锚定

委托锚定使用 did-sdk `DelegationAuthorization`，不用 `GovernanceProof`。链主独立验证 `DelegationAuthorization-v1` 上的
Ed25519 签名，要求 `issuer_did == signer_did`（did:key）、请求的 `vc_hash`、timestamp 在 ±300 秒内，以及 delegate
DID/operator 等于 owner。随后校验 anchor 字段与 `IssuerPolicy`，并计算：

```text
input = IssuedVc-v1(issuer_did, subject_did, vc_type, vc_hash)
payload_hash = "blake2b:" + hex(BLAKE2b-256(input))
```

记录是 `IssuedVc` anchor，submitter = chain owner，`issuer_did` = 被委托 issuer，`delegated_by_did` = owner
controller DID。`IssuerPolicy` 只检查 VC type（allow-all 或显式允许列表），不检查 issuer DID。

## 5. Service registry、role binding 与 HostBinding

`ServiceRegistryAdmin` 治理稳定的 `did:web` ServiceID 及其 role binding 与 HostBinding。`register_service`
接受可选的、仅用于显示的 `service_name`；它是 1..=128 个 trimmed 字符且无控制字符，绝不进入 ServiceID 推导、签名或授权。service registry
操作由 root 或 `service_kind`/service id 匹配的已批准 platform authority 执行。

`approve_platform_authority` 接受 root 签名的 `AuthorityDelegation` v2 `platform_record`：claims 指出
root/governance SS58 issuer、delegate operator SS58、稳定的
`delegate_participant_id`、`service_kind`（`base_gateway`/`advanced_platform`/`chain_owner`）、`scope_id`
与 issuer Host。Centralized 校验要求 issuer 等于配置的 root、participant 映射匹配、有活动 participant
`PrincipalHostBinding` 以及 AD B currentness context；它保存完整 credential。platform 使用还要求活动 participant
HostBinding；撤销该 binding 会让 scoped 操作失效，尽管 authority record 仍 active。`platform_record` 没有内嵌过期，record
active flag 是在线撤销状态，且没有公开 deactivate 路由。Mock 校验 credential proof、root issuer 与 `platform_record`
mode，但不校验 participant/HostBinding state。

`register_service_role_binding` 接受 did-sdk `ServiceIdentityBinding`（profile
`credential.service-identity-binding/v2`）。Claims 携带 `binding_id`、`service_id`、完整
`verification_method`、`role`、`scope`、`authority_kind`、`authority`、`issued_at`、`valid_from`、`valid_until`、`epoch`
与 `issuer_host`（HostRef）；proof 覆盖 chain-account authority 与签发 Host。`role` 是 `service`（无 scope）或
`issuer`（scope 非空）。`binding_id` 全局一次性。校验方检查 credential authority 与 Host proof、service 是否 active，并在保存
binding 前解析 live did:web 文档（id、method、controller、relationship）。多个 active binding 只有在 verification
method 不同时才能共享 role/scope；重新登记已 active 的 method 会被拒绝。当 `[host_bindings].enabled` 时，还要求 credential
的精确 `issuer_host`（host_id 与当前 `host_key_binding_hash`）有活动 Service HostBinding，以及 current active
HostIdentityAnchor；“该 service 的某个 host”不满足。role binding 本身没有 host 字段。production profile 要求
`[host].enabled` 与 `[host_bindings].enabled` 同时开启。

Service HostBinding 方法映射到 Centralized 路由：

- `offer_service_host_binding` → `POST /service-host-bindings/offer`（operation
  `offer_service_host_binding`），返回无签名 `HostBindingClaims`；
- `issue_service_host_binding` → `POST /service-host-bindings`（`issue_service_host_binding`），接受 claims
  与 Host 签名的 `host_acceptance`，返回已签名 `PrincipalHostBinding`；
- `service_host_binding_status` → 无签名 `GET /service-host-bindings/{binding_hash}/status`；
- `revoke_service_host_binding` → `POST /service-host-bindings/{binding_hash}/revoke`；
- participant 等价方法使用 `/participant-host-bindings/...` 与对应 operation 名，且仅 root 可调用。

SDK 只用 owner 的 `chain-account/` key 签请求认证 envelope。它不签 Host acceptance 或 authority proof；目标 Host 用其
HostContext 签 acceptance，centralized chain-owner service 作为 HostBinding authority 签名。Service
HostBinding 的调用方必须是 root 或匹配的已批准 platform authority；Participant 的签发/撤销要求 root。Mock 后端以及没有此 authority
的后端返回 `ChainOwnerError::Unsupported`。响应/claims 类型是 `chain_sdk::did_sdk::host::{HostBindingClaims,
HostExecutionProof, PrincipalHostBinding}` 与 `chain_owner_sdk::HostBindingStatus`。无签名 status 读取是
discovery；attestation 端点 `/services/{service_id}/host-bindings/{host_id}/attested` 由 Centralized
契约定义，是签名者对精确 HostRef 所要求的证据。

Mock service registry state 仅用于测试：进程内、不随 chain-sdk Mock state 持久化、没有 root/platform-authority 位置检查、没有
participant HostBinding state。Centralized 服务跨 service 与重启持久、全局地消费 `binding_id`；Mock 后端只在进程内消费。

`ServiceRegistryAdmin::service_identity` 是无签名 discovery 读取。本 crate 不增加 attestation 校验；消费者必须用带显式
`AnchorProofRoots` 与 did-sdk 校验的 chain-sdk `service_identity_attested`，或者用 `ServiceSigner`（它每次签名都要求
trust roots、expected authority、正数 minimum epoch 与 HostRef）。两份外部契约定义 `ServiceIdentityBinding` 与
ServiceSigner 的线格式。

## 6. 线编码与限制

在 Centralized 模式下，`did_signature`、`new_operator_signature`、`new_did_signature` 与
`authorization_signature` 是 proof 字节的小写 hex；`approve_platform_authority` 发送完整 `AuthorityDelegation`
v2 credential 对象。`DelegatedAnchorRequest` 使用 `DelegationAuthorization::to_bytes()` 的 hex。Rust API
中的原始签名保持为字节；请求签名与 canonical JSON 属于 centralized service 契约。

本 crate 不提供 VC 存储、HTTP 端点、持久化、审计、事件、快照或进程生命周期。它不拥有 anchor proof 签名或 trust root，也不校验
participant/service attestation。它没有 Chain 后端；HostBinding 只由 Centralized 后端实现，Mock 返回
`Unsupported`。Host 身份及其 did:key 规则属于 did-sdk。Service-registry 与治理 state 是 host 的职责。

## 7. 五份核心契约

- [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.md) — lead 模型。
- [Centralized Chain Service Contract](CentralizedChain-Service-Contract.zh-CN.md) —
  路由、authority、线签名、记录证明与快照。
- [chain-sdk Interface
  Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.zh-CN.md)
  — ChainSdk trait、ServiceSigner、attested 读取、VC/SD。
- [did-sdk Interface
  Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.zh-CN.md) —
  Host runtime、trust roots、AnchorVerifier、本地钱包。
