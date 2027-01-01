# 集中式链服务契约（Centralized Chain Service Contract，v0.9.0）

> 语言 / Language: 中文 | [English](CentralizedChain-Service-Contract.md)

| 项 | 值 |
|---|---|
| 包 | `centralized-chain-service` v0.9.0；二进制 `centralized-state-service` |
| 位置 | 单进程 HTTP/WS 链主服务；进程内应用 `chain-owner-sdk` 治理规则 |
| 依赖 | `chain-sdk` v0.8.0、`chain-owner-sdk` v0.9.0、`did-sdk` v0.8.0（经 chain-sdk re-export） |
| 存储 | 单实例 SQLite（WAL），带进程内 state 镜像 |
| 信任模型 | [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.md) 是跨契约概念 lead；本契约对本服务接口有权威 |
| 基线 | v0.9.0，2026-12-28 |

本服务是链主权威与记录证明来源。它拥有参与者、锚、服务身份、服务 role binding、Service HostBinding、类型、DID、审计与快照。它用自身 anchor proof
签名者对 AnchorProof 和记录证明证据签名，并执行治理 Role。它不保存 VC 本体，也不持有任何服务方法或 Host 的私钥。
它还拥有 v0.9 的 **Person Provider Registry**，登记可用/默认身份 Provider 及其签名、认证元数据。该 registry 不是 Person 账本：不保存 PersonID、地址、PersonIdentityCredential 或自然人 profile 属性。

## 1. 权威与信任边界

- **root** 是 operator 等于 `[service].root_controller` 的活动 `ChainOwner` participant（该 operator 也出现在
  genesis 和有效 state 中）。root 是 Role，不是单独的 Principal。
- **platform authority** 是 root 批准的 `AuthorityDelegation` v2 `platform_record`，按 `service_kind` 与
  `scope_id` 限定。批准要求 delegate operator 映射到活动 participant（`delegate_participant_id` 匹配）并有活动
  participant `PrincipalHostBinding`；使用时要求该 binding 仍 active。`platform_record` 没有内嵌过期；记录有 active
  标志，但没有公开的 deactivate 路由。撤销或过期 participant HostBinding 会禁用该 authority 的平台操作。此 authority 只覆盖 service
  registry 操作，不覆盖 HostLicense。
- **Person Provider Registry**（v0.9）是由 root/ChainOwner 治理的 Provider discovery state。记录包含 `provider_id`、`display_name`、`service_id`、`verification_method`、assurance 列表、认证入口/元数据、state、default 标志、revision 与有效期。它不保存 PersonID、地址、凭证或自然人 profile 数据。Registry 的可用/默认只是 App 的初始建议；Service 的信任策略（`accepted_provider_ids`、`minimum_assurance`）独立决定接受哪些凭证。
- **participant** 是 root 注册的 chain role（`Verifier`、`Issuer`、`ChainOwner`）。
- **anchor proof 签名者** 是服务 `[attestation]` 中的专用 Ed25519 key。它不是 participant，也不是 `OwnerKeys`
  key。`[host]` 的 Host main 有自己的 HostKey 并签 HostExecutionProof；这些角色与证明 domain 不同。当
  `[host_bindings].enabled` 为 true 时，配置的 anchor proof 签名者也充当 Service/Participant HostBinding 的
  authority 签名者（本构建中为同一 key；domain 仍分离）。
- **admin bearer token** 只认证 `/snapshot`、`/restore` 与 `/platform/service-role-bindings` bootstrap
  路由。它不是 actor。
- **HostID = HostKey 的 Ed25519 did:key。** 替换 HostKey 会产生新的 HostID，不存在 HostID 轮换。`HostRef` 正好是
  `{host_id, host_key_binding_hash}`。一个 HostID 的 HostIdentityAnchor 只取其初始 anchor。

## 2. 启动、配置与 Host 身份

`--config <path>`、`CENTRALIZED_CONFIG` 或 `./centralized-chain.toml` 提供配置。相关配置段是
`[service]`（`listen`、`profile`、`root_controller`、`admin_token_env`、`max_body_bytes`）、`[storage]`（SQLite）、`[genesis]`、`[policy]`、`[audit]`、`[events]`、`[snapshot]`、`[attestation]`（签名者
key/seed）、`[host]` 和 `[host_bindings]`。

- `[service].profile = production` 拒绝开发 Substrate root 并要求显式 anchor proof 签名者；FileKeystore 需要显式 key
  ID，且从不自动生成 key。
- `[host]` 可选加载 did-sdk Host main（`home`、`mode =
  initialize|open`、`store_root`、`store_password_env`、`trust_roots_file`）。state 或 seed 缺失/损坏会 fail
  closed，绝不会被静默重建。HostScope store 密码从它的 env 或 `<home>/store.password` 解析。首次启动时，`trust_roots_file`
  可以提供 did-sdk 要签入初始 `host-trust-roots` 文档的 did:key 签名者数组（文件本身不是签名者）；显式文件失败绝不回退到编译期 bundle。首次写入之后只读
  HostScope 文档。
- `[host_bindings].enabled` 需要已加载的 Host 和签名者；其 authority issuer 是 anchor proof 签名者
  DID。`own_service_id` 让启动在开始服务前确保该 ServiceIdentity、其自身 Service HostBinding 和初始 HostIdentityAnchor
  存在（幂等）。production profile 要求 `[host].enabled` 与 `[host_bindings].enabled` 同时开启。
- 启动时验证审计链/head、state hash 与不变量。genesis 模式是 `always`、`if-empty` 与 `never`；genesis state 来自
  `[genesis].participants` 和 `[genesis].anchor_types`。文件 SQLite 对 `<database>.lock` 取独占锁。

HostIdentityAnchor 只能通过 `POST /host-identity-anchors` 登记（不能走通用 `POST /anchors`）。它由 Host 自签且为
initial-only：claim 含 `host_key_binding`（v2）和至少一个 `initial_authority_host_bindings` 条目，另有
`host_proof` v2。每个 authority binding 必须绑定同一 HostID、pin 当前 HostKeyBinding hash 且在请求时 active。authority
是活动 service issuer（address binding 用 `BaseGateway`/`AdvancedPlatform`，service/participant binding 用
`ChainOwner`），或者当 HostBinding 启用时、对 service/participant subject 由 anchor proof 签名者作为 HostBinding
authority（要求 `host_bindings` 记录在提交时 active 且未过期）。其他 subject kind 和非 did:key authority proof 被拒绝。同一
HostID 的第二次初始 anchor 返回 409 `HOST_IDENTITY_ALREADY_REGISTERED`。

`GET /hosts/{host_id}/identity-status?nonce=<nonce>` 返回
`AttestedHostIdentityStatus`：`HostIdentityStatus` profile
`host.identity-status/v2`（`host_id`、`host_key_binding_hash`、`current_anchor_id`、`status`、`issued_at`、`valid_until`），其签名输入是
`HostIdentityStatus-v1\n{nonce}\n{attested_at}\n{status_json}`。status 由 anchor 撤销情况和
HostKeyBinding/anchor 有效期推导。响应不带任何 roles 或 authority grants。

## 3. 认证、错误与 operation 名

每个经认证的写请求都由 operator 的 `chain-account/` sr25519 key 签名。v2 签名前像精确为：

```text
ChainOwnerRequest-v2
{method}
{path_and_query}
{op}
{timestamp}
{nonce}
{canonical_json(body)}
```

末尾没有换行。`timestamp` 是 Unix 秒（±300 s）；`nonce` 是 32 个小写 hex 字符；nonce 在 admission 阶段校验，并在写入成功提交时原子地消费进规范 State（失败或无效的写入不消费）。Header 为 `x-chain-version:
2`、`x-chain-timestamp`、`x-chain-nonce`、`x-chain-signer`（`chain-account/<SS58>`）、`x-chain-signature`、`x-chain-op`。op
不匹配、signer/signature 格式错误或缺少 header 是 401 `UNAUTHORIZED`；重复 nonce 是 409 `REQUEST_REPLAY`；错误
timestamp 是 401 `REQUEST_EXPIRED`；不支持的 version 是 401 `REQUEST_AUTH_VERSION_UNSUPPORTED`。没有 body
签名回退。除特别说明外读取是公开的；只有 `/snapshot`、`/restore` 与 `/platform/service-role-bindings` 需要 `Authorization:
Bearer <admin token>`（未配置 token 为 503，缺失/错误为 401）。

签名的 operation 名：anchor 为
`create_anchor`、`revoke_anchor`、`renew_anchor`、`register_host_identity_anchor`；participant 为
`register_participant`、`deactivate_participant`、`update_authorized_domains`、`update_controller_did`、`update_operator`、`force_update_controller_did`；type
为 `register_anchor_type`、`register_business_type`、`register_issuance_policy`、`activate_issuance_policy`、`disable_issuance_policy`；delegation 为 `submit_delegated_anchor`；DID 为
`create_did`、`update_did`、`delete_did`；service registry 为
`approve_platform_authority`、`register_service`、`register_service_role_binding`、`revoke_service_role_binding`、`revoke_service`；Service
HostBinding 为
`offer_service_host_binding`、`issue_service_host_binding`、`revoke_service_host_binding`；Participant
HostBinding 为
`offer_participant_host_binding`、`issue_participant_host_binding`、`revoke_participant_host_binding`；Person Provider Registry 为
`register_person_provider`、`update_person_provider`、`suspend_person_provider`、`activate_person_provider`、`revoke_person_provider`、`set_default_person_provider`。

错误 body 是 `{code, message, details}`；`details` 为 null 或结构化对象，没有 `request_id`。授权失败使用顶层 `UNAUTHORIZED`
并带 details。HTTP 状态处理：

| 状态 | 含义与重要 code |
|---|---|
| 400 | 输入无效：`INVALID_ARGUMENT`、`INVALID_IDEMPOTENCY_KEY` |
| 401 | 认证/version/timestamp/nonce 错误 |
| 403 | 缺少 role/root 权限；`DOMAIN_NOT_AUTHORIZED` |
| 404 | 资源或当前证据缺失：`ANCHOR_NOT_FOUND`、`PARTICIPANT_NOT_FOUND`、`DID_NOT_FOUND`、`SERVICE_NOT_FOUND`、`SERVICE_AUTHORITY_NOT_FOUND`、`SERVICE_BINDING_NOT_FOUND`、`SERVICE_ROLE_BINDING_NOT_FOUND`、`HOST_BINDING_NOT_FOUND`、`HOST_IDENTITY_NOT_FOUND`、`HOST_IDENTITY_REQUIRED`、`HOST_IDENTITY_NOT_CURRENT`、`SERVICE_HOST_BINDING_NOT_ACTIVE`、`PARTICIPANT_HOST_BINDING_NOT_FOUND`、`PERSON_PROVIDER_NOT_FOUND`、`PERSON_PROVIDER_DEFAULT_NOT_FOUND` |
| 409 | 状态冲突：例如 `ANCHOR_REVOKED`、`ANCHOR_PERMANENT`、`ANCHOR_TYPE_NOT_REGISTERED`、`ADDRESS_ISSUER_CONFLICT`、`DID_ALREADY_BOUND`、`DID_ALREADY_EXISTS`、`PARTICIPANT_ID_MISMATCH`、`PARTICIPANT_INACTIVE`、`REQUEST_REPLAY`、`SERVICE_ALREADY_EXISTS`、`SERVICE_NOT_ACTIVE`、`SNAPSHOT_HEAD_REGRESSION`、`BINDING_ID_REPLAY`、`ROLE_BINDING_ALREADY_ACTIVE`、`HOST_BINDING_REVOKED`、`HOST_BINDING_HASH_CONFLICT`、`HOST_IDENTITY_ALREADY_REGISTERED`、`HOST_IDENTITY_AUTHORITY_CHANGED`、`SERVICE_HOST_BINDING_REQUIRED`、`HOST_IDENTITY_REQUIRED`、`HOST_IDENTITY_NOT_CURRENT`、`PERSON_PROVIDER_ALREADY_EXISTS`、`PERSON_PROVIDER_REVISION_CONFLICT`、`PERSON_PROVIDER_REVOKED`、`PERSON_PROVIDER_NOT_ACTIVE` |
| 422 | proof/credential/profile 校验：例如 `INVALID_DID_SIGNATURE`、`INVALID_OPERATOR_SIGNATURE`、`INVALID_DELEGATION_SIGNATURE`、`INVALID_AUTHORITY_DELEGATION`、`INVALID_SNAPSHOT_SIGNATURE`、`PROOF_EXPIRED`、`PROOF_REPLAY`、`INVALID_PROOF`、`INVALID_SERVICE_BINDING`、`INVALID_SERVICE_ID`、`INVALID_SERVICE_NAME`、`INVALID_HOST_BINDING`、`INVALID_HOST_IDENTITY_ANCHOR`、`HOST_IDENTITY_KEY_NOT_ACTIVE`、`HOST_IDENTITY_AUTHORITY_NOT_ACTIVE`、`HOST_BINDING_OFFER_STALE`、`ANCHOR_TYPE_UNSUPPORTED`、`INVALID_PERSON_PROVIDER` |
| 500 | `INTERNAL` 或 `CONFIG` |
| 503 | `UNAVAILABLE`、`ATTESTATION_UNAVAILABLE`、`HOST_BINDING_AUTHORITY_DISABLED`、`HOST_AUTHORITY_UNAVAILABLE`、`DID_WEB_RESOLUTION_FAILED` |

## 4. 路由与规则

### 4.1 Anchors

- `GET /anchors?subject=...` 是面向活动 anchor 的 discovery projection；`subject` 必填，可选 filter 为
  `anchor_type`/`type`、`submitter_id`、`issuer_did`。`GET /anchors/{anchor_id}` 返回原始记录。没有任何读取经过 proof
  校验。
- `POST /anchors` 接受活动 Issuer 或 ChainOwner。必填：`anchor_type`、`payload_hash`（非空）、`valid_until`（0 =
  永久）。可选：`issuer_did`（若提供，必须等于签名者的 controller
  DID）、`subject`、`public_payload`、`service_id`、`profile`、`issuer_host`（HostRef）、`issuer_host_proof`、`subject_host`、`idempotency_key`。anchor
  type 必须已注册。`HostIdentityAnchor` 专用于其独立端点。`IssuedVc` 是 opt-in extension。
- `EmailBinding` 与 `DomainControl` 要求 subject 和 `service_id`。subject 形状是核心结构检查（EmailBinding 需 `Email` 且 local/domain 非空，DomainControl 需非空 `Domain`）。domain 白名单不是核心检查，由当前 issuance policy 决定：内置 v1 的 EmailBinding 仅结构校验、完全不使用 `authorized_domains`；DomainControl 仍要求 subject domain 在 issuer 的 `authorized_domains` 中，否则 403 `DOMAIN_NOT_AUTHORIZED`。带 `service_id` 时，该 service 必须 active，且必须有
  scope 非空的 active issuer `ServiceRoleBinding`。EmailBinding anchor 按 canonical Email 全局归属：若另一条 live
  anchor 的 `service_id` 不同，创建/续期返回 409 `ADDRESS_ISSUER_CONFLICT`。同一 service 的多个 live anchor
  允许。revoked/expired anchor 不阻塞新 owner；另一 service 取得归属后，已过期 anchor 不能续期。
- Anchor 创建幂等以 `(participant_id, idempotency_key)` 为 scope，指纹覆盖 issuer、type、payload
  hash、有效期、subject、public payload、service、profile 与 Host 字段。相同 key+fingerprint 返回 200 和原 id；不同
  fingerprint 是 409 `IDEMPOTENCY_KEY_CONFLICT`；key 持久化且属于 state hash。
- `POST /anchors/{anchor_id}/revoke` 与 `/renew` 要求 Issuer/ChainOwner 且为 submitter 或 ChainOwner；renew
  接受 `{valid_until}` 或 `{new_valid_until}`，拒绝 `0`/永久 anchor。
- `GET /anchors/{anchor_id}/attested?nonce=<nonce>` 返回 `AttestedAnchor {anchor_json, proof}`；`nonce`
  必填（1–256 字节，无控制字符）。`POST /host-identity-anchors` 返回 201 `{anchor_id, attested_anchor}`，要求活动 Issuer
  或 ChainOwner；anchor type 必须已注册。成功响应中的 proof 绑定到写请求的 nonce。
- 记录字段携带可选 Host 证据（`issuer_host`、`issuer_host_proof`、`subject_host`）；chain-owner 不判定 Host proof
  的信任。消费者通过 AnchorVerifier claim registry 校验。
- `GET /anchors` 是 subject projection 而非枚举。Anchor 地址为 `0x` + 64 位小写 hex，来自
  `next_anchor_seq`；participant id 单调递增且不复用。

### 4.1.1 版本化 issuance policies（root 治理）

每个 `(policy_id, version)` 是不可变定义，定义带 anchor-type scope。`GET /issuance-policies`
列出有效定义和每个 anchor type 的 active binding；旧 state snapshot 无该可选字段时使用内置
v1 默认值（state hash 不变）。内置 v1：`email-binding-structural@1` 仅校验 Email subject
形状，不检查 `authorized_domains`；`domain-control-authorized-domains@1` 保留
`authorized_domains` 检查。`POST /issuance-policies`（root signed op
`register_issuance_policy`）添加定义，`POST /issuance-policies/activate`
（`activate_issuance_policy`）激活已有定义，`POST /issuance-policies/disable`
（`disable_issuance_policy`）禁用当前绑定并 fail closed。未知 active policy/version、
scope 不匹配或禁用绑定都会拒绝 issuance。定义可带 `max_valid_until`（绝对上限，有效
valid_until 取 cap）；可选 `required_issuer_roles` / `required_issuer_business_types` /
`required_attributes` 是 issuer/attribute policy 扩展点。完整字段与错误码见英文契约 §4.1.1。

### 4.2 Participants 与 types

- 公开读取：`GET
  /participants`、`/participants/{participant_id}`、`/participants/by-did/{did}`、`/participants/by-operator/{operator}`、`/participants/next-id`、`/participants/{participant_id}/active-host-binding`，以及
  `/participants/{participant_id}/attested?nonce=...` 和
  `/participants/by-did/{did}/attested?nonce=...`。
- root 写操作：`POST /participants` `{controller_did, operator, chain_role, business_types,
  authorized_domains, did_signature}`；`POST /participants/{participant_id}/deactivate`；`POST
  /participants/{participant_id}/domains`；`POST /participants/{participant_id}/operator`；`POST
  /participants/{participant_id}/force-controller-did`。self 或 root：`POST
  /participants/{participant_id}/controller-did`。`did_signature`、`new_operator_signature`、`new_did_signature`
  是小写 hex 的 `GovernanceProof` 字节。controller DID 可以是 did:web（用加固 resolver 解析）或
  did:key。operator/controller 唯一性冲突是 409；root operator 轮换是 409 `ROOT_OPERATOR_ROTATION_FORBIDDEN`；停用
  root 签名者是 400。成功的 governance proof 消费于 `consumed_governance_proofs`（属于规范 state hash 与 snapshot）。
- `POST /anchor-types` 与 `POST /business-types` 仅 root 可调用且幂等；`business_types`
  是描述性的，从不是授权。两个集合都没有公开读取路由。removed type 以 422 `ANCHOR_TYPE_UNSUPPORTED` 拒绝；历史 anchor 仍可读取。

### 4.3 Service registry 与 HostIdentity

- `POST /service-authorities` 接受 root 签名的 `AuthorityDelegation` v2 `platform_record`；operator 必须映射到活动
  participant（`delegate_participant_id` 匹配）并且有活动 participant `PrincipalHostBinding`；服务保存完整
  credential。`GET /service-authorities/{operator}` 返回它。无效 credential 是 422
  `INVALID_AUTHORITY_DELEGATION`；缺少活动 binding 是 409 `PARTICIPANT_HOST_BINDING_REQUIRED`。
- `POST /services` `{service_id, service_kind, service_name?}` 由 root 或匹配的 platform authority
  调用。`service_id` 是 canonical 裸 did:web DID，不可变；`service_name` 是可选显示元数据，1..=128 个 trimmed
  字符、无控制字符（422 `INVALID_SERVICE_NAME`）。`service_kind` 是
  `base_gateway`/`advanced_platform`/`chain_owner`。响应是 `ServiceRegistryRecord`；新身份有空的
  `role_bindings`，不能签任何东西。`GET /services/{service_id}` 是
  discovery；`/services/{service_id}/attested?nonce=` 返回 `{service_json, proof}`。
- `POST /services/{service_id}/role-bindings` 接受 `{credential}`（did-sdk
  `ServiceIdentityBinding`，profile `credential.service-identity-binding/v2`）。claims 含
  `binding_id`、`service_id`、完整
  `verification_method`、`role`（`service`/`issuer`）、`scope`、`authority_kind`（`chain_account`）、`authority`（SS58）、`issued_at`、`valid_from`、`valid_until`（可选）、`epoch`
  和 `issuer_host`（HostRef）。服务要求 service_id/verification_method/role/scope 匹配，role-scope
  形状正确（`service` 无 scope，`issuer` 有非空 scope）、`authority_kind=chain_account`，并且 credential authority
  等于当前操作 operator（非 root actor 还必须是该 service 的已批准 platform authority）。它验证 Host proof 与有效期，解析 live
  did:web 文档（id、method、controller，service 在 `authentication`、issuer 在 `assertionMethod`），要求 service
  active，并强制 `binding_id` 全局一次性（409 `BINDING_ID_REPLAY`）。当 `[host_bindings].enabled` 时，还必须有对应此精确
  `issuer_host`（host_id 与当前 `host_key_binding_hash`）的活动 Service HostBinding，以及 current active
  HostIdentityAnchor（409
  `SERVICE_HOST_BINDING_REQUIRED`/`HOST_IDENTITY_REQUIRED`/`HOST_IDENTITY_NOT_CURRENT`）。role binding
  没有 host 字段。
- Revocation 是 `POST /services/{service_id}/role-bindings/{verification_method}/revoke`；history 是 `GET
  /services/{service_id}/history`。多个 active binding 只能在 verification method 不同时共享 role/scope；重新登记
  active method 是 409 `ROLE_BINDING_ALREADY_ACTIVE`；缺少 active binding 是 404
  `SERVICE_ROLE_BINDING_NOT_FOUND`。`POST /services/{service_id}/revoke` 仅 root，撤销该 service、其 active
  role binding 和 active Service HostBinding。
- `POST /platform/service-role-bindings` 是 admin-token bootstrap 路径：它接收 claims 和 authority proof，用
  chain-owner Host 签 `issuer_host_proof`，并执行相同的登记检查。它存在是因为 Host home 被本进程独占。
- `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=` 仅在 Host 有 current active
  HostIdentityAnchor 且存在匹配精确 `service_id`、`host_id`、当前 `host_key_binding_hash` 的活动 Service
  HostBinding 时，返回 `AttestedServiceHostBinding {binding_json, proof}`。`binding_json` 是精确的
  `ServiceHostBindingEvidence {service_id, host_id, host_key_binding_hash, binding_hash,
  valid_until}`；proof domain 是 `ServiceHostBindingAttestation-v1`。否则返回 404
  `HOST_IDENTITY_REQUIRED`、`HOST_IDENTITY_NOT_CURRENT` 或 `SERVICE_HOST_BINDING_NOT_ACTIVE`。消费者使用
  Host 的 AnchorProof root 并比对这三个字段；无 proof 的 status 只是 discovery。
- `GET /services/{service_id}/host-bindings/{host_id}/attested` 是 live `ServiceID↔HostID`
  attestation。`ServiceSigner` 每次签名都要求它；role binding 本身绝不授权 Host。
- DID record 路由（`GET /dids/{did}`、`POST /dids`、`/dids/{did}/update`、`/dids/{did}/delete`）是辅助 registry
  record；它们不建立 ServiceID、HostID 或 HostBinding 身份。

### 4.4 Service 与 Participant HostBinding

- Service subject：`POST /service-host-bindings/offer`，body 为 `{service_id, host_id,
  initial_host_key_binding_hash}` → `{claims}`；`POST /service-host-bindings`，body 为 `{claims,
  host_acceptance}` → `PrincipalHostBinding`；公开 `GET
  /service-host-bindings/{binding_hash}/status`；`POST .../revoke`。调用方是 root 或匹配的 platform
  authority。Participant subject 使用同构的 `/participant-host-bindings/...` 路由；offer/issue/revoke 仅
  root，且 `GET /participants/{participant_id}/active-host-binding` 返回其 active claims。
- claims 固定 `subject_kind`（`service` 或 `participant`）、subject id 与签发 chain-owner Host，没有
  role/scope/workspace 约束，也没有到期。offer 有效 600 秒。目标 Host 用当前 HostKeyBinding 对 canonical claims 输入签
  `host_acceptance`（HostExecutionProof v2）；服务从不接收 HostSeed 或 HostKey。每个 subject 可有多条 active
  binding（1..N Host）；已撤销 claims 不复活。记录位于 `state.host_bindings`，并纳入 state hash、snapshot 和
  audit。Participant 停用会撤销其 Participant HostBinding；Service 撤销会撤销其 Service HostBinding。无 proof 的
  status 读取只是 discovery。

### 4.5 管理与证据

- `GET /health` 报告 `{healthy, mode, detail, block_number, version, next_participant_id, audit_head,
  state_hash, attestation_signer}`；`/host-authority` 报告 `{host_ref}`，不可用时 503
  `HOST_AUTHORITY_UNAVAILABLE`；`/genesis` 是 genesis
  projection；`/metrics`、`/audit-log`、`/audit-log/head` 与 `/events`（WebSocket，best-effort
  broadcast，无回放）是公开的。`/snapshot` 与 `/restore` 使用 admin token。
- 记录证明端点：`GET /anchors/{anchor_id}/attested?nonce=`、participant attested 读取、`GET
  /services/{service_id}/attested?nonce=`，以及 `GET
  /services/{service_id}/host-bindings/{host_id}/attested?nonce=`（见 §4.3）、
  `GET /person-providers/{provider_id}/attested?nonce=`、
  `GET /person-providers/attested?nonce=` 与 `GET /person-providers/default/attested?nonce=`（见 §4.6）。
- proof 对象是 `{version: 1, nonce, attested_at, signer, signature}`。signer 是 chain-owner AnchorProof
  签名者。各 domain 为：

```text
AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}
ParticipantAttestation-v1\n{nonce}\n{attested_at}\n{participant_json}
ServiceAttestation-v1\n{nonce}\n{attested_at}\n{service_json}
ServiceHostBindingAttestation-v1\n{nonce}\n{attested_at}\n{binding_json}
PersonProviderAttestation-v1\n{nonce}\n{attested_at}\n{provider_json}
PersonProviderListAttestation-v1\n{nonce}\n{attested_at}\n{providers_json}
```

记录 JSON 从当前 state 序列化一次，并作为该精确字符串返回。proof 每次请求重新生成，并原样包含 inactive/revoked 记录。缺少签名者返回 503
`ATTESTATION_UNAVAILABLE`（绝不返回无签名记录）。`/health.attestation_signer` 是 discovery 数据，不是信任根：验证方必须使用其 Host
签名的 `host-trust-roots` 文档中的 AnchorProofRoots。服务没有 AnchorProof trust-root
配置或轮换端点；`[host].trust_roots_file` 只 bootstrap chain-owner Host 自己的文档。

### 4.6 Person Provider Registry（v0.9）

`PersonProviderRecord` 正好是 `{provider_id, display_name, service_id, verification_method,
assurance, auth_endpoint, auth_metadata?, state, default, revision, valid_from, valid_until,
created_at, updated_at}`。`state` 为 `active`、`suspended` 或 `revoked`；`default` 是至多一个的默认标志；`revision` 从 1 开始，每次改变 state 的写入递增；`valid_until: null` 表示不过期。该 registry 是 Provider discovery 元数据，**不是** Person 账本：记录绝不包含 PersonID、地址、PersonIdentityCredential 或自然人 profile 属性。它也不定义 Service 信任：`accepted_provider_ids` 与 `minimum_assurance` 仍属 Service 策略，默认 Provider 只是 App 的初始建议。

- `POST /person-providers`（operation `register_person_provider`）仅 root/ChainOwner，返回 201 与记录。body 为 `provider_id` 加上述元数据字段（不含 `state`、`default`、`revision` 与时间戳）。注册后为 active、非默认、revision 1，`created_at = updated_at = block_time`。`provider_id` 是稳定标识：推荐 canonical bare did:web ServiceID；其他 id 为 1..=128 个 ASCII 字母/数字，中间可有 `.`、`_` 或 `-`；静态路由段 `default` 与 `attested` 保留。`service_id` 是 canonical bare did:web ServiceID，`verification_method` 是该 `service_id` 下的完整 DID URL。`display_name` 为 1..=128 个去除首尾空白后的字符；`assurance` 为 1..=16 个不同值（各 1..=64 个字符、排序规范化）；`auth_endpoint` 是绝对 http(s) URL，最多 2048 字节；可选 `auth_metadata` 是 Provider 级 JSON object，最多 4096 序列化字节；`valid_from` 必填，`valid_until`（若提供）必须大于 `valid_from`。元数据非法为 422 `INVALID_PERSON_PROVIDER`；已存在的 `provider_id`（active、suspended 或 revoked）为 409 `PERSON_PROVIDER_ALREADY_EXISTS`，永不复用。
- `POST /person-providers/{provider_id}/update`（operation `update_person_provider`，body：替换元数据加可选 `expected_revision`）仅 root，返回记录。它替换可变元数据，绝不改变 `provider_id` 或 `state`；revoked provider 为 409 `PERSON_PROVIDER_REVOKED`。与当前元数据完全相同的 update 是 200 no-op。否则若提供 `expected_revision`，必须等于当前 revision，否则 409 `PERSON_PROVIDER_REVISION_CONFLICT`。update 若使某个 default provider 在 `block_time` 不再 active（有效期窗口），会在同一原子写入中清除其 default 标志。
- `POST /person-providers/{provider_id}/suspend|activate|revoke`（operation `suspend_person_provider`、`activate_person_provider`、`revoke_person_provider`；body：可选 `expected_revision`）仅 root。`suspend` 将 active→suspended、清除 default，已 suspended 时为 no-op；`activate` 将 suspended→active（active 为 no-op；revoked 为 409 `PERSON_PROVIDER_REVOKED`）；`revoke` 是终态、清除 default，已 revoked 时为 no-op。revoked provider 不能被 update、suspend 或 activate。
- `POST /person-providers/{provider_id}/default`（operation `set_default_person_provider`；body：可选 `expected_revision`）仅 root。只有 `block_time` 时 active（state 为 active 且有效期窗口包含 block time）的记录可以成为 default；否则 409 `PERSON_PROVIDER_NOT_ACTIVE`。设置 default 会在同一原子写入中清除之前 default 并同时递增两条记录的 revision；对已经是 default 的 provider 再次设置是 no-op。
- 所有 no-op 请求返回 200 与该未变记录，不递增 `revision`/`updated_at`，不持久化 state、不写 audit、不发 event。所有改变 state 的写入在唯一 state 写锁下执行，并原子地消费 request nonce、持久化 state 与 audit、发出 best-effort event（`PersonProviderRegistered|Updated|Suspended|Activated|Revoked|DefaultSet`）。`expected_revision` 是 compare-and-set：基于同一 revision 的并发 update 只有一个成功，另一个 409 `PERSON_PROVIDER_REVISION_CONFLICT`；不提供时写入仍被锁串行化，revision 显示提交顺序。
- 公开读取：`GET /person-providers` 返回当前时间有效窗口内的 active 记录，按 `provider_id` 稳定顺序；`GET /person-providers/{provider_id}` 返回任意状态的记录（含 suspended/revoked）；`GET /person-providers/default` 返回 active default，否则 404 `PERSON_PROVIDER_DEFAULT_NOT_FOUND`。attested 读取沿用 §4.5 的 nonce 规则：`GET /person-providers/{provider_id}/attested?nonce=` 返回 `{provider_json, proof}`（任意状态，domain `PersonProviderAttestation-v1`）；`GET /person-providers/attested?nonce=` 返回 `{providers_json, proof}`，其中 `providers_json` 是 active 记录的精确 JSON 数组（domain `PersonProviderListAttestation-v1`）；`GET /person-providers/default/attested?nonce=` 返回 active default（domain `PersonProviderAttestation-v1`）。

Registry state 位于 `state.person_providers`，属于 canonical state hash、snapshots 与 audit。State 不变量要求 map key 与记录 id 相等、`revision >= 1`、有效期窗口合法、至多一个 default 且 default 记录的 state 为 active。

### 4.7 PersonControlState、恢复与删除（v0.9）

chain-owner 在 `state.person_control_states` 中按 PersonID 保存每个未删除 Person 唯一的经证明
`PersonControlState`，并在 `state.last_recovery_receipts` 保存每个 Person 最新已接受的恢复回执。
签名对象、域与验证 helper 由 did-sdk 契约定义；这些路由沿用 §4.5 的 nonce-attested 证据边界。

- `POST /person-control-states?nonce=` 接受 Provider 签名的 `InitialRegistration`（H0 接受加
  Provider 签名），验证当前 HostIdentityAnchor/HostKeyBinding 证据与 active Provider，并创建
  epoch 1。已有 Person 对同一登记的精确重放返回 200 且不改写 state；同一 Person 的不同登记为
  409 `PERSON_CONTROL_STATE_ALREADY_EXISTS`。已被另一个未删除 Person 作为
  `active_host.host_id` 占用的 Host 为 409 `PERSON_CONTROL_HOST_OCCUPIED`。
- `GET /person-control-states/{person_id}?nonce=` 返回经证明的当前 state。
  `POST /person-control-states/{person_id}/recovery-transitions` 接受 R0 签名、H1 接受、R1
  持有证明的 `RecoveryTransition`，验证精确前一 epoch/state digest、新 Host HIA 证据、目标
  Host 独占性及三方签名，并原子替换 state、释放旧 Host。最后一次已接受转换的精确重放返回
  存储回执的新鲜证明；已消费 epoch 的不同转换为冲突。迁移到已被另一个 Person 占用的 Host 为
  409 `PERSON_CONTROL_HOST_OCCUPIED`。
- `POST /person-control-states/{person_id}/deletions?nonce=` 接受当前 HostKey 与当前 recovery
  authority 在独立删除域签名的类型化 `PersonDeletion`。服务要求精确当前 person/epoch/state
  digest、首次接受时 `issued_at` 在 ±300 秒内以及当前 Host 级证据，然后原子移除
  `PersonControlState`（释放其 Host）、移除恢复回执并写入
  `state.person_deletion_tombstones[person_id] = { person_id, deletion,
  previous_recovery_authority, receipt }`。响应是经证明的 `AttestedPersonDeletionReceipt`，其
  proof 使用 query nonce，receipt 含 `person_id`、`previous_epoch`、`previous_state_digest`、
  `host_id`、`retired_at` 与 `deletion_digest`。已存储签名删除的精确重放返回存储回执与 200
  （query nonce 可以不同）；tombstoned Person 的不同删除为 409 `PERSON_CONTROL_STATE_DELETED`。
  签名错误为 401，`issued_at` 过期/超窗为 401 `PERSON_DELETION_STALE`，epoch/state digest 错误
  为 409 `PERSON_DELETION_CONFLICT`。
- tombstoned PersonID 的再次登记为 409 `PERSON_CONTROL_STATE_DELETED`；其 PCS 读取、恢复转换、
  凭证签发、host-operation 验证与 backup-head 锚定均为 410 Gone 且 code 相同。缺失的未删除
  state 为 404 `PERSON_CONTROL_STATE_NOT_FOUND`。
- `PUT /backup-heads/{backup_set_id}`、`POST /host-current-credentials` 与
  `POST /host-operations/verify` 要求当前经证明的 Host/HIA/HostKeyBinding 证据；已退休 Host
  无法通过当前性。所有 state 变更都在唯一 state 写锁下以 candidate state 提交、audit 与 event
  处理原子执行。

同一 Host 必须至多有一个 active Person。占用关系由全部未删除 `person_control_states` 派生；
tombstone 不占用 Host，因此迁移与删除都立即释放 Host 供复用。登记/转换/删除的精确重放在
会错误拒绝它们的占用或时效规则之前判定。`state.person_deletion_tombstones` 属于 canonical
state hash、snapshots 与 restores；state 不变量拒绝重复 Host 占用、畸形 tombstone，以及同一
PersonID 同时 active 且 tombstoned。

## 5. State、快照与限制

内存 state 包括 participants 和索引、anchors、anchor types/business types、idempotency 记录、service
authorities、service identities、role-binding history、`host_bindings`、`person_providers`、`person_control_states`、`last_recovery_receipts`、`person_deletion_tombstones` 与 replay ledger（`consumed_request_nonces`、
`consumed_governance_proofs`、`consumed_service_binding_ids`）。`state_hash` 是完整 state 的 canonical JSON
的 `sha256:<hex>`，包含这些 ledger。成功写入在同一 SQLite 事务中更新 state 与 audit；events 在提交后
best-effort 发出。启动时验证 state hash、完整 audit chain/head 与不变量。replay ledger 属于 state hash 与 snapshot；
只有成功提交的写入才消费 nonce、proof fingerprint 或 binding id。
`person_providers` 与 `person_deletion_tombstones` 为空时不出现在 canonical JSON 中，因此没有这些字段的 pre-v0.9 state hash 不变；snapshot manifest version 仍为 `chain-owner-snapshot/3`，其 state JSON 携带这些可选字段。tombstone 及由其形成的 active Host 占用关系在 snapshot/restore 后保持；若 restore 后同一 Host 出现两个未删除 Person，或同一 PersonID 同时 active 且 tombstoned，`validate_invariants` 将拒绝该 restore。

Snapshot manifest version 是 `chain-owner-snapshot/3`；签名覆盖 `ChainOwnerSnapshot-v3\n` 加 canonical
manifest JSON。`/snapshot` 需要签名者，并抬高单调 audit floor；`/restore` 要求精确当前签名者、有效 manifest 与 state hash、在包含
audit 时执行 audit-chain 检查，并拒绝低于 snapshot head 的 floor（409 `SNAPSHOT_HEAD_REGRESSION`）。旧 snapshot version
不接受。成功的 state-mutating 写入追加 hash 链审计条目；幂等 anchor replay 不追加。

本服务是单实例的；没有 HA、多实例协调、外部 chain 进程或事件回放。没有独立的 service/governance authority key 或独立
authority state。HostBinding 属于 state hash 与 snapshots 中的 `host_bindings`。需要 Service HostBinding
证据的客户端必须使用 attested 端点并用 Host root 校验；其他路由不是替代信任来源。

## 6. 六份核心契约

- [Trusted-Service-Environment.md](guides/Trusted-Service-Environment.md) — lead 模型。
- [ChainOwnerSdk Interface Contract](ChainOwnerSdk-Interface-Contract.zh-CN.md) — governance proof 与
  Service Registry/HostBinding 管理。
- [chain-sdk Interface
  Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.zh-CN.md)
  — 服务侧读取、ServiceSigner 与 VC/SD 编排。
- [did-sdk Interface
  Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.zh-CN.md) —
  Host runtime、trust roots、AnchorVerifier 与本地钱包。
- [身份备份与 Host 迁移契约](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md) —
  Person 加密备份与新 Host 迁移（规范性草案，尚未实现）。
