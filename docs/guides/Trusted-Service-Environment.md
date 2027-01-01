# 可信服务环境：总体可信模型与规约

> 语言 / Language: 中文 | [English](Trusted-Service-Environment.en.md)

> 可信服务契约集的 lead 文档：本文件定义跨契约的 Principal、Key、Role、Credential、Anchor、VC、Proof 与信任根语义；各支撑契约定义自身接口的字段、线格式、权限和错误。计划、审计与历史文档不参与规范裁决。

| 项目 | 内容 |
|---|---|
| 版本 | v0.9.1 · 2026-12-30 · Phase 1 闭环（v2 baseline） |
| 性质 | 规范（Normative） |
| 权威 | 跨契约模型与判定规则以本文件为准；接口细节以对应支撑契约为准 |
| 支撑契约 | [ChainOwnerSdk](../ChainOwnerSdk-Interface-Contract.md)、[Centralized Chain Service](../CentralizedChain-Service-Contract.md)、[chain-sdk](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.zh-CN.md)、[did-sdk](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.zh-CN.md)、[did-sdk Person 备份与恢复](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)、[Person Backup Service（P3）](../PersonBackupService-Contract.md) |
| 读者 | 服务架构师、Gateway/AIMail 集成者、链主治理与安全审计人员 |

## 1. 目标与信任边界

系统要同时满足：可归因到稳定 Principal；验证方依据自己的信任根和可核证据独立验证；内容私密且公开证据只做最小披露；证据、权限或状态不明时 fail closed。

三个组件的边界：

| 组件 | 拥有的能力 | 不承担 |
|---|---|---|
| `did-sdk` | HostRuntime/HostContext、KeyVault 与 DidStore、DID/VC/VP/SD、HostKeyBinding、HostExecutionProof、HostKeyAgreement、Host 的 `host-trust-roots` 文档、`AnchorVerifier` | 链访问、issuer 授权、credentialStatus、did:web 网络解析 |
| `chain-sdk` | 服务侧链读写、attested 原始证据读取、`ServiceSigner`、服务身份校验、VC/SD 编排 | 链主治理写操作、持久化治理状态 |
| `chain-owner-sdk` | 链主治理规则、治理 proof、Service/ Participant HostBinding 管理接口、Person Provider Registry 规则 | HTTP、持久化、审计、进程生命周期 |
| `chain-owner` 服务 | 权威状态、AnchorProof 记录证明、Service HostBinding 证明、Person Provider Registry 状态/证据、SQLite/审计/快照 | VC 本体、Gateway/AIMail 私钥、Person profile |

**信任假设。** chain-owner 服务、其 root 权限和 AnchorProof 签名密钥是可信前提；验证方还要信任自己 Host 的 HostKey 与由 Host 签名的
`host-trust-roots` 文档。系统不是无信任假设的系统；链主服务被攻破会同时影响权威状态与证明根。

**记法。** 密钥、DID、SS58、HostRef 是 Key 表达；Role 是某次交互或治理中的资格，不是 Principal。稳定的
`ServiceID`、`participant_id`、email 与可轮换 key 分离。v8 的 Host 是唯一例外：`HostID` 就是 Host 的 Ed25519 `did:key`。

## 2. Principal、Key 与 Role

| Principal | 稳定标识 | Key 表达 | 主要归属证据 |
|---|---|---|---|
| Address | `email` | 一个 mail-signing did:key 及由同一 seed 域分离派生的 X25519 子钥 | EmailBinding anchor v2、EmailBindingVC、Gateway 的 AddressWorkspaceBinding |
| Host | `HostID` = HostKey 的 Ed25519 did:key | 固定 HostKey；`HostRef = {host_id, host_key_binding_hash}` | HostState v2 + HostKeyBinding v2、HostExecutionProof v2、HostIdentityAnchor、Service/Participant HostBinding、HostLicense v2 |
| Service | `ServiceID`（稳定、裸 `did:web`） | 该 ServiceID DID document 的 verification method（如 `#service`、`#issuer-mail`） | chain-owner ServiceIdentity + ServiceRoleBinding + 活动 Service HostBinding；live did:web 文档 |
| Participant | `participant_id` | `controller_did`（锚/断言 issuer）与 `operator` SS58（链写） | chain-owner ParticipantRecord、注册/轮换 proof |
| Person | `person_id` = 随机 `person:<32 位小写十六进制>` | 独立的 Person authority Ed25519 did:key（必须不同于 HostID） | Provider 签发的 W3C `PersonIdentityCredential`、`IssuedVc` anchor、Provider policy 与 `PersonHostBinding` |

- **Host 与 Service 分离。** Host 是执行与密钥保管实例；Service 是逻辑服务主体。ServiceID 的方法和 role/scope 由
  `ServiceRoleBinding` 授权，实际执行 method 的 Host 还必须持有覆盖其精确 HostRef 的活动 `Service HostBinding`。Service
  HostBinding 不是 role binding，也不是 Host 身份本身。
- **address 的稳定标识是 email。** 地址 key 轮换产生新的 EmailBinding anchor/VC，但 Address
  不变。`AddressWorkspaceBinding` 是 Gateway 控制面的地址↔Host/workspace 绑定状态，不是 Anchor/VC。
- **Host 只有一个固定 HostKey。** HostState v2 只有一条自签的 `HostKeyBinding` v2；替换 HostKey 会产生新的 HostID，旧
  HostIdentityAnchor、HostRef 关系、HostBinding 和 HostLicense 全部失效，没有旧→新连续性 proof。
- **Service 的 key 轮换不换 ServiceID。** 新 key 必须用新的 verification method ID，先发布 did:web 文档，再注册同 role/scope
  的重叠 `ServiceRoleBinding`，切换签名后撤销旧 binding 并移除旧 method；不能重用 method ID 换公钥。
- **用途隔离。** 内容签名、请求签名、VC issuer proof、链写 operator、Service role 方法、chain-owner AnchorProof 签名、HostKey 与
  HostExecutionProof 是不同 key/用途，不能混用。私钥只在 KeyVault 内；HostSeed 只由 Host main 持有。
- **Role 判定看当期证据。** participant active、chain role、domain、Service 状态、role binding 的
  state/validity/authority/epoch、当前 HostRef 的 Service HostBinding 都要分别检查；历史签发记录不等于当前授权。manager/owner
  session 等是控制面 Role，不是新的 Principal。
- **Person 不是链上账本记录。** chain-owner 不保存 Person profile、PersonID 目录或 PersonHostBinding。`person_id` 跨 Host、Address 与 Provider 不变；Provider discovery 只是 §5.1 的元数据登记。Provider 接受与 assurance 门槛是 Service 独立策略。

## 3. Credential、Anchor、VC 与 Proof

**CredentialKind 顶层恰好两类：Anchor 与 Vc。** Anchor 是公开、最小披露的公开记录；Vc 由持有者保存，可包含隐私内容和选择性披露。Vc 有两种格式：W3C VC（`W3cVc`）与非 W3C/native provider-profile VC（`ProviderVc`）。`ServiceIdentityBinding` v2、`PrincipalHostBinding`、`HostKeyBinding` v2、`AuthorityDelegation` v2、`HostLicense` v2 与 `PersonHostBinding` 是 `ProviderVc`（非 W3C/native）凭证，按 provider 规则验证，不进入 W3C VC 钱包。`PersonIdentityCredential`、`PersonServiceRelationshipVC` 与 EmailBindingVC 是 W3C VC。`HostExecutionProof` v2、`AnchorProof`、HostRef、anchor id 与 VC hash 是 proof 或引用，不是 Credential；不存在第三种 `CredentialKind`。

- **Anchor** 由 chain-owner 或相应权威注册表保存，记录 `anchor_id`、类型/profile、issuer、subject、payload
  hash、`service_id`、生命周期以及可选的 Host 证据（`issuer_host` HostRef、`issuer_host_proof`、`subject_host`）。当前
  core 类型是 EmailBinding（`anchor.email-binding/v2`，含
  `keyAgreementPublicKey`）、DomainControl（`anchor.domain-control/v1`）与
  HostIdentityAnchor（`host.identity-anchor/v2`）；`IssuedVc` 是需显式注册的 extension。
- **VC** 保存于持有者；EmailBindingVC 没有顶层 `anchor_id`，用 `credentialStatus.anchorId` 指向 EmailBinding 事实锚。带
  `IssuedVc` 锚的 VC 才以顶层 `anchor_id` 指向凭证锚。`did-sdk` 的 `verify_vc` 只验证格式、issuer proof 与有效期，不查 issuer
  授权或 `credentialStatus`。
- **`HostLicense` v2 是 Advanced ServiceID 签给 HostID 的 ProviderVc（非 W3C/native Provider VC）**，不是 DID
  document、Anchor、Service HostBinding 或 HostID 注册表。详见 §6.2。
- **Anchor≠Proof，Anchor≠VC。** chain-owner 的 `AnchorProof` 只证明其 AnchorProof 签名 key 签过某条记录的精确 JSON。
- **授权另查。** chain-owner 在锚创建时检查 active participant 的 Issuer/ChainOwner 角色、subject/domain、active
  service 及其 active issuer role binding（scope 非空）；Address 的活跃 EmailBinding 事实锚在 service 间保持唯一（不同
  ServiceID 冲突为 409 `ADDRESS_ISSUER_CONFLICT`）。Host 证据与业务语义必须由验证层另行检查。

**验证顺序固定：**

1. 取得带调用方 nonce 的原始证据，校验 proof version、nonce、signer 是否在 Host 的 `AnchorProofRoots` 中、对 exact JSON 的签名及
   expected anchor id；
2. 校验 anchor 生命周期：revoked、`valid_until`、now；
3. 校验 claim：重建 payload hash，按 `(anchor_type, profile)` 选择 claim verifier，校验主体、Host 证据等；
4. 如需要，再校验 VC 的 issuer proof、issuer 的当前角色/Service HostBinding、`credentialStatus` 与业务策略。

只有 `Valid` 的 EmailBindingVC 才能支撑邮件内容签名；`Missing`、`Expired`、`Revoked`、`Invalid`、`Unknown` 以及缺
resolver 的 `Unknown` 都 fail closed。`IssuedVcClaimVerifier` 是需显式注册的 optional verifier。

**三个哈希/引用不能混用。** `vc_hash` 是完整 VC JSON 的 BLAKE2b-256（含 proof、host_proof、credentialStatus、顶层
anchor_id），是 did-sdk 本地钱包的键；`anchor_payload_hash` 是去掉 proof、host_proof 和顶层 anchor_id 后的 `blake2b:`
哈希，用于 IssuedVc；`anchorId`
是链侧记录的寻址/状态引用。`HostRef` 的 `host_key_binding_hash` 是 HostKeyBinding 的哈希，不是上述任何一个。

## 4. 信任根与“新鲜证据”

唯一的 AnchorProof 信任根来源是**验证方自己 Host 签名的 `host-trust-roots` 文档**（HostScope store；HostID
签；`did-ddk/host-trust-roots/v2`）。它给出该 chain-owner 域的 did:key 签名者集合（any-of），没有 source selector 或阈值。首次
provisioning 可以显式用 File 或 Compiled：显式 File 失败不回退 Compiled；首次成功写入后只读 Host store 文档。只有 Host main 能用
`replace_trust_roots` 原子替换整组 roots，child 不能修改。系统没有标量 trust-root 配置或环境变量。

- 所有授权/验收路径必须显式持有 `AnchorProofRoots` 并用 did-ddk `AnchorVerifier`（`AnchorProofV1Verifier` + claim
  verifier）校验。缺失 roots、signer 不在 roots、nonce/claim 不匹配都 fail closed。
- 记录证明的 domain 不同：anchor 是 `AnchorProof-v1`，participant 是 `ParticipantAttestation-v1`，service 是
  `ServiceAttestation-v1`，Service HostBinding 是
  `ServiceHostBindingAttestation-v1`；HostIdentityStatus 用 `HostIdentityStatus-v1`，Host 自身用
  `HostExecutionProof` v2。不能把一种证明当另一种。
- **raw≠verified。** `GET /anchors/{anchor_id}`、`GET /participants/{participant_id}`、`GET /services/{service_id}`、Service
  HostBinding status 以及链主 `/health` 只是 discovery。chain-sdk 的
  `get_anchor_attested*`、`get_participant_*_attested`、`service_identity_attested`、`service_host_binding_attested`
  只返回 nonce 绑定的原始证据；名称带 `*_for_verification` 的便利方法也只生成 nonce 并解析 JSON，不验证
  proof，不能用于授权。`ServiceSigner` 才是 Service role 的校验+签名入口。
- **freshness。** anchor `AnchorProof` 由调用方 nonce 绑定（AnchorVerifier 不以 `attested_at`
  时间窗为必要条件）。participant/service/Service HostBinding 的记录 helper 还要求 `proof.attested_at` 在 ±300s
  内。验证方必须每次生成新 nonce；不要只验时间戳或复用 nonce。`HostIdentityStatus` 同样要求调用方 nonce。
- **验证分两层。** `AnchorVerifier` 的 proof→lifecycle→claim 不验证 VC proof、issuer 授权或业务策略；反过来，VC proof 也不证明
  anchor 有效。任何“已验证”结论都必须说明它覆盖了哪一层。
- `/health.attestation_signer`、`/host-authority` 的 HostRef 是发现值，不是信任根。链主更换 AnchorProof 签名 key 后，各验证方
  Host 必须用 `replace_trust_roots` 更新自己的 roots 文档。

## 5. ServiceID、ServiceRoleBinding 与 live Service HostBinding

`ServiceIdentity` 由 `service_id`（稳定 did:web）、可选 `service_name`、`service_kind`、`role_bindings` 与
`state` 组成。`service_name` 是可选显示元数据（1..=128 个 trimmed 字符，无控制字符），不参与 ServiceID
推导、签名或授权。`ServiceIdentityBinding` v2（`credential.service-identity-binding/v2`）用于登记 role
binding，claims 含 `binding_id`、`service_id`、完整
`verification_method`、`role`（`service`/`issuer`）、`scope`、`authority_kind=chain_account`、`authority`（SS58）、`issued_at`、`valid_from/valid_until`、`epoch`、`issuer_host`（HostRef），并由
authority 与 issuer Host 签名；`binding_id` 全局一次性。

`ServiceRoleBinding` 的字段是
`verification_method`、`role`、`scope`、`state`、`authority`、`epoch`、`valid_from`、`valid_until`；它**是
service 级授权，不含 Host 字段**。`service` role 的 scope 为空，method 必须在 did:web 文档的 `authentication`；`issuer`
role 的 scope 非空，method 必须在 `assertionMethod`，且 method 的 controller 等于 service_id。多个同 role/scope 的
active binding 只有在 verification_method 不同（密钥轮换重叠）时才允许。

**登记 role binding 时**，chain-owner 还要验证 credential 的 authority（root 或该 service 的已批准 platform
authority）、Host proof、live did:web 的 id/method/controller/relationship，以及正在签发该 credential 的
`issuer_host` 的 Host 身份与 HostBinding。活动 Service HostBinding 必须匹配该 service、该 host_id 与当前
`host_key_binding_hash`，并且 `issuer_host` 要有 current active HostIdentityAnchor；“该 service 任意 Host 有
binding”不满足。相关失败是 409 `SERVICE_HOST_BINDING_REQUIRED`，以及
`HOST_IDENTITY_REQUIRED`/`HOST_IDENTITY_NOT_CURRENT`。

**Service HostBinding 是 ServiceID↔HostID 的活关系。** `PrincipalHostBinding` 的 claims 固定
`subject_kind=service`、`subject_id=ServiceID`、`host_id`、`initial_host_key_binding_hash`，没有
role/scope/workspace 或到期；由服务 ID 的授权方（root 或该 service 的 platform authority）offer（600s 内有效），目标 Host
用当前 HostKey 对 claims 签 `HostExecutionProof` v2 作为 `host_acceptance`，再由授权方 issue。一个 Service 可有多个
Host，一个 Host 也可有多个 Service；撤销后 claims hash 不复活。Service 撤销会同时撤销其活动 Service HostBinding；Participant
停用会撤销其活动 Participant HostBinding。

**运行时证明。** chain-owner 提供 `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=...`，只在
Host 有 current active HostIdentityAnchor 且该 Host 有匹配 `service_id`、`host_id`、当前
`host_key_binding_hash` 的 active Service HostBinding 时，返回 `AttestedServiceHostBinding {
binding_json, proof }`。`binding_json` 是 exact `ServiceHostBindingEvidence { service_id, host_id,
host_key_binding_hash, binding_hash, valid_until }`，`proof` 的 domain 是
`ServiceHostBindingAttestation-v1`。缺失/不 current/无活动 binding 分别返回 404
`HOST_IDENTITY_REQUIRED`/`HOST_IDENTITY_NOT_CURRENT`/`SERVICE_HOST_BINDING_NOT_ACTIVE`。验证方必须用自己 Host
的 roots 验证 proof，并比对三个关键字段；无 proof 的 status 路由只是 discovery。

**`ServiceSigner` 每次 `sign` 都必须：** ① 用新 nonce 取 attested ServiceIdentity，要求 proof.signer 在
`trust_roots` 中并校验 `ServiceAttestation-v1`；② 用另一个新 nonce 取
`service_host_binding_attested(service_id, host_ref.host_id)`，`None` 即失败，要求 signer 在 roots 中并校验
proof，精确匹配 `service_id`、`host_id` 与 `host_key_binding_hash`；③ 解析 live did:web，要求 identity active
且存在当期有效的 exact `(verification_method, role, scope)` binding 及文档 relationship；④ 要求 binding.authority
等于 `expected_authority`、binding.epoch≥`min_epoch`；⑤ 签名并验证签名匹配已发布 method 公钥。

`ServiceSigner::new` 可以只描述身份；但每次 sign 时 `trust_roots`、`expected_authority`、正数 `min_epoch` 与
`HostRef` 任一缺失都 `ConfigError` fail closed。验证方不得用无 roots 的 Service 读取路径或脱离 HostBinding 的 role binding
做授权。role binding 撤销、Service 撤销、HostBinding 撤销或 HostIdentityAnchor 失效都会使后续签名失败；不会自动使既有 anchor/VC
失效，需要另行撤销或状态检查。

### 5.1 Person Provider Registry（v0.9）

chain-owner 的 **Person Provider Registry** 列出可用/默认身份 Provider。它不是 Person 账本，绝不保存 PersonID、地址、PersonIdentityCredential 或自然人 profile 数据。记录包含 `provider_id`（推荐 canonical did:web ServiceID）、`display_name`、`service_id`、`verification_method`、`assurance` 列表、`auth_endpoint`/`auth_metadata`、`state`（`active|suspended|revoked`）、至多一个的 `default` 标志、`revision`、`valid_from`/`valid_until` 与 `created_at`/`updated_at`。root/ChainOwner 治理负责注册、更新、暂停、激活、撤销与设置默认。公开读取只列出有效窗口内的 active Provider、返回 active 默认或按 id 查询；attested 读取使用 `PersonProviderAttestation-v1`/`PersonProviderListAttestation-v1`，并须用验证方自己的 AnchorProof roots 校验。suspended、revoked 或已过有效期的 Provider 不可用。

Registry 可用不等于 Service 信任。Service 验证 PersonIdentityCredential 时独立执行自己的 `accepted_provider_ids` 与 `minimum_assurance`，并检查 Provider、assurance、当前 anchor/credential 状态与自身策略。App 可以在 Service 接受的 active Provider 中自选；默认只是初始预选建议，不是强制选择。

## 6. Host 身份、Host 当前性与 HostLicense v2

### 6.1 Host 身份

`HostID` = HostKey 的 Ed25519 `did:key`，同时是 HostDID；它没有独立值。HostSeed 是 HostScope KeyVault 的 `HostRoot`
secret（`host-root/seed`），由 HostSeed/HostRootHash 经 HKDF 派生出唯一 HostKey。HostState 是
`did-ddk/host-state/v2` document，字段为 `schema`、`host_id`、`host_root_scheme`、一条 `host_key_binding`、可选
`host_instance_id`；没有 binding 链。Host main 初始化/打开 HostScope
store；`host_initialized`/`host_trust_roots` 是只读 helper。换 HostKey 会产生新 HostID，旧关系不延续。

`HostKeyBinding` v2（`host.key-binding/v2`）由 HostID key 自签，含 `host_id`、可选
validity、`host_root_scheme`、`host_fingerprint_provider`、signature；`binding_hash` 是 `blake2b:`
前缀哈希。`HostExecutionProof` v2（`host.execution-proof/v2`）由 HostID key 签，绑定 `purpose`、精确
`payload_hash`、`host_id`、`host_key_binding_hash`、`issued_at`、`nonce`。`HostRef` **只有** `{host_id,
host_key_binding_hash}`。

`HostIdentityAnchor`（`host.identity-anchor/v2`）由 `{claim, host_proof}` 组成：claim 含
`host_key_binding`（v2）与 `initial_authority_host_bindings`，host_proof 的 purpose 是
`host.identity-anchor`。**它是 initial-only**：claim 至少带一个 `PrincipalHostBinding`，每个都绑定同一个 HostID、pin 当前
HostKeyBinding hash 并通过 Host acceptance proof；chain-owner 对同一 HostID 的第二次初始 anchor 返回 409
`HOST_IDENTITY_ALREADY_REGISTERED`；不存在更新路径。权威方要求至少一个有效初始 authority HostBinding（address、service 或 participant
subject 的授权方/约束见 centralized 契约），且 `HostIdentityAnchor` 类型须已注册。

`HostIdentityStatus` 的 profile 是 `host.identity-status/v2`，字段有
`host_id`、`host_key_binding_hash`、`current_anchor_id`、`status`（active/retired/revoked/expired）、`issued_at`
与可选 `valid_until`。chain-owner 的 AnchorProof 签名 key 用 domain `HostIdentityStatus-v1` 对 exact status
JSON 签名；验证方要用自己的 Host roots 验证 signer，并检查 nonce、HostID、status/validity。当前性存储与验证在 did-sdk；它没有
额外的 pin/rollback state。ServiceHostBinding attestation 的 currentness 判断使用同一 current active
HostIdentityAnchor 和 `host_key_binding_hash`。

### 6.2 HostLicense v2

`HostLicense` 是 Advanced 平台以自身 **ServiceID 的 did:web verification method**（role `issuer`、scope
`mail`）签发的 ProviderVc（非 W3C/native Provider VC），格式为 `credential.host-license/v2`，平台侧 grant 为
`credential.host-license-grant/v2`。issuer 是 `issuer_service_id` + `issuer_verification_method`，不是独立的
did:key issuer authority，也不使用 AuthorityDelegation 或许可证 issuer binding。签发前 Advanced 的 `ServiceSigner`
用 Host roots 校验 chain-owner attested ServiceIdentity、live did:web、role/scope、authority、epoch 与平台
HostRef。

claims 包含 `issuer_service_id`、`issuer_verification_method`、被许可 Host 的
`host_id`/`subject_host`/`issuer_host`（HostRef，`issuer_host.host_id == host_id`）、machine
pubkey、hostname、admin email、product、配额与 `expires_at`。Host 是 subject，须用 `HostExecutionProof`
v2（purpose `credential.host-license.issue`）对同一 canonical claims signing input 签名，补成 `HostLicenseV2
{profile, claims, issuer_signature, subject_host_proof}`。验证者必须用自己信任的 attested
**ServiceIdentity**、live did:web 和 expected HostRef 验证 issuer signature（role issuer/scope mail；检查
method relationship、active binding、authority/epoch），再验证 subject Host
proof、到期与配额。`HostLicenseV2::verify_with_context` 不自行抓取 attested 记录或 trust roots。

### 6.3 HostKeyAgreement 与加密交付

HostKeyAgreement 是 HostKey seed 经 HKDF 直接派生的 X25519 子钥（不是 Ed25519→X25519
转换）。`HostKeyAgreementBinding`（`host.key-agreement/v1`）由 HostID key 签名，发布
`host_id`、`host_key_binding_hash`、`key_agreement_public_key`、`issued_at`、可选
`valid_until`。HostLicense v2 签发请求必须携带该 binding；平台验证它匹配当前 HostRef 后，用 `host.license-delivery/v1` 信封把
grant 加密给 recipient HostID/HKB/agreement key。信封字段包含 recipient 信息、ephemeral public key、nonce 与
ciphertext，AAD/加密绑定 recipient 与交付内容；X25519 ECDH、HKDF 与 ChaCha20-Poly1305 的组合由 did-sdk 定义。API/email
只交付加密信封，standalone 在 Host main 内用 `HostContext::open_host_license_delivery` 解密。HostLicense 是
ProviderVc，加密不改变其类型。只有 v2 格式可用，HostLicense v1 及独立 did:key issuer binding 不属于当前信任模型。

## 7. 治理权限、证明签名与运行边界

- **root** 是 active `ChainOwner` Participant 的 Role，且其 operator 等于 chain-owner 配置的
  `[service].root_controller`。root 负责参与者、anchor type、domain、operator/controller 轮换与 service registry
  治理，包括仅 root 可写的 Person Provider Registry。**platform authority** 是 root 以 `AuthorityDelegation` v2 `platform_record` 批准的 operator，按
  `service_kind`/`scope_id` 限定在 service registry 的特定操作；审批和每次使用都要求 delegate participant 的 Participant
  HostBinding 仍 active。该 `platform_record` 无内嵌过期，当前没有公开的 deactivate/inactive 路由；HostBinding
  撤销会禁用其平台操作。AuthorityDelegation v2 只用于 service registry 平台授权，不是 HostLicense 的授权链。
- **chain-owner AnchorProof 签名 key** 是 chain-owner 服务自己的 Ed25519 key（`[attestation]`），不是
  Participant，也不属于 chain-owner-sdk `OwnerKeys`。它签 anchor/participant/service/Service HostBinding
  记录证明。`[host]` 的 Host main 用自己的 HostKey 签 HostExecutionProof，是另一个 key/角色；当前 dev/test 下
  `[host_bindings].enabled` 时 anchor proof signer 也可作为 Service/Participant HostBinding 的 authority
  signer，但 proof domain 分离。
- chain-owner 是单实例 SQLite 服务，维护 host_bindings、person_providers、idempotency、service authority/state 等权威状态；快照签名为
  `chain-owner-snapshot/3`，restore 只接受当前 signer，且有单调 floor；没有多实例、HA、链节点或事件回放。admin bearer token 只用于
  snapshot/restore 与 `/platform/service-role-bindings` bootstrap，不是 Participant 身份。服务不保存 VC 本体。
- `chain-owner-sdk` 的 `GovernanceRules`/`AuthorizedEmbedded` 可在 host 内嵌运行，但 host
  必须自己提供认证、持久化、事务、审计、durable `consume_proof` 与 did:web resolver。Mock 后端只用于测试，不是生产 authority。
- 链写请求使用 v2 签名（`ChainOwnerRequest-v2`），绑定 method、path/query、op、timestamp、nonce 与 canonical
  body；timestamp ±300 秒，nonce 持久化消费防重放。读取除特定管理面外公开，但公开读取不等于已证明；所有安全决策必须再走 §4 的验证。服务权限：anchor 写入要求
  active Issuer/ChainOwner；root 操作要求 root；service registry 操作由 root 或匹配的 platform authority 执行；Person Provider Registry 写入要求 root/ChainOwner。

## 8. 端到端原则与检查表

1. **验证方自己计算。** 重建哈希、签名输入与 expected claims；不信任对方给的摘要、“已验证”布尔或 `/health` 发现值。
2. **先 roots，后 proof，再 claim。** 信任根只来自自己 Host 的签名文档；signer 必须在 roots 中；缺 roots 即 fail closed。
3. **区分层级。** anchor proof、生命周期、claim、VC proof、issuer 授权、Service HostBinding、credentialStatus、业务策略是不同检查。
4. **当前性。** role binding 与 Service HostBinding 都必须当期有效；HostID 的当前性看 current active
   HostIdentityAnchor（与精确 HKB hash）；HostKey 替换是新 HostID。
5. **现场角色。** 有效签名不证明 Role；看 Participant、ServiceRoleBinding、Service HostBinding 与 scope。
6. **失效传播。** 停用 participant/service、撤销 role binding/HostBinding/anchor 或换 HostKey 不会自动使所有既有 VC/anchor
   失效；需要撤销锚、缩短有效期、重签或宿主显式检查状态。
7. **最小披露与私密。** 公开 Anchor 只发布必要承诺；VC 与私密内容留在持有者/其 Host；服务不代替主体签名。
8. **规范字节。** 同一协议的 canonical form、hash、signing input、anchor binding、state path 与错误判定必须只由契约实现定义，不能各 SDK
   自行改写。

一个典型链路：Address 的 did:key 与 X25519 子钥登记于 EmailBinding anchor v2 → chain-owner 返回 `AnchorProof` → 验证方以
Host roots 经 `AnchorVerifier` 验证 → Gateway 签发并内联交付 EmailBindingVC → AIMail 用本地 VC 与 status resolver
确认 `Valid` → 邮件内容签名只在此时允许。VC 的 issuer 必须等于 anchor 的 issuer。

## 9. 第一阶段 Person 身份与凭证闭环（v0.9）

第一阶段增加 Person 归属、凭证、当前 Host 控制与恢复，同时不引入 Person 账本、新 AnchorType 或新 AnchorSubject。闭环如下：

- **Person principal。** `person_id` 是随机 `person:<32 位小写十六进制>`（16 字节 CSPRNG），跨 Host、Address、Provider
  不变。`Person { person_id, person_authority }` 的 Person authority 是独立的 Ed25519 did:key，必须不同于 HostID。
  did-sdk 与 chain-owner 都不保存 Person 注册表；Provider Registry 记录只是 Provider 元数据（§5.1）。Service 信任仍由
  `accepted_provider_ids` 与 `minimum_assurance` 决定，不由 registry 成员关系或 default 决定。
- **Person 当前 Host 权威与恢复。** chain-owner 持有唯一的经证明 `PersonControlState`：epoch、精确当前
  Host/HIA/HostKeyBinding/Person authority、recovery authority 与活动 backup collection/head。恢复是下一
  epoch 的 R0 签名、H1 接受、R1 持有证明的 `RecoveryTransition`；chain-owner 验证精确前一状态、原子应用
  并证明绑定前后状态的 receipt。已退休 Host 权威无法通过当前性验证。普通操作使用短期
  `HostCurrentCredential` 加匹配 HostExecutionProof，不能当作 bearer token；高风险操作必须在线向
  chain-owner 验证。
  同一 Host 同一时间至多承载一个未删除 Person：初始登记与恢复转换都拒绝已被另一个 Person 占用的
  Host，而同一 Person 登记或最后一次已接受转换的精确重放仍幂等，并在占用检查之前判定。转换提交后
  释放旧 Host。永久删除是当前 HostKey 与当前 recovery authority 分别签名的类型化 `PersonDeletion`；
  chain-owner 验证精确当前状态与 Host 证据、要求 `issued_at` 时效，移除 `PersonControlState` 立即
  释放 Host，并记录持久 tombstone 与链主证明的 `PersonDeletionReceipt`。被 tombstone 的 PersonID
  不得再次登记、恢复、获取凭证、执行高风险操作或写 head；已接受删除的精确重放返回其回执，该 Person
  的任何其他删除都冲突。App 在绑定新 Person 前必须先迁移或删除其 Host 上已有的 Person。
- **PersonIdentityCredential。** Provider 签发 W3C VC `credential.person-identity/v1`，subject 含 `person_id`、
  `person_authority`、`host_id`、`assurance`（可选 `display_name`，允许额外 Provider 属性）。它用顶层 `anchor_id`
  指向已有的 `IssuedVc` anchor，使用已有的 `anchor_payload_hash`，不引入新 AnchorType。同一 Person 可有多张独立验证的
  Credential；App 永不自行签发它。
- **PersonHostBinding。** 这是复用 `host.principal-binding/v2` 线结构、`subject_kind = "person"` 的 `ProviderVc`；
  绑定 Person authority、`person_id`、当前 HostID 与 HostKeyBinding。它只在 did-sdk/App 范围内，永不写入 chain-owner 的
  `host_bindings` 或 HostIdentityAnchor。调用方提供完整候选集时，同一 Person、同一 Host 各至多一个 active binding；inactive
  binding 不冲突。
- **PersonServiceRelationshipVC。** 当前 ServiceID 签发 W3C VC `credential.person-service-relationship/v1`；subject claims
  包含 `service_id`、`person_id`、`relationship`、`scope`（`person` 或 `address`）、`request_id`、`confirmation_hash`、
  `host_id`、`confirmed_at`、`valid_until`，`address` 只在 address scope 出现。它用顶层 `anchor_id` 指向已有
  `IssuedVc` anchor，不引入关系专用 AnchorType。Service 负责 request 一次性与 `request_id` 幂等。
- **闭环验证链。** `verify_vc` 仍只做格式、签名、有效期，不查 anchor。`verify_person_identity_chain` 检查 typed credential
  与 proof/日期、`IssuedVc` claim 与 anchor/VC 绑定、anchor currentness、Provider policy/identity/assurance，并与完整的
  PersonHostBinding 链等值校验。Host key currentness、Provider Registry currentness 与全局唯一性仍由调用方显式检查；
  缺失或不可验证的证据 fail closed。
- **签发治理与统一签发 v2。** chain-owner 的不可变 `policy_id@version` 定义按 anchor type 治理 anchor 签发；
  issuer 侧 did-sdk `IssuancePolicyRegistry`/`IssuancePolicyContext` v2 与共享 reissue dispatcher 在
  Provider/Service/Gateway 的 VC 签名前治理签发。每次签发有 `origin`：`Fresh` 或 `Reissue`
  （`Renewal` 是当前唯一重签 reason）。`Ordinary` 是前 v2 legacy 默认值，v2 永不发出。重签是带精确
  predecessor 与证据摘要的标准签发来源，不是独立的恢复旁路。当前 active 的版本化 policy 必填且
  fail closed；每次成功的 v2 签发记录固定九字段 receipt（`profile`、`policy_id`、`policy_version`、
  `issuance_reason`、`predecessor`、`authorization_digest`、`new_credential`、`new_anchor`、
  `effective_valid_until`）。恢复驱动的 Provider PersonIdentityCredential 与 Service relationship 重签
  使用当前 anchored 路径、`Ordinary` 与 purpose-specific issuer-local policy gate，不发出 v2 receipt。
- **Credential 分类。** `CredentialKind` 恰好为 Anchor 或 Vc；Vc 为 `W3cVc` 或 `ProviderVc`。Anchor 与 VC
  保持区分；proof 与引用（`HostExecutionProof`、`HostRef`、AnchorProof、anchor id、VC hash）不是凭证，
  不是第三种 kind。
- **Person 备份与恢复。** Person 备份是唯一的 K_unlock 派生格式下的签名、追加式 **Backup Collection**，
  包含 catalog、按 `host_id + identity_version` 索引的 **identity snapshot**，以及按 `date + sequence`
  索引的 **private data block**。identity snapshot 与 private block 是可独立下载并认证的对象；恢复先只
  打开所选 identity snapshot，之后再下载 private block。集合 handle、access authority 与 root key 必须
  同时依赖 canonical 昵称、口令、K_unlock 与 catalog salt；恢复 QR 只携带加密的 K_unlock 恢复数据。
  口令不落盘、不到达独立的 Person Backup Service。恢复使用 PCS 与 RecoveryTransition receipt；
  Provider/Service 恢复重签绑定当前 A1/R1 authority 与 transition digest。新一代创建全新集合，使用新
  K_unlock、catalog salt、owner 与 recovery authority 及新 QR；口令只有在通过当前新建策略后才可沿用。
  源集合保留为归档、不被撤销，旧密钥/口令/K_unlock 仍可解密它。

第一阶段的 v1 实现与验收证据见 AIMail app 仓库的历史验收报告；v2 的实现结果和未关闭的安全审查项见 [2026-12-30 可信模型安全审查](https://github.com/metercai/aimail-app/blob/main/docs/aimail-trusted-model-security-review-2026-12-30.md)。v2 尚未完成真机和多设备验收，v1 验收不能视作 v2 验收。本节是跨契约总结；字段级定义以对应支撑契约和 P3 服务契约为准。

## 10. 六份契约

六份文档组成唯一规范闭环，其他计划、审计与历史文档仅供追溯，不参与信任语义裁决：

- [Centralized Chain Service Contract](../CentralizedChain-Service-Contract.md) — 链主权威状态、HTTP/WS
  线协议、权限、记录证明与快照。
- [ChainOwnerSdk Interface Contract](../ChainOwnerSdk-Interface-Contract.md) — 治理 proof、Service
  Registry、HostBinding 与 Person Provider Registry 管理面。
- [chain-sdk Interface
  Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.zh-CN.md) —
  服务侧链能力、ServiceSigner、attested 读取与 VC/SD 编排。
- [did-sdk Interface
  Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.zh-CN.md) —
  HostRuntime/HostContext、Host 信任根、AnchorVerifier、DID/VC/钱包。
- [Person 备份与恢复契约](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md) —
  Person 加密备份、PCS/RecoveryTransition 权威与恢复驱动的凭证重签。


### 10.1 P3 服务契约

[Person Backup Service Contract](../PersonBackupService-Contract.md) 是链主 P3 备份服务的字段、路由、权限与错误定义，受本 lead 和 did-sdk 身份备份契约约束。它作为服务实现契约列入规范索引，但不改变上文“六份契约”的计数；三者冲突时以六份契约为准，P3 不得放宽其安全要求。
