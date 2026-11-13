# ChainOwnerSdk 接口契约（v0.1，M1 冻结）

| 项 | 内容 |
|---|---|
| 包 | `chain-owner-sdk` v0.1.0 |
| 状态 | M1 契约冻结；M2/M3 已实现 Mock/Centralized；M6 实现 Chain POC |
| 依赖 | `chain-sdk` v0.1.1、`did-sdk` v0.2.1、`keyvault-core` v0.2.1 |
| 规范来源 | `docs/00-initialization-plan-v1.md`、`03-ChainOwnerSdk接口契约与实现规格书1.md` |
| 变更规则 | 破坏性变更必须升 minor 并保留兼容层；v0.1 只允许 additive |

## 1. 定位与边界

`chain-owner-sdk` 是链主（身份服务商）专用库：

- 包装 `Arc<dyn ChainSdk>`（内部角色固定 `Issuer`），复用锚定读/写、参与方查询、DID 解析、事件；
- 额外暴露治理：注册/停用参与方、锚定类型注册、operator 轮换、强制 DID 轮换、委托锚定；
- 管理链主两类密钥：`chain-account/`（sr25519）+ `participant-did/`（ed25519）；
- 不存储 VC（归 `did-sdk`）；
- 不把治理方法加入 `chain_sdk::ChainSdk`；
- 不启动运行时，不假设进程形态，可被中心化服务或未来链主节点内嵌。

三层权限检查：

1. **SDK/配置层**：链主参与方记录 `chain_role == ChainOwner` 且 active；
2. **证明层**：目标参与方/新 operator/新 DID/用户 A 的签名、时间窗、目标 id；
3. **提交层**：服务端校验 `operator == root_controller`；链上校验 extrinsic signer。

`business_types` 永远不参与以上判定。

## 2. 公开 trait（M2 起实现）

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

    /// `authorization_signature` = did-sdk `DelegationAuthorization::to_bytes()`.
    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError>;

    // v0.1 extensions (additive)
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

工厂（M2）：

```rust
pub fn build_chain_owner_sdk(
    config: &ChainOwnerConfig,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError>;
```

## 3. 类型

### 3.1 `OwnerIdentity`

```rust
pub struct OwnerIdentity {
    pub participant_id: u32,
    pub controller_did: String, // did:web
    pub operator: String,       // SS58
}
```

构造时读取参与方记录并校验：id、DID、operator 一致；`chain_role == ChainOwner`；active。
失败：`OwnerIdentityMismatch` / `NotChainOwner` / `OwnerNotRegistered`。

### 3.2 `GovernanceProof`（注册 / operator 轮换 / DID 轮换）

```rust
pub struct GovernanceProof {
    pub version: u8,                    // 1
    pub purpose: ProofPurpose,
    pub signer_did: Option<String>,     // did:key（DID 类证明）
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

编码：`chain_sdk::canonical_json` 的 UTF-8 字节；`GovernanceProof::to_bytes/from_bytes`。
时间窗：默认 ±300 秒；服务端可配置。重放：`consumed_proofs` 表 + proof 哈希（M4）。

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

`prepare_registration` 对 `business_types` 按稳定字符串排序去重、对 `authorized_domains` 排序去重；`signing_input` 使用规范化后的顺序。调用方必须用返回的顺序签名并原样提交。

### 3.4 委托授权 `did_sdk::DelegationAuthorization`

```rust
pub struct DelegationAuthorization {
    pub version: u8,                 // 1
    pub vc_hash: String,             // did_sdk::anchor_payload_hash(&vc)
    pub delegate_did: String,        // 链主 did:web
    pub delegate_operator: String,   // 链主 SS58
    pub timestamp: u64,
    pub signer_did: String,          // 用户 A did:key
    pub signature: Vec<u8>,          // Ed25519 over DelegationAuthorization-v1
}
```

用户 A 的流程：

```text
vc_hash = did_sdk::anchor_payload_hash(&vc)
auth = sdk.sign_delegation_authorization(vc_hash, owner_did, owner_operator, now)
authorization_signature = auth.to_bytes()
```

链主校验：

1. `DelegationAuthorization::from_bytes`；
2. version / 字段 / `signer_did == issuer_did` / `vc_hash` 匹配；
3. `delegate_did == owner.controller_did`、`delegate_operator == owner.operator`；
4. timestamp ±300s；
5. 用 `signer_did` 的 did:key 公钥独立验 `DelegationAuthorization-v1`；
6. 计算 D4 `payload_hash` 并提交。

## 4. 签名对象

唯一实现：`keyvault_core::signing_input::*`。

| 操作 | 输入 | 签名者 |
|---|---|---|
| 注册 | `ParticipantRegistration-v1`（id、DID、operator、role、business_types、domains） | 新参与方 `did:key` |
| operator 轮换 | `OperatorRotation-v1`（id、new_operator、timestamp） | 新 operator sr25519 |
| DID 轮换 | `ControllerDidRotation-v1`（id、new_did、timestamp） | 新 DID `did:key` |
| 委托锚定 | `DelegationAuthorization-v1`（vc_hash、delegate_did、delegate_operator、timestamp） | 用户 A `did:key` |

委托锚定 `payload_hash`（D4）：

```text
input = issued_vc_v1(issuer_did, subject_did, vc_type, vc_hash)
payload_hash = "blake2b:" + hex(BLAKE2b-256(input))
```

## 5. 线路编码

HTTP JSON 中：

- `did_signature` / `new_operator_signature` / `new_did_signature` / `authorization_signature`：**小写十六进制**字节字符串；
- `DelegatedAnchorRequest.authorization_signature` 是 `DelegationAuthorization::to_bytes()` 的 hex；
- 链上/服务端存储的签名仍是原始字节。

## 6. 配置（M2 解析）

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

密钥：`build_key_vault` 只打开一次；内部 `Issuer` 用 `build_*_with_vault` 注入；Mock 用
`build_mock_chain_sdk_with_state_handle_and_vault`。`[owner].operator` 与
`key_vault.keys.operator` 的 AccountId32 必须一致。

## 7. 后端

| 能力 | Mock | Centralized | Chain（v0.1 POC） |
|---|---|---|---|
| `chain_sdk()` 读 | 共享 `MockStateHandle` | chain-sdk HTTP | subxt 健康检查；storage `Unsupported` |
| 治理写 | 共享状态 + `persist()` | 签名 HTTP | 角色门禁后 `Unsupported` |
| 委托锚定 | 共享状态 | 签名 HTTP | `Unsupported` |
| 链主身份校验 | 空状态自动预置，非空读状态 | `get_participant` | 配置信任（`owner_verified=false`） |
| 事件 | 外部写不发事件 | WS | 区块事件 |

## 8. 错误

见 `crates/chain-owner-sdk/src/error.rs`。关键映射：

| 场景 | 错误 |
|---|---|
| 非 ChainOwner / root 不符 | `NotChainOwner` |
| DID 证明失败 | `InvalidDidSignature` |
| operator 证明失败 | `InvalidOperatorSignature` |
| 委托证明失败 | `InvalidDelegationSignature` |
| VC 类型无资格 | `IssuerNotAuthorizedForVcType` |
| 重复 DID/operator | `ParticipantAlreadyExists` |
| 证明过期 | `ProofExpired` |
| 证明重放 | `ProofReplay` |
| namespace 混用 | `KeyNamespaceViolation` |
| 服务结构化错误 | `Service { status, code, message }` |
| Chain POC 写链 | `Unsupported` |

## 9. 验收

| 编号 | 状态 | 说明 |
|---|---|---|
| O1 接口契约完整 | ✅ | trait + 类型 + 错误冻结 |
| O2 三后端切换 | ⚠️ | Mock/Centralized 完整；Chain POC 健康/门禁 + `Unsupported` 写 |
| O3 三后端语义一致 | ⚠️ | Mock/Centralized 各自通过；跨后端共用用例见 e2e |
| O4 复用 chain-sdk | ✅ | 读/锚定写委托 |
| O5 链主身份 | ✅ | Mock 自动预置；Centralized 启动校验 |
| O6 两类密钥 | ✅ | namespace 拒绝测试 |
| O7 治理权限 | ✅ | Mock/服务端权限测试 |
| O8 三段式 | ✅ | proof + root + 双向索引 |
| O9 注册字段 | ✅ | 五字段 + 双向索引 |
| O10 operator 轮换 | ✅ | 新 operator 签名 + root |
| O11 强制 DID 轮换 | ✅ | 新 DID 签名 + root |
| O12 business_types 不鉴权 | ✅ | 单测 + 服务权限测试 |
| O13 委托签名 | ✅ | did-sdk 解析 + 独立验签 |
| O14 委托字段 | ✅ | Mock + 服务 e2e |
| O15 委托资格 | ✅ | 白名单可配 |
| O16 私钥内置 | ✅ | 应用零密钥代码 |
