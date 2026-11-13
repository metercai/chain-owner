# 关于 `did-sdk` v0.2.1 的修订意见书

| 项 | 内容 |
|---|---|
| 致 | `did-sdk` 维护者 |
| 来自 | `chain-owner` 项目组（`chain-owner-sdk` + 中心化模拟链服务） |
| 日期 | 2026-11-13 |
| 版本 | v1.0 |
| 关联 | `chain-owner` 仓库初始化计划 v1（决策 D3、D4、D5、G10） |
| 当前依赖 | `did-sdk` / `keyvault-core` v0.2.0（tag 存在） |
| 目标版本 | `did-sdk` / `keyvault-core` **v0.2.1**（增量、向后兼容） |

---

## 0. 结论与请求摘要

`chain-owner-sdk` 的路径三委托锚定要求：

```text
用户 A（did-sdk<Client>）
  1. 用 did:key 签发 VC
  2. 计算 VC 的锚定哈希 vc_hash
  3. 对授权声明签名：
     DelegationAuthorization-v1
     {vc_hash}
     {delegate_did}       // 链主 did:web
     {delegate_operator}  // 链主 SS58
     {timestamp}
  4. 把签名结果交给链主代提交
```

当前 `did-sdk` v0.2.0 只提供 `sign_issue_authorization`，它签的是 `IssuedVc-v1`（`issuer_did/subject_did/vc_type/vc_hash`），**不是** `DelegationAuthorization-v1`；同时 `vc_hash_without_proof` / `vc_hash` 都是 `pub(crate)`，路径三的调用方无法计算 `vc_hash`。因此需要两项增量能力：

| 编号 | 优先级 | 是否阻塞 chain-owner v0.1 | 内容 |
|---|---|---|---|
| DS-01 | P0 | 是 | 新增 `sign_delegation_authorization` + `DelegationAuthorization` 结构 |
| DS-02 | P0 | 是 | 公开 VC 哈希函数，新增 `anchor_payload_hash` |
| DS-03 | P0 | 是（发布协同） | 发布 v0.2.1，供 `chain-sdk v0.1.1` 升级依赖 |
| DS-04 | P1 | 是（交付） | 契约文档、类型导出、golden vector、测试 |
| DS-05 | P2 | 否 | `sign_issue_authorization` 的时间戳语义文档化 |
| DS-06 | P2 | 否 | 可选：`DelegationAuthorization::verify` 便捷方法 |

> DS-01/DS-02 是路径三的硬阻塞；DS-03 是与 `chain-sdk` 的发布协同；DS-04 是质量要求。

---

## 1. 背景与边界

### 1.1 调用链

```text
chain-owner-sdk
  └── chain-sdk
        └── did-sdk
              └── keyvault-core
```

`chain-owner-sdk` 的 `submit_delegated_anchor` 接收用户 A 的授权签名，链主用 `did:key` 自包含公钥验签，然后写：

```text
AnchorRecord {
  anchor_type      = IssuedVc,
  submitter_id     = 链主 id,
  issuer_did       = A_did,
  delegated_by_did = 链主 controller_did,
  payload_hash     = "blake2b:" + H(issuer_did, subject_did, vc_type, vc_hash),
  valid_until,
}
```

其中 `vc_hash` 是用户 A 在签发 VC 后计算并签进授权声明的值。该值必须与 `chain-sdk` 的 `sd::payload_hash` 逐字节一致，否则验证方重建哈希会失败。

### 1.2 明确不请求的事情

- **不**改变 `DidSdk<Client>` / `DidSdk<Server>` 的现有类型参数、构造方式、后端模式。
- **不**改变 `IssueAuthorizationSignature`、`sign_issue_authorization` 的既有语义；新增委托签名 API，不替换旧 API。
- **不**要求 did-sdk 访问链、查询锚定、提交 extrinsic。
- **不**要求 did-sdk 依赖 `chain-owner-sdk`；新增类型必须是中立的 DID/VC 类型。
- **不**改变 `DidRecord.method` 的必填语义（中心化服务会返回该字段）。
- **不**改变选择性披露 `_sd` / `Disclosures` / VP 的既有格式。

---

## 2. 通用要求

1. **向后兼容**：所有新增 API 为 additive；现有公开签名、序列化格式、错误变体不变。
2. **不重复密码学实现**：签名/哈希必须调用 `keyvault-core::signing_input` / `keyvault-core::crypto` 的既有函数，不得复制格式字符串或哈希实现。
3. **测试**：现有测试全绿；新增测试覆盖“正确签名、篡改检测、错误参数、golden vector”。
4. **文档**：更新 `docs/DidSdk-Interface-Contract.md`（§3.2 Client API、§3.3 类型、签名对象说明）与 `README.md` 的状态/测试计数。
5. **导出**：`DelegationAuthorization`、`sign_delegation_authorization`、`vc_hash_without_proof`、`vc_hash`、`anchor_payload_hash` 均需从 crate 根可用（`did_sdk::...`），不能只停留在私有模块。
6. **发布**：完成后打 annotated tag `v0.2.1`，回复 commit SHA、测试命令与结果；同步 bump `keyvault-core` 包版本到 0.2.1（同一 tag）。

---

## 3. 修订项

### DS-01（P0）委托授权签名 API

#### 现状

`src/lib.rs:564`：

```rust
pub async fn sign_issue_authorization(
    &self,
    subject_did: &str,
    vc_type: &str,
    vc_hash: &str,
    _timestamp: u64,
) -> Result<IssueAuthorizationSignature, DidSdkError> {
    // ...
    let signing_input =
        keyvault_core::signing_input::issued_vc_v1(&issuer_did, subject_did, vc_type, vc_hash);
    // ...
}
```

它签的是 `IssuedVc-v1`，用于“发行方对 VC 签发的授权”，不是路径三的“用户 A 授权链主代提交”。`keyvault-core` 已经提供 `delegation_authorization_v1`（`keyvault-core/src/signing_input.rs:180`），但 did-sdk 没有公开 API。

#### 请求的类型

```rust
// src/types.rs
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationAuthorization {
    /// 固定 1，便于未来演进。
    pub version: u8,
    /// 被授权锚定的 VC 哈希（调用方用 DS-02 的 anchor_payload_hash 计算）。
    pub vc_hash: String,
    /// 链主 did:web。
    pub delegate_did: String,
    /// 链主 operator（SS58）。
    pub delegate_operator: String,
    /// Unix 秒；参与签名，服务端据此做新鲜度校验。
    pub timestamp: u64,
    /// 用户 A 的 did:key（自包含公钥）。
    pub signer_did: String,
    /// Ed25519 裸签名（对 DelegationAuthorization-v1 输入）。
    pub signature: Vec<u8>,
}
```

建议的辅助方法（可调整命名，语义不变）：

```rust
impl DelegationAuthorization {
    /// 重算待签名字节：
    /// delegation_authorization_v1(vc_hash, delegate_did, delegate_operator, timestamp)
    pub fn signing_input(&self) -> Vec<u8>;

    /// 序列化为 UTF-8 JSON 字节，供链主 `submit_delegated_anchor` 的
    /// `authorization_signature: &[u8]` 参数直接携带。
    pub fn to_bytes(&self) -> Result<Vec<u8>, DidSdkError>;

    /// 从字节反序列化；校验 version、字段非空、signer_did 是 did:key。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DidSdkError>;
}
```

#### 请求的方法

```rust
impl DidSdk<Client> {
    /// 用户 A 对“授权链主代提交锚定”签名。
    ///
    /// - vc_hash 必须由调用方用 DS-02 的 anchor_payload_hash 计算；
    /// - delegate_did / delegate_operator 是链主的 did:web / SS58；
    /// - timestamp 参与签名，调用方负责选取当前时间；
    /// - 使用当前 active did:key 的 ClientDid/Ed25519 密钥；
    /// - 返回自包含的 DelegationAuthorization（含 signer_did 与 signature）。
    pub async fn sign_delegation_authorization(
        &self,
        vc_hash: &str,
        delegate_did: &str,
        delegate_operator: &str,
        timestamp: u64,
    ) -> Result<DelegationAuthorization, DidSdkError>;
}
```

#### 语义约束

- 必须调用 `self.core.confirm_authorization(&["DelegationAuthorization".into()], "delegation", delegate_did)`（或等价的用户确认流程）；不得绕过 `ServerRequestHandler`。
- 签名输入必须且只能是：

```text
DelegationAuthorization-v1
{vc_hash}
{delegate_did}
{delegate_operator}
{timestamp}
```

由 `keyvault_core::signing_input::delegation_authorization_v1` 生成；不得自行拼字符串。
- `active_key()` 返回的 DID 必须是 `did:key:`；若当前 DID 是 `did:peer`，返回 `DidSdkError::Unsupported("delegation authorization requires did:key")`（POC 限制写进文档）。
- 参数校验：
  - `vc_hash`、`delegate_did`、`delegate_operator` 非空；
  - `delegate_did` 以 `did:` 开头（建议进一步要求 `did:web:`，但链主侧会最终校验）；
  - `timestamp > 0`；否则 `InvalidArgument`。
- `signer_did` 取当前 active DID；`signature` 为 raw Ed25519 bytes。
- `DelegationAuthorization::to_bytes` 使用紧凑 JSON（`serde_json::to_vec`），不要求 canonical 排序；签名不覆盖 JSON 外壳，只覆盖 `delegation_authorization_v1` 输入。
- 不修改 `IssueAuthorizationSignature` 与 `sign_issue_authorization`；两者并存。

#### 测试

新增 `tests/delegation_authorization.rs`：

1. 固定种子 / 固定 DID，调用 `sign_delegation_authorization`；
2. 用 `resolve_did_key(signer_did)` 解出公钥，验证签名覆盖 `delegation_authorization_v1`；
3. 与 `tests/vectors/signing_vectors.json` 的 `delegation_authorization_v1` 用例逐字节比对；
4. 篡改 `vc_hash` / `delegate_did` / `delegate_operator` / `timestamp` 任一字段 → 验签失败；
5. `delegate_did` 为空 / `timestamp == 0` → `InvalidArgument`；
6. `to_bytes` / `from_bytes` 往返一致；`from_bytes` 拒绝 `version != 1`、空 `signer_did`、非 did:key；
7. 用户拒绝确认（`UserRejected`）1:1 透传。

#### 验收

- 链主侧无需了解 did-sdk 内部，即可用 `signer_did` 验签；
- 授权声明与 `keyvault-core` 的定义完全一致；
- 路径三的 `authorization_signature` 字节可被中心化服务解析。

---

### DS-02（P0）公开 VC 哈希函数 + 锚定哈希

#### 现状

`src/vc.rs:435` / `444`：

```rust
pub(crate) fn vc_hash_without_proof(vc: &VerifiableCredential) -> Result<String, DidSdkError>;
pub(crate) fn vc_hash(vc: &VerifiableCredential) -> Result<String, DidSdkError>;
```

两者都是 `pub(crate)`，路径三的用户 A 无法计算 `vc_hash`。同时 `chain-sdk` 在 `src/sd.rs` 自己实现了三份哈希：

- `payload_hash`：去掉 `proof` + `anchor_id`，返回 `blake2b:<hex>`；
- `vc_signing_input`：去掉 `proof`，BLAKE2b hex；
- `vp_signing_input`：完整 VC，BLAKE2b hex。

这与 did-sdk 内部实现存在 `anchor_id` 是否排除的细微差异，长期会漂移。

#### 请求的 API

```rust
// src/vc.rs（或 src/lib.rs 重新导出）

/// VC 去掉 proof、保留 anchor_id 的 BLAKE2b-256（小写 hex）。
/// 用途：IssuedVc-v1 签名输入、VC 签发哈希。
pub fn vc_hash_without_proof(
    vc: &VerifiableCredential,
) -> Result<String, DidSdkError>;

/// 完整 VC（含 proof / anchor_id）的 BLAKE2b-256（小写 hex）。
/// 用途：VP-SD-v1 的 vc_hash。
pub fn vc_hash(
    vc: &VerifiableCredential,
) -> Result<String, DidSdkError>;

/// 锚定载荷哈希：去掉 proof 与 anchor_id，紧凑 JSON，BLAKE2b-256，
/// 返回 "blake2b:<hex>"。必须与 chain-sdk::sd::payload_hash 逐字节一致。
pub fn anchor_payload_hash(
    vc: &VerifiableCredential,
) -> Result<String, DidSdkError>;
```

#### 语义表（必须写进契约文档）

| 函数 | 去掉 `proof` | 去掉 `anchor_id` | 返回 |
|---|---|---|---|
| `vc_hash_without_proof` | 是 | 否 | 小写 hex（无前缀） |
| `vc_hash` | 否 | 否 | 小写 hex（无前缀） |
| `anchor_payload_hash` | 是 | 是 | `blake2b:<小写 hex>` |

- 三者均对 `serde_json::to_vec` 的紧凑 JSON 计算 BLAKE2b-256；字段顺序由 `VerifiableCredential` 结构体固定；
- `anchor_payload_hash` 必须与 `chain-sdk` 的 `sd::payload_hash` 输出**逐字节相同**；
- 现有 `vc_hash_without_proof` / `vc_hash` 的内部实现保持不变，只改可见性；`anchor_payload_hash` 新增。

#### 为什么需要

路径三流程：

```text
1. 用户 A 用 did-sdk<Client> 签发 VC
2. vc_hash = did_sdk::anchor_payload_hash(&vc)
3. did_sdk::sign_delegation_authorization(vc_hash, chain_owner_did, chain_owner_operator, now)
4. 把 DelegationAuthorization.to_bytes() 交给链主
5. 链主计算 payload_hash = "blake2b:" + H(issued_vc_v1(A_did, B_did, vc_type, vc_hash))
6. 验证方重建 vc_hash 与锚定比对
```

没有公开的 `anchor_payload_hash`，用户 A 只能复制 `chain-sdk` 的私有逻辑，必然漂移。

#### 测试

新增 `tests/vc_hash_parity.rs`：

1. 固定 VC（含 `_sd`、`proof`、`anchor_id`）分别调用三个函数，断言预期值；
2. `vc_hash_without_proof` 包含 `anchor_id`；`anchor_payload_hash` 不包含；
3. 改变 `anchor_id` 不影响 `anchor_payload_hash`，但影响 `vc_hash_without_proof` / `vc_hash`；
4. 改变 `proof` 不影响 `anchor_payload_hash` / `vc_hash_without_proof`，但影响 `vc_hash`；
5. 与 `chain-sdk v0.1.1` 的 `sd::payload_hash` / `sd::vc_signing_input` / `sd::vp_signing_input` 做跨仓 golden vector 比对（可在 chain-owner 的 e2e 测试中执行，也可在 did-sdk 内用固定期望值）。

---

### DS-03（P0，发布协同）发布 v0.2.1

#### 请求

1. 将 `did-sdk` 包与 `keyvault-core` 包的版本从 `0.2.0` 升到 **`0.2.1`**（`Cargo.toml` 第 3、18 行；workspace 依赖 `keyvault-core` 第 25 行）；
2. 打 annotated tag `v0.2.1`；
3. 回复：
   - tag 指向的 commit SHA；
   - `cargo fmt --check`、`cargo clippy --all-targets --all-features -- -D warnings`、`cargo test --locked --all-features`、`cargo doc --no-deps` 结果；
   - 新增/修改的公开 API 列表；
   - 与 `chain-sdk v0.1.1` 的兼容性说明（chain-sdk 会把依赖从 v0.2.0 升到 v0.2.1）。

#### 发布顺序

```text
did-sdk v0.2.1（本意见书）
        │
        ▼
chain-sdk v0.1.1（升级依赖 + CS-05 哈希复用）
        │
        ▼
chain-owner v0.1.0（锁定 chain-sdk v0.1.1）
```

- 请勿在 `chain-sdk` 升级前删除/改写 v0.2.0 的既有 API；v0.2.1 必须是 additive；
- 若无法按时发布，请先回复预计日期；`chain-owner` 会回退到“直接用 `keyvault-core` 签名 + 复制哈希逻辑”，但路径三的易用性与一致性会下降。

---

### DS-04（P1）契约文档、类型导出与测试

#### 请求

1. `docs/DidSdk-Interface-Contract.md`：
   - §3.2 Client API 增加 `sign_delegation_authorization`；
   - §3.3 数据模型增加 `DelegationAuthorization`；
   - 签名对象章节增加 `DelegationAuthorization-v1` 的格式与字段顺序；
   - 明确 `IssueAuthorizationSignature` 与 `DelegationAuthorization` 的用途区别（VC 签发授权 vs 委托锚定授权）。
2. `README.md`：更新版本、测试计数、路径三示例。
3. `src/lib.rs`：`pub use types::{DelegationAuthorization, ...}`；`vc` 哈希函数从 `pub(crate)` 改为 `pub` 并在根模块导出。
4. 新增示例（`examples/` 或文档片段）：
   ```rust
   let vc = client.issue_selective_vc(claims, &["name".into()])?;
   let hash = did_sdk::anchor_payload_hash(&vc.0)?;
   let auth = client.sign_delegation_authorization(
       &hash,
       "did:web:identity.example.com:chain-owner",
       "5GrwvaEF...",
       now,
   ).await?;
   let bytes = auth.to_bytes()?; // 交给链主
   ```
5. 不要改动 `docs/selective-disclosure-interop.md` 的既有哈希公式；如有补充，只做 additive 说明。

---

### DS-05（P2，可选）`sign_issue_authorization` 的时间戳语义

`src/lib.rs:564` 的参数是 `_timestamp`，当前不参与 `IssuedVc-v1` 签名。请至少在 rustdoc/契约中写清楚：

> `timestamp` 当前不参与 `IssuedVc-v1`；它不是防重放字段。需要时间绑定的委托授权请使用 `sign_delegation_authorization`。

如希望为 VC 签发授权也增加时间绑定，请新增 `sign_issue_authorization_v2` / `IssuedVc-v2`，不要修改现有 `IssuedVc-v1`（否则与 chain-sdk、跨语言向量不兼容）。

### DS-06（P2，可选）`DelegationAuthorization::verify`

如果成本低，建议提供：

```rust
impl DelegationAuthorization {
    /// 用 signer_did 的 did:key 自包含公钥验签；校验字段非空、version==1。
    pub fn verify(&self) -> Result<(), DidSdkError>;
}
```

链主侧仍会独立验签（不信任客户端），此方法主要用于客户端自检与测试。

---

## 4. 验收清单（请逐项回复）

| 编号 | 验收项 | 通过标准 |
|---|---|---|
| D1 | DS-01 签名 | 固定向量签名可被 `did:key` 验签；篡改任一字段失败；`UserRejected` 透传 |
| D2 | DS-01 结构 | `DelegationAuthorization` 可 JSON 往返；`version`/`signer_did` 校验；`did:peer` 明确拒绝 |
| D3 | DS-02 哈希 | 三个函数语义符合表；`anchor_payload_hash` 与 chain-sdk 逐字节一致 |
| D4 | DS-03 发布 | v0.2.1 tag；`did-sdk` + `keyvault-core` 同版本；CI 全绿 |
| D5 | DS-04 文档 | 契约/README/示例更新；公开类型已导出 |
| D6 | 兼容 | 现有测试全绿；`IssueAuthorizationSignature` 行为不变；SD/VP 格式不变 |
| D7 | 边界 | 不引入链访问、不依赖 chain-owner、不改变 `DidRecord.method` 必填 |

---

## 5. 非目标（本次不要求）

- 修改 `DidRecord.method` 的必填性 / 反序列化宽容；
- 修改 `IssueAuthorizationSignature` 或 `IssuedVc-v1`；
- 增加链上查询、锚定校验、extrinsic 提交；
- 修改选择性披露的 `_sd` / Disclosures / VP-SD-v1 格式；
- 增加 Python/Node 绑定；
- 把 `GovernanceProof` / 链主专属结构引入 did-sdk。

---

## 6. 回复模板

```text
DS-01：接受 / 部分接受 / 拒绝
  实际 API：
  测试：
DS-02：...
DS-03：...
DS-04：...

最终 tag：v0.2.1 @ <commit>
keyvault-core 版本：
与 chain-sdk 的组合：
未完成/延期项及原因：
```

---

## 附录 A：关键代码位置（以当前 v0.2.0 为准）

| 文件 | 位置 | 内容 |
|---|---|---|
| `Cargo.toml` | 3 / 18 / 25 | `did-sdk`、`keyvault-core` 的 0.2.0 版本 |
| `src/lib.rs` | 564 | `sign_issue_authorization`（签 `IssuedVc-v1`，`_timestamp` 未使用） |
| `src/lib.rs` | 489 / 497 | `issue_self_asserted_vc` / `issue_selective_vc` |
| `src/types.rs` | 33 | `IssueAuthorizationSignature` |
| `src/vc.rs` | 435 | `vc_hash_without_proof`（`pub(crate)`） |
| `src/vc.rs` | 444 | `vc_hash`（`pub(crate)`） |
| `keyvault-core/src/signing_input.rs` | 180 | `delegation_authorization_v1` |
| `tests/vectors/signing_vectors.json` | 87 | 已有 `delegation_authorization_v1` 向量 |
| `tests/vectors.rs` | — | 三语言 golden vector 的 Rust 侧测试 |

> 行号会随修订移动，以函数名为准。

## 附录 B：路径三的字段来源

| 字段 | 产生方 | 说明 |
|---|---|---|
| `vc_hash` | 用户 A（did-sdk `anchor_payload_hash`） | 覆盖含 `_sd` 的 VC，不含 Disclosures |
| `signer_did` | 用户 A（did-sdk active did:key） | 自包含公钥，链主离线验签 |
| `delegate_did` | 链主公开信息 | 链主 `did:web` |
| `delegate_operator` | 链主公开信息 | 链主 SS58 |
| `timestamp` | 用户 A | 参与签名，服务端校验新鲜度 |
| `signature` | 用户 A | Ed25519 over `DelegationAuthorization-v1` |

链主收到 `DelegationAuthorization.to_bytes()` 后，会：

1. `from_bytes` / 解析；
2. 用 `signer_did` 验签；
3. 校验 `signer_did == issuer_did`、`vc_hash == 入参 vc_hash`、`timestamp` 新鲜；
4. 校验 `delegate_did == 链主 did:web`、`delegate_operator == 链主 operator`；
5. 计算 `payload_hash` 并提交 `submit_delegated_anchor`。

链主**不会**信任客户端传入的 `vc_hash` 之外的字段，也不会用 did-sdk 的内部状态做授权判断。
