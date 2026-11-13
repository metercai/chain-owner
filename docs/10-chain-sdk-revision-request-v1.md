# 关于 `chain-sdk` v0.1.1 的修订意见书

| 项 | 内容 |
|---|---|
| 致 | `chain-sdk` 维护者 |
| 来自 | `chain-owner` 项目组（`chain-owner-sdk` + 中心化模拟链服务） |
| 日期 | 2026-11-13 |
| 版本 | v1.0 |
| 关联 | `chain-owner` 仓库初始化计划 v1（决策 D1、D2；缺口 G4、G5、G13） |
| 当前依赖 | `chain-sdk` 0.1.0，HEAD `7573845bb0f72796834fad1efa59cde07fe9e71d`，**尚无 git tag** |
| 目标版本 | `chain-sdk` **v0.1.1**（增量、向后兼容） |

---

## 0. 结论与请求摘要

`chain-owner-sdk` 按规格需要包装 `Arc<dyn ChainSdk>`，并由链主 SDK 自己管理两类密钥、在 `Mock` 模式下与 `chain_sdk()` 共享同一份参与方/锚定状态。当前 `chain-sdk` 的实现有三处硬阻塞：

1. **KeyVault 不可注入**：`assemble_core` 内部自己打开 `FileKeystore`，链主 SDK 无法与内部 `Issuer` 实例共享同一个 vault；
2. **Mock 状态不可共享**：`MockChainSdk` 只暴露 `snapshot()`，没有可写的共享句柄，治理写无法让 `chain_sdk()` 的读看到；
3. **Centralized 错误只按 HTTP 状态码映射**：409 无法区分 `AnchorPermanent` / `AnchorRevoked`，`AnchorTypeNotRegistered` / `ParticipantInactive` 也会丢失。

另外还有两项“低成本、高收益”的请求：暴露 canonical JSON（避免服务端与 SDK 各写一份）、与 `did-sdk` v0.2.1 的 VC 哈希 API 对齐（避免锚定哈希漂移）。

| 编号 | 优先级 | 是否阻塞 chain-owner v0.1 | 内容 |
|---|---|---|---|
| CS-01 | P0 | 是 | 共享 `KeyVault` 注入 API |
| CS-02 | P0 | 是 | `MockStateHandle` 共享状态 + 持久化 |
| CS-03 | P0 | 是 | Centralized 结构化错误体解析（修正 409 语义） |
| CS-04 | P1 | 是（服务端逐字节兼容） | 公开 canonical JSON 函数 |
| CS-05 | P0 | 是（发布协同） | 升级 `did-sdk` / `keyvault-core` 到 v0.2.1，并复用其 VC 哈希 |
| CS-06 | P1 | 是（交付） | 线协议文档/夹具、测试、tag `v0.1.1` |
| CS-07 | P2 | 否 | 可选：v2 写请求时间戳/nonce，缓解重放 |
| CS-08 | P2 | 否 | 可选：Mock 外部事件注入接口 |

> CS-01～CS-03 是硬阻塞；CS-04/CS-06 是交付质量要求；CS-05 需要与 `did-sdk` 的发布顺序配合。CS-07/CS-08 不影响 v0.1.0 启动，可延后。

---

## 1. 背景

`chain-owner` 仓将包含：

- `chain-owner-sdk`：`ChainOwnerSdk` trait + Mock/Centralized/Chain 三后端；
- 中心化模拟链服务：与 `chain-sdk` 的 `Centralized` 协议逐字节兼容的 HTTP 服务。

依赖关系是：

```text
chain-owner-sdk
  └── chain-sdk（本意见书对象）
        ├── did-sdk
        └── keyvault-core
```

`chain-owner-sdk` 的约束（来自 `03-ChainOwnerSdk接口契约与实现规格书`）：

- 内部持有 `Arc<dyn ChainSdk>`，角色固定 `Issuer`；
- 链主自身管理 `chain-account/` + `participant-did/` 两类密钥；
- 治理接口（注册参与方、轮换 operator/DID、委托锚定）**不**下沉到 `chain-sdk`；
- Mock 模式下治理写必须与 `chain_sdk()` 读共享状态；
- 三后端语义一致；越权行为一致。

当前 `chain-sdk` 是**按“一个进程一个 SDK 实例自己打开自己的 vault”**设计的，这与“链主 SDK 包一个内部 Issuer + 自己再持有同一个 vault”冲突。因此需要一组**增量 API**，而不是把治理接口塞进 `chain-sdk`。

### 1.1 明确不请求的事情

- **不**在 `ChainSdk` trait 中增加 `register_participant` / `deactivate_participant` / `update_operator` / `force_update_controller_did` / `register_anchor_type` / `submit_delegated_anchor`；这些属于 `chain-owner-sdk`。
- **不**改变 `Verifier` / `Issuer` 的角色语义、越权行为、`business_types` 不参与鉴权等既有约束。
- **不**要求 chain-sdk 解析 `did:web`、不要求它访问外部 HTTPS。
- **不**要求 chain-sdk 实现真实链 extrinsic；`Chain` 后端 POC 现状保留。

---

## 2. 通用要求

1. **向后兼容**：所有改动是 additive；现有公开函数签名、错误变体、序列化格式不得改变。若必须调整，请先在本意见书回复中说明影响与迁移方案。
2. **不改变现有测试语义**：现有 96 个测试必须继续全绿；新增测试覆盖本意见书每一项。
3. **Rust 1.88 / edition 2024 / resolver 3** 保持不变。
4. **不新增 `unsafe`**；`#![forbid(unsafe_code)]` 与 lints 保持不变。
5. **文档**：更新 `docs/ChainSdk-Interface-Contract.md`（§2 角色、§4 密钥、§5.2 Centralized、§8 配置、§10 测试），并在 README 的“未来扩展”中去掉已完成项。
6. **导出**：所有新增 public 项（`build_key_vault`、`build_*_with_vault`、`MockStateHandle`、`build_mock_chain_sdk_with_state_handle*`、`canonical_json`）在根 `lib.rs` 重新导出，确保 `chain-owner-sdk` 只依赖 `chain_sdk::...` 路径即可使用。
7. **发布**：完成后打 annotated tag `v0.1.1`，回复中给出 commit SHA、测试命令与结果；如当前 HEAD 尚未打 `v0.1.0`，请先补 `v0.1.0` 作为基线，再打 `v0.1.1`。

---

## 3. 修订项

### CS-01（P0）共享 `KeyVault` 注入

#### 现状

`src/config.rs:778` 的 `assemble_core` 在 `role == Issuer` 时调用 `build_vault(&config)`：

```rust
let vault = match config.role {
    SdkRole::Issuer => Some(build_vault(&config)?),
    SdkRole::Verifier => None,
};
```

`build_vault`（`src/config.rs:728`）根据 `config.key_vault.scheme` 新建 `FileKeystore` / `MemoryKeystore`。因此：

- `chain-owner-sdk` 若也打开同一个 `FileKeystore` 路径，会形成两个实例（索引、解锁缓存、密码派生各一份）；
- 两个实例都只读签名时通常能工作，但运行期若发生 `generate` / 索引更新，另一实例看不到；这属于隐性一致性风险；
- `chain-owner-sdk` 还需要用同一个 vault 做治理请求签名与 `did:web` 断言签名，不能依赖“两个实例碰巧一致”。

#### 请求的 API

```rust
// chain_sdk::config 中新增（名称可调整，语义不变）

/// 用配置打开/构造 KeyVault；Issuer 使用 file-keystore 时解析密码。
/// 供宿主在构造 ChainSdk 前复用同一个 vault。
pub fn build_key_vault(
    config: &ChainSdkConfig,
) -> Result<Arc<dyn keyvault_core::KeyVault>, ChainSdkError>;

/// 用调用方提供的 vault 构造 ChainSdk；不得再打开第二个 vault。
pub fn build_chain_sdk_with_vault(
    config: &ChainSdkConfig,
    vault: Arc<dyn keyvault_core::KeyVault>,
) -> Result<Arc<dyn ChainSdk>, ChainSdkError>;

/// 具体后端变体（测试/嵌入需要具体类型时使用）。
pub fn build_mock_chain_sdk_with_vault(
    config: &ChainSdkConfig,
    vault: Arc<dyn keyvault_core::KeyVault>,
) -> Result<Arc<crate::mock::MockChainSdk>, ChainSdkError>;

pub fn build_centralized_chain_sdk_with_vault(
    config: &ChainSdkConfig,
    vault: Arc<dyn keyvault_core::KeyVault>,
) -> Result<Arc<crate::centralized::CentralizedChainSdk>, ChainSdkError>;

pub fn build_chain_mode_sdk_with_vault(
    config: &ChainSdkConfig,
    vault: Arc<dyn keyvault_core::KeyVault>,
) -> Result<Arc<crate::chain::ChainModeSdk>, ChainSdkError>;
```

#### 语义约束

- `build_chain_sdk_with_vault` 必须把传入的 `vault` 放进 `SdkCore.vault`，并调用现有的 `keys::load_keys(vault.as_ref(), &config.key_vault.keys)` 校验两个 KeyId 前缀；**不得**再调用 `build_vault`。
- `role == Verifier` 时传入 vault：建议返回 `ChainSdkError::ConfigError("vault injection requires role issuer")`，避免“静默忽略调用方提供的密钥库”。
- `config.key_vault.scheme/path/password_file` 在注入模式下不再用于打开存储，但 `config.key_vault.keys` 仍决定 `KeyId`；文档必须写清楚。
- 命名空间校验、两层防护（`chain-sdk::keys` + `keyvault-core`）、`sign_extrinsic` / `sign_participant_assertion_inner` 的返回类型不变。
- `build_key_vault` 对 `memory-keystore` 也返回 `MemoryKeystore`；对未知 scheme 返回 `ConfigError`。
- `chain-owner-sdk` 的调用方式将是：

```rust
let cfg = resolve_config(overrides)?;
let vault = chain_sdk::config::build_key_vault(&cfg)?;
let inner = chain_sdk::config::build_mock_chain_sdk_with_state_handle_and_vault(
    &cfg, state_handle, vault.clone(),
)?;
// 链主 SDK 用同一个 vault 做治理签名
```

#### 测试

新增 `tests/vault_injection.rs`：

1. 创建一个 `FileKeystore`，用 `generate` 生成 sr25519 + ed25519 两把密钥；
2. 用同一个 `Arc` 构造 Issuer 的 `build_*_with_vault`；
3. 断言 `sign_extrinsic` / `sign_participant_assertion` 成功；
4. 断言跨 namespace 仍返回 `KeyNamespaceViolation`；
5. 断言注入后**没有**在 `config.key_vault.path` 下创建第二个 `index.json` 或新文件（用临时目录快照对比）；
6. Verifier + vault 返回 `ConfigError`。

#### 验收

- 同一 vault 生成一次密钥，内部 Issuer 与外部链主 SDK 都能签名；
- 没有第二个 `FileKeystore` 实例；
- 现有 `tests/keyvault_integration.rs` / `tests/keys_namespace.rs` 全绿。

---

### CS-02（P0）`MockStateHandle` 共享状态与持久化

#### 现状

`src/mock.rs:100` 的 `MockChainSdk` 内部持有 `RwLock<MockState>`；对外只有：

- `pub async fn snapshot(&self) -> MockState`（`src/mock.rs:139`）；
- `build_mock_chain_sdk_with_state(config, MockState)`（`src/config.rs:852`），按值传入，无法共享；
- `persist`（`src/mock.rs:162`）是私有方法。

`chain-owner-sdk` 的治理写必须修改同一份 `MockState`：

- 注册参与方：写 `participants` + `did_participant` + `account_participant`；
- 注册锚定类型：写 `registered_anchor_types`；
- 委托锚定：写 `anchors`；
- 轮换 operator/DID：改索引。

没有共享句柄，这些写无法让 `chain_sdk().get_participant(...)` / `get_anchor(...)` 看到。

#### 请求的 API

```rust
// chain_sdk::mock 中新增

#[derive(Clone)]
pub struct MockStateHandle(/* Arc<async_lock::RwLock<MockState>> */);

impl MockStateHandle {
    pub fn new(state: MockState) -> Self;

    /// 克隆一份快照，供只读使用。
    pub async fn snapshot(&self) -> MockState;

    /// 原子地修改共享状态；闭包内不得跨 .await 持锁。
    pub async fn update<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R;
}

impl MockChainSdk {
    /// 取得共享句柄；多次调用返回同一底层状态。
    pub fn state_handle(&self) -> MockStateHandle;

    /// 把当前共享状态写入 config.mock.state_path（若配置了）。
    pub async fn persist(&self) -> Result<(), ChainSdkError>;
}

/// 用共享句柄构造 Mock；不得复制状态。
pub fn build_mock_chain_sdk_with_state_handle(
    config: &ChainSdkConfig,
    state: MockStateHandle,
) -> Result<Arc<crate::mock::MockChainSdk>, ChainSdkError>;

/// 同时注入共享句柄与共享 vault（供 chain-owner-sdk 使用）。
pub fn build_mock_chain_sdk_with_state_handle_and_vault(
    config: &ChainSdkConfig,
    state: MockStateHandle,
    vault: Arc<dyn keyvault_core::KeyVault>,
) -> Result<Arc<crate::mock::MockChainSdk>, ChainSdkError>;
```

#### 语义约束

- `MockChainSdk` 内部状态从 `RwLock<MockState>` 改为 `MockStateHandle`；`snapshot()` 行为不变；
- `build_mock_chain_sdk_with_state_handle` 必须使用同一 `Arc`，不能 `clone` 状态；
- `persist` 读取当前共享状态并原子写；调用方在治理写之后必须能显式触发；
- `event` 语义不变：`chain-sdk` 自身写操作仍发 `AnchorCreated` 等事件；**通过共享句柄做的外部写不会自动发事件**——这是 v0.1 可接受的限制，文档写清楚；
- `MockStateHandle::update` 的闭包不得持有锁跨 `.await`；实现应在写锁内完成同步修改后立即释放；
- 现有 `build_mock_chain_sdk_with_state` 保留，内部包装成 `MockStateHandle::new(state)`，行为不变；
- 现有 `advance_time` / `add_failure` / `set_chain_unavailable` 行为不变。

#### 测试

新增 `tests/mock_shared_state.rs`：

1. 用 `MockStateHandle::new(default)` 构造 Mock；
2. 通过 `handle.update` 插入 participant + `registered_anchor_types`；
3. `sdk.get_participant(...)` 能读到；`sdk.create_anchor(...)` 不再返回 `AnchorTypeNotRegistered`；
4. `sdk.create_anchor` 后 `handle.snapshot()` 能看到新锚定；
5. 配置 `mock.state_path`，治理写后 `persist()`，重建 SDK 能恢复；
6. 并发：多任务 `handle.update` 与 `sdk.get_*` 无死锁、无数据竞争（`tokio::join!` + `loom` 可选）。

#### 验收

- O3（Mock vs Centralized 语义一致）可以在 Mock 侧落地；
- 现有 `tests/mock_persistence.rs` / `tests/mock_fault_injection.rs` 全绿；
- 不把治理接口加入 `ChainSdk` trait（CI grep 继续通过）。

---

### CS-03（P0）Centralized 结构化错误体解析

#### 现状

`src/centralized.rs:248`：

```rust
fn status_error(status: StatusCode, op: &str) -> ChainSdkError {
    match status.as_u16() {
        401 | 403 => ChainSdkError::Unauthorized(...),
        409 => ChainSdkError::InvalidArgument(...),
        _ if status.is_server_error() => ChainSdkError::ChainUnavailable(...),
        _ => ChainSdkError::NetworkError(...),
    }
}
```

`renew_anchor`（`src/centralized.rs:433`）还把 409 直接映射为 `AnchorRevoked`：

```rust
if response.status() == StatusCode::CONFLICT {
    return Err(ChainSdkError::AnchorRevoked(anchor_id.to_string()));
}
```

因此：

- 永久锚定续期（规格要求 `AnchorPermanent`）会被误报为 `AnchorRevoked`；
- `AnchorTypeNotRegistered` / `ParticipantInactive` / `ParticipantAlreadyExists` 都丢失；
- 服务端返回结构化错误体也没有被利用。

#### 请求的行为

服务端将返回：

```json
{
  "code": "ANCHOR_PERMANENT",
  "message": "anchor 0x... is permanent",
  "request_id": "..."
}
```

请将 `status_error` 改为异步读取错误体（限制读取大小，例如 16 KiB），解析为内部结构：

```rust
struct ServerError {
    code: String,
    message: String,
    details: Option<serde_json::Value>,
}

async fn parse_server_error(response: reqwest::Response) -> Option<ServerError>;
```

无法解析/为空时回退到现有状态码映射。端点层再结合自己已知的 `anchor_id` / `participant_id` / `anchor_type` 映射为具体 `ChainSdkError` 变体（避免在通用函数里丢失上下文）。

建议的映射：

| 服务端 `code` | `ChainSdkError` |
|---|---|
| `ANCHOR_NOT_FOUND` | `AnchorNotFound(anchor_id)`（端点层补 id） |
| `ANCHOR_PERMANENT` | `AnchorPermanent(anchor_id)`（端点层补 id） |
| `ANCHOR_REVOKED` | `AnchorRevoked(anchor_id)`（端点层补 id） |
| `ANCHOR_TYPE_NOT_REGISTERED` | 若错误体含 `details.anchor_type`，`AnchorTypeNotRegistered(type)`；否则 `InvalidArgument(message)` |
| `PARTICIPANT_NOT_FOUND` | `ParticipantNotFound(id)`（端点层补 id） |
| `PARTICIPANT_INACTIVE` | `ParticipantInactive(id)`（端点层补 id） |
| `UNAUTHORIZED` / `NOT_CHAIN_OWNER` | `Unauthorized(message)` |
| `INVALID_SIGNATURE` / `INVALID_DID_SIGNATURE` / `INVALID_OPERATOR_SIGNATURE` | `Unauthorized(message)`（写请求鉴权失败） |
| `PARTICIPANT_ALREADY_EXISTS` / `DID_ALREADY_BOUND` / `OPERATOR_ALREADY_BOUND` | `InvalidArgument(message)` |
| `CONFLICT` | `InvalidArgument(message)` |
| `INTERNAL` / `UNAVAILABLE` / 5xx 无 JSON | `ChainUnavailable(message)` |
| 未知 code / 非 JSON / 空体 | 保持现有状态码映射 |

> 如果希望更精确地表达“已存在”，可以新增 `ChainSdkError` 变体，但请评估对下游 exhaustive match 的破坏；v0.1.1 建议先用 `InvalidArgument` 承载，避免破坏性变更。

#### 实现约束

- 读取错误体不能导致大响应内存放大；超过限制截断；
- 不把错误体中的敏感字段写入日志（服务端不会返回私钥，但仍应做长度限制）；
- 404 的处理保持现状：`get_anchor` / `get_participant` 仍按端点语义返回 `AnchorNotFound` / `ParticipantNotFound` / `Ok(None)`；
- `revoke_anchor`：409 + `ANCHOR_REVOKED` → `AnchorRevoked`；其他 409 → `InvalidArgument`；
- `renew_anchor`：409 + `ANCHOR_PERMANENT` → `AnchorPermanent`；409 + `ANCHOR_REVOKED` → `AnchorRevoked`；不要再用统一的 `AnchorRevoked`；
- 所有写端点（anchors/participants）共用同一个错误解析函数。

#### 测试

新增 `tests/centralized_error_mapping.rs`（wiremock）：

1. `POST /anchors/{id}/renew` 返回 409 + `ANCHOR_PERMANENT` → `AnchorPermanent`；
2. 返回 409 + `ANCHOR_REVOKED` → `AnchorRevoked`；
3. 返回 409 + 非 JSON → `InvalidArgument`（保持旧行为）；
4. 500 + `INTERNAL` → `ChainUnavailable`；
5. 401/403 + JSON → `Unauthorized`；
6. body 超过限制不 panic、不 OOM；
7. 现有 `tests/centralized_signing.rs` / `centralized_contract.rs` 全绿。

---

### CS-04（P1）公开 canonical JSON

#### 现状

`src/centralized.rs:182` 的 `canonical_json` 是私有函数：

```rust
fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>, ChainSdkError>;
```

`chain-owner` 的服务端需要验证 `chain-sdk` 发出的写请求签名，必须逐字节复现：

```text
op || "\n" || canonical_json(body)
```

如果服务端自己再实现一份，排序/浮点/转义任何细节漂移都会导致验签失败。`chain-owner` 的 `GovernanceProof` 也需要同一个 canonical 规则。

#### 请求的 API

```rust
// chain_sdk::canonical（新模块，或 config 同级）
pub fn canonical_json<T: serde::Serialize>(
    value: &T,
) -> Result<Vec<u8>, ChainSdkError>;
```

- 行为必须与当前 `src/centralized.rs` 的实现完全一致：对象键递归升序、数组保序、紧凑分隔符、UTF-8、拒绝浮点；
- 在根 `lib.rs` 重新导出（`pub use canonical::canonical_json;`）；
- 增加 golden test：与现有 `tests/centralized_signing.rs` 的请求体逐字节比对；
- 如果不想扩大公开 API，退而求其次：在 `tests/fixtures/` 发布一组 canonical 输入/输出向量，并允许 `chain-owner` 复制实现；但推荐公开函数。

#### 测试

- 嵌套对象排序；
- 数组保序；
- 浮点拒绝；
- 中文/转义字符；
- 空对象/空数组；
- 与 `centralized_signing.rs` 中实际发出的 body 字节一致。

---

### CS-05（P0，发布协同）升级 `did-sdk` / `keyvault-core` 到 v0.2.1 并复用 VC 哈希

#### 背景

`did-sdk` 将发布 v0.2.1（见另一份《关于 did-sdk v0.2.1 的修订意见书》），新增：

- `sign_delegation_authorization` / `DelegationAuthorization`；
- 公开 `vc_hash_without_proof` / `vc_hash`；
- 新增 `anchor_payload_hash`（去掉 `proof` + `anchor_id`，返回 `blake2b:<hex>`）。

当前 `chain-sdk` 在 `src/sd.rs` 自己实现了：

- `payload_hash`（去掉 `proof` + `anchor_id`，`blake2b:` 前缀）；
- `vc_signing_input`（去掉 `proof`，BLAKE2b hex）；
- `vp_signing_input`（完整 VC，BLAKE2b hex）。

这三处与 `did-sdk` 的 `vc_hash_without_proof` / `vc_hash` 有细微差异（`anchor_id` 是否排除）。两边各写一份，长期必然漂移。

#### 请求

1. 将 `Cargo.toml` 的 `did-sdk` / `keyvault-core` 依赖从 `tag = "v0.2.0"` 升级到 `tag = "v0.2.1"`；
2. `src/sd.rs` 的三个哈希函数改为调用 `did-sdk` 的公开函数（若 did-sdk 的命名不同，按实际 API 对齐）：
   - `payload_hash` → `did_sdk::anchor_payload_hash`；
   - `vc_signing_input` → `did_sdk::vc_hash_without_proof`；
   - `vp_signing_input` → `did_sdk::vc_hash`；
3. 增加跨仓 parity 测试：用同一固定 VC，断言 `chain-sdk` 的输出与 `did-sdk` 的输出逐字节一致；
4. 现有 `tests/sd_issue.rs` / `tests/sd_verify.rs` 必须全绿，哈希输出不得变化。

> 如果 `did-sdk` v0.2.1 未能提供这些 API，`chain-sdk` 可以暂缓第 2 步，但请在回复中说明；`chain-owner` 会回退到“本仓复制哈希逻辑 + 跨仓 golden vector”，并记录风险。

---

### CS-06（P1）线协议文档、夹具与发布

#### 请求

1. 在 `docs/` 增加/更新 `Centralized-Wire-Protocol.md`（或扩充现有契约 §5.2），至少包含：
   - 所有写端点的 method/path/body；
   - `x-chain-signer` / `x-chain-signature` / `x-chain-op` 的精确格式；
   - `op || "\n" || canonical_json(body)` 的待签名字节；
   - 错误体 JSON 与状态码映射（CS-03）；
   - 事件帧 `EventData` 的字段；
   - 404/409 的端点语义。
2. 在 `tests/fixtures/` 提供一组**可复现的请求夹具**：至少包含一个 `create_anchor`、一个 `renew_anchor`、一个 `update_controller_did` 的 body、canonical bytes、签名验证所需的公钥/签名；供中心化服务做逐字节兼容测试。
3. 更新 `README.md` / `docs/ChainSdk-Interface-Contract.md` 的版本、测试计数、状态表。
4. 打 annotated tag `v0.1.1`；回复中给出：
   - tag 指向的 commit SHA；
   - `cargo fmt/clippy/test` 结果；
   - 新增测试文件列表；
   - 与 `did-sdk v0.2.1` 的兼容性说明。

---

### CS-07（P2，可选）v2 写请求时间戳/nonce

当前 `chain-sdk` 的 Centralized 写请求签名没有时间戳/nonce，服务端无法区分重放。`chain-owner` 的治理请求会在 body 内携带 signed timestamp，但 `chain-sdk` 的普通锚定写仍存在重放窗口。

本次**不要求**实现；如维护者愿意，可新增向后兼容的 v2 签名方案：

```text
x-chain-signing-version: 2
payload = "ChainRequest-v2\n" + op + "\n" + timestamp + "\n" + nonce + "\n" + canonical_json(body)
```

服务端按 header 选择 v1/v2；默认仍发 v1。该事项不阻塞 `chain-owner` v0.1.0。

### CS-08（P2，可选）Mock 外部事件注入

如果希望 Mock 模式下链主治理写也能触发 chain-sdk 的 `subscribe_event` 回调，可增加：

```rust
impl MockChainSdk {
    pub fn emit_event(&self, event: EventData);
}
```

由宿主在共享状态变更后调用。v0.1 不要求；`chain-owner` 的服务端事件测试覆盖 Centralized 即可。

---

## 4. 发布顺序与版本协同

```text
1. did-sdk v0.2.1（DS-01/DS-02/DS-03）
        │
        ▼
2. chain-sdk v0.1.1（CS-01..CS-06，Cargo.toml 指向 did-sdk v0.2.1）
        │
        ▼
3. chain-owner v0.1.0（Cargo.toml 指向 chain-sdk v0.1.1）
```

- 请勿在 `did-sdk v0.2.1` 发布前先行发布依赖它的 `chain-sdk v0.1.1`；
- 若 `did-sdk` 延期，`chain-sdk` 可先做 CS-01～CS-04、CS-06，CS-05 保持 v0.2.0，待 did-sdk 就绪后再出 v0.1.2；
- 请在回复中明确实际组合，链主仓会按实际 tag/commit 锁定 `Cargo.lock`。

---

## 5. 验收清单（请逐项回复）

| 编号 | 验收项 | 通过标准 |
|---|---|---|
| A1 | CS-01 | 同一 vault 注入后签名正常；无第二个 keystore；Verifier+vault 报 ConfigError |
| A2 | CS-02 | 共享状态写后 `get_participant` / `get_anchor` 可见；`persist` 可恢复；现有测试全绿 |
| A3 | CS-03 | 409 + `ANCHOR_PERMANENT` → `AnchorPermanent`；409 + `ANCHOR_REVOKED` → `AnchorRevoked`；未知 body 回退 |
| A4 | CS-04 | `canonical_json` 公开且 golden 向量一致 |
| A5 | CS-05 | 依赖升级 v0.2.1；哈希输出与 did-sdk 逐字节一致；SD 测试全绿 |
| A6 | CS-06 | 文档/夹具齐全；tag `v0.1.1`；CI 全绿 |
| A7 | 兼容 | `cargo fmt --check`、`clippy -D warnings`、`test --all-features`、`doc` 全绿 |
| A8 | 边界 | `ChainSdk` trait 未新增治理方法；`business_types` 仍不参与鉴权 |

---

## 6. 非目标（本次不要求）

- 真实链 storage / extrinsic 实现；
- `did:web` 解析或外部 HTTPS；
- 治理接口下沉；
- 把 `chain-owner-sdk` 的 `GovernanceProof` 引入 `chain-sdk`；
- 修改 `ChainSdkError` 的既有变体或移除字段；
- Python/Node/WASM 绑定。

---

## 7. 回复模板

```text
CS-01：接受 / 部分接受 / 拒绝
  实际 API：
  测试：
  版本/commit：

CS-02：...
CS-03：...
CS-04：...
CS-05：...
CS-06：...

最终 tag：v0.1.1 @ <commit>
与 did-sdk 的组合：did-sdk v0.2.1 @ <commit>
未完成/延期项及原因：
```

---

## 附录 A：关键代码位置（以当前 HEAD 为准）

| 文件 | 位置 | 内容 |
|---|---|---|
| `Cargo.toml` | 29–30 | `did-sdk` / `keyvault-core` 的 `tag = "v0.2.0"` |
| `src/config.rs` | 728 | `build_vault` 私有 |
| `src/config.rs` | 778 | `assemble_core` 自行打开 vault |
| `src/config.rs` | 814 | `build_chain_sdk` |
| `src/config.rs` | 852 | `build_mock_chain_sdk_with_state`（按值） |
| `src/mock.rs` | 100 | `MockChainSdk` 内部 `RwLock<MockState>` |
| `src/mock.rs` | 139 | `snapshot()` |
| `src/mock.rs` | 162 | `persist()` 私有 |
| `src/centralized.rs` | 182 | `canonical_json` 私有 |
| `src/centralized.rs` | 248 | `status_error` 只按状态码 |
| `src/centralized.rs` | 433 | `renew_anchor` 把 409 统一映射为 `AnchorRevoked` |
| `src/sd.rs` | 128–180 | `payload_hash` / `vc_signing_input` / `vp_signing_input` |

> 行号会随修订移动，以函数名为准。

## 附录 B：服务端错误码（本仓将实现）

```text
ANCHOR_NOT_FOUND
ANCHOR_PERMANENT
ANCHOR_REVOKED
ANCHOR_TYPE_NOT_REGISTERED
PARTICIPANT_NOT_FOUND
PARTICIPANT_INACTIVE
PARTICIPANT_ALREADY_EXISTS
DID_ALREADY_BOUND
OPERATOR_ALREADY_BOUND
UNAUTHORIZED
NOT_CHAIN_OWNER
INVALID_SIGNATURE
INVALID_DID_SIGNATURE
INVALID_OPERATOR_SIGNATURE
INVALID_DELEGATION_SIGNATURE
ISSUER_NOT_AUTHORIZED
INVALID_ARGUMENT
CONFLICT
INTERNAL
UNAVAILABLE
```

错误体固定为 `{code, message, request_id}`；`details` 为可选对象（如 `{"anchor_type": {"kind":"Custom","name":"..."}}`）。
