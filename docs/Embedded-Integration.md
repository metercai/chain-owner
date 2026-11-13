# 内嵌集成契约（v0.1，M1 冻结）

> **v0.1 实现说明**：`GovernanceState` trait + `EmbeddedChainOwner` 引擎已实现；
> 中心化服务当前在进程内复用 `chain-owner-sdk` 的 `proof` / `governance` 模块
> （不经过 HTTP 回环）。把服务端 `ServiceState` 适配为 `GovernanceState` 的接线
> 计划在 v0.2 完成，行为规则不变。

`chain-owner-sdk` 是库，不是进程。两种宿主：

1. **中心化模拟链服务**：HTTP 治理接口在完成请求鉴权后，调用内嵌治理引擎写内存/SQLite 状态；
2. **未来链主节点**：用 pallet 适配器实现同一接口，把治理写转成 extrinsic。

两者共用同一套规则，禁止复制。

## 1. 状态适配器

```rust
#[async_trait]
pub trait GovernanceState: Send + Sync {
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;
    async fn participant(&self, id: u32) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    async fn participant_by_operator(
        &self, operator: &str,
    ) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    async fn participant_by_did(
        &self, did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    async fn insert_participant(
        &self, record: ParticipantRecord,
    ) -> Result<(), ChainOwnerError>;
    async fn update_participant(
        &self, record: ParticipantRecord,
    ) -> Result<(), ChainOwnerError>;
    async fn register_anchor_type(&self, anchor_type: AnchorType)
        -> Result<(), ChainOwnerError>;
    async fn insert_anchor(&self, record: AnchorRecord)
        -> Result<String, ChainOwnerError>;
}
```

实现要求：

- 所有写是原子的（服务端单事务；节点单 extrinsic）；
- 索引（operator→id、DID→id）与记录同事务更新；
- 重复绑定返回 `ParticipantAlreadyExists`；
- 不读取 `business_types` 做权限判断。

## 2. 内嵌引擎

```rust
pub struct EmbeddedChainOwner<S: GovernanceState> {
    state: Arc<S>,
    owner: OwnerIdentity,
    policy: IssuerPolicy,
}
```

职责：

- 校验调用者是 root `ChainOwner`；
- 解析并验证 `GovernanceProof` / `DelegationAuthorization`；
- 调用 `GovernanceState` 写状态；
- 返回 participant id / anchor id。

HTTP handler 只负责：读取 body → 验 `x-chain-*` 请求签名 → 取 signer 参与方 → 调
`EmbeddedChainOwner`。**不得**构造指向自身的 `reqwest` 客户端。

## 3. 服务端构造

```rust
let state: Arc<ServiceState> = ...;
let embedded = EmbeddedChainOwner::new(
    state.clone(),
    owner_identity,
    IssuerPolicy::from_config(&config),
);
```

`ServiceState` 实现 `GovernanceState`；HTTP 与 CLI/创世都复用同一引擎。

## 4. 未来节点

```rust
struct PalletGovernanceState { /* subxt / runtime API */ }
impl GovernanceState for PalletGovernanceState { ... }
```

治理规则、证明格式、错误映射不变；只替换 I/O。`Chain` 模式在 v0.1 仅健康/门禁，
`GovernanceState` 的 pallet 实现属于 v0.2。

## 5. 约束

- 引擎不持有私钥；签名由调用方（operator）完成；
- 引擎不信任客户端 JSON 外壳，只信 domain-separated 签名；
- 引擎不依赖 `chain-sdk` 的具体后端；`Arc<dyn ChainSdk>` 仅用于读/回读；
- 引擎不启动 runtime，超时/取消由宿主负责；
- 所有写路径必须经过 `authorize_root` 与 proof 校验。
