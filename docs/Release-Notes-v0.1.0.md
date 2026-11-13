# chain-owner v0.1.0 Release Notes

日期：2026-11-13

## 交付

### chain-owner-sdk

- `ChainOwnerSdk` trait：治理、委托锚定、注册挑战、owner 断言；
- 三后端：
  - `Mock`：共享 `chain-sdk::MockStateHandle` + 单 `KeyVault`；
  - `Centralized`：签名 HTTP，结构化错误映射；
  - `Chain` POC：连接/健康/角色门禁，写链返回 `Unsupported`；
- `GovernanceProof`（注册/operator/DID 轮换）与 did-sdk `DelegationAuthorization`（委托）；
- `EmbeddedChainOwner` + `GovernanceState` 引擎（宿主适配器待 v0.2 接线）；
- `examples/mini_cli`：`init-keys` / `check`。

### centralized-chain-service

- 锚定读/写/撤销/续期；
- 参与方读/注册/停用/domain/DID/operator 轮换；
- DID 记录读/创建/更新/删除（超集 `method`）；
- anchor-type / business-type 注册；
- 委托锚定（did:key 独立验签 + D4 payload hash）；
- 审计 SHA-256 哈希链、WebSocket 事件、快照/恢复、`/genesis`、`/metrics`、`/health`；
- SQLite 单实例持久化。

## 兼容

- 依赖 `chain-sdk` v0.1.1、`did-sdk` / `keyvault-core` v0.2.1；
- 与 `chain-sdk` Centralized 写协议逐字节兼容；
- 与 did-sdk 的 `anchor_payload_hash` / `vc_hash` / `DelegationAuthorization` 对齐；
- 选择性披露不修改链上锚定层。

## 验证

- 66 个测试；`fmt` / `check` / `clippy -D warnings` / `test` / `doc` 全绿；
- e2e：真实 HTTP 服务 + ChainOwnerSdk Centralized + ChainSdk；
- 权限负向、DID、审计、快照/恢复、WS 事件、metrics、genesis 覆盖；
- 服务二进制以示例配置启动并通过 `/health`。

## 已知限制（v0.2）

- 真实 Chain 写链缺 pallet metadata；
- 服务尚未把 `ServiceState` 适配为 `GovernanceState`（当前复用同一套 proof/governance 函数）；
- PostgreSQL / 多实例 HA（C16）；
- 事件无断线重放；chain-sdk 普通写请求无时间戳/nonce；
- SQLite 以单 JSON 状态文档 + audit 表落地，未做规范化分表；
- BBS+ / 谓词证明；
- 审计哈希定期外部公告。
