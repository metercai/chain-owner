# v0.1 验收记录

## M0 工程基线

| 项 | 结果 |
|---|---|
| commit | `b9f27e5 chore: initialize chain-owner workspace (M0)` |
| 工具链 | Rust 1.88.0 |
| 依赖 | chain-sdk v0.1.1 (`b8e9bc5`)、did-sdk/keyvault-core v0.2.1 (`6f8afb6`)，`Cargo.lock` 锁定 |
| fmt / check / clippy / test | 通过 |
| `GET /health` | 通过 |

## M1 契约与共享域

| 项 | 结果 |
|---|---|
| 契约 | SDK/服务/线协议/内嵌/OpenAPI |
| 实现 | `canonical`、`types`、`error`、`proof`、`governance` |
| 测试 | 29 单元 + 4 frozen vectors |

## M2 Mock 治理

| 项 | 结果 |
|---|---|
| 实现 | `ChainOwnerConfig`、`OwnerKeys`、`MockChainOwnerSdk` |
| 能力 | owner 自动预置、注册/停用、类型注册、operator/DID 轮换、委托锚定、`sign_owner_assertion` |
| 测试 | `mock_governance` 7 个；config 6 个；keys 2 个 |
| 关键点 | 共享 `MockStateHandle` + `build_key_vault` 单实例；`business_types` 不鉴权 |

## M3 Centralized SDK

| 项 | 结果 |
|---|---|
| 实现 | `CentralizedChainOwnerSdk`、`wire` DTO、签名 HTTP、结构化错误映射 |
| 测试 | `centralized_governance` 7 个（wiremock） |
| 关键点 | 与 chain-sdk `x-chain-*` 协议逐字节一致；`did_signature`/`authorization_signature` 使用 hex |

## M4/M5 中心化服务

| 项 | 结果 |
|---|---|
| 实现 | 锚定、参与方、DID、治理、委托锚定、审计、事件、快照/恢复、创世导出、metrics |
| 存储 | SQLite（state JSON 文档 + audit 表 + meta）；`sqlite://:memory:` 测试 |
| 测试 | `api_permissions` 6、`config` 2、`e2e_service` 1 |
| e2e | 真实 HTTP + ChainOwnerSdk Centralized + ChainSdk：注册、operator/DID 轮换、普通锚定、撤销/续期、委托锚定、WS 事件、审计、快照/恢复、metrics、genesis |
| 审计 | SHA-256 哈希链；快照含 `state_hash` 与 audit；恢复校验链并追加 `restore` |
| C16 | PostgreSQL/多实例 HA 延后到 v1.1 |

## M6 Chain POC

| 项 | 结果 |
|---|---|
| 实现 | `ChainChainOwnerSdk`：身份/密钥/健康/角色门禁；治理写与 storage 查询返回 `Unsupported` |
| 测试 | `chain_poc` 1 个 |
| 已知限制 | 无 pallet metadata，不能提交 extrinsic；完整 Chain 写链 v0.2 |

## 全量门禁

```text
cargo fmt --all -- --check                              OK
cargo check --locked --workspace --all-targets           OK
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings   OK
cargo test --locked --workspace --all-features           OK（66 个测试）
cargo doc --no-deps --locked --workspace                 OK
./scripts/verify-contracts.sh                            OK
```

## 结论

- O1、O4–O16 通过；O2/O3 的 Chain 子项为 POC，已标注。
- C1–C15、C17 通过；C16 延后 v1.1。
- v0.1.0 可打 tag；后续 v0.2 补齐真实 Chain extrinsic、`EmbeddedChainOwner` 状态适配器、HA。
