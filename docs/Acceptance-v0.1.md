# v0.1 验收记录

## M0 工程基线（2026-11-13）

| 项 | 结果 |
|---|---|
| commit | `b9f27e5 chore: initialize chain-owner workspace (M0)` |
| 工具链 | Rust 1.88.0 |
| 依赖 | chain-sdk v0.1.1 (`b8e9bc5`)、did-sdk/keyvault-core v0.2.1 (`6f8afb6`)，`Cargo.lock` 锁定 |
| `cargo fmt --check` | 通过 |
| `cargo check --locked --workspace --all-targets` | 通过 |
| `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` | 通过 |
| `cargo test --locked --workspace --all-features` | 通过 |
| `GET /health` | `{"healthy":true,"mode":"centralized","detail":"m0-skeleton","block_number":0}` |

## M1 契约与共享域（2026-11-13）

| 项 | 结果 |
|---|---|
| 契约 | `ChainOwnerSdk-Interface-Contract.md`、`CentralizedChain-Service-Contract.md`、`Wire-Compatibility.md`、`Embedded-Integration.md`、`openapi.yaml` |
| 实现 | `canonical`（re-export）、`types`、`error`、`proof`、`governance` |
| 测试 | 33 个：29 单元 + 4 frozen vectors |
| 覆盖 | 注册/operator/DID 证明、委托授权解析与验签、D4 payload hash、canonical JSON、owner/root 权限、business_types 不鉴权 |
| 命令 | `cargo test --locked -p chain-owner-sdk` 全绿；`cargo clippy ... -D warnings` 全绿 |
| 未做 | 配置解析、KeyVault 加载、Mock/Centralized/Chain 后端、服务端状态机（M2–M5） |

> 后续里程碑在此追加；O1–O16 / C1–C17 的最终状态在 M7 汇总。
