# chain-owner

`chain-owner` 是 DID+VC 身份信任链的**链主侧**仓库，包含两个子项目：

| 子项目 | 路径 | 说明 |
|---|---|---|
| `chain-owner-sdk` | `crates/chain-owner-sdk` | 链主专用 SDK：治理接口 + 委托锚定 + 链主两类密钥；内嵌 `chain-sdk`，经其 re-export 使用 `did-sdk`（含 `keyvault-core` 模块） |
| `centralized-chain-service` | `services/centralized-chain` | 中心化模拟链独立 HTTP 服务，二进制 `centralized-state-service`；与 `chain-sdk` 的 `Centralized` 线协议兼容 |

```text
centralized-chain-service
  └── chain-owner-sdk（治理与证明规则）
        └── chain-sdk
              └── did-sdk
                    └── keyvault-core（模块）
```

当前版本 **v0.4.0**（final tag），依赖 `chain-sdk` **v0.4.0**（final tag）与 `did-sdk`
**v0.5.0**（final tag）；`did-sdk`（含 `keyvault-core` 模块）只通过 `chain-sdk` 的
re-export 消费。仓库内不直接依赖 `did-sdk`。

> **0.4.0 breaking changes:** 写请求使用 v2 签名；controller 变更要求 new-controller proof；
> `authorized_domains` 仅 root 可更新；scope 锚强制 `service_id`；governance proof/delegation
> authorization 持久化一次性消费；service binding credential roles/`binding_id` 一次性校验；
> production 强制显式 G8 signer 并拒绝公开 dev root；snapshot restore 校验签名与单调 floor。
> 不保留旧写请求签名/旧 state 兼容。

## 当前状态

`chain-owner-sdk` 提供 Mock / Centralized 治理后端、治理证明与委托锚定、服务注册表治理，
以及可供宿主内嵌的 `GovernanceRules` / `AuthorizedEmbedded` / `GovernanceState` 规则引擎。中心化服务支持
`profile = "development"` / `"production"`：生产启动强制显式 G8 signer、拒绝公开 dev root、并对文件型
SQLite 获取单实例锁。中心化服务提供
锚定、参与方、DID、治理、委托、服务注册表、审计、事件和快照 API，使用单实例 SQLite；
在配置 G8 signer 后提供 anchor / participant / service 记录 attestation，并对
`POST /anchors` 提供持久化幂等语义。

`Chain` 后端、真实链 extrinsic 与多实例 HA 未实现。

| 能力 | 状态 |
|---|---|
| `chain-owner-sdk` Mock | ✅ |
| `chain-owner-sdk` Centralized | ✅ |
| 中心化服务 | ✅ 单实例 SQLite |
| participant/service attestation | ✅ 服务端；chain-sdk CS-2 已验证消费 |
| create-anchor 幂等 | ✅ 服务端持久化 |
| 选择性披露兼容 | ✅ `anchor_payload_hash` / `vc_hash` 与 did-sdk 对齐 |
| 多实例 HA | ⏭️ 未实现 |

- 接口契约（v0.4.0）：
  [`docs/ChainOwnerSdk-Interface-Contract.md`](docs/ChainOwnerSdk-Interface-Contract.md)、
  [`docs/CentralizedChain-Service-Contract.md`](docs/CentralizedChain-Service-Contract.md)
- 跨 SDK / 服务的可信环境使用指南：
  [`docs/guides/Trusted-Service-Environment.md`](docs/guides/Trusted-Service-Environment.md)
- 当前限制：Chain 写链、真实链节点连接、多实例 HA 与 PostgreSQL 存储未实现；
  D7 C（registration signing input v2，含 timestamp/nonce）延后；Mock/Embedded 的 proof
  持久化消费与 did:web resolver 由宿主注入；snapshot floor 未锚定外部监控。生产部署需
  显式配置 signer/root，并遵守单实例 SQLite 与备份边界。详见服务契约 §10。

## 快速开始

```bash
# 1) 安装/复用 Rust 1.88（仓库内工具链，避免写 ~/.rustup）
./scripts/bootstrap-rust.sh

# 2) 本地开发：把 git 依赖 patch 到同级仓（可选；默认用已发布 tag）
./scripts/use-local-deps.sh

# 3) 构建与检查
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features

# 4) 启动中心化服务
cp configs/centralized-chain.toml.example centralized-chain.toml
cargo run --locked -p centralized-chain-service --bin centralized-state-service -- --config centralized-chain.toml
curl http://127.0.0.1:8080/health
```

配置样例：

```bash
cp configs/centralized-chain.toml.example configs/centralized-chain.toml
cp configs/chain-owner-sdk.toml.example configs/chain-owner-sdk.toml
```

> 密钥、密码、数据库与本地配置文件均被 `.gitignore` 排除，禁止提交。

## 边界

- 本仓**不**实现链上 pallet / extrinsic；`Chain` 后端未实现；
- 本仓**不**把治理接口下沉到 `chain-sdk`，也不把 VC 存储放进 `chain-sdk`；
- 中心化服务是独立进程，SDK 通过单一 HTTP 端点访问；服务在进程内应用治理与证明规则，不走 HTTP 回环；
- G8 锚定证明的签名密钥与信任根由中心化服务持有，不属于 `chain-owner-sdk`；
- 所有服务端参与方（含链主）使用 `did:web` + `operator`，治理权限由 `chain_role` / `root_controller` 决定，`business_types` 不参与鉴权。

## 许可

Apache-2.0，见 [`LICENSE`](LICENSE)。
