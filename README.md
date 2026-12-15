# chain-owner

`chain-owner` 是 DID+VC 身份信任链的**链主侧**仓库，包含两个子项目：

| 子项目 | 路径 | 说明 |
|---|---|---|
| `chain-owner-sdk` | `crates/chain-owner-sdk` | 链主专用 SDK：治理接口 + 委托锚定 + 链主两类密钥；内嵌 `chain-sdk`（后者内嵌 `did-sdk` / `keyvault-core`） |
| `centralized-chain-service` | `services/centralized-chain` | 中心化模拟链独立 HTTP 服务，二进制 `centralized-state-service`；与 `chain-sdk` 的 `Centralized` 线协议兼容 |

```text
centralized-chain-service
  └── chain-owner-sdk（内嵌治理引擎）
        └── chain-sdk v0.1.1
              ├── did-sdk v0.2.1
              └── keyvault-core v0.2.1
```

> **M3 target (v0.2.0, spec draft)**: move to `chain-sdk v0.2.0` / `did-sdk 0.3.0`; consume
> `did-sdk`/`keyvault-core` only through `chain-sdk` re-exports (remove direct dependencies); add
> `public_payload`, onboarding, G8 anchor attribution/attestation and
> G9 domain-scoped subjects (owner decisions A). did-sdk 0.3.0 is the unified base SDK; chain-sdk
> v0.2.0 is its service-side superset; this repository consumes only chain-sdk re-exports.
> See the two contracts' §10/§7.
> **M1/M2 未对外正式生产**：v0.2.0 为全新 M3 目标，可不兼容 v0.1 的旧锚/旧 API 状态。
>
> **实现进度**：已移除直接 did-sdk/keyvault 依赖，改为链上通过 `chain-sdk` re-export 消费；
> 开发期暂以 sibling path 指向 chain-sdk，待 v0.2.0 tag 后再切回版本 pin。centralized 服务
> 已接收 subject/public_payload，并执行 G9 类型/域校验；G8 已提供 `/anchors/{id}/attested?nonce=...`
> 与 Ed25519 `AnchorAttestation-v1` proof（当前通过 `[attestation]` seed 配置，后续再收口到
> KeyVault/正式密钥托管）。

## 当前状态

**v0.2.0（M3 target）进行中**：链主 SDK（Mock / Centralized）、中心化服务（锚定/参与方/DID/治理/委托/审计/事件/快照）、
契约与 e2e 测试。真实链 extrinsic、`EmbeddedChainOwner` 状态适配器与 HA 属于 v0.2。

| 能力 | 状态 |
|---|---|
| `chain-owner-sdk` Mock | ✅ |
| `chain-owner-sdk` Centralized | ✅ |
| 中心化服务 | ✅ 单实例 SQLite |
| 选择性披露兼容 | ✅ `anchor_payload_hash` / `vc_hash` 与 did-sdk 对齐 |
| 多实例 HA | ⏭️ v1.1 |

- 接口契约（v0.1 冻结）：
  [`docs/ChainOwnerSdk-Interface-Contract.md`](docs/ChainOwnerSdk-Interface-Contract.md)、
  [`docs/CentralizedChain-Service-Contract.md`](docs/CentralizedChain-Service-Contract.md)
- v0.1 已知限制：Chain 写链、`EmbeddedChainOwner` 状态适配器、PostgreSQL/多实例 HA 延后到 v0.2。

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

- 本仓**不**实现链上 pallet / extrinsic；`Chain` 模式在 v0.1 仅做连接、健康检查与角色门禁；
- 本仓**不**把治理接口下沉到 `chain-sdk`，也不把 VC 存储放进 `chain-sdk`；
- 中心化服务是独立进程，SDK 通过单一 HTTP 端点访问；服务内嵌治理引擎不走 HTTP 回环；
- 所有服务端参与方（含链主）使用 `did:web` + `operator`，治理权限由 `chain_role` / `root_controller` 决定，`business_types` 不参与鉴权。

## 许可

Apache-2.0，见 [`LICENSE`](LICENSE)。
