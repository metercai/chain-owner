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

当前版本 **v0.9.0**（Phase 1），依赖 `chain-sdk` **v0.8.0**（final tag）与 `did-sdk`
**v0.8.0**（final tag）；除独立 P3 `person-backup-service` 外，`did-sdk`（含
`keyvault-core` 模块）只通过 `chain-sdk` 的 re-export 消费。P3 服务为使用未随
`chain-sdk` re-export 的 `PersonBackupEnvelope` 类型直接 pin `did-sdk` 的
`aimail-phase1` 分支（`c1a0736`）；它不读取任何 chain-owner 状态。

> **0.9.0:** 新增 Person Provider Registry（`/person-providers` 与 `PersonProviderRegistryAdmin`）：
> root/ChainOwner 治理注册、更新、暂停/激活、撤销与默认设置；公开/attested 读取；记录 Provider
> 元数据与签发/认证信息，不保存 PersonID、地址或 Person profile，Service 信任策略保持不变。

> **0.5.1 patch:** CI 从 `Cargo.toml` 锁定的 chain-sdk tag checkout 共享 m3 fixtures，
> 不再依赖 workspace 之外的 sibling 路径；依赖 `chain-sdk` v0.5.1（`mini_cli`
> request-auth v2 修复）。无 API/锚结构变化。
> **0.6.0:** 平台 SIB bootstrap（`/platform/service-dids`）、chain-owner 自有 Service HostBinding/HIA、HostBinding/currentness 校验、`/participants/{id}/active-host-binding` 端点、AuthorityDelegation v2 / ServiceIdentityBinding v1 支持。

> **0.5.0 breaking changes:** 依赖升级到 `chain-sdk` v0.5.0 / `did-sdk` v0.6.0。
> did-sdk 的 `SelfIdentity.self_id` 改为稳定 ServiceID（旧 ID=DID 本地 state 不兼容），
> `KeyNamespace` 新增 `HostDid`，对 `KeyNamespace` 的穷举匹配需补齐；chain-owner-sdk 的
> `OwnerKeys` 仍只接受 `chain-account/`、`participant-did/` 与 `issuer-did/`。本仓支持的
> anchor 类型/结构、治理证明与持久化格式不变；不提供旧依赖版本兼容。

## 当前状态

`chain-owner-sdk` 提供 Mock / Centralized 治理后端、治理证明与委托锚定、服务注册表治理，
Person Provider Registry 治理，以及可供宿主内嵌的 `GovernanceRules` / `AuthorizedEmbedded` / `GovernanceState` 规则引擎。中心化服务支持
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
| Person Provider Registry（v0.9） | ✅ root 治理写 + active/default/attested 读取；SQLite/快照/审计；不存 Person 数据 |
| 选择性披露兼容 | ✅ `anchor_payload_hash` / `vc_hash` 与 did-sdk 对齐 |
| 服务进程 Host main/home | ⏸️ 可选 `[host]` 配置与 `GET /host-authority`；chain-owner 自身 Service HostBinding/HostIdentityAnchor 尚未接入 |
| Service/Participant HostBinding authority | ✅ `[host_bindings]`（需 `[host]` + G8 signer）：Service 与 Participant（Participant 仅 root）offer/issue/status/revoke、初始锚校验；dev/test 采用 A/S1（State/state_hash/snapshot/audit）；Centralized SDK 客户端已提供；生产目标 B/S2 待接 |
| 多实例 HA | ⏭️ 未实现 |

- 接口契约（v0.9.0）：
  [`docs/ChainOwnerSdk-Interface-Contract.md`](docs/ChainOwnerSdk-Interface-Contract.md)、
  [`docs/CentralizedChain-Service-Contract.md`](docs/CentralizedChain-Service-Contract.md)
- 跨 SDK / 服务的总体可信模型与规约：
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

`m3_wire_fixtures` 直接读取 chain-sdk 的共享 golden fixtures：CI 会把 `Cargo.toml` 锁定的
chain-sdk tag checkout 到 `.ci/chain-sdk` 并设置 `CHAIN_OWNER_CHAIN_SDK_DIR`；本地可使用
sibling `../chain-sdk`，或设置该环境变量/把 checkout 放到 `.ci/chain-sdk`。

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

## Phase-1 issuance governance and taxonomy

- Anchor issuance now evaluates the versioned `IssuancePolicy` layer
  (`services/centralized-chain/src/issuance_policy.rs` plus the root governance transitions in
  `transition/issuance_policies.rs`). EmailBinding v1 is structural-only and does not use
  `authorized_domains`; DomainControl v1 keeps the domain allowlist. See the central-service
  contract §4.1.1 and `docs/CredentialKind-Taxonomy.md`.


## P3 independent Person Backup Service

`services/person-backup-service` is a separate binary/config/SQLite service for opaque encrypted Person backups. It exposes the collection/catalog API (signed `BackupCatalog` with identity snapshots and private blocks; owner/recovery writes, collection-material-derived read-only `backup_access_authority`, signed request auth; unreferenced object orphans can be replaced at the same path until referenced; per-collection/object byte caps and per-signer request rate limits). Every write additionally requires an online current-Host check: the request carries the write-only `x-person-backup-host-operation` header containing the canonical base64url `HostOperation`, and the service verifies it against the configured, pinned chain-owner trust root before any mutation. Reads remain capability-only and do not require a Host operation or chain-owner availability. The service has no chain-owner state, anchor, database-read, or state-hash dependency; the online HTTP verification is the explicit current-Host dependency. Legacy v1 routes are not mounted (404), and the old v1 payload tables/schema/migration have been removed. See [docs/PersonBackupService-Contract.md](docs/PersonBackupService-Contract.md) for routes, write/read semantics, request-auth domain, Host verification, limits and config defaults (including the pinned `[chain_owner]` section; disabled by default).
