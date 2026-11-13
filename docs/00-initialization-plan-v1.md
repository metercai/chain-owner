# chain-owner 仓库初始化实施计划 v1

| 项 | 内容 |
|---|---|
| 文档版本 | v1.0（评审稿） |
| 日期 | 2026-11-13 |
| 目标仓库 | `/Users/metercai/Desktop/chains/chain-owner`（当前为空目录） |
| 首个版本 | v0.1.0 |
| 文档状态 | **v0.1.0 已发布（M0–M7）；已知偏差见验收记录 / Release Notes** |
| 配套修订意见书 | [chain-sdk 修订意见书](10-chain-sdk-revision-request-v1.md) · [did-sdk 修订意见书](11-did-sdk-revision-request-v1.md) |
| 关联规格 | `00-总体架构与任务书1.md`、`03-ChainOwnerSdk接口契约与实现规格书1.md`、`06-中心化模拟链独立服务规格书1.md`、`VC选择性披露特性补充附件.md` |
| 依赖现状 | `did-sdk` **v0.2.1**（tag，commit `6f8afb6`）；`chain-sdk` **v0.1.1**（tag，commit `b8e9bc5`）；两仓均已发版并通过测试 |

---

## 0. 结论摘要

本仓是一个 **Cargo workspace**，包含两个子项目：

1. `crates/chain-owner-sdk`：链主自带治理能力的 SDK，内嵌 `chain-sdk`（后者内嵌 `did-sdk` + `keyvault-core`）；
2. `services/centralized-chain`：中心化模拟链独立 HTTP 服务，二进制名 `centralized-state-service`。

v0.1.0 的目标不是“只搭骨架”，而是交付一条**可运行、可端到端验收的最小纵向切片**：

- `chain-owner-sdk` 的 `Mock` / `Centralized` 两后端完整可用，`Chain` 后端做到连接/健康检查/角色门禁，写链返回明确的 `Unsupported`；
- 中心化服务完整实现锚定、参与方、DID、治理、委托锚定、审计哈希链、事件、快照/恢复、创世导出；
- 服务通过 `EmbeddedChainOwner`（同一套治理校验代码）内嵌 SDK 的治理能力，**不通过 HTTP 回环调用自己**；
- 与 `chain-sdk` 的 `Centralized` 协议逐字节兼容，与 `did-sdk` 的 DID 记录/选择性披露哈希兼容；
- 覆盖规格书 O1–O16、C1–C15/C17；O2/O3 的 Chain 子项按 D6 标注 POC 部分，C16（多实例高可用）与完整 `Chain` 写链明确延后到 v0.2，不伪装为已完成。

预计剩余工作量：**约 19–22 人日**（P0 已完成）；2 名工程师并行约 **10–12 个工作日**；1 人串行约 4 周。

### 0.1 需要评审拍板的 10 个决策

| 编号 | 决策 | 推荐 | 不批准的后果 |
|---|---|---|---|
| D1 | 是否允许给 `chain-sdk` 打一个 v0.1.1 小补丁（共享 KeyVault、Mock 状态句柄、结构化错误解析） | **允许** | 需要在本仓写代理层，Mock 状态共享复杂，+2～3 人日 |
| D2 | `Centralized` 线协议以 `chain-sdk` 的“canonical body + `x-chain-*` 头”为准，规格书的 body 内 `signature` 作为兼容回退 | **以 chain-sdk 为准** | 无法与已发布的 chain-sdk 互通 |
| D3 | 治理证明：注册/轮换用 `GovernanceProof` 信封；委托用 did-sdk `DelegationAuthorization` | **采用** | 无法同时传 `did:key`、`timestamp`、`participant_id`，注册/轮换无法验签 |
| D4 | 委托锚定 `payload_hash = blake2b256(IssuedVc-v1 输入)`，前缀 `blake2b:` | **采用** | 规格书三种写法冲突，需选一种；字面拼接有歧义 |
| D5 | 注册签名的 POC 折中：`controller_did` 是 `did:web`，证明信封携带 `did:key` 公钥；服务不抓取 `did:web` | **采用** | 链上/服务端无法离线验 `did:web` 签名，O8 无法落地 |
| D6 | v0.1.0 的 `Chain` 模式只做连接/健康/角色门禁，写链 `Unsupported`；完整写链等 pallet 元数据 | **采用** | 需要先完成 Solochain pallet 与 metadata，范围失控 |
| D7 | 服务存储用 SQLite + `sqlx`；PostgreSQL/多实例 HA 延后 | **采用** | C16 无法在 v1 验收；需要额外部署与一致性设计 |
| D8 | 治理权限限定为配置的 `root_controller`（且必须是 `ChainOwner` 参与方），不是所有 `ChainOwner` | **采用** | 多链主场景需要额外治理模型，POC 不需要 |
| D9 | 快照/恢复用 `Authorization: Bearer $CENTRALIZED_ADMIN_TOKEN`；未配置则禁用 | **采用** | 开放式恢复接口等于把状态控制权交给任何调用方 |
| D10 | 服务内嵌 `EmbeddedChainOwner`，HTTP 治理接口复用同一套 `governance` 校验 | **采用** | “内嵌模块”退化为口号，服务与 SDK 行为易漂移 |

> **评审记录（2026-11-13）**：D1–D10 全部同意；两份修订意见书已由 `chain-sdk` / `did-sdk` 落地并分别发布 v0.1.1 / v0.2.1。复验结论见 0.2，计划已按实际 API 回写，下一步进入 M0。

### 0.2 依赖复验结论（2026-11-13）

| 项 | 结果 |
|---|---|
| `did-sdk` | **v0.2.1**（annotated tag；commit `6f8afb6`）。新增 `DelegationAuthorization`、`sign_delegation_authorization`、`anchor_payload_hash`，公开 `vc_hash` / `vc_hash_without_proof`；本地测试通过 |
| `chain-sdk` | **v0.1.1**（annotated tag；commit `b8e9bc5`）。新增 `build_key_vault` / `build_*_with_vault`、`MockStateHandle` + `persist`、`build_mock_chain_sdk_with_state_handle[_and_vault]`、公开 `canonical_json`、结构化错误体解析；依赖已升到 did-sdk v0.2.1；本地 122 个测试通过 |
| 发布顺序 | did-sdk v0.2.1 → chain-sdk v0.1.1，符合意见书要求 |
| 请求覆盖 | CS-01～CS-06、DS-01～DS-04 均已实现；CS-07（写请求时间戳）与 CS-08（Mock 外部事件）按意见书为可选项，未实现，不阻塞 v0.1.0 |
| 关键调整 | 委托锚定采用 did-sdk 的中立 `DelegationAuthorization`，**不再**使用链主专用的 `GovernanceProof` 承载用户 A 的签名；`GovernanceProof` 仅用于注册 / operator 轮换 / DID 轮换。计划 §5.3、§6.7.3、§7.2.5 已按此修订 |
| 结论 | **无阻塞项；可以进入 M0**。剩余实现工作量约 19–22 人日；2 人并行约 10–12 个工作日 |

> 复验方式：核对 tag/commit 与 Cargo 版本；阅读新增 API 与契约；运行 `chain-sdk` / `did-sdk` 的 `cargo test --locked --all-features`（均通过）；核对新增 golden vector 与选择性披露哈希逻辑。未修改两个 sibling 仓。

---

## 1. 输入、现状与已经确认的事实

### 1.1 规格输入

| 文档 | 本仓需要落地的内容 |
|---|---|
| 总体架构与任务书 | 角色边界、两类密钥、三后端、委托锚定字段语义、V9–V12/V16–V18/V24–V29 |
| ChainOwnerSdk 规格书 | `ChainOwnerSdk` trait、治理接口、错误码、配置、O1–O16 |
| 中心化模拟链规格书 | HTTP 接口、状态模型、审计哈希链、事件、快照、C1–C17 |
| VC 选择性披露附件 | 链上零改动；`vc_hash` 覆盖含 `_sd` 的完整 VC JSON；本仓只做兼容性测试 |

### 1.2 同级依赖的现状（复验后）

| 项目 | 版本/提交 | 关键事实 |
|---|---|---|
| `did-sdk` | **v0.2.1**（tag；`6f8afb6`） | `DidSdk<Client/Server>`、VC 钱包、Disclosures；新增 `DelegationAuthorization`、`sign_delegation_authorization`、`anchor_payload_hash`，公开 `vc_hash` / `vc_hash_without_proof` |
| `keyvault-core` | **v0.2.1**（did-sdk 同 tag） | `KeyVault` / `FileKeystore` / `MemoryKeystore`；`signing_input` 含治理与委托授权对象 |
| `chain-sdk` | **v0.1.1**（tag；`b8e9bc5`） | `ChainSdk` 17 方法、三后端、两角色、两类密钥；新增 `build_key_vault` / `build_*_with_vault`、`MockStateHandle`、`canonical_json`、结构化错误体解析；依赖 did-sdk v0.2.1 |

> 本仓不再需要代理层或双开 KeyVault；M0 直接按 tag 锁定上述版本。

### 1.3 初次调研时的契约缺口（历史记录，均已处理）

| # | 缺口 | 证据 | 处理结果 |
|---|---|---|---|
| G1 | `chain-sdk` 无 git tag | 初次核查 `git tag` 为空 | ✅ v0.1.0 / v0.1.1 已发布 |
| G2 | `chain-sdk` 按设计不含治理接口 | 其 `ChainSdk` trait 无 `register_participant` 等 | 保持边界；治理由 `chain-owner-sdk` 提供 |
| G3 | `MockChainSdk` 只暴露 `snapshot()` | `src/mock.rs` | ✅ v0.1.1 增加 `MockStateHandle` / `persist` |
| G4 | `chain-sdk` 构造时自己打开 `FileKeystore` | `assemble_core` | ✅ v0.1.1 增加 vault 注入 |
| G5 | Centralized 错误只按状态码映射 | `src/centralized.rs` | ✅ v0.1.1 解析结构化错误体 |
| G6 | `chain-sdk::DidRecord` 无 `method`，`did-sdk::DidRecord` 必填 | 两仓 types | 服务返回超集（`method` + chain-sdk 字段） |
| G7 | 事件格式冲突 | 两处契约 | 服务发超集帧 |
| G8 | 注册证明无法携带公钥/时间戳/`participant_id` | 03 §1、05 §1.6 | `GovernanceProof` 信封 + did:key |
| G9 | 注册签名对象包含 `participant_id`，调用前未知 | 05 §1.6 | `GET /participants/next-id` + `next_participant_id()` |
| G10 | did-sdk 无公开委托授权 API | `did-sdk/src/lib.rs` | ✅ v0.2.1 新增 `DelegationAuthorization` |
| G11 | 委托 `payload_hash` 三种写法 | 00/03/05 | D4 冻结为 `blake2b(issued_vc_v1)` |
| G12 | body `signature` vs 头签名 | 06 §1.1 vs chain-sdk §5.2 | 头优先，body 回退 |
| G13 | chain-sdk 写请求无时间戳/nonce | `src/centralized.rs` | v1 治理请求带 signed timestamp；普通写标注 POC 限制（CS-07 未做） |
| G14 | `chain-sdk` 的 Chain 后端 POC | `src/chain.rs` | D6：v1 Chain 仅健康/门禁 |

---

## 2. 目标、非目标与假设

### 2.1 v0.1.0 目标

1. 建立可重现构建的 workspace（Rust 1.88、edition 2024、resolver 3、Apache-2.0）。
2. `chain-owner-sdk` 提供规格书 trait 的全部治理方法，Mock/Centralized 行为一致。
3. 链主自身作为 `participant_id = 0` 的 `ChainOwner` 参与方完成创世/启动校验。
4. 中心化服务实现规格书 §1.1–§1.7 的接口，且与 `chain-sdk` 的现有线协议兼容。
5. 委托锚定（路径三）全链路可验收：A 的 `did:key` 签名 → 链主代提交 → 验证方查到 `issuer_did` / `delegated_by_did` / `submitter_id` 正确。
6. 审计日志哈希链、状态快照/恢复、快照→链创世格式导出可用。
7. 选择性披露只做**兼容性验证**：用含 `_sd` 的 VC 哈希走委托锚定，证明链上零改动。
8. CI、契约守卫、验收记录、README、OpenAPI 齐全。

### 2.2 非目标（v0.1.0 明确不做）

- 不实现真实 Substrate extrinsic 提交与 storage 查询（缺 pallet metadata；见 D6）。
- 不实现 PostgreSQL、多实例、负载均衡、主从复制（C16 延后）。
- 不实现 BBS+、谓词证明、VP 的完整业务校验（属于 did-sdk/chain-sdk 范围）。
- 不实现 UI、Python/Node 绑定、移动端安全区。
- 不把治理接口下沉到 `chain-sdk`；不把 VC 存储放进本仓。
- 不修改 `did-sdk`/`chain-sdk` 的既有公开语义（D1 的补丁只做增量、向后兼容）。
- 不做生产级 HSM、密钥托管、审计外部公告板。

### 2.3 假设

- 本机/CI 可访问 crates.io 镜像与 GitHub；M0 会安装 Rust 1.88 到仓库内 `.rustup`（当前系统默认是 1.85）。
- 链主只有一个，`root_controller` 是唯一的治理执行者；多链主属于后续版本。
- 参与方 `operator` 是 SS58 地址；`chain_role` 的三级线性包含由链上/服务端共同遵守。
- `did:web` 文档在 POC 阶段由治理流程人工核验；服务不发起外部 HTTPS 解析（与 05 §1.6 一致）。
- 时间统一 Unix 秒；容忍窗口默认 ±300 秒。

---

## 3. 目标架构

### 3.1 依赖与嵌入关系

```text
┌─────────────────────────────────────────────────────────────┐
│ centralized-chain-service（本仓 services/centralized-chain）│
│  axum HTTP/WS + SQLite + audit + snapshot                   │
│  └── 内嵌 EmbeddedChainOwner（治理引擎，无 HTTP 回环）       │
└───────────────────────────┬─────────────────────────────────┘
                            │ 依赖（库）
┌───────────────────────────▼─────────────────────────────────┐
│ chain-owner-sdk（本仓 crates/chain-owner-sdk）               │
│  ChainOwnerSdk trait + Mock/Centralized/Chain 后端           │
│  GovernanceProof / did-sdk DelegationAuthorization / wire DTO │
└───────────────────────────┬─────────────────────────────────┘
                            │ 依赖
┌───────────────────────────▼─────────────────────────────────┐
│ chain-sdk（同级仓，外部依赖）                                │
│  Verifier/Issuer + 三后端 + 两类密钥 + 选择性披露            │
└───────────────────────────┬─────────────────────────────────┘
                            │ 依赖
┌───────────────────────────▼─────────────────────────────────┐
│ did-sdk（同级仓） → keyvault-core（did-sdk 内）              │
└─────────────────────────────────────────────────────────────┘
```

**关键边界：**

- `chain-owner-sdk` 是**库**，不启动运行时、不读全局环境、不假设进程形态；
- 中心化服务依赖 SDK，而不是 SDK 依赖服务；SDK 的 `Centralized` 后端通过 HTTP 访问服务，二者在 Cargo 层无环；
- 服务内嵌治理引擎走 `GovernanceState` trait，**不**构造一个指向自己的 HTTP 客户端；
- 未来链主节点用同一个 `EmbeddedChainOwner` + pallet 适配器实现，不需要改治理规则。

### 3.2 三种运行形态

| 形态 | 使用方 | 后端 | 说明 |
|---|---|---|---|
| 独立服务 + SDK 客户端 | 外部发行方/验证方 | `Centralized` | 最常见；服务是状态权威 |
| 服务内嵌治理 | 中心化服务自身 | `Embedded` | 启动/创世/管理操作直接走内存引擎 |
| 链主节点内嵌 | 未来 Solochain 节点 | `Chain` + `GovernanceState`（pallet 适配） | v0.1.0 只预留 SPI，不实现 extrinsic |

### 3.3 职责矩阵

| 关注点 | 归属 |
|---|---|
| 治理规则、证明校验、委托锚定字段构造 | `chain-owner-sdk::governance` |
| 链主两类密钥、治理 HTTP 签名 | `chain-owner-sdk::keys`（复用 `chain_sdk::keys`） |
| 锚定读、参与方读、DID 解析、事件订阅 | `chain-sdk` |
| 普通锚定写、自身域名/DID 轮换 | `chain-sdk`（Issuer） |
| 参与方注册/停用/operator 轮换/锚定类型/委托锚定 | `chain-owner-sdk` |
| HTTP 状态机、SQLite、审计、快照、事件广播 | 中心化服务 |
| VC 存储、Disclosures、VP | `did-sdk`（不在本仓） |
| 链上 pallet / 真实 extrinsic | Solochain（v0.2） |

---

## 4. 仓库结构与工程基线

### 4.1 目录树

```text
chain-owner/
├── Cargo.toml                       # workspace
├── Cargo.lock                       # 提交，锁定 chain-sdk/did-sdk 精确 rev
├── rust-toolchain.toml              # 1.88.0 + rustfmt/clippy
├── rustfmt.toml
├── LICENSE                          # Apache-2.0
├── README.md                        # 架构、快速开始、状态、边界
├── .gitignore
├── .cargo/
│   └── config.toml.example          # 本地 sibling patch 示例（实际文件 gitignore）
├── .github/workflows/
│   ├── ci.yml                       # fmt + clippy + test
│   ├── contracts.yml                # trait/路由/无治理下沉等 grep 守卫
│   └── rust-musl.yml                # 服务二进制静态构建
├── configs/
│   ├── chain-owner-sdk.toml.example
│   └── centralized-chain.toml.example
├── docs/
│   ├── 00-initialization-plan-v1.md # 本文档
│   ├── ChainOwnerSdk-Interface-Contract.md
│   ├── CentralizedChain-Service-Contract.md
│   ├── Wire-Compatibility.md        # 与 chain-sdk/did-sdk 的逐字段兼容矩阵
│   ├── Embedded-Integration.md      # 服务/未来节点如何内嵌
│   ├── Acceptance-v0.1.md           # O1–O16、C1–C17 实测记录
│   └── openapi.yaml
├── crates/chain-owner-sdk/
│   ├── Cargo.toml
│   ├── README.md
│   ├── src/
│   │   ├── lib.rs                   # trait、builder、re-export
│   │   ├── config.rs                # 配置解析 + 嵌套 ChainSdkConfig 映射
│   │   ├── error.rs                 # ChainOwnerError + 映射
│   │   ├── types.rs                 # OwnerIdentity / GovernanceProof / 请求响应
│   │   ├── canonical.rs             # re-export chain_sdk::canonical_json
│   │   ├── proof.rs                 # 注册/轮换信封编解码、时间窗、did:key/SS58 验签
│   │   ├── governance.rs            # 纯规则：注册/轮换/委托校验 + payload_hash
│   │   ├── keys.rs                  # 链主两类密钥 + namespace 唯一入口
│   │   ├── wire.rs                  # HTTP DTO + 签名头构造
│   │   ├── backend/
│   │   │   ├── mod.rs               # ChainOwnerBackend SPI
│   │   │   ├── mock.rs              # 共享 MockState
│   │   │   ├── centralized.rs       # HTTP 客户端
│   │   │   └── chain.rs             # subxt POC（健康/门禁/Unsupported）
│   │   ├── embedded.rs              # EmbeddedChainOwner + GovernanceState
│   │   └── testing.rs               # feature = "test-utils" 的测试夹具
│   ├── examples/mini_cli.rs         # init-keys / owner-check / register-demo
│   ├── configs/chain-owner-sdk.toml.example
│   └── tests/
│       ├── contract.rs              # trait 完整性
│       ├── config_resolution.rs
│       ├── keys_namespace.rs
│       ├── owner_identity.rs
│       ├── governance_mock.rs
│       ├── governance_centralized.rs
│       ├── delegated_anchor.rs
│       ├── role_guard.rs
│       ├── business_types_not_auth.rs
│       ├── consistency.rs           # Mock vs Centralized
│       └── sd_compat.rs             # 含 _sd 的 VC 哈希
├── services/centralized-chain/
│   ├── Cargo.toml                   # lib + bin centralized-state-service
│   ├── README.md
│   ├── migrations/0001_init.sql
│   ├── src/
│   │   ├── main.rs                  # clap: serve/check-config/export-genesis
│   │   ├── lib.rs                   # build_app / serve（供测试与嵌入）
│   │   ├── config.rs
│   │   ├── app.rs                   # axum Router + state
│   │   ├── state.rs                 # 内存状态 + 变更锁
│   │   ├── store.rs                 # sqlx 持久化 + 事务
│   │   ├── genesis.rs
│   │   ├── auth.rs                  # sr25519 请求验签 + root/角色判定
│   │   ├── audit.rs                 # 哈希链
│   │   ├── snapshot.rs              # 导出/恢复/创世格式转换
│   │   ├── metrics.rs
│   │   ├── error.rs                 # ApiError + 错误码 + HTTP 映射
│   │   ├── events.rs                # broadcast + WS
│   │   ├── embedded.rs              # GovernanceState 的服务端实现
│   │   └── api/
│   │       ├── mod.rs
│   │       ├── health.rs
│   │       ├── anchors.rs
│   │       ├── participants.rs
│   │       ├── dids.rs
│   │       ├── governance.rs        # anchor-types / business-types / delegated-anchors
│   │       └── admin.rs             # audit-log / snapshot / restore / metrics
│   ├── configs/centralized-chain.toml.example
│   └── tests/
│       ├── api_anchors.rs
│       ├── api_participants.rs
│       ├── api_governance.rs
│       ├── api_dids.rs
│       ├── auth_permissions.rs
│       ├── audit_chain.rs
│       ├── snapshot_restore.rs
│       ├── genesis.rs
│       ├── events_ws.rs
│       ├── restart_persistence.rs
│       ├── chain_sdk_compat.rs      # 用 chain-sdk 当客户端跑
│       └── e2e_sdk.rs               # 服务 + chain-owner-sdk + did-sdk SD
└── scripts/
    ├── bootstrap-rust.sh            # 安装/定位 1.88 到 .rustup
    ├── use-local-deps.sh            # 生成 .cargo/config.toml 指向 ../chain-sdk 等
    ├── gen-dev-keys.sh              # 调 SDK CLI 生成链主/演示参与方密钥
    ├── run-e2e.sh
    └── verify-contracts.sh
```

### 4.2 Workspace 清单

```toml
[workspace]
resolver = "3"
members = ["crates/chain-owner-sdk", "services/centralized-chain"]
default-members = ["crates/chain-owner-sdk", "services/centralized-chain"]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license = "Apache-2.0"

[workspace.dependencies]
# 复验后锁定已发布 tag；Cargo.lock 记录精确 commit。
# chain-sdk v0.1.1 -> b8e9bc5a21275c6f8b7b7e228ac11a1feb304366
# did-sdk  v0.2.1 -> 6f8afb64dfd9e69206531313d16cdd7364916c0b
chain-sdk = { git = "https://github.com/metercai/chain-sdk", tag = "v0.1.1" }
keyvault-core = { git = "https://github.com/metercai/did-sdk", tag = "v0.2.1", package = "keyvault-core" }
did-sdk = { git = "https://github.com/metercai/did-sdk", tag = "v0.2.1" } # 仅测试/示例

[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"

[workspace.lints.clippy]
unwrap_used = "warn"
expect_used = "warn"
```

**本地开发**：`scripts/use-local-deps.sh` 生成（已被 `.gitignore` 忽略的）`.cargo/config.toml`：

```toml
[patch."https://github.com/metercai/chain-sdk"]
chain-sdk = { path = "../chain-sdk" }

[patch."https://github.com/metercai/did-sdk"]
did-sdk = { path = "../did-sdk" }
keyvault-core = { path = "../did-sdk/keyvault-core" }

[net]
git-fetch-with-cli = true
```

普通 CI 不依赖 sibling 目录，直接用 git 依赖 + `--locked`；本地沙箱用 patch 保证可离线/可改。

### 4.3 版本与工具链

- `rust-toolchain.toml` 固定 `1.88.0`，组件 `rustfmt`、`clippy`；目标与 siblings 一致（musl x86_64/aarch64、aarch64-darwin、x86_64-msvc）。
- 本机当前全局是 1.85，且 `~/.rustup` 在沙箱下不可写；M0 使用仓库内 `.rustup` / `.cargo-home`（gitignore），由 `bootstrap-rust.sh` 安装 1.88。
- 所有依赖用 `cargo --locked`；`Cargo.lock` 提交。
- 禁止 `unsafe`、`native-tls`/`openssl`；服务静态构建用 `rustls` + `sqlx` bundled SQLite。

---

## 5. 共享领域契约

### 5.1 数据模型

直接复用 `chain-sdk` 的公开类型，避免复制：

| 类型 | 来源 | 用途 |
|---|---|---|
| `AnchorRecord` | `chain_sdk` | 锚定记录（含 `submitter_id` / `issuer_did` / `delegated_by_did`） |
| `ParticipantRecord` | `chain_sdk` | 参与方记录（含 `chain_role` / `business_types`） |
| `AnchorType` / `BusinessType` / `ChainRole` | `chain_sdk` | 枚举 |
| `DidRecord` | `chain_sdk`（读） | 服务返回超集以兼容 did-sdk |
| `ChainSdkError` | `chain_sdk` | 下层错误透传 |

`chain-owner-sdk` 的 `lib.rs` 重新导出这些类型，保证下游只依赖一个版本；CI 用 `cargo tree -d` 检查 `did-sdk`/`keyvault-core` 无重复版本。

### 5.2 链主身份

```rust
pub struct OwnerIdentity {
    pub participant_id: u32,
    pub controller_did: String,   // did:web
    pub operator: String,         // SS58
}
```

构造时校验：

1. `participant_id` 在参与方表中存在；
2. `controller_did` / `operator` 与记录完全一致；
3. `chain_role == ChainRole::ChainOwner`；
4. `active == true`；
5. 链主 `operator` 与配置的 `root_controller` 一致（服务端也校验）。

任一失败：`ChainOwnerError::OwnerIdentityMismatch { field, expected, actual }`。

### 5.3 治理证明信封（注册 / operator 轮换 / DID 轮换）

现有 trait 的方法只接受 `&[u8]`。为了携带验签公钥、时间戳和目标 id，同时**不改 trait 签名**，定义：

```rust
/// 编码：canonical JSON 的 UTF-8 字节（稳定、可审计）。
pub struct GovernanceProof {
    pub version: u8,                 // 固定 1
    pub purpose: ProofPurpose,       // 见下
    pub signer_did: Option<String>,  // did:key（DID 类证明必填）
    pub participant_id: u32,         // 目标参与方
    pub timestamp: u64,              // Unix 秒
    pub controller_did: Option<String>, // 注册/换 DID 时回填
    pub new_operator: Option<String>,   // operator 轮换时回填
    pub new_controller_did: Option<String>,
    pub did_web_doc_hash: Option<String>, // POC 可选，写入审计
    pub signature: Vec<u8>,          // 对 domain-separated payload 的裸签名
}
```

`ProofPurpose`：`ParticipantRegistration`、`OperatorRotation`、`ControllerDidRotation`。

字段语义：

- 注册：`participant_id` = 期望的新 id；`controller_did` = 待注册 did:web；`signer_did` = 新参与方的 did:key；
- operator 轮换：`participant_id` = 目标参与方；`new_operator` = 新 SS58；`signer_did` = `None`（签名者就是新 operator）；
- controller DID 轮换：`participant_id` = 目标参与方；`new_controller_did` = 新 did:web；`signer_did` = 新 DID 的 did:key。

规则：

- 编码为 canonical JSON 后作为 `did_signature` / `new_operator_signature` / `new_did_signature` 的字节；**不用于 `authorization_signature`**（委托锚定见 5.3.1）；
- 服务端/链主 SDK 解码后：
  1. `version == 1`；
  2. `purpose` 匹配调用；
  3. `timestamp` 在 ±300s 内（可配置），否则 `ProofExpired`；
  4. `participant_id` 等于期望值（注册时等于 `next_participant_id`）；
  5. 用对应公钥验签；
  6. 重放缓存（进程内 LRU + 持久化 `consumed_proofs` 表，键为 proof 哈希）拒绝重复提交。
- 这是 **POC 传输折中**：链上 pallet 未来接收的是解包后的原始签名字段；信封不进入链上存储。
- `proof` 模块提供构造函数：`encode_registration_proof`、`encode_operator_rotation_proof`、`encode_controller_did_proof`，以及对应的 `decode_*`；调用方不需要手写 canonical JSON。

#### 5.3.1 委托授权 `DelegationAuthorization`（did-sdk v0.2.1）

委托锚定**不使用** `GovernanceProof`。用户 A 用 did-sdk 直接生成中立、自包含的授权：

```rust
// 来自 did_sdk v0.2.1
pub struct DelegationAuthorization {
    pub version: u8,                 // 固定 1
    pub vc_hash: String,             // anchor_payload_hash(&vc) = "blake2b:<hex>"
    pub delegate_did: String,        // 链主 did:web
    pub delegate_operator: String,   // 链主 SS58
    pub timestamp: u64,              // 参与签名
    pub signer_did: String,          // 用户 A 的 did:key
    pub signature: Vec<u8>,          // Ed25519 over DelegationAuthorization-v1
}

impl DelegationAuthorization {
    pub fn signing_input(&self) -> Vec<u8>;
    pub fn to_bytes(&self) -> Result<Vec<u8>, DidSdkError>;   // compact JSON
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DidSdkError>;
    pub fn verify(&self) -> Result<(), DidSdkError>;
}
```

签名对象（由 `keyvault_core::signing_input::delegation_authorization_v1` 唯一实现）：

```text
DelegationAuthorization-v1
{vc_hash}
{delegate_did}
{delegate_operator}
{timestamp}
```

链主 `submit_delegated_anchor(..., authorization_signature: &[u8], ...)` 的 `authorization_signature` 就是 `DelegationAuthorization::to_bytes()` 的字节。链主必须：

1. `DelegationAuthorization::from_bytes`（或等价解析）并校验 `version == 1`；
2. 独立验签（不依赖客户端自检）：`signer_did` 的 did:key 公钥 + `signing_input()`；
3. 校验 `signer_did == issuer_did`、`vc_hash == 入参 vc_hash`；
4. 校验 `delegate_did == owner.controller_did`、`delegate_operator == owner.operator`；
5. 校验 `timestamp` 在 ±300s 内；
6. 按 D4 计算 `payload_hash`，提交委托锚定。

**线路编码**：HTTP JSON 中所有 `*_signature` / `did_signature` / `authorization_signature` 字段使用**小写十六进制字符串**承载字节；服务端解码后按上述类型解析。链主 SDK 对 `DelegationAuthorization` 不再二次包装。

> 这一调整来自 did-sdk v0.2.1 的实际 API：用户 A 不需要了解链主内部的 `GovernanceProof`，只需要把 did-sdk 返回的 `DelegationAuthorization` 字节交给链主。链主仍会独立验签，不信任客户端字段。

### 5.4 签名对象（复用 keyvault-core，禁止另写一份）

| 操作 | 函数 | 签名者 |
|---|---|---|
| 参与方注册 | `participant_registration_v1(participant_id, controller_did, operator, chain_role, business_types, authorized_domains)` | 新参与方的 `did:key` |
| operator 轮换 | `operator_rotation_v1(participant_id, new_operator, timestamp)` | 新 operator 的 sr25519 |
| controller DID 轮换 | `controller_did_rotation_v1(participant_id, new_controller_did, timestamp)` | 新 `did:key` |
| 委托锚定 | `delegation_authorization_v1(vc_hash, delegate_did, delegate_operator, timestamp)` | 用户 A 的 `did:key` |

`chain-owner-sdk` 只调用 `keyvault_core::signing_input::*`，不复制格式字符串。`chain_role` / `business_types` 的字符串表示必须与链上一致（`Issuer`、`EmailBinding` 等）。

> **顺序即签名内容**：`business_types` 与 `authorized_domains` 按调用方传入顺序参与 `participant_registration_v1`。SDK 不做隐式排序/去重；`prepare_registration` 会在返回的 `RegistrationChallenge` 中同时给出规范化后的向量，调用方必须用该向量签名并原样提交。

### 5.5 canonical JSON

直接复用 `chain-sdk v0.1.1` 已公开的 `chain_sdk::canonical_json`（服务端与 SDK 同一实现）：

- 对象键递归升序；数组保序；紧凑分隔符；UTF-8；
- 拒绝浮点数；
- 用于 HTTP 写请求体、`GovernanceProof` 编码、审计条目哈希、快照校验。

`chain-owner-sdk::canonical` 只做 re-export，不复制实现；服务端依赖 `chain-owner-sdk` 即可拿到同一函数。额外加一组与 `chain-sdk` 写请求 body 逐字节对比的 golden test。

### 5.6 委托锚定 `payload_hash`（D4）

冻结为：

```text
input = keyvault_core::signing_input::issued_vc_v1(
    issuer_did, subject_did, vc_type, vc_hash
)
payload_hash = "blake2b:" + hex(blake2b256(input))
```

理由：

- `issued_vc_v1` 已是 did-sdk/keyvault 的稳定签名对象，字段有分隔，避免字面拼接歧义；
- 与 chain-sdk 选择性披露使用的 `blake2b:` 前缀一致；
- 三方（用户、链主、验证方）可用同一函数重算。

规格书 05 §2.6 的字面拼接作为**备选**记录在决策日志；若评审坚持，改成 `blake2b256(issuer_did || subject_did || vc_type || vc_hash)` 并同步 golden vector。

### 5.7 错误模型

`ChainOwnerError` 在规格书基础上增加传输/身份类变体：

```rust
#[derive(Debug, thiserror::Error)]
pub enum ChainOwnerError {
    #[error("ChainSdk error: {0}")]
    ChainSdk(#[from] ChainSdkError),
    #[error("Unauthorized: caller is not ChainOwner")]
    NotChainOwner,
    #[error("Invalid DID signature: {0}")]
    InvalidDidSignature(String),
    #[error("Invalid operator signature: {0}")]
    InvalidOperatorSignature(String),
    #[error("Invalid delegation signature: {0}")]
    InvalidDelegationSignature(String),
    #[error("Issuer not authorized for VC type: {0}")]
    IssuerNotAuthorizedForVcType(String),
    #[error("Participant already exists: DID {0} or operator {1}")]
    ParticipantAlreadyExists(String, String),
    #[error("Key namespace violation: {0}")]
    KeyNamespaceViolation(String),
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
    // v0.1 新增（不改变既有变体语义）
    #[error("Owner identity mismatch: {0}")]
    OwnerIdentityMismatch(String),
    #[error("Owner participant is not registered")]
    OwnerNotRegistered,
    #[error("Participant id mismatch: expected {expected}, got {actual}")]
    ParticipantIdMismatch { expected: u32, actual: u32 },
    #[error("Invalid governance proof: {0}")]
    InvalidProof(String),
    #[error("Governance proof expired or from the future")]
    ProofExpired,
    #[error("Governance proof replay detected")]
    ProofReplay,
    #[error("Service error {status} {code}: {message}")]
    Service { status: u16, code: String, message: String },
    #[error("Operation not supported: {0}")]
    Unsupported(String),
}
```

服务端错误体：

```json
{
  "code": "ANCHOR_PERMANENT",
  "message": "anchor 0x... is permanent",
  "request_id": "..."
}
```

HTTP 映射：400 参数/签名格式，401 未认证，403 角色/root 不符，404 不存在，409 状态冲突（已撤销/永久/重复），422 证明无效/过期，500 内部，503 后端不可用。

`Centralized` 客户端把服务错误体映射回 `ChainOwnerError`：

| 服务 `code` | `ChainOwnerError` |
|---|---|
| `INVALID_DID_SIGNATURE` | `InvalidDidSignature` |
| `INVALID_OPERATOR_SIGNATURE` | `InvalidOperatorSignature` |
| `INVALID_DELEGATION_SIGNATURE` | `InvalidDelegationSignature` |
| `ISSUER_NOT_AUTHORIZED` | `IssuerNotAuthorizedForVcType` |
| `PARTICIPANT_ALREADY_EXISTS` / `DID_ALREADY_BOUND` / `OPERATOR_ALREADY_BOUND` | `ParticipantAlreadyExists` |
| `UNAUTHORIZED` / `NOT_CHAIN_OWNER` | `NotChainOwner`（治理路径） |
| `PARTICIPANT_NOT_FOUND` / `PARTICIPANT_INACTIVE` | `ChainSdk(ChainSdkError::...)` |
| 其他 | `Service { status, code, message }` |

`did_sdk::DelegationAuthorization::{from_bytes, verify}` 的错误统一映射为 `InvalidDelegationSignature`（保留原始 message），不把 did-sdk 的错误类型泄漏到公开 API。

---

## 6. `chain-owner-sdk` 设计

### 6.1 公开 trait

严格保留规格书方法，另加 3 个 v0.1 扩展（不破坏既有调用）：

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

    /// `authorization_signature` 是 did-sdk v0.2.1
    /// `DelegationAuthorization::to_bytes()` 的字节（不是链主 `GovernanceProof`）。
    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError>;

    // ===== v0.1 扩展 =====
    /// 读取链上下一个 participant_id，用于生成注册证明。
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;

    /// 构造注册挑战：包含 id 与待签名字节，交给新参与方签名。
    async fn prepare_registration(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError>;

    /// 链主用 did:web 私钥签治理声明（审计/回执用，不作为 HTTP 鉴权）。
    async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError>;
}
```

`RegistrationChallenge`：

```rust
pub struct RegistrationChallenge {
    pub participant_id: u32,
    pub signing_input: Vec<u8>,     // participant_registration_v1(...)
    pub business_types: Vec<BusinessType>,   // 规范化后的顺序
    pub authorized_domains: Vec<String>,     // 规范化后的顺序
    pub expires_at: u64,
}
```

调用方可直接对该字节签名，再用 `GovernanceProof` 封装提交；这样 `participant_id` 的顺序问题在 API 层解决。

### 6.2 配置

```toml
[chain_owner_sdk]
mode = "centralized"          # mock / centralized / chain

[chain_owner_sdk.owner]
participant_id = 0
controller_did = "did:web:identity.example.com:chain-owner"
operator = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"

[chain_owner_sdk.key_vault]
scheme = "file-keystore"
path = "./chain-owner-keys"
password_env = "CHAIN_OWNER_KEYSTORE_PASSWORD"
password_file = "./chain-owner-keys/password"
allow_auto_generate_password = false
[chain_owner_sdk.key_vault.keys]
operator = "chain-account/5GrwvaEF..."
participant_did = "participant-did/did_key_z6Mk..."

[chain_owner_sdk.chain_sdk]
# 可选覆盖；role 固定 issuer，participant_id/controller_did 由 [owner] 注入
cache_ttl_secs = 300
[chain_owner_sdk.chain_sdk.did]
vc_storage_path = "./chain-owner-vc-store"  # did-sdk 内部创建，SDK 不读写

[chain_owner_sdk.centralized]
endpoint = "http://localhost:8080"

[chain_owner_sdk.chain]
endpoint = "wss://rpc.identity-chain.com:9944"
require_finalized_node = true

[chain_owner_sdk.policy]
# POC：默认放行；生产可配白名单
allow_all_issuers = true
# allowed_vc_types = ["EmailBindingVC", "IDCardVC"]
```

优先级：显式 overrides > `CHAIN_OWNER_*` 环境变量 > TOML > 默认值。密码链复用 keyvault-core：`CHAIN_OWNER_KEYSTORE_PASSWORD` → `password_file` → 自动生成（默认关闭）→ 报错。

### 6.3 两类密钥与 namespace 隔离

| namespace | 算法 | 用途 | 唯一入口 |
|---|---|---|---|
| `chain-account/` | sr25519 | 治理 HTTP/extrinsic 签名 | `chain_sdk::keys::sign_extrinsic` |
| `participant-did/` | ed25519 | 链主 `did:web` 治理声明 | `chain_sdk::keys::sign_participant_assertion_inner` |

- 链主 SDK 自己持有 `Arc<dyn KeyVault>`，加载并校验两个 KeyId 前缀；
- `[owner].operator` 是 SS58 展示地址；`[key_vault.keys].operator` 必须是 `chain-account/<同一 SS58>`，构造时做 AccountId32 归一化并断言相等；不一致返回 `OwnerIdentityMismatch`；
- 跨 namespace 调用返回 `ChainOwnerError::KeyNamespaceViolation`；
- 与 `chain-sdk` 共享同一个 vault：`build_key_vault(&cfg)` 只打开一次，`build_*_with_vault` / `build_mock_chain_sdk_with_state_handle_and_vault` 注入；不得再开第二个 `FileKeystore`；
- `examples/mini_cli.rs init-keys` 生成两类密钥并打印实际 KeyId（keyvault 按公钥生成，不能自定义 local id）。

### 6.4 后端矩阵

| 能力 | Mock | Centralized | Chain（v0.1 POC） |
|---|---|---|---|
| `chain_sdk()` 读 | 共享内存 | HTTP（chain-sdk） | subxt 连接 + `Unsupported` 读 |
| 治理写 | 本地状态机 | 签名 HTTP | 角色门禁后 `Unsupported` |
| 委托锚定 | 本地状态机 | 签名 HTTP | `Unsupported` |
| 三类签名 | MemoryKeystore | FileKeystore | FileKeystore |
| 事件 | 进程内广播 | WS（chain-sdk） | 区块事件 |
| 验收 | O1–O16 | O1–O16 | O2/O3 标注 POC 豁免 |

**Chain 模式的链主身份来源（v0.1 折中）**：`chain-sdk` 的 `Chain` 后端 storage 查询返回 `Unsupported`，无法读 `ParticipantRecord`。因此：

- 构造时不调用链上 `get_participant`，以配置的 `OwnerIdentity` 为准，`owner_verified = false`，日志 WARN；
- `health_check` 可判断节点连通性；
- 所有治理写、委托锚定在角色门禁后返回 `Unsupported("chain extrinsic not implemented: missing pallet metadata")`；
- v0.2 接入 pallet metadata 后，改为链上读取并校验 `chain_role == ChainOwner`。

### 6.5 后端 SPI（同时服务三种形态）

```rust
#[async_trait]
pub trait ChainOwnerBackend: Send + Sync {
    fn chain_sdk(&self) -> &Arc<dyn ChainSdk>;
    fn owner(&self) -> &OwnerIdentity;

    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;
    async fn register_participant(&self, request: RegisterParticipant) -> Result<u32, ChainOwnerError>;
    async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError>;
    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError>;
    async fn update_operator(&self, request: UpdateOperator) -> Result<(), ChainOwnerError>;
    async fn force_update_controller_did(&self, request: ForceUpdateDid) -> Result<(), ChainOwnerError>;
    async fn submit_delegated_anchor(&self, request: DelegatedAnchor) -> Result<String, ChainOwnerError>;
}
```

`ChainOwnerSdkImpl<B: ChainOwnerBackend>` 负责：

1. owner 身份缓存与 `NotChainOwner` 判定；
2. 证明信封解码/时间窗/重放（客户端侧预检）；
3. 构造 canonical 请求；
4. 调后端；
5. 把 `ChainSdkError` / 服务错误映射成 `ChainOwnerError`。

服务端**必须重新校验**，不信任 SDK 预检；两边共用 `governance` 纯函数。

### 6.6 Mock 状态与 vault 共享（chain-sdk v0.1.1 实际 API）

```rust
use chain_sdk::{
    build_key_vault, build_mock_chain_sdk_with_state_handle_and_vault,
    MockChainSdk, MockStateHandle,
};

impl MockChainSdk {
    pub fn state_handle(&self) -> MockStateHandle;
    pub async fn persist(&self) -> Result<(), ChainSdkError>;
}
```

`chain-owner-sdk` 的 Mock 构造顺序：

```rust
let cfg = resolve_chain_sdk_config(...)?;            // role=Issuer, owner id/DID 注入
let vault = build_key_vault(&cfg)?;                  // 只打开一次
let handle = MockStateHandle::new(seed_state);       // owner 参与方 + anchor types
let inner: Arc<MockChainSdk> =
    build_mock_chain_sdk_with_state_handle_and_vault(&cfg, handle.clone(), vault.clone())?;
```

- 治理写：`handle.update(|state| { ... })`，然后 `inner.persist().await?`；
- `inner` 的读方法立即看到同一份状态；`chain_sdk()` 返回它的 `Arc<dyn ChainSdk>`；
- 外部写不触发 chain-sdk 事件（v0.1 限制，Mock 事件验收不覆盖治理写）；
- 不再需要 `SharedMockChainSdk` 代理层（D1 已落地）。

Mock 模式在状态为空时，按 `[chain_owner_sdk.owner]` 自动预置 `participant_id = 0` 的 `ChainOwner` 记录（等价创世），保证 O5 可独立验收；非空状态不自动覆盖。

### 6.7 关键流程

#### 6.7.1 启动与链主身份校验

```text
1. resolve_config → ChainSdkConfig（role=Issuer, participant_id/owner DID 注入）
2. 打开/共享 KeyVault，校验两个 KeyId 前缀
3. 构建 inner Arc<dyn ChainSdk>
4. get_participant(owner_id)：
   - Mock 空状态：已按 owner 配置自动预置，正常通过；
   - 不存在（非空状态/未创世）→ OwnerNotRegistered
   - 存在但字段不符/非 ChainOwner/inactive → OwnerIdentityMismatch
5. 缓存 OwnerIdentity
```

#### 6.7.2 `register_participant`

```text
1. 调用 next_participant_id()（HTTP: GET /participants/next-id；Mock: 状态；Chain: Unsupported）
2. 解码 GovernanceProof：
   - purpose == ParticipantRegistration
   - proof.participant_id == expected
   - timestamp 新鲜
   - signer_did 是 did:key；proof.controller_did == 入参
   - 用 did:key 公钥验 participant_registration_v1(...)
3. 检查 controller_did / operator 未被占用（服务端最终判定）
4. 构造 ParticipantRecord，提交：
   - Mock：写共享状态 + 双向索引
   - Centralized：POST /participants（canonical body + x-chain-* 头）
   - Chain：Unsupported
5. 返回 participant_id
```

#### 6.7.3 `submit_delegated_anchor`

```text
1. issuer_did 必须是 did:key；用 chain_sdk().resolve_did_key(issuer_did) 解出 Ed25519 公钥
2. 用 did_sdk::DelegationAuthorization::from_bytes(authorization_signature) 解析：
   - version == 1
   - signer_did == issuer_did
   - vc_hash == 入参 vc_hash
   - delegate_did == owner.controller_did
   - delegate_operator == owner.operator
   - timestamp 在 ±300s 内
3. 独立验签：用 signer_did 的 did:key 公钥验 delegation_authorization_v1(...)
   （不依赖客户端调用 verify；链主必须自己验）
4. 策略：issuer_did 是否有权签发 vc_type（POC 默认放行；可配白名单）
5. payload_hash = "blake2b:" + hex(blake2b256(issued_vc_v1(issuer_did, subject_did, vc_type, vc_hash)))（D4）
6. 提交：
   - Mock：通过 MockStateHandle 写 AnchorRecord { IssuedVc, submitter_id=owner, issuer_did, delegated_by_did=Some(owner DID), payload_hash, valid_until }，并 persist()
   - Centralized：POST /delegated-anchors（authorization_signature 为 did-sdk 字节的 hex）
   - Chain：Unsupported
7. 用 chain_sdk().get_anchor(id) 回读，校验三字段
```

> did-sdk v0.2.1 的 `DelegationAuthorization::verify()` 只用于客户端自检/测试；链主侧独立验签，不信任客户端 JSON 外壳或未签名字段。

#### 6.7.4 operator / DID 轮换

- `update_operator`：proof 的 signer 是**新 operator**（SS58→公钥），签 `operator_rotation_v1(participant_id, new_operator, timestamp)`；链主 operator 提交；成功后删旧 `account_participant`、写新索引。
- `force_update_controller_did`：proof 的 signer 是**新 DID 的 did:key**，签 `controller_did_rotation_v1(...)`；链主提交；成功后删旧 `did_participant`、写新索引。
- 两个操作都要求目标存在、active、新值未绑定到他人；否则 `InvalidArgument` / `ParticipantAlreadyExists`。

### 6.8 角色与权限（三重检查）

| 层 | 检查 | 失败 |
|---|---|---|
| 1. SDK 配置 | owner 记录的 `chain_role == ChainOwner` 且 active | `NotChainOwner` |
| 2. 证明 | did/operator/delegation 签名、时间窗、id | `InvalidDidSignature` 等 |
| 3. 提交者 | 服务端验 `operator == root_controller`；链上验 extrinsic signer | `Unauthorized` / 403 |

`business_types` 永不参与上述判定；单测会篡改它并断言权限不变（O12）。

---

## 7. 中心化模拟链服务设计

### 7.1 包与命令

- 包名 `centralized-chain-service`，库 + 二进制 `centralized-state-service`。
- 对 SDK 的依赖使用 `default-features = false, features = ["embedded"]`，避免服务进程编译 SDK 的 HTTP 客户端；服务的 e2e 测试通过 dev-dependency 开启 `mock`/`centralized` 全特性。
- CLI：

```bash
centralized-state-service --config ./configs/centralized-chain.toml serve
centralized-state-service --config ... check-config
centralized-state-service --config ... export-genesis --out ./genesis.json
centralized-state-service --config ... snapshot --out ./snap.json
```

- 默认 `serve`；`--listen` 可覆盖配置。
- POC 默认明文 HTTP（仅本机/内网）；生产由反向代理终止 TLS，服务本身不处理证书。CORS 默认关闭，需要时按域名白名单开启。

主要依赖（版本在 M0 锁定）：

| 依赖 | 用途 |
|---|---|
| `axum` 0.8 + `tower-http` | HTTP 路由、trace、limit、timeout |
| `tokio` 1.44 + `tokio-tungstenite`（或 axum `ws`） | 异步运行时、WebSocket |
| `sqlx` 0.8（`sqlite` + `runtime-tokio` + `migrate`） | SQLite 持久化；失败时回退 `rusqlite` bundled |
| `serde` / `serde_json` / `toml` / `clap` | 序列化、配置、CLI |
| `keyvault-core`（经 SDK） | sr25519/ed25519 验签、BLAKE2b |
| `sha2` / `hex` / `base64` | 审计、哈希、编码 |
| `tracing` / `tracing-subscriber` | 结构化日志 |
| `subtle` | admin token 常数时间比较 |
| `wiremock` / `tempfile` / `reqwest` | 测试 |

### 7.2 HTTP 接口

> 完整字段与示例见 `docs/openapi.yaml`；这里是实现/验收基线。

#### 7.2.1 锚定

| 方法 | 路径 | 权限 | 请求 | 响应 |
|---|---|---|---|---|
| GET | `/anchors/{anchor_id}` | 公开 | — | `AnchorRecord`；404 |
| GET | `/anchors?anchor_type=&type=&submitter_id=&issuer_did=` | 公开 | — | `Vec<AnchorRecord>` |
| POST | `/anchors` | Issuer/ChainOwner | `{anchor_type, payload_hash, valid_until, issuer_did?}` + 签名头 | `{anchor_id}` 201 |
| POST | `/anchors/{id}/revoke` | submitter 或 ChainOwner | `{}` | 200 |
| POST | `/anchors/{id}/renew` | submitter 或 ChainOwner | `{valid_until}` / `{new_valid_until}` | 200 |

服务端行为：

- `create_anchor`：`submitter_id = signer.participant_id`；`issuer_did = signer.controller_did`；`delegated_by_did = None`；若 body 带不同 `issuer_did` → 403（委托走 `/delegated-anchors`）；类型未注册 → 409 `ANCHOR_TYPE_NOT_REGISTERED`；`valid_until == 0` 永久。
- `revoke`：不存在 404；已撤销 409 `ANCHOR_REVOKED`。
- `renew`：不存在 404；已撤销 409 `ANCHOR_REVOKED`；`valid_until == 0` 409 `ANCHOR_PERMANENT`；`new_valid_until == 0` 400。若同时出现 `valid_until` 与 `new_valid_until`，以 `new_valid_until` 为准（规格书字段优先），审计记录实际采用值。

#### 7.2.2 参与方

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| GET | `/participants/{id}` | 公开 | — |
| GET | `/participants/by-did/{did}` | 公开 | — |
| GET | `/participants/by-operator/{operator}` | 公开 | — |
| GET | `/participants` | 公开 | — |
| GET | `/participants/next-id` | 公开 | — |
| POST | `/participants` | root | `{controller_did, operator, chain_role, business_types, authorized_domains, did_signature}` |
| POST | `/participants/{id}/deactivate` | root | `{}` |
| POST | `/participants/{id}/domains` | self 或 root | `{domains}` |
| POST | `/participants/{id}/controller-did` | self 或 root | `{controller_did}` / `{new_controller_did}` + proof |
| POST | `/participants/{id}/operator` | root | `{new_operator, new_operator_signature}` |
| POST | `/participants/{id}/force-controller-did` | root | `{new_controller_did, new_did_signature}` |

`GET /participants/{id}`、`by-did`、`by-operator` 未命中一律 **404**（不是 200 + null），以匹配 chain-sdk 的 `fetch_optional` 语义。

`register_participant` 服务端校验顺序：

```text
1. 验请求签名 → 得到 signer operator / participant_id
2. signer 必须是 root_controller 且 chain_role == ChainOwner
3. 解码 did_signature 信封；participant_id == next_participant_id
4. 用信封 did:key 验 participant_registration_v1(...)
5. controller_did / operator 未绑定
6. 事务内：插入 ParticipantRecord + 双向索引 + next_id += 1 + 审计
```

创世预置参与方不校验 `did_signature`（与链一致）。

#### 7.2.3 类型注册

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| POST | `/anchor-types` | root | `{anchor_type}` / `{anchor_type:"Custom",...}` |
| POST | `/business-types` | root | `{business_type}` |

幂等：已注册返回 200；审计仍记录一次（结果 `already_registered`）。

#### 7.2.4 DID

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| GET | `/dids/{did}` | 公开 | — → `Option<DidRecord>` |
| POST | `/dids` | owner 或 root | `{did, doc_hash}` |
| POST | `/dids/{did}/update` | owner 或 root | `{doc_hash}` / `{new_hash}` |
| POST | `/dids/{did}/delete` | owner 或 root | — |

> DID 路由使用单段 `{did}`（DID 方法用 `:` 分隔，不含 `/`）；服务端对路径做百分号解码后再查索引。若未来支持含 `/` 的 DID，改用 query/body 承载 DID，避免 Axum catch-all 与 `/delete` 后缀冲突。

响应记录是**超集**：

```json
{
  "did": "did:web:mail.example.com:issuer",
  "method": "web",
  "doc_hash": "blake2b:...",
  "owner": "did:web:mail.example.com:issuer",
  "block_number": 42
}
```

`chain-sdk` 忽略 `method`，`did-sdk` 必需 `method`，两边可同时反序列化。内部状态沿用 `chain_sdk::DidRecord`（无 `method`），HTTP DTO 根据 DID 前缀补充 `key`/`peer`/`web`。

#### 7.2.5 委托锚定

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| POST | `/delegated-anchors` | root | `{issuer_did, subject_did, vc_type, vc_hash, authorization_signature, valid_until}` |

服务端：

1. 验请求签名 + root；
2. 将 `authorization_signature`（小写 hex）解码为字节，用 `did_sdk::DelegationAuthorization::from_bytes` 解析并校验 version/字段；
3. 独立验签：用 `signer_did` 的 did:key 公钥验 `DelegationAuthorization::signing_input()`；
4. 校验 `signer_did == issuer_did`、`vc_hash == 入参 vc_hash`、`delegate_did == root.controller_did`、`delegate_operator == root.operator`、timestamp 新鲜；
5. 策略校验（白名单/放行）；
6. `payload_hash` 按 D4 计算；
7. 写 `AnchorRecord`：`anchor_type=IssuedVc`、`submitter_id=root.participant_id`、`issuer_did=A_did`、`delegated_by_did=Some(root_did)`；
8. 返回 `anchor_id`。

> 服务端不把 `DelegationAuthorization` 外壳纳入信任：只信任 `signer_did` 公钥对 `DelegationAuthorization-v1` 的签名；外壳字段只用于定位公钥与重算签名输入。

#### 7.2.6 事件与管理

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | `{healthy, block_number, detail?, version, next_participant_id, audit_head, state_hash}` |
| WS | `/events` | 事件流，见 §7.6 |
| GET | `/audit-log?from=&to=&limit=&after_id=` | 审计查询（公开） |
| GET | `/audit-log/head` | 当前哈希链头 |
| POST | `/snapshot` | 导出快照（admin） |
| POST | `/restore` | 恢复快照（admin） |
| GET | `/metrics` | Prometheus 文本（可配公开/关闭） |

### 7.3 线协议兼容层（D2）

**签名（头优先）：**

```text
payload = op || "\n" || canonical_json(body)
headers:
  x-chain-signer:    chain-account/<SS58>
  x-chain-signature: lowercase hex(sr25519 signature)
  x-chain-op:        <op>
```

- 与 chain-sdk 完全一致；服务端用 `keyvault_core::crypto::sr25519::verify` 验签。
- 兼容规格书：若缺少签名头且 body 有 `signature` 字段：
  - 取下 `signature`，`payload = op || "\n" || canonical_json(body_without_signature)`；
  - 验签后继续。
- 若同时存在，头优先；body `signature` 被忽略（但参与 canonical？不，先移除）。
- `op` 取值：`create_anchor`、`revoke_anchor`、`renew_anchor`、`update_authorized_domains`、`update_controller_did`、`register_participant`、`deactivate_participant`、`register_anchor_type`、`register_business_type`、`update_operator`、`force_update_controller_did`、`submit_delegated_anchor`、`create_did`、`update_did`、`delete_did`。

**字段别名：**

| 语义 | chain-sdk 字段 | 规格书字段 | 服务接受 |
|---|---|---|---|
| 锚定过滤 | `anchor_type` | `type` | 两者 |
| 续期 | `valid_until` | `new_valid_until` | 两者 |
| 换 DID | `controller_did` | `new_controller_did` | 两者 |
| 锚定创建 | 无 `issuer_did` | `issuer_did` | 可选；不同则拒绝 |

**事件帧超集：**

```json
{
  "event_name": "AnchorCreated",
  "anchor_id": "0x...",
  "participant_id": 0,
  "block_number": 17,
  "payload": { "...": "..." },
  "event": "AnchorCreated",
  "data": { "...": "..." },
  "timestamp": 1765144656
}
```

- `EventData` 反序列化忽略额外字段，chain-sdk 可用；
- 规格书消费者可用 `event`/`data`/`timestamp`。

**兼容性例外（必须在 `Wire-Compatibility.md` 固化）：**

| # | 场景 | v0.1 处理 | 理由 |
|---|---|---|---|
| W1 | chain-sdk 的 `update_controller_did` 只发 `{controller_did}` + operator 头，不带新 DID 签名 | 自身路径允许“operator 头 + 可选 `new_did_signature`”；root 路径必须带 proof | 不破坏已发布 chain-sdk；root 应急轮换仍强制新 DID 证明 |
| W2 | chain-sdk 的 `renew` 409 统一映射为 `AnchorRevoked` | 服务返回 409 + `code=ANCHOR_PERMANENT`；chain-sdk 侧偏差记录为已知问题（D1 可修） | chain-sdk 现状只按状态码映射 |
| W3 | chain-sdk 的 `create_anchor` 不送 `issuer_did` | 服务以 signer 的 `controller_did` 填充 | 语义等价的自身锚定 |
| W4 | 规格书 body 内 `signature` | 无 `x-chain-*` 头时回退；两者同时存在时头优先 | 同时兼容规格与现有 SDK |
| W5 | `DidRecord` 的 `method` 字段 | 返回超集，值 `key`/`peer`/`web` | did-sdk 必填，chain-sdk 忽略额外字段 |

### 7.4 状态模型与 SQLite

内存状态与链 storage 同构：

```rust
pub struct State {
    pub participants: BTreeMap<u32, ParticipantRecord>,
    pub anchors: BTreeMap<String, AnchorRecord>,
    pub account_participant: HashMap<String, u32>,
    pub did_participant: HashMap<String, u32>,
    pub dids: BTreeMap<String, DidRecord>,
    pub anchor_types: BTreeSet<AnchorType>,
    pub business_types: BTreeSet<BusinessType>,
    pub next_participant_id: u32,
    pub next_anchor_seq: u64,
}
```

DDL（迁移 `0001_init.sql`）：

```sql
participants(participant_id INTEGER PRIMARY KEY, controller_did TEXT NOT NULL UNIQUE,
             operator TEXT NOT NULL UNIQUE, chain_role TEXT NOT NULL,
             business_types TEXT NOT NULL, authorized_domains TEXT NOT NULL,
             active INTEGER NOT NULL);
anchors(anchor_id TEXT PRIMARY KEY, anchor_type TEXT NOT NULL, submitter_id INTEGER NOT NULL,
        issuer_did TEXT NOT NULL, delegated_by_did TEXT, payload_hash TEXT NOT NULL,
        revoked INTEGER NOT NULL, created_at INTEGER NOT NULL, valid_until INTEGER NOT NULL);
dids(did TEXT PRIMARY KEY, method TEXT NOT NULL, doc_hash TEXT, owner TEXT, block_number INTEGER);
anchor_types(value TEXT PRIMARY KEY);
business_types(value TEXT PRIMARY KEY);
audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL,
          operation TEXT NOT NULL, operator TEXT NOT NULL, operator_did TEXT NOT NULL,
          params TEXT NOT NULL, result TEXT NOT NULL,
          state_hash_before TEXT NOT NULL, state_hash_after TEXT NOT NULL,
          prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
consumed_proofs(proof_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
```

- 索引：`anchors(submitter_id)`、`anchors(issuer_did)`、`anchors(anchor_type)`、`participants(chain_role)`。
- `anchor_type` 在 DB 中存 `AnchorType` 的 canonical serde JSON（已知变体为 `{"kind":"EmailBinding"}`）；`list_anchors` 在内存状态上过滤，避免依赖 SQLite JSON 函数。
- SQLite `journal_mode=WAL`、`busy_timeout=5000`、`foreign_keys=ON`；连接池上限 8。
- 每次写在一个事务里：业务表 + 审计 + `meta` 的 next id/state hash；提交后再发事件。
- 读操作从内存快照读；写操作在 `tokio::sync::Mutex` 下串行，避免 lost update。
- `participant_id` 用 `checked_add` 防止 u32 溢出；`anchor_id = "0x" + 32 字节十六进制（由单调 `next_anchor_seq` 生成）`，保证稳定、可排序、与链 H256 形态接近。

### 7.5 创世

```toml
[genesis]
root_controller = "5GrwvaEF..."
mode = "if-empty"               # if-empty / always / never

[[genesis.participants]]
participant_id = 0
controller_did = "did:web:identity.example.com:chain-owner"
operator = "5GrwvaEF..."
chain_role = "ChainOwner"
business_types = ["ChainOwner"]
authorized_domains = []

[[genesis.participants]]
participant_id = 1
controller_did = "did:web:carrier.example.com:issuer"
operator = "5FHneW46..."
chain_role = "Issuer"
business_types = ["CarrierWitness"]
authorized_domains = ["carrier.example.com"]
```

启动校验：

- id 从 0 连续、无重复；
- `root_controller` 必须对应一个 `ChainOwner` 且 `active`；
- 双向索引与记录一致；
- 创世不验 `did_signature`；
- `if-empty` 只在 `participants` 表为空时写入；非空时跳过并记录日志。

### 7.6 审计

```text
state_hash = "sha256:" + hex(sha256(canonical_json(State 的稳定投影)))
entry_content = {id, timestamp, operation, operator, operator_did, params, result,
                 state_hash_before, state_hash_after, prev_hash}
entry.hash = "sha256:" + hex(sha256(canonical_json(entry_content)))
```

- 第一条 `prev_hash = "sha256:" + 64 个 0`；
- 成功和失败写操作都记录；失败时 `state_hash_after == before`；
- 启动时重算整条链，任何断链/重算不符 → 拒绝启动（`--repair` 仅开发用）；
- `GET /audit-log` 返回 `{entries, head, next_after_id}`；`from`/`to` 为 Unix 秒（含边界），`after_id` 用于分页；`limit` 默认 100，最大 1000；
- `params` 不含私钥/密码；签名可记录（公开可验证），但大字段截断；
- `GET /health` 和 `/snapshot` 暴露 `audit_head`。

### 7.7 事件

- `tokio::sync::broadcast` 容量 1024；无订阅者时丢弃（POC，不保证重放）；
- 提交成功后发送，`block_number` = 当前审计条目 id（模拟区块高度）；
- WS 支持 ping/pong、文本帧；客户端断线不补发；
- 事件名与 chain-sdk 对齐：`AnchorCreated`、`AnchorRevoked`、`AnchorRenewed`、`ParticipantRegistered`、`ParticipantDeactivated`、`ParticipantUpdated`、`ControllerDidUpdated`、`OperatorUpdated`、`AnchorTypeRegistered`、`BusinessTypeRegistered`。

### 7.8 快照、恢复与创世导出

**快照**：

```json
{
  "version": "chain-owner-snapshot/1",
  "exported_at": 1765144656,
  "state": { "participants": [], "anchors": [], "dids": [], "account_participant": {},
             "did_participant": {}, "anchor_types": [], "business_types": [],
             "next_participant_id": 5, "next_anchor_seq": 10 },
  "audit": { "head": "sha256:...", "entries": [] }
}
```

**恢复**：

1. admin token；
2. 校验版本、索引一致性、id 连续性、审计哈希链；
3. 目标状态非空时必须 `?force=true`；
4. 单事务替换业务表 + 审计表；追加 `restore` 审计条目（`prev_hash` 为旧头）；
5. 恢复后重新加载内存状态。

**导出链创世**：

- `export-genesis` 输出 `{ participants, account_participant, did_participant, next_participant_id, anchors, anchor_types }`；
- 格式与 `05-Solochain增量开发任务书` 的创世配置对齐；C17 只验证格式与可转换性，不在本仓启动链。

### 7.9 鉴权与权限矩阵

| 操作 | 要求 |
|---|---|
| 读接口 | 公开 |
| `create_anchor` / `revoke` / `renew` | signer active；Issuer 或 ChainOwner；revoke/renew 需 submitter 或 ChainOwner |
| `domains` / `controller-did` | self 或 root |
| `register_participant` / `deactivate` / `operator` / `force-controller-did` | root（`operator == root_controller` 且 `chain_role == ChainOwner`） |
| `anchor-types` / `business-types` | root |
| `delegated-anchors` | root |
| `snapshot` / `restore` | admin bearer token |
| `metrics` | 配置决定（默认公开） |

`root_controller` 启动时与参与方表交叉校验；不匹配则启动失败。

### 7.10 内嵌治理（D10）

```rust
#[async_trait]
pub trait GovernanceState: Send + Sync {
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;
    async fn participant(&self, id: u32) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    async fn participant_by_operator(&self, op: &str) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    async fn participant_by_did(&self, did: &str) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    async fn insert_participant(&self, record: ParticipantRecord) -> Result<(), ChainOwnerError>;
    async fn update_participant(&self, record: ParticipantRecord) -> Result<(), ChainOwnerError>;
    async fn register_anchor_type(&self, t: AnchorType) -> Result<(), ChainOwnerError>;
    async fn insert_anchor(&self, record: AnchorRecord) -> Result<String, ChainOwnerError>;
}

pub struct EmbeddedChainOwner<S: GovernanceState> { /* owner identity + policy */ }
```

- 服务实现 `GovernanceState`（包一层 `Arc<StateStore>`）；
- HTTP handler 先完成请求验签/root 判定，再调 `EmbeddedChainOwner`；
- 未来链主节点实现同一 trait 的 pallet 版本，治理规则零改动；
- 不构造 `reqwest` 客户端，不依赖自身监听地址。

---

## 8. 与 `chain-sdk` / `did-sdk` 的互操作验收

### 8.1 `chain-sdk` 客户端兼容

用 `chain-sdk` 作为 dev-dependency 起真实 HTTP 测试：

| 场景 | 断言 |
|---|---|
| `Centralized` Issuer `create_anchor` | 201；`submitter_id` / `issuer_did` 正确；请求头可验签 |
| `revoke` / `renew` | 409 + `ANCHOR_REVOKED` / `ANCHOR_PERMANENT` 正确映射（chain-sdk v0.1.1 结构化错误） |
| `list_anchors` 过滤 | `anchor_type` + `submitter_id` 正确 |
| `get_participant_by_did` | 双向索引正确 |
| `resolve_did` | 404 → `None`；200 → 记录可反序列化 |
| WS 事件 | `EventData` 可解析，事件名匹配 |
| Verifier 写 | chain-sdk 本地 `Unauthorized`，不发请求 |
| 签名 | 服务端用 sr25519 验证 `op\ncanonical` |

### 8.2 `did-sdk` 兼容

- `GET /dids/{did}` 返回含 `method` 的超集，`did-sdk::CentralizedBackend` 可反序列化；
- 缓存/404 行为与 did-sdk 契约一致；
- 选择性披露：
  - 用 `did-sdk` 生成含 `_sd` 的 VC；
  - 用 `did_sdk::anchor_payload_hash(&vc)` 生成 `vc_hash`（含 `_sd`、不含 Disclosures）走委托锚定；
  - 服务端只存整体哈希，**不解析 `_sd`、不接收 Disclosures**（附件“链上零改动”）；
  - 委托锚定的 `payload_hash` 仍按 D4 覆盖 `vc_hash`，因此 SD 结构不影响锚定层。
- 委托授权：
  - 用 `did_sdk::anchor_payload_hash(&vc)` 生成 `vc_hash`；
  - 用 `sign_delegation_authorization(...)` 生成 `DelegationAuthorization`；
  - 用 `to_bytes()` 作为 `authorization_signature`，链主/服务用 `from_bytes` + 独立验签；
  - 篡改 `vc_hash` / `delegate_did` / `delegate_operator` / `timestamp` 任一字段必须失败。

### 8.3 Mock ↔ Centralized 一致性

同一套 `conformance` 用例跑两个后端：

- 正常路径返回值相等；
- 错误路径映射到同一 `ChainOwnerError` 变体；
- 治理后 `chain_sdk()` 读到的记录一致；
- 委托锚定三字段一致；
- `business_types` 篡改不影响权限。

---

## 9. 测试与验收

### 9.1 测试分层

| 层 | 数量目标 | 内容 |
|---|---|---|
| 单元 | 40+ | canonical、proof、governance、keys、config、audit hash |
| 契约 | 25+ | trait 完整性、HTTP method/path/body/headers、错误码 |
| 组件 | 25+ | Mock 治理、服务 API、权限、创世、快照 |
| 一致性 | 15+ | Mock vs Centralized、chain-sdk 客户端、did-sdk DID |
| 端到端 | 10+ | 服务 + owner SDK + chain-sdk + did-sdk SD |
| 安全/负向 | 20+ | 越权、重放、篡改、重复绑定、非法 proof、超大 body |
| 恢复/并发 | 8+ | 重启、快照恢复、并行注册/创建、审计断链检测 |

工具：`wiremock`、`tempfile`、`serial_test`、`reqwest`、`tokio`、`assert_cmd`（启动二进制）、`proptest`（canonical/JSON 模糊测试）。

### 9.2 验收映射（O1–O16）

| 编号 | v0.1 状态 | 说明 |
|---|---|---|
| O1 接口契约完整 | ✅ | grep + trait 编译测试 |
| O2 三后端切换 | ⚠️ 部分 | Mock/Centralized 通过；Chain 仅健康/门禁，写链 `Unsupported`（D6） |
| O3 三后端语义一致 | ⚠️ 部分 | Mock/Centralized 一致；Chain 豁免并记录 |
| O4 复用 chain-sdk | ✅ | 读/锚定写委托；治理不重写链交互 |
| O5 链主身份注册 | ✅ | 创世 + 启动校验 |
| O6 链主两类密钥 | ✅ | namespace 拒绝测试 |
| O7 治理权限 | ✅ | 非链主 `NotChainOwner` |
| O8 三段式硬绑定 | ✅ | proof + root 签名 + 双向索引 |
| O9 注册字段 | ✅ | 五字段 + 双向索引 |
| O10 update_operator | ✅ | 新 operator 签名 + root |
| O11 force_update_controller_did | ✅ | 新 DID 签名 + root |
| O12 business_types 不鉴权 | ✅ | 篡改测试 |
| O13 委托签名验证 | ✅ | did-sdk `DelegationAuthorization` 解析/验签失败 → `InvalidDelegationSignature` |
| O14 委托字段 | ✅ | `submitter_id` / `issuer_did` / `delegated_by_did` |
| O15 委托资格检查 | ✅ | 白名单可配，默认放行 |
| O16 私钥管理内置 | ✅ | SDK 构造即加载，应用零密钥代码 |

### 9.3 验收映射（C1–C17）

| 编号 | v0.1 状态 | 说明 |
|---|---|---|
| C1 锚定接口 | ✅ | 读/写/撤销/续期 |
| C2 参与方接口 | ✅ | 全部 |
| C3 DID 接口 | ✅ | 含超集 `method` |
| C4 委托锚定 | ✅ | 仅 root；三字段正确 |
| C5 错误码一致 | ✅ | 结构化错误体 + 状态映射；chain-sdk v0.1.1 已支持 |
| C6 事件格式 | ✅ | 超集帧，chain-sdk 可解析 |
| C7 权限检查 | ✅ | 见 §7.9 |
| C8 双向索引 | ✅ | 注册/轮换/恢复测试 |
| C9 business_types 不鉴权 | ✅ | 同 O12 |
| C10 创世加载 | ✅ | `participant_id=0` ChainOwner |
| C11 审计日志 | ✅ | 哈希链 + 公开查询 |
| C12 快照导出 | ✅ | 含 participants/双向索引 |
| C13 状态恢复 | ✅ | 校验 + 强制覆盖开关 |
| C14 单一端点 | ✅ | SDK 只配一个 endpoint |
| C15 一致性测试 | ✅ | Mock/Centralized 共用用例 |
| C16 高可用部署 | ⏭️ v1.1 | PostgreSQL/多实例延后（D7） |
| C17 快照迁移链 | ⚠️ 格式 | 导出可转换 JSON；不启动链（非本仓） |

### 9.4 总体验收项影响

| 总体编号 | 本仓关系 |
|---|---|
| V9–V11 | chain-sdk 既有能力；本仓不回归，靠互操作测试覆盖 |
| V12 | ✅ 链主治理 |
| V16–V18 | ✅ 服务接口 / 审计 / 委托锚定 |
| V24–V29 | ✅ 角色边界、无治理下沉、VC 不落 chain-sdk、链主不豁免、`business_types` 不鉴权 |

### 9.5 CI 门禁

```text
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo doc --no-deps --locked
cargo tree -d | 检查 did-sdk / keyvault-core 重复版本
scripts/verify-contracts.sh
```

`verify-contracts.sh` 断言：

- `ChainOwnerSdk` 含全部治理方法；
- `chain-sdk` 源码不含治理方法（依赖既有 `no_governance` 测试）；
- 服务路由表含全部端点；
- 配置样例包含两类密钥与 `root_controller`；
- 源码无 `unwrap()`/`expect()`（测试除外）、无硬编码密码、无私钥；
- OpenAPI 与路由数量一致。

---

## 10. 里程碑与排期

### 10.0 P0 前置（已完成，2026-11-13）

| 项 | 结果 |
|---|---|
| `chain-sdk` | v0.1.1 @ `b8e9bc5`；CS-01～CS-06 已落地；122 个测试通过 |
| `did-sdk` / `keyvault-core` | v0.2.1 @ `6f8afb6`；DS-01～DS-04 已落地；`did-sdk` 68 + `keyvault-core` 28 测试通过 |
| 本仓依赖 | 已按 tag `chain-sdk v0.1.1` / `did-sdk v0.2.1` 更新（§4.2） |
| 未做项 | CS-07（写请求时间戳/nonce）、CS-08（Mock 外部事件）为可选，v0.1.0 不依赖 |

| 里程碑 | 内容 | 交付/退出标准 | 人日 | 依赖 |
|---|---|---|---:|---|
| M0 工程基线 ✅ | git init、workspace、toolchain、CI、docs 骨架、依赖 pin、local patch 脚本 | `cargo check` 通过；fmt/clippy 绿；空服务可启动 `/health` | 1.0 | 复验通过 |
| M1 契约与共享域 ✅ | 两份契约文档、OpenAPI、canonical/proof/governance/error、golden vectors | 契约冻结（R1）；单元测试 30+ | 2.0 | M0 |
| M2 Mock 治理 ✅ | 配置、密钥、owner 校验、Mock 后端、全部治理操作、委托锚定 | O1/O4–O16（Mock）通过；`MockStateHandle` + 共享 vault | 3.0 | M1 |
| M3 Centralized SDK ✅ | HTTP 客户端、wire DTO、错误映射、next-id、重放 | O1–O16（Centralized）通过；wiremock 契约测试 | 2.5 | M1；D2/D3 |
| M4 服务核心 ✅ | 配置/创世/SQLite/状态/锚定/参与方/DID/错误/审计/事件 | C1–C11 通过；重启持久化 | 4.0 | M1；D7 |
| M5 服务治理与委托 ⚠️ | 治理端点、委托、快照/恢复、metrics、导出 | C4/C7–C13/C17 通过；`GovernanceState` 适配器延后 v0.2 | 3.0 | M2/M4；D10 |
| M6 互操作与硬化 ✅ | chain-sdk/did-sdk 互操作、Mock/Centralized 一致性、并发、重启、安全负向、musl | C14/C15 通过；e2e 绿；musl 未在本地执行 | 3.0 | M3/M5 |
| M7 发布 ✅ | README、验收记录、OpenAPI、示例、tag v0.1.0 | 全部门禁绿；R4 评审通过 | 1.5 | M6 |

**并行**：M2 与 M4 在 M1 后可并行（2 人）；M3 与 M5 可并行；M6 串行收口。

**评审 gate：**

- R0：本计划批准（决策 D1–D10）；
- R1：契约/线协议/证明格式冻结（M1 末）；
- R2：Mock 治理验收（M2 末）；
- R3：服务验收（M5 末）；
- R4：发布评审（M7 末）。

---

## 11. 风险与缓解

| # | 风险 | 概率/影响 | 缓解 | 触发条件 |
|---|---|---|---|---|
| R1 | 依赖 tag 不可获取/被移动 | 低/高 | `Cargo.lock` 锁定 commit；CI `--locked`；tag 已远程核验 | 依赖拉取失败 |
| R2 | `MockStateHandle` 外部写不发事件 | 中/低 | 文档明确；v0.1 事件验收集中在 Centralized；如需 Mock 事件，CS-08 后续补 | 有人要求 Mock 订阅治理事件 |
| R3 | 线协议漂移 | 中/高 | 复用 `chain_sdk::canonical_json` + chain-sdk wire fixtures + 逐字节测试 | 互操作测试失败 |
| R4 | 证明信封/did:web 绑定争议 | 低/中 | 已按 did-sdk v0.2.1 的 `DelegationAuthorization` 收敛；注册/轮换信封 M1 冻结 | 评审对 D3/D5 有异议 |
| R5 | 委托 `payload_hash` 分歧 | 中/中 | D4 冻结；三处统一 golden vector | 验证方重算不一致 |
| R6 | 重放攻击 | 中/高 | 治理请求时间戳 + consumed_proofs；chain-sdk 写请求记录限制 | 安全评审提出 |
| R7 | SQLite/musl 构建问题 | 中/中 | M4 第 1 天 spike；失败切 `rusqlite bundled` + spawn_blocking | musl CI 失败 |
| R8 | 范围蔓延到真实链 | 高/高 | D6 明确 v0.1 不做；pallet metadata 作为 v0.2 入口条件 | 有人要求“顺便”写 extrinsic |
| R9 | 共享 vault 生命周期/并发 | 低/中 | `build_key_vault` 单实例 + `Arc` 注入；禁止运行期 generate；vault 测试覆盖 | 并发签名异常 |
| R10 | 规格冲突导致验收争议 | 高/中 | 决策日志 + 验收记录逐项标注“通过/部分/延后” | 评审对 C16/O2/O3 有不同预期 |

---

## 12. 复验通过后的执行顺序

1. **R0 已完成**：D1–D10 已确认；两份依赖修订已发布并复验（§0.2）。
2. **M0（现在开始）**：
   - `git init`、`.gitignore`、LICENSE、README 骨架；
   - `bootstrap-rust.sh` 安装 1.88 到仓库内 `.rustup`（本机可复用 did-sdk 已安装的 1.88 工具链，但仓库脚本需自包含）；
   - workspace + 两个空 crate + CI；
   - `use-local-deps.sh` 指向 `../chain-sdk`、`../did-sdk`；
   - 默认依赖锁定 chain-sdk v0.1.1 / did-sdk v0.2.1；
   - 跑通 `cargo check` 与空服务 `/health`。
3. **M1**：先写契约与 golden vectors，再写代码；R1 冻结。
4. **M2/M4 并行**：Mock 治理与服务核心。
5. **M3/M5 并行**：Centralized SDK 与服务治理/委托。
6. **M6**：互操作、一致性、并发/重启/安全、musl。
7. **M7**：文档、验收记录、tag `v0.1.0`、release notes。

每个里程碑一个 PR（或少量 PR），合并条件：CI 绿 + 验收记录更新 + 无未决高风险。

### 12.1 完成定义（DoD）

- `cargo fmt --check`、`clippy -D warnings`、`test --all-features`、`doc` 全绿；
- 服务二进制可启动，`/health`、`/audit-log`、`/snapshot` 可用；
- e2e：创世 → 链主校验 → 注册参与方 → `register_anchor_type(IssuedVc/EmailBinding)` → 普通锚定 → 委托锚定 → 验证三字段 → 重启后仍可查；
- O1–O16、C1–C15/C17 有实测记录；C16/O2/O3 的延后理由明确；
- 无密钥/密码入库；`.gitignore` 覆盖 `*.password`、`*-keys/`、`data/`、`.cargo/config.toml`；
- `Cargo.lock` 锁定 chain-sdk/did-sdk 精确版本；
- README 5 分钟可跑通 Mock 示例；10 分钟可跑通服务 + SDK 示例；
- 快照→创世 JSON 样例通过 schema 校验。

### 12.2 回滚

- workspace 初始化阶段：删除 `Cargo.lock`/target 可重来，无数据；
- 服务数据：SQLite 文件 + 快照；迁移失败用 `--snapshot`/`--restore` 回滚；
- 协议变更：M1 冻结后只允许 additive；破坏性变更升版本并保留兼容层。

---

## 13. 决策记录（D1–D10 已评审）

| 编号 | 决策 | 推荐 | 评审结论（同意/修改/延后） | 备注 |
|---|---|---|---|---|
| D1 | chain-sdk v0.1.1 小补丁（vault 注入 / Mock handle / 结构化错误） | 同意 | **同意**（2026-11-13） | 已发 [chain-sdk 修订意见书](10-chain-sdk-revision-request-v1.md) |
| D2 | 线协议以 chain-sdk 头签名为准，body signature 回退 | 同意 | **同意** | 服务端兼容层实现 |
| D3 | 治理证明信封 | 同意 | **同意** | 注册/轮换用 `GovernanceProof`；委托用 did-sdk `DelegationAuthorization` |
| D4 | 委托 `payload_hash` 用 `issued_vc_v1` + blake2b | 同意 | **同意** | golden vector 冻结 |
| D5 | 注册 POC 用 `did:key` 证明 + 可选 did:web 文档哈希 | 同意 | **同意** | 文档记录 POC 折中 |
| D6 | v0.1 Chain 模式仅健康/门禁/Unsupported | 同意 | **同意** | O2/O3 部分验收 |
| D7 | SQLite + sqlx；HA/PostgreSQL 延后 | 同意 | **同意** | C16 延后 v1.1 |
| D8 | 治理仅 `root_controller` | 同意 | **同意** | 单链主 |
| D9 | snapshot/restore Bearer admin token | 同意 | **同意** | 未配置则禁用 |
| D10 | 服务内嵌 `EmbeddedChainOwner` + `GovernanceState` | 同意 | **同意** | 无 HTTP 回环 |

**开放式问题（按推荐默认执行，除非评审另行指示）：**

1. ~~是否同意在 M0 给 `chain-sdk` 打 tag~~：已完成，`v0.1.1`。
2. `root_controller` 是否允许配置多个（多链主）？v0.1 采用单值。
3. 事件是否需要断线重放（`Last-Event-ID`）？v0.1 不做，事件为 best-effort。
4. 是否需要 OpenAPI 之外再产出 Postman/HTTPie 集合？v0.1 只做 OpenAPI + curl 示例。

---

## 14. 附：首个版本交付物清单

1. workspace + 两个 crate 源码；
2. `ChainOwnerSdk` trait、错误码、配置样例、工厂函数；
3. Mock/Centralized/Chain(POC) 三后端；
4. 链主两类密钥管理与 `init-keys` CLI；
5. 治理接口 + 委托锚定实现；
6. 中心化服务完整源码、SQLite 迁移、OpenAPI；
7. 审计哈希链、事件、快照/恢复、创世导出；
8. 一致性/互操作/e2e 测试套件；
9. `docs/Acceptance-v0.1.md`（O/C 实测）；
10. README、部署/配置说明、`Cargo.lock`、CI workflow；
11. tag `v0.1.0` + release notes。

---

## 15. 附：M0 具体动作（复验通过后第一天）

```bash
cd /Users/metercai/Desktop/chains/chain-owner
git init -b main

# 1) 工具链：仓库内安装 1.88，避免写 ~/.rustup（当前沙箱不可写）
export RUSTUP_HOME="$PWD/.rustup"
export CARGO_HOME="$PWD/.cargo-home"
mkdir -p "$RUSTUP_HOME" "$CARGO_HOME"
rustup toolchain install 1.88.0 --profile minimal \
  --component rustfmt --component clippy
rustc --version                      # 期望 1.88.0

# 2) 本地 sibling patch（生成后 gitignore）
./scripts/use-local-deps.sh

# 3) 建立 workspace 与空 crate
mkdir -p crates services
cargo new --lib crates/chain-owner-sdk --name chain-owner-sdk
cargo new --lib services/centralized-chain --name centralized-chain-service
# 在 services/centralized-chain/Cargo.toml 增加 [[bin]] name = "centralized-state-service"
# 在 services/centralized-chain/src/main.rs 写最小 main

# 4) 写入根 Cargo.toml、rust-toolchain.toml、.gitignore、LICENSE、README.md
# 5) 写入两份配置样例、OpenAPI 骨架、契约文档骨架

cargo fmt --all
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

M0 的退出标准：

- `cargo check` 能在 **不修改 sibling 仓** 的情况下通过（默认 git 依赖）；
- 加上 `.cargo/config.toml` patch 后，能在本地 sibling 上通过；
- `centralized-state-service --config configs/centralized-chain.toml.example check-config` 成功；
- CI 的 `ci.yml` 在空测试集上绿；
- 首个 commit：`chore: initialize chain-owner workspace`。

M0 之后立即进入 M1，先冻结契约再写业务代码，避免“边写边改协议”。

---

## 16. 附：规格条款到实现的追踪表（摘要）

| 规格条款 | 实现位置 | 验收 |
|---|---|---|
| 03 §1 `ChainOwnerSdk` trait | `crates/chain-owner-sdk/src/lib.rs` | `tests/contract.rs` |
| 03 §1.2 错误码 | `src/error.rs` | 负向测试 |
| 03 §2 配置 | `src/config.rs` + `configs/*.example` | `tests/config_resolution.rs` |
| 03 §3.2 链主身份 | `src/governance.rs` / `src/keys.rs` | `tests/owner_identity.rs` |
| 03 §3.3 三段式 | `src/proof.rs` + 服务 `api/participants.rs` | O8 |
| 03 §3.4 委托锚定 | `src/governance.rs`（did-sdk `DelegationAuthorization`）+ 服务 `api/governance.rs` | O13–O15 |
| 06 §1.1 锚定 | `services/.../api/anchors.rs` | C1 |
| 06 §1.2 参与方 | `api/participants.rs` | C2/C7/C8 |
| 06 §1.3 类型 | `api/governance.rs` | C1/C7 |
| 06 §1.4 DID | `api/dids.rs` | C3 |
| 06 §1.5 委托 | `api/governance.rs` | C4 |
| 06 §1.6 事件 | `events.rs` | C6 |
| 06 §1.7 管理 | `api/admin.rs` | C11–C13 |
| 06 §2 状态 | `state.rs` / `store.rs` | C8/C10/C12 |
| 06 §3 审计 | `audit.rs` | C11 |
| 06 §5 部署 | `config.rs` / `main.rs` | C14 |
| 06 §6 一致性 | `tests/consistency.rs` / `tests/chain_sdk_compat.rs` | C15 |
| 附件 §2.3/§6.1 | 委托锚定测试使用含 `_sd` 的 `vc_hash` | `tests/sd_compat.rs` |

---

## 17. 附：复验记录与遗留确认

- [x] 两个子项目边界确认（SDK 库 + 服务进程；服务依赖 SDK，无 Cargo 环）。
- [x] D1–D10 已确认；D1 的 chain-sdk 补丁已发布为 v0.1.1；D6 接受 Chain POC。
- [x] `GovernanceProof` 仅用于注册/轮换；委托锚定改用 did-sdk v0.2.1 `DelegationAuthorization`。
- [x] `payload_hash` 公式（D4）已在 did-sdk / chain-sdk 契约中对齐。
- [x] C16（HA/PostgreSQL）与 O2/O3（Chain 完整）延后已确认。
- [ ] v0.1 只做 `snapshot → 链创世` 格式转换，不启动链。
- [ ] 交付节奏（10–12 个工作日、2 人，P0 已完成）是否符合预期。

> 复验结论：无阻塞项，进入 M0。

