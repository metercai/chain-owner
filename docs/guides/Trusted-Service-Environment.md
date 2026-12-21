# 可信服务环境全景指南

> 从 `did-sdk`、`chain-sdk`、`chain-owner-sdk` 到 AIMail、Gateway 与 chain-owner

| 项目 | 内容 |
|---|---|
| 适用版本 | did-sdk `v0.6.0`、chain-sdk `v0.5.1`、chain-owner / chain-owner-sdk `v0.5.1`（final tag） |
| 记录日期 | 2026-12-21（文中“当前实现”说明以此为准） |
| 文档性质 | 架构与使用经验指南，不是新的接口契约；接口、字段、错误、权限和边界以 §7 列出的契约为准 |
| 读者 | 服务架构师、Gateway/AIMail 集成者、链主治理与运维人员、安全审计人员 |
| 目标 | 解释三个 SDK 的分工与边界，以及 AIMail、Gateway、chain-owner 三个独立服务如何组合成可验证的信任环境 |

本文中的缩写：

- **GW**：Gateway，即 `aimail-gateway` 服务；
- **链主服务**：`chain-owner` 仓库里的 `centralized-chain-service` 进程；
- **链主 SDK**：`chain-owner-sdk`；
- **持有者/客户端**：以 AIMail 为代表的本地身份、凭证持有和邮件发送端。

---

## 0. 先看全局

### 0.1 三句话结论

1. **did-sdk 是本地信任引擎**：管密钥/DID、签名、VC/VP/SD、凭证钱包、Self Identity，以及宿主提供的 anchor 证据校验；它不访问链，不决定 issuer 权限，不解析 `did:web`，也不查询 `credentialStatus`。
2. **chain-sdk 是服务侧接入层**：在 did-sdk 之上增加链主服务的读写、参与方/服务身份、锚定、G8 attested 读取、服务侧 VC/SD 签发编排和角色门禁；它不是治理 SDK，也不是 VC 钱包。
3. **chain-owner-sdk 是链主治理层**：在 chain-sdk 之上提供参与者、锚定类型、服务注册表、平台授权、operator 轮换、强制 controller 轮换、委托锚定等根权限规则；它不监听 HTTP，不持久化状态，不持有 G8 证明签名密钥。

三个服务的关系不是“平级三客户端”，而是一条自下而上的能力栈：

```text
chain-owner 服务
  内嵌 chain-owner-sdk 规则 + chain-sdk 线协议/类型
        │
        ▼
chain-owner-sdk  ──依赖──▶  chain-sdk  ──依赖──▶  did-sdk (内含 keyvault-core)
                                  ▲                     ▲
                                  │                     │
                                Gateway               AIMail
                          （chain-sdk Issuer）   （did-sdk 客户端/持有者）
```

一句话记法：

> **did-sdk 管“我如何证明”，chain-sdk 管“服务如何接入和验证链侧状态”，chain-owner-sdk 管“链主如何定义谁有权做什么”。**

### 0.2 上帝视角拓扑

```text
                         ┌──────────────────────────────────────────┐
                         │ 链主根控制者 / 平台授权方                 │
                         │ chain-owner-sdk（standalone）             │
                         └───────────────────┬──────────────────────┘
                                             │ root / platform 治理
                                             ▼
┌───────────────────────────────────────────────────────────────────────┐
│ chain-owner 服务（centralized-chain-service）                          │
│  · 参与者、锚定类型、服务注册表、锚记录、审计、快照                    │
│  · G8 证明签名（anchor / participant / service）                       │
│  · 内嵌 chain-owner-sdk 治理规则；对外提供 chain-sdk 兼容的 HTTP/WS     │
└───────────────▲──────────────────────────────────────┬────────────────┘
                │ chain-sdk（Verifier / Issuer）        │ G8 证明
                │ 写请求签名、锚读写、参与方/服务验证    │
          ┌─────┴──────────────────┐                    │
          │ Gateway                │                    │
          │ chain-sdk Issuer       │                    │
          │ + did-sdk（经 re-export）                   │
          │ 服务参与者 / EmailBindingVC 发行者            │
          └─────┬──────────────────┘                    │
                │ 绑定、激活、内联 VC、VC status 查询      │
          ┌─────▼──────────────────┐                    │
          │ AIMail                 │────────────────────┘
          │ did-sdk 客户端/持有者   │  固定链主 G8 信任根并校验证据
          │ 本地密钥 + VC 钱包      │  （证明可由 gateway 中继，信任根不随之中继）
          └────────────────────────┘
```

注意最后一条线：**证明可以由 Gateway 中继，信任根必须在 AIMail 侧固定**。AIMail 不能把“Gateway 说这个 anchor 有效”直接当作证据；它必须能验证链主服务签出的 G8 证明。

### 0.3 七个绝不能混淆的概念

1. **root 操作员、服务参与者、G8 证明签名者不是同一类身份**。root 是链主治理根；参与者是链上/注册表里的 issuer/verifier/chain owner；G8 签名者专门签记录证明。
2. **ServiceDID 不是 IssuerDID/controller DID**。前者是服务实例的运行时根（在 Gateway 中用于派生 DB/seal/code/admin/system key），后者是锚和 VC 的语义发行者。
3. **EmailBindingVC 不是 EmailBinding 事实锚**。事实锚在 chain-owner 中，保存事实 preimage 的 hash 和生命周期；VC 是 Gateway 签发给持有者的 W3C 凭证。
4. **事实锚不是凭证锚（IssuedVc anchor）**。事实锚证明“某事实存在”；IssuedVc 锚证明“某张 VC 的哈希被承诺”。EmailBindingVC 没有顶层 `anchor_id`，它的 `credentialStatus.anchorId` 指向事实锚。
5. **`vc_hash` ≠ `anchor_payload_hash` ≠ `anchorId`**。did-sdk 的本地存储键是 `vc_hash`（完整 VC JSON 的 BLAKE2b-256，含 `proof`/`credentialStatus`/顶层 `anchor_id`）；IssuedVc 锚使用的是去掉 `proof` 与顶层 `anchor_id` 后的 `anchor_payload_hash`（`blake2b:` 前缀）；`anchorId` 是链侧锚 id / 状态引用。三者不能互换。
6. **未证明的 discovery 读取 ≠ 安全验证读取**。`GET /anchors/{id}`、`GET /participants/{id}`、`GET /services/{id}` 等是发现/管理读取；授权、验收、发证不得把它们当证据，必须走 G8 attested/`*_for_verification` 路径。
7. **chain-owner-sdk ≠ 普通服务客户端 SDK**。它带链主根治理能力和根密钥；Gateway 和 AIMail 不应引入它。Gateway 的链接入用 chain-sdk。

### 0.4 三条使用铁律

1. **先问“这个决定需要哪个信任根”，再选 SDK。** 只做本地 VC/DID 校验用 did-sdk；需要链侧参与方、服务、锚定和状态用 chain-sdk；需要改变链主治理状态才用 chain-owner-sdk。
2. **签名只证明密钥签过，不自动证明授权。** VC proof、anchor proof、G8 attestation 都只是证据；是否接受还要结合链主注册表、角色、服务绑定、有效期、撤销和业务策略。
3. **不共享根密钥，不跨越信任边界。** 链主 root/G8、Gateway 的 operator/issuer/ServiceDID、AIMail 的客户端/地址 DID 必须分域、分文件、分备份边界。

---

## 1. 概念原理

### 1.1 一条信任主干

did-sdk 把本地身份链路定义成一条主干：

```text
host KeyVault
  └── key（不可导出）
        └── local DID（did:key / did:peer）
              ├── sign / verify bytes
              ├── VC（自签发、host-profile、选择性披露）
              │     └── credential store（内容哈希键）
              │           └── VP / selective presentation
              └── Self Identity（宿主进程身份）
```

anchor/registry 不在这条主干内，而是**外部证据源**：由 chain-owner 保存并签名，由 did-sdk 在宿主提供证据时代为校验。这样做的结果是：did-sdk 不成为网络/链客户端，也不会因为“内置一条链”而把信任根写死。

### 1.2 身份坐标

同一个系统里至少有六类经常被混用的身份：

| 身份/对象 | 核心字段 | 持有者 | 作用 | 常见误用 |
|---|---|---|---|---|
| 链账户/operator | SS58、Sr25519 key | 服务参与者、链主 operator | 发起链写请求/extrinsic 的操作账户；参与方记录中的 `operator` | 把 operator 当成 DID 或 VC issuer |
| 参与者（participant） | `participant_id`、`controller_did`、`operator`、`chain_role`、`authorized_domains` | chain-owner 注册表 | 确定某个 DID 的角色、授权域和活跃状态 | 以为 `business_types` 是权限来源（它不是鉴权输入） |
| controller DID / issuer DID | did:web 或 did:key | 服务参与者 | 作为锚/VC 的 `issuer_did`；做断言签名 | 把 ServiceDID 当作 issuer DID |
| 服务身份 | `service_id`、`service_kind`、ServiceDID/IssuerDID bindings | chain-owner 服务注册表 | 给服务作用域和 issuer binding；scoped anchor 必填 `service_id` | 没注册 issuer binding 就创建 EmailBinding/KeyEncryption/DomainControl 锚 |
| ServiceDID | `service-did/` Ed25519 key | 服务实例（如 Gateway） | 服务运行时根；在 Gateway 中派生 DB/seal/code/admin/system keys | 拿去当 VC issuer、拿去做客户端签名 |
| 客户端/地址 DID | did:key、client DID / 地址 mail-signing DID | AIMail 用户/本地宿主 | 客户端成员证明、地址绑定、邮件签名、VC subject | 把它当作 chain-owner 参与者 |

两个重要推论：

- **chain-owner 只认注册表里的 participant/service binding，不认“自我声明的 issuer”。** 一个服务即使能生成 did:key，也不自动成为可签发特定服务作用域锚的 issuer。
- **controller DID 和 service issuer binding 必须对齐。** scoped anchor（EmailBinding/KeyEncryption/DomainControl）要求服务有一个 active issuer binding，且该 binding 的 DID 等于签名者（即服务 controller）的 `controller_did`。不能只换 issuer key 而不同时更新 participant/controller 和服务注册表。
- **ServiceDID 和 IssuerDID 的轮换影响不同。** 轮换 IssuerDID/controller DID 要改 participant/controller、重新登记 issuer binding 并重新发行凭证；轮换 ServiceDID 会改变运行时派生 key（可能包括数据库密钥），不能当成日常密钥轮换。

### 1.3 四类对象：事实、凭证、证明、存储

理解可信环境的关键，是把下面四类对象分开：

| 对象 | 产生者 | 存放位置 | 证明/决定什么 | 不决定什么 |
|---|---|---|---|---|
| **事实锚**（EmailBinding、KeyEncryption、DomainControl） | 被授权的服务 issuer 通过 chain-sdk 创建；chain-owner 接受 | chain-owner（SQLite/状态） | 某个事实 preimage 的 hash 在某个 issuer/subject/service 下被承诺 | 不携带 VC 本体；不自动证明当前 issuer 仍 active |
| **凭证锚**（IssuedVc） | chain-sdk/did-sdk 签发流程创建，chain-owner 接受 | chain-owner | 某张 VC 的 hash 被承诺；VC 顶层 `anchor_id` 指向它 | 不是事实锚；不能拿它替代 EmailBinding 事实锚 |
| **G8 证明**（Anchor/Participant/Service attestation） | chain-owner 服务持有的专用签名密钥 | 响应中返回，验证方本地校验，不入钱包 | 链主服务在某时刻对某段精确 JSON 的签名；证明记录真实性和新鲜性 | 不是 VC；不执行 issuer/status 授权判定；不自动证明当前注册表状态 |
| **W3C VC**（例如 EmailBindingVC） | host/issuer（Gateway）签发 | 持有者本地 did-sdk credential store | issuer proof、credentialSubject、可选 expiration、`credentialStatus` | VC body 不存 chain-owner；只有 VC proof 不足以完成 issuer 权限/撤销检查 |

另外两类非 W3C 凭证也很常见，必须与 VC 钱包区分：

- `SelfIdentityBinding-v1`：服务注册表中绑定 ServiceDID/IssuerDID 的 authority 凭证，由 chain-sdk/chain-owner-sdk/chain-owner 服务验证；
- `PlatformAuthorityDelegation-v1`：链主 root 对平台 authority 的委托；用于服务注册表的委托治理。

它们不走 did-sdk 的 W3C VC wallet，而是 provider extension。

### 1.3.1 两个容易混淆的哈希

| 名称 | 覆盖范围 | 用途 | 所在 API/层 |
|---|---|---|---|
| `vc_hash` | 完整 VC JSON（含 `proof`、`credentialStatus`、顶层 `anchor_id`）的 BLAKE2b-256，小写 hex | did-sdk 本地 credential store 的内容键；`VP-SD-v1` 的 VC 哈希 | did-sdk `vc_hash` / `CredentialStore` |
| `anchor_payload_hash` | 去掉 `proof` 和顶层 `anchor_id` 后的 VC JSON，前缀 `blake2b:` | IssuedVc 锚的 payload hash；服务签发/SD VC 的凭证锚 | did-sdk `anchor_payload_hash` / chain-sdk `sd::payload_hash` |
| `anchorId` | 链侧锚记录的 id | 状态引用、`credentialStatus.anchorId`、锚寻址 | chain-owner / chain-sdk |

不要用 `vc_hash` 去冒领 IssuedVc 的锚定载荷，也不要用 `anchorId` 当本地钱包键；EmailBindingVC 的状态只看 `credentialStatus.anchorId`，它本身没有顶层 `anchor_id`。

> **EmailBindingVC 与 IssuedVc 的关键差异**：EmailBindingVC 没有顶层 `anchor_id`，只有 `credentialStatus.anchorId` 指向**事实锚**；IssuedVc 是“凭证锚”，VC 顶层 `anchor_id` 指向它。前者由 Gateway 用 did-sdk 的 host-profile 签发能力 + chain-sdk 提供的 issuer signer 完成；后者通常由 chain-sdk 的 `issue_sd_credential` 编排签发。

### 1.4 信任根和“新鲜证据”

当前系统的信任根分为几层：

| 信任根 | 位置 | 谁固定它 | 作用 |
|---|---|---|---|
| 链主 G8 证明公钥（did:key） | chain-owner 服务配置；Gateway/客户端配置的 `attestation_trust_root` / 宿主信任配置 | Gateway、chain-sdk、AIMail host、部署配置 | 验证 anchor/participant/service 证明；没有它，所有 attested 读取 fail closed |
| 链主 root 参与者 | chain-owner 服务配置（`root_controller` + active ChainOwner 记录） | 链主部署配置与 genesis/state | 执行 root 治理：参与者、类型、域、服务 authority、快照/恢复等 |
| 链主 G8 签名密钥 | chain-owner 服务 `[attestation]` | 链主服务运维 | 签 AnchorAttestation/ParticipantAttestation/ServiceAttestation；不属于 chain-owner-sdk |
| 服务 issuer/participant 密钥 | Gateway 的 chain-sdk KeyVault | Gateway 运维 | 写请求签名、锚创建、participant assertion、VC issuer proof |
| 服务 ServiceDID | Gateway 本地 KeyVault/state | Gateway 运维 | 派生运行时 key；不是对外的 issuer 身份 |
| 客户端/地址密钥 | AIMail 的本地 KeyVault | AIMail 用户/宿主 | 客户端成员证明、地址绑定、邮件签名 |
| 快照 admin bearer token | chain-owner 服务环境变量 | 链主服务运维 | 只用于 snapshot/restore 管理面，不是参与者身份 |

使用原则：

- **信任根只能由部署/宿主配置，不能被网络响应、`/health`、VC 或证明自己选择。** chain-owner 的 `/health` 会报 `attestation_signer`，用于发现和运维对照，不是信任配置来源。
- **G8 证明带 nonce，必须由验证方生成并检查。** chain-sdk 的 `get_anchor_for_verification`、`get_participant_by_did_for_verification`、`service_identity_for_verification` 会自动生成新 nonce；手写客户端也要遵守。
- **Anchor、participant、service 的“新鲜性”机制不完全相同。** anchor attestation 由调用方生成的新 nonce 绑定新鲜性（当前 anchor verifier 不把 `attested_at` 时间窗作为 anchor 证明的必要条件）；chain-sdk 的 participant/service attestation（CS-2）还要求 `attested_at` 在 ±300s 内。实现/验收时不要只检查时间戳而复用 nonce。
- **Anchor/Participant/Service 三个证明有不同 domain prefix**，防止跨记录重放；不能把 participant 记录证明当 anchor 证明。
- **attestation 证明的是记录和签名，不替代业务授权。** chain-sdk 在验证路径上还会查 participant 活跃/角色、服务注册表和作用域。
- **AIMail 当前没有 chain-sdk。** 它对 EmailBindingVC 的验证由 VC proof、issuer 匹配、anchor 的 G8 证明、status resolver 和 host 策略组成；如果需要实时检查“该 issuer 现在是否仍 active / service 是否被撤销”，必须在宿主侧增加等价的 attested 查询或依赖 Gateway 明确撤销事实锚。

### 1.5 签名、证据、授权、策略是四个问题

一个常见的错误是“验了签名就放行”。正确的问题拆分如下：

| 要回答的问题 | 谁回答 | 需要什么 |
|---|---|---|
| 这个 DID/VC/VP 的密码学 proof 是否有效？ | did-sdk | 公钥/DID 解析、proof、challenge、expiration、SD 规则 |
| 这条 anchor 记录是否真实且新？ | did-sdk 的 anchor evidence verifier（验证宿主提供的 AttestedAnchor）+ 宿主 pin 的链主 G8 根；chain-sdk 负责取得证据 | G8 proof、nonce、精确 JSON、pin 住 trust root |
| 这条 participant/service 记录是否真实且新？ | chain-sdk v0.5.1 的 CS-2 verifier（attested participant/service）+ 宿主 pin 的链主 G8 根；AIMail 的 anchor 校验使用其自身 protocol/transport 层的验证实现，密码学原语与 did-sdk 共享 | participant/service attestation、±300s `attested_at`、精确 JSON、pin 住 trust root |
| 该 issuer 在链上/链主注册表中是否是活跃且被授权的角色？ | chain-owner service + chain-sdk `*_for_verification` | participant record、chain role、域名、服务注册表 |
| issuer 现在是否被撤销、过期、服务是否被撤销？ | host resolver / chain-sdk credentialStatus / anchor 生命周期检查 | 当前 anchor/status 证据或 host 策略 |
| 这个凭证是否满足本次业务语义？ | 应用/宿主 | service_id、subject、email、domain、VC type、issuer 白名单、用户/策略 |

did-sdk 的 `verify_vc` **不会**自动查 issuer 注册表，也不会自动查 `credentialStatus`；`verify_attested_vc_anchor` 也**不**验证 VC proof 或 issuer 授权。把这些检查拼在一起是 chain-sdk 和宿主服务的责任，而不是某个单一 API 的“完成后即安全”。

### 1.6 当前“链”的真实边界

在这个版本里：

- chain-sdk 和 chain-owner-sdk 只有 **Mock** 与 **Centralized** 后端；没有真实 Substrate/Chain 后端，也没有多实例 HA。
- chain-owner 服务是单实例 SQLite，负责状态、审计、事件、快照和 G8 签名；它不是去中心化共识链。
- 所谓可信环境，建立在**对 chain-owner 服务和其 root/G8 密钥的信任**、以及对各服务密钥和宿主本地存储信任边界之上。它不是“无信任假设”的系统。
- 因此运维质量（密钥保护、备份、审计、信任根固定、单实例限制）与密码学同样重要；链主服务一旦被攻破，注册表与证明根都会受影响。

---

## 2. 三个 SDK 的分工协同

### 2.1 依赖方向与“同一份 did-sdk”

```text
centralized-chain-service
   └── chain-owner-sdk（治理规则 + 依赖）
         └── chain-sdk（服务侧链能力 + did-ds re-export）
               └── did-sdk（client/base，含 keyvault-core 模块）

Gateway
   └── chain-sdk
         └── did-sdk（经 re-export 使用）

AIMail
   └── did-sdk（直接依赖）

链主运维 / mini_cli
   └── chain-owner-sdk
         └── chain-sdk
               └── did-sdk
```

规则：

- **chain-owner-sdk 只依赖 chain-sdk，经 chain-sdk 的 re-export 使用 did-sdk/keyvault-core；不单独声明第二份 did-sdk。**
- **Gateway 不直接依赖 did-sdk**（或至少不要把另一个版本的 did-sdk 引入依赖图）；通过 `chain_sdk::did_sdk`/`chain_sdk::keyvault_core` 使用。
- **AIMail 是客户端，直接依赖 did-sdk。** 它不依赖 chain-sdk，也不依赖 chain-owner-sdk。
- 同一依赖图里只应有一个 did-sdk/keyvault-core 版本。否则 DID/VC/anchor 类型可能不统一，proof 与 key 命名空间校验也可能在不同版本间漂移。

### 2.2 did-sdk：客户端/持有者的本地信任引擎

**它拥有：**

- `did:key` / `did:peer` 的生成、本地解析、签名和验证；
- KeyVault 边界（`FileKeystore` / `MemoryKeystore` / host-injected `KeyVault`）；
- VC 钱包、内容哈希存储、`CredentialStore` 端口、选择性披露、VC/VP proof 验证；
- host-profile W3C VC 签发扩展：`CredentialIssuer`、`CredentialAnchorProvider`、`issue_service_vc`；
- 统一的显式 `RequestHandler` 确认机制；
- anchor 证据校验：`verify_attested_anchor`、生命周期、VC-anchor binding、`TrustAnchorStore`；
- Self Identity：`SelfIdentityManager` + 显式 state store，支持生成、激活、轮换、撤销、备份/恢复。

**它不拥有：**

- 链查询、锚获取、网络请求、registry、role、governance；
- 内置 `did:web` 解析（需要宿主注入 `DidResolver`）；
- issuer 权限判定、credentialStatus 查询、业务 token 政策；
- 第二套 chain/client 身份栈或 Host 证书格式。

**接口归属提示：** did-sdk v0.6 的 anchor evidence 层验证的是 `AttestedAnchor`；participant/service attestation 的验证由 chain-sdk v0.5.1 的 CS-2 路径提供。AIMail 当前的 EmailBinding anchor 证据校验由其 protocol/transport 层实现（密码学原语共享 did-sdk），不要到 did-sdk 里找 participant/service verifier。

**正确使用：**

1. 任何签名、VP 出示或 VC 签发都必须安装**显式的、符合业务的** `RequestHandler`；生产不要用 `AutoConfirmHandler`（测试/开发验证除外）。
2. 把 `SelfIdentityStateStore`、`CredentialStore`、`KeyVault`、`DidResolver` 当作 host 扩展点；生产要持久化、备份、注入受控实现。
3. `verify_vc`/`verify_vp` 只做密码学与格式验证；`credentialStatus` 由宿主 resolver 或调用方显式检查。
4. anchor 证据由宿主取得并按选定的 source/root 验证；`TrustAnchorStore` 的生产 root 由部署配置注入，不能用网络响应选择。
5. VC 的存储身份是内容哈希，不是 anchor id；不要用 anchor id 做钱包主键。
6. 没有已记录的 state 时不要静默导入旧 KeyVault key；需要显式 `adopt`/import 流程。
7. Rust-only 扩展面要与绑定面区分：Self Identity、host `KeyVault`/`DidResolver`/`CredentialStore`、`TrustAnchorStore` 和生产级确认/状态策略在 did-sdk 的 Python/Node bindings 中不是完整暴露的；这些边界应由 Rust host 实现。AIMail 的 Python/Node 产物是构建在其共享 Rust kernel 上的另一层。

**AIMail** 是 did-sdk 的典型客户端用户；**Gateway** 则通过 chain-sdk 的 re-export 使用 did-sdk 的 VC/凭证能力。

### 2.3 chain-sdk：服务侧接入层

**它拥有：**

- `ChainSdk` trait 与 Verifier/Issuer 两种本地角色；
- Centralized HTTP/WS 后端与 Mock 后端（Chain 未实现）；
- 锚读写与生命周期、subject-scoped listing、参与方/DID 查询；
- **attested** anchor/participant/service 读取以及 `*_for_verification` 路径；
- `chain-account/` 与 `participant-did/`/`issuer-did/` 两类服务端密钥的 namespace 校验；
- participant assertion / issuer signer；
- 服务侧 VC/SD 签发编排（`issue_sd_credential`），把 VC 机制委托给 did-sdk；
- `LocalServiceIdentity` / `ServiceIdentityManager` 等服务身份辅助；
- 由 chain-owner 服务提供的服务注册表读取/验证；
- `attestation_trust_root`、`preflight`、能力开关与 fail-closed 校验。

**它不拥有：**

- 链主治理写操作：参与者注册/停用、锚类型注册、operator 轮换、域名更新、强制 controller 轮换、服务注册表管理（属于 chain-owner-sdk）；chain-sdk 只有**自己的** `update_controller_did` 自助路径（需 new-controller proof，且只能改自己的 participant_id）；
- 链主 root、平台授权和 G8 证明签名密钥；
- VC 钱包/存储（属于 did-sdk）；
- “治理后门”：没有 root 权限的概念；
- 真实链节点/Chain 后端。

**正确使用：**

1. Gateway 这类要写锚/签 issuer 断言的服务用 `SdkRole::Issuer`，并只加载所需的两类 key；只读验证服务用 `Verifier`，不加载 KeyVault。
2. 服务侧需要授权/验收的读取，必须走 `get_anchor_for_verification`、`get_participant_by_did_for_verification`、`service_identity_for_verification` 等证明路径；`get_anchor`/list/discovery 读取只能用于 UI/管理。
3. 启动时调用 `preflight()`，并把 `attestation_trust_root` 固定为链主 G8 的 did:key；非 loopback 的 Centralized endpoint 用 HTTPS。
4. 不要把 chain-owner-sdk 的根治理职责带进普通服务：chain-sdk 只有自己的 `update_controller_did` 自助路径；参与者注册/停用、类型、域名、operator 轮换、强制 controller、服务注册表由链主/平台 authority 用 chain-owner-sdk。
5. 只有发布 `IssuedVc` 锚的 SD/服务 VC 才走 `issue_sd_credential` 的高层编排；EmailBindingVC 这类以事实锚为状态引用、无顶层 `anchor_id` 的 host-profile VC，应使用 did-sdk 的 `issue_service_vc` + chain-sdk 的 signer/anchor 结果，不要把两者混用。
6. 不要在 Centralized 重试未满足幂等语义时盲目重试；chain-sdk 的 SD 签发会自带 idempotency key，但服务是否支持幂等创建是前提。
7. 不要绕过 chain-sdk 手写 Centralized 写请求。链主服务的写请求使用 v2 签名（method/path/query/op/timestamp/nonce/canonical body）；手写实现容易漏掉 canonical JSON、重放保护或 op 字段。当前版本不保留旧 request-signature 兼容格式。

### 2.4 chain-owner-sdk：链主治理层

**它拥有：**

- 链主治理 API（`ChainOwnerSdk`）：
  - `register_participant`、`deactivate_participant`；
  - `update_authorized_domains`；
  - `register_anchor_type`；
  - `update_operator`、`force_update_controller_did`（带相应 proof）；
  - `submit_delegated_anchor`；
  - `next_participant_id`、`prepare_registration`、`sign_owner_assertion`；
- 服务注册表治理 `ServiceRegistryAdmin`：平台 authority、service、ServiceDID/IssuerDID binding 的注册/撤销；绑定历史由 chain-owner 服务维护和查询，不属于 SDK 的持久化能力；
- `OwnerKeys`（chain-account + participant-did/issuer-did）和治理 proof 校验；
- `GovernanceRules` / `AuthorizedEmbedded` / `GovernanceState` 可嵌入规则引擎；
- did-sdk 的 `DelegationAuthorization`、chain-sdk 的 `SelfIdentityBinding` 等类型的使用。

**它不拥有：**

- HTTP 路由、请求签名认证、持久化、事务、审计、事件、快照、进程生命周期；
- VC 钱包/存储（did-sdk）；
- G8 证明签名/信任根（属于 chain-owner 服务）；
- Chain 后端；
- 面向普通服务的“操作接口”。

**两种形态：**

| 形态 | 用途 | 生产状态 |
|---|---|---|
| `ChainOwnerSdk` standalone | 链主 root/平台运维 CLI/管理程序，调用 Centralized chain-owner 或 Mock | `Mock` 仅测试；生产用 Centralized |
| `GovernanceRules` + `AuthorizedEmbedded` | 嵌入到链主服务或其他 host，宿主提供 auth、state、audit、持久化 | 链接规则引擎；生产 host 必须自行实现 durable `consume_proof`、认证、事务、审计、持久化和 did:web resolver；当前 `centralized-chain-service` 是仓库内唯一开箱的生产服务形态 |

**正确使用：**

- 它只给**链主 root 控制和经授权的平台 authority**使用；Gateway/AIMail 不应引入。
- 生产环境优先 `Centralized` 服务，Mock 的 service registry 是进程内、不可持久化、无生产 authority 检查的。
- Embedded 规则引擎必须由 host 注入已认证的 actor、持久化/事务、`consume_proof` 和 did:web resolver；缺一不可。
- 治理 proof 有 ±300 秒时间窗，服务会持久化消费以拒绝重放；注意当前注册 signing input 尚未覆盖 timestamp（D7 C，属于已知限制）。
- 平台 authority 的 `PlatformAuthorityDelegation-v1` 没有内置过期时间；当前 centralized service 只有 `approve_platform_authority`（写入 active=true），**没有公开的 deactivate/inactive 写入路由**。停用其 operator participant 也不等于清除已批准的 authority record。不要把“active 状态”当作已有产品化撤销能力；生产审批应最小化、定期复审，并为撤销准备服务升级/受控 DB 运维或新的治理接口。另请使用 chain-sdk 的 attested `service_identity_for_verification` 做授权/活跃性检查，`ServiceRegistryAdmin::service_identity()` 是 discovery 读取，不能作为安全验收输入。

### 2.5 chain-owner 服务：权威与证明源

chain-owner 服务不是 chain-owner-sdk，也不是 chain-sdk 的实例；它是**独立的 HTTP/WS 进程**：

- 拥有参与者/锚记录/服务注册表/审计/快照；
- 在进程内应用 `chain-owner-sdk` 的治理与 proof 规则，不通过 HTTP 回环调用自身；
- 负责 HTTP 请求认证、root/platform 权限、持久化、事件、快照/恢复和进程模式；
- 拥有独立的 G8 证明签名密钥（`attestation/` 或 seed/env），并签发 anchor/participant/service attestation；
- 不保存 VC 本体；不签发 W3C VC；不代替 Gateway 做事实语义；
- 有单实例 SQLite 限制、无 HA、无事件回放；公开读取端点需要部署侧网络保护。

**关键权限区别：**

- root = active `ChainOwner` 且 operator 等于 `[service].root_controller`；
- platform authority = root 批准、按 `service_kind`/`scope_id` 限定的 operator；
- participant = 由 root 注册的 chain role；
- admin token = 仅 snapshot/restore 管理面 token，不是参与者，也不是 G8 key。

### 2.6 能力路由表

| 需求 | 应使用 | 不要使用/不要混用 |
|---|---|---|
| 生成/保管客户端 DID、签名、VC/VP/SD、自签发凭证 | did-sdk | chain-owner-sdk（无此能力）；不要直接使用 keyvault-core 绕过 did-sdk 语义 |
| 读取 anchor/participant/service 并执行安全验证 | chain-sdk 的 attested `*_for_verification` 方法 | `get_anchor`/`get_participant` 等发现读取；Mock 生产等价 |
| 为服务创建/撤销/续期锚 | chain-sdk（或 chain-owner root 的治理路径按权限） | chain-owner-sdk 的治理操作放到普通 Gateway |
| 签发和验证 EmailBindingVC | did-sdk `issue_service_vc` + chain-sdk signer/事实锚；验证用 did-sdk + host resolver | 用 chain-sdk `issue_sd_credential` 为事实锚再创建一个 IssuedVc |
| 签发带 `IssuedVc` 锚的 SD/服务 VC | chain-sdk `issue_sd_credential`（内部委托 did-sdk） | 直接手写 VC proof 或把 IssuedVc 锚当事实锚 |
| 注册参与者/锚类型/服务、发布平台 authority、轮换 operator、强制 controller 轮换、委托锚定 | chain-owner-sdk，经链主 root/平台 authority | Gateway/AIMail；不要让服务自注册 |
| 服务更新自己的 controller DID（self） | chain-sdk `update_controller_did`（new-controller proof） | 改用其他 participant 的 root 路径；Gateway 不能替别人改 |
| 查找 VC 状态/撤销 | 宿主 resolver、chain-sdk `check_credential_status`、anchor 生命周期 | 只凭 `credentialStatus` 字段或 VC proof 就认为有效 |
| Snapshot/restore、审计、配置、进程 | chain-owner 服务运维/管理面 | 不应该由 SDK 库来“顺手执行” |

### 2.7 测试、同进程与生产拓扑

- 测试时可以把 chain-owner 和 Gateway 启动在同一个 Rust 进程里（例如 Gateway 集成测试中 chain-owner 用真实 HTTP listener，Gateway 用内存 router/oneshot 调用）。**这只是部署夹具，不是合并服务，也不改变信任边界。**
- `chain-owner-sdk` 被 chain-owner 服务内嵌是设计内的（治理规则在服务进程内执行）；这不等于把 chain-owner 合并进 Gateway。
- Mock 后端、内存 KeyVault、测试用固定根只能用于开发/测试/协议验证；生产链主服务应使用 `centralized-chain-service`（其进程内加载 chain-owner-sdk 规则是生产设计，不是 Mock/Embedded 测试模式）。若自建生产 host 嵌入 `GovernanceRules`/`AuthorizedEmbedded`，必须自行承担认证、durable `consume_proof`、事务、持久化、审计和 did:web resolver 的全部责任；当前仓库唯一开箱的生产服务是 centralized-chain-service。
- 同进程运行不会让不同服务共享 root/key；生产必须按进程/权限隔离。

---

## 3. 三个独立服务如何组合

### 3.0 三个独立服务的角色

| 服务 | 部署/进程角色 | 信任角色 | 直接使用的 SDK | 不持有/不做 |
|---|---|---|---|---|
| chain-owner | 独立 HTTP/WS 服务，单实例 SQLite | 权威注册表、锚状态源、G8 证明签名者 | 内嵌 chain-owner-sdk 规则；使用 chain-sdk 兼容线协议/类型 | VC 本体、Gateway/AIMail 私钥；不用 HTTP 回环调用自己的治理 API |
| Gateway | 独立服务进程 | 受链主治理的服务参与者、事实锚操作者、EmailBindingVC issuer | chain-sdk（含其 re-export 的 did-sdk） | 链主 root/G8 证明 key、服务注册表治理权 |
| AIMail | 独立产品/宿主进程（本地 SDK + 客户端） | DID/VC 持有者、邮件与地址绑定客户端 | did-sdk | chain-owner 参与者身份、chain-owner-sdk/chain-sdk、链主 root/G8 key |

三个服务可以因测试/部署方便运行在同一台机器甚至同一个测试进程中，但这不改变它们的
角色和密钥边界。生产上 chain-owner、Gateway、AIMail 各自维护自己的进程、配置和密钥。
Gateway 的 chain-sdk 会通过 HTTP/WS 访问 chain-owner；AIMail 信任 chain-owner 的 G8 root，
但不因此自动获得 chain-owner 的治理或查询权限。

### 3.1 chain-owner

**它是“谁有权、什么被承诺、谁签了证明”的权威源。**

- 维护参与者记录：`participant_id`、controller DID、operator、chain role、authorized domains；
- 维护锚类型和锚记录：事实锚（EmailBinding/KeyEncryption/DomainControl）/凭证锚（IssuedVc）等；
- 维护服务注册表：service_id、service_kind、ServiceDID/IssuerDID binding、authority、历史；
- 用 G8 signer 对 anchor/participant/service 记录签名；
- 用 root operator 和 chain-owner-sdk 规则做治理，用 chain-sdk 兼容线协议对外服务；
- 记录审计哈希链、支持签名快照/恢复和快照 floor；
- 不存 VC body，不持有 GateWay/用户私钥。

**部署视角：** 它是可信环境的中心依赖。它的可用性、root/G8 密钥、SQLite 状态、备份和网络边界决定整个系统的信任上限。

### 3.2 Gateway

**它是“受链主治理的服务参与者、事实锚操作者和 EmailBindingVC 发行者”。**

- 运行 chain-sdk `Issuer`，与 chain-owner 通信；使用 `chain-account` operator 和 controller/participant/issuer key；
- gateway 的 `ServiceDID` 是其运行时根，用于 DB/seal/code/admin/system key；它与 issuer DID 分开；
- 在自身 service_id/授权域内创建 EmailBinding/KeyEncryption/DomainControl 事实锚；
- 用 did-sdk host-profile 签发 EmailBindingVC，issuer proof 由 chain-sdk participant assertion signer 提供；
- 把 VC 内联交付给 AIMail；自身不保存 VC body；
- 提供公开 anchor 查询/attested anchor 端点供客户端验证状态；
- 没有链主 root、平台授权或 G8 签名密钥；不能注册自己/改变 governance。

**部署视角：** Gateway 不是信任根。它的声明必须由链主服务接受并签出证明。即使 Gateway 被攻破，客户端只要固定链主 G8 根并校验 issuer/anchor 关系，就能拒绝伪造的“有效”证明；但 Gateway 仍可能造成可用性、地址绑定和 VC 签发层面的损害，需要独立保护。

### 3.3 AIMail

**它在部署上是独立产品/宿主进程；在信任模型里是“本地身份与凭证持有者、AIMail 地址/客户端证明者和邮件发送端”，不是 chain-owner 参与者。**

- 直接使用 did-sdk：
  - 本地 KeyVault、client/address DIDs、Self Identity 状态；
  - VC 钱包/内容哈希存储（EmailBindingVC 等）；
  - VC proof/expiration/disclosure 验证；
  - host 提供的 anchor 证据校验与 trust root；
  - 显式确认 handler/策略；
- 不使用 chain-sdk 和 chain-owner-sdk，不持 root/G8/平台密钥；
- 通过 HTTP 与 Gateway 交互：绑定/激活、成员证明、VC 交付、查询状态；
- 以 `vc=chain:<anchor_id>` 作为邮件中的事实锚引用，而不是把 VC 本体放进邮件头；
- 当前对 EmailBindingVC 的 R2：
  - VC issuer 验证 + 本地凭证存储；
  - 通过 Gateway 的 attested anchor 端点取链主证明，固定链主 G8 根校验；
  - `credentialStatus.anchorId`、anchor issuer、anchor payload hash、撤销/过期等；
  - 本地有匹配 VC 时，只允许 `Valid`；`Expired/Revoked/Invalid/Unknown` 阻止签名，缺 resolver 时 `Unknown` 同样 fail-closed；
  - 没有匹配 VC 时走 `Missing` 路径；当前 `AimailDid::sign` 接受 `Missing | Valid`。如果产品要求“必须持有效 EmailBindingVC 才能签名”，必须由 host/产品策略额外拒绝 `Missing`；当前 R2 默认不是强制 VC 模式。

**AIMail 的安全重点（当前实现边界）：**

- **实际使用的 G8 root 必须确认。** AIMail transport 的根解析顺序是显式值 > `AIMAIL_ATTESTATION_TRUST_ROOT` > 编译期 production 常量 > development fixture（`PRODUCTION_ATTESTATION_TRUST_ROOT` 为空时回退到公开开发根）。当前 AIMail main 源码中 production 常量为空，因此生产必须由 release 构建注入或每个 host 设置环境覆盖，并核对实际验证根；开发 fixture 是公开测试 key，绝不能作为生产信任根。
- **当前 R2 没有独立可配置的 issuer allowlist。** 它检查 VC issuer == anchor issuer，并通过固定的 G8 root 验证 anchor proof；如果产品只接受特定 Gateway/issuer DID、特定 service_id 或特定 service kind，需在 host/产品层追加策略。
- **did:web issuer 需要宿主 DID resolver**；当前 AIMail 版本没有，使用 did:key issuer。

### 3.4 三个循环

```text
① 治理循环（root / 平台 authority）
   root ── chain-owner-sdk ──▶ chain-owner
   └── 注册参与者/类型/服务/issuer，轮换 operator、强制 controller，撤销服务

② 证据/锚循环（服务参与者）
   Gateway ── chain-sdk ──▶ chain-owner
   chain-owner ── G8 attestation ──▶ Gateway / AIMail-host（校验）

③ 凭证/持有循环（issuer ↔ holder）
   Gateway ── did-sdk host-profile/chain-sdk signer ──▶ EmailBindingVC（内联）
   AIMail ── did-sdk verify/store ──▶ 本地钱包
   AIMail ── host status resolver ──▶ Gateway attested anchor ──▶ chain-owner proof
```

这三条循环的权限、密钥和数据流分开，是“可信服务环境”能分层审计的原因。

### 3.5 权限/密钥矩阵

| 主体 | 链账户/operator | participant/issuer key | ServiceDID | G8 signer | 客户端/地址 key | G8 证明 | 治理权限 |
|---|---|---|---|---|---|---|---|
| chain-owner root | 有 | 有（chain-owner-sdk OwnerKeys） | （服务自身可按部署配置） | **有**（服务持有） | 无 | 签出 | root 全部 |
| platform authority | 有 | 由其配置 | 视部署 | 无 | 无 | 不签 | 特定 kind/scope 服务注册 |
| Gateway | 有 | 有（issuer） | 有 | 无 | 无 | 校验 | 无 |
| AIMail | 无 | 无（不使用 chain account） | 无 | 无 | 有 | 校验 | 无 |
| 普通 Gateway 管理员 | 无 | 仅运维其本地密钥 | 维护 | 无 | 无 | 不签 | 无 governance |

---

## 4. 场景举例

### 4.1 场景一：链主开局与 Gateway 注册

**目标：** 让一个 Gateway 成为 chain-owner 中可验证的 Issuer，并能创建 scoped 锚。

步骤：

1. **链主服务开局**
   - 配置 `[service].profile = "production"`（或明确开发环境）、`root_controller`；
   - 配置独立 G8 signer（显式 key/seed；生产禁止自动生成/默认 dev root）；
   - genesis/state 中至少有一个 active `ChainOwner`，其 operator 等于 root_controller；
   - 启动后检查 `/health` 的 `attestation_signer`、`state_hash`、`audit_head`，但不要把这些发现值当作验证根来源。
2. **准备链主治理密钥**
   - chain-owner-sdk 的 `OwnerKeys`：chain-account key（sr25519）和 participant-did/issuer-did key（ed25519）；
   - 这些密钥与 G8 signer 分离，root 密钥最好离线/受限持有。
3. **注册参与者**
   - 用 chain-owner-sdk `prepare_registration` 生成 signing input，拿到新 participant 的 did:key 注册 proof；
   - root 调用 `register_participant`，设置 controller DID、operator、chain role、authorized_domains；business_types 仅记录，不用于授权；
   - 为 Gateway 授权其所需 domain（或通过受控治理流程更新）。
4. **注册服务与 issuer binding**
   - 注册 AnchorType（EmailBinding、KeyEncryption、DomainControl、需要时 IssuedVc）；
   - 如使用平台 authority，先由 root 通过 `approve_platform_authority` 批准；该 authority 的 operator 必须已经是 active participant，root 提交 root 签名的 `PlatformAuthorityDelegation-v1`；
   - root 或已批准的平台 authority 注册 service（例如 `svc:base`，kind `BaseGateway`）；
   - 通过 `register_service_did` 注册 Gateway 的 ServiceDID/IssuerDID 绑定，附上 authority 签名的 `SelfIdentityBinding`；`binding_id` 必须全局唯一；
   - `SelfIdentityBinding` 的 authority 是 SS58 chain account，必须等于当前操作的 operator（root 提交时可以是 root 或该 service 的已批准 authority）；`service_id`/`subject_did`/`subject_kind`/`scope_kind`/`scope_id`/role 必须与目标请求一致；`epoch` 目前只是 advisory；issuer binding 的 DID 必须等于 Gateway 的 controller DID；
   - scoped anchor 需要 active issuer binding；只注册服务但不注册 issuer，创建 EmailBinding 锚会失败。
5. **Gateway 本地引导**
   - 在 Gateway 本地生成自己的 chain-account key、participant/issuer ed25519 key 和 ServiceDID（service-did namespace）；ServiceDID 作为运行时根，issuer key 用于锚/VC；
   - 配置 Gateway host 的 `[chain_anchor]`（service_id 等）及 chain-sdk：`centralized`、`issuer`、participant_id、controller_did、operator/participant key IDs、endpoint、attestation_trust_root；chain-sdk 配置本身没有 `service_id`，`service_id` 由 host 写入 anchor 选项；
   - 启动时 `preflight()` 校验 keys、namespace、trust root；不要在 Gateway 上放 root/G8 key；
   - 使用 chain-sdk 的 attested `service_identity_for_verification` 确认 Gateway 的 service binding 为 active 后再开始发证；不要用 chain-owner-sdk 的 discovery `service_identity()` 做授权判断。

**不要把这一步交给 Gateway 自己：** 注册参与者、注册服务、注册 issuer binding 是链主治理动作；Gateway 只能作为被注册对象和使用方。

### 4.2 场景二：AIMail 地址绑定与 EmailBindingVC

**目标：** AIMail 为某个地址建立 mail-signing DID，Gateway 创建 EmailBinding 事实锚并签发 EmailBindingVC。

关键步骤：

```text
AIMail (did-sdk)                      Gateway (chain-sdk + did-sdk)             chain-owner
   │ 生成 pending 地址/客户端 key；产生 bind proof       │                         │
   │ ── 激活/绑定请求（含客户端成员证明） ──────────────▶ │ 校验成员证明、DID proof  │
   │                                                     │ 创建 EmailBinding 事实锚 ─▶ │
   │                                                     │ ◀──── anchor_id ───────── │
   │                                                     │ 用 did-sdk host-profile 签发 VC
   │                                                     │ （anchor provider = None，issuer proof 用 participant signer）
   │ ◀──── email_binding_vc（内联）+ anchor_id ────────── │                         │
   │ 验证 VC；写入本地 credential store（内容哈希键）    │                         │
   │ 安装 host status resolver；启用 R2                   │                         │
```

要强调的实现事实：

- **事实锚**由 Gateway 通过 chain-sdk 创建；chain-owner 只存 anchor id、subject、issuer、payload hash、service_id、生命周期等；
- **EmailBindingVC** 的 issuer 是 Gateway 的 controller/participant DID；issuer proof 由 chain-sdk 的 participant assertion signer 提供；`credentialStatus.anchorId` 指向刚创建的事实锚；
- EmailBindingVC 没有顶层 `anchor_id`，不会触发第二个 IssuedVc 凭证锚；
- AIMail 收到 VC 后做结构/绑定检查（subject DID、email、issuer、anchorId 等），通过 did-sdk `store_vc` 保存为 `<vc_hash>.json`；VC body 不发回 chain-owner；
- AIMail 的 R2 需要 host `CredentialStatusResolver`。当前实现中，**只要存在匹配的 EmailBindingVC**，缺少 resolver 或 anchor 状态 Unknown 时是 fail-closed，不能把“有文件”当作“可签名”；同时当前 `Missing`（没有匹配 VC）仍被允许签名，是否收紧为强制 VC 由 host/产品策略决定；
- 当前 AIMail 的 issuer 验证要求 did:key；如果 Gateway controller 是 did:web，AIMail 需要 host DID resolver 才能验证，当前版本没有。

**为什么这条链可信：**

1. chain-owner 在创建事实锚时检查 signer 的 participant 角色、domain 和 service issuer binding；
2. chain-owner 对记录签 G8 attestation，AIMail 用**生产确认过的**固定 G8 root 验证（见 §3.3 的当前实现注意事项）；
3. VC proof 证明 issuer 签过这个 subject/status；VC 的 issuer 必须等于事实锚的 issuer；
4. AIMail 检查 `credentialStatus.anchorId` 等于实际事实锚，status resolver 再检查撤销/有效期；
5. 上述 VC/anchor 校验失败时 fail-closed；没有匹配 VC 的地址仍按 `Missing` 策略处理（除非 host/产品另行收紧）。

### 4.3 场景三：邮件发送与接收方查 anchor

邮件发送时：

- 若地址已有匹配 EmailBindingVC，签名需通过 G8/状态检查；没有匹配 VC 的地址当前走 `Missing` 策略；AIMail 用 mail-signing key 签邮件（did-sdk）；
- 邮件头中的 `vc=chain:<anchor_id>` 是**事实锚引用**，不是 VC 本体；
- Gateway/接收方查对应 EmailBinding 锚（更好的做法是经 attested 读取并用 pin 根验证）；接受结论取决于 anchor 状态、issuer/domain/service 策略和邮件协议校验；
- 接收方不需要（也不应该）从邮件头解析一个 VC 并把它当作权威凭证。VC 是持有者本地凭证；事实由 anchor 表达。

这条边界的意义：邮件系统传递的是“去哪个事实锚验证”的引用，不是把 VC 全量塞进邮件。VC 的存储和出示遵循 did-sdk 的凭证/隐私规则。

### 4.4 场景四：带 IssuedVc 锚的服务 VC / SD VC

如果服务需要签发一张具有**凭证锚**的 W3C VC：

1. 确保 IssuedVc anchor type 已注册；
2. Gateway 配 chain-sdk Issuer（有 vc_wallet/issuer_signing 能力）；
3. 调 chain-sdk `issue_sd_credential`：
   - chain-sdk 映射为 did-sdk `ServiceCredentialRequest`；
   - did-sdk 构造 VC body/SD/proof 输入，并请求 anchor intent；
   - 在创建任何锚前，did-sdk 调用 host `RequestHandler::on_vc_issue`（chain-sdk 包 30s 超时），handler 可看到 anchor intent 和 payload hash；
   - 批准后才由 anchor provider 创建 IssuedVc 锚，anchor id 写入 VC 顶层 `anchor_id`；
   - did-sdk 用 issuer signer 签名；chain-sdk 返回 credential/disclosures/anchor id；
   - 失败/拒绝/签名失败时 chain-sdk 按策略撤销已创建锚；
4. 持有者用 did-sdk 保存 VC；验证方用 chain-sdk `verify_sd_presentation` 或自己的验证路径；
5. 验证方需检查：VC/VC 链 proof、IssuedVc 锚证明、issuer participant active/role、issuer==anchor.issuer、payload hash 与生命周期、credentialStatus、VP disclosure 规则；chain-sdk 会使用 attested reads 并在缺失 trust root 时 fail closed。

**与 EmailBindingVC 的区别：**

| 项目 | EmailBindingVC | 带 IssuedVc 锚的服务/SD VC |
|---|---|---|
| 顶层 `anchor_id` | 无 | 指向 IssuedVc 凭证锚 |
| 状态引用 | `credentialStatus.anchorId` 指向 EmailBinding 事实锚 | 顶层凭证锚 + 可选 `credentialStatus` |
| 签发编排 | did-sdk host-profile + chain-sdk signer/事实锚 | chain-sdk `issue_sd_credential` → did-sdk |
| chain-owner 保存 | 事实锚（preimage hash） | IssuedVc 锚（VC hash） |
| 典型消费者 | AIMail R2 / 地址绑定 | 通用服务 VC、SD VP 场景 |

不要为了签发 EmailBindingVC 调用 chain-sdk `issue_sd_credential`，因为它会自动创建 IssuedVc 凭证锚并可能要求 SD 披露；也不要为已有的 EmailBinding 事实锚再创建一个“凭证锚”来重复表示同一事实。

### 4.5 场景五：链主治理与撤销

典型治理动作和边界：

| 动作 | 执行者 | 需要的证明/输入 | 服务侧效果 | 对既有 VC/anchor 的影响 |
|---|---|---|---|---|
| 注册参与者 | root | participant registration proof（new did:key） | 新 participant 成为 active record | 不自动改变既有锚 |
| 停用参与者 | root | root 权限 | 新写请求/服务授权会失败 | **既有 anchor/VC 不自动失效**，应配合撤销锚/短生命周期 |
| 更新授权域 | root | root 权限 | 新 scoped anchor 受新域限制 | 既有锚仍在 |
| 轮换 operator | root-only（服务配置里 root operator 的轮换会被拒绝，改 root 需 out-of-band 配置/身份变更） | new operator signature | 旧 operator 失效 | 服务配置需更新 |
| 轮换 controller DID | self（chain-sdk `update_controller_did`，只能改自己）或 root（chain-owner-sdk `force_update_controller_did`） | new-controller proof | controller 绑定变化 | 必须同步更新 service issuer binding（旧 binding 被替换/记录）；旧 issuer 的锚/VC 需要单独处理 |
| 批准/撤销平台 authority | root | root 签名的 PlatformAuthorityDelegation-v1 | 记录 active=true；当前没有公开的 deactivate/inactive 路由，operator 停用也不清除该记录 | 已发锚不自动变化；新服务/服务 DID 注册仍受 authority 记录和 operator 活跃性影响 |
| 注册/撤销服务或 issuer binding | root/平台 authority | authority signature、SelfIdentityBinding、binding_id | 新 scoped anchor/服务授权受阻 | 既有事实锚仍在；可通过撤销锚传播 |
| 委托锚定 | root | did-sdk `DelegationAuthorization` | 代为提交 IssuedVc 锚，记录 delegated_by | 仅影响该锚 |
| 撤销锚 | Issuer/ChainOwner（submitter 或 ChainOwner） | revoke 请求 | 状态/证明读取显示 revoked | AIMail resolver 返回 Revoked → R2 拒绝 |
| 快照/恢复 | admin bearer token | 签名快照/manifest | 状态回到快照，受 floor 限制 | 不替代密钥轮换；需评估撤销与审计影响 |

**非常重要的运维结论：**

> 链主注册表中的停用/撤销与“已签发 VC 即时失效”不是同一件事。既有 VC 的失效需要有明确传播路径：撤销对应事实/凭证锚、依赖 status resolver、缩短 VC 有效期、重新签发、或在 host/verifier 增加 participant/service 当前状态检查。不能假设“链主已停用 participant”会自动让 AIMail 拒绝所有旧 VC。

### 4.6 场景六：故障与信任链断裂

典型断点：

- **G8 信任根不匹配**：Gateway/AIMail 固定旧 root，但链主换了 signer → 所有 attested 读取/状态检查 fail closed。
- **Gateway issuer 未注册/服务绑定被撤销**：链主拒绝新 scoped anchor 或验证方拒绝 issuer/service → 新绑定/VC 签发失败；旧 VC 仍可能存在。
- **ServiceDID state 丢失**：Gateway 无法加载/派生运行时 key；如果 KeyVault 仍有密钥但 state 丢失，网关应当 fail closed，不生成替代身份。
- **AIMail 本地 VC 损坏/未知状态**：R2 返回 Invalid/Unknown 并拒绝签名，而不是降级到“无 VC”。
- **Gateway 端伪造 anchor/响应**：AIMail 用自己的固定链主 G8 根验证 proof；Gateway 的中继不能伪造链主签名。
- **链主服务单实例故障/恢复错误**：依赖它的所有 Gateway/Verifier 操作受影响；必须按单实例和快照 floor 运维，不假设存在 HA。

---

## 5. 运维事项

### 5.1 启动顺序与就绪检查

推荐顺序：

1. **链主服务**：生产配置、显式 G8 signer、root controller、genesis/state 校验、SQLite 单实例锁、启动自检；
2. **链主治理**：root/platform authority 完成参与者、类型、服务、issuer binding 注册；
3. **Gateway**：生成本地密钥与 ServiceDID，写配置；启动时 chain-sdk `preflight()`、修复/确认 service binding；记录 pin 的 G8 root；
4. **AIMail 客户端**：本地 key/Self Identity、客户端/地址绑定、信任根配置、resolver；
5. **监控与备份**：在开始发证前确认审计、快照、告警和轮换流程。

就绪检查要区分：

- chain-owner `/health`：版本、`attestation_signer`、`audit_head`、`state_hash`，用于运维/发现；
- Gateway：service binding active、trust root 正确、key 可按 namespace 使用、time sync、预检通过；
- AIMail：本地 VC 状态、status resolver、信任根、客户端/地址身份可用。

### 5.2 密钥、命名空间和备份

**原则：** 一个用途一个 key；不同 namespace 不混用；root/G8 与服务密钥不共存放。

| 密钥类别 | namespace/算法 | 所在主体 | 生产建议 |
|---|---|---|---|
| 链写 operator | `chain-account/` sr25519 | chain-owner/Gateway | 仅用于请求/extrinsic；不用于 DIDs 或证明 |
| participant/issuer | `participant-did/` 或 `issuer-did/` ed25519 | Gateway/链主 | 锚/VC issuer proof；保护 issuer binding |
| ServiceDID | `service-did/` ed25519 | Gateway/服务 | 运行时根；其轮换会改变派生 key；不要当 issuer |
| 客户端/地址 | `client-did/` / AIMail keystore | AIMail | 客户端/邮件身份；按地址/用途分离 |
| G8 attestation | `attestation/`（或 seed/env） | 仅 chain-owner 服务 | 与 root/participant/operator 分离；高保护；轮换需协调 pin |
| chain-owner root/owner | chain-account + participant-did | 链主 root | 离线/受限访问；不作为服务运行时密钥 |

运维建议：

- 私钥不导出，不写日志/配置；密码文件 0600，生产明确管理，不用自动生成默认值；
- KeyVault/state/DB 的备份成组保存；不要把 key 备份与 state 分开单独恢复导致错配；
- 对 FileKeystore/FileSelfIdentityStateStore/FileCredentialStore：
  - 接受单机本地文件信任边界时，必须控制目录权限、OS 用户、备份读取权限；
  - 状态文件是未认证 JSON，权限/备份是安全边界；
  - HA/KMS 需求需要宿主注入 KeyVault/state store；当前内置实现不适合多副本共享；
- 轮换任何 key 前先做可用备份，并演练恢复；
- 不要用旧 state 自动匹配新密钥；旧 ServiceDID/identity 不自动回读。

### 5.3 持久化、升级与恢复

- chain-owner：SQLite 单实例 + 启动时 state/audit 校验；快照/恢复需 G8 signer 和 admin token，带单调 floor；不要把旧快照回滚到 floor 之下，也不要假设 floor 有外部锚定。`POST /restore` 要求快照 signer 等于当前 signer，**G8 signer 轮换后旧 signer 的快照不可恢复**，需在新 signer 下重新制作快照。
- Gateway：ServiceDID/state/DB 是一组运行时状态；ServiceDID 丢失/换新会导致 DB/seal/code/admin/system 派生 key 改变，不能随意重建；备份后恢复需同组进行；state 与 key 不一致时 fail closed。
- did-sdk Self Identity：state store 与 KeyVault 必须成组；state 丢失但 key 存在时应显式 recovery/import，而不是自动替换；不自动导入旧 key。
- SDK/协议版本升级：当前 did-sdk 0.6 / chain-sdk 0.5.1 是直接升级，不保留旧 state/旧签名兼容；chain-owner 0.5.x 的依赖升级（含 `KeyNamespace::HostDid` 适配）与 CI fixture 修复不改变 anchor/state 格式；did-sdk 0.6 的 ServiceDID/IssuerDID `SelfIdentity.self_id` 为稳定 ServiceID，旧 ID=DID 本地 state 不兼容；上线前核对版本矩阵、锁定依赖、验证旧数据是否需要显式迁移或重置。
- 迁移/重置应有维护窗口和审计记录；不要通过删除 state 来“解决”打不开的问题。

### 5.4 网络与端点安全

- chain-sdk Centralized endpoint 非 loopback 必须 HTTPS；禁止不安全 HTTP/代理绕过；loopback HTTP 只用于受控本地。
- chain-owner 的 `/health`、`/metrics`、`/audit-log`、`/genesis`、`/events`、公开 anchor/DID/service 读取是公开设计；生产应放在反向代理鉴权、IP allowlist、私网或限流后。
- `/snapshot`、`/restore` 使用 admin bearer token；token 管理应与参与者密钥分离并轮换。
- 服务间调用应限制网络范围；Gateway 对外公开端点要考虑匿名读取、请求限流、防 SSRF。
- `did:web` 解析需要宿主 resolver；resolver 的 SSRF/DNS/重定向/大小限制由 host 负责；链主服务有硬化 resolver，Mock/Embedded host 需自行注入。

### 5.5 审计、监控与告警

最低监控集：

- chain-owner：
  - `/health`：version、attestation_signer、state_hash、audit_head、next_participant_id；
  - `/audit-log` 及 audit head 变化；
  - 服务注册表历史、撤销、proof replay/验证失败率；
  - snapshot floor、恢复事件、错误码；
  - 单实例锁、SQLite 健康、磁盘/备份。
- Gateway：
  - chain-sdk preflight 失败、attestation invalid、participant/service 403；
  - anchor create/revoke/renew 失败、幂等冲突；
  - VC issuance 失败、确认 handler 拒绝/超时；
  - ServiceDID/state/key 加载失败；trust root 配置版本；
  - 本地 DB/存储/队列健康。
- AIMail：
  - R2 状态分布（Missing/Valid/Expired/Revoked/Invalid/Unknown）；
  - status resolver 成功/失败/Unknown；
  - VC store 校验失败、issuer/subject/anchor mismatch；
  - 客户端成员证明失败、地址绑定失败；
  - 本地密钥/凭据备份状态。

告警应包含“**fail closed 是否发生**”，不能只盯 HTTP 500；很多安全拒绝是 401/403/4xx/业务错误。对 `AttestationInvalid`、trust root 变更、participant/service 被撤销后仍出现流量、proof replay、快照回滚等要单独告警。

### 5.6 轮换 runbook 要点

| 轮换对象 | 影响 | 推荐流程 |
|---|---|---|
| 链主 G8 signer | 所有 attestation 的验证根变化；旧快照不再可恢复 | 生成新 signer → 链主配置切换 → 协调更新 Gateway/AIMail 的 pinned root；AIMail 当前需要重建/发布或通过 `AIMAIL_ATTESTATION_TRUST_ROOT` 传入生产根，不能只改一个服务配置；支持多 root 的客户端可重叠窗口；chain-sdk 当前单 root，避免在切换窗口做验证；**轮换前/后都要确认 `POST /restore` 只接受当前 signer，旧的 signer 快照不可恢复，需要重新 snapshot**；监控 AttestationInvalid |
| 链主 root/owner 密钥 | 治理能力 | 使用 chain-owner-sdk 的 operator 轮换、强制 controller 轮换 proof；root operator 轮换有服务端保护（禁止改 root operator 的配置路径等）；新 DID 需要新的绑定/证明 |
| participant controller DID / issuer DID | issuer 身份、scoped anchor 权限、VC issuer | self 走 chain-sdk `update_controller_did`，或 root 走 chain-owner-sdk `force_update_controller_did`（new-controller proof）→ 更新 participant/controller 配置 → 重新登记/替换 service issuer binding（新 DID 必须与 active issuer binding 一致；旧 binding 被替换并记录历史）→ 服务切换 issuer key → 新 VC 用新 issuer；旧 issuer 的锚/VC 需要撤销或迁移策略 |
| ServiceDID | 运行时派生 key（可能 DB key） | 视为重置/迁移事件，不是普通轮换；先备份、规划 DB/state、重新初始化并确保无旧 state 自动回读 |
| Gateway participant operator（chain-account） | 链写认证 | 由 chain-owner root 执行 `update_operator`（new operator signature/proof）并更新 Gateway 配置；配置中 `root_controller` 对应的 root participant 的 operator 轮换被拒绝，改 root 需要 out-of-band 配置/身份变更 |
| AIMail 地址/客户端 DID | 地址绑定/成员 | 新 key + 新绑定/激活；旧 DID/锚按绑定撤销/历史策略处理 |
| 信任根服务 endpoint/证书 | 可用性/中间人风险 | 先更新部署端证书/代理，再确保 pin 不变；禁止通过重定向/降级绕过 |

### 5.7 HA、扩展与单实例限制

- **chain-owner**：单实例 SQLite + 文件锁；没有多实例、leader election、HA、Chain 后端；不要启动多个副本接同一 DB。
- **Gateway**：文件型 KeyVault/ServiceDID state/DB 当前是单实例边界；state 文件/锁和派生 root 不能随意跨副本共享。
- **AIMail**：本地文件/钱包/self-identity 也是单机边界；备份/恢复和宿主隔离要明确。
- 需要 HA 时，必须注入受支持的 host KeyVault/state store/credential store，并设计共享一致性；不要依赖内置 File* store。
- 多副本不是“把同一目录挂给多个进程”即可解决；尤其是 SQLite 单实例锁、state CAS、文件锁和派生 key 语义。

### 5.8 依赖与版本卫生

- 锁定 did-sdk/chain-sdk/chain-owner-sdk 版本；当前为 did-sdk 0.6.0、chain-sdk 0.5.1、chain-owner/chain-owner-sdk 0.5.1；
- 检查依赖图只有一个 did-sdk/keyvault-core；使用 `cargo tree`/lockfile 校验；
- 不要手工复制/重写 VC body、SD 哈希、anchor proof、signing input 或 key namespace 校验；这些是契约实现；
- 不要长期停留在旧版本或混用旧 request signature/旧 proof 格式；当前版本不承诺旧格式兼容；
- 任何新的服务行为（尤其是签发/撤销/status 说明）应先查契约，再决定是 host 逻辑、did-sdk 机制还是 chain-sdk 编排。

### 5.9 常见反模式和事故排查

| 反模式/症状 | 为什么错 | 正确做法 |
|---|---|---|
| 拿 `/health` 的 `attestation_signer` 当信任根 | 网络响应不可信；发现不是 pin | 部署固定 G8 did:key；`/health` 仅用来核对 |
| Gateway 用 chain-owner-sdk 或保存 root key | 权限放大，服务 compromise 变成治理 compromise | Gateway 只用 chain-sdk Issuer；root 离线/独立 |
| 用 ServiceDID 当 VC issuer | controller/issuer 必须匹配；ServiceDID 是运行时根 | 独立生成 issuer/participant key，注册绑定 |
| 只调用 did-sdk `verify_vc` 就接受凭证 | 不检查 issuer 活跃、service scope、status、业务语义 | 组合 chain-sdk/attested 查询 + host status/policy |
| 用未签名的 `get_anchor` 做授权决策 | 中间层/代理可伪造结果 | 用 `get_anchor_for_verification`/attested 读取；客户端固定根自行验证 |
| 用 anchor id 当本地 VC 文件键 | 存储身份和状态引用混用 | 使用 did-sdk 内容哈希键；anchor 仅作状态引用 |
| 把 VC body 放进 chain-owner `public_payload` | chain-owner 不存 VC；扩大敏感面；契约不允许替代钱包 | chain-owner 只存锚；VC 由 issuer 交付、holder 保存 |
| 依赖 `credentialStatus` 字段但不查询 | 字段只是引用，不是状态 | 安装 resolver/chain-sdk status 检查，并处理 Unknown/Revoked |
| 生产用 AutoConfirmHandler / Mock，或把 Embedded 规则引擎当作独立生产服务 | 绕过用户确认/持久化/授权/replay 防护 | 显式 handler；生产用 Centralized chain-owner 服务；若自建 host 嵌入，必须实现事务/持久化/审计/proof 消费 |
| 多副本共享 FileKeystore/state/DB | 文件锁/CAS 不是多副本一致性 | 单实例或注入支持 HA 的 host store；做迁移设计 |
| 换 G8 signer 后不更新 pin | 所有 attestation fail closed | 协调 pin 更新；必要时多 root 过渡；演练/告警；轮换后重新 snapshot |
| AIMail 的生产 G8 root 仍是公开 development fixture | 开发 key 可被用来伪造证明；生产验证形同虚设 | release 构建注入 production root 或每个 host 设置 `AIMAIL_ATTESTATION_TRUST_ROOT`，并在就绪检查中核对 |
| 把 `Missing` 当作“已强制 VC” | 当前 R2 允许无匹配 VC 的地址签名；不等于有效凭证要求 | 若业务要求强制 EmailBindingVC，host/产品策略显式拒绝 `Missing` |
| 只改 issuer key 或 service issuer binding，不更新 participant controller | scoped anchor 要求 signer controller 与 active issuer binding 一致 | 先完成 new-controller proof 与 participant 更新，再替换 issuer binding 和配置 |
| 认为平台 authority 可随时撤销 | 当前 centralized service 没有公开 deactivate/inactive 路由 | 审批最小化、定期复审，并准备受控运维/代码升级流程 |
| participant 停用后只等旧 VC 自动失效 | 注册表变更不等于锚撤销 | 撤销锚/缩短有效期/重签/宿主检查；演练撤销传播 |

---

## 6. 设计评审清单

任何新服务、新凭证或新治理流程，评审时至少回答：

1. **信任根是什么？** 谁固定？在哪配置？如何轮换？不能被什么输入改变？发布/部署时实际加载的根（包括 AIMail 的构建常量/环境变量）是否已经核对？
2. **主体身份是什么？** chain-account、participant、controller/issuer、service_id、ServiceDID、client/address DID 分别是什么？
3. **用了哪些密钥/namespace？** 是否共用了不该共用的 key？谁持有？备份/恢复边界？
4. **哪个链主记录授权这个动作？** participant role、authorized_domains、service issuer binding 是否满足？
5. **读取是否 attested？** 是否有不安全的 unsigned discovery 被用于授权/验收？
6. **信任物是事实锚、IssuedVc 凭证锚，还是普通 VC？** 顶层 `anchor_id` 和 `credentialStatus` 语义是否正确？
7. **VC 由哪个 API 签发？** EmailBindingVC 是否误用了 `issue_sd_credential`？IssuedVc 锚是否重复/缺失？
8. **确认策略是什么？** RequestHandler 做了哪些检查？生产是否移除 AutoConfirm？
9. **状态检查在哪里？** resolver/service status/anchor lifecycle 由谁检查？Unknown/Revoked/Expired 如何处理？没有匹配 VC 时是否允许 `Missing` 签名，还是存在更强 host 策略？
10. **撤销如何传播？** 参与者停用、service 撤销、平台 authority 失效、VC 撤销、anchor 撤销、AIMail R2 的路径是否闭合？
11. **持久化和恢复如何做？** state/key/DB/VC 是否成组？是否接受单实例限制？
12. **did:web 是否必要？** 宿主 resolver 是否实现、加固、受控？否则是否用 did:key？
13. **Mock 是否只用于测试？** 若自建 host 嵌入 Embedded 规则引擎，是否实现了 auth、持久化、durable proof consumption、事务和审计？生产是否应直接使用 centralized-chain-service？
14. **可观测性是否覆盖 fail closed？** AttestationInvalid、participant/service revoked、key/state loss、R2 Unknown、泄漏/回滚是否可告警？

---

## 7. 参考与契约索引

本指南是概念/经验总结，不取代以下规范：

- 本仓：[`ChainOwnerSdk Interface Contract`](../ChainOwnerSdk-Interface-Contract.md)
- 本仓：[`Centralized Chain Service Contract`](../CentralizedChain-Service-Contract.md)
- [chain-sdk Interface Contract](https://github.com/metercai/chain-sdk/blob/v0.5.1/docs/ChainSdk-Interface-Contract.md)（v0.5.1）
- [did-sdk Interface Contract](https://github.com/metercai/did-sdk/blob/v0.6.0/docs/DidSdk-Interface-Contract.md)（v0.6.0）
- [KeyVaultCore Interface Contract](https://github.com/metercai/did-sdk/blob/v0.6.0/docs/KeyVaultCore-Interface-Contract.md)（v0.6.0）

建议的阅读顺序：

1. 先读本指南 §1、§2 建立分工；
2. 再读 chain-owner-sdk/centralized service 契约确认治理与权限；
3. 再读 chain-sdk 契约确认 attested 读取、VC/SD 编排和错误语义；
4. 最后读 did-sdk 契约确认密钥、VC/VP/SD、Self Identity 和 anchor evidence 的细节。
