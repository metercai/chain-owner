# 可信服务环境：总体可信模型与规约

> 从 `did-sdk`、`chain-sdk`、`chain-owner-sdk` 到 AIMail、Gateway 与 chain-owner 的一体化可信环境

| 项目 | 内容 |
|---|---|
| 文档性质 | 一体化可信模型与可信环境的总规约（规范，Normative） |
| 权威 | 可信目标、概念（Principal、Key、Role、Credential、Anchor、VC、Proof）、原理、信任根和跨契约语义以本文件为准；公共 API、字段、错误、线格式和接口权限细节以四份支撑契约为准 |
| 支撑契约 | did-sdk、chain-sdk、chain-owner-sdk、centralized-chain-service 四份接口契约（见 §7） |
| 适用基线 | did-sdk `v0.7.0`、chain-sdk `v0.7.0`、chain-owner / chain-owner-sdk `v0.7.0` |
| 记录日期 | 2026-12-26（2026-12-21 初版；2026-12-22 统一可信模型；2026-12-26 按 v8 基线重写 Host、信任根、ServiceID 与 HostLicense 模型） |
| 基线依据 | `2026-12-24-did-sdk-store-and-verification-foundation.md` §0.1 的 2026-12-26 v8 修订（`HostID = did:key`、统一 Host 信任根、ServiceSigner、HostLicense v2），执行证据见 `2026-12-25-did-sdk-v8-execution-status.md` |
| 读者 | 服务架构师、Gateway/AIMail 集成者、链主治理与运维人员、安全审计人员 |
| 目标 | 统一描述可信主体、密钥、角色、凭证、锚、VC、证明、信任根及其判定规则，并规定四个 SDK/服务契约之间的语义边界 |
| 不覆盖 | 实施计划、里程碑排期、验收记录和公共接口的逐字段定义；这些内容见四份支撑契约及各仓计划文档，且不得覆盖本文件的模型语义 |

**规范层级与冲突裁决（高 → 低）**：

1. **本文件**：可信目标、概念定义、主体/密钥/角色模型、凭证/锚/VC/证明语义、信任根、跨契约不变量和判定规则。
2. **四份支撑契约**：各自公共接口、字段、错误、线格式、权限和运行语义；它们必须与本文件一致。
3. **实施计划、里程碑、运行经验与验收记录**：只能解释或落实上述两层，不能引入或改写信任语义。

若支撑契约在**模型语义**上与本文件冲突，先修订支撑契约；若在**接口细节**上与其他文档冲突，以对应契约为准。后续章节中保留的 SDK 使用说明、服务边界、场景、运行经验与评审清单，是现行环境的参考说明；它们不扩大或改写本文件定义的模型。

本文中的缩写：

- **GW**：Gateway，即 `aimail-gateway` 服务；
- **链主服务**：`chain-owner` 仓库里的 `centralized-chain-service` 进程；
- **链主 SDK**：`chain-owner-sdk`；
- **持有者/客户端**：以 AIMail 为代表的本地身份、凭证持有和邮件发送端。

---

## 0. 先看全局

### 0.1 三句话结论

1. **did-sdk 是本地信任引擎**：管 HostRuntime/HostContext、KeyVault/DID、签名、VC/VP/SD、凭证钱包、HostKeyBinding/HostExecutionProof、HostKeyAgreement 与 Host 的 `host-trust-roots` 文档，并用 did-sdk `AnchorVerifier` 校验宿主取得的 anchor 证据；它不访问链，不决定 issuer 权限，不自行解析 `did:web`（需要宿主注入 resolver），也不查询 `credentialStatus`。
2. **chain-sdk 是服务侧接入层**：在 did-sdk 之上增加链主服务读写、参与方/服务身份、锚定、anchor/participant/service/Service HostBinding 的 attested 原始证据读取、`ServiceSigner` 角色门禁、服务侧 VC/SD 签发编排；它不是治理 SDK，也不是 VC 钱包。
3. **chain-owner-sdk 是链主治理层**：在 chain-sdk 之上提供参与者、锚定类型、服务注册表、平台授权、operator 轮换、强制 controller 轮换、委托锚定等根权限规则；它不监听 HTTP，不持久化状态，不持有 chain-owner anchor proof 签名密钥。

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
│  · anchor proof 签名（anchor / participant / service / HostBinding）    │
│  · 内嵌 chain-owner-sdk 治理规则；对外提供 chain-sdk 兼容的 HTTP/WS     │
└───────────────▲──────────────────────────────────────┬────────────────┘
                │ chain-sdk（Verifier / Issuer）        │ anchor proof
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
          │ did-sdk 客户端/持有者   │  以本地 Host 的 host-trust-roots 校验证据
          │ 本地密钥 + VC 钱包      │  （证明可由 gateway 中继，信任根不随之中继）
          └────────────────────────┘
```

注意最后一条线：**证明可以由 Gateway 中继，信任根必须由验证方自己的 Host 持有**。验证方 Host 读取其签名的 `host-trust-roots` 文档（did-sdk Host 根文档），用其中的 did:key 信任根验证链主服务签出的 `AnchorProof`。AIMail 不能把“Gateway 说这个 anchor 有效”直接当作证据。

### 0.3 概念速览与边界

本文件用七个核心概念描述可信环境，定义与判定规则见 §1：

- **Principal（主体）**：能够持有密钥、采取行动并被问责的稳定实体；例如 Address、Host、Service、治理 Participant。
- **Key（密钥）**：Principal 用来签名、验证或加密的工具。公钥、DID 和 SS58 是密钥表达，不是 Principal 的稳定身份。
- **Role（角色）**：Principal/Key 在某个凭证、治理或运行交互中的位置，例如 issuer、subject、holder、verifier、operator、controller、root。
- **Credential（凭证）**：关于 Principal 或声明内容的可验证证据；主要形式是 Anchor 和 VC。
- **Anchor（锚）**：公开、最小披露的 Credential；证明某个 issuer/主体对特定声明/版本作出承诺及其当前生命周期状态。
- **VC（Verifiable Credential）**：由持有者保存的丰富 Credential 视图，可包含隐私内容和选择性披露。
- **Proof（证明）**：chain-owner `AnchorProof`/record attestation、Host execution proof、VC proof、内容签名、API 请求签名等密码学证据；Proof 不是另一种 Credential。

高频边界，评审时逐条核对：

1. **root、participant、anchor proof signer 不是同一层**：root 是治理角色，participant 是治理主体，anchor proof signer 是 chain-owner 服务签发 `AnchorProof`/记录证明的 did:key 签名 key/角色。
2. **ServiceID 是稳定主体标识；服务 key 是它的 did:web verification method**：ServiceID 是稳定的 `did:web`；`service`/`issuer` role 的完整 verification method DID URL（如 `#service`、`#issuer-mail`）是 Key 表达，不再是独立 DID。role 绑定只记 method/role/scope，不记 Host；正在使用该 ServiceID 方法的 Host 由活动的 Service HostBinding 约束。
3. **Principal ≠ Key（Host 例外）**：Address、Service、Participant 的稳定 ID 与可轮换 key 必须区分。v8 的 HostID 就是 HostKey 的 Ed25519 `did:key`（HostID = HostDID）：没有独立于 key 的 Host 稳定 ID、generation 或轮换链；替换 HostKey 即产生新的 HostID，旧关系全部失效。`HostRef` 只含 `host_id` 与 `host_key_binding_hash`。
4. **Anchor 与 VC 都是 Credential，但形态不同**：Anchor 公开、最小披露、带公开生命周期；VC 由持有者保存、可丰富、可选择性披露。
5. **事实锚与凭证锚都是 Anchor Credential**：前者对应事实类声明（EmailBinding、DomainControl），后者对应 `IssuedVc`（“某张 VC 被承诺”）；两者不是 VC 本体。
6. **Anchor ≠ Proof**：chain-owner anchor proof 是对记录/Anchor 的 Proof；VC 中的 issuer proof 是 VC 的 Proof，不是另一张凭据。
7. **凭证锚不是 VC 本体**：EmailBindingVC 没有顶层 `anchor_id`，其 `credentialStatus.anchorId` 指向 EmailBinding 事实锚；带 `IssuedVc` 锚的 VC 才在顶层引用凭证锚。
8. **Registry/authority 状态与 Gateway control-plane binding 不是 Credential**：participant/service/registry 记录、Service HostBinding 是权威状态；AddressWorkspaceBinding 是 Gateway 控制面的绑定状态。
9. **未证明校验的 discovery 读取 ≠ 安全验证读取**：`GET /anchors/{id}`、`GET /participants/{id}`、`GET /services/{id}`、Service HostBinding status 等不是授权/验收证据；安全路径必须取得新 nonce 绑定的证明，并以 Host 的 anchor proof 信任根用 did-sdk `AnchorVerifier` 校验；涉及 Service 角色签名时由 `ServiceSigner` 每次校验 trust roots、state、role/scope、authority、epoch 与精确 HostRef 的 Service HostBinding。
10. **chain-owner-sdk ≠ 普通服务客户端 SDK**：它持有链主治理能力；Gateway 和 AIMail 不得引入它，Gateway 的链接入用 chain-sdk。

哈希和存储键同样不能混用：`vc_hash` 是完整 VC JSON 的 BLAKE2b-256（包含 proof/credentialStatus/顶层 anchor_id），本地钱包按它寻址；`anchor_payload_hash` 是去掉 proof 和顶层 anchor_id 后的 `blake2b:` 哈希；`anchorId` 是链侧记录 id/状态引用。详见 did-sdk 契约。

### 0.4 五条使用铁律

1. **先问“这个决定需要哪个信任根”，再选 SDK。** 只做本地 VC/DID 校验用 did-sdk；需要链侧参与方、服务、锚定和状态用 chain-sdk；需要改变链主治理状态才用 chain-owner-sdk。
2. **签名只证明密钥签过，不自动证明授权。** VC proof、`AnchorProof`/record attestation、Host execution proof、请求签名都只是 Proof；是否接受还须结合 Principal 归属、Role、注册表、服务绑定、有效期、撤销和业务策略。
3. **不共享根密钥，不跨越信任边界。** 链主 root、chain-owner anchor proof 签名密钥、Gateway 的 operator/issuer 方法密钥、AIMail 的 HostKey/地址密钥必须分域、分文件、分备份边界。HostID 就是 HostKey 的 did:key，不能再假设“换 Host key 不换 HostID”。
4. **稳定的归主体，轮换的归密钥。** 除 v8 的 HostID = HostKey did:key 外，不要用 DID/SS58 充当 Principal 的持久身份，也不要把 Principal ID 当作可轮换的密钥；ServiceID、email、participant_id 稳定，其 verification method 或密钥可轮换。旧的 Service/Address ID=DID 模式不再保留。
5. **先分清 Credential 的形态和证据。** Anchor 与 VC 是 Credential 的两种形态；Proof 是证明，不是 Credential；不要把 registry/binding 状态当作 Credential，也不要把公网发现读取当作验证证据。

---

## 1. 统一可信模型

### 1.1 目标与信任主干

可信环境同时追求以下目标；它们相互约束，不能互相替代：

- **可归因、可问责**：每个凭证、动作和证明都能回到稳定的 Principal、明确的 Role 和可核验的密钥归属。
- **端到端可验证**：验证方依据自己的信任根和可核证据判断真实性与有效性，不把服务的自述直接当结论。
- **端到端私密与最小披露**：公开证据只承诺必要信息；丰富内容、隐私内容和选择性披露由持有者控制，服务不代替主体签名或解密正文。
- **身份不可替代与密钥敏捷**：服务不持有主体的内容/请求签名私钥；密钥可轮换，Principal ID 不随密钥变化。
- **失效闭锁与状态传播**：证据、权限或状态不明时不能静默升级为 Valid；撤销、过期和角色变更必须有可检查的传播路径。

信任主干如下：

```text
Principal（稳定 ID；Host 的稳定 ID 即其 Ed25519 did:key）
  ├── Keys（DID / SS58 / 公钥 / verification method；除 Host 外可轮换）
  ├── Roles（issuer / subject / holder / verifier / operator / controller ...）
  ├── 归属证据（HostState / HostKeyBinding / HostIdentityAnchor / EmailBinding / ServiceRegistry / HostLicense ...）
  └── Credential
        ├── Anchor：公开、最小披露；issuer/subject/scope + payload 承诺 + 生命周期
        └── VC：持有者保存；issuer proof + credentialSubject + status/expiry + 选择性披露
Proof：对精确字节的密码学证据；不等于 Credential
```

本地信任主干（KeyVault、HostRuntime/HostContext、HostState/HostKeyBinding/HostKeyAgreement、`host-trust-roots` 文档、VC 钱包）属于 did-sdk；chain-owner 注册表、`AnchorProof`/记录 attestation、参与者/服务记录、Service HostBinding 是外部证据源。did-sdk 不访问链；外部证据由宿主取得并按本地 Host 的 trust roots 校验，授权和业务策略由相应服务或宿主决定。

### 1.2 Principal、Key 与 Role

#### 1.2.1 Principal（主体）

**Principal 是能够持有或授权使用密钥、采取行动、并被问责的稳定实体。**它是账务和信任的主体。Principal Id 独立于密钥；DID、SS58 和公钥都不是 Principal Id，Role 也不是 Principal。

当前认证环境中的 Principal 类别：

| Principal 类 | 稳定标识 | 典型 Key / 密钥表达 | 归属与问责证据 |
|---|---|---|---|
| **Address**（邮件地址/Agent 地址） | `email` | 地址的 mail-signing 签名身份（一个 did:key）与 key-agreement 子钥（由同一 seed 域分离派生）；由宿主 KeyVault 代为保管 | Gateway 的 EmailBinding 锚与 EmailBindingVC；Gateway 的 AddressWorkspaceBinding；地址作用域策略 |
| **Host**（宿主/运行实例） | `HostID` = HostDID = Ed25519 `did:key`（HostKey 本身；无 generation、无独立 host_did） | HostID 对应的 HostKey；同一 HostScope 的其他密钥（含地址签名 key 及其 X25519 key-agreement 子钥） | HostState v2 + 自签 HostKeyBinding v2、HostExecutionProof v2、HostIdentityAnchor（仅初始）、Service/Participant HostBinding（以 HostRef 引用）、Gateway 的 host 成员/AddressWorkspaceBinding、可选 HostLicense v2 |
| **Service**（逻辑服务） | `ServiceID`（稳定、canonical、裸 `did:web`；chain-owner 自身是其部署下的权威服务） | 该 `did:web` 文档中的 verification method（如 `#service`、`#issuer-mail`）；role/scope 由 ServiceRoleBinding 授权 | chain-owner ServiceIdentity + ServiceRoleBinding（由 ServiceIdentityBinding v2 注册）、服务 kind/state/authority、Service HostBinding（ServiceID↔HostID 活关系）、live did:web 文档 |
| **Participant**（治理参与者） | `participant_id` | controller DID（锚/断言 issuer）与 operator SS58（链写操作）；按角色分开 | chain-owner 参与者记录与注册/轮换 proof |

补充规则：

- **Address 不是单独的 Agent/人类操作者 Principal。** 当前协议不授予 Agent 或人类独立的主体类型；Agent/人类通过 Address、Host、Service 或 Participant 行动。Gateway 管理面的 manager/安全员、owner session 等是**控制面 Role**，不是新的 Principal 类型，不新增独立的链上安全员签名或凭证。
- **Host 与 Service 分离。** Host 是执行和密钥保管实例，Service 是逻辑服务主体。Gateway 的逻辑业务身份由 ServiceID、经 role binding 授权的 verification method 及 Service HostBinding 决定；执行 Host 通过 `HostRef = {host_id, host_key_binding_hash}` 被引用。HostID 还用于 HostIdentityAnchor、Participant HostBinding 和（Advanced standalone）HostLicense，但不等于 ServiceID。
- **Participant 与 Role 分离。** root、platform authority、ChainOwner/Issuer/Verifier chain role 都是 Participant 可能承担的 Role；anchor proof signer 是 chain-owner 权威服务签发 `AnchorProof`/记录证明的 key/角色，不是另一个 Participant。
- **Address 的稳定标识就是 email。** 地址 key 轮换得到新的 DID/密钥和新的 EmailBinding 锚/VC，但 Address Principal 不变；AddressWorkspaceBinding 摘要由 Address 与 HostID/workspace 构成，不随地址 key 轮换改变。HostID 改变就是另一个 Host 身份，需要新的绑定。
- **Host 的本地边界由 HostScope / canonical host home 决定，身份是 HostID = HostKey did:key。** Profile-host 适配器按 profile home；Hermes/DeerFlow 以一个 gateway 实例为一个 Host，其 profile/thread 是 workspace。HostID 不是由 fingerprint 派生的稳定 ID，也不再经 HostLicense 或 host 成员记录“佐证”：Host 由自签 HostKeyBinding 与可选的 HostIdentityAnchor 登记表达。
- **当前环境不新增 Principal 类型**除非先修改本模型。不同 SDK 的 "identity" 术语只是对上述类别的实现称呼，不能据其名称推断主体类别。

#### 1.2.2 Key（密钥与密钥表达）

**Key 是 Principal 用来签名、验证或加密的工具。**公钥、DID（如 `did:key`）、SS58 账户等都是 Key 的公开表达，不是 Principal 本身，也不是稳定的主体标识。私钥留在宿主 `KeyVault` 内，遵循宿主本地信任边界；不得导出或跨信任域复用。

- **稳定标识与可轮换密钥分离**：`ServiceID`、`participant_id`、email 稳定；其 verification method、`controller_did`、operator SS58、地址 key 等是当前密钥表达，可按生命周期轮换。**Host 是 v8 的唯一例外**：`HostID` 就是 Host 的 Ed25519 `did:key`，没有独立于 key 的稳定 ID；HostKey 替换即新的 HostID。旧的 ID=DID 模式不再保留。
- **归属必须由证据建立**：密钥签名只证明持有该密钥并能对精确字节签名。它属于哪个 Principal、用于哪个 Role，必须由 HostState/HostKeyBinding、HostIdentityAnchor、chain-owner 注册表、Gateway 成员/绑定、EmailBinding 锚、Service HostBinding 或 HostLicense v2 等归属证据确定。
- **用途与命名空间隔离**：内容签名、请求签名、VC issuer proof、链写 operator、服务签名方法、chain-owner anchor proof 签名、HostKey/HostExecutionProof 等不能混用；具体 namespace 由支撑契约和实现规则约束。
- **轮换的后果不同**：HostKey 替换产生新的 HostID：旧 HostIdentityAnchor、Service/Participant HostBinding、HostLicense 以及所有引用旧 HostRef 的关系全部失效，没有旧→新连续性 proof，必须按新 Host 重新登记与绑定。Service 更换 key 使用**新的 verification method ID**，先发布 did:web 文档并注册同 role/scope 的重叠 ServiceRoleBinding，再切换签名并撤销旧 binding；ServiceID 始终不变。participant operator/controller 轮换涉及治理记录。任何轮换都不会自动修复既有 VC/Anchor 的授权或状态。
- **字段名不等于主体类别**：`HostRef` 只含 `host_id` 与 `host_key_binding_hash`；`host_id` 本身就是 did:key。独立的 `host_did` 字段、HostKeyBinding generation、`previous_anchor_id` 链和按 generation 的 pin 均已删除。不得把旧的 HostDID 世代、`active_did` 或 `agent_system_id` 当作当前协议字段。

#### 1.2.3 Role（角色）

**Role 是 Principal（或由其控制的 Key）在某一次凭证、治理或运行交互中的位置/资格。**Role 依赖上下文、范围和授权记录；它不是 Principal，不是永久身份，也不能从 DID 前缀、字段名或本地配置自行推断。

| Role 语境 | 典型 Role | 权威/证据 |
|---|---|---|
| Credential 交互 | issuer、subject、holder、verifier | Credential 的声明、签名位置、持有/出示行为；issuer 的授权另由注册表/策略决定 |
| 链主治理与链上记录 | ChainOwner、Issuer、Verifier（`ChainRole`）；root；platform authority | ParticipantRecord、chain role、`root_controller` + active ChainOwner、ServiceAuthorityRecord |
| 服务注册与绑定 | ServiceID verification method 的 `service` / `issuer` role；`ServiceRoleBinding` | service registry、`ServiceIdentityBinding` v2、live did:web document、active/valid/scope 检查；正在使用该 method 的 Host 还须有覆盖其精确 HostRef 的活动 Service HostBinding |
| 主体与密钥角色 | controller、operator | 参与方记录中的 controller DID / operator；具体签名与证明约束 |
| 服务运行配置 | chain-sdk `SdkRole::Issuer` / `Verifier` | 本地加载能力集（是否加载 KeyVault）；不是链上授权或 credential role |
| 产品控制面 | manager/安全员、owner session、Host adapter | Gateway 控制面策略/会话；不新增 Principal |

角色规则：

- 同一个 Principal 可以在不同交互中承担不同 Role；同一 Role 也可以由不同 Principal 承担。
- Role 的作用域必须明确（service、domain、credential、chain/participant）。`root` 不是“所有人”，`Issuer` 不是“任何有密钥的人”。
- 只有经过注册表、绑定或签发/确认流程验证的角色才能作为授权证据；本地声明、`business_types`、DID 方法前缀、未签名的 discovery 读取都不能单独证明 Role。
- Role 的撤销/变更不会自动撤销已发现的旧 Credential 或 Proof；是否需要重签、撤销或重新评估由生命周期规则显式决定。
- `operator` 是 Participant 在链写请求中的 Role，其 SS58 是 Key 表达；`controller` 是参与方的控制 Role，其 DID 是 Key 表达；二者都不是新的 Principal。
- chain-sdk 的 `SdkRole` 是本地运行能力选择，`ChainRole`/`ServiceDidRole` 是注册表记录/绑定中的枚举；它们必须按各自契约解释，不能当作 W3C VC 的 issuer/subject/holder 角色或 Principal 类型。

**角色成立的典型约束（当前作为支撑的链主治理模型）**：

- chain-owner 只承认注册表里的 Participant 及其 Role，以及已登记的 ServiceIdentity/ServiceRoleBinding；一个服务即使能生成 did:key，也不自动成为可签发特定作用域 Anchor/VC 的 issuer。
- scoped anchor（EmailBinding/DomainControl）要求 `service_id` 指向 active 服务，且该服务有 active 的 issuer role binding（`scope` 非空）；写请求还必须来自 active 的 Issuer/ChainOwner Participant。v8 的 role binding 以 did:web verification method 为键，不记 Host，也不再与 participant 的 `controller_did` 做 DID 相等比较；Service 角色签名应由 `ServiceSigner` 校验恢复出的 attested ServiceIdentity、method/role/scope、权威和 epoch。不能只换 issuer key 而不同时更新 did:web 文档和 role binding。
- ServiceID 稳定，更换 key 使用新的 verification method ID 并注册同 role/scope 的重叠 ServiceRoleBinding，再撤销旧 binding；HostKey 替换则是新的 HostID，旧的 HostIdentityAnchor、Service/Participant HostBinding 与 HostLicense 全部失效。participant controller DID/operator 的变更需要相应治理 proof。任何一轮轮换都不自动修复既有 Anchor/VC 的授权或状态。
- Role/authority 的成立需要当期记录和 scope（participant active、chain role、service active、role binding active/valid、domain 授权）与 Proof/绑定分别检查；正在执行 ServiceID 方法的 Host 还必须以精确 `HostRef` 通过活动 Service HostBinding 校验；历史签发记录不自动等于当前授权。

### 1.3 Credential、Anchor、VC 与 Proof

#### 1.3.1 Credential（凭证）

**Credential 是关于 Principal（及其声明）的可验证证据。**它包含可验证的声明内容、发出该证据的 issuer/authority、适用的 subject/scope、Proof 以及必要的生命周期/状态语义。Credential 是上位概念；**Anchor 和 VC 是它的两种主要形态**，Proof 是密码学证据而不是另一种 Credential。

本环境中的 Credential 形态：

| 形态 | 公开范围与保存者 | 典型内容 | 例子 |
|---|---|---|---|
| **Anchor Credential（锚）** | 公开、最小披露；由权威注册表保存并可经证明读取 | 承诺的 payload hash、issuer、subject/scope、类型、生命周期/撤销 | EmailBinding、DomainControl、IssuedVc |
| **VC（Verifiable Credential）** | 由持有者/其宿主保存，按需出示；可含隐私内容和选择性披露 | issuer proof、credentialSubject、claims、可选 expiration/credentialStatus | EmailBindingVC、服务/SD VC、host-profile VC |
| **非 W3C / Provider Credential** | 由相应 authority/store 保存或交付；使用 provider 定义的格式与验证 | Host 密钥/执行证明、服务 role 授权、HostBinding、平台授权、Host 许可等 | HostKeyBinding v2、HostExecutionProof v2、ServiceIdentityBinding v2、PrincipalHostBinding、AuthorityDelegation v2、HostLicense v2 |

- **“事实”不是与 Credential 并列的独立信任对象。** 旧文档中的“事实”是 Credential 的声明内容（claim/preimage）；保留“事实锚”作为 anchor type 的领域称呼，但它的对象类别是 Anchor Credential。被承诺的声明内容与承载它的 Credential 仍然必须区分。
- **Anchor 的公开性**指只公开最小必要字段和承诺；不代表承诺前的完整声明可以公开。
- **非 W3C Credential** 不进入 did-sdk 的 W3C VC 钱包，仍受完整 Principal/Key/Role/Credential/Proof 语义约束；其格式和验证由所处接口契约定义。
- **权威记录和绑定状态不是可移交的 Credential。** participant/service/anchor/type 注册表和 Service HostBinding 是权威状态；`AddressWorkspaceBinding`、本地 binding 和 pull membership 是控制面绑定状态；HostState/HostKeyBinding 是 did-sdk Host 的本地身份文档；KeyVault、VC 钱包是存储。它们可以产生或约束 Credential，但不是 Anchor 或 VC。

#### 1.3.2 Anchor（锚）

**Anchor 是公开的、最小披露的 Credential。**它主要证明某个 issuer/主体对某个声明或版本作出过承诺，以及该承诺当前是否有效（存在、未撤销、未过期等）。它通常按 anchor type 注册，保存在 chain-owner 或相应权威注册表中，并由服务侧的 issuer 授权、subject/domain 规则和生命周期规则约束。

- **事实类 Anchor**：如 EmailBinding、DomainControl，承诺事实 preimage 的 hash、subject、issuer、service_id 等；不携带完整 VC 或完整原像。
- **凭证类 Anchor（IssuedVc）**：承诺“某张 VC 的 hash 存在”，供带顶层 `anchor_id` 的 VC/选择性披露流程使用；它不是 VC 本体。
- **同一类型**：事实锚与凭证锚都是 Anchor Credential；两者差异是声明领域，不是“一个是 Credential、另一个不是”。
- **当前有效性**：Anchor 的存在、类型、issuer/subject/scope、payload hash、service_id、有效期、撤销/续期等由 chain-owner 记录约束；记录必须由 chain-owner 的 `AnchorProof` 签名认证，并由验证方用 did-sdk `AnchorVerifier`（`AnchorProofV1Verifier` + 默认 claim registry）在本地检查。仅凭“有 anchor id”或未经证明的 discovery 读取不构成有效性。
- **Anchor ≠ Proof**：Anchor 是 Credential，chain-owner anchor proof 是对该记录的 Proof；Anchor 也不等于 VC，EmailBindingVC 和 IssuedVc anchor 不互相替代。
- **chain-owner 的边界**：chain-owner 验证 issuer 的 participant/角色、service issuer role binding、domain 等，并保存记录；它不解析 VC 正文，也不替应用做业务语义判断。anchor 的 subject 与引用它的 VC 内容的一致性需要由签发/验证层显式检查。`HostIdentityAnchor`（`host.identity-anchor/v2`）是 core anchor type：Host 自签 claim 含 `host_key_binding` 与 `initial_authority_host_bindings`，每个 HostID 只接受一次初始登记，没有 previous-anchor 链或轮换。
- **版本**：若声明类型定义版本/epoch/mapping 等字段，应包含在被承诺的内容或声明中；当前通用 AnchorRecord 没有单独的通用 version 字段。Gateway 的 AddressWorkspaceBinding `mapping_version` 是控制面状态版本，不是链上 Anchor 字段，见 §3.3。

#### 1.3.3 VC（Verifiable Credential）

**VC 是由持有者保存的 Credential 视图。**它可以使用 W3C VC 格式承载丰富内容、隐私内容和选择性披露；issuer proof、credentialSubject、expiration/credentialStatus 和 disclosure 等机制由 did-sdk 接口契约规定。VC 本体保存在持有者的凭证存储中，chain-owner 不保存 VC 本体。

- **EmailBindingVC**：Gateway 作为受链主授权和 issuer role binding 约束的 issuer，使用 did-sdk host-profile 能力签发；其 `credentialSubject` 使用地址 key 的 DID，并包含 email 等绑定声明；`credentialStatus.anchorId` 指向 EmailBinding **事实锚**（`anchor.email-binding/v2`，携 `keyAgreementPublicKey`），没有顶层 `anchor_id`。它证明地址 key 与 Address 的绑定，而不取代 EmailBinding Anchor 或 chain-owner 事实记录。
- **带 IssuedVc 锚的 VC**：如服务/SD VC 由 chain-sdk 的 issuing 编排通过 did-sdk 构造，顶层 `anchor_id` 指向 `IssuedVc` anchor；签发流程与选择性披露规则由 chain-sdk 契约规定。不要为 EmailBindingVC 误用该流程重复创建凭证锚。
- **VC 不是公开 Credential**：持有者按需选择性披露；Anchor 是公开最小披露。两者可以互相引用，但不得互相冒充。
- **principal 归属规则**：W3C `credentialSubject.id` 若为 DID，它是 Key 表达；使用该凭证的业务语义若声称“关于某 Principal”，必须通过稳定 Principal 字段（如 email、service_id、host_id）、anchor/registry 绑定或等效的可核证据明确该 Principal。仅有一个 DID 不能自动证明 Accountable Principal；验证方必须检查归属，不能把“密钥签名有效”当作“主体归属已证明”。
- **profile 级责任**：每一种具体 `credential_type` 必须有自己的 profile 约定，声明 subject Principal 的稳定字段、issuer Principal/Role 及其权限证据、anchor/status 与验证责任。host-profile、服务/SD、self-asserted 都是通用机制，不等于具体 profile；没有 profile 的通用 VC 不得仅凭 VC type、issuer proof 或 `credentialSubject.id` 当作 Principal 归属证据。当前落地的具体 profile 只有 EmailBindingVC，其余具体 type 需要逐项补充规范。
- **验证边界**：did-sdk 的基础 `verify_vc` 只做格式、issuer proof、有效期等检查，不查询 issuer 注册表或 credentialStatus；授权、服务状态、anchor/status 和业务策略由相应服务/宿主显式检查。
- **非 W3C / Provider Credential**：Host-grounded Provider Credential 用于 Host 密钥与执行证明（`HostKeyBinding` v2、`HostExecutionProof` v2）、Service role 授权（`ServiceIdentityBinding` v2）、Service/Participant↔Host 绑定（`PrincipalHostBinding`）和链主 root 对平台 authority 的委托（`AuthorityDelegation` v2）；它们是 Credential，但由 provider/服务验证，不进入 W3C VC 钱包。`HostLicense` 是 `credential.host-license/v2` Provider Credential，由 Advanced ServiceID 的 did:web method 签发给 HostID，属于 Advanced standalone 范围，见 §3.3.3。

#### 1.3.4 Proof（证明）

**Proof 是密码学证据，本身不是另一种 Credential。**Proof 证明某个 Key 对精确字节作了签名/承诺，或在某个时刻对一段记录作了证明。常见 Proof：

- VC 的 issuer proof、VP 的 holder proof；
- chain-owner 的 `AnchorProof`（anchor 记录）、`ParticipantAttestation-v1`、`ServiceAttestation-v1` 与 `ServiceHostBindingAttestation-v1`（由 chain-owner anchor proof 签名 key 签发，带调用方 nonce，验证方以 Host 的 anchor proof 信任根校验）；
- Host 证据：HostID=did:key 自签的 `HostKeyBinding` v2、`HostExecutionProof` v2，以及 chain-owner 签发的 `HostIdentityStatus` proof（domain `HostIdentityStatus-v1`）；
- 链写请求的 operator 签名、API/内容签名、DID 认证签名；
- 治理 proof（注册、operator/controller 轮换等）与委托授权（DelegationAuthorization）中的签名。

Proof 的成立取决于精确字节、密钥解析、nonce/时间/域分离、信任根和适用协议；它只证明密钥持有和签名事实，不自动证明 Role、授权、有效状态或业务真实性。chain-owner anchor proof 是对某条 registry/Anchor 记录的 Proof，不是记录本身，也不是另一张 Credential；验证方仍须检查 issuer 当前角色、ServiceRoleBinding、Service HostBinding、scope、生命周期和应用策略。

**签名与授权分离：**“谁签了”“签的内容是否有效”“该签的人是否有权做这件事”“该凭证现在是否仍有效”“业务是否接受”是不同问题；Proof、authority record、status/client policy 和业务策略必须分别验证。详见 §1.5。

#### 1.3.5 三个容易混淆的哈希/引用

| 名称 | 覆盖范围 | 用途 | 所在 API/层 |
|---|---|---|---|
| `vc_hash` | 完整 VC JSON（含 `proof`、`credentialStatus`、顶层 `anchor_id`）的 BLAKE2b-256，小写 hex | did-sdk 本地 credential store 的内容键；`VP-SD-v1` 的 VC 哈希 | did-sdk `vc_hash` / `CredentialStore` |
| `anchor_payload_hash` | 去掉 `proof` 和顶层 `anchor_id` 后的 VC JSON，前缀 `blake2b:` | IssuedVc 锚的 payload hash；服务签发/SD VC 的凭证锚 | did-sdk `anchor_payload_hash` / chain-sdk `sd::payload_hash` |
| `anchorId` | 链侧锚记录的 id | 状态引用、`credentialStatus.anchorId`、锚寻址 | chain-owner / chain-sdk |

不要用 `vc_hash` 去冒领 IssuedVc 的锚定载荷，也不要用 `anchorId` 当本地钱包键；EmailBindingVC 的状态只看 `credentialStatus.anchorId`，它本身没有顶层 `anchor_id`。

> **EmailBindingVC 与 IssuedVc 的关键差异**：EmailBindingVC 没有顶层 `anchor_id`，只有 `credentialStatus.anchorId` 指向**事实锚**；IssuedVc 是“凭证锚”，VC 顶层 `anchor_id` 指向它。前者由 Gateway 用 did-sdk 的 host-profile 签发能力 + chain-sdk 提供的 issuer signer 完成；后者通常由 chain-sdk 的 `issue_sd_credential` 编排签发。

### 1.4 信任根和“新鲜证据”

信任根是验证方在部署时或宿主中固定的密码学/治理前提，不是 Credential，也不能由 Credential、网络响应或服务自述来代替。当前系统的信任根分为几层：

| 信任根 | 位置 | 谁固定它 | 作用 |
|---|---|---|---|
| anchor proof 信任根（did:key 集合，`AnchorProofRoots`） | 每个验证方 Host 的 `host-trust-roots` 文档（HostScope store，HostID 签，schema v2） | 各验证方 Host；初始化可显式用 File（失败不回退 Compiled），之后仅 `replace_trust_roots` 更新 | 验证 chain-owner 的 `AnchorProof` 与 participant/service/Service HostBinding 记录证明；缺失 roots 或 signer 不在 roots 中即 fail closed |
| 链主 root 权限 | chain-owner 服务配置（`root_controller` + active ChainOwner participant 记录） | 链主部署配置与 genesis/state | 由具备 ChainOwner Role 的 Participant 执行 root 治理：参与者、类型、域、服务 authority、快照/恢复等 |
| 链主 anchor proof 签名密钥 | chain-owner 服务 `[attestation]` | 链主服务运维 | 签 anchor/participant/service/Service HostBinding 记录证明；不属于 chain-owner-sdk；`/health.attestation_signer` 只是发现值 |
| Service role 方法密钥（did:web method） | 服务域 HTTPS 发布的 DID Document；私钥在服务 KeyVault | 服务运维和 `ServiceSigner` | `ServiceSigner` 每次签名前以 Host roots 校验 attested ServiceIdentity、live did:web 关系、role/scope、authority、epoch 和 HostRef 的 Service HostBinding，再签发 |
| Service HostBinding 状态 | chain-owner 权威状态（root/platform authority 授权，Host 接受） | chain-owner 规则 | ServiceID↔HostID 活关系；attestation 也要用 Host roots 校验；撤销后该 Host 不能继续使用 ServiceID |
| chain-account operator / participant controller | Gateway 的 chain-sdk KeyVault / chain-owner 治理密钥 | 运维 | 写请求签名、participant assertion、VC issuer proof、治理 proof |
| HostKey（HostID） | did-sdk HostContext / HostScope KeyVault | Host 持有者 | HostID = Ed25519 did:key；自签 HostKeyBinding v2、HostExecutionProof v2、HostKeyAgreementBinding |
| 客户端/地址密钥 | AIMail 的本地 KeyVault | AIMail 用户/宿主 | 客户端成员证明、地址绑定、邮件签名、地址 key 的 X25519 key agreement |
| 快照 admin bearer token | chain-owner 服务环境变量 | 链主服务运维 | 只用于 snapshot/restore 管理面，不是参与者身份 |
| platform authority（AuthorityDelegation v2 `platform_record`） | chain-owner 权威状态 | root 批准；审批时还要求 delegate participant 有 active Participant HostBinding | 仅授权 service registry 的 root/platform 治理操作；不是 HostLicense 的签发授权链 |

使用原则：

- **信任根只能由 Host 的签名文档和宿主注入边界提供，不能被网络响应、`/health`、VC 或证明自己选择。** chain-owner 的 `/health` 会报 `attestation_signer`，仅用于发现和运维对照。系统已无 `attestation_trust_root` 标量配置、`AIMAIL_ATTESTATION_TRUST_ROOT` 环境变量或编译期标量 production root；所有验证必须显式持有来自 `host-trust-roots` 文档的 `AnchorProofRoots`。
- **证明带 nonce，必须由验证方生成并检查。** chain-sdk 的原始 attested 读取（如 `get_anchor_attested`、`get_participant_*_attested`、`service_identity_attested`、`service_host_binding_attested`）由调用方给 nonce；`*_for_verification` 仍存在但只解析原始证据，**不再做标量根验证**，调用方必须用 did-sdk `AnchorVerifier`（或 `ServiceSigner`）校验。`ServiceSigner` 内部生成新 nonce 并验证 attested ServiceIdentity 与 ServiceHostBinding。手写客户端也要遵守。
- **Anchor、participant、service 的“新鲜性”机制不完全相同。** anchor `AnchorProof` 的新鲜性由调用方 nonce 绑定（AnchorVerifier 不把 `attested_at` 时间窗作为 anchor 证明的必要条件）；chain-sdk 的 participant/service/Service HostBinding 记录校验还要求 `proof.attested_at` 在 ±300s 内（`ATTESTATION_MAX_CLOCK_SKEW_SECS = 300`）。实现/验收时不要只检查时间戳而复用 nonce。
- **Anchor、participant、service、Service HostBinding 各有不同 domain prefix**（`AnchorProof-v1`、`ParticipantAttestation-v1`、`ServiceAttestation-v1`、`ServiceHostBindingAttestation-v1`），防止跨记录重放；不能把 participant 记录证明当 anchor 证明。
- **Service HostBinding 有专用运行时证据。** `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=<...>` 只在存在 current active `HostIdentityAnchor`、且该 service/Host 有覆盖精确 `service_id`、`host_id` 与当前 `host_key_binding_hash` 的 active Service HostBinding 时，返回 `{binding_json, proof}`（`ServiceHostBindingAttestation-v1` 域）。消费者用 Host roots 校验并比对这三个字段；缺失/不 current/无活动 binding 即 404 → fail closed。`ServiceSigner` 每次签名自动做此校验；无 proof 的 `/service-host-bindings/{binding_hash}/status` 只是 discovery。
- **记录证明的是记录和签名，不替代业务授权。** chain-owner 和 chain-sdk 的验证路径仍须查 participant 活跃/角色、服务状态、ServiceRoleBinding 的作用域以及精确 HostRef 的 Service HostBinding。
- **AIMail 当前没有 chain-sdk。** 它对 EmailBindingVC 的验证由 VC proof、issuer 匹配、anchor 的 `AnchorProof`（以 Host 的 `host-trust-roots` 用 did-sdk `AnchorVerifier` 校验）、status resolver 和 host 策略组成；如果需要实时检查“该 issuer 现在是否仍 active / service 是否被撤销”，必须在宿主侧增加等价的已证明查询或依赖 Gateway 明确撤销事实锚。

### 1.5 签名、归属、证据、授权、策略

一个常见的错误是“验了签名就放行”。正确的问题拆分如下：

| 要回答的问题 | 谁回答 | 需要什么 |
|---|---|---|
| 签名/验证密钥属于哪个 Principal，并作为哪个 Role 使用？ | 宿主 HostState/HostKeyBinding、chain-owner 注册表、Gateway 的 ServiceRoleBinding/Service HostBinding | Key-to-Principal/Role 的归属证据；scope；当前 HostRef；轮换历史 |
| 这个 DID/VC/VP 的密码学 proof 是否有效？ | did-sdk | 公钥/DID 解析、proof、challenge、expiration、SD 规则 |
| 这条 anchor 记录是否真实且新？ | did-sdk `AnchorVerifier`（宿主提供的 `AnchorProof` + `AnchorProofRoots`）；chain-sdk 负责取得证据 | `AnchorProof`、nonce、精确 JSON、Host 的 `host-trust-roots`、claim 校验 |
| 这条 participant/service 记录是否真实且新？ | chain-sdk 的 `verify_attested_participant`/`verify_attested_service` + Host roots（`ServiceSigner` 内部强制）；AIMail 的 anchor 校验使用其自身 protocol/transport 层的验证实现，密码学原语与 did-sdk 共享 | participant/service attestation、±300s `attested_at`、精确 JSON、roots 包含 proof.signer |
| 正在使用 ServiceID 的 Host 是否有权？ | chain-owner attested `ServiceHostBindingEvidence` + Host roots；`ServiceSigner` 每次签名强制 | `ServiceHostBindingAttestation-v1`、nonce、精确 service_id/host_id/host_key_binding_hash、活动 HostIdentityAnchor（current） |
| 该 issuer 在链主注册表中是否是活跃且被授权的角色？ | chain-owner service + 已用 roots 校验的 attested ServiceIdentity + live did:web document | participant record、chain role、域名、ServiceRegistry、ServiceRoleBinding（method/role/scope/state/validity/authority/epoch） |
| issuer 现在是否被撤销、过期、服务是否被撤销？ | host resolver / chain-sdk credentialStatus / anchor 生命周期检查 | 当前 anchor/status 证据或 host 策略 |
| 这个凭证是否满足本次业务语义？ | 应用/宿主 | service_id、subject、email、domain、VC type、ServiceRoleBinding/Service HostBinding、链主保障的地址归属唯一性、用户/策略 |

**密钥归属和 Role 归因不能由 Proof 自行证明。**一个有效签名只能证明“某个密钥签了这些字节”；要判断它是否代表预期的 Principal/Issuer/Role，必须另查绑定、注册表或控制面状态。VC 的 `credentialSubject` 若只包含 DID/Key 表达，业务语义还必须能指明或绑定到可问责的 Principal。

did-sdk 的 `verify_vc` **不会**自动查 issuer 注册表，也不会自动查 `credentialStatus`。`AnchorVerifier` 的 proof → lifecycle → claim 两阶段校验也**不**验证 VC proof 或 issuer 授权；`IssuedVc` claim verifier 是需显式注册的扩展。把这些检查拼在一起是 chain-sdk 和宿主服务的责任，而不是某个单一 API 的“完成后即安全”。

### 1.6 当前“链”的真实边界

在这个版本里：

- chain-sdk 和 chain-owner-sdk 只有 **Mock** 与 **Centralized** 后端；没有真实 Substrate/Chain 后端，也没有多实例 HA。
- chain-owner 服务是单实例 SQLite，负责状态、审计、事件、快照和 anchor proof 签名；它不是去中心化共识链。
- 所谓可信环境，建立在**对 chain-owner 服务和其 root、anchor proof 签名密钥的信任**、对各服务 role 方法密钥的信任，以及对各宿主本地存储和 Host 签名的 `host-trust-roots` 文档的信任边界之上。它不是“无信任假设”的系统。
- 因此运维质量（密钥保护、备份、审计、信任根固定、单实例限制）与密码学同样重要；链主服务一旦被攻破，注册表与证明根都会受影响。

### 1.7 端到端原则（从 AIMail 内核继承）

以下原则来自 AIMail 的内容与身份可信设计，并作为本可信环境的通用约束。它们是目标与规约，不是对当前实现状态的声明：

1. **签名者必须是内容控制者。**内容、动作和请求的身份签名必须由有权且实际控制该内容的 Principal/Key 产生；服务商、中转或托管服务不能在用户不知情时替其签名或决定签什么。服务可以以其自己的 issuer/attestor/控制面角色签发它自己的 Credential 或 Proof，但不能以此替代发送方/地址/主机的身份签名。
2. **验证方自己重建被验证的字节和摘要。**规范形、哈希、绑定摘要和签名输入必须由验证方从实际收到/持有的字节重新计算；不得信任对方预先给出的摘要或“已验证”结论。Proof 是对精确字节的证明，元数据（如未签的 created 字段）不能代替被签内容。
3. **端到端可验证（G1）。**接收方/验证方应根据发送方/主体的密钥、Anchor/VC、issuer authority 和状态证据独立判断真实性与完整性；Gateway 可以中继、签发自己的 Credential 和提供状态，但不是这些判断的天然信任根。
4. **端到端内容私密（G2）。**需要保密的内容应由收件人控制的密钥解密；公开 Anchor 只发布验证所需的最小承诺/公钥信息。服务不得同时具备读取正文的能力和“服务不可读”的承诺；托管密钥/escrow 若存在，必须明确改变信任模型。
5. **身份不可替代（G3）。**服务存储、数据库或备份中不应存在能够冒充 Principal 完成内容/请求签名的密钥材料；认证、内容签名和状态变更应由当前 Key 的 Proof 支撑。共享密钥/共享 bearer token 如仍存在，只能作为过渡或管理面机制，并明确其信任边界与目标退役条件。
6. **规范字节只有一处定义。**同一协议的规范形、哈希、签名输入、Anchor/VC 绑定、状态路径和错误判定必须由唯一的规范实现定义；各 SDK/宿主不得自行重定义。不同实现只在消费同一规范字节和向量时可互认。

这些原则适用于所有 Credential 形态：Anchor 是公开可验证的承诺，VC 是持有者侧的丰富凭证，Proof 是为二者以及请求/内容提供密码学证据。它们不因某一次实现缺口、服务便利或业务策略而自动降级；若需要例外，应作为显式的模型取舍记录，而不是隐含的常量。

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
- KeyVault 边界与 `DidStore`（KeyVault/CredentialStore/DocumentStore；`FileKeystore` / `MemoryKeystore` / host-injected 实现）；
- VC 钱包、内容哈希存储、`CredentialStore` 端口、选择性披露、VC/VP proof 验证；
- host-profile W3C VC 签发扩展：`CredentialIssuer`、`CredentialAnchorProvider`、`issue_service_vc`；
- 统一的显式 `RequestHandler` 确认机制；
- anchor 证据校验：`AnchorProofV1Verifier`/`AnchorVerifier`、默认 claim registry（EmailBinding v2、DomainControl v1、HostIdentityAnchor v2）、生命周期、VC-anchor binding、`AnchorProofRoots`、`IssuedVcClaimVerifier`（显式 opt-in）；
- Host 身份与根：HostRuntime/HostContext、HostState v2、`HostKeyBinding` v2、`HostExecutionProof` v2、HostKeyAgreementBinding、Host 签名的 `host-trust-roots` 文档（`replace_trust_roots`）、HostIdentityAnchor 的 Host 侧校验；
- Provider Credential 支撑（HostKeyBinding、HostExecutionProof、ServiceIdentityBinding v2、PrincipalHostBinding、AuthorityDelegation v2 等）与 `ServiceSigner` 所需的 `ServiceRoleBinding` 类型。

**它不拥有：**

- 链查询、锚获取、网络请求、registry、role、governance；
- 内置 `did:web` 解析（需要宿主注入 `DidResolver`）；
- issuer 权限判定、credentialStatus 查询、业务 token 政策；
- 第二套 chain/client 身份栈、HostDID 世代/轮换链或 Host 证书格式。

**接口归属提示：** did-sdk 拥有 anchor evidence 的两阶段验证（`AnchorVerifier`）以及 Host 身份、Host `host-trust-roots` 与 Provider Credential 的基础机制；participant/service/Service HostBinding 记录证明的契约和 verify helper 在 chain-sdk，且同样要求调用方提供来自 Host 文档的 roots（`ServiceSigner` 会在每次签名时强制）。AIMail 的 EmailBinding anchor 证据校验由其 protocol/transport 层调用 did-sdk 的 `AnchorVerifier` 完成。两层的信任根都来自 Host 的签名文档，而不是标量配置。

**正确使用：**

1. 任何签名、VP 出示或 VC 签发都必须安装**显式的、符合业务的** `RequestHandler`；生产不要用 `AutoConfirmHandler`（测试/开发验证除外）。
2. 把 HostScope 的 `DidStore`（KeyVault/CredentialStore/DocumentStore）、`DidResolver` 当作 host 扩展点；HostState/HostSeed/trust-roots 与 VC 钱包要成组持久化、备份、注入受控实现。Host 只有 HostRuntime 一个身份实现。
3. `verify_vc`/`verify_vp` 只做密码学与格式验证；`credentialStatus` 由宿主 resolver 或调用方显式检查。
4. anchor 证据由宿主取得，并按该 Host 自己的 `host-trust-roots` 文档中的 `AnchorProofRoots` 用 `AnchorVerifier` 验证；root 不能由网络响应、`/health` 或标量部署配置选择。没有 roots 即 fail closed。
5. VC 的存储身份是内容哈希，不是 anchor id；不要用 anchor id 做钱包主键。
6. 没有已记录的 state 时不要静默导入旧 KeyVault key；需要显式 `adopt`/import 流程。
7. Rust-only 扩展面要与绑定面区分：HostRuntime/HostContext、host `KeyVault`/`DidResolver`/`CredentialStore`、`AnchorVerifier` 和生产级确认/状态策略在 did-sdk 的 Python/Node bindings 中不是完整暴露的；这些边界应由 Rust host 实现。AIMail 的 Python/Node 产物是构建在其共享 Rust kernel 上的另一层。

**AIMail** 是 did-sdk 的典型客户端用户；**Gateway** 则通过 chain-sdk 的 re-export 使用 did-sdk 的 VC/凭证能力。

### 2.3 chain-sdk：服务侧接入层

本节的 `Verifier`/`Issuer` 是 chain-sdk 的本地 `SdkRole`（运行能力），不是 Principal 类型，也不是 W3C Credential 的 issuer/verifier 角色；Role 的语境区分见 §1.2.3。

**它拥有：**

- `ChainSdk` trait 与 Verifier/Issuer 两种本地角色；
- Centralized HTTP/WS 后端与 Mock 后端（Chain 未实现）；
- 锚读写与生命周期、subject-scoped listing、参与方/DID 查询；
- **attested** anchor/participant/service/Service HostBinding 原始证据读取；`*_for_verification` 只解析原始证据，不代替 `AnchorVerifier`/`ServiceSigner` 校验；
- `chain-account/` 与 `participant-did/`/`issuer-did/` 两类服务端密钥的 namespace 校验；
- participant assertion / issuer signer；
- 服务侧 VC/SD 签发编排（`issue_sd_credential`），把 VC 机制委托给 did-sdk；
- stateless `ServiceSigner`（必须配置 `AnchorProofRoots`、expected authority、正数 `min_epoch` 与 `HostRef`）、ServiceIdentity/ServiceRoleBinding 与 Service HostBinding 校验、live did:web document 关系校验；
- 由 chain-owner 服务提供的服务注册表读取/验证；
- `preflight`、能力开关与 fail-closed 校验；**没有** `attestation_trust_root` 标量配置，trust roots 由宿主从 Host 的 `host-trust-roots` 文档读取后显式传入。

**它不拥有：**

- 链主治理写操作：参与者注册/停用、锚类型注册、operator 轮换、域名更新、强制 controller 轮换、服务注册表管理（属于 chain-owner-sdk）；chain-sdk 只有**自己的** `update_controller_did` 自助路径（需 new-controller proof，且只能改自己的 participant_id）；
- 链主 root、平台授权和 anchor proof 签名密钥；
- VC 钱包/存储（属于 did-sdk）；
- “治理后门”：没有 root 权限的概念；
- 真实链节点/Chain 后端。

**正确使用：**

1. Gateway 这类要写锚/签 issuer 断言的服务用 `SdkRole::Issuer`，并只加载所需的两类 key；只读验证服务用 `Verifier`，不加载 KeyVault。
2. 服务侧需要授权/验收的读取，必须取得 attested 证据并用 Host 的 `AnchorProofRoots` 经 did-sdk `AnchorVerifier` 校验；`get_anchor`/list/discovery 读取只能用于 UI/管理。`get_anchor_for_verification`、`get_participant_*_for_verification`、`service_identity_for_verification` 仍只返回解析后的原始记录，**不做校验**，不得直接用于授权。Service 角色签名必须走 `ServiceSigner`：它每次用新 nonce 验证 attested ServiceIdentity 与精确 HostRef 的 Service HostBinding。
3. 启动时调用 `preflight()`；trust roots 由宿主从自己签名的 `host-trust-roots` 文档加载；非 loopback 的 Centralized endpoint 用 HTTPS。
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
- 服务注册表治理 `ServiceRegistryAdmin`：平台 authority、ServiceIdentity（可带可选显示名 `service_name`）、ServiceRoleBinding 与 Service/Participant HostBinding 的注册/撤销；绑定历史由 chain-owner 服务维护和查询，不属于 SDK 的持久化能力；
- `OwnerKeys`（chain-account + participant-did/issuer-did）和治理 proof 校验；
- `GovernanceRules` / `AuthorizedEmbedded` / `GovernanceState` 可嵌入规则引擎；
- did-sdk 的 `DelegationAuthorization`、`ServiceIdentityBinding` 等类型的使用。

**它不拥有：**

- HTTP 路由、请求签名认证、持久化、事务、审计、事件、快照、进程生命周期；
- VC 钱包/存储（did-sdk）；
- anchor proof 签名/信任根。签名由 chain-owner 服务执行，trust roots 由各验证方 Host 的 `host-trust-roots` 文档保存；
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
- 平台 authority 的 AuthorityDelegation v2 `platform_record` 没有内置过期时间；当前 centralized service 只有 `approve_platform_authority`（写入 active=true），**没有公开的 deactivate/inactive 写入路由**。审批要求 delegate participant 有 active PrincipalHostBinding，后续使用也要求该 HostBinding 仍 active；撤销 HostBinding 会禁用该 authority 的平台操作，但不会清除 authority record。停用其 operator participant 也不等于清除已批准的 authority record。不要把“active 状态”当作已有产品化撤销能力；生产审批应最小化、定期复审，并为撤销准备服务升级/受控 DB 运维或新的治理接口。另请使用 `service_identity_attested` 取回证据、用 Host 的 `AnchorProofRoots` 经 did-sdk `AnchorVerifier` 校验（或直接走 `ServiceSigner`）；`ServiceRegistryAdmin::service_identity()` 是未签名 discovery 读取，`service_identity_for_verification` 也只解析原始证据，都不能作为安全验收输入。

### 2.5 chain-owner 服务：权威与证明源

chain-owner 服务不是 chain-owner-sdk，也不是 chain-sdk 的实例；它是**独立的 HTTP/WS 进程**：

- 拥有参与者/锚记录/服务注册表/审计/快照；
- 在进程内应用 `chain-owner-sdk` 的治理与 proof 规则，不通过 HTTP 回环调用自身；
- 负责 HTTP 请求认证、root/platform 权限、持久化、事件、快照/恢复和进程模式；
- 拥有独立的 anchor proof 签名密钥（`attestation/` 或 seed/env），签发 `AnchorProof`、participant/service 与 Service HostBinding 记录证明；`[host]` 的 Host main 用自己的 HostID 签 Host 证明，两者是不同 key/角色；
- 不保存 VC 本体；不签发 W3C VC；不代替 Gateway 做事实语义；
- 有单实例 SQLite 限制、无 HA、无事件回放；公开读取端点需要部署侧网络保护。

**关键权限区别：**

- root = active `ChainOwner` 且 operator 等于 `[service].root_controller`；
- platform authority = root 批准、按 `service_kind`/`scope_id` 限定的 operator；
- participant = 由 root 注册的 chain role；
- admin token = 仅 snapshot/restore 管理面 token，不是参与者，也不是 anchor proof signing key。

### 2.6 能力路由表

| 需求 | 应使用 | 不要使用/不要混用 |
|---|---|---|
| 生成/保管客户端 DID、签名、VC/VP/SD、自签发凭证 | did-sdk | chain-owner-sdk（无此能力）；不要直接使用 keyvault-core 绕过 did-sdk 语义 |
| 读取 anchor/participant/service 并执行安全验证 | 取 attested 原始证据，以 Host 的 `AnchorProofRoots` 经 did-sdk `AnchorVerifier` 校验（Service 签名用 `ServiceSigner`） | `get_anchor`/`get_participant`/`service_identity` 等未签名发现读取；`*_for_verification` 不校验，不能省略验证 |
| 用 ServiceID 的 did:web method 签名 | chain-sdk `ServiceSigner`（必须带 roots、expected authority、正数 min epoch、HostRef） | 直接用本地 did:key/controller key 签 Service 角色数据；绕过 attestation/role binding/HostBinding 校验 |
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

下表的“角色”是服务在部署/治理中的角色，不是 Principal 类型；Gateway 服务与 AIMail Host/Address 是不同层级的 Principal，chain-owner root/platform authority 是 Participant 的 Role。

| 服务 | 部署/进程角色 | 信任角色 | 直接使用的 SDK | 不持有/不做 |
|---|---|---|---|---|
| chain-owner | 独立 HTTP/WS 服务，单实例 SQLite | 权威注册表、锚状态源、anchor proof 签名者 | 内嵌 chain-owner-sdk 规则；使用 chain-sdk 兼容线协议/类型 | VC 本体、Gateway/AIMail 私钥；不用 HTTP 回环调用自己的治理 API |
| Gateway | 独立服务进程 | 受链主治理的服务参与者、事实锚操作者、EmailBindingVC issuer | chain-sdk（含其 re-export 的 did-sdk） | 链主 root/anchor proof 签名 key、服务注册表治理权 |
| AIMail | 独立产品/宿主进程（本地 SDK + 客户端） | DID/VC 持有者、邮件与地址绑定客户端 | did-sdk | chain-owner 参与者身份、chain-owner-sdk/chain-sdk、链主 root/anchor proof signing key |

三个服务可以因测试/部署方便运行在同一台机器甚至同一个测试进程中，但这不改变它们的
角色和密钥边界。生产上 chain-owner、Gateway、AIMail 各自维护自己的进程、配置和密钥。
Gateway 的 chain-sdk 会通过 HTTP/WS 访问 chain-owner；AIMail 用自己 Host 签名的 `host-trust-roots` 文档验证 chain-owner 的 anchor proof，
但不因此自动获得 chain-owner 的治理或查询权限。

### 3.1 chain-owner

**它是“谁有权、什么被承诺、谁签了证明”的权威源。**

- 维护参与者记录：`participant_id`、controller DID、operator、chain role、authorized domains；
- 维护锚类型和锚记录：事实锚（EmailBinding/DomainControl）/凭证锚（IssuedVc）等；
- 维护服务注册表：service_id、可选显示名 service_name、service_kind、ServiceRoleBinding、Service/Participant HostBinding、authority、历史；
- 用 anchor proof 签名密钥对 anchor/participant/service/Service HostBinding 记录签名（Host 自身的 HostExecutionProof 由 Host 的 HostKey 签）；
- 用 root operator 和 chain-owner-sdk 规则做治理，用 chain-sdk 兼容线协议对外服务；
- 记录审计哈希链、支持签名快照/恢复和快照 floor；
- 不存 VC body，不持有 GateWay/用户私钥。

**部署视角：** 它是可信环境的中心依赖。它的可用性、root 与 anchor proof 签名密钥、SQLite 状态、备份和网络边界决定整个系统的信任上限。

### 3.2 Gateway

**它是“受链主治理的服务参与者、事实锚操作者和 EmailBindingVC 发行者”。**

- 运行 chain-sdk `Issuer`，与 chain-owner 通信；使用 `chain-account` operator 和 participant/controller key；Service 角色签名走 `ServiceSigner`，其 did:web verification method 私钥放在本地 KeyVault；
- Gateway 的业务标识是稳定 `ServiceID`（did:web）；role/scope 由 chain-owner 的 ServiceRoleBinding 授权，正在使用它的 Host 必须持有覆盖其 `HostRef` 的活动 Service HostBinding；
- 在自身 service_id/授权域内创建 EmailBinding/DomainControl 事实锚；
- 用 did-sdk host-profile 签发 EmailBindingVC，issuer proof 由 chain-sdk participant assertion signer 提供；
- 把 VC 内联交付给 AIMail；自身不保存 VC body；
- 提供公开 anchor 查询/attested anchor 端点供客户端验证状态；
- 没有链主 root、平台授权或 anchor proof 签名密钥；不能注册自己/改变 governance。Gateway 自己的 Host main 只持有 HostKey/HostKeyBinding，并据此签 Host 证明。

**部署视角：** Gateway 不是信任根。它的声明必须由链主服务接受并签出证明。即使 Gateway 被攻破，客户端只要用自己 Host 的 `host-trust-roots` 信任根并通过 `AnchorVerifier` 校验 issuer/anchor 关系，就能拒绝伪造的“有效”证明；但 Gateway 仍可能造成可用性、地址绑定和 VC 签发层面的损害，需要独立保护。

### 3.3 AIMail

**它在部署上是独立产品/宿主进程；在信任模型里是“本地身份与凭证持有者、AIMail 地址/客户端证明者和邮件发送端”，不是 chain-owner 参与者。**

- 直接使用 did-sdk：
  - 本地 KeyVault、HostScope DidStore 与 HostRuntime/HostContext：HostID = HostKey did:key、HostKeyBinding v2、HostSeed、HostKeyAgreementBinding、`host-trust-roots` 文档、host_initialized；
  - VC 钱包/内容哈希存储（EmailBindingVC 等）；
  - VC proof/expiration/disclosure 验证；
  - did-sdk `AnchorVerifier` 的 anchor 证据校验与 Host 的 anchor proof trust roots；
  - 显式确认 handler/策略；
- 不使用 chain-sdk 和 chain-owner-sdk，不持 root/anchor proof 签名 key/平台密钥；
- 通过 HTTP 与 Gateway 交互：绑定/激活、成员证明、VC 交付、查询状态；
- 以 `vc=chain:<anchor_id>` 作为邮件中的事实锚引用，而不是把 VC 本体放进邮件头；

#### 3.3.1 AIMail 的主体与密钥映射

- **Address** 的稳定标识是 `email`；地址的 mail-signing 与 key-agreement 密钥是 Key 表达（地址签名 did:key 及由同一 seed 域分离派生的 X25519 子钥），通常由承载体执行动作的 **Host** 保管。没有独立的 Agent/人类 Principal；人/代理通过 Address/Host/Service 的主体关系行动。
- **Host** 的稳定标识就是 `HostID`，也是它的签名 key：`HostID = HostDID = Ed25519 did:key`。Host 只有一个自签的 `HostKeyBinding` v2，没有 generation、`previous_anchor_id` 链或 HostDID 轮换 API；替换 HostKey 就是在同一 host home 产生新的 HostSeed/HostKey 和新 HostID，旧关系全部失效。`HostRef` 只含 `host_id` + `host_key_binding_hash`。Profile-host 适配器以 profile home 为 host home；Hermes/DeerFlow 以 gateway 实例为一个 Host，multiplex 的 profile/thread 是 workspace，不产生新的 HostID。HostID 不等于 ServiceID，也不是链上参与者身份。
- **Service** 是逻辑服务。Gateway 的链上治理与发行身份由稳定的 `ServiceID`（did:web）、其 verification method 的 `ServiceRoleBinding`，以及正在执行它的 Host 的 Service HostBinding 建立。Gateway Host 的 HostID 通过 `HostRef` 参与 Service/Participant HostBinding、HostIdentityAnchor 和 Advanced HostLicense；base Gateway 的业务身份仍是 ServiceID，而不是 HostID。`service_name` 只是可选显示名，不参与认证/授权。
- **`system_id`（GatewaySystemId）** 是 Gateway 中地址的系统/域作用域/命名空间，用于分组和域策略；不是 Principal。Host 的规范引用是 `HostRef {host_id, host_key_binding_hash}`；v8 已删除独立的 `host_did` 字段、generation 和 `previous_anchor_id` 链，`host_id` 本身就是 did:key。旧的 `agent_system_id` 字段也不再读取。
- **Host 身份归属与当前性**：本地由 HostState v2、自签 HostKeyBinding v2、HostSeed 派生关系表达（HostState schema `did-ddk/host-state/v2`；HostSeed 是 HostScope KeyVault 的 HostRoot secret）；需要全局当前性时，chain-owner 用仅初始一次的 `HostIdentityAnchor`（claim 含 `host_key_binding` 与 `initial_authority_host_bindings`，附 `HostExecutionProof` v2）登记，并通过 `GET /hosts/{host_id}/identity-status` 的 `HostIdentityStatus`（profile `host.identity-status/v2`，签名域 `HostIdentityStatus-v1`）给出状态。HostExecutionProof v2 绑定 purpose、payload hash 与 HostRef；HostKeyAgreementBinding 另行发布 HostKey 种子派生的 X25519 公钥。Address key 的签名在 Host 的密钥边界内产生，但由 Address 的 EmailBinding/VC 与地址作用域授权约束。

#### 3.3.2 AddressKeyBinding、EmailBindingVC 与 AddressWorkspaceBinding

AIMail 的地址适配有两条不同的信任关系，不能合成一个“地址绑定”对象：

1. **AddressKeyBinding / EmailBinding（地址 ↔ 地址 Key）**：每个地址 mail-signing/API key 对应一个 EmailBinding Anchor 与 EmailBindingVC。Anchor 的 subject 是 Address（email），issuer 是受链主授权的 Gateway Service；VC 的 `credentialSubject` 使用地址 key 的 DID，并包含 email 等绑定声明。地址 key 轮换产生新的 EmailBinding 锚/VC，不改变 AddressWorkspaceBinding。
2. **AddressWorkspaceBinding（地址 ↔ Host/workspace 控制面绑定）**：由 Gateway 控制面维护，绑定 `email`、`HostID` 与其 canonical workspace digest（原始 workspace path 不出宿主）、`mapping_version`、`active | unbound` 和有效期。它不进入 ChainOwner，不是 Anchor 或 VC，也不是 EmailBinding 的替代物。HostID 属于摘要；HostRef 的 `host_key_binding_hash` 不是可独立轮换的 Host 子身份。

AddressWorkspaceBinding 的语义规则：

- 一个 Address 只拥有一个 active workspace；一个 workspace 只绑定一个 Address（同一 Host 内的 profile/thread 是隔离单位）。
- 同一 digest 的重绑/续期/地址 key 轮换不改变 mapping 和 mapping version；换 workspace 或换 Host 摘要必须先 owner unbind，再重新激活。
- v8 没有“HostID 不变、HostDID 轮换”的路径：HostKey 替换就是新的 HostID，旧 HostRef、HostIdentityAnchor、Service/Participant HostBinding、HostLicense 和 AddressWorkspaceBinding 的 Host 身份全部失效，需要按新 Host 建立绑定。同一 Host 内的地址 key 轮换不改变 AddressWorkspaceBinding 的 digest 或版本。
- Gateway 对发送与拉取要求存在 active AddressWorkspaceBinding；owner session 发起的 unbind 由 Gateway 权威 release 后转为 unbound；unbind 不自动撤销 Address key/EmailBindingVC，重新绑定需要安全员发放激活码并由 owner session 执行。
- manager/安全员是 Gateway 控制面的 **Role**，负责申请激活码并发起安全员变更；不是新的 Principal，也不需要 ChainOwner 安全员签名或 GuardianCredential。

**全局唯一性（chain-owner 责任）**：ChainOwner 只看 EmailBinding/DomainControl 等确认的 key 事实锚和 service issuer role binding；AddressWorkspaceBinding 不写入链主。同一个 Address 的活跃地址事实锚只能由一个逻辑 Gateway Service/issuer 归属，这个全局唯一性由 chain-owner 在锚状态事务内保障；AIMail 不要求宿主维护 issuer allowlist。逻辑服务的身份/issuer 轮换在同一个 ServiceID 下进行；跨 Service 的归属变更需要旧归属失效/撤销后再建立新归属。具体唯一键、轮换和迁移规则见 §3.3.5。

#### 3.3.3 Host 身份与 HostLicense

- **Host 身份 = did-sdk HostRuntime/HostContext。** HostState v2 记录 `host_id`、`host_root_scheme`、`host_key_binding`（`host.key-binding/v2`）与可选 `host_instance_id`；`HostID` 是 HostKey 的 Ed25519 `did:key`，根公钥直接从 HostID 读取。`SelfIdentity*`、独立 `host_did`、generation、previous-anchor 链、轮换签名/API 与 generation pin store 均已退役。
- **HostKeyBinding 是单把、固定的自签绑定。** `host_id` 同时是 HostID 与验签 key；HostKey 由 HostSeed/HostRootHash 经 HKDF 派生，HostSeed 是 HostScope KeyVault 的 HostRoot secret。更换 HostKey 就是在同一 host home 产生新的 HostSeed/HostKey 和新 HostID；旧 HostID 的 Address/Service/Participant/License 关系全部失效，没有旧→新的连续性 proof。host home 只是 HostScope/store 的本地作用域与锁边界，不再是 HostID 的跨方派生公式。
- **Host 引用只有 HostRef。** `HostRef {host_id, host_key_binding_hash}`；`HostExecutionProof` v2（profile `host.execution-proof/v2`）的签名输入绑定 purpose、payload hash、host_id、host_key_binding_hash、issued_at、nonce。验证者必须同时核对 HostRef、`HostIdentityAnchor` 的当前性/状态以及所需 authority。
- **HostIdentityAnchor 只有初始登记。** `POST /host-identity-anchors` 接受 Host 自签的 `HostIdentityAnchor`（`claim.profile = host.identity-anchor/v2`，claim 含 `host_key_binding` 与 `initial_authority_host_bindings`，另附 `host_proof`）。每个 HostID 只能登记一次，二次 anchor 返回 `409 HOST_IDENTITY_ALREADY_REGISTERED`；没有 `previous_anchor_id`、generation step 或轮换路径。初始 authority HostBinding 必须 active、绑定同一 HostID 且 pin 当前 HostKeyBinding hash。之后的当前性由 `HostIdentityStatus`（profile `host.identity-status/v2`，签名域 `HostIdentityStatus-v1`）给出，含 `host_id`、`host_key_binding_hash`、`current_anchor_id`、`status`、`issued_at`/`valid_until`，不带 roles 或 authority grant。
- **HostLicense v2（Advanced standalone）。** 它是 `credential.host-license/v2` Provider Credential（grant 为 `credential.host-license-grant/v2`），交付信封是 `host.license-delivery/v1`。issuer 是 Advanced 平台自己的 ServiceID 的 did:web verification method（role `issuer`、scope `mail`），由 chain-owner attested ServiceIdentity + live did:web document + `ServiceSigner`（Host roots、expected authority、min epoch、HostRef）验证；不存在 `HostLicenseIssuerBinding`/did:key issuer authority 链，也不使用平台 AuthorityDelegation 作为许可证授权。claims 的 `host_id`/`subject_host` 指向被许可的 HostID，`issuer_host` 是它的 HostRef；Host 作为 subject 用 `HostExecutionProof` v2（purpose `credential.host-license.issue`）对同一 claims signing input 补完整。验证者必须核对签发 method 的 role/scope/state/validity/authority/epoch 与 expected HostRef，再核对 Host proof、配额与到期。
- **HostLicense v2 必须经 HostKeyAgreement 加密交付。** 签发请求必须带 HostKey 签名的 `HostKeyAgreementBinding`（profile `host.key-agreement/v1`）：X25519 公钥由 HostKey seed 经 HKDF 派生（不是 Ed25519→X25519 转换），并绑定 host_id/host_key_binding_hash。平台校验它匹配当前 HostRef 后，把 grant 用 X25519 + HKDF + ChaCha20-Poly1305 封入绑定 recipient HostID、HKB hash 与 agreement key 的 `host.license-delivery/v1` 信封；API/email 只交付该加密信封，standalone 用 `HostContext::open_host_license_delivery` 解密。旧 HostLicense v1 wire（did:key issuer / HostLicenseIssuerBinding）已退役，v2 不接受 v1。HostLicense 是 Provider Credential，不是 DID document、Anchor、Service HostBinding、role binding，也不是 HostID 的注册表。
- **Host 与 Service 的轮换影响不同。** HostKey 替换 → 新 HostID → 旧 HostIdentityAnchor、Service/Participant HostBinding、HostLicense、AddressWorkspaceBinding 等全部失效并需重新登记/绑定。Service 更换 role method key → 增加新 verification method 与同 role/scope 的新 ServiceRoleBinding（重叠期），再撤销旧 binding 并从 did:web 文档移除旧 method；ServiceID 不变。正在执行该 method 的 Host 还必须继续持有覆盖其当前 HostRef 的活动 Service HostBinding。

#### 3.3.4 Pull、首次成功 Pull 与自动 Welcome

- **Pull/auth**：当前 pull 认证使用 Host 的 did:key 身份（HostKey 自证），`HostRef {host_id, host_key_binding_hash}` 进入地址 workspace 绑定和 Host 身份；没有独立 HostDID 字段，也不新增 Gateway 的 HostID→HostDID 注册表。HostKey 替换就是新的 HostID，旧 HostRef 的关系全部失效，必须按新 Host 重新建立/激活绑定；不存在 HostID 不变而 HostDID 轮换的路径。
- **Host 集成要求**：Host 必须让常驻 gateway/宿主进程实际拥有可用的入站 platform 适配器与 pull，而不能只让 agent 能看到工具。绑定可能由另一个短命 agent 进程写入；同进程 binding-created hook 覆盖不到它，因此常驻 Host 必须能够周期发现外部绑定的变化并在不重启的情况下挂流。仅在安装后热重载插件工具、不构造/启动 gateway platform，不构成完整宿主集成。
- **自动 welcome 的触发与投递**：
  - 仅对**首次新 Address 激活**（该 Address 尚无已批准 persona/身份校准，且配置了 manager）由 Gateway 自动排队；地址 key 轮换、续期、同摘要重绑/重装都不重复触发。HostKey 替换属于新的 Host 身份，不是同一 Host 上的 key 轮换。
  - Address 绑定、EmailBinding Anchor 与 EmailBindingVC 必须先提交成功；welcome 的自动投递由该 Address 的**首次成功 claim-bearing pull**（携带匹配当前 workspace-binding 的 pull/stream/ack）作为门槛。这样 welcome 不会早于持有者具备本地 active binding 之前被处理；等待不了该顺序时，不得回退到客户端触发。
  - 客户端/Agent **不再调用** `role_calibrator()` 或请求独立的 welcome API；激活流程改为等待 Gateway 自动 welcome。welcome 到达后，prompt chain 注入 RoleCalibrator role prompt，manager 通过控制面批准，产生 `[AIMail] Persona applied` 信号。
  - manager 为空或无效时，不能把自动校准当作完成；welcome 未投递/未批准不应被当作已校准。welcome 是 Gateway 控制面发起的 control message，不是 Anchor、VC 或 Proof。
  - 上述门槛要求 Gateway 与 Host 都不把“工具可见”当成“入站可用”；Host 侧 platform/pull 的启用和 Gateway 的 welcome_ready/pull 记录必须分别验证。
  - 宿主是否启用 platform、是否需要以及重启什么，属于各宿主的适配器/夹具与用户动作；SDK 和通用激活 prompt 只能在工具仍不可用时提示重启（由宿主/用户执行），不能代替逐宿主适配或在 SDK 层自动重启宿主。

#### 3.3.5 现行实现边界（参考，非规范）

当前对 EmailBindingVC 的 R2：
  - VC issuer 验证 + 本地凭证存储；
  - 通过 Gateway 的 attested anchor 端点取链主证明，并以本地 Host 的 `host-trust-roots` 信任根经 did-sdk `AnchorVerifier` 校验；
  - `credentialStatus.anchorId`、anchor issuer、anchor payload hash、撤销/过期等；
  - 本地有匹配 VC 时，只允许 `Valid`；`Expired/Revoked/Invalid/Unknown` 阻止签名，缺 resolver 时 `Unknown` 同样 fail-closed；
  - 邮件内容签名（包括 sealed-failure receipt）要求匹配且当前 `Valid` 的 EmailBindingVC；`Missing`、`Expired`、`Revoked`、`Invalid`、`Unknown` 均 fail-closed，缺 resolver 时也是 `Unknown`；
  - `activation`、`did-binding` 等取得 VC 前完成入网/key 证明的签名可以使用 `Missing`，但不得被当作邮件签名或凭证有效性的替代。

- **chain-owner 地址归属全局唯一性（已实现）**：`create_anchor` 与 `renew_anchor` 都在
  状态提交锁内扫描同一 canonical email 的 active EmailBinding 事实锚；
  若存在不同 ServiceID 的 active 锚，返回 `409 ADDRESS_ISSUER_CONFLICT`，不写入锚、
  不推进序号、不写审计。同一 ServiceID 的多个 active 锚/issuer 轮换允许；
  revoked 或已过期锚不阻塞新归属；已过期旧锚不能在其他 Service 取得归属后通过 renew
  复活。跨 Service 转移必须先撤销或等旧归属过期。该规则按 Address 而非 Domain 归属；
  Domain 级唯一归属（Option B）与 Service role method key 跨 Service 全局唯一（Option C）
  仍是独立待决项。

**AIMail 的安全重点（当前实现边界）：**

- **实际使用的 anchor proof 信任根必须确认。** `AIMAIL_ATTESTATION_TRUST_ROOT`、编译期 production 常量和标量 `attestation_trust_root` 均已删除；trust roots 只来自 AIMail Host 自己签名的 `host-trust-roots` 文档（HostScope store）。首次初始化显式指定 File 时只使用该文件（读取/校验/写入失败即失败，不回退 Compiled），成功后才只读 Host store 文档；之后用 did-sdk 的 `replace_trust_roots` 更新。就绪检查应核对文档中的 did:key 集合与 chain-owner 当前 `attestation_signer` 一致；开发 fixture 根绝不能作为生产信任根。
- **不设宿主 issuer allowlist。** R2 检查 VC issuer == anchor issuer，并用以 Host 的 `host-trust-roots` 为输入构造的 did-sdk `AnchorVerifier` 验证 anchor proof；issuer/Gateway Service 的全局唯一归属由 chain-owner 的地址事实锚唯一性约束保障（见 §3.3.2）。
- **did:web issuer 需要宿主 DID resolver**；AIMail 当前对 EmailBindingVC issuer 仍只接受 did:key，没有 did:web resolver，因此应使用 did:key issuer。

### 3.4 三个循环

```text
① 治理循环（root / 平台 authority）
   root ── chain-owner-sdk ──▶ chain-owner
   └── 注册参与者/类型/服务/role binding/HostBinding，轮换 operator、强制 controller，撤销服务

② 证据/锚循环（服务参与者）
   Gateway ── chain-sdk ──▶ chain-owner
   chain-owner ── AnchorProof / record attestation ──▶ Gateway / AIMail-host（以 Host trust roots 校验）

③ 凭证/持有循环（issuer ↔ holder）
   Gateway ── did-sdk host-profile/chain-sdk participant assertion signer ──▶ EmailBindingVC（内联）
   AIMail ── did-sdk verify/store ──▶ 本地钱包
   AIMail ── host status resolver ──▶ Gateway attested anchor ──▶ AnchorVerifier + Host trust roots
```

这三条循环的权限、密钥和数据流分开，是“可信服务环境”能分层审计的原因。

### 3.5 权限/密钥矩阵

| 部署单元/角色 | 链账户/operator key | participant/controller key | ServiceID role method key | anchor proof 签名 key | HostKey / 地址 key | anchor proof 验证 | 治理权限 |
|---|---|---|---|---|---|---|---|
| chain-owner root（Participant 的 Role） | 有 | 有（chain-owner-sdk OwnerKeys） | 无 | 无 | 无 | — | root 全部 |
| platform authority（Participant 的 Role） | 有 | 由其配置 | 无 | 无 | 无 | — | 特定 kind/scope 服务注册 |
| chain-owner 权威服务（Service/Trust Authority） | 视部署 | 视部署 | 可按部署配置 | **有**（服务持有） | 有（`[host]` 的 Host main） | 签出 | 执行治理规则；不是 root |
| Gateway（Service） | 有 | 有（participant/controller） | 有（`ServiceSigner` 的 did:web method） | 无 | 有（Host main） | 校验 | 无 |
| AIMail（Host/Address） | 无 | 无（不使用 chain account） | 无 | 无 | 有 | 校验 | 无 |
| 普通 Gateway 管理员（运维 Role） | 无 | 仅运维其本地密钥 | 维护 | 无 | 无 | 不签 | 无 governance |

---

## 4. 场景举例

### 4.1 场景一：链主开局与 Gateway 注册

**目标：** 让一个 Gateway 成为 chain-owner 中可验证的 Issuer，并能创建 scoped 锚。

步骤：

1. **链主服务开局**
   - 配置 `[service].profile = "production"`（或明确开发环境）、`root_controller`；
   - 配置独立的 anchor proof 签名密钥（显式 key/seed；生产禁止自动生成/默认 dev root）；
   - 若本进程同时以 Host 身份签发 HostBinding/HostIdentityAnchor，配置 `[host]` 与 `[host_bindings]`；`own_service_id` 会让服务启动时自注册自己的 Service HostBinding 和初始 HostIdentityAnchor。Host 的 `host-trust-roots` 在首次 Host 初始化时可由 `[host].trust_roots_file` 显式提供（失败不回退），之后只读 HostScope store 文档；
   - genesis/state 中至少有一个 active `ChainOwner`，其 operator 等于 root_controller；
   - 启动后检查 `/health` 的 `attestation_signer`、`state_hash`、`audit_head`，但不要把这些发现值当作验证根来源。
2. **准备链主治理密钥**
   - chain-owner-sdk 的 `OwnerKeys`：chain-account key（sr25519）和 participant-did/issuer-did key（ed25519）；
   - 这些密钥与 anchor proof 签名密钥、HostKey 分离，root 密钥最好离线/受限持有。
3. **注册参与者**
   - 用 chain-owner-sdk `prepare_registration` 生成 signing input，拿到新 participant 的 did:key 注册 proof；
   - root 调用 `register_participant`，设置 controller DID、operator、chain role、authorized_domains；business_types 仅记录，不用于授权；
   - 为 Gateway 授权其所需 domain（或通过受控治理流程更新）。
4. **注册服务、role binding 与 HostBinding**
   - 注册 AnchorType（EmailBinding、DomainControl、需要时 IssuedVc）；
   - 如使用平台 authority，先由 root 通过 `approve_platform_authority` 批准；该 authority 的 operator 必须已经是 active participant，并具有 active PrincipalHostBinding，root 提交 root 签名的 AuthorityDelegation v2 `platform_record` 凭证；
   - 在 Gateway 的 HostScope 初始化 Host（HostID = HostKey 的 Ed25519 did:key；自签 HostKeyBinding v2），得到 `HostRef {host_id, host_key_binding_hash}`；
   - 让该 Host 获得 ServiceID：root 或该 service 的 platform authority `offer_service_host_binding` 生成 claims，Host 用 HostKey 对 claims 签 `HostExecutionProof` v2 作为 `host_acceptance`，再 `issue_service_host_binding` 得到 `PrincipalHostBinding`。随后为该 Host 登记初始 HostIdentityAnchor（Host 自签 claim 含 `host_key_binding`/`initial_authority_host_bindings` + `host_proof`）；authority 需是该 HostBinding 的授权 issuer 或 chain-owner HostBinding authority（见 centralized 契约 §4.8）。每个 HostID 只接受一次初始登记；
   - root 或已批准的平台 authority 注册 service：`register_service(service_id, service_name?, service_kind)`。`service_id` 是 canonical 裸 did:web（例如 `did:web:gateway.example.com`）；`service_name` 是可选显示元数据（1..=128 个 trimmed 字符、无控制字符，不参与认证/授权）；
   - 在服务域 HTTPS 发布 did:web document（`#service` 在 `authentication`；`#issuer-mail` 在 `assertionMethod`）；通过 `register_service_role_binding` 提交 `ServiceIdentityBinding` v2：claims 为 `binding_id`、`service_id`、完整 `verification_method`、`role`（service/issuer）、`scope`、`authority_kind`、`authority`（SS58）、`issued_at`、`valid_from`、`valid_until`、`epoch`、`issuer_host`（HostRef）；`binding_id` 全局唯一。`authority` 必须等于当前操作的 operator（root 提交时可以是 root 或该 service 的已批准 authority），并带 issuer Host execution proof；
   - chain-owner 验证 live did:web 的 id/method/controller/relationship；当 `[host_bindings].enabled` 时，还要求**该 service、精确 `issuer_host` 的 host_id 与当前 host_key_binding_hash** 有 active Service HostBinding，且 `issuer_host` 有当前 active HostIdentityAnchor。不是“该 service 任意 Host 有 binding”。role binding 本身是 service 级，不含 host 字段；
   - scoped anchor 需要 active service 与 active issuer role binding（scope 非空）；只注册服务但不注册 issuer，创建 EmailBinding 锚会失败。
5. **Gateway 本地引导**
   - 在 Gateway 本地生成自己的 chain-account key、participant/controller key，并在 KeyVault 中保存 did:web role method 的 ed25519 key；
   - 配置 Gateway host 的 `[chain_anchor]`（service_id 等）及 chain-sdk：`centralized`、`issuer`、participant_id、controller_did、operator/participant key IDs、endpoint。不存在 `attestation_trust_root` 配置；trust roots 由 host 从自己的 `host-trust-roots` 文档读取。chain-sdk 配置本身没有 `service_id`，`service_id` 由 host 写入 anchor 选项；
   - 启动时 `preflight()` 校验 keys、namespace；安装 `ServiceSigner` 时必须显式带 Host roots、expected authority（SS58）、正数 `min_epoch` 和本 Host 的 `HostRef`。不要在 Gateway 上放 root/anchor proof 签名 key；
   - 开始发证前，用经 Host roots 校验的 attested ServiceIdentity（或 `ServiceSigner` 的每次校验）确认 role binding active；不要用 chain-owner-sdk 的 discovery `service_identity()` 做授权判断。每次 Service 角色签名都会重新验证 attested ServiceIdentity 与精确 HostRef 的 attested Service HostBinding。

**不要把治理授权交给 Gateway 自己：** 注册参与者、注册服务、注册 role binding、签发 Service HostBinding 等治理动作由链主 root/platform authority 执行；Host 只能用自己的 HostKey 签 claim/acceptance，Gateway 只是被注册对象和使用方。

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
- AIMail 的 R2 需要 host `CredentialStatusResolver`。邮件内容/失败回执签名要求匹配且 `Valid` 的 EmailBindingVC；缺少 resolver、anchor 状态 Unknown、无匹配 VC（`Missing`）、过期/撤销/无效均不签名。入网/key 证明在取得 VC 前产生的非邮件签名不在此强制范围内；
- 当前 AIMail 的 issuer 验证要求 did:key；如果 Gateway controller 是 did:web，AIMail 需要 host DID resolver 才能验证，当前版本没有。

**为什么这条链可信：**

1. chain-owner 在创建事实锚时检查 signer 的 participant 角色、domain、active 服务及其 active issuer role binding；
2. chain-owner 对记录签 `AnchorProof`，AIMail 用自己 Host 的 `host-trust-roots` 信任根经 did-sdk `AnchorVerifier` 验证；
3. VC proof 证明 issuer 签过这个 subject/status；VC 的 issuer 必须等于事实锚的 issuer；
4. AIMail 检查 `credentialStatus.anchorId` 等于实际事实锚，status resolver 再检查撤销/有效期；
5. 上述 VC/anchor 校验失败时 fail-closed；没有匹配 VC 的地址仍可完成入网/key 证明，但不能签邮件内容或失败回执。

### 4.3 场景三：邮件发送与接收方查 anchor

邮件发送时：

- 邮件内容/失败回执签名要求匹配且 `Valid` 的 EmailBindingVC 并通过 anchor proof/状态检查；没有匹配 VC 的地址不能签名邮件；AIMail 用 mail-signing key 签邮件（did-sdk）；
- 邮件头中的 `vc=chain:<anchor_id>` 是**事实锚引用**，不是 VC 本体；
- Gateway/接收方查对应 EmailBinding 锚（经 attested 读取，并用本 Host 的 anchor proof 信任根验证）；接受结论取决于 anchor 状态、issuer/domain/service 策略和邮件协议校验；
- 接收方不需要（也不应该）从邮件头解析一个 VC 并把它当作权威凭证。VC 是持有者本地凭证；事实由 anchor 表达。

这条边界的意义：邮件系统传递的是“去哪个事实锚验证”的引用，不是把 VC 全量塞进邮件；该事实的承诺由 Anchor Credential 表达。VC 的存储和出示遵循 did-sdk 的凭证/隐私规则。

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
5. 验证方需检查：VC/VC 链 proof、IssuedVc 锚证明（`IssuedVcClaimVerifier` 需显式注册）、issuer participant active/role、issuer==anchor.issuer、payload hash 与生命周期、credentialStatus、VP disclosure 规则；attested 证据必须用 Host 的 `host-trust-roots`/`AnchorProofRoots` 验证，SD/credentialStatus 验证路径在缺少 roots 时 fail closed。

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
| 轮换 controller DID | self（chain-sdk `update_controller_did`，只能改自己）或 root（chain-owner-sdk `force_update_controller_did`） | new-controller proof | controller 绑定变化；该 participant 作为锚 issuer 的 `issuer_did` 也随之变化 | Service role binding 以 did:web method 为键，不会自动改写；旧 issuer 的锚/VC 需要单独处理 |
| 批准/撤销平台 authority | root | root 签名的 AuthorityDelegation v2（`platform_record`） | 记录 active=true；要求 participant active 且有 active PrincipalHostBinding，使用期也检查 HostBinding；当前没有公开的 deactivate/inactive 路由 | 已发锚不自动变化；HostBinding 撤销/过期会禁用该 authority 的平台操作 |
| 注册/撤销服务、role binding 或 Service HostBinding | root/平台 authority | authority signature、ServiceIdentityBinding v2、binding_id、Host acceptance | 新 scoped anchor/服务授权受阻；撤销 HostBinding 后该 Host 不能再使用 ServiceID 签名 | 既有事实锚仍在；可通过撤销锚传播 |
| 登记 HostIdentityAnchor | active Issuer 或 ChainOwner participant 提交 Host 自签 claim；初始 authority HostBinding 由对应授权方签发 | HostKeyBinding v2 + HostExecutionProof v2 + initial_authority_host_bindings | Host 当前性记录；每个 HostID 仅初始一次，重复 409 `HOST_IDENTITY_ALREADY_REGISTERED` | 不改变既有锚；HostKey 替换为新 HostID，旧关系全部失效 |
| 委托锚定 | root | did-sdk `DelegationAuthorization` | 代为提交 IssuedVc 锚，记录 delegated_by | 仅影响该锚 |
| 撤销锚 | Issuer/ChainOwner（submitter 或 ChainOwner） | revoke 请求 | 状态/证明读取显示 revoked | AIMail resolver 返回 Revoked → R2 拒绝 |
| 快照/恢复 | admin bearer token | 签名快照/manifest | 状态回到快照，受 floor 限制 | 不替代密钥轮换；需评估撤销与审计影响 |

**非常重要的运维结论：**

> 链主注册表中的停用/撤销与“已签发 VC 即时失效”不是同一件事。既有 VC 的失效需要有明确传播路径：撤销对应事实/凭证锚、依赖 status resolver、缩短 VC 有效期、重新签发、或在 host/verifier 增加 participant/service 当前状态检查。不能假设“链主已停用 participant”会自动让 AIMail 拒绝所有旧 VC。

### 4.6 场景六：故障与信任链断裂

典型断点：

- **anchor proof 信任根不匹配**：Gateway/AIMail 的 `host-trust-roots` 还是旧 signer，但链主换了 anchor proof 签名 key → 所有 proof 校验/状态检查 fail closed。
- **Service role binding / Service HostBinding 被撤销，或 HostIdentityAnchor 不 current**：链主拒绝新 scoped anchor 或验证方拒绝 Service 签名 → 新绑定/VC 签发失败；旧 VC 仍可能存在。
- **Service role method key 丢失**：Gateway 无法加载 did:web method 的 KeyVault key 或 live did:web document 不含该 method → `ServiceSigner` fail closed，不生成替代身份。
- **AIMail 本地 VC 损坏/未知状态**：R2 返回 Invalid/Unknown 并拒绝签名，而不是降级到“无 VC”。
- **Gateway 端伪造 anchor/响应**：AIMail 用自己 Host 的 `host-trust-roots` 验证 proof；Gateway 的中继不能伪造链主签名。
- **链主服务单实例故障/恢复错误**：依赖它的所有 Gateway/Verifier 操作受影响；必须按单实例和快照 floor 运维，不假设存在 HA。

---

## 5. 运维事项

### 5.1 启动顺序与就绪检查

推荐顺序：

1. **链主服务**：生产配置、显式 anchor proof 签名 key、root controller、genesis/state 校验、SQLite 单实例锁、启动自检；按需配置 `[host]`/`[host_bindings]`/`own_service_id` 并完成自身 Host 的 HostBinding 与 HostIdentityAnchor 自注册；
2. **链主治理**：root/platform authority 完成参与者、类型、服务、ServiceRoleBinding 与 Service/Participant HostBinding；Host 登记初始 HostIdentityAnchor 并发布 Host 的 `host-trust-roots` 文档；
3. **Gateway**：生成本地 operator/controller key 与 did:web role method key，写配置并安装带 roots/expected authority/min epoch/HostRef 的 `ServiceSigner`；启动时 chain-sdk `preflight()`，确认 ServiceRoleBinding 与当前 HostRef 的 Service HostBinding 为 active；trust roots 从自己的 `host-trust-roots` 文档读取；
4. **AIMail 客户端**：本地 HostRuntime/HostScope、HostKey/HostID、客户端/地址绑定、Host `host-trust-roots` 文档、resolver；
5. **监控与备份**：在开始发证前确认审计、快照、告警和轮换流程。

就绪检查要区分：

- chain-owner `/health`：版本、`attestation_signer`、`audit_head`、`state_hash`，用于运维/发现；
- Gateway：ServiceRoleBinding 与当前 HostRef 的 Service HostBinding active、live did:web method 正确、Host trust roots 中的 anchor proof signer 与链主当前 signer 一致、key 可按 namespace 使用、time sync、预检通过；
- AIMail：本地 VC 状态、status resolver、Host 的 `host-trust-roots` 文档与实际 anchor proof signer、客户端/地址身份可用。

### 5.2 密钥、命名空间和备份

**原则：** 一个用途一个 key；不同 namespace 不混用；root、anchor proof 签名 key 与服务密钥不共存放。

| 密钥类别 | namespace/算法 | 所在主体 | 生产建议 |
|---|---|---|---|
| 链写 operator | `chain-account/` sr25519 | chain-owner/Gateway | 仅用于请求/extrinsic；不用于 DIDs 或证明 |
| participant/controller | `participant-did/` 或 `issuer-did/` ed25519 | Gateway/链主 | participant assertion / VC issuer proof |
| Service role method（did:web） | 通常 `service-did/` ed25519（按宿主配置） | Gateway/服务 | `ServiceSigner` 的 method key；换 key 必须用新 verification method + 重叠 role binding |
| HostKey / HostSeed | HostScope KeyVault（HostRoot seed） | 每个 Host | HostID 就是 HostKey did:key；HostSeed/HostKey 丢失或替换 = 新 Host，旧关系失效 |
| 客户端/地址 | `client-did/` / AIMail keystore | AIMail | 客户端/邮件身份；按地址/用途分离 |
| anchor proof 签名 | `attestation/`（或 seed/env） | 仅 chain-owner 服务 | 与 root/participant/operator 分离；高保护；轮换后各验证方 Host 的 `host-trust-roots` 必须经 `replace_trust_roots` 更新 |
| chain-owner root/owner | chain-account + participant-did | 链主 root | 离线/受限访问；不作为服务运行时密钥 |

运维建议：

- 私钥不导出，不写日志/配置；密码文件 0600，生产明确管理，不用自动生成默认值；
- KeyVault/state/DB 的备份成组保存；不要把 key 备份与 state 分开单独恢复导致错配；
- 对 FileKeystore/FileCredentialStore/HostScope 的文件 DocumentStore：
  - 接受单机本地文件信任边界时，必须控制目录权限、OS 用户、备份读取权限；
  - 状态文件是未认证 JSON，权限/备份是安全边界；
  - HA/KMS 需求需要宿主注入 KeyVault/state store；当前内置实现不适合多副本共享；
- 轮换任何 key 前先做可用备份，并演练恢复；
- 不要用旧 state 自动匹配新密钥；旧 HostState/旧 SelfIdentity 状态与旧 HostDID/generation 不自动回读。

### 5.3 持久化、升级与恢复

- chain-owner：SQLite 单实例 + 启动时 state/audit 校验；快照/恢复需 anchor proof signer 和 admin token，带单调 floor；不要把旧快照回滚到 floor 之下，也不要假设 floor 有外部锚定。`POST /restore` 要求快照 signer 等于当前 signer，**anchor proof signer 轮换后旧 signer 的快照不可恢复**，需在新 signer 下重新制作快照。
- Gateway：did:web role method key、`ServiceSigner` 配置（roots/authority/min epoch/HostRef）、本地 state/DB 是一组运行时状态；method key 丢失/换新或 live did:web document 被改坏会让 Service 签名 fail closed。备份后恢复需同组进行；state 与 key 不一致时 fail closed。
- did-sdk Host：HostScope 的 HostState、HostKeyBinding、HostSeed、host-trust-roots 文档必须成组；HostState 丢失但 key 存在时应显式 bootstrap/recovery，而不是自动替换；不自动导入旧 key。HostKey 替换产生新 HostID，旧关系不延续。
- SDK/协议版本升级：当前 did-sdk 0.7.0 / chain-sdk 0.7.0 / chain-owner 0.7.0 是直接升级，不保留旧 state/旧签名兼容。v8 是破坏性基线：HostID=did:key、HostKeyBinding v2、HostExecutionProof v2、HostIdentityAnchor v2、HostLicense v2；旧 HostDID/generation/previous-anchor、旧 `attestation_trust_root` 配置、旧 HostLicense v1 wire 与旧的 ServiceDID/IssuerDID 本地身份状态都不兼容。上线前核对版本矩阵、锁定依赖、验证旧数据是否需要显式迁移或重置。
- 迁移/重置应有维护窗口和审计记录；不要通过删除 state 来“解决”打不开的问题。

### 5.4 网络与端点安全

- chain-sdk Centralized endpoint 非 loopback 必须 HTTPS；禁止不安全 HTTP/代理绕过；loopback HTTP 只用于受控本地。
- chain-owner 的 `/health`、`/metrics`、`/audit-log`、`/genesis`、`/events`、公开 anchor/DID/service 读取与 `GET /services/{service_id}/host-bindings/{host_id}/attested`（公开但需自己校验证）是公开设计；生产应放在反向代理鉴权、IP allowlist、私网或限流后。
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
  - ServiceRoleBinding/Service HostBinding 校验失败、HostIdentityAnchor 不 current；did:web 解析失败；
  - Service role method key 加载失败；Host 的 `host-trust-roots` 文档/Owner roots 变更与 signer 不匹配；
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
| 链主 anchor proof 签名 key | 所有 anchor/participant/service/Service HostBinding 记录证明的验证根变化；旧快照不再可恢复 | 生成新 signer → 链主配置切换 → 每个验证方 Host 用 `replace_trust_roots`（Host 签名）把 `host-trust-roots` 文档更新到新 did:key 集合；随后确认 Gateway/AIMail 等实际读到的 roots 已更新。不再有环境变量/编译期 scalar root；`HostRef` 仍须匹配当前 HostKeyBinding。**`POST /restore` 只接受当前 signer，旧 signer 的快照不可恢复，需重新 snapshot**；监控 AttestationInvalid |
| 链主 root/owner 密钥 | 治理能力 | 使用 chain-owner-sdk 的 operator 轮换、强制 controller 轮换 proof；root operator 轮换有服务端保护（禁止改 root operator 的配置路径等）；新 DID 需要新的绑定/证明 |
| participant controller DID | 锚 issuer 的 `issuer_did`、participant assertion/VC issuer | self 走 chain-sdk `update_controller_did`，或 root 走 chain-owner-sdk `force_update_controller_did`（new-controller proof）→ 更新 participant/controller 配置。Service role binding 以 did:web method 为键，不因 controller DID 自动改写；旧 issuer 的锚/VC 需撤销或迁移策略 |
| Service role method key（did:web） | 该 method 的 role binding、Service HostBinding 执行授权 | 先发布新的 verification method ID → 注册同 role/scope 的新 ServiceRoleBinding（重叠期）→ 服务切到新 key → 撤销旧 binding 并从 did:web 文档移除旧 method。ServiceID 不变；不要重用同一 method ID 换公钥；确认执行 Host 的 Service HostBinding 仍 active |
| HostKey / HostSeed（替换） | 新 HostID；HostIdentityAnchor、Service/Participant HostBinding、HostLicense、AddressWorkspaceBinding 等全部失效 | 没有 HostDID 世代链或旧→新 continuity proof；按新 Host 重新初始化/登记 HostIdentityAnchor、重新签发/登记 Service HostBinding 与 HostLicense。先备份并规划旧关系撤销/迁移 |
| Gateway participant operator（chain-account） | 链写认证 | 由 chain-owner root 执行 `update_operator`（new operator signature/proof）并更新 Gateway 配置；配置中 `root_controller` 对应的 root participant 的 operator 轮换被拒绝，改 root 需要 out-of-band 配置/身份变更 |
| AIMail 地址/客户端 DID | 地址绑定/成员 | 新 key + 新绑定/激活；旧 DID/锚按绑定撤销/历史策略处理 |
| 信任根服务 endpoint/证书 | 可用性/中间人风险 | 先更新部署端证书/代理，再确保 pin 不变；禁止通过重定向/降级绕过 |

### 5.7 HA、扩展与单实例限制

- **chain-owner**：单实例 SQLite + 文件锁；没有多实例、leader election、HA、Chain 后端；不要启动多个副本接同一 DB。
- **Gateway**：文件型 KeyVault、本地 ServiceSigner/ServiceID 配置与 DB 当前是单实例边界；HostScope state 文件/Host home lock 与 key 不能随意跨副本共享。
- **AIMail**：本地 HostScope/钱包/文件也是单机边界；Host home 锁、HostState 与 HostSeed 的备份/恢复及宿主隔离要明确。
- 需要 HA 时，必须注入受支持的 host KeyVault/state store/credential store，并设计共享一致性；不要依赖内置 File* store。
- 多副本不是“把同一目录挂给多个进程”即可解决；尤其是 SQLite 单实例锁、Host home 锁、文件锁和 HostState/HostKeyBinding 一致性。

### 5.8 依赖与版本卫生

- 锁定 did-sdk/chain-sdk/chain-owner-sdk 版本；当前基线为 did-sdk 0.7.0、chain-sdk 0.7.0、chain-owner/chain-owner-sdk 0.7.0（2026-12-26 v8 基线）；
- 检查依赖图只有一个 did-sdk/keyvault-core；使用 `cargo tree`/lockfile 校验；
- 不要手工复制/重写 VC body、SD 哈希、anchor proof、signing input 或 key namespace 校验；这些是契约实现；
- 不要长期停留在旧版本或混用旧 request signature/旧 proof 格式；当前版本不承诺旧格式兼容；
- 任何新的服务行为（尤其是签发/撤销/status 说明）应先查契约，再决定是 host 逻辑、did-sdk 机制还是 chain-sdk 编排。

### 5.9 常见反模式和事故排查

| 反模式/症状 | 为什么错 | 正确做法 |
|---|---|---|
| 拿 `/health` 的 `attestation_signer` 当信任根 | 网络响应不可信；发现不是 pin | 由 Host 签名的 `host-trust-roots` 文档固定 did:key 集合；`/health` 仅用来核对 |
| Gateway 用 chain-owner-sdk 或保存 root key | 权限放大，服务 compromise 变成治理 compromise | Gateway 只用 chain-sdk Issuer；root 离线/独立 |
| 把 ServiceID 当签名 key，或混用 Service role method key 与 participant key | ServiceID 是主体标识；issuer 必须是实际被 role/scope 授权的 DID 或 verification method | 用 `ServiceSigner` 选择和校验授权 method；VC issuer 按对应 profile 指定，再核验其 role binding |
| 只调用 did-sdk `verify_vc` 就接受凭证 | 不检查 issuer 活跃、service scope、status、业务语义 | 组合 chain-sdk/attested 查询 + host status/policy |
| 用未签名的 `get_anchor` 做授权决策，或把 `*_for_verification` 当作已校验 | 中间层/代理可伪造结果；v8 的该路径只返回解析后的原始证据 | 取得 attested 证据，并用本 Host 的 `host-trust-roots` 经 did-sdk `AnchorVerifier` 校验 |
| 用 anchor id 当本地 VC 文件键 | 存储身份和状态引用混用 | 使用 did-sdk 内容哈希键；anchor 仅作状态引用 |
| 把 VC body 放进 chain-owner `public_payload` | chain-owner 不存 VC；扩大敏感面；契约不允许替代钱包 | chain-owner 只存锚；VC 由 issuer 交付、holder 保存 |
| 依赖 `credentialStatus` 字段但不查询 | 字段只是引用，不是状态 | 安装 resolver/chain-sdk status 检查，并处理 Unknown/Revoked |
| 生产用 AutoConfirmHandler / Mock，或把 Embedded 规则引擎当作独立生产服务 | 绕过用户确认/持久化/授权/replay 防护 | 显式 handler；生产用 Centralized chain-owner 服务；若自建 host 嵌入，必须实现事务/持久化/审计/proof 消费 |
| 多副本共享 FileKeystore/state/DB | 文件锁/CAS 不是多副本一致性 | 单实例或注入支持 HA 的 host store；做迁移设计 |
| 换 anchor proof 签名 key 后不更新 Host trust roots | 所有记录证明校验 fail closed | 每个验证方 Host 用 `replace_trust_roots` 更新 `host-trust-roots` 文档；演练/告警；轮换后重新 snapshot |
| Host 的 `host-trust-roots` 仍是公开 development fixture | 开发 key 可被用来伪造证明；生产验证形同虚设 | 用生产 anchor proof signer 的 did:key 集合初始化 Host 文档（File 失败不回退 Compiled），并在就绪检查中核对实际 roots |
| 把 `Missing` 当作“已强制 VC” | 无匹配 VC 不允许邮件签名；只有 `Valid` EmailBindingVC 才授权邮件内容/失败回执 | 检查 `email_binding_vc_state` 必须为 `Valid`；不要把入网/key 证明的 `Missing` 例外当作邮件签名许可 |
| 只换 Service method key / role binding，却不给执行 Host 建 Service HostBinding | role binding 是 service 级、不含 host；`ServiceSigner` 每次签名都要求精确 HostRef 的 active Service HostBinding | 发布新 method、注册 role binding，并确保该 Host 的 Service HostBinding active 且 HostIdentityAnchor current |
| 把 role binding 当作 Host 绑定，或认为 service 有任意 HostBinding 就能执行 | role binding 只授权 method/role/scope；Host 归属必须精确到 issuer_host 的 host_id 与 HostKeyBinding hash | 为每个执行 Host 建活动 Service HostBinding；签名时由 ServiceSigner 校验 |
| 继续使用 HostDID 世代/`previous_anchor_id`/HostLicense v1 | v8 没有 HostDID rotation chain；HostKey 替换 = 新 HostID；v2 不接受 v1 wire | 以 HostID=did:key、HostKeyBinding v2、HostIdentityAnchor 初始登记和 HostLicense v2 为准 |
| 给 HostLicense 套 AuthorityDelegation 或 HostLicenseIssuerBinding 信任链 | AuthorityDelegation v2 只授权 service registry 平台操作；HostLicense v2 由 Advanced ServiceID 的 did:web method 经 ServiceSigner 签发 | 用 chain-owner attested ServiceIdentity + live did:web + Host roots 验证 issuer，再验证 HostExecutionProof v2 与 exact HostRef |
| 把 `service_name` 当作授权、寻址或标识输入 | 它是可选显示元数据，不参与 ServiceID 推导、签名或授权 | 只用 `service_id`、`verification_method`、role/scope 与绑定做授权 |
| 认为平台 authority 可随时撤销 | 当前 centralized service 没有公开 deactivate/inactive 路由 | 审批最小化、定期复审，并准备受控运维/代码升级流程 |
| participant 停用后只等旧 VC 自动失效 | 注册表变更不等于锚撤销 | 撤销锚/缩短有效期/重签/宿主检查；演练撤销传播 |

---

## 6. 设计评审清单

任何新服务、新凭证或新治理流程，评审时至少回答：

1. **信任根是什么？** 谁签名的 `host-trust-roots` 文档提供它？如何通过 `replace_trust_roots` 轮换？不能被什么输入改变？发布/部署时实际加载的 did:key 集合是否已与 chain-owner 当前 anchor proof signer 核对？
2. **Principal、稳定 ID、Key 与 Role 分别是什么？** 哪一级是 Address/Host/Service/Participant Principal，哪一级只是当前 Key 表达（DID/SS58/verification method），哪一级是治理或运行 Role（operator/controller/issuer/root）？HostID 是否被正确理解为 HostKey did:key？有没有把 ServiceID 当 key，或把 manager 角色误当成新的 Principal？
3. **用了哪些密钥/namespace？** 是否共用了不该共用的 key？谁持有？备份/恢复边界？
4. **哪个链主记录授权这个动作？** participant role、authorized_domains、ServiceRoleBinding、精确 `HostRef` 的活动 Service HostBinding 与 current HostIdentityAnchor 是否满足？
5. **读取是否经过校验？** 是否取得 attested 证据并用 Host 的 `host-trust-roots` + `AnchorVerifier`（或 `ServiceSigner`）校验？是否有 unsigned discovery 被用于授权/验收？
6. **Credential 的形态是什么：Anchor（事实锚/IssuedVc 凭证锚）还是 VC？** 是否把它与 Proof、registry/binding state 或 VC 本体混淆？顶层 `anchor_id`、`credentialStatus` 和 issuer/principal 归属是否正确？
7. **VC 由哪个 API 签发？** EmailBindingVC 是否误用了 `issue_sd_credential`？IssuedVc 锚是否重复/缺失？
8. **确认策略是什么？** RequestHandler 做了哪些检查？生产是否移除 AutoConfirm？
9. **状态检查在哪里？** resolver/service status/anchor lifecycle 由谁检查？Unknown/Revoked/Expired/Missing 如何处理？邮件签名是否严格只接受 `Valid` EmailBindingVC（入网/key 证明的例外不得被误用）？
10. **撤销如何传播？** 参与者停用、service 撤销、平台 authority 失效、VC 撤销、anchor 撤销、AIMail R2 的路径是否闭合？
11. **持久化和恢复如何做？** state/key/DB/VC 是否成组？是否接受单实例限制？
12. **did:web 是否被正确校验？** 宿主是否注入加固 resolver，ServiceSigner 是否核对 live document 的 id/method/controller/relationship、role/scope/authority/epoch 与 exact HostRef 的 Service HostBinding？
13. **Mock 是否只用于测试？** 若自建 host 嵌入 Embedded 规则引擎，是否实现了 auth、持久化、durable proof consumption、事务和审计？生产是否应直接使用 centralized-chain-service？
14. **可观测性是否覆盖 fail closed？** AttestationInvalid、participant/service revoked、key/state loss、R2 Unknown、泄漏/回滚是否可告警？
15. **Host 身份与 HostLicense 是否按 v8 表达？** 是否仍误用独立 HostDID/generation/`previous_anchor_id`、旧 HostLicense v1 或 HostLicenseIssuerBinding？HostKey 替换是否被当作新 HostID，HostLicense v2 是否经 ServiceSigner 和 HostExecutionProof v2 验证？

---

## 7. 参考与契约索引

本文件是可信模型与可信环境的顶层规约；下列四份是它的接口支撑契约（按职责不按优先级并列）：

- 本仓：[`ChainOwnerSdk Interface Contract`](../ChainOwnerSdk-Interface-Contract.md) — 链主治理规则、治理 proof 与 Service Registry 管理面。
- 本仓：[`Centralized Chain Service Contract`](../CentralizedChain-Service-Contract.md) — 权威状态、HTTP/WS 线协议、权限、AnchorProof 记录证明与快照。
- [chain-sdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md) — 服务侧链能力、service identity、attested 读取、VC/SD 签发编排与角色门禁（v0.7.0）。
- [did-sdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) — 密钥/DID、VC/VP/SD、HostRuntime/HostContext、Host 信任根、anchor evidence 与本地钱包（v0.7.0）。

相关但不属于上述四份支撑契约的接口/产品文档：

- [KeyVaultCore Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/KeyVaultCore-Interface-Contract.md)（did-sdk 内部模块的详细契约）。
- [AIMail 内核与可信体系规划](https://github.com/metercai/aimail/blob/main/docs/aimail-core-master-plan.md)（AIMail 产品/内核规划，信任语义服从本文件）。
- [AIMail Host 身份与 AddressWorkspaceBinding 客户端协议](https://github.com/metercai/aimail/blob/main/docs/aimail-host-identity-address-binding-client.md)（AIMail 客户端侧实现契约）。

建议阅读顺序：

1. 先读本文件 §1 建立统一的 Principal/Key/Role/Credential/Anchor/VC/Proof 语义；
2. 读本文件 §3.3 对齐 AIMail 的 Address/Host/workspace/welcome 语义；
3. 读 chain-owner-sdk/centralized service 契约确认治理、权限、权威状态与 proof；
4. 读 chain-sdk 契约确认 attested 读取、服务身份与 VC/SD 编排；
5. 读 did-sdk 契约确认密钥、DID、VC/VP/SD、HostRuntime/HostContext、`host-trust-roots` 与 anchor evidence 的细节。

**退役术语（仅用于读旧文档/迁移，不是当前接口或授权输入）：** 旧内部编号 “G8”、独立 `host_did`/HostDID 世代与 `previous_anchor_id` 链、`attestation_trust_root`/`AIMAIL_ATTESTATION_TRUST_ROOT`、`SelfIdentity*`、`HostLicenseIssuerBinding`、HostLicense v1 wire、`service_identity_for_verification` 作为“已验证读取”的用法。2026-12-26 基线分别以 chain-owner anchor proof、HostID=HostKey did:key 与 HostRef、Host 签名的 `host-trust-roots` 文档、HostRuntime/HostContext、HostLicense v2、attested 证据 + `AnchorVerifier`/`ServiceSigner` 取代。
