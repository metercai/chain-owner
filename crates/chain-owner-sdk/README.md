# chain-owner-sdk

链主专用 SDK：治理接口 + 委托锚定 + 链主两类密钥，内嵌 `chain-sdk`。

- 依赖：`chain-sdk` v0.8.0；`did-sdk` v0.8.0（含 `keyvault-core` 模块）经
  chain-sdk re-export 使用，不单独声明；
- 形态：库（无运行时、无 `main`），可被中心化服务或未来链主节点内嵌；
- 后端：`Mock` / `Centralized` 完整；`Chain` 为 POC（健康/门禁，写链 `Unsupported`）；**Mock service registry 仅用于测试/开发，进程内且不持久化，不是生产注册表**；
- 能力：注册/停用参与方、类型注册、operator/DID 轮换、委托锚定、owner 断言；
  v0.9 增加 `PersonProviderRegistryAdmin`（Person Provider Registry 的注册/更新/暂停/激活/撤销/默认与读取）
  及共享纯规则 `chain_owner_sdk::person_provider`；registry 只登记 Provider 元数据，不是 Person 账本；
  Centralized 后端提供 Service 和 Participant HostBinding authority 的
  offer/issue/status/revoke 客户端（Participant 仅 root 治理）；
  Mock 对该组方法返回 `Unsupported`；
- 契约：[`docs/ChainOwnerSdk-Interface-Contract.md`](../../docs/ChainOwnerSdk-Interface-Contract.md)；
- 跨 SDK / 服务的总体可信模型与规约：[`docs/guides/Trusted-Service-Environment.md`](../../docs/guides/Trusted-Service-Environment.md)。

```bash
cargo run -p chain-owner-sdk --example mini_cli -- init-keys ./configs/chain-owner-sdk.toml
cargo run -p chain-owner-sdk --example mini_cli -- check ./configs/chain-owner-sdk.toml
```
