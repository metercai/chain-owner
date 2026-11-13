# chain-owner-sdk

链主专用 SDK：治理接口 + 委托锚定 + 链主两类密钥，内嵌 `chain-sdk`。

- 依赖：`chain-sdk` v0.1.1、`did-sdk` v0.2.1、`keyvault-core` v0.2.1；
- 形态：库（无运行时、无 `main`），可被中心化服务或未来链主节点内嵌；
- 当前状态：M0 骨架；契约与后端在 M1–M5 实现。

接口契约与验收见仓库根目录的
[`docs/00-initialization-plan-v1.md`](../../docs/00-initialization-plan-v1.md)。
