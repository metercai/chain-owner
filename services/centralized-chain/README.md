# centralized-chain-service

中心化模拟链独立 HTTP 服务，二进制 `centralized-state-service`。

- 对 `chain-sdk` / `chain-owner-sdk` / `did-sdk` 的 `Centralized` 模式提供单一端点；
- 内嵌 `chain-owner-sdk` 的治理引擎（同进程，不走 HTTP 回环）；
- 当前状态：M0 仅 `GET /health`；SQLite、审计、治理、事件在 M4/M5 实现。

```bash
cargo run -p centralized-chain-service --bin centralized-state-service
curl http://127.0.0.1:8080/health
```

`CENTRALIZED_LISTEN` 可覆盖监听地址（默认 `127.0.0.1:8080`）。
接口契约与验收见 [`docs/00-initialization-plan-v1.md`](../../docs/00-initialization-plan-v1.md)。
