# centralized-chain-service

中心化模拟链独立 HTTP 服务，二进制 `centralized-state-service`。

- 对 `chain-sdk` / `chain-owner-sdk` / `did-sdk` 的 `Centralized` 模式提供单一端点；
- 在进程内复用 `chain-owner-sdk` 的治理/证明规则，不走 HTTP 回环；
- 能力：锚定、参与方、DID、类型注册、治理、委托锚定、审计、事件、快照/恢复、创世导出、metrics；
- 存储：单实例 SQLite（v0.1）；多实例 HA 延后 v1.1。

```bash
cp configs/centralized-chain.toml.example centralized-chain.toml
cargo run -p centralized-chain-service --bin centralized-state-service -- --config centralized-chain.toml
curl http://127.0.0.1:8080/health
```

配置中的 `[service].listen` 控制监听地址。
接口契约：[`docs/CentralizedChain-Service-Contract.md`](../../docs/CentralizedChain-Service-Contract.md)。
