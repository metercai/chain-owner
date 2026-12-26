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

## P0 读路径基线（可重复）

`tests/read_path_baseline.rs` 是本地基准/压测入口：把合成 anchor 直接放入状态，通过
`tower::ServiceExt::oneshot` 在进程内调用 hot read 路由（不含网络/HTTP 客户端开销），
输出 state JSON 大小、未缓存 state hash/clone 耗时、各 endpoint 的 p50/p95/p99，以及
并发 1/16/64 的吞吐。它只读状态，不影响生产路由或语义。

```bash
CHAIN_OWNER_CHAIN_SDK_DIR=/private/tmp/chain-sdk-main \
  cargo test -p centralized-chain-service --test read_path_baseline -- --ignored --nocapture
```

默认 anchor 数为 `1000,10000,100000`；可用 `CHAIN_OWNER_BASELINE_COUNTS`、
`CHAIN_OWNER_BASELINE_ITERATIONS`、`CHAIN_OWNER_BASELINE_CONCURRENCY` 覆盖。默认不跑 1M
（100k 的 state JSON 已约 53 MB），需要大内存机器时显式设置。普通 `cargo test` 只跑
非 ignored 的 smoke test；基准数字请连同输出的 build profile 与 anchor count 一起做同机对比。
