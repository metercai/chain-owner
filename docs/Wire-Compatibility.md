# 线协议兼容矩阵（v0.1，M1 冻结）

目标：中心化服务必须被 `chain-sdk v0.1.1`、`did-sdk v0.2.1` 与 `chain-owner-sdk v0.1.0`
直接使用，不要求客户端改代码。

## 1. 写请求签名

```text
payload = op || "\n" || chain_sdk::canonical_json(body)
headers:
  x-chain-signer:    chain-account/<SS58>
  x-chain-signature: lowercase hex(sr25519)
  x-chain-op:        <op>
```

- 唯一 canonical 实现：`chain_sdk::canonical_json`（递归键排序、数组保序、紧凑、拒绝浮点）；
- 服务端必须按相同字节验签；
- `x-chain-signer` 前缀必须是 `chain-account/`，否则 401。

**body 回退**：无 `x-chain-*` 头且 body 含 `signature` 字段时，按
`op || "\n" || canonical_json(body without signature)` 验签。头存在时头优先。

## 2. 端点兼容

| 语义 | chain-sdk 请求 | 服务接受 |
|---|---|---|
| create anchor | `POST /anchors` `{anchor_type, payload_hash, valid_until}` | 同；可选 `issuer_did`（不同则 403） |
| revoke | `POST /anchors/{id}/revoke` `{}` | 同 |
| renew | `POST /anchors/{id}/renew` `{valid_until}` | 同；也接受 `new_valid_until` |
| anchors list | `GET /anchors?anchor_type=&submitter_id=` | 同；也接受 `type=`、`issuer_did=` |
| participant | `GET /participants/{id}` / `by-did` / list | 同；额外 `by-operator`、`next-id` |
| domains | `POST /participants/{id}/domains` `{domains}` | 同 |
| controller DID | `POST /participants/{id}/controller-did` `{controller_did}` | 同；也接受 `new_controller_did` |
| DID | `GET /dids/{did}` | 同 |
| events | `WS /events` `EventData` | 超集帧 |

**自身 DID 轮换兼容例外**：chain-sdk v0.1.1 只发 operator 头、不带新 DID 签名。服务端自身路径
允许“operator 头 + 可选 `new_did_signature`”；root 路径的 `force-controller-did` 必须带新 DID proof。

## 3. 错误体

```json
{"code":"ANCHOR_PERMANENT","message":"...","request_id":"...","details":{}}
```

16 KiB 读取上限；非 JSON/未知 code 回退状态码：

| 状态 | chain-sdk 映射 |
|---|---|
| 401/403 | `Unauthorized` |
| 409 | `InvalidArgument`（除非 code 指定） |
| 5xx | `ChainUnavailable` |
| 其他 | `NetworkError` |

code 映射见 chain-sdk 契约 §5.2。关键：`ANCHOR_PERMANENT`、`ANCHOR_REVOKED`、
`ANCHOR_TYPE_NOT_REGISTERED`、`PARTICIPANT_INACTIVE`。

## 4. DID 记录超集

```json
{
  "did":"did:web:mail.example.com:issuer",
  "method":"web",
  "doc_hash":"blake2b:...",
  "owner":"did:web:mail.example.com:issuer",
  "block_number":42
}
```

- `chain-sdk::DidRecord` 无 `method`，忽略额外字段；
- `did-sdk::DidRecord` 必填 `method`（`key`/`peer`/`web`）；
- 服务内部状态用 chain-sdk 类型，HTTP DTO 补 `method`。

## 5. 事件超集

```json
{
  "event_name":"ParticipantRegistered",
  "anchor_id":null,
  "participant_id":2,
  "block_number":17,
  "payload":{},
  "event":"ParticipantRegistered",
  "data":{},
  "timestamp":1765144656
}
```

`EventData` 反序列化忽略额外字段。

## 6. 治理请求（chain-owner-sdk）

治理请求也走同一 `x-chain-*` 头签名；body 内：

- `did_signature` / `new_operator_signature` / `new_did_signature` / `authorization_signature`：
  小写 hex；
- `GovernanceProof` 是 canonical JSON 字节的 hex；
- `DelegationAuthorization` 是 did-sdk compact JSON 字节的 hex。

## 7. 一致性测试

- 服务端必须通过 `chain-sdk` 的 `tests/fixtures/centralized_wire.json` 向量（body/canonical/payload/签名）；
- 服务端 `chain_sdk_compat` 测试用 chain-sdk 作为客户端跑 create/revoke/renew/list/events；
- 契约变更需同时更新本文件与 chain-sdk 契约。
