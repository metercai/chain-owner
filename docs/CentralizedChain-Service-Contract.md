# 中心化模拟链服务接口契约（v0.1，M1 冻结）

| 项 | 内容 |
|---|---|
| 包 | `centralized-chain-service` v0.1.0，二进制 `centralized-state-service` |
| 状态 | M1 契约冻结；M4/M5 已实现；C16 延后 |
| 规范来源 | `docs/00-initialization-plan-v1.md`、`06-中心化模拟链独立服务规格书1.md` |
| 兼容目标 | `chain-sdk` v0.1.1 的 `Centralized` 客户端；`did-sdk` v0.2.1 的 DID 只读；`chain-owner-sdk` 治理调用 |
| 端点 | 单一 HTTP/WS 端点（默认 `127.0.0.1:8080`） |

## 1. 设计原则

1. 与 `pallet-anchor` / `pallet-participant` / `pallet-did` 的语义同构；
2. 与 `chain-sdk` 的线协议逐字节兼容；
3. 所有写操作有签名、有权限检查、有审计；
4. 一个端点；SDK 切换 `Mock/Centralized/Chain` 只改配置；
5. 状态可导出为链创世格式；
6. 服务内嵌 `chain-owner-sdk` 治理引擎，不走 HTTP 回环。

## 2. 线协议

### 2.1 写请求签名（chain-sdk 兼容）

```text
payload = op || "\n" || chain_sdk::canonical_json(body)
headers:
  x-chain-signer:    chain-account/<SS58>
  x-chain-signature: lowercase hex(sr25519 signature)
  x-chain-op:        <op>
```

- `x-chain-signer` 解析为 SS58 → AccountId32 → `account_participant`；
- 验签用 `keyvault_core::crypto::sr25519::verify`；
- `op` 使用操作名（`create_anchor`、`renew_anchor` 等）；
- body 回退：无 `x-chain-*` 头且 body 含 `signature` 时，按
  `op || "\n" || canonical_json(body without signature)` 验签；头优先。

### 2.2 错误体

```json
{"code":"ANCHOR_PERMANENT","message":"...","request_id":"...","details":{}}
```

状态码：400 参数/格式，401 未认证，403 角色/root，404 不存在，409 状态冲突，422 证明无效/过期，500 内部，503 不可用。错误体读取上限 16 KiB。

### 2.3 事件

WebSocket `/events` 每帧一个 JSON 对象，**超集**：

```json
{
  "event_name":"AnchorCreated",
  "anchor_id":"0x...",
  "participant_id":0,
  "block_number":17,
  "payload":{},
  "event":"AnchorCreated",
  "data":{},
  "timestamp":1765144656
}
```

`chain-sdk::EventData` 可反序列化；规格书消费者可用 `event`/`data`/`timestamp`。

## 3. 接口

### 3.1 锚定

| 方法 | 路径 | 权限 | 请求 | 响应 |
|---|---|---|---|---|
| GET | `/anchors/{id}` | 公开 | — | `AnchorRecord`；404 |
| GET | `/anchors?anchor_type=&type=&submitter_id=&issuer_did=` | 公开 | — | `Vec<AnchorRecord>` |
| POST | `/anchors` | Issuer/ChainOwner | `{anchor_type, payload_hash, valid_until, issuer_did?}` | `{anchor_id}` 201 |
| POST | `/anchors/{id}/revoke` | submitter 或 ChainOwner | `{}` | 200 |
| POST | `/anchors/{id}/renew` | submitter 或 ChainOwner | `{valid_until}` / `{new_valid_until}` | 200 |

- `create_anchor`：`submitter_id=signer`，`issuer_did=signer.controller_did`，`delegated_by_did=null`；body 的不同 `issuer_did` → 403；未注册类型 → 409 `ANCHOR_TYPE_NOT_REGISTERED`；
- `renew`：已撤销 409 `ANCHOR_REVOKED`；永久 409 `ANCHOR_PERMANENT`；`new_valid_until==0` 400。

### 3.2 参与方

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
| POST | `/participants/{id}/controller-did` | self 或 root | `{controller_did}` / `{new_controller_did}` + 可选 proof |
| POST | `/participants/{id}/operator` | root | `{new_operator, new_operator_signature}` |
| POST | `/participants/{id}/force-controller-did` | root | `{new_controller_did, new_did_signature}` |

未命中一律 404。注册校验顺序：

```text
1. 验请求签名 + root（operator == root_controller 且 chain_role == ChainOwner）
2. did_signature hex -> GovernanceProof；participant_id == next_participant_id
3. 用 did:key 验 ParticipantRegistration-v1
4. controller_did / operator 未绑定
5. 事务写 ParticipantRecord + 双向索引 + next_id + 审计
```

创世参与方不校验 `did_signature`。

### 3.3 类型

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| POST | `/anchor-types` | root | `{anchor_type}` |
| POST | `/business-types` | root | `{business_type}` |

已注册幂等返回 200。

### 3.4 DID

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| GET | `/dids/{did}` | 公开 | — → `DidRecord` 超集（含 `method`） |
| POST | `/dids` | owner 或 root | `{did, doc_hash}` |
| POST | `/dids/{did}/update` | owner 或 root | `{doc_hash}` / `{new_hash}` |
| POST | `/dids/{did}/delete` | owner 或 root | — |

响应示例：

```json
{"did":"did:web:mail.example.com:issuer","method":"web","doc_hash":"blake2b:...","owner":"...","block_number":42}
```

`chain-sdk` 忽略 `method`；`did-sdk` 必需 `method`。

### 3.5 委托锚定

| 方法 | 路径 | 权限 | 请求 |
|---|---|---|---|
| POST | `/delegated-anchors` | root | `{issuer_did, subject_did, vc_type, vc_hash, authorization_signature, valid_until}` |

服务端：

1. 验请求签名 + root；
2. `authorization_signature`（hex）→ `did_sdk::DelegationAuthorization::from_bytes`；
3. 独立验签（`signer_did` did:key）；
4. 校验 signer/vc_hash/delegate DID/operator/timestamp；
5. D4 `payload_hash`；
6. 写 `AnchorRecord`：`IssuedVc`、`submitter_id=root`、`issuer_did=A_did`、`delegated_by_did=root_did`；
7. 返回 `anchor_id`。

### 3.6 管理

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | `{healthy, block_number, detail?, version, next_participant_id, audit_head, state_hash}` |
| WS | `/events` | 事件流 |
| GET | `/audit-log?from=&to=&limit=&after_id=` | 审计查询（公开） |
| GET | `/audit-log/head` | 哈希链头 |
| POST | `/snapshot` | 导出快照（admin） |
| POST | `/restore` | 恢复快照（admin） |
| GET | `/metrics` | Prometheus 文本 |
| GET | `/genesis` | 链创世格式导出 |

admin 使用 `Authorization: Bearer $CENTRALIZED_ADMIN_TOKEN`；未配置则 503。

## 4. 权限矩阵

| 操作 | 要求 |
|---|---|
| 读 | 公开 |
| 锚定写 | active；Issuer/ChainOwner |
| revoke/renew | submitter 或 ChainOwner |
| domains/controller-did | self 或 root |
| 注册/停用/operator/force-DID | root |
| anchor-types/business-types | root |
| delegated-anchors | root |
| snapshot/restore | admin token |

`root_controller` 启动时必须是 `ChainOwner` 参与方；否则拒绝启动。`business_types` 不参与判定。

## 5. 状态与审计

- 状态：`participants`、`anchors`、`account_participant`、`did_participant`、`dids`、`anchor_types`、`business_types`、`next_participant_id`、`next_anchor_seq`；
- 存储：SQLite（WAL，事务写业务表 + 审计 + meta）；
- `anchor_id = "0x" + 64 hex`（单调 seq）；
- 审计条目：`{id,timestamp,operation,operator,operator_did,params,result,state_hash_before,state_hash_after,prev_hash,hash}`；
- `hash = sha256(canonical_json(entry without hash))`；启动时重算整链；
- 快照：`{version, exported_at, state, audit}`；恢复校验哈希链/索引/id 后单事务替换；
- 创世导出：`{participants, account_participant, did_participant, next_participant_id, anchors, anchor_types}`。

## 6. 验收

| 编号 | 状态 | 说明 |
|---|---|---|
| C1 锚定接口 | ✅ | 读/写/撤销/续期 |
| C2 参与方接口 | ✅ | 全部 |
| C3 DID 接口 | ✅ | 超集 `method` |
| C4 委托锚定 | ✅ | 仅 root；三字段 |
| C5 错误码 | ✅ | 结构化错误体 |
| C6 事件 | ✅ | 超集帧；WS e2e |
| C7 权限 | ✅ | 见 §4 |
| C8 双向索引 | ✅ | 注册/轮换/恢复 |
| C9 business_types | ✅ | 不鉴权 |
| C10 创世 | ✅ | `participant_id=0` ChainOwner |
| C11 审计 | ✅ | 哈希链 + 恢复校验 |
| C12 快照 | ✅ | 含双向索引 + state_hash |
| C13 恢复 | ✅ | 校验 state_hash/audit + 追加 restore |
| C14 单端点 | ✅ | SDK 只配一个 endpoint |
| C15 一致性 | ✅ | Mock/服务各自 e2e；跨后端语义一致 |
| C16 HA | ⏭️ v1.1 | PostgreSQL/多实例延后 |
| C17 迁移链 | ✅ | `GET /genesis` 导出格式；不启动链 |
