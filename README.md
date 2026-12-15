# idemprint

**审一份幂等键 + 请求指纹策略** —— 同一把 `Idempotency-Key` 被第二个不同请求复用时，会不会误绑、重放错响应、二次执行，还是把合法重试判成冲突。

给它一份策略（`idemprint.policy.v1`），它回答：

- 声明的口径**全部成立**（`sound`，退出码 0）？
- 哪条义务**不成立**（`violation`，退出码 1）—— 给出一条**具体请求轨迹**，真跑确定性求值器复现，并做**受控归因**（只把根因 dial 改回默认值，见证消失）；
- 还是**判不了**（`unproven`，退出码 3）—— 有 dial 声明为 `opaque`，或结构证明与见证搜索互相矛盾。
  **不把「不知道」当成「没问题」**。

零运行时依赖 · 纯 ESM · Node ≥ 20.6 · 离线 · MIT。

---

## 1. 解决什么痛点

幂等键（`Idempotency-Key`）几乎是支付 / 下单接口的标配，但「同一把键怎么算同一个请求」这件事，绝大多数实现只在代码里口头约定，评审时靠人眼加几条手写用例：

| 常见场景 | 手写用例漏掉的东西 |
|---|---|
| `fingerprint.mode=none`（没比对请求体） | 同键、不同金额的第二个请求被当成重试：重放第一次的 201，新请求的副作用从未发生 |
| 记录键只有 `Idempotency-Key`，不含租户 / 路由 | 另一租户、另一条路由用同一把键 + 同一请求体，命中别人的记录并重放其响应 |
| 指纹用原始字节（`raw`） | 客户端重试只是键序 / 空白不同 → 指纹不同 → 合法重试被判冲突拒绝 |
| 指纹算不出来时 `skip-check` | 把 Content-Type 换成非 JSON 就绕过指纹比对，不同请求体被当成重试 |
| 记录 TTL 10s，短于客户端重试窗口 300s | 第 11 秒的晚到重试发现记录已过期 → 处理器再执行一次 |
| `storeInFlight=no` | 并发同键请求都通过了检查 → 各执行一次 |
| `missingKey=proceed` | 缺键请求直接执行；重试同样缺键 → 执行两次（保护静默失效） |
| `storeErrors=yes` | 首次 500 被写进记录 → 重试窗口内永远重放同一个错误 |
| 键做了 `casefold` / `trim` | 两个不同的键值折叠成同一把记录键（可能是刻意约定，也可能是事故） |
| 同键异请求返回 409 / 400 | 与「原请求处理中」（409）「缺头」（400）冲突，客户端分不清「稍后重试」与「永不重试」 |

现有工具大致两类，各有缺口：

- **运行时中间件 / 库**：真在跑的时候把 422 / 409、指纹、租约、TTL 做出来，但**不审「你声明的策略」**——策略写在配置或文档里，对不对没人证明；
- **测试脚本 / 场景表**：跑固定场景，没报错 ≠ 策略没有漏洞；不给出具体请求轨迹，也不做「把这个 dial 改回默认值，见证就消失」的受控归因。

**idemprint 的取舍**：

1. **把策略拆成 11 个枚举 dial + 2 个正整数**（`ttlSeconds` / `retryWindowSeconds`），每个 dial 有明确安全值，偏离即对应一条义务；
2. **两层独立证据**：结构证明（只看 dial 声明，逐条判 12 条义务）＋ 见证搜索（12 条专用探针**真跑**确定性求值器 `simulate`，不是 mock）。两层矛盾 → 弃权（`IDP151`）；
3. **见证必须受控归因**：只把根因 dial 改回默认值，该见证消失（`controlled`）；若原策略上被其他 dial 遮蔽，则在隔离该 dial 的策略上复现（`masked`），并如实标注；
4. **三值结论 + 独立退出码**：`sound`(0) / `violation`(1) / `unproven`(3) / 用法错误(2)；`opaque` 是每个枚举 dial 的合法取值 → 结论 `unproven`，**不冒充 `sound`**；
5. **warning 不改变结论**：键规范化折叠、状态码 409/400、缓存错误只进「提示」分栏；
6. **零依赖、离线、纯 Node**：`node:test` 测试、无网络、无原生扩展；JSON 规范化对齐 RFC 8785（JCS）示例向量。

口径参照 IETF `draft-ietf-httpapi-idempotency-key-header-09`（§2.1–§2.7）：缺 `Idempotency-Key` 头 400、同键异 payload 422、原请求处理中 409、其余 4xx/5xx 由客户端按文档处置；键是 opaque 的，**只有逐字符相等才算同一把**。

### 与同类项目的差异

| 项目 | 侧重 | idemprint 的差异 |
|---|---|---|
| [BanroxArt/idempotency-store](https://github.com/BanroxArt/idempotency-store)（`idemstore`） | 运行时中间件：422 / 409、length-prefixed SHA-256 指纹、lease / TTL、SQLite | 不实现中间件，只审一份**声明的策略**能否保证这些行为，并给出可复现轨迹与受控归因 |
| [rambizsolutions/idempotency-key-collision-tester](https://github.com/rambizsolutions/idempotency-key-collision-tester) | 对「键派生方案描述」做静态检查，固定场景表 | 对 11 个 dial 做结构证明 + 真跑求值器的见证搜索；结论带退出码，opaque 弃权 |
| [Govind-Singh999/Agent-Idempotency-Event-Auditor](https://github.com/Govind-Singh999/Agent-Idempotency-Event-Auditor) | 审计合成事件流，只看事件里已给的 payload hash，不执行动作 | 自己构造请求轨迹并真跑状态机（含并发 in-flight、TTL 过期、错误缓存） |
| [WendellAdriel/laravel-idempotency](https://github.com/WendellAdriel/laravel-idempotency) | Laravel 运行时中间件包 | 语言无关的策略审计：CLI / JSON / Markdown 输出，可放进 CI 当门禁 |
| `idemproof`（本仓另一项目） | 判「重试 → 副作用次数上界」 | 聚焦**键 ↔ 请求绑定**：同键异体、跨租户、跨路由、指纹规范化与绕过 |

---

## 2. 安装与运行

要求 Node ≥ 20.6，**零运行时依赖**，不需要 `npm install`。

```bash
# 直接跑
node bin/idemprint.mjs audit examples/fixtures/sound.json

# 或作为本地依赖的命令行（package.json 声明了 bin.idemprint）
npx idemprint audit policy.json --format text
```

命令：

| 命令 | 说明 |
|---|---|
| `idemprint audit <policy.json> [--format text\|json\|markdown\|md] [--verbose] [--quiet]` | 审计一份策略 |
| `idemprint rules [--format …]` | 列出 14 条规则码（按层级） |
| `idemprint explain <规则码>` | 解释某条规则码的含义与判据 |
| `idemprint --version` / `--help` | 版本 / 用法 |

退出码（屏幕最后一行恒为 `退出码：N`，`--quiet` 也保留）：

| 退出码 | 结论 | 含义 |
|---|---|---|
| 0 | `sound` | 12 条义务全部成立，见证搜索也未能复现违规 |
| 1 | `violation` | 至少一条义务不成立，且有受控见证真跑复现 |
| 3 | `unproven` | 有 dial 声明为 `opaque`，或两层证据互相矛盾 —— 不冒充 `sound` |
| 2 | 用法错误 | 参数 / 策略结构不合法（`PolicyError` / `UsageError`，绝不静默回落） |

---

## 3. 策略 schema（`idemprint.policy.v1`）

只给 `schema` 时其余字段取默认值（最小策略 `{"schema": "idemprint.policy.v1"}` 即默认口径）。
未知字段、枚举外取值、非正整数、空 `name` 都是 `PolicyError`（退出码 2）。空策略 / 空输入不静默通过。

### 顶层字段

| 字段 | 允许值 | 默认 | 含义 |
|---|---|---|---|
| `schema` | `"idemprint.policy.v1"` | 必填 | 策略版本 |
| `name` | 非空字符串 | `"unnamed"` | 显示名 |
| `missingKey` | `reject-400` / `proceed` / `opaque` | `reject-400` | 缺 `Idempotency-Key` 头：拒绝 400 不执行，或直接执行（`IDP124`） |
| `replay` | `cached` / `re-execute` / `opaque` | `cached` | 命中记录且指纹一致：重放首次响应不执行，或仍执行（`IDP123`） |

### `key` —— 记录键怎么算

| 字段 | 允许值 | 默认 | 含义 |
|---|---|---|---|
| `key.normalize` | `exact` / `trim` / `casefold` / `opaque` | `exact` | `exact` 逐字符相等才算同一把（RFC 口径）；`trim` / `casefold` 会折叠不同键值（`IDP112`，只提示） |
| `key.scopeTenant` | `included` / `omitted` / `opaque` | `included` | 记录键是否含租户；`omitted` → 跨租户重放（`IDP111`） |
| `key.scopeRoute` | `included` / `omitted` / `opaque` | `included` | 记录键是否含「方法 + 路由」；`omitted` → 跨路由重放（`IDP102`） |

### `fingerprint` —— 请求指纹怎么算

| 字段 | 允许值 | 默认 | 含义 |
|---|---|---|---|
| `fingerprint.mode` | `canonical` / `raw` / `none` / `opaque` | `canonical` | `canonical` = 规范化 JSON 后 SHA-256；`raw` = 原始字节；`none` = 不计算（`IDP101`） |
| `fingerprint.coversRoute` | `yes` / `no` / `opaque` | `yes` | 指纹是否把「方法 路由」前缀一起哈希 |
| `fingerprint.onUncomputable` | `reject` / `skip-check` / `opaque` | `reject` | 指纹算不出来（非 JSON Content-Type 或解析失败）：拒绝 400，或跳过比对（`IDP103`） |
| `fingerprint.mismatchStatus` | `422` / `409` / `400` / `opaque` | `422` | 同键异请求的拒绝码；非 422 只提示（`IDP131`） |

### `record` —— 记录怎么存、存多久

| 字段 | 允许值 | 默认 | 含义 |
|---|---|---|---|
| `record.ttlSeconds` | 正整数 | `86400` | 记录保留时长；短于 `retryWindowSeconds` → `IDP121` |
| `record.retryWindowSeconds` | 正整数 | `60` | 客户端重试窗口（只用于与 TTL 比较） |
| `record.storeInFlight` | `yes` / `no` / `opaque` | `yes` | 处理器执行期间是否先写 in-flight 记录；`no` → 并发各执行一次（`IDP122`） |
| `record.storeErrors` | `no` / `yes` / `opaque` | `no` | 5xx 是否也写进记录；`yes` → 重试永远重放同一错误（`IDP132`，只提示） |

### 示例

```json
{
  "schema": "idemprint.policy.v1",
  "name": "订单接口：默认口径（canonical 指纹 + 租户/路由隔离 + 24h 保留）",
  "key": {
    "normalize": "exact",
    "scopeTenant": "included",
    "scopeRoute": "included"
  },
  "fingerprint": {
    "mode": "canonical",
    "coversRoute": "yes",
    "onUncomputable": "reject",
    "mismatchStatus": "422"
  },
  "record": {
    "ttlSeconds": 86400,
    "retryWindowSeconds": 60,
    "storeInFlight": "yes",
    "storeErrors": "no"
  },
  "missingKey": "reject-400",
  "replay": "cached"
}
```

### opaque 的含义

11 个枚举 dial 的取值表里都有 `opaque`：它表示「这块行为不在策略文本里，无法判读」。
任一 dial 为 `opaque` → 结构证明为它生成 `OPAQUE-<dial>` 义务、相关义务判 `unproven`、发出 `IDP150`，结论 `unproven`（退出码 3）；
`opaque` 的 dial **不参与见证搜索**（不会拿它构造见证，也不会把它改回默认值）。

---

## 4. 规则码（14 条 / 5 层）

| 规则码 | 层 | 严重度 | 标题 | 判什么 |
|---|---|---|---|---|
| IDP101 | binding | error | replay-different-payload | `fingerprint.mode=none`：同键不同请求体被当成重试，重放第一次的响应（新请求体的副作用从未发生） |
| IDP102 | binding | error | cross-route-replay | 记录键不含路由且指纹不覆盖路由：同键同体发到另一条路由，命中同一记录并重放 |
| IDP103 | binding | error | fingerprint-bypass | `onUncomputable=skip-check`：指纹算不出来就跳过比对，换 Content-Type 即可绕过 |
| IDP104 | binding | error | raw-fingerprint-false-conflict | `fingerprint.mode=raw`：语义相同的 JSON 重试（键序 / 空白不同）字节不同 → 判冲突，合法重试被拒 |
| IDP111 | isolation | error | cross-tenant-replay | 键作用域不含租户：另一租户同键同体命中第一租户的记录，重放第一租户的响应 |
| IDP112 | isolation | warning | key-normalization-collapse | 键规范化（`trim` / `casefold`）把两个不同的键值折叠成同一把记录键（只提示） |
| IDP121 | retention | error | late-retry-reexecutes | 记录 TTL 短于客户端重试窗口：窗口内晚到重试发现记录已过期，再次执行处理器 |
| IDP122 | retention | error | concurrent-double-execute | `storeInFlight=no`：并发同键请求在记录写入前都通过检查，各执行一次 |
| IDP123 | retention | error | duplicate-reexecutes | `replay=re-execute`：顺序重试虽被识别为重复，却仍然再次执行处理器 |
| IDP124 | retention | error | missing-key-unprotected | `missingKey=proceed`：缺键请求直接执行，重试再次执行（幂等保护静默失效） |
| IDP131 | conformance | warning | mismatch-status-nonstandard | 同键异请求的拒绝码不是 422（409 与「处理中」冲突、400 与「缺头」冲突），只提示 |
| IDP132 | conformance | warning | cached-error-sticky | `storeErrors=yes`：首次 5xx 也写进记录，重试窗口内永远重放同一个错误，只提示 |
| IDP150 | meta | unproven | opaque-dial | 某个 dial 声明为 `opaque`：该处行为不在模型内，相关义务无法证明，结论弃权 |
| IDP151 | meta | unproven | proof-witness-contradiction | 结构证明与真实求值器互相矛盾（仅变异 / 注入触发） |

`error` / `unproven` 会改变结论；`warning` 只进报告「提示」分栏，**不改变结论**。
用 `idemprint rules` 看总表，`idemprint explain IDP101` 看单条含义与判据。

---

## 5. 示例输出

### 成立（`sound`，退出码 0）

```console
$ node bin/idemprint.mjs audit examples/fixtures/sound.json
策略：订单接口：默认口径（canonical 指纹 + 租户/路由隔离 + 24h 保留）
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未能复现任何违规轨迹。
退出码：0
```

### 不成立（`violation`，退出码 1）—— 同键不同请求体被当成重试

```console
$ node bin/idemprint.mjs audit examples/fixtures/fingerprint-none.json
策略：不计算指纹：同键不同请求体被当成重试
结论：✘ violation（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] IDP101 replay-different-payload（绑定层）
      同键 k-1 的第二个请求携带不同请求体（{"amount":100} → {"amount":999}），却被当成重试：直接重放 r1 的 201 响应（executed=false），处理器没有再次执行 —— 新请求体的副作用从未发生（根因 dial：fingerprint.mode；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":999} @10s → 201 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）

退出码：1
```

### 只有提示（`sound`，退出码 0）—— warning 不改变结论

```console
$ node bin/idemprint.mjs audit examples/fixtures/warnings-stack.json
策略：三条合规提示叠加：结论仍是 sound
结论：✔ sound（结构证明 sound｜见证 3 条｜发现 3 条）

── 提示（3）· 不改变结论，仅供排查 ────────────────
  [提示] IDP112 key-normalization-collapse（隔离层）
      键 "Key-A" 与 "key-a" 经 casefold 规范化后折叠成同一把记录键：第二个请求被当成重试，重放 r1 的 201 响应（根因 dial：key.normalize；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=Key-A 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /orders 键=key-a 请求体={"amount":100} @10s → 201 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）
  [提示] IDP131 mismatch-status-nonstandard（合规层）
      同键异请求被判冲突（正确）但状态码是 409 而不是 422：409 与「原请求处理中」冲突、400 与「缺头」冲突，客户端无法区分「稍后重试」与「永不重试」（根因 dial：fingerprint.mismatchStatus；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":999} @10s → 409 冲突拒绝（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）
  [提示] IDP132 cached-error-sticky（合规层）
      storeErrors=yes：首次 500 也被写进记录 → 重试直接重放同一个 500 响应（executed=false），瞬时故障被粘住（根因 dial：record.storeErrors；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s 处理器失败=500 → 500 已执行
      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @10s 处理器失败=500 → 500 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）

退出码：0
```

### 超出模型（`unproven`，退出码 3 —— 不冒充 `sound`）

```console
$ node bin/idemprint.mjs audit examples/fixtures/opaque-fingerprint.json
策略：指纹模式声明为 opaque：行为不在模型内
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] IDP150 opaque-dial（元层）
      策略声明了模型外行为：fingerprint.mode

  声明为 opaque 的 dial：fingerprint.mode
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

### 多处问题叠加

```console
$ node bin/idemprint.mjs audit examples/fixtures/multi-bug.json
策略：多处叠加：无指纹 + 跨租户共享记录 + TTL 短于重试窗口
结论：✘ violation（结构证明 unsound｜见证 3 条｜发现 3 条）

── 会改变结论的发现（3）──────────────────────────────
  [错误] IDP101 replay-different-payload（绑定层）
      同键 k-1 的第二个请求携带不同请求体（{"amount":100} → {"amount":999}），却被当成重试：直接重放 r1 的 201 响应（executed=false），处理器没有再次执行 —— 新请求体的副作用从未发生（根因 dial：fingerprint.mode；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":999} @10s → 201 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）
  [错误] IDP111 cross-tenant-replay（隔离层）
      租户 t-a 用键 k-1 建立的记录被租户 t-b 用同一把键命中：重放 r1 的 201 响应、处理器没有执行（根因 dial：key.scopeTenant；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-b POST /orders 键=k-1 请求体={"amount":100} @10s → 201 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）
  [错误] IDP121 late-retry-reexecutes（时序层）
      ttlSeconds=10 短于 retryWindowSeconds=300：第 11 秒的晚到重试（仍在重试窗口内）发现记录已过期 → 再次执行处理器（共执行 2 次）（根因 dial：record.ttlSeconds；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @11s → 201 已执行
      归因：只把该 dial 改回默认值，该见证消失（受控）

退出码：1
```

### 跨路由重放 + `--verbose`（追加见证类型与根因 dial）

```console
$ node bin/idemprint.mjs audit examples/fixtures/cross-route-replay.json --verbose
策略：记录键与指纹都不含路由：同键跨路由重放
结论：✘ violation（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] IDP102 cross-route-replay（绑定层）
      同键 k-1 从路由 /orders 发到 /refunds（请求体相同），命中同一记录并重放 r1 的 201 响应 —— 另一条路由的处理器没有执行（根因 dial：key.scopeRoute；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /refunds 键=k-1 请求体={"amount":100} @10s → 201 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）
      见证类型：cross-route-replay
      根因 dial：key.scopeRoute

退出码：1
```

### 既有违规又有 opaque：违规优先

```console
$ node bin/idemprint.mjs audit examples/fixtures/violation-plus-opaque.json
策略：既有可复现违规又有 opaque dial：违规优先
结论：✘ violation（结构证明 unsound｜见证 1 条｜发现 2 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] IDP101 replay-different-payload（绑定层）
      同键 k-1 的第二个请求携带不同请求体（{"amount":100} → {"amount":999}），却被当成重试：直接重放 r1 的 201 响应（executed=false），处理器没有再次执行 —— 新请求体的副作用从未发生（根因 dial：fingerprint.mode；只把该 dial 改回默认值，该见证消失）
      轨迹：
      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行
      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":999} @10s → 201 重放自 r1（未执行）
      归因：只把该 dial 改回默认值，该见证消失（受控）

── 模型外行为与弃权（1）────────────────────────────
  [未决] IDP150 opaque-dial（元层）
      策略声明了模型外行为：replay

  声明为 opaque 的 dial：replay
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：1
```

### 只看结论（`--quiet`，退出码行仍保留）

```console
$ node bin/idemprint.mjs audit examples/fixtures/sound.json --quiet
结论：sound
退出码：0
```

### 规则码总表

```console
$ node bin/idemprint.mjs rules; echo "退出码：$?"
规则码总表（按层级）

── binding ──
  IDP101 [error] replay-different-payload
      fingerprint.mode=none：同一把键配不同请求体时没有指纹可对，被当成重复请求并重放第一次的响应（新请求体的副作用从未发生）
  IDP102 [error] cross-route-replay
      键作用域不含路由且指纹也不覆盖路由：同一把键 + 相同请求体发到另一条路由，命中同一记录并重放另一条路由的响应
  IDP103 [error] fingerprint-bypass
      指纹算不出来时跳过比对（onUncomputable=skip-check）：把 Content-Type 换成非 JSON 即可绕过指纹，不同请求体被当成重试
  IDP104 [error] raw-fingerprint-false-conflict
      fingerprint.mode=raw：语义相同的 JSON 重试（键序 / 空白不同）字节不同 → 指纹不匹配 → 合法重试被判冲突拒绝

── isolation ──
  IDP111 [error] cross-tenant-replay
      键作用域不含租户：另一租户用同一把键 + 同一请求体命中第一租户的记录，重放第一租户的响应
  IDP112 [warning] key-normalization-collapse
      键规范化（trim / casefold）把两个不同的键值折叠成同一把记录键：第二个请求被当成重试（可能是刻意约定，故只作提示）

── retention ──
  IDP121 [error] late-retry-reexecutes
      记录保留 TTL 短于客户端重试窗口：窗口内的晚到重试发现记录已过期，再次执行处理器（二次副作用）
  IDP122 [error] concurrent-double-execute
      storeInFlight=no：并发同键请求在记录写入前都通过了检查，两个请求各执行一次处理器（二次副作用）
  IDP123 [error] duplicate-reexecutes
      replay=re-execute：顺序重试虽被识别为重复，却仍然再次执行处理器（二次副作用）
  IDP124 [error] missing-key-unprotected
      missingKey=proceed：缺键请求直接执行处理器；客户端重试时若同样缺键，副作用执行两次（幂等保护静默失效）

── conformance ──
  IDP131 [warning] mismatch-status-nonstandard
      同键异请求的拒绝状态码不是 422（用了 409 或 400）：409 与「原请求处理中」冲突、400 与「缺头」冲突，客户端无法区分「稍后重试」与「永不重试」
  IDP132 [warning] cached-error-sticky
      storeErrors=yes：首次 5xx 也被写进记录，重试窗口内永远重放同一个错误响应（瞬时故障被粘住）

── meta ──
  IDP150 [unproven] opaque-dial
      某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权
  IDP151 [unproven] proof-witness-contradiction
      结构证明与真实求值器互相矛盾（证明说不成立但造不出见证 / 发现缺少对应形态的见证 / 见证复现了违规但证明说 sound）

共 14 条规则码。
退出码：0
```

### 解释单条规则码

```console
$ node bin/idemprint.mjs explain IDP101; echo "退出码：$?"
IDP101 — replay-different-payload

层级：binding
严重度：error
是否说明「幂等契约被破坏」：是

含义：
  fingerprint.mode=none：同一把键配不同请求体时没有指纹可对，被当成重复请求并重放第一次的响应（新请求体的副作用从未发生）

判据：
  必须构造出 replayed-different-body 形态的见证（一条具体请求轨迹真跑求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。
退出码：0
```

### 机器可读输出

`--format json` 返回固定键序 `{ schema, policy, verdict, exitCode, proof, witnessCount, opaqueDials, findings }`；
`--format markdown` / `md` 输出 Markdown 报告（义务表 + 发现表 + 可复现轨迹）；
`--verbose` 在每条见证下追加 `见证类型：…` 与 `根因 dial：…` 两行（不改变结论与退出码）。

---

## 6. 依赖清单与部署

| 项 | 值 |
|---|---|
| 运行时依赖 | **无**（`dependencies` 为空） |
| 开发依赖 | **无**（测试用内置 `node:test`） |
| 运行时 | Node.js ≥ 20.6（纯 ESM，`node:` 前缀内置模块） |
| 网络 | 不需要，全部离线 |
| 安装 | 不需要 `npm install`；或 `npm i -g idemprint` / `npx idemprint` |
| 入口 | `bin/idemprint.mjs`（CLI）；`src/index.mjs`（库，66 个导出） |
| 库导出 | `.`（全部）、`./policy`、`./audit`、`./rules` |

部署形态：单目录拷走即可运行；也可作为 npm 包发布或放进 CI 里对策略文件做门禁（退出码 0 / 1 / 3 直接可用）。

---

## 7. 测试与门禁

**121 个用例**（`node:test`，零依赖）。七道门禁一次跑完：

```bash
npm run gates     # test → sync → check:readme → mutate → stress → crosscheck → demo
```

| 门禁 | 命令 | 检查什么 |
|---|---|---|
| ① 单元测试 | `npm test` | 121 个用例：11 个测试文件覆盖 verdict / rules / canon / policy / engine / proof / witness / audit / report / cli / index |
| ② 规则同步 + 分层 | `npm run sync` | 14 条规则码在 rules / witness / audit / README 四处一致；`src/` 13 个模块的实际 import 方向与 `ARCHITECTURE.md` 分层表逐条一致；13 条需夹具触发的规则码全部被 22 份合法夹具命中 |
| ③ README 对账 | `npm run check:readme` | 10 个 ```console 块真跑、输出逐字节一致、末行退出码一致；用例数三向对齐（文档 = 静态 `test(` = 实跑 `# tests`）；项目树 sha256 前后一致 |
| ④ 变异测试 | `npm run mutate` | 206 条源码变异必须全部被指定用例杀死；13 条对账脚本受控实验必须全部被抓（存活 / 指错 / 无效 / 漏检都为 0） |
| ⑤ 确定性压测 | `npm run stress` | 119 条命令 × 3 轮逐字节相同（238 次比对）；库级重跑 29 项一致；受控实验 5 项（比对器会红、换 `cwd`/`TMPDIR` 不变） |
| ⑥ 外部对账 | `npm run crosscheck` | RFC 8785 示例向量 2/2 逐字节一致；`canonicalJson` 性质 24 值 × 4 项 + 2^53 边界 79 次；SHA-256 向量 3/3；Content-Type 表 21/21；`computeFingerprint` 语义 15/15；参考状态机 13824 份策略 × 6 条轨迹 = 331776 个请求逐字段一致；22 份夹具 / 21 条见证复核（语义谓词 21/21）；受控实验 4 项 |
| ⑦ 演示 | `npm run demo` | 8 个场景（三种结论）端到端断言，输出「8 个场景全过」 |

---

## 8. 设计取舍与已知边界

- **只判策略文本能判的事**：11 个枚举 dial 任一取 `opaque` → `IDP150`、结论 `unproven`（退出码 3），不冒充 `sound`；`opaque` dial 不参与见证搜索。
- **指纹规范化对齐 RFC 8785（JCS）**：键按 UTF-16 码元升序、无空白、数字用 `JSON.stringify` 口径；`1.0` 与 `1`、`1e2` 与 `100` 规范成同一串，非有限数字抛 `TypeError`。
- **JS 数字边界**：`JSON.parse` 会把超过 2^53 的整数折叠（`9007199254740993` → `9007199254740992`），因此「只在 2^53 以上整数不同的两个请求体」会被算成同一指纹 —— 这是运行时边界，外部对账的 2^53 边界实验（79 次）如实记录，不假装没有。
- **`canonical` 只接受 JSON Content-Type**（`application/json` 或 `+json` 后缀，忽略大小写与参数）；非 JSON 或解析失败走 `onUncomputable`（默认 `reject` 400）。`onUncomputable` 只在 `canonical` 下有意义。
- **`raw` 逐字节哈希**（可选带「方法 路由\n」前缀）：键序 / 空白不同即不同指纹 → 合法重试被判冲突（`IDP104`）。
- **记录键用 NUL 分隔三段**（租户、方法+路由、键）：键里含 NUL 也不会与更短的键串段。
- **TTL 语义**：`at - createdAt <= ttlSeconds` 仍有效，超过才过期；`ttlSeconds < retryWindowSeconds` 结构证明判 unsound（`IDP121`），见证取「TTL + 1 秒的晚到重试」复现。
- **in-flight**：`storeInFlight=yes` 时处理器执行期间记录已存在，期间同键请求得 409 不执行；`storeErrors=no`（默认）时 5xx 不写记录，`yes` 时连 5xx 一起写 → 重试重放同一错误（`IDP132` 只提示）。
- **不跑真实 HTTP、不实现中间件、不读数据库**：`simulate` 是确定性离散事件状态机（按 `at` 排序，`finishAt <= t` 结清），只判策略声明；`--verbose` 只多印两行，不改变结论。
- **不检查的东西**：键的熵与长度、并发时钟漂移、分布式存储一致性、租户 / 路由的语义 —— 这些超出策略文本，不在模型内。
- **`IDP151` 只由变异 / 注入触发**：正常输入下 `crossCheck` 在每份夹具上都返回 `null`（两层证据一致）。

---

## 9. 目录结构

```
idemprint/
├── bin/idemprint.mjs          CLI 入口
├── src/
│   ├── version.mjs            版本
│   ├── errors.mjs             UsageError / PolicyError
│   ├── verdict.mjs            三值结论、退出码、严重度 → 结论
│   ├── rules.mjs              14 条规则码、5 层、finding()
│   ├── canon.mjs              canonicalJson、sha256Hex、Content-Type、computeFingerprint
│   ├── policy.mjs             idemprint.policy.v1 校验、默认值、opaqueDials
│   ├── engine.mjs             确定性离散事件求值器 simulate / recordKeyOf / normalizeKey
│   ├── proof.mjs              结构证明：12 条义务 + OPAQUE-<dial>
│   ├── witness.mjs            12 条专用探针、受控归因（controlled / masked）
│   ├── audit.mjs              发现合成 + crossCheck 三段核对
│   ├── report.mjs             text / json / markdown 渲染
│   ├── cli.mjs                参数、载入、run()、rules / explain
│   └── index.mjs              公开 API（66 个导出）
├── examples/
│   ├── demo.mjs               8 个场景演示
│   └── fixtures/*.json        30 个夹具（合法 22 + 非法 8）
├── test/*.test.mjs            121 个用例（11 个文件 + helpers.mjs）
├── scripts/
│   ├── check-rules-sync.mjs   门禁②
│   ├── check-readme-commands.mjs 门禁③
│   ├── mutate.mjs             门禁④
│   ├── stress.mjs             门禁⑤
│   └── crosscheck.mjs         门禁⑥
├── ARCHITECTURE.md            分层、两层证据、数据流、门禁
├── README.md
└── LICENSE                    MIT
```

## 10. 许可

MIT © 2026 LanYangYangCN
