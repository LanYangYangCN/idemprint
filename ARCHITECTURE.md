# idemprint 架构说明

idemprint 审一份**幂等键 + 请求指纹策略**（`idempotency-key` + request fingerprint）声明的键绑定语义：
同一把 `Idempotency-Key` 被第二个不同请求（请求体 / 租户 / 路由 / Content-Type / 时间窗）复用时，
会不会被误绑、重放错误响应、二次执行，或把合法重试判成冲突。每条「不成立」的结论都必须给出
**具体请求轨迹**并由**真实求值器**复现；超出模型（`opaque`）或两层证据矛盾的判定**弃权（unproven）**，
绝不冒充 `sound`。零运行时依赖，离线。

## 1. 分层与依赖方向

依赖只能向下，且必须落在「允许 import」列内 —— 这张表由 `npm run sync` 解析 `src/` 的实际
`import` 方向逐条核对（铁律 164：分层必须由门禁解析断言，否则只是文字）。

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules, canon | （无内部依赖） |
| L1 | policy, engine | L0 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

实际 import 关系（由门禁核对）：

- `policy` → `errors`
- `engine` → `canon`
- `proof` → `policy`
- `witness` → `engine`
- `audit` → `proof`, `witness`, `rules`, `verdict`, `policy`
- `report` → `rules`, `verdict`
- `cli` → `policy`, `audit`, `report`, `verdict`, `errors`, `version`, `rules`
- `index` → 其余全部模块

关键边界：`proof.mjs` **不 import** `engine.mjs` / `witness.mjs`（结构证明不生成任何请求），
`witness.mjs` 只通过 `engine.simulate` 观测结果、不读内部记录表。两条证据路径互不调用。

## 2. 两层独立证据

| 层 | 模块 | 看什么 | 绝不做什么 |
|---|---|---|---|
| 结构证明 | `proof.mjs` | 只读策略 dial 之间的结构性关系，推导 12 条义务的 `sound / unsound / warning / unproven` | 不生成请求、不 import 求值器与见证层 |
| 见证层 | `witness.mjs` | 12 条专用探针构造具体请求轨迹，真跑 `engine.simulate`，只在观测结果成立时出见证 | 不做 dial 推导，只信求值器的观测 |

每条见证都带**受控实验归因**：只把根因 dial 改回默认（安全）值，该见证必须消失 → `necessity='controlled'`；
若原策略上被别的 dial 遮蔽（例如 `replay=re-execute` 让重复请求不再重放），则把其它偏离 dial
全部隔离后仍能独立复现 → `necessity='masked'`，见证在隔离后的策略上复现。

`audit.mjs` 的 `crossCheck()` 做三段核对，任一段不一致就发 `IDP151` 并弃权（`unproven`）：

1. 结构证明判 `unsound / warning` 的每条义务，见证层必须造出对应规则码的见证（证明过宽或探针缺失 → 矛盾）；
2. 每条带 `witnessKind` 的规则码发现，必须存在一条**同形态**的见证；
3. 见证层复现了 `breach` 级违规，但结构证明判 `sound` → 证明漏了。

「策略有问题（violation）」与「证据无效（unproven）」因此是两种分开报告的结论。

## 3. 义务表（结构证明产出什么）

`provePolicy(policy)` 返回 `{ status, obligations[], opaqueDials[] }`。每条义务
`{ id, claim, status, detail }`，`status ∈ sound / unsound / warning / unproven`。
每个 `opaque` dial 另生成一条 `OPAQUE-<dial>`（`unproven`）。

| 义务 id | claim | 触发偏离的 dial | 规则码 | 严重度 |
|---|---|---|---|---|
| `B-BODY` | 同键不同请求体不会被当成重试 | `fingerprint.mode=none` | IDP101 | error |
| `B-ROUTE` | 同键跨路由不会重放另一条路由的响应 | `key.scopeRoute=omitted` 且 `fingerprint.coversRoute=no` | IDP102 | error |
| `B-BYPASS` | 指纹算不出来时不会跳过比对 | `fingerprint.onUncomputable=skip-check`（canonical） | IDP103 | error |
| `B-CANON` | 指纹规范化不会把同一逻辑请求判成不同 | `fingerprint.mode=raw` | IDP104 | error |
| `I-TENANT` | 不同租户不共享幂等记录 | `key.scopeTenant=omitted` | IDP111 | error |
| `I-NORMALIZE` | 键规范化不会把不同键折叠成同一把 | `key.normalize=trim / casefold` | IDP112 | warning |
| `R-TTL` | 记录保留覆盖客户端重试窗口 | `record.ttlSeconds < retryWindowSeconds` | IDP121 | error |
| `R-CONCURRENT` | 并发同键请求不会各执行一次 | `record.storeInFlight=no` | IDP122 | error |
| `R-REPLAY` | 重复请求不会再次执行处理器 | `replay=re-execute` | IDP123 | error |
| `R-MISSING` | 缺键请求不会被静默放行 | `missingKey=proceed` | IDP124 | error |
| `C-MISMATCH-STATUS` | 同键异请求的拒绝状态码可区分于并发与缺头 | `fingerprint.mismatchStatus=409 / 400` | IDP131 | warning |
| `C-ERROR-CACHE` | 错误响应不会被写进记录 | `record.storeErrors=yes` | IDP132 | warning |

不生成义务、单独登记为弃权的情况：

- **opaque**（IDP150）：任一枚举 dial 写成 `"opaque"` —— 该处行为不在模型内，相关义务判 `unproven`；
- **两层矛盾**（IDP151）：`crossCheck()` 发现矛盾 —— 仅变异 / 注入测试触发。

## 4. 结论与退出码

`verdict.mjs` 是唯一的结论来源（铁律 133：结论逻辑在可 import 的模块里）：

- `DECIDING_SEVERITIES = ['critical', 'error', 'unproven']` 才改变结论；`warning` 只进报告「提示」分栏；
- 有 `violation` → 退出码 1；否则有 `unproven` → 退出码 3；否则 `sound` → 退出码 0；
- 用法 / 策略结构错误 → 退出码 2（`UsageError` / `PolicyError`，绝不静默回落）。

退出码行由 `report.mjs` 统一追加为输出的最后一行，`--quiet` 也保留（铁律 128 / 165）。

## 5. 数据流

```
policy.json
  │  validatePolicy()            L1 policy.mjs：schema / 字段白名单 / 枚举 / 正整数
  ▼
policy { schema, name, key, fingerprint, record, missingKey, replay }
  │
  ├─► provePolicy()              L2 proof.mjs（只读 dial）
  │     ├─ opaqueDials()         每个 opaque dial → OPAQUE-<dial>（unproven）
  │     └─ 12 条义务 → sound / unsound / warning / unproven → proof.status
  ▼
proof { status, obligations[], opaqueDials[] }
  │
  ├─► collectWitnesses()         L2 witness.mjs（构造轨迹，真跑求值器）
  │     ├─ 12 条专用探针：只在该 dial 偏离时构造具体请求轨迹
  │     ├─ simulate()            L1 engine.mjs：按事件时间线逐请求求值
  │     ├─ check()               只看观测结果（executed / status / outcome / replayedFrom）
  │     └─ necessityOf()         resetDial → controlled；否则 isolateDial → masked
  ▼
witnesses[] { code, message, witness { kind, rootDial, necessity, trace[], results[] } }
  │
  ├─► auditPolicy()              L3 audit.mjs：发现合成 + crossCheck() 三段核对 → findings[] + verdict
  ▼
result { policy, proof, witnesses, findings, opaqueDials, verdict }
  │
  ├─► render()                   L4 report.mjs：text / json / markdown / md
  └─► run()                      L5 cli.mjs：参数、文件载入、退出码
```

## 6. 各模块职责

| 模块 | 层 | 职责 |
|---|---|---|
| `version.mjs` | L0 | `VERSION` |
| `errors.mjs` | L0 | 两类错误：`UsageError`（`ERR_USAGE`）、`PolicyError`（`ERR_POLICY`） |
| `verdict.mjs` | L0 | 三值结论、退出码表、`effectOfSeverity`、`verdictFromFindings`、`exitCodeForVerdict`、`combineProofStatuses` |
| `rules.mjs` | L0 | 14 条规则码、5 层、严重度表、`BREACH_CODES`、`WITNESS_KINDS`、`finding()`（未登记规则码直接抛错） |
| `canon.mjs` | L0 | `canonicalJson`（键按码元升序、无空白）、`sha256Hex`、`isJsonContentType`、`computeFingerprint`（canonical / raw / none） |
| `policy.mjs` | L1 | `idemprint.policy.v1` 校验与归一：schema、字段白名单、枚举、正整数 TTL、`opaqueDials()` |
| `engine.mjs` | L1 | 确定性求值器：`normalizeKey`、`recordKeyOf`、`fingerprintPolicyOf`、`simulate`（事件时间线、TTL、in-flight 占位、错误缓存） |
| `proof.mjs` | L2 | 结构证明：12 条义务 + opaque 义务，给出 `proof.status`（sound / unsound / unproven） |
| `witness.mjs` | L2 | `KIND_OF_CODE`、12 条专用探针、`isDeviant / resetDial / isolateDial`、受控实验归因、`collectWitnesses` |
| `audit.mjs` | L3 | `auditPolicy()` 合成发现与结论；`crossCheck()` 三段一致性核对 |
| `report.mjs` | L4 | 四种输出：`text`（分栏 + 退出码行）、`json`（固定键序）、`markdown` / `md`；`--verbose` 追加见证形态 |
| `cli.mjs` | L5 | `parseArgs`、`loadPolicy`、`run`（返回 `{stdout, exitCode}`，不直接打印）、`rules` / `explain` 渲染、`USAGE` |
| `index.mjs` | L6 | 公开 API 入口（66 个导出） |

## 7. 确定性约定

- **无时间、无随机、无网络**：报告里没有时间戳、没有临时路径、没有哈希顺序依赖；`npm run stress` 对
  全部命令 × 3 轮逐字节比对，并换 `cwd` / `TMPDIR` 重跑验证不变。
- **事件时间线**：请求按 `at` 升序（同 `at` 按输入顺序）处理，处理每个请求前先把 `finishAt <= at`
  的完成事件按 `finishAt`、序号结清 —— 并发语义完全由输入决定。
- **指纹**：`canonical` 用 `canonicalJson`（键按 UTF-16 码元升序、无空白、数字用 ECMAScript 数字格式），
  `coversRoute=yes` 时把 `方法 路由\n` 作为前缀一起哈希；`raw` 逐字节哈希原始请求体。
- **见证只信求值器**：每条探针的 `check()` 只看 `simulate()` 的观测结果，不看内部记录表。
- **归因必须受控**：`necessity='controlled'` 要求「只把根因 dial 改回默认值，该见证消失」；
  否则退到隔离复现（`masked`），两条都不成立就不出见证。

## 8. 门禁

| 脚本 | 看什么 |
|---|---|
| `npm test` | 121 个用例（`node:test`，零依赖） |
| `npm run sync` | 规则码在 rules / witness / audit / README 四处一致；`src/` 实际 import 与本文第 1 节分层表一致 |
| `npm run check:readme` | README 每个 ```console 块真跑、逐字节一致、末行退出码一致；用例数三向对齐（文档 = 静态 `test(` = 实跑 `# tests`）；项目树 sha256 前后一致 |
| `npm run mutate` | 源码变异必须全部被指定用例杀死；对账脚本受控实验必须全部被抓 |
| `npm run stress` | 全部命令 × 3 轮逐字节相同；库级重跑一致；受控实验（比对器会红、换 `cwd`/`TMPDIR` 不变） |
| `npm run crosscheck` | `canonicalJson` vs RFC 8785 示例向量；`computeFingerprint` 往返与语义恒等式；`simulate` vs 独立重写的参考状态机；受控实验 |
| `npm run demo` | 8 个场景（三种结论）端到端断言 |
| `npm run gates` | 依次跑完以上全部门禁 |
