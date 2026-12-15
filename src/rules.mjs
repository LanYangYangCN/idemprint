// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条规则码必须配一个**能把它单独隔离出来**的夹具（examples/fixtures 里各有一条），
//      且该夹具的发现集合里只有这一条，能写出一条 expect 断言。
//   ② 严重度只有两档会改变结论：`error` / `critical`。`warning` 是**提示**，
//      不改变结论（否则状态码不标准 / 缓存了 5xx 这类合规问题会把 sound 的策略误判成 violation，
//      铁律 28/91）。
//   ③ 故意**不收**的观察（无法隔离或无法给出可复现轨迹）：
//      · 键的长度 / 字符集限制（草案只要求 opaque 值，长短不构成契约破坏）；
//      · 响应的 body 具体内容（本工具只看「是否执行 / 重放自谁 / 状态码」）；
//      · 客户端是否真的会重试（那是客户端行为，不在被审策略的声明范围内）。

export const LAYERS = ['binding', 'isolation', 'retention', 'conformance', 'meta'];

export const LAYER_LABELS = {
  binding: '绑定层 —— 同一把键配不同请求时会不会被误绑 / 误重放',
  isolation: '隔离层 —— 跨租户、跨路由与键规范化的作用域',
  retention: '时序层 —— 记录过期、并发与重复请求的执行语义',
  conformance: '合规层 —— 状态码与错误缓存（只提示，不改变结论）',
  meta: '元层 —— 超出模型或两层证据矛盾时弃权',
};

// 全部合法严重度（含不改变结论的 warning）。index.mjs 对外导出这个表，测试里逐项断言。
export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];

// 会改变结论的严重度。warning 只进报告、不进结论。
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 只在变异 / 注入测试里触发。
// breach: true 表示这条规则本身说明「被声明的幂等契约被破坏」（结论 violation）。
// witnessKind: 该规则码的发现必须伴随的见证形态（交叉核对会验形态）。
export const RULES = [
  // ── 绑定层 ────────────────────────────────────────────────────
  { code: 'IDP101', layer: 'binding', severity: 'error', title: 'replay-different-payload', summary: 'fingerprint.mode=none：同一把键配不同请求体时没有指纹可对，被当成重复请求并重放第一次的响应（新请求体的副作用从未发生）', witness: 'fixture', breach: true, witnessKind: 'replayed-different-body' },
  { code: 'IDP102', layer: 'binding', severity: 'error', title: 'cross-route-replay', summary: '键作用域不含路由且指纹也不覆盖路由：同一把键 + 相同请求体发到另一条路由，命中同一记录并重放另一条路由的响应', witness: 'fixture', breach: true, witnessKind: 'cross-route-replay' },
  { code: 'IDP103', layer: 'binding', severity: 'error', title: 'fingerprint-bypass', summary: '指纹算不出来时跳过比对（onUncomputable=skip-check）：把 Content-Type 换成非 JSON 即可绕过指纹，不同请求体被当成重试', witness: 'fixture', breach: true, witnessKind: 'fingerprint-skipped' },
  { code: 'IDP104', layer: 'binding', severity: 'error', title: 'raw-fingerprint-false-conflict', summary: 'fingerprint.mode=raw：语义相同的 JSON 重试（键序 / 空白不同）字节不同 → 指纹不匹配 → 合法重试被判冲突拒绝', witness: 'fixture', breach: true, witnessKind: 'false-conflict' },

  // ── 隔离层 ────────────────────────────────────────────────────
  { code: 'IDP111', layer: 'isolation', severity: 'error', title: 'cross-tenant-replay', summary: '键作用域不含租户：另一租户用同一把键 + 同一请求体命中第一租户的记录，重放第一租户的响应', witness: 'fixture', breach: true, witnessKind: 'cross-tenant-replay' },
  { code: 'IDP112', layer: 'isolation', severity: 'warning', title: 'key-normalization-collapse', summary: '键规范化（trim / casefold）把两个不同的键值折叠成同一把记录键：第二个请求被当成重试（可能是刻意约定，故只作提示）', witness: 'fixture', breach: false, witnessKind: 'key-collapsed' },

  // ── 时序层 ────────────────────────────────────────────────────
  { code: 'IDP121', layer: 'retention', severity: 'error', title: 'late-retry-reexecutes', summary: '记录保留 TTL 短于客户端重试窗口：窗口内的晚到重试发现记录已过期，再次执行处理器（二次副作用）', witness: 'fixture', breach: true, witnessKind: 'late-retry-executed' },
  { code: 'IDP122', layer: 'retention', severity: 'error', title: 'concurrent-double-execute', summary: 'storeInFlight=no：并发同键请求在记录写入前都通过了检查，两个请求各执行一次处理器（二次副作用）', witness: 'fixture', breach: true, witnessKind: 'concurrent-double-exec' },
  { code: 'IDP123', layer: 'retention', severity: 'error', title: 'duplicate-reexecutes', summary: 'replay=re-execute：顺序重试虽被识别为重复，却仍然再次执行处理器（二次副作用）', witness: 'fixture', breach: true, witnessKind: 'duplicate-reexecuted' },
  { code: 'IDP124', layer: 'retention', severity: 'error', title: 'missing-key-unprotected', summary: 'missingKey=proceed：缺键请求直接执行处理器；客户端重试时若同样缺键，副作用执行两次（幂等保护静默失效）', witness: 'fixture', breach: true, witnessKind: 'missing-key-executed' },

  // ── 合规层（只提示，不改变结论）──────────────────────────────
  { code: 'IDP131', layer: 'conformance', severity: 'warning', title: 'mismatch-status-nonstandard', summary: '同键异请求的拒绝状态码不是 422（用了 409 或 400）：409 与「原请求处理中」冲突、400 与「缺头」冲突，客户端无法区分「稍后重试」与「永不重试」', witness: 'fixture', breach: false, witnessKind: 'mismatch-status' },
  { code: 'IDP132', layer: 'conformance', severity: 'warning', title: 'cached-error-sticky', summary: 'storeErrors=yes：首次 5xx 也被写进记录，重试窗口内永远重放同一个错误响应（瞬时故障被粘住）', witness: 'fixture', breach: false, witnessKind: 'cached-error' },

  // ── 元层 ──────────────────────────────────────────────────────
  { code: 'IDP150', layer: 'meta', severity: 'unproven', title: 'opaque-dial', summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权', witness: 'fixture', breach: false, witnessKind: null },
  { code: 'IDP151', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与真实求值器互相矛盾（证明说不成立但造不出见证 / 发现缺少对应形态的见证 / 见证复现了违规但证明说 sound）', witness: 'mutation', breach: false, witnessKind: null },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「被声明的幂等契约被破坏」的规则码。
// 只含**会改变结论**且 breach=true 的码：这些码出现时必须伴随一条已复现的见证，否则两层证据矛盾（IDP151）。
export const BREACH_CODES = new Set(
  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

// 全部见证形态。witness.mjs 的 KIND_OF_CODE 必须与此一致（sync 门禁核对）。
export const WITNESS_KINDS = [
  'replayed-different-body', 'cross-route-replay', 'fingerprint-skipped', 'false-conflict',
  'cross-tenant-replay', 'key-collapsed',
  'late-retry-executed', 'concurrent-double-exec', 'duplicate-reexecuted', 'missing-key-executed',
  'mismatch-status', 'cached-error',
];

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
