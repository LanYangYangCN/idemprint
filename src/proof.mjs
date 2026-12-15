// L2：结构证明 —— 只读策略 dial，不生成任何请求、不 import 求值器（engine）与见证搜索（witness）。
//
// 它只从 dial 之间的结构性关系推导：这份策略声明的幂等契约有没有结构性缺口。
// 输出 { status: 'sound' | 'unsound' | 'unproven', obligations[], opaqueDials[] }。
// 与 witness.mjs（构造具体轨迹真跑求值器）是两条独立证据；audit.crossCheck 要求两层同向，否则 IDP151 弃权。
//
// 义务状态有四种：
//   sound     该义务成立；
//   unsound   结构性缺口：必有反例轨迹（见证层应能复现）；
//   warning   提示级偏离：不改变契约的键绑定安全性，只进提示（不改变结论）；
//   unproven  dial 被声明为 opaque，无法证明。
import { opaqueDials } from './policy.mjs';

export function provePolicy(policy) {
  const obligations = [];
  const add = (id, claim, status, detail) => obligations.push({ id, claim, status, detail });
  const opaque = opaqueDials(policy);

  // ── OPAQUE 义务 ───────────────────────────────────────────────
  for (const d of opaque) {
    add(`OPAQUE-${d}`, `${d} 的行为已声明`, 'unproven', `${d} 标为 opaque：该处行为未声明，无法证明`);
  }

  const k = policy.key;
  const f = policy.fingerprint;
  const r = policy.record;

  // ── B-BODY：同键不同请求体不会被当成重试 ─────────────────────
  if (f.mode === 'none') {
    add('B-BODY', '同键不同请求体不会被当成重试', 'unsound', 'fingerprint.mode=none：不计算指纹，同一把键配不同请求体被当成重复请求（按重复处理、重放第一次的响应），请求体的差异永远检测不到');
  } else if (f.mode === 'opaque') {
    add('B-BODY', '同键不同请求体不会被当成重试', 'unproven', 'fingerprint.mode 标为 opaque：是否计算指纹未声明');
  } else {
    add('B-BODY', '同键不同请求体不会被当成重试', 'sound', `fingerprint.mode=${f.mode}：同一把键配不同请求体时指纹不同 → 判冲突，不返回原结果`);
  }

  // ── B-ROUTE：同键跨路由不会重放另一条路由的响应 ───────────────
  if (k.scopeRoute === 'omitted' && f.coversRoute === 'no') {
    add('B-ROUTE', '同键跨路由不会重放另一条路由的响应', 'unsound', 'key.scopeRoute=omitted 且 fingerprint.coversRoute=no：记录键与指纹都不含路由，同一把键 + 相同请求体发到另一条路由会命中同一记录并重放');
  } else if (k.scopeRoute === 'opaque' || f.coversRoute === 'opaque') {
    add('B-ROUTE', '同键跨路由不会重放另一条路由的响应', 'unproven', 'key.scopeRoute 或 fingerprint.coversRoute 标为 opaque：路由是否参与隔离未声明');
  } else if (k.scopeRoute === 'omitted') {
    add('B-ROUTE', '同键跨路由不会重放另一条路由的响应', 'sound', 'key.scopeRoute=omitted，但 fingerprint.coversRoute=yes：跨路由复用同一把键会因指纹含路由而判冲突（不重放）');
  } else {
    add('B-ROUTE', '同键跨路由不会重放另一条路由的响应', 'sound', 'key.scopeRoute=included：记录键含方法 + 路由，跨路由天然落在不同记录');
  }

  // ── B-BYPASS：指纹算不出来时不会跳过比对 ─────────────────────
  if (f.mode === 'canonical' && f.onUncomputable === 'skip-check') {
    add('B-BYPASS', '指纹算不出来时不会跳过比对', 'unsound', 'fingerprint.mode=canonical 且 onUncomputable=skip-check：把 Content-Type 换成非 JSON（或让请求体解析失败）指纹就算不出来，于是跳过比对、按重复处理');
  } else if (f.onUncomputable === 'opaque' || f.mode === 'opaque') {
    add('B-BYPASS', '指纹算不出来时不会跳过比对', 'unproven', 'fingerprint.onUncomputable 或 fingerprint.mode 标为 opaque：算不出指纹时的处置未声明');
  } else {
    add('B-BYPASS', '指纹算不出来时不会跳过比对', 'sound', `fingerprint.mode=${f.mode}、onUncomputable=${f.onUncomputable}：算不出指纹时不会按重复处理`);
  }

  // ── B-CANON：指纹规范化不会把同一逻辑请求判成不同 ─────────────
  if (f.mode === 'raw') {
    add('B-CANON', '指纹规范化不会把同一逻辑请求判成不同', 'unsound', 'fingerprint.mode=raw：按原始字节比对，同一份 JSON 的键序 / 空白差异会让指纹不同 → 合法重试被判冲突');
  } else if (f.mode === 'opaque') {
    add('B-CANON', '指纹规范化不会把同一逻辑请求判成不同', 'unproven', 'fingerprint.mode 标为 opaque：指纹是否规范化未声明');
  } else {
    add('B-CANON', '指纹规范化不会把同一逻辑请求判成不同', 'sound', `fingerprint.mode=${f.mode}：${f.mode === 'none' ? '不计算指纹，不会出现假冲突' : '按规范化 JSON 比对，键序与空白不影响指纹'}`);
  }

  // ── I-TENANT：不同租户不共享幂等记录 ─────────────────────────
  if (k.scopeTenant === 'omitted') {
    add('I-TENANT', '不同租户不共享幂等记录', 'unsound', 'key.scopeTenant=omitted：记录键不含租户，另一租户用同一把键 + 相同请求体会命中第一租户的记录并重放其响应');
  } else if (k.scopeTenant === 'opaque') {
    add('I-TENANT', '不同租户不共享幂等记录', 'unproven', 'key.scopeTenant 标为 opaque：租户是否参与隔离未声明');
  } else {
    add('I-TENANT', '不同租户不共享幂等记录', 'sound', 'key.scopeTenant=included：记录键含租户，不同租户的键互不可见');
  }

  // ── I-NORMALIZE：键规范化不会把不同键折叠成同一把（提示级）───
  if (k.normalize === 'casefold' || k.normalize === 'trim') {
    add('I-NORMALIZE', '键规范化不会把不同键折叠成同一把', 'warning', `key.normalize=${k.normalize}：两个不同的键值会被折叠成同一把记录键（草案 §2.2：除非另行声明，键值只有逐字符相等才算同一把）；若客户端依赖键值区分请求会得到重放而非新执行`);
  } else if (k.normalize === 'opaque') {
    add('I-NORMALIZE', '键规范化不会把不同键折叠成同一把', 'unproven', 'key.normalize 标为 opaque：键规范化方式未声明');
  } else {
    add('I-NORMALIZE', '键规范化不会把不同键折叠成同一把', 'sound', 'key.normalize=exact：键值逐字符相等才算同一把（草案 §2.2 默认口径）');
  }

  // ── R-TTL：记录保留覆盖客户端重试窗口 ────────────────────────
  if (r.ttlSeconds < r.retryWindowSeconds) {
    add('R-TTL', '记录保留覆盖客户端重试窗口', 'unsound', `record.ttlSeconds=${r.ttlSeconds} < retryWindowSeconds=${r.retryWindowSeconds}：记录在客户端仍可能重试的窗口内就过期，晚到重试会再次执行处理器`);
  } else {
    add('R-TTL', '记录保留覆盖客户端重试窗口', 'sound', `record.ttlSeconds=${r.ttlSeconds} ≥ retryWindowSeconds=${r.retryWindowSeconds}：客户端重试窗口内记录仍在有效期内`);
  }

  // ── R-CONCURRENT：并发同键请求不会各执行一次 ─────────────────
  if (r.storeInFlight === 'no') {
    add('R-CONCURRENT', '并发同键请求不会各执行一次', 'unsound', 'record.storeInFlight=no：执行前不写占位记录，并发同键请求都看不到记录 → 各执行一次处理器');
  } else if (r.storeInFlight === 'opaque') {
    add('R-CONCURRENT', '并发同键请求不会各执行一次', 'unproven', 'record.storeInFlight 标为 opaque：是否在执行前占位未声明');
  } else {
    add('R-CONCURRENT', '并发同键请求不会各执行一次', 'sound', 'record.storeInFlight=yes：执行前写入 in-flight 占位，并发同键请求得到 409 而不是各执行一次');
  }

  // ── R-REPLAY：重复请求不会再次执行处理器 ─────────────────────
  if (policy.replay === 're-execute') {
    add('R-REPLAY', '重复请求不会再次执行处理器', 'unsound', 'replay=re-execute：顺序重试虽被识别为重复，却仍然再次执行处理器');
  } else if (policy.replay === 'opaque') {
    add('R-REPLAY', '重复请求不会再次执行处理器', 'unproven', 'replay 标为 opaque：重复请求是否重放缓存响应未声明');
  } else {
    add('R-REPLAY', '重复请求不会再次执行处理器', 'sound', 'replay=cached：重复请求返回首次的状态码，处理器不再执行');
  }

  // ── R-MISSING：缺键请求不会被静默放行 ────────────────────────
  if (policy.missingKey === 'proceed') {
    add('R-MISSING', '缺键请求不会被静默放行', 'unsound', 'missingKey=proceed：缺键请求直接执行处理器；客户端重试时若同样缺键，副作用执行两次');
  } else if (policy.missingKey === 'opaque') {
    add('R-MISSING', '缺键请求不会被静默放行', 'unproven', 'missingKey 标为 opaque：缺键时的处置未声明');
  } else {
    add('R-MISSING', '缺键请求不会被静默放行', 'sound', 'missingKey=reject-400：缺键请求被 400 拒绝，不执行处理器（草案 §2.7）');
  }

  // ── C-MISMATCH-STATUS：同键异请求的拒绝状态码（提示级）───────
  if (f.mismatchStatus === '409' || f.mismatchStatus === '400') {
    add('C-MISMATCH-STATUS', '同键异请求的拒绝状态码可区分于并发与缺头', 'warning', `fingerprint.mismatchStatus=${f.mismatchStatus}：草案 §2.7 规定同键异请求用 422；409 表示「原请求处理中」、400 表示「缺头」，混用会让客户端无法区分「稍后重试」与「永不重试」`);
  } else if (f.mismatchStatus === 'opaque') {
    add('C-MISMATCH-STATUS', '同键异请求的拒绝状态码可区分于并发与缺头', 'unproven', 'fingerprint.mismatchStatus 标为 opaque：冲突状态码未声明');
  } else {
    add('C-MISMATCH-STATUS', '同键异请求的拒绝状态码可区分于并发与缺头', 'sound', 'fingerprint.mismatchStatus=422：与草案 §2.7 一致，且与 409（处理中）/ 400（缺头）区分开');
  }

  // ── C-ERROR-CACHE：错误响应不会被写进记录（提示级）───────────
  if (r.storeErrors === 'yes') {
    add('C-ERROR-CACHE', '错误响应不会被写进记录', 'warning', 'record.storeErrors=yes：首次 5xx 也被写入记录，重试窗口内永远重放同一个错误响应 —— 瞬时故障被粘住（草案只规定其它 4xx/5xx 由客户端按文档处置，并未要求缓存）');
  } else if (r.storeErrors === 'opaque') {
    add('C-ERROR-CACHE', '错误响应不会被写进记录', 'unproven', 'record.storeErrors 标为 opaque：错误响应是否写入记录未声明');
  } else {
    add('C-ERROR-CACHE', '错误响应不会被写进记录', 'sound', 'record.storeErrors=no：错误响应不写入记录，重试会重新执行');
  }

  let status = 'sound';
  if (obligations.some((o) => o.status === 'unsound')) status = 'unsound';
  else if (obligations.some((o) => o.status === 'unproven')) status = 'unproven';
  return { status, obligations, opaqueDials: opaque };
}
