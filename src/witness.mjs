// L2：见证搜索 —— 构造**具体请求轨迹**，真的跑求值器（engine.simulate），只在违规真的成立时才出见证。
//
// ── 每条规则码配一个专用探针（铁律 24/83/160/161）────────────────
//   探针只在该 dial 处于特定偏离值时构造轨迹；轨迹跑完后由 check() 直接看**观测结果**
//   （executed / status / outcome / replayedFrom / matchedFrom），不看内部记录表。
//   必要性受控实验：只把该 dial 改回默认（安全）值，该见证必须消失 → necessity='controlled'。
//   若原策略上被别的 dial 遮蔽（例如 replay=re-execute 让重复请求不再重放），
//   则把其它偏离 dial 全部隔离后仍能独立复现 → necessity='masked'，见证在隔离后的策略上复现。
//
// ── 12 种见证形态与规则码一一对应（KIND_OF_CODE）──────────────────
//   形态表由 sync 门禁与规则表双向核对。

import { simulate } from './engine.mjs';

export const KIND_OF_CODE = {
  IDP101: 'replayed-different-body',
  IDP102: 'cross-route-replay',
  IDP103: 'fingerprint-skipped',
  IDP104: 'false-conflict',
  IDP111: 'cross-tenant-replay',
  IDP112: 'key-collapsed',
  IDP121: 'late-retry-executed',
  IDP122: 'concurrent-double-exec',
  IDP123: 'duplicate-reexecuted',
  IDP124: 'missing-key-executed',
  IDP131: 'mismatch-status',
  IDP132: 'cached-error',
};

export const ALL_DIALS = [
  'key.normalize', 'key.scopeTenant', 'key.scopeRoute',
  'fingerprint.mode', 'fingerprint.coversRoute', 'fingerprint.onUncomputable', 'fingerprint.mismatchStatus',
  'record.ttlSeconds', 'record.storeInFlight', 'record.storeErrors',
  'missingKey', 'replay',
];

export function isDeviant(policy, dial) {
  switch (dial) {
    case 'key.normalize': return policy.key.normalize !== 'exact';
    case 'key.scopeTenant': return policy.key.scopeTenant !== 'included';
    case 'key.scopeRoute': return policy.key.scopeRoute !== 'included';
    case 'fingerprint.mode': return policy.fingerprint.mode !== 'canonical';
    case 'fingerprint.coversRoute': return policy.fingerprint.coversRoute !== 'yes';
    case 'fingerprint.onUncomputable': return policy.fingerprint.onUncomputable !== 'reject';
    case 'fingerprint.mismatchStatus': return policy.fingerprint.mismatchStatus !== '422';
    case 'record.ttlSeconds': return policy.record.ttlSeconds < policy.record.retryWindowSeconds;
    case 'record.storeInFlight': return policy.record.storeInFlight !== 'yes';
    case 'record.storeErrors': return policy.record.storeErrors !== 'no';
    case 'missingKey': return policy.missingKey !== 'reject-400';
    case 'replay': return policy.replay !== 'cached';
    default: return false;
  }
}

// 把某个 dial 改回默认（安全）值，其余 dial 原样复制。
// record.ttlSeconds 的安全值是「至少 86400 且覆盖 retryWindowSeconds」—— 只改这一个 dial 即可修复。
export function resetDial(policy, dial) {
  const c = {
    schema: policy.schema,
    name: policy.name,
    key: { ...policy.key },
    fingerprint: { ...policy.fingerprint },
    record: { ...policy.record },
    missingKey: policy.missingKey,
    replay: policy.replay,
  };
  switch (dial) {
    case 'key.normalize': c.key.normalize = 'exact'; break;
    case 'key.scopeTenant': c.key.scopeTenant = 'included'; break;
    case 'key.scopeRoute': c.key.scopeRoute = 'included'; break;
    case 'fingerprint.mode': c.fingerprint.mode = 'canonical'; break;
    case 'fingerprint.coversRoute': c.fingerprint.coversRoute = 'yes'; break;
    case 'fingerprint.onUncomputable': c.fingerprint.onUncomputable = 'reject'; break;
    case 'fingerprint.mismatchStatus': c.fingerprint.mismatchStatus = '422'; break;
    case 'record.ttlSeconds': c.record.ttlSeconds = Math.max(86400, c.record.retryWindowSeconds); break;
    case 'record.storeInFlight': c.record.storeInFlight = 'yes'; break;
    case 'record.storeErrors': c.record.storeErrors = 'no'; break;
    case 'missingKey': c.missingKey = 'reject-400'; break;
    case 'replay': c.replay = 'cached'; break;
    default: throw new Error(`未知 dial：${dial}`);
  }
  return c;
}

// 隔离一个 dial：把它**以外**的所有偏离项都改回默认值。
export function isolateDial(policy, dial) {
  let p = policy;
  for (const d of ALL_DIALS) {
    if (d === dial) continue;
    if (isDeviant(p, d)) p = resetDial(p, d);
  }
  return p;
}

function base(o = {}) {
  return {
    id: 'r1', tenant: 't-a', method: 'POST', route: '/orders', key: 'k-1',
    body: '{"amount":100}', contentType: 'application/json',
    at: 0, duration: 1, status: 201, failStatus: null,
    ...o,
  };
}

// ── 专用探针表 ────────────────────────────────────────────────
function probes() {
  const out = [];
  const P = (code, dial, build, check, summary) => out.push({ code, dial, build, check, summary });

  P('IDP101', 'fingerprint.mode',
    (p) => (p.fingerprint.mode === 'none' ? [
      base({ id: 'r1', at: 0, body: '{"amount":100}' }),
      base({ id: 'r2', at: 10, body: '{"amount":999}' }),
    ] : null),
    (s) => s.results[1].replayedFrom === 'r1' && s.results[1].executed === false,
    (s, t) => `同键 ${t[0].key} 的第二个请求携带不同请求体（${t[0].body} → ${t[1].body}），却被当成重试：直接重放 ${s.results[0].id} 的 ${s.results[1].status} 响应（executed=false），处理器没有再次执行 —— 新请求体的副作用从未发生`);

  P('IDP102', 'key.scopeRoute',
    (p) => (p.key.scopeRoute === 'omitted' && p.fingerprint.coversRoute === 'no' ? [
      base({ id: 'r1', route: '/orders' }),
      base({ id: 'r2', route: '/refunds', at: 10 }),
    ] : null),
    (s) => s.results[1].replayedFrom === 'r1' && s.results[1].executed === false && s.results[1].status === 201,
    (s, t) => `同键 ${t[0].key} 从路由 ${t[0].route} 发到 ${t[1].route}（请求体相同），命中同一记录并重放 ${s.results[0].id} 的 ${s.results[1].status} 响应 —— 另一条路由的处理器没有执行`);

  P('IDP103', 'fingerprint.onUncomputable',
    (p) => (p.fingerprint.mode === 'canonical' && p.fingerprint.onUncomputable === 'skip-check' ? [
      base({ id: 'r1', body: '{"amount":100}' }),
      base({ id: 'r2', at: 10, body: 'amount=999', contentType: 'text/plain' }),
    ] : null),
    (s) => s.results[1].replayedFrom === 'r1' && s.results[1].executed === false,
    (s, t) => `同键 ${t[0].key} 的第二个请求把 Content-Type 换成 ${t[1].contentType}（请求体 ${t[0].body} → ${t[1].body}），指纹算不出来 → 跳过比对 → 按重复处理，重放 ${s.results[0].id} 的 ${s.results[1].status} 响应`);

  P('IDP104', 'fingerprint.mode',
    (p) => (p.fingerprint.mode === 'raw' ? [
      base({ id: 'r1', body: '{"a":1,"b":2}' }),
      base({ id: 'r2', at: 10, body: '{"b":2,"a":1}' }),
    ] : null),
    (s) => s.results[1].outcome === 'mismatch-rejected' && s.results[1].executed === false,
    (s, t) => `同键 ${t[0].key} 的第二个请求是同一份 JSON 的不同写法（${t[0].body} → ${t[1].body}，键序不同），raw 指纹逐字节不同 → 判成冲突（${s.results[1].status}）—— 合法重试被拒绝`);

  P('IDP111', 'key.scopeTenant',
    (p) => (p.key.scopeTenant === 'omitted' ? [
      base({ id: 'r1', tenant: 't-a' }),
      base({ id: 'r2', tenant: 't-b', at: 10 }),
    ] : null),
    (s) => s.results[1].replayedFrom === 'r1' && s.results[1].executed === false,
    (s, t) => `租户 ${t[0].tenant} 用键 ${t[0].key} 建立的记录被租户 ${t[1].tenant} 用同一把键命中：重放 ${s.results[0].id} 的 ${s.results[1].status} 响应、处理器没有执行`);

  P('IDP112', 'key.normalize',
    (p) => (p.key.normalize === 'casefold' ? [
      base({ id: 'r1', key: 'Key-A' }),
      base({ id: 'r2', key: 'key-a', at: 10 }),
    ] : p.key.normalize === 'trim' ? [
      base({ id: 'r1', key: 'Key-A' }),
      base({ id: 'r2', key: ' Key-A ', at: 10 }),
    ] : null),
    (s) => s.results[1].replayedFrom === 'r1' && s.results[1].executed === false,
    (s, t, p) => `键 ${JSON.stringify(t[0].key)} 与 ${JSON.stringify(t[1].key)} 经 ${p.key.normalize} 规范化后折叠成同一把记录键：第二个请求被当成重试，重放 ${s.results[0].id} 的 ${s.results[1].status} 响应`);

  P('IDP121', 'record.ttlSeconds',
    (p) => (p.record.ttlSeconds < p.record.retryWindowSeconds ? [
      base({ id: 'r1', at: 0, duration: 1 }),
      base({ id: 'r2', at: p.record.ttlSeconds + 1, duration: 1 }),
    ] : null),
    (s) => s.results[0].executed === true && s.results[1].executed === true,
    (s, t, p) => `ttlSeconds=${p.record.ttlSeconds} 短于 retryWindowSeconds=${p.record.retryWindowSeconds}：第 ${t[1].at} 秒的晚到重试（仍在重试窗口内）发现记录已过期 → 再次执行处理器（共执行 ${s.executedCount} 次）`);

  P('IDP122', 'record.storeInFlight',
    (p) => (p.record.storeInFlight === 'no' ? [
      base({ id: 'r1', at: 0, duration: 2 }),
      base({ id: 'r2', at: 1, duration: 2 }),
    ] : null),
    (s) => s.results[0].executed === true && s.results[1].executed === true && s.executedCount === 2,
    (s, t) => `storeInFlight=no：并发请求 ${t[1].id}（第 ${t[1].at} 秒）在 ${t[0].id} 尚未完成时看不到占位记录 → 两个请求各执行一次处理器（共执行 ${s.executedCount} 次）`);

  P('IDP123', 'replay',
    (p) => (p.replay === 're-execute' ? [
      base({ id: 'r1', at: 0, duration: 1 }),
      base({ id: 'r2', at: 10, duration: 1 }),
    ] : null),
    (s) => s.results[1].executed === true && s.results[1].outcome === 'duplicate-reexecuted',
    (s, t) => `replay=re-execute：顺序重试 ${t[1].id} 被识别为重复（matchedFrom=${s.results[1].matchedFrom}）却仍然再次执行处理器（共执行 ${s.executedCount} 次）`);

  P('IDP124', 'missingKey',
    (p) => (p.missingKey === 'proceed' ? [
      base({ id: 'r1', key: null, at: 0, duration: 1 }),
      base({ id: 'r2', key: null, at: 10, duration: 1 }),
    ] : null),
    (s) => s.results[0].executed === true && s.results[1].executed === true,
    (s) => `missingKey=proceed：两个缺键请求各自直接执行处理器（共执行 ${s.executedCount} 次）—— 幂等保护在缺键时静默失效`);

  P('IDP131', 'fingerprint.mismatchStatus',
    (p) => ((p.fingerprint.mismatchStatus === '409' || p.fingerprint.mismatchStatus === '400')
      && (p.fingerprint.mode === 'canonical' || p.fingerprint.mode === 'raw') ? [
        base({ id: 'r1', body: '{"amount":100}' }),
        base({ id: 'r2', at: 10, body: '{"amount":999}' }),
      ] : null),
    (s) => s.results[1].outcome === 'mismatch-rejected' && s.results[1].status !== 422,
    (s) => `同键异请求被判冲突（正确）但状态码是 ${s.results[1].status} 而不是 422：409 与「原请求处理中」冲突、400 与「缺头」冲突，客户端无法区分「稍后重试」与「永不重试」`);

  P('IDP132', 'record.storeErrors',
    (p) => (p.record.storeErrors === 'yes' ? [
      base({ id: 'r1', at: 0, duration: 1, failStatus: 500 }),
      base({ id: 'r2', at: 10, duration: 1, failStatus: 500 }),
    ] : null),
    (s) => s.results[1].outcome === 'replayed' && s.results[1].status === 500 && s.results[1].executed === false,
    (s, t) => `storeErrors=yes：首次 ${t[0].failStatus} 也被写进记录 → 重试直接重放同一个 ${s.results[1].status} 响应（executed=false），瞬时故障被粘住`);

  return out;
}

function necessityOf(policy, dial, probe, trace) {
  const holds = (p) => probe.check(simulate(p, trace));
  if (holds(policy) && !holds(resetDial(policy, dial))) return 'controlled';
  const isolated = isolateDial(policy, dial);
  if (isDeviant(isolated, dial) && holds(isolated)) return 'masked';
  return null;
}

export function publicRequest(r) {
  return {
    id: r.id, tenant: r.tenant, method: r.method, route: r.route, key: r.key,
    body: r.body, contentType: r.contentType, at: r.at, duration: r.duration,
    status: r.status, ...(r.failStatus === null ? {} : { failStatus: r.failStatus }),
  };
}

export function publicResult(r) {
  return {
    id: r.id, status: r.status, executed: r.executed, outcome: r.outcome,
    replayedFrom: r.replayedFrom, matchedFrom: r.matchedFrom,
  };
}

export function collectWitnesses(policy) {
  const out = [];
  const seen = new Set();
  for (const probe of probes()) {
    if (!isDeviant(policy, probe.dial)) continue;
    const trace = probe.build(policy);
    if (!trace) continue;
    const necessity = necessityOf(policy, probe.dial, probe, trace);
    if (necessity === null) continue;
    const evalPolicy = necessity === 'masked' ? isolateDial(policy, probe.dial) : policy;
    const sim = simulate(evalPolicy, trace);
    if (!probe.check(sim)) continue;
    const kind = KIND_OF_CODE[probe.code];
    const summary = probe.summary(sim, trace, evalPolicy);
    const tail = necessity === 'masked'
      ? '；在隔离该 dial 的策略上复现（原策略上被其他 dial 遮蔽）'
      : '；只把该 dial 改回默认值，该见证消失';
    const message = `${summary}（根因 dial：${probe.dial}${tail}）`;
    const witness = {
      kind,
      rootDial: probe.dial,
      necessity,
      trace: trace.map(publicRequest),
      results: sim.results.map(publicResult),
    };
    const key = `${probe.code}|${kind}|${JSON.stringify(witness.trace)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ code: probe.code, message, witness });
  }
  return out;
}
