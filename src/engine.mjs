// L1：幂等策略的确定性求值器 —— 把一份策略 + 一条请求轨迹，跑成每个请求的观测结果。
//
// 语义（与 IETF draft-ietf-httpapi-idempotency-key-header-09 §2.4 / §2.6 / §2.7 对齐，
// 边界见 README「设计取舍与已知边界」）：
//   1. 缺键（key 为 null / 未提供）：
//        missingKey=proceed    → 不查也不写记录，直接执行处理器（executed-unkeyed）
//        其它（reject-400）    → 400，不执行（missing-key）
//   2. 记录键 = 租户（scopeTenant=included 时） + 方法/路由（scopeRoute=included 时） + 规范化后的键。
//      规范化：exact 原样；trim 去首尾空白；casefold 去首尾空白 + 小写。
//   3. 记录在创建后 ttlSeconds 秒内有效（at - createdAt <= ttlSeconds），超过即过期。
//   4. 命中记录：
//        · 记录仍在处理中（只有 storeInFlight=yes 才会留下占位）→ 409，不执行（in-flight-rejected）；
//        · replay=re-execute → 识别为重复但再次执行处理器（duplicate-reexecuted）；
//        · 指纹 mode=none → 无指纹可对，按重复处理 → 重放（replayed）；
//        · 指纹算不出来 → onUncomputable=skip-check 时按重复处理（replayed），否则 400（uncomputable-rejected）；
//        · 指纹相同 → 重放（replayed，返回首次的状态码，executed=false）；
//        · 指纹不同 → mismatchStatus（默认 422），不执行（mismatch-rejected）。
//   5. 未命中：执行处理器（executed）。
//        · storeInFlight=yes：开始时写入 in-flight 占位；完成时转 done（若处理器返回 >=400 且 storeErrors=no 则删除占位）。
//        · storeInFlight=no ：完成时才写 done 记录（并发请求在完成前看不到任何记录）。
//   6. 并发用事件时间线模拟：请求按 at 升序处理，处理每个请求前先把 finishAt <= at 的完成事件结清。
//
// 声明为 opaque 的 dial 不参与见证搜索（由结构证明判 unproven）；求值器对它们取安全默认值，
// 保证 audit 一份含 opaque dial 的策略时不会崩，也不会凭 opaque 造出见证。

import { computeFingerprint } from './canon.mjs';

const isErrorStatus = (s) => s >= 400;

function normalizeRequest(req, index) {
  return {
    id: req.id ?? `r${index + 1}`,
    tenant: req.tenant ?? 'default',
    method: req.method ?? 'POST',
    route: req.route ?? '/',
    key: req.key === undefined ? null : req.key,
    body: typeof req.body === 'string' ? req.body : '',
    contentType: req.contentType ?? 'application/json',
    at: req.at ?? 0,
    duration: req.duration ?? 0,
    status: req.status ?? 200,
    failStatus: req.failStatus ?? null,
  };
}

export function normalizeKey(normalize, key) {
  if (normalize === 'trim') return key.trim();
  if (normalize === 'casefold') return key.trim().toLowerCase();
  return key;
}

// 一条请求落进哪条记录：租户 / 路由 / 规范化键 三段用 NUL 分隔（键里含分隔符也不会串段）。
export function recordKeyOf(policy, req) {
  const tenant = policy.key.scopeTenant === 'omitted' ? '*' : (req.tenant ?? 'default');
  const route = policy.key.scopeRoute === 'omitted' ? '*' : `${req.method ?? 'POST'} ${req.route ?? '/'}`;
  return `${tenant}\u0000${route}\u0000${normalizeKey(policy.key.normalize, req.key)}`;
}

// 把策略里的指纹 dial 翻成 computeFingerprint 认的形状（opaque 取安全默认值）。
export function fingerprintPolicyOf(policy) {
  return {
    mode: policy.fingerprint.mode === 'opaque' ? 'canonical' : policy.fingerprint.mode,
    coversRoute: policy.fingerprint.coversRoute !== 'no',
  };
}

function replayInto(out, rec) {
  out.outcome = 'replayed';
  out.status = rec.status;
  out.executed = false;
  out.replayedFrom = rec.firstId;
}

export function simulate(policy, trace) {
  if (!Array.isArray(trace)) throw new TypeError('simulate：trace 必须是请求数组');
  const reqs = trace.map(normalizeRequest);
  const ttl = policy.record.ttlSeconds;
  const fpPolicy = fingerprintPolicyOf(policy);
  const mismatchStatus = policy.fingerprint.mismatchStatus === 'opaque' ? 422 : Number(policy.fingerprint.mismatchStatus);
  const storeInFlight = policy.record.storeInFlight !== 'no';
  const storeErrors = policy.record.storeErrors === 'yes';
  const onUncomputable = policy.fingerprint.onUncomputable === 'skip-check' ? 'skip-check' : 'reject';
  const replayMode = policy.replay === 're-execute' ? 're-execute' : 'cached';
  const missingMode = policy.missingKey === 'proceed' ? 'proceed' : 'reject-400';

  const records = new Map();
  const results = new Array(reqs.length);
  const pending = [];
  let seq = 0;

  const advanceTo = (t) => {
    pending.sort((a, b) => a.finishAt - b.finishAt || a.seq - b.seq);
    while (pending.length > 0 && pending[0].finishAt <= t) {
      const p = pending.shift();
      p.run();
    }
  };

  const order = reqs.map((_, i) => i).sort((a, b) => reqs[a].at - reqs[b].at || a - b);

  for (const index of order) {
    const req = reqs[index];
    advanceTo(req.at);
    const out = {
      id: req.id,
      tenant: req.tenant,
      key: req.key,
      status: 0,
      executed: false,
      outcome: '',
      replayedFrom: null,
      matchedFrom: null,
    };
    results[index] = out;

    // ── 1. 缺键 ────────────────────────────────────────────────
    if (req.key === null) {
      if (missingMode === 'proceed') {
        out.executed = true;
        out.outcome = 'executed-unkeyed';
        out.status = req.failStatus ?? req.status;
      } else {
        out.outcome = 'missing-key';
        out.status = 400;
      }
      continue;
    }

    const rk = recordKeyOf(policy, req);
    let rec = records.get(rk);
    if (rec && req.at - rec.createdAt > ttl) {
      records.delete(rk);
      rec = null;
    }

    // ── 2. 命中记录 ────────────────────────────────────────────
    if (rec) {
      if (rec.state === 'in-flight') {
        out.outcome = 'in-flight-rejected';
        out.status = 409;
        continue;
      }
      out.matchedFrom = rec.firstId;
      if (replayMode === 're-execute') {
        out.executed = true;
        out.outcome = 'duplicate-reexecuted';
        out.status = req.failStatus ?? req.status;
        continue;
      }
      const fp = computeFingerprint(fpPolicy, req);
      if (fp.ok && fp.value === null) {
        replayInto(out, rec);
        continue;
      }
      if (!fp.ok) {
        if (onUncomputable === 'skip-check') {
          replayInto(out, rec);
          continue;
        }
        out.outcome = 'uncomputable-rejected';
        out.status = 400;
        continue;
      }
      if (fp.value === rec.fingerprint) {
        replayInto(out, rec);
        continue;
      }
      out.outcome = 'mismatch-rejected';
      out.status = mismatchStatus;
      continue;
    }

    // ── 3. 首次请求：执行处理器 ─────────────────────────────────
    const status = req.failStatus ?? req.status;
    out.executed = true;
    out.outcome = 'executed';
    out.status = status;
    const fp = computeFingerprint(fpPolicy, req);
    const fingerprint = fp.ok ? fp.value : null;
    const finishAt = req.at + req.duration;

    if (storeInFlight) {
      const record = { state: 'in-flight', createdAt: req.at, firstId: req.id, status: null, fingerprint };
      records.set(rk, record);
      pending.push({
        finishAt,
        seq: seq++,
        run: () => {
          if (isErrorStatus(status) && !storeErrors) {
            if (records.get(rk) === record) records.delete(rk);
            return;
          }
          record.state = 'done';
          record.status = status;
        },
      });
    } else {
      pending.push({
        finishAt,
        seq: seq++,
        run: () => {
          if (isErrorStatus(status) && !storeErrors) return;
          records.set(rk, { state: 'done', createdAt: req.at, firstId: req.id, status, fingerprint });
        },
      });
    }
  }

  return { results, executedCount: results.filter((r) => r.executed).length };
}
