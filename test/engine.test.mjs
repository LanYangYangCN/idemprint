import test from 'node:test';
import assert from 'node:assert/strict';
import {
  simulate, recordKeyOf, normalizeKey, fingerprintPolicyOf, validatePolicy, SCHEMA,
} from '../src/index.mjs';

const P = (over = {}) => validatePolicy({ schema: SCHEMA, name: 't', ...over });

const req = (o = {}) => ({
  id: 'r1', tenant: 't-a', method: 'POST', route: '/orders', key: 'k-1',
  body: '{"amount":100}', contentType: 'application/json',
  at: 0, duration: 1, status: 201, failStatus: null,
  ...o,
});

test('normalizeKey：exact 原样、trim 去首尾空白、casefold 去空白并小写', () => {
  assert.equal(normalizeKey('exact', ' Key-A '), ' Key-A ');
  assert.equal(normalizeKey('trim', ' Key-A '), 'Key-A');
  assert.equal(normalizeKey('casefold', ' Key-A '), 'key-a');
  assert.equal(normalizeKey('exact', 'key-a'), 'key-a');
});

test('recordKeyOf：租户 / 方法+路由 / 键 三段用 NUL 分隔；omitted 段变 *', () => {
  const base = P();
  assert.equal(recordKeyOf(base, req()), 't-a\u0000POST /orders\u0000k-1');
  const noTenant = P({ key: { scopeTenant: 'omitted' } });
  assert.equal(recordKeyOf(noTenant, req({ tenant: 't-b' })), '*\u0000POST /orders\u0000k-1');
  const noRoute = P({ key: { scopeRoute: 'omitted' } });
  assert.equal(recordKeyOf(noRoute, req({ route: '/refunds' })), 't-a\u0000*\u0000k-1');
  const noBoth = P({ key: { scopeTenant: 'omitted', scopeRoute: 'omitted' } });
  assert.equal(recordKeyOf(noBoth, req({ tenant: 't-b', method: 'PUT', route: '/refunds' })), '*\u0000*\u0000k-1');
  const folded = P({ key: { normalize: 'casefold' } });
  assert.equal(recordKeyOf(folded, req({ key: 'Key-A' })), recordKeyOf(folded, req({ key: 'key-a' })));
});

test('recordKeyOf：键里含 NUL 也不会与更短的键串段', () => {
  const p = P();
  const a = recordKeyOf(p, req({ key: 'a\u0000b' }));
  const b = recordKeyOf(p, req({ key: 'a' }));
  assert.notEqual(a, b);
  assert.equal(a, 't-a\u0000POST /orders\u0000a\u0000b');
  const otherTenant = recordKeyOf(p, req({ tenant: 't-b', key: 'k-1' }));
  assert.notEqual(recordKeyOf(p, req()), otherTenant);
});

test('fingerprintPolicyOf：opaque 取 canonical，coversRoute 仅 no 为 false', () => {
  assert.deepEqual(fingerprintPolicyOf(P()), { mode: 'canonical', coversRoute: true });
  assert.deepEqual(fingerprintPolicyOf(P({ fingerprint: { mode: 'raw', coversRoute: 'no' } })), { mode: 'raw', coversRoute: false });
  assert.deepEqual(fingerprintPolicyOf(P({ fingerprint: { mode: 'opaque', coversRoute: 'opaque' } })), { mode: 'canonical', coversRoute: true });
  assert.deepEqual(fingerprintPolicyOf(P({ fingerprint: { mode: 'none', coversRoute: 'yes' } })), { mode: 'none', coversRoute: true });
});

test('simulate：缺键 reject-400 → 400 不执行；proceed → 直接执行（executed-unkeyed）', () => {
  const reject = simulate(P(), [req({ key: null, status: 201 }), req({ key: null, at: 10 })]);
  assert.equal(reject.results[0].status, 400);
  assert.equal(reject.results[0].outcome, 'missing-key');
  assert.equal(reject.results[0].executed, false);
  assert.equal(reject.executedCount, 0);
  const proceed = simulate(P({ missingKey: 'proceed' }), [req({ key: null }), req({ key: null, at: 10 })]);
  assert.equal(proceed.results[0].outcome, 'executed-unkeyed');
  assert.equal(proceed.results[0].status, 201);
  assert.equal(proceed.results[1].executed, true);
  assert.equal(proceed.executedCount, 2);
});

test('simulate：同键同体重试 → 重放首次状态码，不再执行', () => {
  const s = simulate(P(), [req({ id: 'r1', status: 201 }), req({ id: 'r2', at: 10, status: 202 })]);
  assert.equal(s.results[1].outcome, 'replayed');
  assert.equal(s.results[1].status, 201);
  assert.equal(s.results[1].executed, false);
  assert.equal(s.results[1].replayedFrom, 'r1');
  assert.equal(s.results[1].matchedFrom, 'r1');
  assert.equal(s.executedCount, 1);
});

test('simulate：同键异体 → mismatchStatus（默认 422）拒绝，不执行', () => {
  const s = simulate(P(), [req({ id: 'r1' }), req({ id: 'r2', at: 10, body: '{"amount":999}' })]);
  assert.equal(s.results[1].outcome, 'mismatch-rejected');
  assert.equal(s.results[1].status, 422);
  assert.equal(s.results[1].executed, false);
  assert.equal(s.results[1].matchedFrom, 'r1');
  const s409 = simulate(P({ fingerprint: { mismatchStatus: '409' } }), [req({ id: 'r1' }), req({ id: 'r2', at: 10, body: '{"amount":999}' })]);
  assert.equal(s409.results[1].status, 409);
  assert.equal(s409.results[1].outcome, 'mismatch-rejected');
});

test('simulate：TTL 边界 —— at - createdAt 等于 ttl 仍有效，超过才过期', () => {
  const p = P({ record: { ttlSeconds: 10, retryWindowSeconds: 5 } });
  const at10 = simulate(p, [req({ id: 'r1', duration: 0 }), req({ id: 'r2', at: 10, duration: 0 })]);
  assert.equal(at10.results[1].outcome, 'replayed');
  assert.equal(at10.results[1].replayedFrom, 'r1');
  const at11 = simulate(p, [req({ id: 'r1', duration: 0 }), req({ id: 'r2', at: 11, duration: 0 })]);
  assert.equal(at11.results[1].outcome, 'executed');
  assert.equal(at11.results[1].executed, true);
  assert.equal(at11.executedCount, 2);
});

test('simulate：记录处理中（in-flight）的同键请求 → 409 不执行', () => {
  const s = simulate(P(), [req({ id: 'r1', at: 0, duration: 5 }), req({ id: 'r2', at: 2, duration: 1 }), req({ id: 'r3', at: 5, duration: 1 })]);
  assert.equal(s.results[1].outcome, 'in-flight-rejected');
  assert.equal(s.results[1].status, 409);
  assert.equal(s.results[1].executed, false);
  assert.equal(s.results[2].outcome, 'replayed');
  assert.equal(s.results[2].replayedFrom, 'r1');
  assert.equal(s.executedCount, 1);
});

test('simulate：storeInFlight=no 时并发请求各执行一次', () => {
  const s = simulate(P({ record: { storeInFlight: 'no' } }), [req({ id: 'r1', at: 0, duration: 2 }), req({ id: 'r2', at: 1, duration: 2 })]);
  assert.equal(s.results[0].executed, true);
  assert.equal(s.results[1].executed, true);
  assert.equal(s.results[1].outcome, 'executed');
  assert.equal(s.executedCount, 2);
});

test('simulate：replay=re-execute → 重复请求被识别但仍执行（duplicate-reexecuted）', () => {
  const s = simulate(P({ replay: 're-execute' }), [req({ id: 'r1' }), req({ id: 'r2', at: 10 })]);
  assert.equal(s.results[1].outcome, 'duplicate-reexecuted');
  assert.equal(s.results[1].executed, true);
  assert.equal(s.results[1].status, 201);
  assert.equal(s.results[1].matchedFrom, 'r1');
  assert.equal(s.executedCount, 2);
});

test('simulate：错误响应默认不写入记录；storeErrors=yes 时重放同一个错误', () => {
  const fresh = simulate(P(), [req({ id: 'r1', failStatus: 500 }), req({ id: 'r2', at: 10, status: 200 })]);
  assert.equal(fresh.results[0].status, 500);
  assert.equal(fresh.results[1].outcome, 'executed');
  assert.equal(fresh.results[1].status, 200);
  assert.equal(fresh.executedCount, 2);
  const sticky = simulate(P({ record: { storeErrors: 'yes' } }), [req({ id: 'r1', failStatus: 500 }), req({ id: 'r2', at: 10, status: 200 })]);
  assert.equal(sticky.results[1].outcome, 'replayed');
  assert.equal(sticky.results[1].status, 500);
  assert.equal(sticky.executedCount, 1);
});

test('simulate：请求按 at 排序处理，晚到请求的完成事件在到达前结清', () => {
  const s = simulate(P(), [req({ id: 'late', at: 20, duration: 1 }), req({ id: 'first', at: 0, duration: 1 })]);
  assert.equal(s.results[0].id, 'late');
  assert.equal(s.results[0].outcome, 'replayed');
  assert.equal(s.results[0].replayedFrom, 'first');
  assert.equal(s.results[1].outcome, 'executed');
  assert.equal(s.executedCount, 1);
  const same = simulate(P(), [req({ id: 'a', at: 0, duration: 3 }), req({ id: 'b', at: 0, duration: 3 }), req({ id: 'c', at: 0, duration: 3 })]);
  assert.equal(same.results[0].outcome, 'executed');
  assert.equal(same.results[1].outcome, 'in-flight-rejected');
  assert.equal(same.results[2].outcome, 'in-flight-rejected');
});

test('simulate：trace 不是数组 → TypeError', () => {
  assert.throws(() => simulate(P(), null), /simulate：trace 必须是请求数组/);
  assert.throws(() => simulate(P(), 'x'), TypeError);
  assert.throws(() => simulate(P(), {}), TypeError);
});

test('simulate：未给字段的请求取默认值（r1 / default / POST / / / application/json）', () => {
  const s = simulate(P(), [{ key: 'k', body: '{}' }, { key: 'k', at: 5, body: '{}' }]);
  assert.equal(s.results[0].id, 'r1');
  assert.equal(s.results[0].tenant, 'default');
  assert.equal(s.results[0].status, 200);
  assert.equal(s.results[0].outcome, 'executed');
  assert.equal(s.results[1].id, 'r2');
  assert.equal(s.results[1].outcome, 'replayed');
  assert.equal(s.results[1].replayedFrom, 'r1');
  const missing = simulate(P(), [{}]);
  assert.equal(missing.results[0].outcome, 'missing-key');
  assert.equal(missing.results[0].status, 400);
  const nonJson = simulate(P(), [{ key: 'k' }, { key: 'k', at: 5 }]);
  assert.equal(nonJson.results[1].outcome, 'uncomputable-rejected');
});

test('simulate：非 JSON Content-Type 的首次请求在 canonical 下不写指纹 → 重试判 400（reject）', () => {
  const s = simulate(P(), [req({ id: 'r1', body: 'a=1', contentType: 'text/plain' }), req({ id: 'r2', at: 10, body: 'a=2', contentType: 'text/plain' })]);
  assert.equal(s.results[0].outcome, 'executed');
  assert.equal(s.results[1].outcome, 'uncomputable-rejected');
  assert.equal(s.results[1].status, 400);
  assert.equal(s.results[1].executed, false);
  const skip = simulate(P({ fingerprint: { onUncomputable: 'skip-check' } }), [req({ id: 'r1', body: 'a=1', contentType: 'text/plain' }), req({ id: 'r2', at: 10, body: 'a=2', contentType: 'text/plain' })]);
  assert.equal(skip.results[1].outcome, 'replayed');
  assert.equal(skip.results[1].status, 201);
  assert.equal(skip.executedCount, 1);
});
