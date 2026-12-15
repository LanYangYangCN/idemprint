import test from 'node:test';
import assert from 'node:assert/strict';
import { provePolicy, validatePolicy, opaqueDials, SCHEMA } from '../src/index.mjs';
import { fixturePolicy } from './helpers.mjs';

const P = (over = {}) => validatePolicy({ schema: SCHEMA, name: 't', ...over });
const statusOf = (proof, id) => proof.obligations.find((o) => o.id === id)?.status;

test('provePolicy：默认口径 12 条义务全部 sound', () => {
  const p = provePolicy(P());
  assert.equal(p.status, 'sound');
  assert.equal(p.obligations.length, 12);
  assert.deepEqual(p.obligations.map((o) => o.id), [
    'B-BODY', 'B-ROUTE', 'B-BYPASS', 'B-CANON', 'I-TENANT', 'I-NORMALIZE',
    'R-TTL', 'R-CONCURRENT', 'R-REPLAY', 'R-MISSING', 'C-MISMATCH-STATUS', 'C-ERROR-CACHE',
  ]);
  for (const o of p.obligations) {
    assert.equal(o.status, 'sound', o.id);
    assert.equal(typeof o.claim, 'string');
    assert.equal(typeof o.detail, 'string');
  }
  assert.deepEqual(p.opaqueDials, []);
});

test('provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning', () => {
  const cases = [
    ['B-BODY', 'unsound', { fingerprint: { mode: 'none' } }],
    ['B-ROUTE', 'unsound', { key: { scopeRoute: 'omitted' }, fingerprint: { coversRoute: 'no' } }],
    ['B-BYPASS', 'unsound', { fingerprint: { onUncomputable: 'skip-check' } }],
    ['B-CANON', 'unsound', { fingerprint: { mode: 'raw' } }],
    ['I-TENANT', 'unsound', { key: { scopeTenant: 'omitted' } }],
    ['I-NORMALIZE', 'warning', { key: { normalize: 'trim' } }],
    ['I-NORMALIZE', 'warning', { key: { normalize: 'casefold' } }],
    ['R-TTL', 'unsound', { record: { ttlSeconds: 30, retryWindowSeconds: 600 } }],
    ['R-CONCURRENT', 'unsound', { record: { storeInFlight: 'no' } }],
    ['R-REPLAY', 'unsound', { replay: 're-execute' }],
    ['R-MISSING', 'unsound', { missingKey: 'proceed' }],
    ['C-MISMATCH-STATUS', 'warning', { fingerprint: { mismatchStatus: '409' } }],
    ['C-MISMATCH-STATUS', 'warning', { fingerprint: { mismatchStatus: '400' } }],
    ['C-ERROR-CACHE', 'warning', { record: { storeErrors: 'yes' } }],
  ];
  for (const [id, expected, over] of cases) {
    const p = provePolicy(P(over));
    assert.equal(statusOf(p, id), expected, `${id} ${JSON.stringify(over)}`);
    const changed = p.obligations.filter((o) => o.status !== 'sound').map((o) => o.id);
    assert.deepEqual(changed, [id], `${id} 只应有这一条义务偏离`);
  }
  assert.equal(statusOf(provePolicy(P({ key: { scopeRoute: 'omitted' } })), 'B-ROUTE'), 'sound');
  assert.equal(statusOf(provePolicy(P({ record: { ttlSeconds: 60, retryWindowSeconds: 60 } })), 'R-TTL'), 'sound');
  assert.equal(statusOf(provePolicy(P({ fingerprint: { mode: 'raw', onUncomputable: 'skip-check' } })), 'B-BYPASS'), 'sound');
});

test('provePolicy：opaque dial 生成 OPAQUE-<dial> 义务并把相关义务判 unproven', () => {
  const p = provePolicy(P({ fingerprint: { mode: 'opaque' } }));
  assert.equal(p.status, 'unproven');
  assert.deepEqual(p.opaqueDials, ['fingerprint.mode']);
  assert.equal(statusOf(p, 'OPAQUE-fingerprint.mode'), 'unproven');
  assert.equal(statusOf(p, 'B-BODY'), 'unproven');
  assert.equal(statusOf(p, 'B-BYPASS'), 'unproven');
  assert.equal(statusOf(p, 'B-CANON'), 'unproven');
  assert.equal(statusOf(p, 'B-ROUTE'), 'sound');
  assert.equal(p.obligations.length, 13);
  const q = provePolicy(P({ key: { scopeRoute: 'opaque' }, fingerprint: { coversRoute: 'opaque', onUncomputable: 'opaque', mismatchStatus: 'opaque' }, record: { storeInFlight: 'opaque', storeErrors: 'opaque' }, missingKey: 'opaque', replay: 'opaque' }));
  assert.equal(q.status, 'unproven');
  assert.deepEqual(q.opaqueDials, ['key.scopeRoute', 'fingerprint.coversRoute', 'fingerprint.onUncomputable', 'fingerprint.mismatchStatus', 'record.storeInFlight', 'record.storeErrors', 'missingKey', 'replay']);
  assert.equal(q.obligations.filter((o) => o.id.startsWith('OPAQUE-')).length, 8);
  assert.equal(q.obligations.length, 20);
  assert.equal(statusOf(q, 'B-ROUTE'), 'unproven');
  assert.equal(statusOf(q, 'R-CONCURRENT'), 'unproven');
  assert.equal(statusOf(q, 'C-MISMATCH-STATUS'), 'unproven');
  assert.equal(statusOf(q, 'C-ERROR-CACHE'), 'unproven');
  assert.equal(statusOf(q, 'R-REPLAY'), 'unproven');
  assert.equal(statusOf(q, 'R-MISSING'), 'unproven');
  assert.equal(statusOf(q, 'B-BYPASS'), 'unproven');
  assert.equal(statusOf(q, 'B-BODY'), 'sound');
  assert.equal(statusOf(q, 'B-CANON'), 'sound');
  assert.equal(statusOf(q, 'I-TENANT'), 'sound');
  assert.equal(statusOf(q, 'I-NORMALIZE'), 'sound');
});

test('provePolicy：warning 义务不影响证明状态（仍为 sound）', () => {
  for (const name of ['casefold-key.json', 'trim-key.json', 'mismatch-409.json', 'mismatch-400.json', 'cached-errors.json', 'warnings-stack.json']) {
    const p = provePolicy(fixturePolicy(name));
    assert.equal(p.status, 'sound', name);
    assert.ok(p.obligations.some((o) => o.status === 'warning'), name);
  }
});

test('provePolicy：unsound 优先于 unproven', () => {
  const p = provePolicy(P({ fingerprint: { mode: 'none' }, replay: 'opaque' }));
  assert.equal(p.status, 'unsound');
  assert.equal(statusOf(p, 'B-BODY'), 'unsound');
  assert.equal(statusOf(p, 'R-REPLAY'), 'unproven');
  const q = provePolicy(P({ replay: 'opaque' }));
  assert.equal(q.status, 'unproven');
});

test('provePolicy：义务只由 dial 决定，与策略名字 / 其余字段无关', () => {
  const a = provePolicy(P({ name: '甲', fingerprint: { mode: 'raw' } }));
  const b = provePolicy(P({ name: '乙', fingerprint: { mode: 'raw' }, key: { normalize: 'exact' } }));
  assert.deepEqual(a.obligations, b.obligations);
  const c = provePolicy(P({ fingerprint: { mode: 'raw', mismatchStatus: '409' } }));
  assert.equal(c.status, 'unsound');
  assert.notDeepEqual(a.obligations, c.obligations);
  assert.equal(opaqueDials(P({ key: { normalize: 'opaque' } })).length, 1);
});
