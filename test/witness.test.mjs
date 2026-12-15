import test from 'node:test';
import assert from 'node:assert/strict';
import {
  collectWitnesses, isDeviant, resetDial, isolateDial, publicRequest, publicResult, ALL_DIALS, KIND_OF_CODE,
  validatePolicy, SCHEMA, RULES,
} from '../src/index.mjs';
import { auditFixture, fixturePolicy } from './helpers.mjs';

const P = (over = {}) => validatePolicy({ schema: SCHEMA, name: 't', ...over });

test('isDeviant / resetDial：12 个 dial 的偏离判定与安全值复位', () => {
  assert.equal(ALL_DIALS.length, 12);
  const deviant = {
    'key.normalize': { key: { normalize: 'trim' } },
    'key.scopeTenant': { key: { scopeTenant: 'omitted' } },
    'key.scopeRoute': { key: { scopeRoute: 'omitted' } },
    'fingerprint.mode': { fingerprint: { mode: 'raw' } },
    'fingerprint.coversRoute': { fingerprint: { coversRoute: 'no' } },
    'fingerprint.onUncomputable': { fingerprint: { onUncomputable: 'skip-check' } },
    'fingerprint.mismatchStatus': { fingerprint: { mismatchStatus: '409' } },
    'record.ttlSeconds': { record: { ttlSeconds: 30, retryWindowSeconds: 600 } },
    'record.storeInFlight': { record: { storeInFlight: 'no' } },
    'record.storeErrors': { record: { storeErrors: 'yes' } },
    'missingKey': { missingKey: 'proceed' },
    'replay': { replay: 're-execute' },
  };
  for (const dial of ALL_DIALS) {
    const p = P(deviant[dial]);
    assert.equal(isDeviant(p, dial), true, dial);
    const reset = resetDial(p, dial);
    assert.equal(isDeviant(reset, dial), false, dial);
    assert.equal(isDeviant(P(), dial), false, dial);
  }
  assert.equal(isDeviant(P(), 'no-such-dial'), false);
});

test('resetDial：未知 dial 抛错；ttlSeconds 复位为至少 86400 且覆盖 retryWindowSeconds', () => {
  assert.throws(() => resetDial(P(), 'ghost'), /未知 dial：ghost/);
  const longWindow = resetDial(P({ record: { ttlSeconds: 10, retryWindowSeconds: 200000 } }), 'record.ttlSeconds');
  assert.equal(longWindow.record.ttlSeconds, 200000);
  assert.equal(isDeviant(longWindow, 'record.ttlSeconds'), false);
  const normal = resetDial(P({ record: { ttlSeconds: 10, retryWindowSeconds: 300 } }), 'record.ttlSeconds');
  assert.equal(normal.record.ttlSeconds, 86400);
  assert.equal(isDeviant(normal, 'record.ttlSeconds'), false);
  const p = P({ fingerprint: { mode: 'none' }, replay: 're-execute' });
  const r = resetDial(p, 'fingerprint.mode');
  assert.equal(r.fingerprint.mode, 'canonical');
  assert.equal(r.replay, 're-execute');
  assert.equal(p.fingerprint.mode, 'none');
});

test('collectWitnesses：默认口径零见证', () => {
  assert.deepEqual(collectWitnesses(P()), []);
  assert.deepEqual(collectWitnesses(fixturePolicy('sound.json')), []);
  assert.deepEqual(collectWitnesses(fixturePolicy('minimal.json')), []);
});

test('collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled', () => {
  const cases = [
    ['fingerprint-none.json', 'IDP101', 'fingerprint.mode'],
    ['cross-route-replay.json', 'IDP102', 'key.scopeRoute'],
    ['fingerprint-bypass.json', 'IDP103', 'fingerprint.onUncomputable'],
    ['raw-fingerprint.json', 'IDP104', 'fingerprint.mode'],
    ['cross-tenant-replay.json', 'IDP111', 'key.scopeTenant'],
    ['casefold-key.json', 'IDP112', 'key.normalize'],
    ['trim-key.json', 'IDP112', 'key.normalize'],
    ['late-retry.json', 'IDP121', 'record.ttlSeconds'],
    ['concurrent.json', 'IDP122', 'record.storeInFlight'],
    ['duplicate-reexecutes.json', 'IDP123', 'replay'],
    ['missing-key.json', 'IDP124', 'missingKey'],
    ['mismatch-409.json', 'IDP131', 'fingerprint.mismatchStatus'],
    ['mismatch-400.json', 'IDP131', 'fingerprint.mismatchStatus'],
    ['cached-errors.json', 'IDP132', 'record.storeErrors'],
  ];
  const seen = new Set();
  for (const [file, code, dial] of cases) {
    const ws = collectWitnesses(fixturePolicy(file));
    assert.equal(ws.length, 1, file);
    assert.equal(ws[0].code, code, file);
    assert.equal(ws[0].witness.kind, KIND_OF_CODE[code], file);
    assert.equal(ws[0].witness.rootDial, dial, file);
    assert.equal(ws[0].witness.necessity, 'controlled', file);
    assert.ok(ws[0].witness.trace.length >= 2, file);
    assert.equal(ws[0].witness.trace.length, ws[0].witness.results.length, file);
    assert.match(ws[0].message, new RegExp(`根因 dial：${dial.replace(/\./g, '\\.')}；只把该 dial 改回默认值，该见证消失`), file);
    seen.add(code);
  }
  assert.equal(seen.size, 12);
  assert.equal(RULES.filter((r) => r.witnessKind).length, 12);
});

test('collectWitnesses：隔离复现 —— replay=re-execute 遮蔽 IDP101 时给出 masked 见证', () => {
  const ws = collectWitnesses(P({ fingerprint: { mode: 'none' }, replay: 're-execute' }));
  assert.deepEqual(ws.map((w) => w.code), ['IDP101', 'IDP123']);
  const masked = ws[0];
  assert.equal(masked.witness.necessity, 'masked');
  assert.equal(masked.witness.kind, 'replayed-different-body');
  assert.match(masked.message, /在隔离该 dial 的策略上复现（原策略上被其他 dial 遮蔽）/);
  const controlled = ws[1];
  assert.equal(controlled.witness.necessity, 'controlled');
  assert.equal(controlled.witness.rootDial, 'replay');
  assert.equal(isolateDial(P({ fingerprint: { mode: 'none' }, replay: 're-execute' }), 'fingerprint.mode').replay, 'cached');
});

test('collectWitnesses：opaque dial 不参与见证搜索', () => {
  for (const file of ['opaque-fingerprint.json', 'opaque-missing-key.json', 'opaque-replay.json']) {
    assert.deepEqual(collectWitnesses(fixturePolicy(file)), [], file);
  }
  const ws = collectWitnesses(P({ fingerprint: { mode: 'none' }, replay: 'opaque' }));
  assert.deepEqual(ws.map((w) => w.code), ['IDP101']);
  assert.equal(ws[0].witness.necessity, 'controlled');
});

test('collectWitnesses：multi-bug 三条见证按规则顺序，trace 只含公开字段', () => {
  const r = auditFixture('multi-bug.json');
  assert.deepEqual(r.witnesses.map((w) => w.code), ['IDP101', 'IDP111', 'IDP121']);
  assert.deepEqual(r.witnesses.map((w) => w.witness.kind), ['replayed-different-body', 'cross-tenant-replay', 'late-retry-executed']);
  const req = r.witnesses[0].witness.trace[1];
  assert.deepEqual(Object.keys(req).sort(), ['at', 'body', 'contentType', 'duration', 'id', 'key', 'method', 'route', 'status', 'tenant']);
  assert.equal(req.failStatus, undefined);
  const res = r.witnesses[0].witness.results[1];
  assert.deepEqual(Object.keys(res).sort(), ['executed', 'id', 'matchedFrom', 'outcome', 'replayedFrom', 'status']);
  assert.equal(r.witnesses[2].witness.trace[1].at, 11);
});

test('publicRequest / publicResult：只暴露可复现字段', () => {
  const req = publicRequest({
    id: 'r1', tenant: 't-a', method: 'POST', route: '/orders', key: 'k-1', body: '{}',
    contentType: 'application/json', at: 0, duration: 1, status: 201, failStatus: null, secret: 'x',
  });
  assert.equal('secret' in req, false);
  assert.equal('failStatus' in req, false);
  const failed = publicRequest({ ...req, failStatus: 500 });
  assert.equal(failed.failStatus, 500);
  const res = publicResult({ id: 'r1', status: 201, executed: true, outcome: 'executed', replayedFrom: null, matchedFrom: null, tenant: 't-a', key: 'k-1' });
  assert.deepEqual(res, { id: 'r1', status: 201, executed: true, outcome: 'executed', replayedFrom: null, matchedFrom: null });
});
