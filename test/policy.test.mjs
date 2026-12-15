import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validatePolicy, opaqueDials, PolicyError, SCHEMA, DEFAULTS,
  KEY_NORMALIZES, SCOPES, FP_MODES, COVERS_ROUTE, ON_UNCOMPUTABLE, MISMATCH_STATUSES,
  STORE_IN_FLIGHT, STORE_ERRORS, MISSING_KEY, REPLAYS,
} from '../src/index.mjs';

const S = { schema: SCHEMA };

test('validatePolicy：只给 schema 时填满默认值', () => {
  const p = validatePolicy(S);
  assert.equal(p.schema, SCHEMA);
  assert.equal(p.name, 'unnamed');
  assert.deepEqual(p.key, { normalize: 'exact', scopeTenant: 'included', scopeRoute: 'included' });
  assert.deepEqual(p.fingerprint, { mode: 'canonical', coversRoute: 'yes', onUncomputable: 'reject', mismatchStatus: '422' });
  assert.deepEqual(p.record, { ttlSeconds: 86400, retryWindowSeconds: 60, storeInFlight: 'yes', storeErrors: 'no' });
  assert.equal(p.missingKey, 'reject-400');
  assert.equal(p.replay, 'cached');
  assert.deepEqual(p, { schema: SCHEMA, name: 'unnamed', ...DEFAULTS });
});

test('validatePolicy：显式字段覆盖默认值并归一', () => {
  const p = validatePolicy({
    ...S,
    name: '订单',
    key: { normalize: 'trim', scopeTenant: 'omitted', scopeRoute: 'omitted' },
    fingerprint: { mode: 'raw', coversRoute: 'no', onUncomputable: 'skip-check', mismatchStatus: '409' },
    record: { ttlSeconds: 30, retryWindowSeconds: 600, storeInFlight: 'no', storeErrors: 'yes' },
    missingKey: 'proceed',
    replay: 're-execute',
  });
  assert.equal(p.name, '订单');
  assert.deepEqual(p.key, { normalize: 'trim', scopeTenant: 'omitted', scopeRoute: 'omitted' });
  assert.deepEqual(p.fingerprint, { mode: 'raw', coversRoute: 'no', onUncomputable: 'skip-check', mismatchStatus: '409' });
  assert.deepEqual(p.record, { ttlSeconds: 30, retryWindowSeconds: 600, storeInFlight: 'no', storeErrors: 'yes' });
  assert.equal(p.missingKey, 'proceed');
  assert.equal(p.replay, 're-execute');
});

test('validatePolicy：schema 写错 / 非对象 → PolicyError', () => {
  assert.throws(() => validatePolicy({ schema: 'idemprint.policy.v0' }), /schema 必须是 "idemprint.policy.v1"/);
  assert.throws(() => validatePolicy({}), PolicyError);
  assert.throws(() => validatePolicy(null), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy([]), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy('x'), /策略必须是 JSON 对象/);
});

test('validatePolicy：未知顶层字段与未知嵌套字段 → PolicyError', () => {
  assert.throws(() => validatePolicy({ ...S, ttl: 10 }), /策略 里不认识的字段：ttl/);
  assert.throws(() => validatePolicy({ ...S, key: { scope: 'tenant' } }), /key 里不认识的字段：scope/);
  assert.throws(() => validatePolicy({ ...S, fingerprint: { hash: 'sha256' } }), /fingerprint 里不认识的字段：hash/);
  assert.throws(() => validatePolicy({ ...S, record: { ttl: 1 } }), /record 里不认识的字段：ttl/);
  assert.throws(() => validatePolicy({ ...S, key: 'exact' }), /key 必须是对象/);
  assert.throws(() => validatePolicy({ ...S, record: [] }), /record 必须是对象/);
});

test('validatePolicy：枚举值不合法 → PolicyError（列出允许值）', () => {
  assert.throws(() => validatePolicy({ ...S, fingerprint: { mode: 'hash' } }), /fingerprint\.mode 必须是 canonical \/ raw \/ none \/ opaque 之一（收到 "hash"）/);
  assert.throws(() => validatePolicy({ ...S, key: { normalize: 'lower' } }), /key\.normalize 必须是/);
  assert.throws(() => validatePolicy({ ...S, key: { scopeTenant: 'shared' } }), /key\.scopeTenant 必须是/);
  assert.throws(() => validatePolicy({ ...S, fingerprint: { coversRoute: true } }), /fingerprint\.coversRoute 必须是/);
  assert.throws(() => validatePolicy({ ...S, fingerprint: { onUncomputable: 'ignore' } }), /fingerprint\.onUncomputable 必须是/);
  assert.throws(() => validatePolicy({ ...S, fingerprint: { mismatchStatus: 422 } }), /fingerprint\.mismatchStatus 必须是/);
  assert.throws(() => validatePolicy({ ...S, record: { storeInFlight: 'maybe' } }), /record\.storeInFlight 必须是/);
  assert.throws(() => validatePolicy({ ...S, record: { storeErrors: 'always' } }), /record\.storeErrors 必须是/);
  assert.throws(() => validatePolicy({ ...S, missingKey: 'ignore' }), /missingKey 必须是/);
  assert.throws(() => validatePolicy({ ...S, replay: 'replay' }), /replay 必须是/);
});

test('validatePolicy：ttlSeconds / retryWindowSeconds 必须是正整数', () => {
  assert.throws(() => validatePolicy({ ...S, record: { ttlSeconds: 0 } }), /record\.ttlSeconds 必须是正整数（收到 0）/);
  assert.throws(() => validatePolicy({ ...S, record: { ttlSeconds: -1 } }), /record\.ttlSeconds 必须是正整数/);
  assert.throws(() => validatePolicy({ ...S, record: { ttlSeconds: 1.5 } }), /record\.ttlSeconds 必须是正整数/);
  assert.throws(() => validatePolicy({ ...S, record: { ttlSeconds: '60' } }), /record\.ttlSeconds 必须是正整数/);
  assert.throws(() => validatePolicy({ ...S, record: { retryWindowSeconds: -5 } }), /record\.retryWindowSeconds 必须是正整数（收到 -5）/);
  assert.throws(() => validatePolicy({ ...S, record: { retryWindowSeconds: 0 } }), /record\.retryWindowSeconds 必须是正整数/);
  assert.equal(validatePolicy({ ...S, record: { ttlSeconds: 1 } }).record.ttlSeconds, 1);
});

test('validatePolicy：name 必须是非空字符串', () => {
  assert.throws(() => validatePolicy({ ...S, name: '' }), /name 必须是非空字符串/);
  assert.throws(() => validatePolicy({ ...S, name: 42 }), /name 必须是非空字符串/);
  assert.equal(validatePolicy({ ...S, name: 'x' }).name, 'x');
  assert.equal(validatePolicy(S).name, 'unnamed');
});

test('opaqueDials：按 key → fingerprint → record → missingKey → replay 固定顺序列出', () => {
  assert.deepEqual(opaqueDials(validatePolicy(S)), []);
  const p = validatePolicy({
    ...S,
    key: { normalize: 'opaque', scopeTenant: 'opaque', scopeRoute: 'opaque' },
    fingerprint: { mode: 'opaque', coversRoute: 'opaque', onUncomputable: 'opaque', mismatchStatus: 'opaque' },
    record: { storeInFlight: 'opaque', storeErrors: 'opaque' },
    missingKey: 'opaque',
    replay: 'opaque',
  });
  assert.deepEqual(opaqueDials(p), [
    'key.normalize', 'key.scopeTenant', 'key.scopeRoute',
    'fingerprint.mode', 'fingerprint.coversRoute', 'fingerprint.onUncomputable', 'fingerprint.mismatchStatus',
    'record.storeInFlight', 'record.storeErrors', 'missingKey', 'replay',
  ]);
  assert.deepEqual(opaqueDials(validatePolicy({ ...S, fingerprint: { mode: 'opaque' } })), ['fingerprint.mode']);
});

test('validatePolicy：opaque 是每个枚举 dial 的合法取值', () => {
  // 独立口径：逐个写死「哪个 dial 接受 opaque」，不拿实现导出的枚举表当判据
  const opaquePatches = [
    [{ key: { normalize: 'opaque' } }, (p) => p.key.normalize],
    [{ key: { scopeTenant: 'opaque' } }, (p) => p.key.scopeTenant],
    [{ key: { scopeRoute: 'opaque' } }, (p) => p.key.scopeRoute],
    [{ fingerprint: { mode: 'opaque' } }, (p) => p.fingerprint.mode],
    [{ fingerprint: { coversRoute: 'opaque' } }, (p) => p.fingerprint.coversRoute],
    [{ fingerprint: { onUncomputable: 'opaque' } }, (p) => p.fingerprint.onUncomputable],
    [{ fingerprint: { mismatchStatus: 'opaque' } }, (p) => p.fingerprint.mismatchStatus],
    [{ record: { storeInFlight: 'opaque' } }, (p) => p.record.storeInFlight],
    [{ record: { storeErrors: 'opaque' } }, (p) => p.record.storeErrors],
    [{ missingKey: 'opaque' }, (p) => p.missingKey],
    [{ replay: 'opaque' }, (p) => p.replay],
  ];
  for (const [patch, read] of opaquePatches) assert.equal(read(validatePolicy({ ...S, ...patch })), 'opaque');
  for (const v of KEY_NORMALIZES) assert.equal(validatePolicy({ ...S, key: { normalize: v } }).key.normalize, v);
  for (const v of SCOPES) assert.equal(validatePolicy({ ...S, key: { scopeTenant: v } }).key.scopeTenant, v);
  for (const v of FP_MODES) assert.equal(validatePolicy({ ...S, fingerprint: { mode: v } }).fingerprint.mode, v);
  for (const v of COVERS_ROUTE) assert.equal(validatePolicy({ ...S, fingerprint: { coversRoute: v } }).fingerprint.coversRoute, v);
  for (const v of ON_UNCOMPUTABLE) assert.equal(validatePolicy({ ...S, fingerprint: { onUncomputable: v } }).fingerprint.onUncomputable, v);
  for (const v of MISMATCH_STATUSES) assert.equal(validatePolicy({ ...S, fingerprint: { mismatchStatus: v } }).fingerprint.mismatchStatus, v);
  for (const v of STORE_IN_FLIGHT) assert.equal(validatePolicy({ ...S, record: { storeInFlight: v } }).record.storeInFlight, v);
  for (const v of STORE_ERRORS) assert.equal(validatePolicy({ ...S, record: { storeErrors: v } }).record.storeErrors, v);
  for (const v of MISSING_KEY) assert.equal(validatePolicy({ ...S, missingKey: v }).missingKey, v);
  for (const v of REPLAYS) assert.equal(validatePolicy({ ...S, replay: v }).replay, v);
});
