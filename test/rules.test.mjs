import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES,
  finding, KIND_OF_CODE, UsageError, PolicyError,
} from '../src/index.mjs';

test('规则表：14 条规则码、唯一、层级合法、顺序表一致', () => {
  assert.equal(RULES.length, 14);
  assert.equal(new Set(RULES.map((r) => r.code)).size, 14);
  assert.equal(RULES_BY_CODE.size, 14);
  assert.equal(RULE_ORDER.size, 14);
  for (const r of RULES) {
    assert.ok(LAYERS.includes(r.layer), `${r.code} 层级非法`);
    assert.ok(SEVERITIES.includes(r.severity), `${r.code} 严重度非法`);
    assert.equal(typeof r.title, 'string');
    assert.equal(typeof r.summary, 'string');
    assert.equal(typeof r.breach, 'boolean');
    assert.ok(r.witness === 'fixture' || r.witness === 'mutation', `${r.code} witness 非法`);
  }
});

test('规则表：每个层级都有标签，且五个层级都有规则', () => {
  for (const layer of LAYERS) assert.equal(typeof LAYER_LABELS[layer], 'string');
  assert.equal(new Set(RULES.map((r) => r.layer)).size, LAYERS.length);
  assert.deepEqual(LAYERS, ['binding', 'isolation', 'retention', 'conformance', 'meta']);
});

test('规则表：deciding 严重度与 BREACH_CODES 口径一致', () => {
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
  for (const r of RULES) {
    if (r.breach) {
      assert.ok(r.severity === 'error' || r.severity === 'critical', `${r.code} breach 但严重度是 ${r.severity}`);
      assert.ok(BREACH_CODES.has(r.code));
      assert.ok(r.witnessKind, `${r.code} breach 但没有 witnessKind`);
    } else {
      assert.equal(BREACH_CODES.has(r.code), false);
    }
  }
  assert.deepEqual([...BREACH_CODES].sort(), ['IDP101', 'IDP102', 'IDP103', 'IDP104', 'IDP111', 'IDP121', 'IDP122', 'IDP123', 'IDP124']);
});

test('规则表：带 witnessKind 的规则必须由夹具触发，形态都在 WITNESS_KINDS 里', () => {
  for (const r of RULES) {
    if (r.witnessKind) {
      assert.equal(r.witness, 'fixture', `${r.code} 带 witnessKind 却不是 fixture`);
      assert.ok(WITNESS_KINDS.includes(r.witnessKind), `${r.code} 的 witnessKind 不在 WITNESS_KINDS`);
    }
  }
  assert.equal(WITNESS_KINDS.length, 12);
  assert.equal(RULES_BY_CODE.get('IDP150').witnessKind, null);
  assert.equal(RULES_BY_CODE.get('IDP151').witness, 'mutation');
});

test('KIND_OF_CODE 覆盖全部带 witnessKind 的规则码且形态一致', () => {
  const withKind = RULES.filter((r) => r.witnessKind);
  assert.equal(Object.keys(KIND_OF_CODE).length, withKind.length);
  for (const r of withKind) assert.equal(KIND_OF_CODE[r.code], r.witnessKind);
});

test('finding() 构造发现并拒绝未登记规则码', () => {
  const f = finding('IDP101', 'fingerprint.mode', '说明');
  assert.equal(f.code, 'IDP101');
  assert.equal(f.severity, 'error');
  assert.equal(f.title, 'replay-different-payload');
  assert.equal(f.layer, 'binding');
  assert.equal(f.subject, 'fingerprint.mode');
  assert.equal(f.message, '说明');
  assert.equal('witness' in f, false);
  const g = finding('IDP112', 'key.normalize', '说明', { kind: 'key-collapsed' });
  assert.deepEqual(g.witness, { kind: 'key-collapsed' });
  assert.throws(() => finding('IDP999', 'x', 'y'), /未登记的规则码/);
});

test('错误类型与机器码', () => {
  assert.equal(new UsageError('x').code, 'ERR_USAGE');
  assert.equal(new UsageError('x').name, 'UsageError');
  assert.equal(new PolicyError('x').code, 'ERR_POLICY');
  assert.equal(new PolicyError('x').name, 'PolicyError');
  assert.ok(new UsageError('x') instanceof Error);
  assert.ok(new PolicyError('x') instanceof Error);
});
