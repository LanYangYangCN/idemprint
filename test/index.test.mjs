import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as api from '../src/index.mjs';
import { ROOT } from './helpers.mjs';

// 从命名空间对象解构，而不是具名 import：导出被改名时让断言红，而不是整份文件加载失败
const {
  VERSION, RULES, KIND_OF_CODE, ALL_DIALS, LAYERS, SEVERITIES, DECIDING_SEVERITIES,
  KEY_NORMALIZES, SCOPES, FP_MODES, COVERS_ROUTE, ON_UNCOMPUTABLE, MISMATCH_STATUSES,
  STORE_IN_FLIGHT, STORE_ERRORS, MISSING_KEY, REPLAYS, SCHEMA, DEFAULTS, WITNESS_KINDS, BREACH_CODES,
} = api;

test('index：公开导出恰好是预期清单（不多不少）', () => {
  const expected = [
    'VERSION', 'UsageError', 'PolicyError',
    'VERDICTS', 'EXIT_CODES', 'VERDICT_LABELS', 'effectOfSeverity', 'verdictFromFindings', 'exitCodeForVerdict', 'combineProofStatuses',
    'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'BREACH_CODES', 'WITNESS_KINDS', 'LAYERS', 'LAYER_LABELS', 'SEVERITIES', 'DECIDING_SEVERITIES', 'finding',
    'canonicalJson', 'sha256Hex', 'isJsonContentType', 'computeFingerprint',
    'validatePolicy', 'opaqueDials', 'SCHEMA', 'DEFAULTS', 'KEY_NORMALIZES', 'SCOPES', 'FP_MODES', 'COVERS_ROUTE',
    'ON_UNCOMPUTABLE', 'MISMATCH_STATUSES', 'STORE_IN_FLIGHT', 'STORE_ERRORS', 'MISSING_KEY', 'REPLAYS',
    'simulate', 'recordKeyOf', 'normalizeKey', 'fingerprintPolicyOf',
    'provePolicy',
    'collectWitnesses', 'KIND_OF_CODE', 'ALL_DIALS', 'resetDial', 'isDeviant', 'isolateDial', 'publicRequest', 'publicResult',
    'auditPolicy', 'crossCheck',
    'render', 'renderText', 'renderJson', 'renderMarkdown', 'VERDICT_MARK', 'severityTag', 'outcomeLabel',
    'run', 'parseArgs', 'loadPolicy', 'renderRules', 'renderExplain', 'USAGE',
  ];
  assert.equal(expected.length, 66);
  assert.deepEqual(Object.keys(api).sort(), [...expected].sort());
});

test('index：规则码 / 形态 / 枚举常量口径一致', () => {
  assert.equal(RULES.length, 14);
  assert.equal(Object.keys(KIND_OF_CODE).length, 12);
  assert.equal(ALL_DIALS.length, 12);
  assert.equal(WITNESS_KINDS.length, 12);
  assert.equal(BREACH_CODES.size, 9);
  assert.deepEqual(LAYERS, ['binding', 'isolation', 'retention', 'conformance', 'meta']);
  assert.deepEqual(SEVERITIES, ['critical', 'error', 'warning', 'unproven']);
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
  assert.deepEqual(KEY_NORMALIZES, ['exact', 'trim', 'casefold', 'opaque']);
  assert.deepEqual(SCOPES, ['included', 'omitted', 'opaque']);
  assert.deepEqual(FP_MODES, ['canonical', 'raw', 'none', 'opaque']);
  assert.deepEqual(COVERS_ROUTE, ['yes', 'no', 'opaque']);
  assert.deepEqual(ON_UNCOMPUTABLE, ['reject', 'skip-check', 'opaque']);
  assert.deepEqual(MISMATCH_STATUSES, ['422', '409', '400', 'opaque']);
  assert.deepEqual(STORE_IN_FLIGHT, ['yes', 'no', 'opaque']);
  assert.deepEqual(STORE_ERRORS, ['no', 'yes', 'opaque']);
  assert.deepEqual(MISSING_KEY, ['reject-400', 'proceed', 'opaque']);
  assert.deepEqual(REPLAYS, ['cached', 're-execute', 'opaque']);
  assert.equal(SCHEMA, 'idemprint.policy.v1');
  assert.equal(DEFAULTS.record.ttlSeconds, 86400);
});

test('index：VERSION 与 package.json 一致', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(VERSION, pkg.version);
  assert.equal(pkg.name, 'idemprint');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.bin.idemprint, 'bin/idemprint.mjs');
  assert.equal(pkg.main, 'src/index.mjs');
  assert.equal('dependencies' in pkg, false);
  assert.equal('devDependencies' in pkg, false);
  assert.equal(pkg.engines.node, '>=20.6');
});
