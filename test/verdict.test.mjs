import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VERDICTS, EXIT_CODES, VERDICT_LABELS, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from '../src/index.mjs';

test('三值结论与退出码表', () => {
  assert.deepEqual(VERDICTS, { SOUND: 'sound', VIOLATION: 'violation', UNPROVEN: 'unproven' });
  assert.deepEqual(EXIT_CODES, { SOUND: 0, VIOLATION: 1, USAGE: 2, UNPROVEN: 3 });
});

test('每个结论都有中文标签', () => {
  for (const v of Object.values(VERDICTS)) assert.equal(typeof VERDICT_LABELS[v], 'string');
  assert.match(VERDICT_LABELS.unproven, /不冒充 sound/);
});

test('effectOfSeverity：error/critical → violation，unproven → unproven，warning → null', () => {
  assert.equal(effectOfSeverity('critical'), 'violation');
  assert.equal(effectOfSeverity('error'), 'violation');
  assert.equal(effectOfSeverity('unproven'), 'unproven');
  assert.equal(effectOfSeverity('warning'), null);
  assert.equal(effectOfSeverity('info'), null);
});

test('verdictFromFindings：warning 不改变结论', () => {
  assert.equal(verdictFromFindings([]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'warning' }]), 'sound');
});

test('verdictFromFindings：violation 优先于 unproven', () => {
  assert.equal(verdictFromFindings([{ severity: 'unproven' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), 'violation');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'critical' }]), 'violation');
  assert.equal(verdictFromFindings([{ severity: 'error' }, { severity: 'unproven' }]), 'violation');
});

test('exitCodeForVerdict 与未知结论回落 2', () => {
  assert.equal(exitCodeForVerdict('sound'), 0);
  assert.equal(exitCodeForVerdict('violation'), 1);
  assert.equal(exitCodeForVerdict('unproven'), 3);
  assert.equal(exitCodeForVerdict('whatever'), 2);
});

test('combineProofStatuses：unsound > unproven > sound', () => {
  assert.equal(combineProofStatuses([]), 'sound');
  assert.equal(combineProofStatuses(['sound', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'unsound', 'sound']), 'unsound');
  assert.equal(combineProofStatuses(['warning', 'sound']), 'sound');
});
