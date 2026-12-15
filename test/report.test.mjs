import test from 'node:test';
import assert from 'node:assert/strict';
import {
  render, renderText, renderJson, renderMarkdown, VERDICT_MARK, severityTag, outcomeLabel, EXIT_CODES,
} from '../src/index.mjs';
import { auditFixture } from './helpers.mjs';

test('report 导出：VERDICT_MARK 与 severityTag 映射', () => {
  assert.deepEqual(VERDICT_MARK, { sound: '✔', violation: '✘', unproven: '？' });
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('other'), 'other');
});

test('outcomeLabel：八种结局都有中文标签', () => {
  assert.equal(outcomeLabel({ outcome: 'executed' }), '已执行');
  assert.equal(outcomeLabel({ outcome: 'executed-unkeyed' }), '缺键直接执行');
  assert.equal(outcomeLabel({ outcome: 'missing-key' }), '缺键拒绝（未执行）');
  assert.equal(outcomeLabel({ outcome: 'replayed', replayedFrom: 'r1' }), '重放自 r1（未执行）');
  assert.equal(outcomeLabel({ outcome: 'in-flight-rejected' }), '处理中拒绝 409（未执行）');
  assert.equal(outcomeLabel({ outcome: 'duplicate-reexecuted', matchedFrom: 'r1' }), '识别为重复（匹配 r1）但仍执行');
  assert.equal(outcomeLabel({ outcome: 'uncomputable-rejected' }), '指纹不可算拒绝（未执行）');
  assert.equal(outcomeLabel({ outcome: 'mismatch-rejected' }), '冲突拒绝（未执行）');
  assert.equal(outcomeLabel({ outcome: 'weird' }), 'weird');
});

test('renderText：sound 策略的结论行与「未发现」文案，退出码行在最后', () => {
  const text = renderText(auditFixture('sound.json'));
  const lines = text.split('\n');
  assert.equal(lines[0], '策略：订单接口：默认口径（canonical 指纹 + 租户/路由隔离 + 24h 保留）');
  assert.equal(lines[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.ok(text.includes('未发现任何会改变结论的发现。'));
  assert.ok(text.includes('结构证明的每条义务都成立，见证搜索也未能复现任何违规轨迹。'));
  assert.equal(lines[lines.length - 1], '退出码：0');
});

test('renderText：violation 策略含分组标题、发现与可复现轨迹', () => {
  const text = renderText(auditFixture('fingerprint-none.json'));
  assert.ok(text.includes('── 会改变结论的发现（1）──────────────────────────────'));
  assert.ok(text.includes('  [错误] IDP101 replay-different-payload（绑定层）'));
  assert.ok(text.includes('      轨迹：'));
  assert.ok(text.includes('      r1  租户=t-a POST /orders 键=k-1 请求体={"amount":100} @0s → 201 已执行'));
  assert.ok(text.includes('      r2  租户=t-a POST /orders 键=k-1 请求体={"amount":999} @10s → 201 重放自 r1（未执行）'));
  assert.ok(text.includes('      归因：只把该 dial 改回默认值，该见证消失（受控）'));
  assert.equal(text.split('\n').pop(), '退出码：1');
  assert.equal(text.includes('见证类型：'), false);
});

test('renderText：提示分栏与「不改变结论」标注（三态折叠）', () => {
  const text = renderText(auditFixture('warnings-stack.json'));
  assert.ok(text.includes('结论：✔ sound（结构证明 sound｜见证 3 条｜发现 3 条）'));
  assert.ok(text.includes('── 提示（3）· 不改变结论，仅供排查 ────────────────'));
  assert.equal(text.includes('会改变结论的发现'), false);
  assert.ok(text.includes('  [提示] IDP112 key-normalization-collapse（隔离层）'));
  assert.ok(text.includes('  [提示] IDP131 mismatch-status-nonstandard（合规层）'));
  assert.ok(text.includes('  [提示] IDP132 cached-error-sticky（合规层）'));
  assert.equal(text.split('\n').pop(), '退出码：0');
});

test('renderText：unproven 策略的 opaque 声明与「不把不知道当成没问题」', () => {
  const text = renderText(auditFixture('opaque-fingerprint.json'));
  assert.ok(text.includes('结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）'));
  assert.ok(text.includes('── 模型外行为与弃权（1）────────────────────────────'));
  assert.ok(text.includes('  声明为 opaque 的 dial：fingerprint.mode'));
  assert.ok(text.includes('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。'));
  assert.equal(text.split('\n').pop(), '退出码：3');
});

test('renderText：--verbose 追加见证类型与根因 dial', () => {
  const text = renderText(auditFixture('cross-route-replay.json'), { verbose: true });
  const lines = text.split('\n');
  assert.ok(lines.includes('      见证类型：cross-route-replay'));
  assert.ok(lines.includes('      根因 dial：key.scopeRoute'));
  const plainLines = renderText(auditFixture('cross-route-replay.json')).split('\n');
  assert.equal(plainLines.some((l) => l.startsWith('      见证类型：')), false);
  assert.equal(plainLines.some((l) => l.startsWith('      根因 dial：')), false);
});

test('renderText：--quiet 之外退出码行永远是最后一行，且与 verdict 一致', () => {
  for (const [name, code] of [['sound.json', 0], ['warnings-stack.json', 0], ['multi-bug.json', 1], ['opaque-replay.json', 3]]) {
    const text = renderText(auditFixture(name));
    assert.equal(text.split('\n').pop(), `退出码：${code}`, name);
  }
});

test('renderJson：字段契约、键序、witnessCount 一致、无见证的发现不带 witness 键', () => {
  const result = auditFixture('violation-plus-opaque.json');
  const raw = renderJson(result);
  const obj = JSON.parse(raw);
  assert.deepEqual(Object.keys(obj), ['schema', 'policy', 'verdict', 'exitCode', 'proof', 'witnessCount', 'opaqueDials', 'findings']);
  assert.equal(obj.schema, 'idemprint.report.v1');
  assert.equal(obj.verdict, 'violation');
  assert.equal(obj.exitCode, EXIT_CODES.VIOLATION);
  assert.equal(obj.witnessCount, result.witnesses.length);
  assert.deepEqual(obj.opaqueDials, ['replay']);
  assert.equal(obj.findings.length, 2);
  assert.equal('witness' in obj.findings[0], true);
  assert.equal('witness' in obj.findings[1], false);
  assert.deepEqual(Object.keys(obj.findings[1]).sort(), ['code', 'layer', 'message', 'severity', 'subject', 'title']);
  assert.ok(raw.includes('\n  "findings": ['));
});

test('renderMarkdown：标题、结论行、义务表、发现表、可复现轨迹', () => {
  const md = renderMarkdown(auditFixture('multi-bug.json'));
  assert.ok(md.startsWith('# 幂等键 + 请求指纹策略审计 — 多处叠加：无指纹 + 跨租户共享记录 + TTL 短于重试窗口\n'));
  assert.ok(md.includes('**结论：violation**（结构证明 unsound，见证 3 条，发现 3 条）'));
  assert.ok(md.includes('## 结构证明义务'));
  assert.ok(md.includes('| 义务 | 主张 | 状态 | 说明 |'));
  assert.ok(md.includes('| `B-BODY` | 同键不同请求体不会被当成重试 | unsound |'));
  assert.ok(md.includes('## 发现'));
  assert.ok(md.includes('| `IDP101` | error | binding | replay-different-payload |'));
  assert.ok(md.includes('## 可复现轨迹'));
  assert.ok(md.includes('- `IDP101` — 同键 k-1 的第二个请求携带不同请求体'));
});

test('renderMarkdown：零发现时发现表写「无。」且没有轨迹段', () => {
  const md = renderMarkdown(auditFixture('sound.json'));
  assert.ok(md.includes('## 发现\n\n无。\n'));
  assert.equal(md.includes('## 可复现轨迹'), false);
  assert.ok(md.includes('| `R-TTL` | 记录保留覆盖客户端重试窗口 | sound |'));
});

test('render：格式分发 text / json / markdown / md，未知格式回落 text', () => {
  const result = auditFixture('sound.json');
  assert.equal(render(result, 'json'), renderJson(result));
  assert.equal(render(result, 'markdown'), renderMarkdown(result));
  assert.equal(render(result, 'md'), renderMarkdown(result));
  assert.equal(render(result, 'text'), renderText(result));
  assert.equal(render(result, 'xml'), renderText(result));
  assert.equal(render(result, 'md', { verbose: true }), renderMarkdown(result));
});
