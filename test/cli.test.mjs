import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import {
  run, parseArgs, loadPolicy, renderRules, renderExplain, USAGE, RULES, RULES_BY_CODE,
  UsageError, PolicyError, VERSION, EXIT_CODES,
} from '../src/index.mjs';
import { ROOT, FIX_DIR } from './helpers.mjs';

const BIN = join(ROOT, 'bin', 'idemprint.mjs');
const EX = (name) => join(FIX_DIR, name);

function runBin(args) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, encoding: 'utf8', env, maxBuffer: 8 * 1024 * 1024 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

test('parseArgs：子命令与位置参数', () => {
  assert.deepEqual(parseArgs(['audit', 'a.json']), { command: 'audit', file: 'a.json', format: 'text', verbose: false, quiet: false, code: null, help: false, version: false });
  const ex = parseArgs(['explain', 'IDP101']);
  assert.equal(ex.command, 'explain');
  assert.equal(ex.code, 'IDP101');
  assert.equal(ex.file, null);
  assert.equal(parseArgs(['rules']).command, 'rules');
  assert.equal(parseArgs([]).command, null);
});

test('parseArgs：--format=json 写法、--verbose、--quiet / -q', () => {
  assert.equal(parseArgs(['audit', 'a.json', '--format=json']).format, 'json');
  assert.equal(parseArgs(['audit', 'a.json', '--format', 'markdown']).format, 'markdown');
  assert.equal(parseArgs(['audit', 'a.json', '--format', 'md']).format, 'md');
  assert.equal(parseArgs(['audit', 'a.json', '--verbose']).verbose, true);
  assert.equal(parseArgs(['audit', 'a.json', '--quiet']).quiet, true);
  assert.equal(parseArgs(['audit', 'a.json', '-q']).quiet, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
});

test('parseArgs：--format 缺值 / 非法格式 / 未知选项 → UsageError', () => {
  assert.throws(() => parseArgs(['audit', 'a.json', '--format']), /--format 需要一个值/);
  assert.throws(() => parseArgs(['audit', 'a.json', '--format', 'xml']), /--format 不支持 "xml"/);
  assert.throws(() => parseArgs(['audit', 'a.json', '--format=xml']), /--format 不支持 "xml"/);
  assert.throws(() => parseArgs(['audit', 'a.json', '--bogus']), /不认识的选项：--bogus/);
  assert.throws(() => parseArgs(['-x']), UsageError);
});

test('run：--version / --help / -h / 无参数', () => {
  assert.deepEqual(run(['--version']), { stdout: `idemprint ${VERSION}`, exitCode: 0 });
  assert.deepEqual(run(['--help']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run(['-h']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run([]), { stdout: USAGE, exitCode: 2 });
  assert.ok(USAGE.includes('idemprint audit <policy.json>'));
  assert.ok(USAGE.includes('退出码：'));
});

test('run audit：sound → 退出码 0，含结论行与退出码行', () => {
  const r = run(['audit', EX('sound.json')]);
  assert.equal(r.exitCode, 0);
  assert.ok(r.stdout.startsWith('策略：订单接口：默认口径'));
  assert.ok(r.stdout.includes('结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）'));
  assert.ok(r.stdout.endsWith('退出码：0'));
});

test('run audit：violation → 退出码 1，含发现与逐项复现行', () => {
  const r = run(['audit', EX('fingerprint-none.json')]);
  assert.equal(r.exitCode, 1);
  assert.ok(r.stdout.includes('  [错误] IDP101 replay-different-payload（绑定层）'));
  assert.ok(r.stdout.includes('      轨迹：'));
  assert.ok(r.stdout.includes('      归因：只把该 dial 改回默认值，该见证消失（受控）'));
  assert.ok(r.stdout.endsWith('退出码：1'));
});

test('run audit：unproven → 退出码 3，且声明不冒充 sound', () => {
  const r = run(['audit', EX('opaque-missing-key.json')]);
  assert.equal(r.exitCode, 3);
  assert.ok(r.stdout.includes('结论：？ unproven'));
  assert.ok(r.stdout.includes('本工具不把「不知道」当成「没问题」'));
  assert.ok(r.stdout.endsWith('退出码：3'));
});

test('run audit：--quiet 只留结论行与退出码行，退出码行不折叠', () => {
  assert.deepEqual(run(['audit', EX('multi-bug.json'), '--quiet']), { stdout: '结论：violation\n退出码：1', exitCode: 1 });
  assert.deepEqual(run(['audit', EX('sound.json'), '-q']), { stdout: '结论：sound\n退出码：0', exitCode: 0 });
  assert.deepEqual(run(['audit', EX('opaque-replay.json'), '--quiet']), { stdout: '结论：unproven\n退出码：3', exitCode: 3 });
});

test('run audit：--format=json / markdown / md 分发正确', () => {
  const j = run(['audit', EX('multi-bug.json'), '--format=json']);
  assert.equal(j.exitCode, 1);
  assert.equal(JSON.parse(j.stdout).schema, 'idemprint.report.v1');
  assert.equal(JSON.parse(j.stdout).exitCode, 1);
  const m = run(['audit', EX('multi-bug.json'), '--format', 'markdown']);
  assert.ok(m.stdout.startsWith('# 幂等键 + 请求指纹策略审计 — '));
  const d = run(['audit', EX('multi-bug.json'), '--format=md']);
  assert.equal(d.stdout, m.stdout);
});

test('run audit：--verbose 展开见证类型与根因 dial', () => {
  const r = run(['audit', EX('raw-fingerprint.json'), '--verbose']);
  assert.equal(r.exitCode, 1);
  assert.ok(r.stdout.includes('      见证类型：false-conflict'));
  assert.ok(r.stdout.includes('      根因 dial：fingerprint.mode'));
});

test('run rules：text / json / markdown 都输出 14 条结构化规则', () => {
  const t = run(['rules']);
  assert.equal(t.exitCode, 0);
  assert.ok(t.stdout.startsWith('规则码总表（按层级）'));
  assert.ok(t.stdout.includes('── binding ──'));
  assert.ok(t.stdout.endsWith('共 14 条规则码。'));
  const j = run(['rules', '--format', 'json']);
  const arr = JSON.parse(j.stdout);
  assert.equal(arr.length, 14);
  assert.deepEqual(Object.keys(arr[0]), ['code', 'layer', 'severity', 'title', 'summary', 'breach', 'witnessKind']);
  const m = run(['rules', '--format=markdown']);
  assert.equal(JSON.parse(m.stdout).length, 14);
});

test('run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据', () => {
  const a = run(['explain', 'IDP101']);
  assert.equal(a.exitCode, 0);
  assert.ok(a.stdout.startsWith('IDP101 — replay-different-payload\n'));
  assert.ok(a.stdout.includes('层级：binding'));
  assert.ok(a.stdout.includes('严重度：error'));
  assert.ok(a.stdout.includes('是否说明「幂等契约被破坏」：是'));
  assert.ok(a.stdout.includes('含义：\n  fingerprint.mode=none'));
  assert.ok(a.stdout.includes('判据：\n  必须构造出 replayed-different-body 形态的见证'));
  assert.deepEqual(run(['explain', 'idp101']), a);
  assert.deepEqual(run(['explain', 'IdP101']), a);
  const warn = run(['explain', 'IDP112']);
  assert.ok(warn.stdout.includes('严重度：warning（提示，不改变结论）'));
  assert.ok(warn.stdout.includes('是否说明「幂等契约被破坏」：否'));
  const meta = run(['explain', 'IDP151']);
  assert.ok(meta.stdout.includes('该规则码由结构证明与见证搜索的交叉核对触发'));
});

test('run explain：缺规则码 / 未登记规则码 → UsageError', () => {
  assert.throws(() => run(['explain']), /缺少规则码：idemprint explain IDP101/);
  assert.throws(() => run(['explain', 'IDP999']), /未登记的规则码：IDP999/);
  assert.throws(() => run(['explain', 'nope']), UsageError);
});

test('run：不认识的子命令 → UsageError（不静默回落）', () => {
  assert.throws(() => run(['frobnicate']), /不认识的子命令：frobnicate/);
  assert.throws(() => run(['frobnicate']), UsageError);
});

test('loadPolicy：缺路径 / 读不到文件 → UsageError；非法 JSON → PolicyError', () => {
  assert.throws(() => loadPolicy(null), /缺少策略文件路径/);
  assert.throws(() => loadPolicy(EX('no-such-file.json')), /读不到策略文件/);
  assert.throws(() => loadPolicy(EX('no-such-file.json')), UsageError);
  assert.throws(() => loadPolicy(EX('invalid-schema.json')), PolicyError);
  const p = loadPolicy(EX('minimal.json'));
  assert.equal(p.schema, 'idemprint.policy.v1');
  assert.equal(p.name, 'unnamed');
});

test('loadPolicy：策略结构不合法 → PolicyError 透传', () => {
  assert.throws(() => loadPolicy(EX('invalid-ttl.json')), /record\.ttlSeconds 必须是正整数（收到 0）/);
  assert.throws(() => loadPolicy(EX('invalid-enum.json')), PolicyError);
  assert.throws(() => loadPolicy(EX('invalid-field.json')), PolicyError);
  assert.throws(() => loadPolicy(EX('invalid-name.json')), PolicyError);
  assert.throws(() => loadPolicy(EX('invalid-status.json')), PolicyError);
  assert.throws(() => loadPolicy(EX('invalid-nested-field.json')), PolicyError);
  assert.throws(() => loadPolicy(EX('invalid-retry-window.json')), PolicyError);
});

test('renderRules / renderExplain：直接调用与 run 的输出一致', () => {
  assert.equal(renderRules(RULES), run(['rules']).stdout);
  assert.equal(renderRules(RULES, 'json'), run(['rules', '--format=json']).stdout);
  assert.equal(renderExplain(RULES_BY_CODE.get('IDP124')), run(['explain', 'IDP124']).stdout);
  assert.equal(RULES_BY_CODE.size, 14);
});

test('bin：端到端退出码 0 / 1 / 3 与 stdout 末行一致', () => {
  for (const [name, verdict, code] of [['sound.json', 'sound', 0], ['multi-bug.json', 'violation', 1], ['opaque-replay.json', 'unproven', 3]]) {
    const r = runBin(['audit', EX(name)]);
    assert.equal(r.code, code, name);
    assert.equal(r.stderr, '', name);
    assert.equal(r.stdout.trimEnd().split('\n').pop(), `退出码：${code}`, name);
    assert.ok(r.stdout.includes(`结论：`), name);
    assert.ok(r.stdout.includes(` ${verdict}（`), name);
  }
});

test('bin：用法错误与策略错误走 stderr「错误：」+ 退出码 2', () => {
  const missing = runBin(['audit', EX('no-such-file.json')]);
  assert.equal(missing.code, 2);
  assert.equal(missing.stdout, '');
  assert.match(missing.stderr, /^错误：读不到策略文件/);
  const badPolicy = runBin(['audit', EX('invalid-ttl.json')]);
  assert.equal(badPolicy.code, 2);
  assert.equal(badPolicy.stdout, '');
  assert.equal(badPolicy.stderr, '错误：record.ttlSeconds 必须是正整数（收到 0）\n');
  const badUsage = runBin(['frobnicate']);
  assert.equal(badUsage.code, 2);
  assert.equal(badUsage.stderr, '错误：不认识的子命令：frobnicate\n');
  const badOption = runBin(['audit', EX('sound.json'), '--bogus']);
  assert.equal(badOption.code, 2);
  assert.match(badOption.stderr, /^错误：不认识的选项：--bogus/);
});

test('bin：--quiet 的 stdout 仍以退出码行结尾', () => {
  const r = runBin(['audit', EX('fingerprint-none.json'), '--quiet']);
  assert.equal(r.code, 1);
  assert.equal(r.stdout, '结论：violation\n退出码：1\n');
  assert.equal(r.stderr, '');
  const v = runBin(['--version']);
  assert.equal(v.code, 0);
  assert.equal(v.stdout, `idemprint ${VERSION}\n`);
  const h = runBin(['--help']);
  assert.equal(h.code, 0);
  assert.ok(h.stdout.startsWith('idemprint — 审一份「幂等键 + 请求指纹」策略'));
});
