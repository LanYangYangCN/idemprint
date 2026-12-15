import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  auditPolicy, crossCheck, finding, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, KIND_OF_CODE, ALL_DIALS,
  verdictFromFindings, renderJson, provePolicy, validatePolicy, SCHEMA, collectWitnesses,
} from '../src/index.mjs';
import { auditFixture, fixturePolicy, fixtureRaw, ROOT, FIX_DIR } from './helpers.mjs';

const codesOf = (r) => r.findings.map((f) => f.code);
const validFixtures = () => readdirSync(FIX_DIR).filter((x) => x.endsWith('.json') && !x.startsWith('invalid-')).sort();

test('夹具矩阵：sound 类两份策略零发现、退出码 0', () => {
  for (const name of ['minimal.json', 'sound.json']) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'sound', name);
    assert.deepEqual(r.findings, [], name);
    assert.equal(r.proof.status, 'sound', name);
    assert.equal(r.witnesses.length, 0, name);
    assert.deepEqual(r.opaqueDials, [], name);
  }
});

test('夹具矩阵：提示类六份策略结论仍是 sound，只带 warning 发现', () => {
  const cases = [
    ['casefold-key.json', ['IDP112']],
    ['trim-key.json', ['IDP112']],
    ['mismatch-409.json', ['IDP131']],
    ['mismatch-400.json', ['IDP131']],
    ['cached-errors.json', ['IDP132']],
    ['warnings-stack.json', ['IDP112', 'IDP131', 'IDP132']],
  ];
  for (const [name, codes] of cases) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'sound', name);
    assert.equal(r.proof.status, 'sound', name);
    assert.deepEqual(codesOf(r), codes, name);
    assert.ok(r.findings.every((f) => f.severity === 'warning'), name);
    assert.equal(r.witnesses.length, codes.length, name);
  }
});

test('夹具矩阵：violation 类九份单问题策略各只有一条 error 发现且带受控见证', () => {
  const cases = [
    ['fingerprint-none.json', 'IDP101'], ['cross-route-replay.json', 'IDP102'],
    ['fingerprint-bypass.json', 'IDP103'], ['raw-fingerprint.json', 'IDP104'],
    ['cross-tenant-replay.json', 'IDP111'], ['late-retry.json', 'IDP121'],
    ['concurrent.json', 'IDP122'], ['duplicate-reexecutes.json', 'IDP123'],
    ['missing-key.json', 'IDP124'],
  ];
  for (const [name, code] of cases) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'violation', name);
    assert.equal(r.proof.status, 'unsound', name);
    assert.deepEqual(codesOf(r), [code], name);
    assert.equal(r.findings[0].severity, 'error', name);
    assert.equal(r.findings[0].witness.kind, KIND_OF_CODE[code], name);
    assert.equal(r.findings[0].witness.necessity, 'controlled', name);
    assert.equal(r.findings[0].witness.rootDial, r.witnesses[0].witness.rootDial, name);
    assert.equal(r.witnesses.length, 1, name);
  }
});

test('夹具矩阵：unproven 类三份策略给出 IDP150 且不冒充 sound', () => {
  for (const [name, dial] of [['opaque-fingerprint.json', 'fingerprint.mode'], ['opaque-missing-key.json', 'missingKey'], ['opaque-replay.json', 'replay']]) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'unproven', name);
    assert.equal(r.proof.status, 'unproven', name);
    assert.deepEqual(codesOf(r), ['IDP150'], name);
    assert.equal(r.findings[0].severity, 'unproven', name);
    assert.equal(r.findings[0].witness, undefined, name);
    assert.deepEqual(r.opaqueDials, [dial], name);
    assert.equal(r.witnesses.length, 0, name);
  }
});

test('夹具矩阵：multi-bug → IDP101 / IDP111 / IDP121 三条发现，violation 且带三条见证', () => {
  const r = auditFixture('multi-bug.json');
  assert.equal(r.verdict, 'violation');
  assert.deepEqual(codesOf(r), ['IDP101', 'IDP111', 'IDP121']);
  assert.deepEqual(r.findings.map((f) => f.severity), ['error', 'error', 'error']);
  assert.equal(r.witnesses.length, 3);
  assert.deepEqual(r.witnesses.map((w) => w.witness.kind), ['replayed-different-body', 'cross-tenant-replay', 'late-retry-executed']);
  assert.equal(r.proof.obligations.length, 12);
});

test('夹具矩阵：violation-plus-opaque → violation 优先，发现 [IDP101, IDP150]', () => {
  const r = auditFixture('violation-plus-opaque.json');
  assert.equal(r.verdict, 'violation');
  assert.equal(r.proof.status, 'unsound');
  assert.deepEqual(codesOf(r), ['IDP101', 'IDP150']);
  assert.equal(r.witnesses.length, 1);
  assert.equal(r.findings[0].witness.necessity, 'controlled');
  assert.equal(r.findings[1].witness, undefined);
  assert.deepEqual(r.opaqueDials, ['replay']);
});

test('夹具矩阵：warnings-stack → 三条提示发现，结论仍是 sound', () => {
  const r = auditFixture('warnings-stack.json');
  assert.equal(r.verdict, 'sound');
  assert.equal(r.proof.status, 'sound');
  assert.deepEqual(codesOf(r), ['IDP112', 'IDP131', 'IDP132']);
  assert.equal(r.findings.length, 3);
  assert.equal(r.witnesses.length, 3);
});

test('夹具矩阵：全部合法夹具的发现按 RULE_ORDER 升序，且结论等于 verdictFromFindings', () => {
  const names = validFixtures();
  assert.ok(names.length >= 22);
  for (const name of names) {
    const r = auditFixture(name);
    for (let i = 1; i < r.findings.length; i += 1) {
      assert.ok(RULE_ORDER.get(r.findings[i - 1].code) <= RULE_ORDER.get(r.findings[i].code), name);
    }
    assert.equal(r.verdict, verdictFromFindings(r.findings), name);
  }
});

test('夹具矩阵：全部合法夹具两层证据交叉核对通过（crossCheck 返回 null）', () => {
  for (const name of validFixtures()) {
    const r = auditFixture(name);
    const verdict = crossCheck(r.proof, r.witnesses, r.findings);
    assert.equal(verdict, null, `${name}: ${verdict}`);
    for (const f of r.findings) {
      const rule = RULES_BY_CODE.get(f.code);
      if (!rule.witnessKind) {
        assert.equal(f.witness, undefined, name);
        continue;
      }
      assert.equal(f.witness.kind, rule.witnessKind, name);
      assert.equal(f.witness.necessity === 'controlled' || f.witness.necessity === 'masked', true, name);
    }
  }
});

test('auditPolicy：结果字段契约与发现对象字段', () => {
  const r = auditFixture('multi-bug.json');
  assert.deepEqual(Object.keys(r).sort(), ['findings', 'opaqueDials', 'policy', 'proof', 'verdict', 'witnesses']);
  assert.equal(r.policy, '多处叠加：无指纹 + 跨租户共享记录 + TTL 短于重试窗口');
  assert.deepEqual(Object.keys(r.proof).sort(), ['obligations', 'status']);
  const f = r.findings[0];
  assert.deepEqual(Object.keys(f).sort(), ['code', 'layer', 'message', 'severity', 'subject', 'title', 'witness']);
  assert.equal(f.title, 'replay-different-payload');
  assert.equal(f.layer, 'binding');
  assert.equal(f.subject, 'fingerprint.mode');
  assert.equal(f.witness, r.witnesses[0].witness);
});

test('auditPolicy：发现文案 —— 绑定 / 隔离 / 时序 / 合规 / 元层', () => {
  assert.match(auditFixture('fingerprint-none.json').findings[0].message, /同键 k-1 的第二个请求携带不同请求体（\{"amount":100\} → \{"amount":999\}），却被当成重试/);
  assert.match(auditFixture('cross-route-replay.json').findings[0].message, /同键 k-1 从路由 \/orders 发到 \/refunds（请求体相同），命中同一记录并重放 r1 的 201 响应/);
  assert.match(auditFixture('fingerprint-bypass.json').findings[0].message, /把 Content-Type 换成 text\/plain/);
  assert.match(auditFixture('raw-fingerprint.json').findings[0].message, /同一份 JSON 的不同写法（\{"a":1,"b":2\} → \{"b":2,"a":1\}，键序不同），raw 指纹逐字节不同/);
  assert.match(auditFixture('cross-tenant-replay.json').findings[0].message, /租户 t-a 用键 k-1 建立的记录被租户 t-b 用同一把键命中/);
  assert.match(auditFixture('casefold-key.json').findings[0].message, /键 "Key-A" 与 "key-a" 经 casefold 规范化后折叠成同一把记录键/);
  assert.match(auditFixture('trim-key.json').findings[0].message, /键 "Key-A" 与 " Key-A " 经 trim 规范化后折叠成同一把记录键/);
  assert.match(auditFixture('late-retry.json').findings[0].message, /ttlSeconds=30 短于 retryWindowSeconds=600：第 31 秒的晚到重试/);
  assert.match(auditFixture('concurrent.json').findings[0].message, /storeInFlight=no：并发请求 r2（第 1 秒）在 r1 尚未完成时看不到占位记录/);
  assert.match(auditFixture('duplicate-reexecutes.json').findings[0].message, /replay=re-execute：顺序重试 r2 被识别为重复（matchedFrom=r1）却仍然再次执行处理器/);
  assert.match(auditFixture('missing-key.json').findings[0].message, /missingKey=proceed：两个缺键请求各自直接执行处理器/);
  assert.match(auditFixture('mismatch-409.json').findings[0].message, /同键异请求被判冲突（正确）但状态码是 409 而不是 422/);
  assert.match(auditFixture('cached-errors.json').findings[0].message, /storeErrors=yes：首次 500 也被写进记录 → 重试直接重放同一个 500 响应/);
});

test('auditPolicy：opaque 策略的发现不含见证，IDP150 的 subject 是 policy 并列出全部 opaque dial', () => {
  const r = auditFixture('opaque-fingerprint.json');
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].code, 'IDP150');
  assert.equal(r.findings[0].subject, 'policy');
  assert.equal(r.findings[0].message, '策略声明了模型外行为：fingerprint.mode');
  assert.equal(r.findings[0].witness, undefined);
  assert.equal(r.witnesses.length, 0);
  const many = auditPolicy(validatePolicy({ schema: SCHEMA, name: '多个 opaque', fingerprint: { mode: 'opaque', mismatchStatus: 'opaque' }, replay: 'opaque' }));
  assert.equal(many.verdict, 'unproven');
  assert.deepEqual(many.findings.map((f) => f.code), ['IDP150']);
  assert.equal(many.findings[0].message, '策略声明了模型外行为：fingerprint.mode、fingerprint.mismatchStatus、replay');
});

test('auditPolicy：两次审计同一策略的 JSON 报告逐字节相同', () => {
  const a = renderJson(auditFixture('multi-bug.json'));
  const b = renderJson(auditFixture('multi-bug.json'));
  assert.equal(a, b);
  assert.equal(JSON.parse(a).schema, 'idemprint.report.v1');
});

test('auditPolicy：单测直接调用 provePolicy / collectWitnesses 得到相同结果（audit 不篡改两层证据）', () => {
  const p = fixturePolicy('multi-bug.json');
  const r = auditPolicy(p);
  const proof = provePolicy(p);
  assert.deepEqual(r.proof, { status: proof.status, obligations: proof.obligations });
  assert.deepEqual(r.witnesses, collectWitnesses(p));
});

test('auditPolicy：见证的 message 含根因 dial 与受控归因说明', () => {
  for (const name of validFixtures()) {
    const r = auditFixture(name);
    for (const w of r.witnesses) {
      assert.match(w.message, /（根因 dial：[a-zA-Z.]+；/);
      assert.match(w.message, /只把该 dial 改回默认值，该见证消失|在隔离该 dial 的策略上复现（原策略上被其他 dial 遮蔽）/);
      assert.ok(ALL_DIALS.includes(w.witness.rootDial), `${name}: 未知根因 dial ${w.witness.rootDial}`);
    }
  }
});

test('crossCheck：正常结果返回 null', () => {
  const r = auditFixture('fingerprint-none.json');
  assert.equal(crossCheck(r.proof, r.witnesses, r.findings), null);
});

test('crossCheck：unsound 义务没有任何对应见证 → 报告矛盾', () => {
  const r = auditFixture('fingerprint-none.json');
  const msg = crossCheck(r.proof, [], r.findings);
  assert.equal(msg, '结构证明判定 B-BODY 不成立（应发 IDP101 之一），但见证搜索未能复现任何构造：两层证据矛盾');
});

test('crossCheck：带 witnessKind 的发现缺少对应形态见证 → 报告矛盾', () => {
  const proof = provePolicy(fixturePolicy('sound.json'));
  const msg = crossCheck(proof, [], [finding('IDP101', 'x', '注入的发现')]);
  assert.equal(msg, 'IDP101 被判为缺陷（replay-different-payload），但见证搜索未构造出任何复现');
});

test('crossCheck：发现带 witnessKind 但见证形态不一致 → 报告矛盾', () => {
  const r = auditFixture('fingerprint-none.json');
  const bad = [{ ...r.witnesses[0], witness: { ...r.witnesses[0].witness, kind: 'bogus' } }];
  const msg = crossCheck(r.proof, bad, r.findings);
  assert.equal(msg, 'IDP101（replay-different-payload）要求 replayed-different-body 形态的见证，实际只有 bogus：两层证据形态不一致');
});

test('crossCheck：见证复现了 breach 违规但结构证明说 sound → 报告矛盾', () => {
  const r = auditFixture('multi-bug.json');
  const lyingProof = { ...r.proof, status: 'sound' };
  const msg = crossCheck(lyingProof, r.witnesses, r.findings);
  assert.equal(msg, '见证搜索复现了违规（IDP101、IDP111、IDP121），但结构证明判定 sound：两层证据矛盾');
});

test('crossCheck：warning 义务没有见证也报矛盾（提示级偏离同样要能复现）', () => {
  const r = auditFixture('casefold-key.json');
  const msg = crossCheck(r.proof, [], r.findings);
  assert.equal(msg, '结构证明判定 I-NORMALIZE 存在提示级偏离（应发 IDP112 之一），但见证搜索未能复现任何构造：两层证据矛盾');
});

test('BREACH_CODES：只含 error / critical 的 breach 规则码', () => {
  assert.deepEqual([...BREACH_CODES].sort(), ['IDP101', 'IDP102', 'IDP103', 'IDP104', 'IDP111', 'IDP121', 'IDP122', 'IDP123', 'IDP124']);
  for (const code of BREACH_CODES) {
    const rule = RULES_BY_CODE.get(code);
    assert.equal(rule.breach, true);
    assert.ok(rule.severity === 'error' || rule.severity === 'critical');
  }
  assert.equal(RULES_BY_CODE.get('IDP112').breach, false);
  assert.equal(RULES_BY_CODE.get('IDP131').breach, false);
});

test('crossCheck：夹具 raw 的 schema 字段全部是 idemprint.policy.v1（invalid-schema 除外）', () => {
  for (const name of readdirSync(FIX_DIR).filter((x) => x.endsWith('.json'))) {
    if (name === 'invalid-schema.json') continue;
    const raw = fixtureRaw(name);
    assert.equal(raw.schema, SCHEMA, name);
  }
  assert.equal(fixtureRaw('invalid-schema.json').schema, 'idemprint.policy.v0');
  assert.equal(JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).name, 'idemprint');
});
