// 门禁⑥：与外部标准 / 独立重实现交叉验证。
//
// 本工具的核心主张是「canonicalJson 符合 RFC 8785（JCS）、求值器按声明的语义运行、
// 每条见证真的复现了它声称的违规」。这些主张不能由实现自己证明，所以这里用**不经过
// proof.mjs / witness.mjs** 的独立路径逐点对账：
//
//   A. RFC 8785 §3.2.3 示例向量（数字 / 字符串 / 字面量）与键排序示例，逐字节一致；
//   B. canonicalJson 代数性质：往返、键序无关、幂等、数字形态归一、2^53 以上的 JS 数字边界如实记录；
//   C. SHA-256 已知向量（外部事实）；
//   D. isJsonContentType 判定表（RFC 6838 / 6839：application/json 与 +json 结构化后缀）；
//   E. computeFingerprint 语义 vs 独立手算（自己的 JCS + node:crypto）；
//   F. simulate vs **独立重写的参考状态机**：13824 份策略 × 6 条轨迹逐请求逐字段比对；
//   G. 见证复核：每条见证的轨迹用参考状态机重跑 + 独立语义谓词确认它真的构成它声称的违规；
//      结论 / 退出码由发现独立重算；
//   H. 受控实验：把被对账的对象改坏，对账器必须报红（不是只会打印「一致」的机器）。

import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson, sha256Hex, isJsonContentType, computeFingerprint,
  validatePolicy, auditPolicy, simulate, RULE_ORDER,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');

// ── 独立参照实现（不 import canon.mjs / engine.mjs）────────────────

function refSha(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function refCanonicalJson(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new TypeError('non-finite');
    return JSON.stringify(v);
  }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(refCanonicalJson).join(',')}]`;
  if (typeof v === 'object') {
    const ks = Object.keys(v).sort();
    return `{${ks.map((k) => `${JSON.stringify(k)}:${refCanonicalJson(v[k])}`).join(',')}}`;
  }
  throw new TypeError('unsupported');
}

function refIsJson(ct) {
  if (typeof ct !== 'string') return false;
  const base = ct.split(';')[0].trim().toLowerCase();
  return base === 'application/json' || base.endsWith('+json');
}

function refFingerprint(policy, req) {
  const mode = policy.fingerprint.mode;
  if (mode === 'none') return { ok: true, value: null };
  const prefix = policy.fingerprint.coversRoute === 'no' ? '' : `${req.method} ${req.route}\n`;
  if (mode === 'raw') return { ok: true, value: `sha256:${refSha(prefix + req.body)}` };
  if (!refIsJson(req.contentType)) return { ok: false, reason: 'content-type-not-json' };
  let parsed;
  try {
    parsed = JSON.parse(req.body);
  } catch {
    return { ok: false, reason: 'body-not-json' };
  }
  return { ok: true, value: `sha256:${refSha(prefix + refCanonicalJson(parsed))}` };
}

function refNormalizeRequest(req, index) {
  return {
    id: req.id ?? `r${index + 1}`,
    tenant: req.tenant ?? 'default',
    method: req.method ?? 'POST',
    route: req.route ?? '/',
    key: req.key === undefined ? null : req.key,
    body: typeof req.body === 'string' ? req.body : '',
    contentType: req.contentType ?? 'application/json',
    at: req.at ?? 0,
    duration: req.duration ?? 0,
    status: req.status ?? 200,
    failStatus: req.failStatus ?? null,
  };
}

function refNormalizeKey(norm, key) {
  if (norm === 'trim') return key.trim();
  if (norm === 'casefold') return key.trim().toLowerCase();
  return key;
}

function refRecordKey(policy, req) {
  const tenant = policy.key.scopeTenant === 'omitted' ? '*' : req.tenant;
  const route = policy.key.scopeRoute === 'omitted' ? '*' : `${req.method} ${req.route}`;
  return `${tenant}\u0000${route}\u0000${refNormalizeKey(policy.key.normalize, req.key)}`;
}

// 参考状态机：按 README 声明的语义重写（线性扫描挑选下一个完成事件，与 engine 的排序 + 队列不同构）。
function refSimulate(policy, trace, options = {}) {
  const reqs = trace.map(refNormalizeRequest);
  const order = reqs.map((_, i) => i).sort((a, b) => reqs[a].at - reqs[b].at || a - b);
  const results = new Array(reqs.length);
  const records = new Map();
  const completions = [];
  let seq = 0;

  const settle = (t) => {
    for (;;) {
      let best = -1;
      for (let i = 0; i < completions.length; i += 1) {
        const c = completions[i];
        if (c.finishAt > t) continue;
        if (best < 0 || c.finishAt < completions[best].finishAt
          || (c.finishAt === completions[best].finishAt && c.seq < completions[best].seq)) best = i;
      }
      if (best < 0) break;
      const [c] = completions.splice(best, 1);
      c.run();
    }
  };

  const replayInto = (out, rec) => {
    out.outcome = 'replayed';
    out.status = rec.status;
    out.executed = false;
    out.replayedFrom = rec.firstId;
  };

  for (const index of order) {
    const req = reqs[index];
    settle(req.at);
    const out = {
      id: req.id, tenant: req.tenant, key: req.key, status: 0, executed: false,
      outcome: '', replayedFrom: null, matchedFrom: null,
    };
    results[index] = out;

    if (req.key === null) {
      if (policy.missingKey === 'proceed') {
        out.executed = true;
        out.outcome = 'executed-unkeyed';
        out.status = req.failStatus ?? req.status;
      } else {
        out.outcome = 'missing-key';
        out.status = 400;
      }
      continue;
    }

    const rk = refRecordKey(policy, req);
    let rec = records.get(rk) ?? null;
    const ttl = options.ttlExpiresAtEqual ? (req.at - rec?.createdAt >= policy.record.ttlSeconds) : (req.at - (rec?.createdAt ?? 0) > policy.record.ttlSeconds);
    if (rec !== null && ttl) {
      records.delete(rk);
      rec = null;
    }

    if (rec !== null) {
      if (rec.state === 'in-flight') {
        out.outcome = 'in-flight-rejected';
        out.status = 409;
        continue;
      }
      out.matchedFrom = rec.firstId;
      if (policy.replay === 're-execute') {
        out.executed = true;
        out.outcome = 'duplicate-reexecuted';
        out.status = req.failStatus ?? req.status;
        continue;
      }
      const fp = options.fpNoPrefix ? refFingerprint({ ...policy, fingerprint: { ...policy.fingerprint, coversRoute: 'no' } }, req) : refFingerprint(policy, req);
      if (fp.ok && fp.value === null) { replayInto(out, rec); continue; }
      if (!fp.ok) {
        if (policy.fingerprint.onUncomputable === 'skip-check') { replayInto(out, rec); continue; }
        out.outcome = 'uncomputable-rejected';
        out.status = 400;
        continue;
      }
      if (fp.value === rec.fingerprint) { replayInto(out, rec); continue; }
      out.outcome = 'mismatch-rejected';
      out.status = Number(policy.fingerprint.mismatchStatus);
      continue;
    }

    const status = req.failStatus ?? req.status;
    out.executed = true;
    out.outcome = 'executed';
    out.status = status;
    const fp = options.fpNoPrefix ? refFingerprint({ ...policy, fingerprint: { ...policy.fingerprint, coversRoute: 'no' } }, req) : refFingerprint(policy, req);
    const fingerprint = fp.ok ? fp.value : null;
    const finishAt = req.at + req.duration;
    if (policy.record.storeInFlight === 'yes') {
      const record = { state: 'in-flight', createdAt: req.at, firstId: req.id, status: null, fingerprint };
      records.set(rk, record);
      completions.push({
        finishAt, seq: seq++, run: () => {
          if (status >= 400 && policy.record.storeErrors !== 'yes') {
            if (records.get(rk) === record) records.delete(rk);
            return;
          }
          record.state = 'done';
          record.status = status;
        },
      });
    } else {
      completions.push({
        finishAt, seq: seq++, run: () => {
          if (status >= 400 && policy.record.storeErrors !== 'yes') return;
          records.set(rk, { state: 'done', createdAt: req.at, firstId: req.id, status, fingerprint });
        },
      });
    }
  }

  return { results, executedCount: results.filter((r) => r.executed).length };
}

// ── A. RFC 8785（JCS）示例向量 ────────────────────────────────────
const RFC8785_MAIN_INPUT = '{\n'
  + '  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n'
  + '  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n'
  + '  "literals": [null, true, false]\n'
  + '}';
const RFC8785_MAIN_EXPECTED = String.raw`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`;
const RFC8785_SORT_INPUT = '{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control","\\u00f6":"Latin Small Letter O With Diaeresis"}';
const RFC8785_SORT_EXPECTED = '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}';

function checkVectors() {
  const problems = [];
  let checks = 0;
  const mainIn = JSON.parse(RFC8785_MAIN_INPUT);
  checks += 1;
  if (canonicalJson(mainIn) !== RFC8785_MAIN_EXPECTED) {
    problems.push(`RFC 8785 §3.2.3 示例不一致：\n    期望 ${RFC8785_MAIN_EXPECTED}\n    实际 ${canonicalJson(mainIn)}`);
  }
  checks += 1;
  const sortIn = JSON.parse(RFC8785_SORT_INPUT);
  if (canonicalJson(sortIn) !== RFC8785_SORT_EXPECTED) {
    problems.push(`RFC 8785 键排序示例不一致：\n    期望 ${RFC8785_SORT_EXPECTED}\n    实际 ${canonicalJson(sortIn)}`);
  }
  return { problems, checks, mainIn, sortIn };
}

// ── B. canonicalJson 代数性质 ─────────────────────────────────────
const CORPUS = [
  null, true, false, 0, -0, 1, -1, 1.5, 1e30, 1e-27, 333333333.33333329, '', 'a', 'é', '€',
  '\u0000\u001f\n\r\t"\\/', '😀', [], [1, [2, [3]]], {}, { b: 1, a: 2 },
  { a: { z: 1, y: [true, null, 'x'] }, b: [{ d: 4, c: 3 }] },
  { 'é': 1, 'z': 2, 'a': 3, 'Z': 4, '0': 5 },
  JSON.parse('{"nested":{"b":2,"a":1},"arr":[{"y":1,"x":2}]}'),
];

function reverseKeys(v) {
  if (Array.isArray(v)) return v.map(reverseKeys);
  if (v !== null && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).reverse()) out[k] = reverseKeys(v[k]);
    return out;
  }
  return v;
}

// 语义等价比较：JSON 对象没有键序，不能用保插入序的 JSON.stringify 比较（会误报）
function sameJsonValue(a, b) {
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => sameJsonValue(x, b[i]));
  }
  if (a !== null && typeof a === 'object' && b !== null && typeof b === 'object') {
    const ka = Object.keys(a).sort();
    const kb = Object.keys(b).sort();
    if (ka.length !== kb.length) return false;
    return ka.every((k, i) => k === kb[i] && sameJsonValue(a[k], b[k]));
  }
  return a === b;
}

function checkProperties() {
  const problems = [];
  let checks = 0;
  for (const v of CORPUS) {
    const c = canonicalJson(v);
    checks += 1;
    if (canonicalJson(JSON.parse(c)) !== c) problems.push(`canonicalJson 不幂等：${JSON.stringify(c)}`);
    checks += 1;
    if (!sameJsonValue(JSON.parse(c), v)) problems.push(`canonicalJson 往返改变了值：${JSON.stringify(v)} → ${c}`);
    checks += 1;
    if (canonicalJson(reverseKeys(v)) !== c) problems.push(`canonicalJson 依赖键的插入顺序：${JSON.stringify(v)}`);
  }
  const numPairs = [
    ['1.0', '1'], ['1e2', '100'], ['-0.0', '0'], ['1.5', '15e-1'], ['0.000', '0'],
  ];
  for (const [a, b] of numPairs) {
    checks += 1;
    const ca = canonicalJson(JSON.parse(`{"n":${a}}`));
    const cb = canonicalJson(JSON.parse(`{"n":${b}}`));
    if (ca !== cb) problems.push(`数字形态未归一：${a} → ${ca}，${b} → ${cb}`);
  }
  // 2^53 以上的 JS 数字边界：JSON.parse 先于 canonicalJson 折叠，必须如实记录而不是假装能区分
  checks += 1;
  if (JSON.parse('9007199254740993') !== 9007199254740992) problems.push('JS 数字精度假设不成立：9007199254740993 应解析为 9007199254740992');
  checks += 1;
  if (canonicalJson(JSON.parse('{"id":9007199254740993}')) !== '{"id":9007199254740992}') {
    problems.push('2^53 以上的数字边界行为与文档描述不一致');
  }
  return { problems, checks };
}

// ── C. SHA-256 已知向量 ───────────────────────────────────────────
const SHA_VECTORS = [
  ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  ['The quick brown fox jumps over the lazy dog', 'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592'],
];

function checkSha() {
  const problems = [];
  for (const [input, expected] of SHA_VECTORS) {
    if (sha256Hex(input) !== expected) problems.push(`sha256Hex(${JSON.stringify(input)}) = ${sha256Hex(input)}，期望 ${expected}`);
    if (refSha(input) !== expected) problems.push('参考 SHA-256 实现与已知向量不一致');
  }
  return { problems, checks: SHA_VECTORS.length };
}

// ── D. isJsonContentType 判定表 ───────────────────────────────────
const CONTENT_TYPES = [
  ['application/json', true],
  ['application/json; charset=utf-8', true],
  ['APPLICATION/JSON', true],
  ['Application/Json ; charset=UTF-8', true],
  ['application/json;charset=utf-8', true],
  ['application/problem+json', true],
  ['application/vnd.api+json', true],
  ['application/ld+json; profile="x"', true],
  ['application/merge-patch+json', true],
  ['text/plain', false],
  ['application/jsonx', false],
  ['application/x-json', false],
  ['application/json-seq', false],
  ['text/json', false],
  ['', false],
  ['json', false],
  ['application/json ; ', true],
];

function checkContentTypes(table) {
  const problems = [];
  for (const [ct, expected] of table) {
    if (isJsonContentType(ct) !== expected) problems.push(`isJsonContentType(${JSON.stringify(ct)}) = ${isJsonContentType(ct)}，期望 ${expected}`);
    if (refIsJson(ct) !== expected) problems.push(`参考 Content-Type 判定与事实表不一致：${JSON.stringify(ct)}`);
  }
  for (const weird of [null, undefined, 42, {}]) {
    if (isJsonContentType(weird) !== false) problems.push(`isJsonContentType 对非字符串 ${JSON.stringify(weird)} 应返回 false`);
  }
  return { problems, checks: table.length + 4 };
}

// ── E. computeFingerprint 语义 vs 独立手算 ─────────────────────────
function checkFingerprint() {
  const problems = [];
  let checks = 0;
  const body = '{"b":2,"a":1}';
  const fpOf = (mode, coversRoute) => ({ mode, coversRoute });
  const req = { method: 'POST', route: '/orders', body, contentType: 'application/json' };
  const cases = [
    ['canonical + coversRoute=yes', fpOf('canonical', true), req, { ok: true, value: `sha256:${refSha('POST /orders\n{"a":1,"b":2}')}` }],
    ['canonical + coversRoute=no', fpOf('canonical', false), req, { ok: true, value: `sha256:${refSha('{"a":1,"b":2}')}` }],
    ['raw + coversRoute=yes', fpOf('raw', true), req, { ok: true, value: `sha256:${refSha(`POST /orders\n${body}`)}` }],
    ['raw + coversRoute=no', fpOf('raw', false), req, { ok: true, value: `sha256:${refSha(body)}` }],
    ['none', fpOf('none', true), req, { ok: true, value: null }],
    ['canonical 非 JSON 类型', fpOf('canonical', true), { ...req, contentType: 'text/plain' }, { ok: false, reason: 'content-type-not-json' }],
    ['canonical 坏 JSON', fpOf('canonical', true), { ...req, body: '{bad' }, { ok: false, reason: 'body-not-json' }],
    ['canonical + problem+json', fpOf('canonical', true), { ...req, contentType: 'application/problem+json' }, { ok: true, value: `sha256:${refSha('POST /orders\n{"a":1,"b":2}')}` }],
    ['缺省字段默认值', fpOf('canonical', true), { body: '{"x":1}' }, { ok: true, value: `sha256:${refSha('POST /\n{"x":1}')}` }],
    ['raw 非 JSON 类型也照算', fpOf('raw', true), { ...req, contentType: 'text/plain' }, { ok: true, value: `sha256:${refSha(`POST /orders\n${body}`)}` }],
  ];
  for (const [name, fp, r, expected] of cases) {
    checks += 1;
    const got = computeFingerprint(fp, r);
    if (JSON.stringify(got) !== JSON.stringify(expected)) {
      problems.push(`computeFingerprint ${name}：期望 ${JSON.stringify(expected)}，实际 ${JSON.stringify(got)}`);
    }
  }
  // 语义恒等式
  checks += 1;
  if (computeFingerprint(fpOf('canonical', true), { ...req, body: '{ "a" : 1 , "b" : 2 }' }).value
    !== computeFingerprint(fpOf('canonical', true), { ...req, body: '{"a":1,"b":2}' }).value) {
    problems.push('canonical 指纹对空白 / 键序不敏感这一恒等式不成立');
  }
  checks += 1;
  if (computeFingerprint(fpOf('raw', true), { ...req, body: '{ "a" : 1 , "b" : 2 }' }).value
    === computeFingerprint(fpOf('raw', true), { ...req, body: '{"a":1,"b":2}' }).value) {
    problems.push('raw 指纹对字节差异应敏感');
  }
  checks += 1;
  if (computeFingerprint(fpOf('canonical', true), req).value
    === computeFingerprint(fpOf('canonical', true), { ...req, route: '/refunds' }).value) {
    problems.push('coversRoute=yes 时路由不同应给出不同指纹');
  }
  checks += 1;
  if (computeFingerprint(fpOf('canonical', false), req).value
    !== computeFingerprint(fpOf('canonical', false), { ...req, route: '/refunds' }).value) {
    problems.push('coversRoute=no 时路由不应影响指纹');
  }
  checks += 1;
  let threw = false;
  try { computeFingerprint({ mode: 'bogus', coversRoute: true }, req); } catch (e) { threw = e instanceof TypeError; }
  if (!threw) problems.push('computeFingerprint 对非法 mode 应抛 TypeError');
  return { problems, checks };
}

// ── F. simulate vs 参考状态机 ─────────────────────────────────────
const TRACES = [
  {
    name: 'T1 同键同体重试',
    trace: [
      { id: 'r1', key: 'k-1', at: 0, duration: 1, body: '{"a":1}' },
      { id: 'r2', key: 'k-1', at: 10, duration: 1, body: '{"a":1}' },
    ],
  },
  {
    name: 'T2 语义相同 / 字节不同 / 真正不同',
    trace: [
      { id: 'r1', key: 'k-1', at: 0, duration: 1, body: '{"a":1,"b":2}' },
      { id: 'r2', key: 'k-1', at: 10, duration: 1, body: '{"b":2,"a":1}' },
      { id: 'r3', key: 'k-1', at: 20, duration: 1, body: '{"a":1,"b":3}' },
    ],
  },
  {
    name: 'T3 跨租户 / 跨路由',
    trace: [
      { id: 'r1', tenant: 't-a', route: '/orders', key: 'k-1', at: 0, duration: 1 },
      { id: 'r2', tenant: 't-b', route: '/orders', key: 'k-1', at: 5, duration: 1 },
      { id: 'r3', tenant: 't-a', route: '/refunds', key: 'k-1', at: 10, duration: 1 },
    ],
  },
  {
    name: 'T4 并发 / 完成顺序 / 冲突',
    trace: [
      { id: 'r1', key: 'k-1', at: 0, duration: 5, body: '{"a":1}' },
      { id: 'r2', key: 'k-1', at: 2, duration: 2, body: '{"a":1}' },
      { id: 'r3', key: 'k-1', at: 7, duration: 1, body: '{"a":2}' },
      { id: 'r4', key: 'k-1', at: 20, duration: 1, body: '{"a":1}' },
    ],
  },
  {
    name: 'T5 缺键 / 非 JSON / 错误响应',
    trace: [
      { id: 'r1', key: null, at: 0, duration: 1 },
      { id: 'r2', key: null, at: 1, duration: 1 },
      { id: 'r3', key: 'k-2', at: 0, duration: 1, body: 'amount=1', contentType: 'text/plain' },
      { id: 'r4', key: 'k-2', at: 5, duration: 1, body: 'amount=1', contentType: 'text/plain' },
      { id: 'r5', key: 'k-3', at: 0, duration: 1, failStatus: 500 },
      { id: 'r6', key: 'k-3', at: 10, duration: 1, failStatus: 500 },
      { id: 'r7', key: 'k-3', at: 20, duration: 1 },
    ],
  },
  {
    name: 'T6 晚到重试 / 键规范化 / NUL 键',
    trace: [
      { id: 'r1', key: 'Key-A', at: 0, duration: 1 },
      { id: 'r2', key: 'key-a', at: 61, duration: 1 },
      { id: 'r3', key: ' Key-A ', at: 130, duration: 1 },
      { id: 'r4', key: 'a\u0000b', at: 0, duration: 1 },
      { id: 'r5', key: 'a', at: 0, duration: 1 },
    ],
  },
];

function* policyGrid() {
  const normals = ['exact', 'trim', 'casefold'];
  const scopes = ['included', 'omitted'];
  const modes = ['canonical', 'raw', 'none'];
  const covers = ['yes', 'no'];
  const onUnc = ['reject', 'skip-check'];
  const statuses = ['422', '409', '400'];
  const ttls = [10, 86400];
  const flights = ['yes', 'no'];
  const errors = ['no', 'yes'];
  const missing = ['reject-400', 'proceed'];
  const replays = ['cached', 're-execute'];
  for (const normalize of normals) {
    for (const scopeTenant of scopes) {
      for (const scopeRoute of scopes) {
        for (const mode of modes) {
          for (const coversRoute of covers) {
            for (const onUncomputable of onUnc) {
              for (const mismatchStatus of statuses) {
                for (const ttlSeconds of ttls) {
                  for (const storeInFlight of flights) {
                    for (const storeErrors of errors) {
                      for (const missingKey of missing) {
                        for (const replay of replays) {
                          yield {
                            schema: 'idemprint.policy.v1',
                            name: 'grid',
                            key: { normalize, scopeTenant, scopeRoute },
                            fingerprint: { mode, coversRoute, onUncomputable, mismatchStatus },
                            record: { ttlSeconds, retryWindowSeconds: 60, storeInFlight, storeErrors },
                            missingKey,
                            replay,
                          };
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}

const RESULT_FIELDS = ['id', 'tenant', 'key', 'status', 'executed', 'outcome', 'replayedFrom', 'matchedFrom'];

function diffResults(a, b) {
  if (a.executedCount !== b.executedCount) return `executedCount ${a.executedCount} ≠ ${b.executedCount}`;
  if (a.results.length !== b.results.length) return `结果条数 ${a.results.length} ≠ ${b.results.length}`;
  for (let i = 0; i < a.results.length; i += 1) {
    for (const f of RESULT_FIELDS) {
      if (a.results[i][f] !== b.results[i][f]) {
        return `第 ${i + 1} 个请求的 ${f}：${JSON.stringify(a.results[i][f])} ≠ ${JSON.stringify(b.results[i][f])}`;
      }
    }
  }
  return null;
}

function checkStateMachine(options = {}) {
  const problems = [];
  let policies = 0;
  let requests = 0;
  for (const policy of policyGrid()) {
    policies += 1;
    for (const { name, trace } of TRACES) {
      const got = simulate(policy, trace);
      const want = refSimulate(policy, trace, options);
      requests += trace.length;
      const d = diffResults(got, want);
      if (d && problems.length < 5) {
        problems.push(`策略 ${JSON.stringify({ key: policy.key, fp: policy.fingerprint, rec: policy.record, missingKey: policy.missingKey, replay: policy.replay })} × ${name}：${d}`);
      } else if (d) {
        problems.push('…');
      }
    }
  }
  return { problems, policies, traces: TRACES.length, requests };
}

// ── G. 见证复核 + 结论重算 ────────────────────────────────────────
// 独立语义谓词：按规则码判断「这条轨迹的观测结果真的构成它声称的违规」。
const WITNESS_PREDICATES = {
  IDP101: (t, r) => r.results[1].replayedFrom === r.results[0].id && r.results[1].executed === false && t[0].body !== t[1].body,
  IDP102: (t, r) => r.results[1].replayedFrom === r.results[0].id && r.results[1].executed === false && t[0].route !== t[1].route,
  IDP103: (t, r) => r.results[1].replayedFrom === r.results[0].id && r.results[1].executed === false && !refIsJson(t[1].contentType),
  IDP104: (t, r) => r.results[1].outcome === 'mismatch-rejected' && r.results[1].executed === false && t[0].body !== t[1].body,
  IDP111: (t, r) => r.results[1].replayedFrom === r.results[0].id && r.results[1].executed === false && t[0].tenant !== t[1].tenant,
  IDP112: (t, r) => r.results[1].replayedFrom === r.results[0].id && r.results[1].executed === false && t[0].key !== t[1].key,
  IDP121: (t, r) => r.results[0].executed === true && r.results[1].executed === true && r.executedCount >= 2,
  IDP122: (t, r) => r.results[0].executed === true && r.results[1].executed === true && r.executedCount === 2 && t[1].at < t[0].at + t[0].duration,
  IDP123: (t, r) => r.results[1].executed === true && r.results[1].outcome === 'duplicate-reexecuted',
  IDP124: (t, r) => r.results[0].executed === true && r.results[1].executed === true && t[0].key === null && t[1].key === null,
  IDP131: (t, r) => r.results[1].outcome === 'mismatch-rejected' && r.results[1].status !== 422 && [409, 400].includes(r.results[1].status),
  IDP132: (t, r) => r.results[1].outcome === 'replayed' && r.results[1].status >= 400 && r.results[1].executed === false,
};

function checkWitnesses() {
  const problems = [];
  let fixtures = 0;
  let witnesses = 0;
  let predicates = 0;
  const files = readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();
  for (const file of files) {
    fixtures += 1;
    const raw = JSON.parse(readFileSync(join(FIX, file), 'utf8'));
    const policy = validatePolicy(raw);
    const res = auditPolicy(policy);

    // 结论 / 退出码由发现独立重算
    const hasViolation = res.findings.some((f) => f.severity === 'critical' || f.severity === 'error');
    const hasUnproven = res.findings.some((f) => f.severity === 'unproven');
    const expectVerdict = hasViolation ? 'violation' : (hasUnproven ? 'unproven' : 'sound');
    if (res.verdict !== expectVerdict) problems.push(`${file}: verdict=${res.verdict}，按发现重算应为 ${expectVerdict}`);
    const expectExit = { sound: 0, violation: 1, unproven: 3 }[expectVerdict];
    if (res.findings.some((f) => !RULE_ORDER.has(f.code))) problems.push(`${file}: 出现未登记规则码`);

    // 发现按 RULE_ORDER 升序且规则码唯一
    const codes = res.findings.map((f) => f.code);
    if (new Set(codes).size !== codes.length) problems.push(`${file}: 发现里出现重复规则码 ${codes.join(',')}`);
    for (let i = 1; i < codes.length; i += 1) {
      if (RULE_ORDER.get(codes[i - 1]) > RULE_ORDER.get(codes[i])) problems.push(`${file}: 发现未按 RULE_ORDER 升序`);
    }
    if (res.witnesses.length !== res.findings.filter((f) => f.witness).length) {
      problems.push(`${file}: 见证条数 ${res.witnesses.length} 与带 witness 的发现条数不一致`);
    }

    for (const w of res.witnesses) {
      witnesses += 1;
      const ref = refSimulate(policy, w.witness.trace);
      for (let i = 0; i < w.witness.results.length; i += 1) {
        for (const f of ['id', 'status', 'executed', 'outcome', 'replayedFrom', 'matchedFrom']) {
          if (w.witness.results[i][f] !== ref.results[i][f]) {
            problems.push(`${file}: 见证 ${w.code} 第 ${i + 1} 个请求的 ${f} 与参考状态机不一致（${JSON.stringify(w.witness.results[i][f])} ≠ ${JSON.stringify(ref.results[i][f])}）`);
          }
        }
      }
      if (ref.executedCount !== w.witness.results.filter((r) => r.executed).length) {
        problems.push(`${file}: 见证 ${w.code} 的 executedCount 与结果不一致`);
      }
      const pred = WITNESS_PREDICATES[w.code];
      if (!pred) problems.push(`${file}: 见证 ${w.code} 没有对应的语义谓词`);
      else {
        predicates += 1;
        if (!pred(w.witness.trace, ref)) problems.push(`${file}: 见证 ${w.code} 的轨迹经参考状态机重跑后不构成它声称的违规`);
      }
      if (w.witness.necessity !== 'controlled' && w.witness.necessity !== 'masked') {
        problems.push(`${file}: 见证 ${w.code} 的 necessity=${JSON.stringify(w.witness.necessity)} 不在 controlled / masked 内`);
      }
      if (w.witness.necessity === 'controlled') {
        // 受控归因：只把根因 dial 改回默认值，参考状态机下这条违规必须消失
        const reset = JSON.parse(JSON.stringify(policy));
        switch (w.witness.rootDial) {
          case 'key.normalize': reset.key.normalize = 'exact'; break;
          case 'key.scopeTenant': reset.key.scopeTenant = 'included'; break;
          case 'key.scopeRoute': reset.key.scopeRoute = 'included'; break;
          case 'fingerprint.mode': reset.fingerprint.mode = 'canonical'; break;
          case 'fingerprint.coversRoute': reset.fingerprint.coversRoute = 'yes'; break;
          case 'fingerprint.onUncomputable': reset.fingerprint.onUncomputable = 'reject'; break;
          case 'fingerprint.mismatchStatus': reset.fingerprint.mismatchStatus = '422'; break;
          case 'record.ttlSeconds': reset.record.ttlSeconds = Math.max(86400, reset.record.retryWindowSeconds); break;
          case 'record.storeInFlight': reset.record.storeInFlight = 'yes'; break;
          case 'record.storeErrors': reset.record.storeErrors = 'no'; break;
          case 'missingKey': reset.missingKey = 'reject-400'; break;
          case 'replay': reset.replay = 'cached'; break;
          default: problems.push(`${file}: 见证 ${w.code} 的 rootDial=${w.witness.rootDial} 未知`);
        }
        const after = refSimulate(reset, w.witness.trace);
        if (pred && pred(w.witness.trace, after)) {
          problems.push(`${file}: 见证 ${w.code} 声称受控归因，但把 ${w.witness.rootDial} 改回默认值后违规仍在（参考状态机复核）`);
        }
      }
    }
  }
  return { problems, fixtures, witnesses, predicates };
}

// ── H. 受控实验 ───────────────────────────────────────────────────
function controlledExperiments(mainIn) {
  const problems = [];
  let checks = 0;

  // 1) 不排序键的 canonicalizer → RFC 向量必须不一致
  checks += 1;
  const unsorted = JSON.stringify(mainIn);
  if (unsorted === RFC8785_MAIN_EXPECTED) problems.push('受控实验 1 失败：不排序键的序列化竟与 RFC 8785 向量一致');

  // 2) 只认 application/json 的 Content-Type 判定 → 事实表里 +json 的条目必须被抓
  checks += 1;
  const strictOnly = (ct) => ct === 'application/json';
  const caught = CONTENT_TYPES.filter(([ct, expected]) => strictOnly(ct) !== expected);
  if (caught.length === 0) problems.push('受控实验 2 失败：把 Content-Type 判定改坏后事实表仍报一致');

  // 3) TTL 边界读成 >= 的参考状态机 → 与 simulate 在网格上必须出现不一致
  checks += 1;
  const badTtl = checkStateMachine({ ttlExpiresAtEqual: true });
  if (badTtl.problems.length === 0) problems.push('受控实验 3 失败：把参考状态机的 TTL 边界改坏后网格对账仍报一致');

  // 4) 忽略 coversRoute 前缀的参考状态机 → 与 simulate 在网格上必须出现不一致
  checks += 1;
  const badFp = checkStateMachine({ fpNoPrefix: true });
  if (badFp.problems.length === 0) problems.push('受控实验 4 失败：让参考状态机忽略 coversRoute 后网格对账仍报一致');

  return { problems, checks };
}

const vec = checkVectors();
const prop = checkProperties();
const sha = checkSha();
const ctype = checkContentTypes(CONTENT_TYPES);
const fp = checkFingerprint();
const sm = checkStateMachine();
const wit = checkWitnesses();
const ctrl = controlledExperiments(vec.mainIn);

const problems = [
  ...vec.problems, ...prop.problems, ...sha.problems, ...ctype.problems, ...fp.problems,
  ...sm.problems, ...wit.problems, ...ctrl.problems,
];

if (problems.length === 0) {
  console.log(
    `RFC 8785 示例向量 ${vec.checks}/${vec.checks} 逐字节一致 · canonicalJson 性质 ${CORPUS.length} 值 × 4 项（往返 / 幂等 / 键序无关 / 数字归一）+ 2^53 边界（${prop.checks} 次）· `
    + `SHA-256 向量 ${sha.checks}/${sha.checks} · Content-Type 表 ${ctype.checks}/${ctype.checks} · computeFingerprint 语义 ${fp.checks}/${fp.checks} · `
    + `参考状态机 ${sm.policies} 份策略 × ${sm.traces} 条轨迹 = ${sm.requests} 个请求逐字段一致 · `
    + `见证复核 ${wit.fixtures} 份夹具 / ${wit.witnesses} 条（语义谓词 ${wit.predicates}/${wit.witnesses}，受控归因由参考状态机复核）· `
    + `受控实验 ${ctrl.checks} 项通过`,
  );
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 20)) console.log(`问题 ${p}`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
