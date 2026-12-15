#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试真的会红（而且红在该红的用例上）。
//
// 每条变异都写清楚：
//   file/find/replace  —— 变异点（铁律 159：find 必须在目标文件里**唯一**，否则会落到别的函数上）
//   why                —— 这条变异模拟的是什么缺陷
//   expect             —— 必须由哪一条用例失败来抓（铁律 129/139：断言必须因果上由该变异直接决定）
//
// 状态：
//   被杀   —— 测试失败且失败集合里含 expect 指定的用例
//   存活   —— 全部用例仍绿（说明断言没覆盖到这条缺陷）
//   指错   —— 测试红了，但 expect 指定的用例没红（变异点或 expect 选错了）
//   无效   —— 变异点在文件里找不到，或出现不止一次
//
// 另外对 scripts/check-rules-sync.mjs 做受控实验（铁律 136）：故意把规则表 / 见证形态 /
// README / 分层表 / 夹具命中改错，确认同步门禁真的会退出非 0，而不是永远打印「通过」。

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const ONLY = process.argv[2] ? process.argv[2].split(',') : null;
const picked = (id) => !ONLY || ONLY.some((p) => id.startsWith(p));

const MUTATIONS = [
  // ── src/canon.mjs ────────────────────────────────────────────
  {
    id: 'C01',
    file: 'src/canon.mjs',
    find: 'const keys = Object.keys(value).sort();',
    replace: 'const keys = Object.keys(value);',
    why: 'canonicalJson 不排序对象键（键按插入序输出，同一份 JSON 的不同写法指纹不同）',
    expect: 'canonicalJson：键按码元升序、无空白、嵌套数组与字符串转义',
  },
  {
    id: 'C02',
    file: 'src/canon.mjs',
    find: "if (!Number.isFinite(value)) throw new TypeError('canonicalJson：非有限数字无法规范化');",
    replace: "if (!Number.isFinite(value) && false) throw new TypeError('canonicalJson：非有限数字无法规范化');",
    why: 'canonicalJson 不拒绝非有限数字（Infinity / NaN 被 JSON.stringify 静默写成 null）',
    expect: 'canonicalJson：1.0 与 1、1e2 与 100 规范成同一串；非有限数字抛 TypeError',
  },
  {
    id: 'C03',
    file: 'src/canon.mjs',
    find: 'throw new TypeError(`canonicalJson：不支持的类型 ${t}`);',
    replace: "return 'null';",
    why: 'canonicalJson 对不支持的类型不抛错而是返回 null 串',
    expect: 'canonicalJson：不支持的类型抛 TypeError',
  },
  {
    id: 'C04',
    file: 'src/canon.mjs',
    find: "return createHash('sha256').update(text, 'utf8').digest('hex');",
    replace: "return createHash('sha256').update(text, 'utf8').digest('base64');",
    why: 'sha256Hex 输出 base64 而不是小写十六进制',
    expect: 'sha256Hex：空串与 abc 的已知向量',
  },
  {
    id: 'C05',
    file: 'src/canon.mjs',
    find: "const base = contentType.split(';')[0].trim().toLowerCase();",
    replace: 'const base = contentType.trim().toLowerCase();',
    why: 'isJsonContentType 不剥掉 ; 参数（application/json; charset=utf-8 被判成非 JSON）',
    expect: 'isJsonContentType：application/json、+json 与带参数、大小写',
  },
  {
    id: 'C06',
    file: 'src/canon.mjs',
    find: "return base === 'application/json' || base.endsWith('+json');",
    replace: "return base === 'application/json';",
    why: 'isJsonContentType 不认 +json 结构化后缀',
    expect: 'isJsonContentType：application/json、+json 与带参数、大小写',
  },
  {
    id: 'C07',
    file: 'src/canon.mjs',
    find: "if (fp.mode === 'none') return { ok: true, value: null };",
    replace: "if (fp.mode === 'none') return { ok: true, value: 'sha256:none' };",
    why: 'mode=none 仍返回一个非 null 的假指纹',
    expect: 'computeFingerprint：mode=none 不计算指纹（value=null）',
  },
  {
    id: 'C08',
    file: 'src/canon.mjs',
    find: 'if (fp.mode === \'raw\') return { ok: true, value: `sha256:${sha256Hex(prefix + body)}` };',
    replace: 'if (fp.mode === \'raw\') return { ok: true, value: `sha256:${sha256Hex(prefix)}` };',
    why: 'raw 指纹不哈希请求体（只哈希前缀，不同请求体得到同一指纹）',
    expect: 'computeFingerprint：raw 逐字节，键序不同 → 不同指纹',
  },
  {
    id: 'C09',
    file: 'src/canon.mjs',
    find: "if (!isJsonContentType(req.contentType ?? 'application/json')) {",
    replace: 'if (false) {',
    why: 'canonical 不检查 Content-Type（text/plain 也按 JSON 解析）',
    expect: 'computeFingerprint：canonical 只接受 JSON Content-Type 且请求体能解析',
  },
  {
    id: 'C10',
    file: 'src/canon.mjs',
    find: "return { ok: false, reason: 'body-not-json' };",
    replace: "return { ok: false, reason: 'content-type-not-json' };",
    why: '请求体解析失败的 reason 被写成 content-type-not-json（归因错误）',
    expect: 'computeFingerprint：canonical 只接受 JSON Content-Type 且请求体能解析',
  },
  {
    id: 'C11',
    file: 'src/canon.mjs',
    find: "const prefix = fp.coversRoute ? `${req.method ?? 'POST'} ${req.route ?? '/'}\\n` : '';",
    replace: "const prefix = '';",
    why: 'coversRoute 不把方法 + 路由拼进哈希前缀',
    expect: 'computeFingerprint：coversRoute 把方法与路由一起哈希；mode 非法抛 TypeError',
  },
  {
    id: 'C12',
    file: 'src/canon.mjs',
    find: "if (!fp || !['canonical', 'raw', 'none'].includes(fp.mode)) {",
    replace: 'if (!fp) {',
    why: 'computeFingerprint 接受非法 mode（不抛 TypeError，静默按 canonical 算）',
    expect: 'computeFingerprint：coversRoute 把方法与路由一起哈希；mode 非法抛 TypeError',
  },

  // ── src/policy.mjs ───────────────────────────────────────────
  {
    id: 'P01',
    file: 'src/policy.mjs',
    find: 'if (!Number.isInteger(value) || value < 1) {',
    replace: 'if (!Number.isInteger(value) || value < 0) {',
    why: 'pickPositiveInt 允许 0（ttlSeconds=0 被当成合法）',
    expect: 'validatePolicy：ttlSeconds / retryWindowSeconds 必须是正整数',
  },
  {
    id: 'P02',
    file: 'src/policy.mjs',
    find: 'if (!allowed.includes(k)) throw new PolicyError(`${where} 里不认识的字段：${k}`);',
    replace: 'if (false) throw new PolicyError(`${where} 里不认识的字段：${k}`);',
    why: '未知字段不报错（拼错的 dial 被静默忽略、回落到默认值）',
    expect: 'validatePolicy：未知顶层字段与未知嵌套字段 → PolicyError',
  },
  {
    id: 'P03',
    file: 'src/policy.mjs',
    find: "throw new PolicyError(`${name} 必须是 ${allowed.join(' / ')} 之一（收到 ${JSON.stringify(value)}）`);",
    replace: "throw new PolicyError(`${name} 必须是 ${allowed.join(',')} 之一（收到 ${JSON.stringify(value)}）`);",
    why: '枚举校验错误不再列出允许值（用户无从知道能写什么）',
    expect: 'validatePolicy：枚举值不合法 → PolicyError（列出允许值）',
  },
  {
    id: 'P04',
    file: 'src/policy.mjs',
    find: 'if (raw.schema !== SCHEMA) {',
    replace: 'if (false) {',
    why: '不校验 schema 版本（v0 的策略被当 v1 审计）',
    expect: 'validatePolicy：schema 写错 / 非对象 → PolicyError',
  },
  {
    id: 'P05',
    file: 'src/policy.mjs',
    find: "if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');",
    replace: "if (raw === null || raw === undefined) throw new PolicyError('策略必须是 JSON 对象');",
    why: '数组 / 字符串不再被拒为「策略必须是 JSON 对象」',
    expect: 'validatePolicy：schema 写错 / 非对象 → PolicyError',
  },
  {
    id: 'P06',
    file: 'src/policy.mjs',
    find: "const name = raw.name === undefined ? 'unnamed' : raw.name;",
    replace: "const name = raw.name === undefined ? 'unnamed' : String(raw.name);",
    why: 'name 被强转成字符串（name: 42 不再报错）',
    expect: 'validatePolicy：name 必须是非空字符串',
  },
  {
    id: 'P07',
    file: 'src/policy.mjs',
    find: "if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');",
    replace: "if (typeof name !== 'string') throw new PolicyError('name 必须是非空字符串');",
    why: '空字符串 name 被接受',
    expect: 'validatePolicy：name 必须是非空字符串',
  },
  {
    id: 'P08',
    file: 'src/policy.mjs',
    find: 'if (!isPlainObject(raw)) throw new PolicyError(`${where} 必须是对象`);',
    replace: 'if (raw === null) throw new PolicyError(`${where} 必须是对象`);',
    why: 'key: "exact" 这类非对象分组不再报「必须是对象」',
    expect: 'validatePolicy：未知顶层字段与未知嵌套字段 → PolicyError',
  },
  {
    id: 'P09',
    file: 'src/policy.mjs',
    find: "record: { ttlSeconds: 86400, retryWindowSeconds: 60, storeInFlight: 'yes', storeErrors: 'no' },",
    replace: "record: { ttlSeconds: 3600, retryWindowSeconds: 60, storeInFlight: 'yes', storeErrors: 'no' },",
    why: '默认 TTL 从 86400 改成 3600（默认口径被悄悄收紧）',
    expect: 'validatePolicy：只给 schema 时填满默认值',
  },
  {
    id: 'P10',
    file: 'src/policy.mjs',
    find: "if (policy.missingKey === 'opaque') out.push('missingKey');",
    replace: "if (policy.missingKey === 'opaque') out.push('missing-key');",
    why: 'opaqueDials 把 missingKey 写成 missing-key（dial 名与 schema 不一致）',
    expect: 'opaqueDials：按 key → fingerprint → record → missingKey → replay 固定顺序列出',
  },
  {
    id: 'P11',
    file: 'src/policy.mjs',
    find: "export const KEY_NORMALIZES = ['exact', 'trim', 'casefold', 'opaque'];",
    replace: "export const KEY_NORMALIZES = ['exact', 'trim', 'casefold'];",
    why: 'key.normalize 不再接受 opaque（枚举表漏掉弃权取值）',
    expect: 'validatePolicy：opaque 是每个枚举 dial 的合法取值',
  },
  {
    id: 'P12',
    file: 'src/policy.mjs',
    find: "if (typeof value !== 'string' || !allowed.includes(value)) {",
    replace: "if (typeof value !== 'string') {",
    why: 'pickEnum 只校验类型不校验取值（fingerprint.mode: "hash" 被接受）',
    expect: 'validatePolicy：枚举值不合法 → PolicyError（列出允许值）',
  },

  // ── src/engine.mjs ───────────────────────────────────────────
  {
    id: 'E01',
    file: 'src/engine.mjs',
    find: "if (normalize === 'trim') return key.trim();",
    replace: "if (normalize === 'trim') return key;",
    why: 'normalizeKey 的 trim 不做任何事',
    expect: 'normalizeKey：exact 原样、trim 去首尾空白、casefold 去空白并小写',
  },
  {
    id: 'E02',
    file: 'src/engine.mjs',
    find: "if (normalize === 'casefold') return key.trim().toLowerCase();",
    replace: "if (normalize === 'casefold') return key.trim();",
    why: 'casefold 不去空白后转小写（大小写不同的键不被折叠）',
    expect: 'normalizeKey：exact 原样、trim 去首尾空白、casefold 去空白并小写',
  },
  {
    id: 'E03',
    file: 'src/engine.mjs',
    find: "const tenant = policy.key.scopeTenant === 'omitted' ? '*' : (req.tenant ?? 'default');",
    replace: "const tenant = policy.key.scopeTenant === 'omitted' ? 'default' : (req.tenant ?? 'default');",
    why: 'scopeTenant=omitted 时记录键的租户段变成 default 而不是 *',
    expect: 'recordKeyOf：租户 / 方法+路由 / 键 三段用 NUL 分隔；omitted 段变 *',
  },
  {
    id: 'E04',
    file: 'src/engine.mjs',
    find: "const route = policy.key.scopeRoute === 'omitted' ? '*' : `${req.method ?? 'POST'} ${req.route ?? '/'}`;",
    replace: "const route = policy.key.scopeRoute === 'omitted' ? '*' : `${req.route ?? '/'}`;",
    why: '记录键的路由段丢掉 HTTP 方法（GET /orders 与 POST /orders 共用记录）',
    expect: 'recordKeyOf：租户 / 方法+路由 / 键 三段用 NUL 分隔；omitted 段变 *',
  },
  {
    id: 'E05',
    file: 'src/engine.mjs',
    find: 'return `${tenant}\\u0000${route}\\u0000${normalizeKey(policy.key.normalize, req.key)}`;',
    replace: "return `${tenant}\\u0000${route}\\u0000${normalizeKey(policy.key.normalize, req.key).replaceAll('\\u0000', ' ')}`;",
    why: '记录键把键值里的 NUL 替换成空格（键 a\\0b 与更短的键 a 串段）',
    expect: 'recordKeyOf：键里含 NUL 也不会与更短的键串段',
  },
  {
    id: 'E06',
    file: 'src/engine.mjs',
    find: "mode: policy.fingerprint.mode === 'opaque' ? 'canonical' : policy.fingerprint.mode,",
    replace: 'mode: policy.fingerprint.mode,',
    why: 'fingerprintPolicyOf 把 opaque 原样透传（求值器收到未知 mode 直接崩）',
    expect: 'fingerprintPolicyOf：opaque 取 canonical，coversRoute 仅 no 为 false',
  },
  {
    id: 'E07',
    file: 'src/engine.mjs',
    find: "coversRoute: policy.fingerprint.coversRoute !== 'no',",
    replace: "coversRoute: policy.fingerprint.coversRoute === 'yes',",
    why: 'coversRoute=opaque 被翻成 false（opaque 被当成「不覆盖」）',
    expect: 'fingerprintPolicyOf：opaque 取 canonical，coversRoute 仅 no 为 false',
  },
  {
    id: 'E08',
    file: 'src/engine.mjs',
    find: "if (!Array.isArray(trace)) throw new TypeError('simulate：trace 必须是请求数组');",
    replace: "if (!Array.isArray(trace)) return { results: [], executedCount: 0 };",
    why: 'simulate 对非数组 trace 静默返回空结果（不报错，真空通过）',
    expect: 'simulate：trace 不是数组 → TypeError',
  },
  {
    id: 'E09',
    file: 'src/engine.mjs',
    find: 'if (req.key === null) {',
    replace: 'if (req.key === undefined) {',
    why: '缺键判定失效（归一后 key 恒为 null，缺键分支永远走不到）',
    expect: 'simulate：缺键 reject-400 → 400 不执行；proceed → 直接执行（executed-unkeyed）',
  },
  {
    id: 'E10',
    file: 'src/engine.mjs',
    find: "if (missingMode === 'proceed') {",
    replace: "if (missingMode === 'proceed' && false) {",
    why: 'missingKey=proceed 不直接执行（缺键请求被 400 拒绝）',
    expect: 'simulate：缺键 reject-400 → 400 不执行；proceed → 直接执行（executed-unkeyed）',
  },
  {
    id: 'E11',
    file: 'src/engine.mjs',
    find: 'if (rec && req.at - rec.createdAt > ttl) {',
    replace: 'if (rec && req.at - rec.createdAt >= ttl) {',
    why: 'TTL 边界写成 >=（at - createdAt 恰好等于 ttl 的记录被提前判过期）',
    expect: 'simulate：TTL 边界 —— at - createdAt 等于 ttl 仍有效，超过才过期',
  },
  {
    id: 'E12',
    file: 'src/engine.mjs',
    find: "if (rec.state === 'in-flight') {",
    replace: "if (rec.state === 'in-flight' && false) {",
    why: '处理中的记录不再返回 409（被当成已完成记录重放 status=null）',
    expect: 'simulate：记录处理中（in-flight）的同键请求 → 409 不执行',
  },
  {
    id: 'E13',
    file: 'src/engine.mjs',
    find: 'out.status = 409;',
    replace: 'out.status = 423;',
    why: '处理中拒绝的状态码写成 423 而不是草案规定的 409',
    expect: 'simulate：记录处理中（in-flight）的同键请求 → 409 不执行',
  },
  {
    id: 'E14',
    file: 'src/engine.mjs',
    find: "if (replayMode === 're-execute') {",
    replace: "if (replayMode === 're-execute' && false) {",
    why: 'replay=re-execute 被忽略（重复请求走缓存重放，不再执行）',
    expect: 'simulate：replay=re-execute → 重复请求被识别但仍执行（duplicate-reexecuted）',
  },
  {
    id: 'E15',
    file: 'src/engine.mjs',
    find: 'if (fp.ok && fp.value === null) {',
    replace: "if (fp.ok && fp.value === null) { out.outcome = 'mismatch-rejected'; out.status = mismatchStatus; continue; } if (false) {",
    why: 'mode=none（无指纹）的重复请求被当成同键异请求拒绝，而不是重放',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'E16',
    file: 'src/engine.mjs',
    find: 'if (!fp.ok) {',
    replace: 'if (!fp.ok && false) {',
    why: '指纹算不出来时不再走 reject / skip-check 分支（掉进指纹比对，按冲突拒绝）',
    expect: 'simulate：非 JSON Content-Type 的首次请求在 canonical 下不写指纹 → 重试判 400（reject）',
  },
  {
    id: 'E17',
    file: 'src/engine.mjs',
    find: "if (onUncomputable === 'skip-check') {",
    replace: "if (onUncomputable === 'skip-check' && false) {",
    why: 'onUncomputable=skip-check 不跳过比对（算不出指纹时仍 400 拒绝）',
    expect: 'simulate：非 JSON Content-Type 的首次请求在 canonical 下不写指纹 → 重试判 400（reject）',
  },
  {
    id: 'E18',
    file: 'src/engine.mjs',
    find: 'if (fp.value === rec.fingerprint) {',
    replace: 'if (fp.value !== rec.fingerprint) {',
    why: '指纹比对反向（相同指纹被判冲突、不同指纹被重放）',
    expect: 'simulate：同键同体重试 → 重放首次状态码，不再执行',
  },
  {
    id: 'E19',
    file: 'src/engine.mjs',
    find: 'out.status = mismatchStatus;',
    replace: 'out.status = 422;',
    why: '冲突拒绝永远用 422，忽略策略声明的 mismatchStatus',
    expect: 'simulate：同键异体 → mismatchStatus（默认 422）拒绝，不执行',
  },
  {
    id: 'E20',
    file: 'src/engine.mjs',
    find: "const storeInFlight = policy.record.storeInFlight !== 'no';",
    replace: 'const storeInFlight = true;',
    why: 'storeInFlight=no 被忽略（执行前仍写占位，并发请求得到 409）',
    expect: 'simulate：storeInFlight=no 时并发请求各执行一次',
  },
  {
    id: 'E21',
    file: 'src/engine.mjs',
    find: "const storeErrors = policy.record.storeErrors === 'yes';",
    replace: 'const storeErrors = false;',
    why: 'storeErrors=yes 被忽略（错误响应永远不写进记录）',
    expect: 'simulate：错误响应默认不写入记录；storeErrors=yes 时重放同一个错误',
  },
  {
    id: 'E22',
    file: 'src/engine.mjs',
    find: 'if (isErrorStatus(status) && !storeErrors) {',
    replace: 'if (isErrorStatus(status) && storeErrors) {',
    why: '错误响应的写删条件取反（默认把 5xx 写进记录，storeErrors=yes 反而删掉）',
    expect: 'simulate：错误响应默认不写入记录；storeErrors=yes 时重放同一个错误',
  },
  {
    id: 'E23',
    file: 'src/engine.mjs',
    find: "record.state = 'done';",
    replace: "record.state = 'in-flight';",
    why: '完成的记录永远停在 in-flight（后续重试永远得到 409，而不是重放）',
    expect: 'simulate：记录处理中（in-flight）的同键请求 → 409 不执行',
  },
  {
    id: 'E24',
    file: 'src/engine.mjs',
    find: 'while (pending.length > 0 && pending[0].finishAt <= t) {',
    replace: 'while (pending.length > 0 && pending[0].finishAt < t) {',
    why: '完成事件在 finishAt 恰好等于当前时刻时不结清（边界少结算一个事件）',
    expect: 'simulate：记录处理中（in-flight）的同键请求 → 409 不执行',
  },
  {
    id: 'E25',
    file: 'src/engine.mjs',
    find: 'const order = reqs.map((_, i) => i).sort((a, b) => reqs[a].at - reqs[b].at || a - b);',
    replace: 'const order = reqs.map((_, i) => i);',
    why: '请求不按 at 排序处理（乱序轨迹里先到的请求被后到的抢先）',
    expect: 'simulate：请求按 at 排序处理，晚到请求的完成事件在到达前结清',
  },
  {
    id: 'E26',
    file: 'src/engine.mjs',
    find: 'out.replayedFrom = rec.firstId;',
    replace: 'out.replayedFrom = null;',
    why: '重放结果不记录 replayedFrom（客户端 / 审计无法知道重放自谁）',
    expect: 'simulate：同键同体重试 → 重放首次状态码，不再执行',
  },
  {
    id: 'E27',
    file: 'src/engine.mjs',
    find: 'out.matchedFrom = rec.firstId;',
    replace: 'out.matchedFrom = null;',
    why: '命中记录不记录 matchedFrom',
    expect: 'simulate：同键同体重试 → 重放首次状态码，不再执行',
  },
  {
    id: 'E28',
    file: 'src/engine.mjs',
    find: 'id: req.id ?? `r${index + 1}`,',
    replace: 'id: req.id ?? `r${index}`,',
    why: '默认请求 id 从 1 开始变成从 0 开始（r1 变成 r0）',
    expect: 'simulate：未给字段的请求取默认值（r1 / default / POST / / / application/json）',
  },
  {
    id: 'E29',
    file: 'src/engine.mjs',
    find: "tenant: req.tenant ?? 'default',",
    replace: "tenant: req.tenant ?? 'tenant',",
    why: '默认租户名从 default 变成 tenant',
    expect: 'simulate：未给字段的请求取默认值（r1 / default / POST / / / application/json）',
  },
  {
    id: 'E30',
    file: 'src/engine.mjs',
    find: "out.outcome = 'duplicate-reexecuted';",
    replace: "out.outcome = 'replayed';",
    why: 'replay=re-execute 的结局标签写成 replayed（把二次执行说成重放）',
    expect: 'simulate：replay=re-execute → 重复请求被识别但仍执行（duplicate-reexecuted）',
  },
  {
    id: 'E31',
    file: 'src/engine.mjs',
    find: 'const isErrorStatus = (s) => s >= 400;',
    replace: 'const isErrorStatus = (s) => s > 500;',
    why: 'isErrorStatus 只认 >500（500 被当成成功响应写进记录）',
    expect: 'simulate：错误响应默认不写入记录；storeErrors=yes 时重放同一个错误',
  },
  {
    id: 'E32',
    file: 'src/engine.mjs',
    find: 'const ttl = policy.record.ttlSeconds;',
    replace: 'const ttl = policy.record.retryWindowSeconds;',
    why: '求值器用 retryWindowSeconds 当 TTL（忽略策略声明的 ttlSeconds）',
    expect: 'simulate：TTL 边界 —— at - createdAt 等于 ttl 仍有效，超过才过期',
  },
  {
    id: 'E33',
    file: 'src/engine.mjs',
    find: "const replayMode = policy.replay === 're-execute' ? 're-execute' : 'cached';",
    replace: "const replayMode = 'cached';",
    why: '求值器恒按 cached 重放（忽略 replay=re-execute）',
    expect: 'simulate：replay=re-execute → 重复请求被识别但仍执行（duplicate-reexecuted）',
  },
  {
    id: 'E34',
    file: 'src/engine.mjs',
    find: "const missingMode = policy.missingKey === 'proceed' ? 'proceed' : 'reject-400';",
    replace: "const missingMode = 'reject-400';",
    why: '求值器恒按 reject-400 处理缺键（忽略 missingKey=proceed）',
    expect: 'simulate：缺键 reject-400 → 400 不执行；proceed → 直接执行（executed-unkeyed）',
  },

  // ── src/proof.mjs ────────────────────────────────────────────
  {
    id: 'F01',
    file: 'src/proof.mjs',
    find: "if (f.mode === 'none') {",
    replace: "if (f.mode === 'none' && false) {",
    why: 'B-BODY 不把 fingerprint.mode=none 判 unsound',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F02',
    file: 'src/proof.mjs',
    find: "} else if (f.mode === 'opaque') {\n    add('B-BODY'",
    replace: "} else if (f.mode === 'opaque' && false) {\n    add('B-BODY'",
    why: 'B-BODY 把 fingerprint.mode=opaque 判成 sound 而不是 unproven',
    expect: 'provePolicy：opaque dial 生成 OPAQUE-<dial> 义务并把相关义务判 unproven',
  },
  {
    id: 'F03',
    file: 'src/proof.mjs',
    find: "if (k.scopeRoute === 'omitted' && f.coversRoute === 'no') {",
    replace: "if (k.scopeRoute === 'omitted' && f.coversRoute === 'yes') {",
    why: 'B-ROUTE 的 unsound 条件写成 coversRoute=yes（跨路由重放的真实组合被漏掉）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F04',
    file: 'src/proof.mjs',
    find: "if (f.mode === 'canonical' && f.onUncomputable === 'skip-check') {",
    replace: "if (f.mode === 'raw' && f.onUncomputable === 'skip-check') {",
    why: 'B-BYPASS 的 unsound 条件把 canonical 写成 raw（canonical + skip-check 的绕过被判 sound）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F05',
    file: 'src/proof.mjs',
    find: "if (f.mode === 'raw') {",
    replace: "if (f.mode === 'raw' && false) {",
    why: 'B-CANON 不把 raw 指纹判 unsound（合法重试被判冲突的结构缺口被漏掉）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F06',
    file: 'src/proof.mjs',
    find: "if (k.scopeTenant === 'omitted') {",
    replace: "if (k.scopeTenant === 'omitted' && false) {",
    why: 'I-TENANT 不把 scopeTenant=omitted 判 unsound',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F07',
    file: 'src/proof.mjs',
    find: "if (k.normalize === 'casefold' || k.normalize === 'trim') {",
    replace: "if (k.normalize === 'casefold') {",
    why: 'I-NORMALIZE 漏掉 trim（trim 规范化不再有提示级偏离）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F08',
    file: 'src/proof.mjs',
    find: 'if (r.ttlSeconds < r.retryWindowSeconds) {',
    replace: 'if (r.ttlSeconds <= r.retryWindowSeconds) {',
    why: 'R-TTL 边界写成 <=（ttl 恰好等于重试窗口被误判 unsound）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F09',
    file: 'src/proof.mjs',
    find: "if (r.storeInFlight === 'no') {",
    replace: "if (r.storeInFlight === 'no' && false) {",
    why: 'R-CONCURRENT 不把 storeInFlight=no 判 unsound',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F10',
    file: 'src/proof.mjs',
    find: "if (policy.replay === 're-execute') {",
    replace: "if (policy.replay === 're-execute' && false) {",
    why: 'R-REPLAY 不把 replay=re-execute 判 unsound',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F11',
    file: 'src/proof.mjs',
    find: "if (policy.missingKey === 'proceed') {",
    replace: "if (policy.missingKey === 'proceed' && false) {",
    why: 'R-MISSING 不把 missingKey=proceed 判 unsound',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F12',
    file: 'src/proof.mjs',
    find: "if (f.mismatchStatus === '409' || f.mismatchStatus === '400') {",
    replace: "if (f.mismatchStatus === '409') {",
    why: 'C-MISMATCH-STATUS 漏掉 400（400 与缺头冲突不再提示）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F13',
    file: 'src/proof.mjs',
    find: "if (r.storeErrors === 'yes') {",
    replace: "if (r.storeErrors === 'yes' && false) {",
    why: 'C-ERROR-CACHE 不把 storeErrors=yes 判提示级偏离',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F14',
    file: 'src/proof.mjs',
    find: "if (obligations.some((o) => o.status === 'unsound')) status = 'unsound';",
    replace: "if (obligations.some((o) => o.status === 'unsound') && false) status = 'unsound';",
    why: '证明状态合成漏掉 unsound（unproven 优先于 unsound）',
    expect: 'provePolicy：unsound 优先于 unproven',
  },
  {
    id: 'F15',
    file: 'src/proof.mjs',
    find: "else if (obligations.some((o) => o.status === 'unproven')) status = 'unproven';",
    replace: "else if (false) status = 'unproven';",
    why: '证明状态合成漏掉 unproven（opaque 策略的证明状态变成 sound）',
    expect: 'provePolicy：opaque dial 生成 OPAQUE-<dial> 义务并把相关义务判 unproven',
  },
  {
    id: 'F16',
    file: 'src/proof.mjs',
    find: 'for (const d of opaque) {',
    replace: 'for (const d of []) {',
    why: '不生成 OPAQUE-<dial> 义务（opaque 声明从证明里消失）',
    expect: 'provePolicy：opaque dial 生成 OPAQUE-<dial> 义务并把相关义务判 unproven',
  },
  {
    id: 'F17',
    file: 'src/proof.mjs',
    find: "'warning', `key.normalize=${k.normalize}",
    replace: "'sound', `key.normalize=${k.normalize}",
    why: 'I-NORMALIZE 的提示级偏离被写成 sound（键折叠不再有提示）',
    expect: 'provePolicy：每个 dial 的偏离只把对应义务判 unsound / warning',
  },
  {
    id: 'F18',
    file: 'src/proof.mjs',
    find: "} else if (f.onUncomputable === 'opaque' || f.mode === 'opaque') {",
    replace: "} else if (f.mode === 'opaque') {",
    why: 'B-BYPASS 漏掉 onUncomputable=opaque（算不出指纹的处置未声明却判 sound）',
    expect: 'provePolicy：opaque dial 生成 OPAQUE-<dial> 义务并把相关义务判 unproven',
  },
  {
    id: 'F19',
    file: 'src/proof.mjs',
    find: "} else if (policy.replay === 'opaque') {",
    replace: "} else if (false) {",
    why: 'R-REPLAY 漏掉 replay=opaque（重复请求是否重放未声明却判 sound）',
    expect: 'provePolicy：opaque dial 生成 OPAQUE-<dial> 义务并把相关义务判 unproven',
  },

  // ── src/witness.mjs ──────────────────────────────────────────
  {
    id: 'W01',
    file: 'src/witness.mjs',
    find: "case 'key.normalize': return policy.key.normalize !== 'exact';",
    replace: "case 'key.normalize': return policy.key.normalize === 'exact';",
    why: 'isDeviant 对 key.normalize 取反（默认值被判偏离、偏离值被判默认）',
    expect: 'isDeviant / resetDial：12 个 dial 的偏离判定与安全值复位',
  },
  {
    id: 'W02',
    file: 'src/witness.mjs',
    find: "case 'record.ttlSeconds': return policy.record.ttlSeconds < policy.record.retryWindowSeconds;",
    replace: "case 'record.ttlSeconds': return false;",
    why: 'isDeviant 对 record.ttlSeconds 恒为 false（TTL 偏短的探针永远不跑）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W03',
    file: 'src/witness.mjs',
    find: "case 'fingerprint.mode': return policy.fingerprint.mode !== 'canonical';",
    replace: "case 'fingerprint.mode': return policy.fingerprint.mode === 'canonical';",
    why: 'isDeviant 对 fingerprint.mode 取反',
    expect: 'isDeviant / resetDial：12 个 dial 的偏离判定与安全值复位',
  },
  {
    id: 'W04',
    file: 'src/witness.mjs',
    find: "case 'record.ttlSeconds': c.record.ttlSeconds = Math.max(86400, c.record.retryWindowSeconds); break;",
    replace: "case 'record.ttlSeconds': c.record.ttlSeconds = 86400; break;",
    why: 'ttlSeconds 复位不覆盖 retryWindowSeconds（长重试窗口下复位后仍偏离）',
    expect: 'resetDial：未知 dial 抛错；ttlSeconds 复位为至少 86400 且覆盖 retryWindowSeconds',
  },
  {
    id: 'W05',
    file: 'src/witness.mjs',
    find: 'default: throw new Error(`未知 dial：${dial}`);',
    replace: 'default: return c;',
    why: 'resetDial 对未知 dial 不抛错（静默返回未改动的策略）',
    expect: 'resetDial：未知 dial 抛错；ttlSeconds 复位为至少 86400 且覆盖 retryWindowSeconds',
  },
  {
    id: 'W06',
    file: 'src/witness.mjs',
    find: 'if (d === dial) continue;',
    replace: 'if (d === dial && false) continue;',
    why: 'isolateDial 把目标 dial 也复位（隔离后目标偏离消失，masked 见证无法复现）',
    expect: 'collectWitnesses：隔离复现 —— replay=re-execute 遮蔽 IDP101 时给出 masked 见证',
  },
  {
    id: 'W07',
    file: 'src/witness.mjs',
    find: "const evalPolicy = necessity === 'masked' ? isolateDial(policy, probe.dial) : policy;",
    replace: 'const evalPolicy = policy;',
    why: 'masked 见证仍在原策略上求值（被其他 dial 遮蔽，probe.check 不成立，见证丢失）',
    expect: 'collectWitnesses：隔离复现 —— replay=re-execute 遮蔽 IDP101 时给出 masked 见证',
  },
  {
    id: 'W08',
    file: 'src/witness.mjs',
    find: 'if (!trace) continue;',
    replace: 'if (!trace && false) continue;',
    why: 'probe.build 返回 null 时不跳过（simulate 收到 null 直接抛 TypeError）',
    expect: '夹具矩阵：unproven 类三份策略给出 IDP150 且不冒充 sound',
  },
  {
    id: 'W09',
    file: 'src/witness.mjs',
    find: 'const kind = KIND_OF_CODE[probe.code];',
    replace: 'const kind = probe.code;',
    why: '见证形态写成规则码（kind 与 KIND_OF_CODE 表脱钩）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W10',
    file: 'src/witness.mjs',
    find: 'results: sim.results.map(publicResult),',
    replace: 'results: sim.results,',
    why: '见证结果没走 publicResult 投影（把 tenant / key 等内部字段一起暴露）',
    expect: 'collectWitnesses：multi-bug 三条见证按规则顺序，trace 只含公开字段',
  },
  {
    id: 'W11',
    file: 'src/witness.mjs',
    find: 'status: r.status, ...(r.failStatus === null ? {} : { failStatus: r.failStatus }),',
    replace: 'status: r.status, failStatus: r.failStatus,',
    why: 'publicRequest 无条件带 failStatus: null（公开字段契约被破坏）',
    expect: 'publicRequest / publicResult：只暴露可复现字段',
  },
  {
    id: 'W12',
    file: 'src/witness.mjs',
    find: "(s) => s.results[1].replayedFrom === 'r1' && s.results[1].executed === false,\n    (s, t) => `同键 ${t[0].key} 的第二个请求携带不同请求体",
    replace: "(s) => true,\n    (s, t) => `同键 ${t[0].key} 的第二个请求携带不同请求体",
    why: 'IDP101 探针的 check 恒为 true（复位后仍「成立」，necessity 从 controlled 退化成 masked）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W13',
    file: 'src/witness.mjs',
    find: "(p) => (p.key.normalize === 'casefold' ? [",
    replace: "(p) => (p.key.normalize === 'trim' ? [",
    why: 'IDP112 探针把 casefold 写成 trim（casefold 键折叠造不出见证）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W14',
    file: 'src/witness.mjs',
    find: "base({ id: 'r2', at: p.record.ttlSeconds + 1, duration: 1 }),",
    replace: "base({ id: 'r2', at: p.record.ttlSeconds, duration: 1 }),",
    why: 'IDP121 探针把晚到重试放在 TTL 边界上（记录仍有效，重放而不是二次执行）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W15',
    file: 'src/witness.mjs',
    find: "base({ id: 'r2', at: 1, duration: 2 }),",
    replace: "base({ id: 'r2', at: 5, duration: 2 }),",
    why: 'IDP122 探针的第二个请求在第一个完成后才到（不是并发，不二次执行）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W16',
    file: 'src/witness.mjs',
    find: "(p) => (p.missingKey === 'proceed' ? [",
    replace: "(p) => (p.missingKey === 'proceed' && false ? [",
    why: 'IDP124 探针不再构造缺键轨迹（missingKey=proceed 造不出见证）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W17',
    file: 'src/witness.mjs',
    find: "(s) => s.results[1].outcome === 'mismatch-rejected' && s.results[1].status !== 422,",
    replace: "(s) => s.results[1].outcome === 'mismatch-rejected' && s.results[1].status !== 409,",
    why: 'IDP131 探针的 check 排除了 409（状态码 409 的偏离造不出见证）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W18',
    file: 'src/witness.mjs',
    find: "(s) => s.results[1].outcome === 'replayed' && s.results[1].status === 500 && s.results[1].executed === false,",
    replace: "(s) => s.results[1].outcome === 'replayed' && s.results[1].status === 200 && s.results[1].executed === false,",
    why: 'IDP132 探针的 check 要求重放 200（缓存的错误响应 500 造不出见证）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W19',
    file: 'src/witness.mjs',
    find: "const tail = necessity === 'masked'",
    replace: 'const tail = false',
    why: '见证 message 不带受控归因说明（tail 恒为 false）',
    expect: 'collectWitnesses：隔离复现 —— replay=re-execute 遮蔽 IDP101 时给出 masked 见证',
  },
  {
    id: 'W20',
    file: 'src/witness.mjs',
    find: 'const message = `${summary}（根因 dial：${probe.dial}${tail}）`;',
    replace: 'const message = `${summary}（根因 dial：${probe.code}${tail}）`;',
    why: '见证 message 的根因 dial 写成规则码（归因指向了错误的对象）',
    expect: 'auditPolicy：见证的 message 含根因 dial 与受控归因说明',
  },
  {
    id: 'W21',
    file: 'src/witness.mjs',
    find: 'out.push({ code: probe.code, message, witness });',
    replace: 'out.push({ code: probe.code, message, witness: { ...witness, trace: [] } });',
    why: '见证的轨迹被清空（只有结论没有可复现的请求序列）',
    expect: 'collectWitnesses：12 个偏离 dial 各触发对应规则码与形态，且 necessity 全是 controlled',
  },
  {
    id: 'W22',
    file: 'src/witness.mjs',
    find: "'record.ttlSeconds', 'record.storeInFlight', 'record.storeErrors',",
    replace: "'record.ttlSeconds', 'record.storeInFlight',",
    why: 'ALL_DIALS 漏掉 record.storeErrors（隔离与偏离扫描都看不到这个 dial）',
    expect: 'isDeviant / resetDial：12 个 dial 的偏离判定与安全值复位',
  },

  // ── src/audit.mjs ────────────────────────────────────────────
  {
    id: 'A01',
    file: 'src/audit.mjs',
    find: "'B-BODY': ['IDP101'],",
    replace: "'B-BODY': ['IDP102'],",
    why: 'OBLIGATION_CODES 把 B-BODY 映射到 IDP102（义务与规则码错配）',
    expect: '夹具矩阵：violation 类九份单问题策略各只有一条 error 发现且带受控见证',
  },
  {
    id: 'A02',
    file: 'src/audit.mjs',
    find: 'byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness));',
    replace: 'byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message));',
    why: '见证覆盖发现时丢掉 witness（报告里只剩一句说明，没有可复现轨迹）',
    expect: 'auditPolicy：结果字段契约与发现对象字段',
  },
  {
    id: 'A03',
    file: 'src/audit.mjs',
    find: 'if (opaque.length > 0) {',
    replace: 'if (opaque.length > 0 && false) {',
    why: 'opaque dial 不生成 IDP150（弃权声明从发现里消失）',
    expect: '夹具矩阵：unproven 类三份策略给出 IDP150 且不冒充 sound',
  },
  {
    id: 'A04',
    file: 'src/audit.mjs',
    find: "byCode.set('IDP150', finding('IDP150', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));",
    replace: "byCode.set('IDP150', finding('IDP150', 'policy', `策略声明了模型外行为：${opaque.join(', ')}`));",
    why: 'IDP150 的 dial 列表分隔符从 、 变成 , ',
    expect: 'auditPolicy：opaque 策略的发现不含见证，IDP150 的 subject 是 policy 并列出全部 opaque dial',
  },
  {
    id: 'A05',
    file: 'src/audit.mjs',
    find: 'findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));',
    replace: 'findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));',
    why: '发现按 RULE_ORDER 降序（报告顺序与规则表相反）',
    expect: '夹具矩阵：全部合法夹具的发现按 RULE_ORDER 升序，且结论等于 verdictFromFindings',
  },
  {
    id: 'A06',
    file: 'src/audit.mjs',
    find: "if ((o.status === 'unsound' || o.status === 'warning') && !allowed.some((c) => witnessCodes.has(c))) {",
    replace: "if ((o.status === 'unsound' || o.status === 'warning') && false) {",
    why: 'crossCheck 判据①失效（unsound 义务没有见证也报「不矛盾」）',
    expect: 'crossCheck：unsound 义务没有任何对应见证 → 报告矛盾',
  },
  {
    id: 'A07',
    file: 'src/audit.mjs',
    find: "o.status === 'warning' ? '存在提示级偏离' : '不成立'",
    replace: "o.status === 'warning' ? '不成立' : '不成立'",
    why: 'crossCheck 判据①把提示级偏离的文案写成「不成立」',
    expect: 'crossCheck：warning 义务没有见证也报矛盾（提示级偏离同样要能复现）',
  },
  {
    id: 'A08',
    file: 'src/audit.mjs',
    find: 'if (ws.length === 0) {',
    replace: 'if (ws.length === 0 && false) {',
    why: 'crossCheck 判据②「缺少见证」分支被跳过（掉进形态比对，文案变成形态不一致）',
    expect: 'crossCheck：带 witnessKind 的发现缺少对应形态见证 → 报告矛盾',
  },
  {
    id: 'A09',
    file: 'src/audit.mjs',
    find: 'if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {',
    replace: 'if (ws.every((w) => w.witness?.kind === rule.witnessKind)) {',
    why: 'crossCheck 判据②的形态比对取反（正常结果被报成矛盾，形态不符反而放行）',
    expect: 'crossCheck：发现带 witnessKind 但见证形态不一致 → 报告矛盾',
  },
  {
    id: 'A10',
    file: 'src/audit.mjs',
    find: "if (breachCodes.size > 0 && proof.status === 'sound') {",
    replace: "if (breachCodes.size > 0 && proof.status === 'unsound') {",
    why: 'crossCheck 判据③方向取反（正常 unsound 被报矛盾，证明说 sound 却放行）',
    expect: 'crossCheck：正常结果返回 null',
  },
  {
    id: 'A11',
    file: 'src/audit.mjs',
    find: "return `见证搜索复现了违规（${[...breachCodes].join('、')}），但结构证明判定 sound：两层证据矛盾`;",
    replace: "return `见证搜索复现了违规（${[...breachCodes].join(', ')}），但结构证明判定 sound：两层证据矛盾`;",
    why: 'crossCheck 判据③的违规码分隔符从 、 变成 , ',
    expect: 'crossCheck：见证复现了 breach 违规但结构证明说 sound → 报告矛盾',
  },
  {
    id: 'A12',
    file: 'src/audit.mjs',
    find: 'if (!rule?.witnessKind) continue;',
    replace: 'if (!rule?.witnessKind && false) continue;',
    why: 'crossCheck 判据②对没有 witnessKind 的规则（IDP150）也要求见证（弃权发现被报成矛盾）',
    expect: '夹具矩阵：全部合法夹具两层证据交叉核对通过（crossCheck 返回 null）',
  },
  {
    id: 'A13',
    file: 'src/audit.mjs',
    find: 'verdict: verdictFromFindings(findings),',
    replace: "verdict: findings.some((f) => f.severity === 'unproven') ? 'unproven' : verdictFromFindings(findings),",
    why: '结论合成让 unproven 压过 violation（已证实的反例被弃权冲淡）',
    expect: '夹具矩阵：violation-plus-opaque → violation 优先，发现 [IDP101, IDP150]',
  },
  {
    id: 'A14',
    file: 'src/audit.mjs',
    find: '要求 ${rule.witnessKind} 形态的见证，实际只有 ${got}：两层证据形态不一致',
    replace: '要求 ${rule.witnessKind} 形态的见证，实际为 ${got}：两层证据形态不一致',
    why: 'crossCheck 判据②的形态不一致文案被改写（归因信息丢失）',
    expect: 'crossCheck：发现带 witnessKind 但见证形态不一致 → 报告矛盾',
  },

  // ── src/report.mjs ───────────────────────────────────────────
  {
    id: 'R01',
    file: 'src/report.mjs',
    find: "const VERDICT_MARK = { sound: '✔', violation: '✘', unproven: '？' };",
    replace: "const VERDICT_MARK = { sound: '✔', violation: '✘', unproven: '?' };",
    why: 'unproven 的结论符号从全角 ？ 变成半角 ?',
    expect: 'report 导出：VERDICT_MARK 与 severityTag 映射',
  },
  {
    id: 'R02',
    file: 'src/report.mjs',
    find: "return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;",
    replace: "return { critical: '严重', error: '错误', warning: '警告', unproven: '未决' }[sev] ?? sev;",
    why: 'warning 的中文标签从「提示」变成「警告」',
    expect: 'report 导出：VERDICT_MARK 与 severityTag 映射',
  },
  {
    id: 'R03',
    file: 'src/report.mjs',
    find: "case 'executed': return '已执行';",
    replace: "case 'executed': return '执行';",
    why: 'executed 的中文标签被缩短成「执行」',
    expect: 'outcomeLabel：八种结局都有中文标签',
  },
  {
    id: 'R04',
    file: 'src/report.mjs',
    find: "case 'replayed': return `重放自 ${r.replayedFrom}（未执行）`;",
    replace: "case 'replayed': return '重放（未执行）';",
    why: 'replayed 标签丢掉重放来源（看不出重放自哪条请求）',
    expect: 'outcomeLabel：八种结局都有中文标签',
  },
  {
    id: 'R05',
    file: 'src/report.mjs',
    find: "LAYER_LABELS[f.layer]?.split(' ')[0] ?? `${f.layer}层`",
    replace: 'f.layer',
    why: '发现标题的层级写英文键而不是中文标签（绑定层 → binding）',
    expect: 'renderText：violation 策略含分组标题、发现与可复现轨迹',
  },
  {
    id: 'R06',
    file: 'src/report.mjs',
    find: "out.push('      轨迹：');",
    replace: "out.push('      轨迹: ');",
    why: '轨迹段标题的全角冒号变成半角加空格',
    expect: 'renderText：violation 策略含分组标题、发现与可复现轨迹',
  },
  {
    id: 'R07',
    file: 'src/report.mjs',
    find: "只把该 dial 改回默认值，该见证消失（受控）'}`);",
    replace: "只把该 dial 改回默认值，该见证消失'}`);",
    why: '归因行丢掉受控实验的说明（只说受控，不说怎么验的）',
    expect: 'renderText：violation 策略含分组标题、发现与可复现轨迹',
  },
  {
    id: 'R08',
    file: 'src/report.mjs',
    find: 'if (verbose) {',
    replace: 'if (verbose || true) {',
    why: '--verbose 的追加行在普通模式下也打印（三态折叠被破坏）',
    expect: 'renderText：violation 策略含分组标题、发现与可复现轨迹',
  },
  {
    id: 'R09',
    file: 'src/report.mjs',
    find: 'out.push(`      见证类型：${w.kind}`);',
    replace: 'out.push(`      见证类型：${w.rootDial}`);',
    why: '--verbose 的「见证类型」打印成根因 dial（字段串了）',
    expect: 'renderText：--verbose 追加见证类型与根因 dial',
  },
  {
    id: 'R10',
    file: 'src/report.mjs',
    find: "out.push(`      根因 dial：${w.rootDial ?? '（补充证据）'}`);",
    replace: 'out.push(`      根因 dial：${w.kind}`);',
    why: '--verbose 的「根因 dial」打印成见证形态',
    expect: 'renderText：--verbose 追加见证类型与根因 dial',
  },
  {
    id: 'R11',
    file: 'src/report.mjs',
    find: "if (result.findings.length === 0) {\n    L.push('未发现任何会改变结论的发现。');",
    replace: "if (result.findings.length === 0 && false) {\n    L.push('未发现任何会改变结论的发现。');",
    why: '零发现的 sound 策略不打印「未发现」说明（报告只剩结论行与退出码）',
    expect: 'renderText：sound 策略的结论行与「未发现」文案，退出码行在最后',
  },
  {
    id: 'R12',
    file: 'src/report.mjs',
    find: "const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');",
    replace: "const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error' || f.severity === 'warning');",
    why: 'warning 被分进「会改变结论的发现」分栏（提示被当成会改变结论）',
    expect: 'renderText：提示分栏与「不改变结论」标注（三态折叠）',
  },
  {
    id: 'R13',
    file: 'src/report.mjs',
    find: "const hints = result.findings.filter((f) => f.severity === 'warning');",
    replace: 'const hints = [];',
    why: '提示分栏被清空（warning 发现从屏幕消失）',
    expect: 'renderText：提示分栏与「不改变结论」标注（三态折叠）',
  },
  {
    id: 'R14',
    file: 'src/report.mjs',
    find: "const unproven = result.findings.filter((f) => f.severity === 'unproven');",
    replace: 'const unproven = [];',
    why: '未决分栏被清空（IDP150 从屏幕消失，只靠退出码 3 才知道）',
    expect: 'renderText：unproven 策略的 opaque 声明与「不把不知道当成没问题」',
  },
  {
    id: 'R15',
    file: 'src/report.mjs',
    find: "L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);",
    replace: "L.push(`  opaque dials：${result.opaqueDials.join('、')}`);",
    why: 'opaque 声明行的标签变成英文',
    expect: 'renderText：unproven 策略的 opaque 声明与「不把不知道当成没问题」',
  },
  {
    id: 'R16',
    file: 'src/report.mjs',
    find: "L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');",
    replace: "L.push('  这些地方的行为无法从策略文本判读。');",
    why: 'opaque 声明丢掉「不把不知道当成没问题」的结论说明',
    expect: 'renderText：unproven 策略的 opaque 声明与「不把不知道当成没问题」',
  },
  {
    id: 'R17',
    file: 'src/report.mjs',
    find: 'L.push(`退出码：${exit}`);',
    replace: 'L.push(`退出码：${exit === 3 ? 0 : exit}`);',
    why: '屏幕上的退出码行把 unproven(3) 写成 0（屏幕与真实退出码不一致）',
    expect: 'renderText：unproven 策略的 opaque 声明与「不把不知道当成没问题」',
  },
  {
    id: 'R18',
    file: 'src/report.mjs',
    find: "schema: 'idemprint.report.v1',",
    replace: "schema: 'idemprint.report.v2',",
    why: 'JSON 报告的 schema 版本写成 v2',
    expect: 'renderJson：字段契约、键序、witnessCount 一致、无见证的发现不带 witness 键',
  },
  {
    id: 'R19',
    file: 'src/report.mjs',
    find: '...(f.witness ? { witness: f.witness } : {}),',
    replace: 'witness: f.witness ?? null,',
    why: '无见证的发现也带 witness: null 键（字段契约被破坏）',
    expect: 'renderJson：字段契约、键序、witnessCount 一致、无见证的发现不带 witness 键',
  },
  {
    id: 'R20',
    file: 'src/report.mjs',
    find: 'witnessCount: result.witnesses.length,',
    replace: 'witnessCount: result.findings.length,',
    why: 'JSON 报告的 witnessCount 写成了发现条数',
    expect: 'renderJson：字段契约、键序、witnessCount 一致、无见证的发现不带 witness 键',
  },
  {
    id: 'R21',
    file: 'src/report.mjs',
    find: '，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);',
    replace: '，见证 ${result.witnesses.length} 条，发现 0 条）`);',
    why: 'Markdown 结论行的发现条数恒写 0',
    expect: 'renderMarkdown：标题、结论行、义务表、发现表、可复现轨迹',
  },
  {
    id: 'R22',
    file: 'src/report.mjs',
    find: "L.push('无。');",
    replace: "L.push('（无）');",
    why: '零发现时 Markdown 发现表写「（无）」而不是「无。」',
    expect: 'renderMarkdown：零发现时发现表写「无。」且没有轨迹段',
  },
  {
    id: 'R23',
    file: 'src/report.mjs',
    find: 'if (result.witnesses.length > 0) {',
    replace: 'if (result.witnesses.length > 0 || true) {',
    why: '零发现时也打印「可复现轨迹」段（空段）',
    expect: 'renderMarkdown：零发现时发现表写「无。」且没有轨迹段',
  },
  {
    id: 'R24',
    file: 'src/report.mjs',
    find: "if (format === 'json') return renderJson(result);",
    replace: "if (format === 'JSON') return renderJson(result);",
    why: 'render 的 json 分发区分大小写（--format json 回落成 text）',
    expect: 'render：格式分发 text / json / markdown / md，未知格式回落 text',
  },
  {
    id: 'R25',
    file: 'src/report.mjs',
    find: "if (format === 'markdown' || format === 'md') return renderMarkdown(result);",
    replace: "if (format === 'markdown') return renderMarkdown(result);",
    why: 'render 的 md 简写不再分发到 Markdown',
    expect: 'render：格式分发 text / json / markdown / md，未知格式回落 text',
  },
  {
    id: 'R26',
    file: 'src/report.mjs',
    find: ' @${req.at}s${fail} → ${res.status} ${outcomeLabel(res)}`;',
    replace: ' @${req.at}${fail} → ${res.status} ${outcomeLabel(res)}`;',
    why: '轨迹行的时间丢掉秒单位后缀（@10s 变成 @10）',
    expect: 'renderText：violation 策略含分组标题、发现与可复现轨迹',
  },
  {
    id: 'R27',
    file: 'src/report.mjs',
    find: '｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);',
    replace: '｜见证 ${result.findings.length} 条｜发现 ${result.findings.length} 条）`);',
    why: '结论行的见证条数写成了发现条数（opaque 策略会写「见证 1 条」而实际 0 条）',
    expect: 'renderText：unproven 策略的 opaque 声明与「不把不知道当成没问题」',
  },

  // ── src/cli.mjs ──────────────────────────────────────────────
  {
    id: 'L01',
    file: 'src/cli.mjs',
    find: "if (a === '--help' || a === '-h') out.help = true;",
    replace: "if (a === '--help') out.help = true;",
    why: '-h 简写不再被识别（落到未知选项，抛 UsageError）',
    expect: 'run：--version / --help / -h / 无参数',
  },
  {
    id: 'L02',
    file: 'src/cli.mjs',
    find: "else if (a === '--quiet' || a === '-q') out.quiet = true;",
    replace: "else if (a === '--quiet') out.quiet = true;",
    why: '-q 简写不再被识别（落到未知选项，抛 UsageError）',
    expect: 'parseArgs：--format=json 写法、--verbose、--quiet / -q',
  },
  {
    id: 'L03',
    file: 'src/cli.mjs',
    find: "else if (a === '--verbose') out.verbose = true;",
    replace: "else if (a === '--verbose') out.verbose = false;",
    why: '--verbose 不生效（verbose 恒为 false）',
    expect: 'parseArgs：--format=json 写法、--verbose、--quiet / -q',
  },
  {
    id: 'L04',
    file: 'src/cli.mjs',
    find: "else if (a === '--format' || a.startsWith('--format=')) {",
    replace: "else if (a === '--format') {",
    why: '--format=json 写法不再被识别',
    expect: 'parseArgs：--format=json 写法、--verbose、--quiet / -q',
  },
  {
    id: 'L05',
    file: 'src/cli.mjs',
    find: "const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length);",
    replace: 'const v = argv[i + 1];',
    why: '--format=json 的值取成下一个参数（永远是 undefined，报「需要一个值」）',
    expect: 'parseArgs：--format=json 写法、--verbose、--quiet / -q',
  },
  {
    id: 'L06',
    file: 'src/cli.mjs',
    find: "if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);",
    replace: 'if (false) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);',
    why: '不校验 --format 取值（--format xml 被静默接受）',
    expect: 'parseArgs：--format 缺值 / 非法格式 / 未知选项 → UsageError',
  },
  {
    id: 'L07',
    file: 'src/cli.mjs',
    find: "if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');",
    replace: "if (v === undefined) throw new UsageError('--format 缺值');",
    why: '--format 缺值的错误文案丢掉可用取值',
    expect: 'parseArgs：--format 缺值 / 非法格式 / 未知选项 → UsageError',
  },
  {
    id: 'L08',
    file: 'src/cli.mjs',
    find: 'throw new UsageError(`不认识的选项：${a}`);',
    replace: 'throw new UsageError(`未知选项：${a}`);',
    why: '未知选项的错误文案从「不认识的选项」变成「未知选项」',
    expect: 'parseArgs：--format 缺值 / 非法格式 / 未知选项 → UsageError',
  },
  {
    id: 'L09',
    file: 'src/cli.mjs',
    find: 'out.command = rest[0] ?? null;',
    replace: "out.command = rest[0] ?? 'audit';",
    why: '无子命令时默认回落成 audit（而不是报用法错误）',
    expect: 'parseArgs：子命令与位置参数',
  },
  {
    id: 'L10',
    file: 'src/cli.mjs',
    find: "if (out.command === 'audit') out.file = rest[1] ?? null;",
    replace: "if (out.command === 'audit') out.file = rest[0] ?? null;",
    why: 'audit 的文件参数取成子命令名（rest[0] 是 audit 自己）',
    expect: 'parseArgs：子命令与位置参数',
  },
  {
    id: 'L11',
    file: 'src/cli.mjs',
    find: "if (out.command === 'explain') out.code = rest[1] ?? null;",
    replace: "if (out.command === 'explain') out.code = rest[0] ?? null;",
    why: 'explain 的规则码取成子命令名',
    expect: 'parseArgs：子命令与位置参数',
  },
  {
    id: 'L12',
    file: 'src/cli.mjs',
    find: "if (args.version) return { stdout: `idemprint ${VERSION}`, exitCode: EXIT_CODES.SOUND };",
    replace: "if (args.version) return { stdout: `idemprint ${VERSION}`, exitCode: EXIT_CODES.USAGE };",
    why: '--version 退出码是 2 而不是 0',
    expect: 'run：--version / --help / -h / 无参数',
  },
  {
    id: 'L13',
    file: 'src/cli.mjs',
    find: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    replace: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };',
    why: '无参数只打印用法却退出 0（用法错误被伪装成成功）',
    expect: 'run：--version / --help / -h / 无参数',
  },
  {
    id: 'L14',
    file: 'src/cli.mjs',
    find: "if (!path) throw new UsageError('缺少策略文件路径：idemprint audit <policy.json>');",
    replace: "if (!path) throw new UsageError('缺少策略文件');",
    why: '缺路径的错误文案丢掉用法提示',
    expect: 'loadPolicy：缺路径 / 读不到文件 → UsageError；非法 JSON → PolicyError',
  },
  {
    id: 'L15',
    file: 'src/cli.mjs',
    find: 'throw new UsageError(`读不到策略文件 ${path}：${e.message}`);',
    replace: 'throw new PolicyError(`读不到策略文件 ${path}：${e.message}`);',
    why: '读不到文件抛 PolicyError 而不是 UsageError（错误分类错）',
    expect: 'loadPolicy：缺路径 / 读不到文件 → UsageError；非法 JSON → PolicyError',
  },
  {
    id: 'L16',
    file: 'src/cli.mjs',
    find: 'if (args.quiet) {',
    replace: 'if (args.quiet && false) {',
    why: '--quiet 不生效（仍然打印整份报告）',
    expect: 'run audit：--quiet 只留结论行与退出码行，退出码行不折叠',
  },
  {
    id: 'L17',
    file: 'src/cli.mjs',
    find: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };',
    replace: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: EXIT_CODES.SOUND };',
    why: '--quiet 的退出码恒为 0（屏幕写 1，进程却退 0）',
    expect: 'run audit：--quiet 只留结论行与退出码行，退出码行不折叠',
  },
  {
    id: 'L18',
    file: 'src/cli.mjs',
    find: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };',
    replace: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: EXIT_CODES.SOUND };',
    why: 'audit 的退出码恒为 0（violation / unproven 在 CI 里不被拦住）',
    expect: 'run audit：violation → 退出码 1，含发现与逐项复现行',
  },
  {
    id: 'L19',
    file: 'src/cli.mjs',
    find: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };',
    replace: "return { stdout: render(result, 'text', { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };",
    why: 'audit 忽略 --format（json / markdown 都渲染成 text）',
    expect: 'run audit：--format=json / markdown / md 分发正确',
  },
  {
    id: 'L20',
    file: 'src/cli.mjs',
    find: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };',
    replace: 'return { stdout: render(result, args.format, { verbose: false }), exitCode: exitCodeForVerdict(result.verdict) };',
    why: 'audit 忽略 --verbose（不展开见证类型与根因 dial）',
    expect: 'run audit：--verbose 展开见证类型与根因 dial',
  },
  {
    id: 'L21',
    file: 'src/cli.mjs',
    find: "if (args.command === 'audit') {",
    replace: "if (args.command === 'audit' && false) {",
    why: 'audit 子命令被当成未知子命令（抛 UsageError）',
    expect: 'run audit：sound → 退出码 0，含结论行与退出码行',
  },
  {
    id: 'L22',
    file: 'src/cli.mjs',
    find: "if (args.command === 'rules') {",
    replace: "if (args.command === 'rules' && false) {",
    why: 'rules 子命令被当成未知子命令',
    expect: 'run rules：text / json / markdown 都输出 14 条结构化规则',
  },
  {
    id: 'L23',
    file: 'src/cli.mjs',
    find: 'return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };',
    replace: "return { stdout: renderRules(RULES, 'text'), exitCode: EXIT_CODES.SOUND };",
    why: 'rules 忽略 --format（json / markdown 都输出 text）',
    expect: 'run rules：text / json / markdown 都输出 14 条结构化规则',
  },
  {
    id: 'L24',
    file: 'src/cli.mjs',
    find: 'const rule = RULES_BY_CODE.get(args.code.toUpperCase());',
    replace: 'const rule = RULES_BY_CODE.get(args.code);',
    why: 'explain 对规则码大小写敏感（idp101 查不到）',
    expect: 'run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据',
  },
  {
    id: 'L25',
    file: 'src/cli.mjs',
    find: 'if (!rule) throw new UsageError(`未登记的规则码：${args.code}（可用 idemprint rules 查看全部）`);',
    replace: 'if (!rule) throw new Error(`未登记的规则码：${args.code}（可用 idemprint rules 查看全部）`);',
    why: '未登记规则码抛普通 Error 而不是 UsageError（bin 会走「内部错误」分支）',
    expect: 'run explain：缺规则码 / 未登记规则码 → UsageError',
  },
  {
    id: 'L26',
    file: 'src/cli.mjs',
    find: 'throw new UsageError(`不认识的子命令：${args.command}`);',
    replace: 'return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    why: '不认识的子命令静默回落成打印用法（不抛 UsageError）',
    expect: 'run：不认识的子命令 → UsageError（不静默回落）',
  },
  {
    id: 'L27',
    file: 'src/cli.mjs',
    find: "if (format === 'json' || format === 'markdown' || format === 'md') {",
    replace: "if (format === 'json') {",
    why: 'renderRules 只对 json 输出结构化，markdown 回落成 text',
    expect: 'run rules：text / json / markdown 都输出 14 条结构化规则',
  },
  {
    id: 'L28',
    file: 'src/cli.mjs',
    find: 'L.push(`共 ${rules.length} 条规则码。`);',
    replace: 'L.push(`共 ${rules.length - 1} 条规则码。`);',
    why: '规则总表的条数少 1（14 条写成 13 条）',
    expect: 'run rules：text / json / markdown 都输出 14 条结构化规则',
  },
  {
    id: 'L29',
    file: 'src/cli.mjs',
    find: "`严重度：${rule.severity}${rule.severity === 'warning' ? '（提示，不改变结论）' : ''}`,",
    replace: '`严重度：${rule.severity}`,',
    why: 'explain 不再给 warning 标注「提示，不改变结论」',
    expect: 'run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据',
  },
  {
    id: 'L30',
    file: 'src/cli.mjs',
    find: '? `  必须构造出 ${rule.witnessKind} 形态的见证（一条具体请求轨迹真跑求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。`',
    replace: '? `  需要构造出 ${rule.witnessKind} 形态的见证（一条具体请求轨迹真跑求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。`',
    why: 'explain 判据的措辞从「必须构造出」变成「需要构造出」',
    expect: 'run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据',
  },
  {
    id: 'L31',
    file: 'src/cli.mjs',
    find: ": '  该规则码由结构证明与见证搜索的交叉核对触发，不需要单独的可复现轨迹。',",
    replace: ": '  不需要可复现轨迹。',",
    why: 'explain 对元层规则码丢掉「由交叉核对触发」的说明',
    expect: 'run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据',
  },
  {
    id: 'L32',
    file: 'src/cli.mjs',
    find: "if (args.command === 'explain') {",
    replace: "if (args.command === 'explain' && args.code) {",
    why: 'explain 缺规则码时不再抛「缺少规则码」（落到未知子命令）',
    expect: 'run explain：缺规则码 / 未登记规则码 → UsageError',
  },
  {
    id: 'L33',
    file: 'src/cli.mjs',
    find: "if (!args.code) throw new UsageError('缺少规则码：idemprint explain IDP101');",
    replace: "if (!args.code) throw new UsageError('缺少规则码');",
    why: '缺规则码的错误文案丢掉用法示例',
    expect: 'run explain：缺规则码 / 未登记规则码 → UsageError',
  },
  {
    id: 'L34',
    file: 'src/cli.mjs',
    find: 'if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };',
    replace: "if (args.help) return { stdout: 'help', exitCode: EXIT_CODES.SOUND };",
    why: '--help 打印占位串而不是 USAGE',
    expect: 'run：--version / --help / -h / 无参数',
  },

  // ── src/rules.mjs ────────────────────────────────────────────
  {
    id: 'U01',
    file: 'src/rules.mjs',
    find: 'if (!rule) throw new Error(`未登记的规则码：${code}`);',
    replace: 'if (!rule) return null;',
    why: 'finding() 对未登记规则码不抛错而是返回 null',
    expect: 'finding() 构造发现并拒绝未登记规则码',
  },
  {
    id: 'U02',
    file: 'src/rules.mjs',
    find: '...(witness ? { witness } : {}),',
    replace: 'witness,',
    why: 'finding() 无见证时也带 witness: null 键',
    expect: 'finding() 构造发现并拒绝未登记规则码',
  },
  {
    id: 'U03',
    file: 'src/rules.mjs',
    find: "RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),",
    replace: "RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error') && r.code !== 'IDP111').map((r) => r.code),",
    why: 'BREACH_CODES 漏掉 IDP111（跨租户重放不再算破坏契约）',
    expect: '规则表：deciding 严重度与 BREACH_CODES 口径一致',
  },
  {
    id: 'U04',
    file: 'src/rules.mjs',
    find: "severity: 'unproven', title: 'opaque-dial'",
    replace: "severity: 'warning', title: 'opaque-dial'",
    why: 'IDP150 的严重度从 unproven 改成 warning（opaque 策略的结论会变成 sound）',
    expect: '夹具矩阵：unproven 类三份策略给出 IDP150 且不冒充 sound',
  },
  {
    id: 'U05',
    file: 'src/rules.mjs',
    find: "export const LAYERS = ['binding', 'isolation', 'retention', 'conformance', 'meta'];",
    replace: "export const LAYERS = ['binding', 'isolation', 'retention', 'conformance'];",
    why: 'LAYERS 漏掉 meta（元层不在合法层级表里）',
    expect: '规则表：每个层级都有标签，且五个层级都有规则',
  },
  {
    id: 'U06',
    file: 'src/rules.mjs',
    find: "'replayed-different-body', 'cross-route-replay', 'fingerprint-skipped', 'false-conflict',",
    replace: "'replayed-different-body', 'cross-route-replay', 'fingerprint-skipped',",
    why: 'WITNESS_KINDS 漏掉 false-conflict（IDP104 的形态不在形态表里）',
    expect: '规则表：带 witnessKind 的规则必须由夹具触发，形态都在 WITNESS_KINDS 里',
  },
  {
    id: 'U07',
    file: 'src/rules.mjs',
    find: "export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];",
    replace: "export const SEVERITIES = ['critical', 'error', 'warning'];",
    why: 'SEVERITIES 漏掉 unproven（IDP150 的严重度不在合法表里）',
    expect: '规则表：14 条规则码、唯一、层级合法、顺序表一致',
  },
  {
    id: 'U08',
    file: 'src/rules.mjs',
    find: "export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];",
    replace: "export const DECIDING_SEVERITIES = ['critical', 'error', 'warning', 'unproven'];",
    why: 'DECIDING_SEVERITIES 把 warning 也算进「会改变结论」',
    expect: '规则表：deciding 严重度与 BREACH_CODES 口径一致',
  },
  {
    id: 'U09',
    file: 'src/rules.mjs',
    find: "conformance: '合规层 —— 状态码与错误缓存（只提示，不改变结论）',",
    replace: "conformances: '合规层 —— 状态码与错误缓存（只提示，不改变结论）',",
    why: 'LAYER_LABELS 的 conformance 键写错（合规层没有标签）',
    expect: '规则表：每个层级都有标签，且五个层级都有规则',
  },
  {
    id: 'U10',
    file: 'src/rules.mjs',
    find: "breach: true, witnessKind: 'replayed-different-body' },",
    replace: "breach: false, witnessKind: 'replayed-different-body' },",
    why: 'IDP101 的 breach 标成 false（重放不同请求体不再算破坏契约）',
    expect: '规则表：deciding 严重度与 BREACH_CODES 口径一致',
  },
  {
    id: 'U11',
    file: 'src/rules.mjs',
    find: "title: 'replay-different-payload'",
    replace: "title: 'replay-different-payloads'",
    why: 'IDP101 的 title 多写一个 s（finding 的标题与规则表不一致）',
    expect: 'finding() 构造发现并拒绝未登记规则码',
  },

  // ── src/verdict.mjs ──────────────────────────────────────────
  {
    id: 'V01',
    file: 'src/verdict.mjs',
    find: '  SOUND: 0,',
    replace: '  SOUND: 10,',
    why: 'EXIT_CODES.SOUND 从 0 改成 10',
    expect: '三值结论与退出码表',
  },
  {
    id: 'V02',
    file: 'src/verdict.mjs',
    find: '  UNPROVEN: 3,',
    replace: '  UNPROVEN: 4,',
    why: 'EXIT_CODES.UNPROVEN 从 3 改成 4',
    expect: '三值结论与退出码表',
  },
  {
    id: 'V03',
    file: 'src/verdict.mjs',
    find: "unproven: '存在声明为 opaque 的 dial，或结构证明与见证搜索互相矛盾；不冒充 sound',",
    replace: "unproven: '存在声明为 opaque 的 dial，或结构证明与见证搜索互相矛盾',",
    why: 'unproven 的中文标签丢掉「不冒充 sound」',
    expect: '每个结论都有中文标签',
  },
  {
    id: 'V04',
    file: 'src/verdict.mjs',
    find: "if (severity === 'critical' || severity === 'error') return VERDICTS.VIOLATION;",
    replace: "if (severity === 'critical') return VERDICTS.VIOLATION;",
    why: 'effectOfSeverity 不把 error 映射成 violation',
    expect: 'effectOfSeverity：error/critical → violation，unproven → unproven，warning → null',
  },
  {
    id: 'V05',
    file: 'src/verdict.mjs',
    find: "if (severity === 'unproven') return VERDICTS.UNPROVEN;",
    replace: 'if (severity === \'unproven\') return null;',
    why: 'effectOfSeverity 不把 unproven 映射成 unproven（弃权被当成不影响结论）',
    expect: 'effectOfSeverity：error/critical → violation，unproven → unproven，warning → null',
  },
  {
    id: 'V06',
    file: 'src/verdict.mjs',
    find: 'if (violated) return VERDICTS.VIOLATION;',
    replace: 'if (violated && !unproven) return VERDICTS.VIOLATION;',
    why: 'verdictFromFindings 让 unproven 压过 violation',
    expect: 'verdictFromFindings：violation 优先于 unproven',
  },
  {
    id: 'V07',
    file: 'src/verdict.mjs',
    find: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;',
    replace: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;',
    why: 'unproven 的退出码回落成 2（与用法错误混在一起）',
    expect: 'exitCodeForVerdict 与未知结论回落 2',
  },
  {
    id: 'V08',
    file: 'src/verdict.mjs',
    find: '  return EXIT_CODES.USAGE;',
    replace: '  return EXIT_CODES.SOUND;',
    why: '未知结论的退出码回落成 0 而不是 2',
    expect: 'exitCodeForVerdict 与未知结论回落 2',
  },
  {
    id: 'V09',
    file: 'src/verdict.mjs',
    find: "if (statuses.includes('unsound')) return 'unsound';",
    replace: "if (false) return 'unsound';",
    why: 'combineProofStatuses 漏掉 unsound',
    expect: 'combineProofStatuses：unsound > unproven > sound',
  },
  {
    id: 'V10',
    file: 'src/verdict.mjs',
    find: "if (statuses.includes('unproven')) return 'unproven';",
    replace: "if (statuses.includes('warning')) return 'unproven';",
    why: 'combineProofStatuses 把 warning 当成 unproven',
    expect: 'combineProofStatuses：unsound > unproven > sound',
  },
  {
    id: 'V11',
    file: 'src/verdict.mjs',
    find: "  SOUND: 'sound',",
    replace: "  SOUND: 'ok',",
    why: 'VERDICTS.SOUND 从 sound 改成 ok（结论枚举被改名）',
    expect: '三值结论与退出码表',
  },

  // ── src/index.mjs ────────────────────────────────────────────
  {
    id: 'I01',
    file: 'src/index.mjs',
    find: "export { run, parseArgs, loadPolicy, renderRules, renderExplain, USAGE } from './cli.mjs';",
    replace: "export { run, parseArgs, loadPolicy, renderRules, renderExplain } from './cli.mjs';",
    why: '公开 API 漏导出 USAGE',
    expect: 'index：公开导出恰好是预期清单（不多不少）',
  },
  {
    id: 'I02',
    file: 'src/index.mjs',
    find: "export { VERSION } from './version.mjs';",
    replace: "export { VERSION as VERSION_X } from './version.mjs';",
    why: '公开 API 的 VERSION 被改名成 VERSION_X',
    expect: 'index：公开导出恰好是预期清单（不多不少）',
  },
  {
    id: 'I03',
    file: 'src/index.mjs',
    find: "export { provePolicy } from './proof.mjs';",
    replace: "export { provePolicy as provePolicyX } from './proof.mjs';",
    why: '公开 API 的 provePolicy 被改名成 provePolicyX',
    expect: 'index：公开导出恰好是预期清单（不多不少）',
  },

  // ── src/version.mjs ──────────────────────────────────────────
  {
    id: 'N01',
    file: 'src/version.mjs',
    find: "export const VERSION = '0.1.0';",
    replace: "export const VERSION = '0.1.1';",
    why: 'VERSION 与 package.json 的 0.1.0 不一致',
    expect: 'index：VERSION 与 package.json 一致',
  },

  // ── src/errors.mjs ───────────────────────────────────────────
  {
    id: 'X01',
    file: 'src/errors.mjs',
    find: "this.code = 'ERR_USAGE';",
    replace: "this.code = 'IDP000';",
    why: 'UsageError 的机器码复用了规则码命名空间 IDPxxx（铁律 148）',
    expect: '错误类型与机器码',
  },
  {
    id: 'X02',
    file: 'src/errors.mjs',
    find: "this.code = 'ERR_POLICY';",
    replace: "this.code = 'ERR_USAGE';",
    why: 'PolicyError 的机器码与 UsageError 撞车（两类错误无法区分）',
    expect: '错误类型与机器码',
  },

  // ── bin/idemprint.mjs ────────────────────────────────────────
  {
    id: 'B01',
    file: 'bin/idemprint.mjs',
    find: 'process.exitCode = exitCode;',
    replace: 'process.exitCode = 0;',
    why: 'bin 恒退出 0（violation / unproven 的退出码被吞掉）',
    expect: 'bin：端到端退出码 0 / 1 / 3 与 stdout 末行一致',
  },
  {
    id: 'B02',
    file: 'bin/idemprint.mjs',
    find: 'if (e instanceof UsageError || e instanceof PolicyError) {',
    replace: 'if (e instanceof UsageError) {',
    why: 'bin 不把 PolicyError 当用法错误（走「内部错误」+ 堆栈）',
    expect: 'bin：用法错误与策略错误走 stderr「错误：」+ 退出码 2',
  },
  {
    id: 'B03',
    file: 'bin/idemprint.mjs',
    find: 'process.stderr.write(`错误：${e.message}\\n`);',
    replace: 'process.stderr.write(`${e.message}\\n`);',
    why: 'bin 的错误输出丢掉「错误：」前缀',
    expect: 'bin：用法错误与策略错误走 stderr「错误：」+ 退出码 2',
  },
  {
    id: 'B04',
    file: 'bin/idemprint.mjs',
    find: 'process.stdout.write(`${stdout}\\n`);',
    replace: 'process.stdout.write(stdout);',
    why: 'bin 输出不带结尾换行（--quiet 的 stdout 不再以换行结尾）',
    expect: 'bin：--quiet 的 stdout 仍以退出码行结尾',
  },
];

// ── 对账脚本自身的受控实验（铁律 136）─────────────────────────────
// 规则同步门禁如果永远打印「通过」，那它就不是门禁。这里故意把各处对账对象改错。
const SYNC_EXPERIMENTS = [
  {
    id: 'S01',
    why: '把 witness.mjs 的 IDP101 形态改成 replayed-different-body-x（与规则表的 witnessKind 不一致）',
    file: 'src/witness.mjs',
    find: "  IDP101: 'replayed-different-body',",
    replace: "  IDP101: 'replayed-different-body-x',",
  },
  {
    id: 'S02',
    why: '在 audit.mjs 里引用一个未登记的规则码 IDP999',
    file: 'src/audit.mjs',
    find: "import { opaqueDials } from './policy.mjs';",
    replace: "import { opaqueDials } from './policy.mjs';\nconst _UNREGISTERED = 'IDP999';",
  },
  {
    id: 'S03',
    why: '规则表把 IDP151 改名成 IDP159（README 里的 IDP151 变成已删除码）',
    file: 'src/rules.mjs',
    find: "{ code: 'IDP151', layer: 'meta',",
    replace: "{ code: 'IDP159', layer: 'meta',",
  },
  {
    id: 'S04',
    why: 'README 里多写一个不存在的规则码 IDP999',
    file: 'README.md',
    find: '## 10. 许可',
    replace: '## 10. 许可\n\n另见 IDP999。',
  },
  {
    id: 'S05',
    why: '把 LAYER_LABELS 的 conformance 键改成 conformances（合规层标签缺失）',
    file: 'src/rules.mjs',
    find: "  conformance: '合规层 —— 状态码与错误缓存（只提示，不改变结论）',",
    replace: "  conformances: '合规层 —— 状态码与错误缓存（只提示，不改变结论）',",
  },
  {
    id: 'S06',
    why: '把 IDP102 的 witnessKind 删掉（规则表说没有形态，KIND_OF_CODE 里却有）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'cross-route-replay' },",
    replace: "witness: 'fixture', breach: true },",
  },
  {
    id: 'S07',
    why: '让 proof.mjs import 见证层 witness.mjs（同层 L2，不在 L0–L1 允许范围内）—— 结构证明与见证层的独立边界被打破',
    file: 'src/proof.mjs',
    find: "import { opaqueDials } from './policy.mjs';",
    replace: "import { opaqueDials } from './policy.mjs';\nimport { collectWitnesses } from './witness.mjs';",
  },
  {
    id: 'S08',
    why: 'ARCHITECTURE.md 把 report（L4）的允许 import 改成「（无内部依赖）」（与它 import rules.mjs（L0）不符）',
    file: 'ARCHITECTURE.md',
    find: '| L4 | report | L0 |',
    replace: '| L4 | report | （无内部依赖） |',
  },
  {
    id: 'S09',
    why: 'KIND_OF_CODE 多写一个 IDP150（规则表里它的 witnessKind 是 null）',
    file: 'src/witness.mjs',
    find: "  IDP132: 'cached-error',",
    replace: "  IDP132: 'cached-error',\n  IDP150: 'empty',",
  },
  {
    id: 'S10',
    why: '规则表把 IDP111 的 witnessKind 改成 cross-tenant-replayed（KIND_OF_CODE 仍是 cross-tenant-replay）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'cross-tenant-replay' },",
    replace: "witness: 'fixture', breach: true, witnessKind: 'cross-tenant-replayed' },",
  },
  {
    id: 'S11',
    why: '规则表把 IDP112 的 witness 从 fixture 改成 mutation（带 witnessKind 却不被夹具矩阵触发）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: false, witnessKind: 'key-collapsed' },",
    replace: "witness: 'mutation', breach: false, witnessKind: 'key-collapsed' },",
  },
  {
    id: 'S12',
    why: '规则表把 IDP151 的 witness 从 mutation 改成 fixture（声明要夹具命中，但没有任何夹具会触发它）',
    file: 'src/rules.mjs',
    find: "witness: 'mutation', breach: false, witnessKind: null },",
    replace: "witness: 'fixture', breach: false, witnessKind: null },",
  },
  {
    id: 'S13',
    why: 'ARCHITECTURE.md 把 audit（L3）的允许 import 改成 L0–L1（与它 import witness.mjs（L2）不符）',
    file: 'ARCHITECTURE.md',
    find: '| L3 | audit | L0–L2 |',
    replace: '| L3 | audit | L0–L1 |',
  },
];

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test')).filter((n) => n.endsWith('.test.mjs')).sort().map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  // TAP 输出把反斜杠转义成 \\、# 转义成 \#；还原后再与 test/ 里的用例名逐字比对
  const failed = [...text.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1].trim().replace(/\\(.)/g, '$1'));
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? -1);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? -1);
  return { status: r.status, failed, total, pass, text };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

// ── 基线 ────────────────────────────────────────────────────────
const base = runTests(ROOT);
if (base.status !== 0 || base.failed.length > 0) {
  process.stderr.write(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：\n${base.failed.join('\n')}\n`);
  process.exit(2);
}

const selected = MUTATIONS.filter((m) => picked(m.id));
const work = mkdtempSync(join(tmpdir(), 'idemprint-mutate-'));
const rows = [];
let survived = 0;
let misdirected = 0;

try {
  for (const m of selected) {
    const dir = join(work, m.id);
    mkdirSync(dir, { recursive: true });
    for (const sub of ['src', 'test', 'examples', 'bin']) {
      cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
    }
    cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));

    const target = join(dir, m.file);
    const before = readFileSync(target, 'utf8');
    const n = countOf(before, m.find);
    if (n !== 1) {
      rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
      misdirected += 1;
      continue;
    }
    writeFileSync(target, before.replace(m.find, () => m.replace));
    const r = runTests(dir);
    writeFileSync(target, before);

    if (r.status === 0) {
      rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
      survived += 1;
      continue;
    }
    const hit = r.failed.some((name) => name === m.expect);
    if (!hit) {
      rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
      misdirected += 1;
      continue;
    }
    rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

// ── 对账脚本受控实验 ────────────────────────────────────────────
function runSync(dir) {
  const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));
const syncRows = [];
let syncMissed = 0;
const work2 = mkdtempSync(join(tmpdir(), 'idemprint-sync-'));
try {
  for (const e of selectedSync) {
    const dir = join(work2, e.id);
    mkdirSync(dir, { recursive: true });
    for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) {
      cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
    }
    for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) {
      if (existsSync(join(ROOT, f))) cpSync(join(ROOT, f), join(dir, f));
    }
    const target = join(dir, e.file);
    const before = readFileSync(target, 'utf8');
    const n = countOf(before, e.find);
    if (n !== 1) {
      syncRows.push({ id: e.id, state: '无效', detail: `实验点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 40)}` });
      syncMissed += 1;
      continue;
    }
    writeFileSync(target, before.replace(e.find, () => e.replace));
    const r = runSync(dir);
    writeFileSync(target, before);
    if (r.status === 0) {
      syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（sync 仍然退出 0）` });
      syncMissed += 1;
    } else {
      const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
      syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
    }
  }
} finally {
  rmSync(work2, { recursive: true, force: true });
}

const out = [];
out.push('idemprint · 变异测试');
out.push('');
out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
out.push('');
out.push('【源码变异】');
for (const row of rows) {
  out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
}
out.push('');
out.push('【对账脚本受控实验】');
for (const row of syncRows) {
  out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
}
out.push('');
out.push(`被杀 ${rows.filter((r) => r.state === '被杀').length} / 存活 ${survived} / 指错 ${misdirected}`
  + ` / 对账漏检 ${syncMissed}`);
const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
out.push(`退出码 ${ok ? 0 : 1}`);
process.stdout.write(`${out.join('\n')}\n`);
process.exitCode = ok ? 0 : 1;
