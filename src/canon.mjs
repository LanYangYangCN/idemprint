// 纯叶子模块：请求指纹的规范化与哈希。只 import node:crypto（无内部依赖）。
//
// canonicalJson：键按码元升序排序、去掉所有无意义空白、字符串用 JSON.stringify 转义、
// 数字用 JSON.stringify 的 ECMAScript 数字格式（1.0 与 1 解析成同一个数，1e2 与 100 同）。
// 对 RFC 8785 §3.2.3 的示例向量逐字节一致（crosscheck A 段对账）。
//
// computeFingerprint 的语义：
//   mode=none      → value=null（不计算指纹；调用方按「无指纹」处理）
//   mode=raw       → sha256( [method route \n] + 原始请求体字节 )
//   mode=canonical → 只接受 JSON Content-Type 且请求体能解析为 JSON；否则 { ok:false, reason }
//                    sha256( [method route \n] + canonicalJson(parsed) )
// coversRoute=yes 时把「方法 + 路由 + 换行」作为前缀一起哈希。

import { createHash } from 'node:crypto';

export function canonicalJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonicalJson：非有限数字无法规范化');
    return JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (t === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  throw new TypeError(`canonicalJson：不支持的类型 ${t}`);
}

export function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

export function isJsonContentType(contentType) {
  if (typeof contentType !== 'string') return false;
  const base = contentType.split(';')[0].trim().toLowerCase();
  return base === 'application/json' || base.endsWith('+json');
}

// fp: { mode: 'canonical' | 'raw' | 'none', coversRoute: boolean }
// req: { method, route, body, contentType }
export function computeFingerprint(fp, req) {
  if (!fp || !['canonical', 'raw', 'none'].includes(fp.mode)) {
    throw new TypeError(`computeFingerprint：不支持的 mode ${JSON.stringify(fp && fp.mode)}`);
  }
  if (fp.mode === 'none') return { ok: true, value: null };
  const body = typeof req.body === 'string' ? req.body : '';
  const prefix = fp.coversRoute ? `${req.method ?? 'POST'} ${req.route ?? '/'}\n` : '';
  if (fp.mode === 'raw') return { ok: true, value: `sha256:${sha256Hex(prefix + body)}` };
  if (!isJsonContentType(req.contentType ?? 'application/json')) {
    return { ok: false, reason: 'content-type-not-json' };
  }
  let parsed;
  try {
    parsed = JSON.parse(body);
  } catch {
    return { ok: false, reason: 'body-not-json' };
  }
  return { ok: true, value: `sha256:${sha256Hex(prefix + canonicalJson(parsed))}` };
}
