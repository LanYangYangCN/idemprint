import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson, sha256Hex, isJsonContentType, computeFingerprint } from '../src/index.mjs';

test('canonicalJson：键按码元升序、无空白、嵌套数组与字符串转义', () => {
  assert.equal(canonicalJson({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonicalJson({ b: 1, a: { d: [3, { z: null, y: true }], c: 'x"y\n' } }), '{"a":{"c":"x\\"y\\n","d":[3,{"y":true,"z":null}]},"b":1}');
  assert.equal(canonicalJson({ 'é': 1, 'z': 2 }), '{"z":2,"é":1}');
  assert.equal(canonicalJson(['a', -0]), '["a",0]');
  assert.equal(canonicalJson({ '10': 1, '2': 2 }), '{"10":1,"2":2}');
});

test('canonicalJson：1.0 与 1、1e2 与 100 规范成同一串；非有限数字抛 TypeError', () => {
  assert.equal(canonicalJson(JSON.parse('1.0')), '1');
  assert.equal(canonicalJson(JSON.parse('1e2')), '100');
  assert.equal(canonicalJson(JSON.parse('-0.0')), '0');
  assert.equal(canonicalJson(1.5), '1.5');
  assert.equal(canonicalJson('é'), '"é"');
  assert.throws(() => canonicalJson(Infinity), TypeError);
  assert.throws(() => canonicalJson(NaN), TypeError);
});

test('canonicalJson：不支持的类型抛 TypeError', () => {
  assert.throws(() => canonicalJson(undefined), TypeError);
  assert.throws(() => canonicalJson(() => 1), TypeError);
  assert.throws(() => canonicalJson(10n), TypeError);
});

test('sha256Hex：空串与 abc 的已知向量', () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('isJsonContentType：application/json、+json 与带参数、大小写', () => {
  assert.equal(isJsonContentType('application/json'), true);
  assert.equal(isJsonContentType('application/json; charset=utf-8'), true);
  assert.equal(isJsonContentType('APPLICATION/JSON'), true);
  assert.equal(isJsonContentType('application/merge-patch+json'), true);
  assert.equal(isJsonContentType(' application/problem+json ; x=1'), true);
  assert.equal(isJsonContentType('text/plain'), false);
  assert.equal(isJsonContentType('application/jsonx'), false);
  assert.equal(isJsonContentType('application/x-json'), false);
  assert.equal(isJsonContentType(null), false);
});

test('computeFingerprint：mode=none 不计算指纹（value=null）', () => {
  assert.deepEqual(computeFingerprint({ mode: 'none', coversRoute: true }, { method: 'POST', route: '/orders', body: '{', contentType: 'text/plain' }), { ok: true, value: null });
});

test('computeFingerprint：canonical 键序无关，语义相同 → 同一指纹', () => {
  const fp = { mode: 'canonical', coversRoute: true };
  const a = computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{"a":1,"b":[2,3]}', contentType: 'application/json' });
  const b = computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{ "b" : [ 2 , 3 ] , "a" : 1 }', contentType: 'application/json; charset=utf-8' });
  assert.equal(a.ok, true);
  assert.equal(a.value, b.value);
  assert.match(a.value, /^sha256:[0-9a-f]{64}$/);
});

test('computeFingerprint：raw 逐字节，键序不同 → 不同指纹', () => {
  const fp = { mode: 'raw', coversRoute: false };
  const a = computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{"a":1,"b":2}', contentType: 'application/json' });
  const b = computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{"b":2,"a":1}', contentType: 'application/json' });
  const c = computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{"a":1,"b":2}', contentType: 'text/plain' });
  assert.notEqual(a.value, b.value);
  assert.equal(a.value, c.value);
  assert.equal(a.value, `sha256:${sha256Hex('{"a":1,"b":2}')}`);
});

test('computeFingerprint：canonical 只接受 JSON Content-Type 且请求体能解析', () => {
  const fp = { mode: 'canonical', coversRoute: false };
  assert.deepEqual(
    computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{"a":1}', contentType: 'text/plain' }),
    { ok: false, reason: 'content-type-not-json' },
  );
  assert.deepEqual(
    computeFingerprint(fp, { method: 'POST', route: '/orders', body: 'a=1', contentType: 'application/json' }),
    { ok: false, reason: 'body-not-json' },
  );
  assert.equal(computeFingerprint(fp, { method: 'POST', route: '/orders', body: '{"a":1}', contentType: 'application/merge-patch+json' }).ok, true);
});

test('computeFingerprint：coversRoute 把方法与路由一起哈希；mode 非法抛 TypeError', () => {
  const base = { method: 'POST', route: '/orders', body: '{"a":1}', contentType: 'application/json' };
  const on = computeFingerprint({ mode: 'canonical', coversRoute: true }, base);
  const off = computeFingerprint({ mode: 'canonical', coversRoute: false }, base);
  const otherRoute = computeFingerprint({ mode: 'canonical', coversRoute: true }, { ...base, route: '/refunds' });
  const otherMethod = computeFingerprint({ mode: 'canonical', coversRoute: true }, { ...base, method: 'PUT' });
  assert.equal(on.value, `sha256:${sha256Hex('POST /orders\n{"a":1}')}`);
  assert.equal(off.value, `sha256:${sha256Hex('{"a":1}')}`);
  assert.notEqual(on.value, off.value);
  assert.notEqual(on.value, otherRoute.value);
  assert.notEqual(on.value, otherMethod.value);
  assert.throws(() => computeFingerprint({ mode: 'hash', coversRoute: true }, base), TypeError);
  assert.throws(() => computeFingerprint(null, base), TypeError);
});
