// L1：策略校验与归一 —— 把「一份被声明的幂等键 + 请求指纹策略」变成带默认值的规范对象。
// 结构不合法一律 PolicyError（CLI 退出 2），不静默回落到默认值。
import { PolicyError } from './errors.mjs';

export const SCHEMA = 'idemprint.policy.v1';

// 每个枚举 dial 都允许写 "opaque"：显式弃权声明（该处行为不在模型内）→ 结论 unproven（IDP150）。
export const KEY_NORMALIZES = ['exact', 'trim', 'casefold', 'opaque'];
export const SCOPES = ['included', 'omitted', 'opaque'];
export const FP_MODES = ['canonical', 'raw', 'none', 'opaque'];
export const COVERS_ROUTE = ['yes', 'no', 'opaque'];
export const ON_UNCOMPUTABLE = ['reject', 'skip-check', 'opaque'];
export const MISMATCH_STATUSES = ['422', '409', '400', 'opaque'];
export const STORE_IN_FLIGHT = ['yes', 'no', 'opaque'];
export const STORE_ERRORS = ['no', 'yes', 'opaque'];
export const MISSING_KEY = ['reject-400', 'proceed', 'opaque'];
export const REPLAYS = ['cached', 're-execute', 'opaque'];

export const DEFAULTS = {
  key: { normalize: 'exact', scopeTenant: 'included', scopeRoute: 'included' },
  fingerprint: { mode: 'canonical', coversRoute: 'yes', onUncomputable: 'reject', mismatchStatus: '422' },
  record: { ttlSeconds: 86400, retryWindowSeconds: 60, storeInFlight: 'yes', storeErrors: 'no' },
  missingKey: 'reject-400',
  replay: 'cached',
};

const TOP_KEYS = ['schema', 'name', 'key', 'fingerprint', 'record', 'missingKey', 'replay'];
const KEY_KEYS = ['normalize', 'scopeTenant', 'scopeRoute'];
const FP_KEYS = ['mode', 'coversRoute', 'onUncomputable', 'mismatchStatus'];
const RECORD_KEYS = ['ttlSeconds', 'retryWindowSeconds', 'storeInFlight', 'storeErrors'];

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function rejectUnknown(obj, allowed, where) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) throw new PolicyError(`${where} 里不认识的字段：${k}`);
  }
}

function pickEnum(value, name, allowed, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new PolicyError(`${name} 必须是 ${allowed.join(' / ')} 之一（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function pickPositiveInt(value, name, fallback) {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 1) {
    throw new PolicyError(`${name} 必须是正整数（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function normalizeGroup(raw, keys, where) {
  if (raw === undefined) return {};
  if (!isPlainObject(raw)) throw new PolicyError(`${where} 必须是对象`);
  rejectUnknown(raw, keys, where);
  return raw;
}

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  rejectUnknown(raw, TOP_KEYS, '策略');
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  const name = raw.name === undefined ? 'unnamed' : raw.name;
  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');

  const key = normalizeGroup(raw.key, KEY_KEYS, 'key');
  const fp = normalizeGroup(raw.fingerprint, FP_KEYS, 'fingerprint');
  const rec = normalizeGroup(raw.record, RECORD_KEYS, 'record');

  return {
    schema: SCHEMA,
    name,
    key: {
      normalize: pickEnum(key.normalize, 'key.normalize', KEY_NORMALIZES, DEFAULTS.key.normalize),
      scopeTenant: pickEnum(key.scopeTenant, 'key.scopeTenant', SCOPES, DEFAULTS.key.scopeTenant),
      scopeRoute: pickEnum(key.scopeRoute, 'key.scopeRoute', SCOPES, DEFAULTS.key.scopeRoute),
    },
    fingerprint: {
      mode: pickEnum(fp.mode, 'fingerprint.mode', FP_MODES, DEFAULTS.fingerprint.mode),
      coversRoute: pickEnum(fp.coversRoute, 'fingerprint.coversRoute', COVERS_ROUTE, DEFAULTS.fingerprint.coversRoute),
      onUncomputable: pickEnum(fp.onUncomputable, 'fingerprint.onUncomputable', ON_UNCOMPUTABLE, DEFAULTS.fingerprint.onUncomputable),
      mismatchStatus: pickEnum(fp.mismatchStatus, 'fingerprint.mismatchStatus', MISMATCH_STATUSES, DEFAULTS.fingerprint.mismatchStatus),
    },
    record: {
      ttlSeconds: pickPositiveInt(rec.ttlSeconds, 'record.ttlSeconds', DEFAULTS.record.ttlSeconds),
      retryWindowSeconds: pickPositiveInt(rec.retryWindowSeconds, 'record.retryWindowSeconds', DEFAULTS.record.retryWindowSeconds),
      storeInFlight: pickEnum(rec.storeInFlight, 'record.storeInFlight', STORE_IN_FLIGHT, DEFAULTS.record.storeInFlight),
      storeErrors: pickEnum(rec.storeErrors, 'record.storeErrors', STORE_ERRORS, DEFAULTS.record.storeErrors),
    },
    missingKey: pickEnum(raw.missingKey, 'missingKey', MISSING_KEY, DEFAULTS.missingKey),
    replay: pickEnum(raw.replay, 'replay', REPLAYS, DEFAULTS.replay),
  };
}

// 哪些 dial 被声明为 opaque —— 顺序固定（key → fingerprint → record → missingKey → replay），
// 供 IDP150 与结构证明的义务使用。
export function opaqueDials(policy) {
  const out = [];
  if (policy.key.normalize === 'opaque') out.push('key.normalize');
  if (policy.key.scopeTenant === 'opaque') out.push('key.scopeTenant');
  if (policy.key.scopeRoute === 'opaque') out.push('key.scopeRoute');
  if (policy.fingerprint.mode === 'opaque') out.push('fingerprint.mode');
  if (policy.fingerprint.coversRoute === 'opaque') out.push('fingerprint.coversRoute');
  if (policy.fingerprint.onUncomputable === 'opaque') out.push('fingerprint.onUncomputable');
  if (policy.fingerprint.mismatchStatus === 'opaque') out.push('fingerprint.mismatchStatus');
  if (policy.record.storeInFlight === 'opaque') out.push('record.storeInFlight');
  if (policy.record.storeErrors === 'opaque') out.push('record.storeErrors');
  if (policy.missingKey === 'opaque') out.push('missingKey');
  if (policy.replay === 'opaque') out.push('replay');
  return out;
}
