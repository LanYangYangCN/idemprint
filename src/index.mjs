// 公开 API 入口。零运行时依赖。
export { VERSION } from './version.mjs';
export { UsageError, PolicyError } from './errors.mjs';
export { VERDICTS, EXIT_CODES, VERDICT_LABELS, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses } from './verdict.mjs';
export {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from './rules.mjs';
export { canonicalJson, sha256Hex, isJsonContentType, computeFingerprint } from './canon.mjs';
export {
  validatePolicy, opaqueDials, SCHEMA, DEFAULTS, KEY_NORMALIZES, SCOPES, FP_MODES, COVERS_ROUTE,
  ON_UNCOMPUTABLE, MISMATCH_STATUSES, STORE_IN_FLIGHT, STORE_ERRORS, MISSING_KEY, REPLAYS,
} from './policy.mjs';
export { simulate, recordKeyOf, normalizeKey, fingerprintPolicyOf } from './engine.mjs';
export { provePolicy } from './proof.mjs';
export { collectWitnesses, KIND_OF_CODE, ALL_DIALS, resetDial, isDeviant, isolateDial, publicRequest, publicResult } from './witness.mjs';
export { auditPolicy, crossCheck } from './audit.mjs';
export { render, renderText, renderJson, renderMarkdown, VERDICT_MARK, severityTag, outcomeLabel } from './report.mjs';
export { run, parseArgs, loadPolicy, renderRules, renderExplain, USAGE } from './cli.mjs';
