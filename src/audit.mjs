// L3：审计编排 —— 把「结构证明」与「见证搜索」两层独立证据合成一份发现清单。
//
// ── 两层证据为什么必须独立 ────────────────────────────────────
//   结构证明（proof.mjs）只看 dial 之间的结构性关系，不生成任何请求；
//   见证搜索（witness.mjs）构造具体请求轨迹、真的跑求值器（engine.mjs）。
//   两者同向 → 结论可信；两者矛盾 → IDP151 弃权（unproven），绝不冒充 sound。
//   这是本项目相对「一个布尔开关 / 固定场景表」式工具的核心差异：
//   证据无效与行为有问题分开报告。

import { provePolicy } from './proof.mjs';
import { collectWitnesses } from './witness.mjs';
import { finding, BREACH_CODES, RULE_ORDER, RULES_BY_CODE } from './rules.mjs';
import { verdictFromFindings, VERDICTS } from './verdict.mjs';
import { opaqueDials } from './policy.mjs';

// 结构证明里每条 unsound / warning 义务 → **可接受的**规则码集合（见证层的专用探针一一对应）。
// 一个义务可能由多条规则码说明时用集合；审计优先采用见证层实际发射的那一个（更具体）。
const OBLIGATION_CODES = {
  'B-BODY': ['IDP101'],
  'B-ROUTE': ['IDP102'],
  'B-BYPASS': ['IDP103'],
  'B-CANON': ['IDP104'],
  'I-TENANT': ['IDP111'],
  'I-NORMALIZE': ['IDP112'],
  'R-TTL': ['IDP121'],
  'R-CONCURRENT': ['IDP122'],
  'R-REPLAY': ['IDP123'],
  'R-MISSING': ['IDP124'],
  'C-MISMATCH-STATUS': ['IDP131'],
  'C-ERROR-CACHE': ['IDP132'],
};

export function auditPolicy(policy) {
  const proof = provePolicy(policy);
  const witnesses = collectWitnesses(policy);
  // 一个规则码只出一条发现。合成顺序（后写的覆盖先写的，但有明确的优先级）：
  //   1. 结构证明的 unsound / warning 义务 → 规则码（基线，只有结构性说明）；
  //   2. 见证 → 同码发现覆盖为带可复现轨迹的那一条（更具体，优先）；
  //   3. 交叉核对矛盾 → IDP151（新码，不与前两步冲突）；
  //   4. opaque dial → IDP150（新码；没有见证能覆盖它）。
  const byCode = new Map();

  // ── 1. 结构证明的未决义务 → 发现（基线）────────────────────────
  const witnessCodesNow = new Set(witnesses.map((w) => w.code));
  for (const o of proof.obligations) {
    if (o.status === 'unsound' || o.status === 'warning') {
      const allowed = OBLIGATION_CODES[o.id] ?? ['IDP151'];
      const code = allowed.find((c) => witnessCodesNow.has(c)) ?? allowed[0];
      if (!byCode.has(code)) byCode.set(code, finding(code, o.id, o.detail));
    }
  }

  // ── 2. 见证 → 发现（覆盖同码的结构性说明：带可复现轨迹）──────────
  for (const w of witnesses) {
    byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness));
  }

  // ── 3. 交叉核对：两层证据必须同向（IDP151）────────────────────
  const contradiction = crossCheck(proof, witnesses, [...byCode.values()]);
  if (contradiction) byCode.set('IDP151', finding('IDP151', 'crosscheck', contradiction));

  // ── 4. opaque dial 单独登记（IDP150）──────────────────────────
  const opaque = opaqueDials(policy);
  if (opaque.length > 0) {
    byCode.set('IDP150', finding('IDP150', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));
  }

  const findings = [...byCode.values()];
  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));

  return {
    policy: policy.name,
    proof: { status: proof.status, obligations: proof.obligations },
    witnesses,
    findings,
    opaqueDials: opaque,
    verdict: verdictFromFindings(findings),
  };
}

// 两层证据的矛盾检测。返回矛盾说明字符串，或 null。
export function crossCheck(proof, witnesses, findings) {
  const codes = new Set(findings.map((f) => f.code));
  const witnessCodes = new Set(witnesses.map((w) => w.code));

  // ① 结构证明说 unsound / warning，但对应 dial 一条见证都造不出来 → 证明过宽（或探针缺失）。
  for (const [obligation, allowed] of Object.entries(OBLIGATION_CODES)) {
    const o = proof.obligations.find((x) => x.id === obligation);
    if (!o) continue;
    if ((o.status === 'unsound' || o.status === 'warning') && !allowed.some((c) => witnessCodes.has(c))) {
      return `结构证明判定 ${obligation} ${o.status === 'warning' ? '存在提示级偏离' : '不成立'}（应发 ${allowed.join(' / ')} 之一），但见证搜索未能复现任何构造：两层证据矛盾`;
    }
  }

  // ② 每条「有证据形态要求」的规则码，必须存在一条该形态的见证。
  for (const code of codes) {
    const rule = RULES_BY_CODE.get(code);
    if (!rule?.witnessKind) continue;
    const ws = witnesses.filter((w) => w.code === code);
    if (ws.length === 0) {
      return `${code} 被判为缺陷（${rule.title}），但见证搜索未构造出任何复现`;
    }
    if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {
      const got = [...new Set(ws.map((w) => w.witness?.kind))].join('、');
      return `${code}（${rule.title}）要求 ${rule.witnessKind} 形态的见证，实际只有 ${got}：两层证据形态不一致`;
    }
  }

  // ③ 见证搜索复现了 breach 级违规，但结构证明说 sound → 证明漏了。
  const breachCodes = new Set(witnesses.filter((w) => BREACH_CODES.has(w.code)).map((w) => w.code));
  if (breachCodes.size > 0 && proof.status === 'sound') {
    return `见证搜索复现了违规（${[...breachCodes].join('、')}），但结构证明判定 sound：两层证据矛盾`;
  }

  return null;
}

export { VERDICTS };
