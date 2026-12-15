// L4：报告渲染 —— 把审计结果变成屏幕文本 / JSON / Markdown。
// 与生产者（audit.mjs）之间靠**字段名契约**连接，测试里有渲染级断言（铁律 25/84）。
//
// 三态折叠（铁律 107/108）：
//   · 结论行永远第一屏可见；
//   · findings 按严重度分组，warning 明确标注「不改变结论」；
//   · 每条见证都打印可复现的请求轨迹（复现命令就是重放这条轨迹）。

import { RULES_BY_CODE, LAYER_LABELS } from './rules.mjs';
import { VERDICTS, EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';

const VERDICT_MARK = { sound: '✔', violation: '✘', unproven: '？' };

function severityTag(sev) {
  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;
}

export function outcomeLabel(r) {
  switch (r.outcome) {
    case 'executed': return '已执行';
    case 'executed-unkeyed': return '缺键直接执行';
    case 'missing-key': return '缺键拒绝（未执行）';
    case 'replayed': return `重放自 ${r.replayedFrom}（未执行）`;
    case 'in-flight-rejected': return '处理中拒绝 409（未执行）';
    case 'duplicate-reexecuted': return `识别为重复（匹配 ${r.matchedFrom}）但仍执行`;
    case 'uncomputable-rejected': return '指纹不可算拒绝（未执行）';
    case 'mismatch-rejected': return '冲突拒绝（未执行）';
    default: return r.outcome;
  }
}

function traceLine(req, res) {
  const key = req.key === null ? '（缺）' : req.key;
  const ct = req.contentType && req.contentType !== 'application/json' ? ` 类型=${req.contentType}` : '';
  const fail = req.failStatus !== undefined && req.failStatus !== null ? ` 处理器失败=${req.failStatus}` : '';
  return `      ${req.id}  租户=${req.tenant} ${req.method} ${req.route} 键=${key}${ct} 请求体=${req.body} @${req.at}s${fail} → ${res.status} ${outcomeLabel(res)}`;
}

function renderFinding(f, verbose) {
  const out = [];
  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${LAYER_LABELS[f.layer]?.split(' ')[0] ?? `${f.layer}层`}）`);
  out.push(`      ${f.message}`);
  const w = f.witness;
  if (w) {
    if (w.trace && w.results) {
      out.push('      轨迹：');
      for (let i = 0; i < w.trace.length; i += 1) out.push(traceLine(w.trace[i], w.results[i]));
    }
    out.push(`      归因：${w.necessity === 'masked'
      ? '原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现'
      : '只把该 dial 改回默认值，该见证消失（受控）'}`);
    if (verbose) {
      out.push(`      见证类型：${w.kind}`);
      out.push(`      根因 dial：${w.rootDial ?? '（补充证据）'}`);
    }
  }
  return out;
}

export function renderText(result, options = {}) {
  const { verbose = false } = options;
  const L = [];
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const exit = exitCodeForVerdict(result.verdict);

  L.push(`策略：${result.policy}`);
  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');

  if (result.findings.length === 0) {
    L.push('未发现任何会改变结论的发现。');
    L.push('结构证明的每条义务都成立，见证搜索也未能复现任何违规轨迹。');
  } else {
    const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');
    const hints = result.findings.filter((f) => f.severity === 'warning');
    const unproven = result.findings.filter((f) => f.severity === 'unproven');
    if (deciding.length > 0) {
      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);
      for (const f of deciding) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (hints.length > 0) {
      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);
      for (const f of hints) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (unproven.length > 0) {
      L.push(`── 模型外行为与弃权（${unproven.length}）${'─'.repeat(28)}`);
      for (const f of unproven) L.push(...renderFinding(f, verbose));
      L.push('');
    }
  }

  if (result.opaqueDials.length > 0) {
    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);
    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
    L.push('');
  }

  L.push(`退出码：${exit}`);
  return L.join('\n');
}

export function renderJson(result) {
  return JSON.stringify({
    schema: 'idemprint.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings.map((f) => ({
      code: f.code, layer: f.layer, severity: f.severity, title: f.title,
      subject: f.subject, message: f.message,
      ...(f.witness ? { witness: f.witness } : {}),
    })),
  }, null, 2);
}

export function renderMarkdown(result) {
  const L = [];
  L.push(`# 幂等键 + 请求指纹策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 主张 | 状态 | 说明 |');
  L.push('|---|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.claim} | ${o.status} | ${o.detail} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('无。');
  } else {
    L.push('| 规则 | 严重度 | 层级 | 标题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);
    }
  }
  L.push('');
  if (result.witnesses.length > 0) {
    L.push('## 可复现轨迹');
    L.push('');
    for (const w of result.witnesses) {
      L.push(`- \`${w.code}\` — ${w.message}`);
    }
    L.push('');
  }
  return L.join('\n');
}

export function render(result, format, options = {}) {
  if (format === 'json') return renderJson(result);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}

export { VERDICT_MARK, severityTag, VERDICTS, EXIT_CODES };
