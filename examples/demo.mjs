// 演示：一条命令看完 idemprint 能回答的八个问题。node examples/demo.mjs
//   1. sound.json                 —— 默认口径：canonical 指纹 + 租户/路由隔离 + 24h 保留 → sound
//   2. casefold-key.json          —— 键大小写折叠只有提示（IDP112），不改变结论 → sound
//   3. warnings-stack.json        —— 三条合规提示叠加，结论仍是 sound
//   4. fingerprint-none.json      —— 不计算指纹：同键不同请求体被当成重试 → violation（IDP101）
//   5. cross-route-replay.json    —— 记录键与指纹都不含路由：跨路由重放 → violation（IDP102）
//   6. raw-fingerprint.json       —— raw 指纹：同一份 JSON 键序不同就判冲突 → violation（IDP104）
//   7. multi-bug.json             —— 三处叠加：IDP101 / IDP111 / IDP121 → violation
//   8. opaque-fingerprint.json    —— 指纹模式声明为 opaque → unproven，不冒充 sound
//
// 每个场景都断言「结论 + 退出码」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SCENARIOS = [
  { file: 'sound.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '默认口径：canonical 指纹 + 租户/路由隔离 + 24h 保留' },
  { file: 'casefold-key.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '键大小写折叠只有提示（IDP112），不改变结论' },
  { file: 'warnings-stack.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '三条合规提示叠加（IDP112 / IDP131 / IDP132），结论仍是 sound' },
  { file: 'fingerprint-none.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: '不计算指纹：同键不同请求体被当成重试（IDP101）' },
  { file: 'cross-route-replay.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: '记录键与指纹都不含路由：同键跨路由重放（IDP102）' },
  { file: 'raw-fingerprint.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: 'raw 指纹：同一份 JSON 键序不同就判冲突（IDP104）' },
  { file: 'multi-bug.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: '三处叠加：IDP101 / IDP111 / IDP121' },
  { file: 'opaque-fingerprint.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, note: '指纹模式声明为 opaque：不知道就是不知道' },
];

const out = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const ok = result.verdict === sc.verdict && code === sc.exit;
  if (!ok) failures += 1;
  rows.push({ file: sc.file, verdict: result.verdict, exit: code, expectVerdict: sc.verdict, expectExit: sc.exit, ok, note: sc.note });
  out.push(render(result, 'text'));
}

const lines = [];
lines.push('idemprint 演示：八个策略，三种结论（全部离线，零网络）');
lines.push('');
lines.push(out.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit}）`;
  lines.push(`  ${mark} ${r.file.padEnd(26)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
