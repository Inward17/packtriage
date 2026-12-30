import { parseArgs } from 'node:util';
import { connect, Router } from './produck.js';
import { parseRepo } from './repo.js';
import { scan } from './scan.js';

const USAGE = `Usage: node backend/src/cli.js owner/name [options]

  --json              print the full result as JSON
  --fail-on-fix-now   exit with code 2 when something needs fixing now
  --verbose           show every Produck call
  --help              show this text`;
const TIERS = { 'fix-now': 'Fix now', schedule: 'Schedule', watch: 'Watch' };

function print(result) {
  const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  console.log(`\n${result.repo}: ${result.vulnerable} vulnerable of ${count(result.packages, 'package')}, ${count(result.groups.length, 'upgrade')} to consider`);
  for (const note of result.notes) console.log(`Note: ${note}`);
  for (const [tier, name] of Object.entries(TIERS)) {
    const groups = result.groups.filter((g) => g.tier === tier);
    if (groups.length) console.log(`\n${name} (${groups.length})`);
    for (const g of groups) {
      console.log(`  ${g.title}  (${g.severity}${g.score === null ? '' : `, ${g.score}/100`})`);
      for (const f of g.findings) console.log(`      ${f.name}@${f.version}: ${f.fix}`);
      for (const l of g.evidence?.links ?? []) console.log(`      possible exploit write-up, not checked (${g.evidence.cve}): ${l.url}`);
    }
  }
  const commands = result.groups.filter((g) => g.tier === 'fix-now').flatMap((g) => [...g.findings].sort((a, b) => b.direct - a.direct))
    .map((f) => f.fix.split('  (')[0]).filter((fix) => /^(?:npm|pnpm|yarn|uv|poetry|pipenv) /.test(fix));
  if (commands.length) console.log(`\nRun these now, then scan again:\n${[...new Set(commands)].map((c) => `  ${c}`).join('\n')}`);
}

let tools;
try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { json: { type: 'boolean' }, 'fail-on-fix-now': { type: 'boolean' }, verbose: { type: 'boolean' }, help: { type: 'boolean' } },
  });
  if (values.help || !positionals.length) {
    console.log(USAGE);
    process.exitCode = values.help ? 0 : 1;
  } else {
    const target = parseRepo(positionals[0]);
    tools = await connect();
    const router = new Router(tools, {
      simulateDown: process.env.PACKTRIAGE_SIMULATE_DOWN?.split(',') ?? [],
      log: (e) => values.verbose && console.error(`  [${e.tool}] ${e.provider} ${e.route} calls=${e.calls ?? 1} failed=${e.failed ?? 0} status=${e.status} ${e.ms}ms try=${e.attempt ?? 1} ${e.message ?? ''}`),
    });
    // Progress goes to stderr, so the result can be piped.
    const result = await scan(target, { router, progress: (m) => console.error(m) });
    if (values.json) console.log(JSON.stringify(result, null, 2));
    else print(result);
    if (values['fail-on-fix-now'] && result.groups.some((g) => g.tier === 'fix-now')) process.exitCode = 2;
  }
} catch (error) {
  console.error(`\n${error.message}${error.code?.startsWith?.('ERR_PARSE_ARGS') ? `\n\n${USAGE}` : ''}`);
  process.exitCode = 1;
} finally {
  await tools?.close();
}
