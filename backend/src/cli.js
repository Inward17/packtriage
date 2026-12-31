import { statSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { usesText } from './breaking.js';
import { compareScans } from './compare.js';
import { commandsFor, EXPORTS } from './export.js';
import { connect, Router } from './produck.js';
import { checkBranch, parseRepo } from './repo.js';
import { scan } from './scan.js';

const USAGE = `Usage: node backend/src/cli.js owner/name [options]

  --fixed <where>     prove a fix: scan the repo, then a branch or a local folder, and compare
  --format <type>     print a report instead: md, csv or json
  --json              same as --format json
  --fail-on-fix-now   exit with code 2 when something needs fixing now
  --verbose           show every Produck call
  --help              show this text`;
const TIERS = { 'fix-now': 'Fix now', schedule: 'Schedule', watch: 'Watch' };

function print(result) {
  const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  if (result.proof) console.log(`\n${result.proof.text}`);
  console.log(`\n${result.repo}: ${result.vulnerable} vulnerable of ${count(result.packages, 'package')}, ${count(result.groups.length, 'upgrade')} to consider`);
  for (const note of result.notes) console.log(`Note: ${note}`);
  for (const [tier, name] of Object.entries(TIERS)) {
    const groups = result.groups.filter((g) => g.tier === tier);
    if (groups.length) console.log(`\n${name} (${groups.length})`);
    for (const g of groups) {
      console.log(`  ${g.title}  (${g.severity}${g.score === null ? '' : `, ${g.score}/100`})`);
      for (const f of g.findings) {
        console.log(`      ${f.name}@${f.version}: ${f.fix}`);
        if (!f.breaking) continue;
        console.log(`        Will it break? ${f.breaking.summary}${f.breaking.source ? `: ${f.breaking.source}` : ''}`);
        for (const c of f.breaking.changes) console.log(`          ${c.version}: ${c.text}\n            ${usesText(c)}`);
      }
      for (const l of g.evidence?.links ?? []) console.log(`      possible exploit write-up, not checked (${g.evidence.cve}): ${l.url}`);
    }
  }
  const commands = commandsFor(result.groups.filter((g) => g.tier === 'fix-now'));
  if (commands.length) console.log(`\nRun these now, then scan again:\n${commands.map((c) => `  ${c}`).join('\n')}`);
}

let tools;
try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { fixed: { type: 'string' }, format: { type: 'string' }, json: { type: 'boolean' }, 'fail-on-fix-now': { type: 'boolean' }, verbose: { type: 'boolean' }, help: { type: 'boolean' } },
  });
  const format = values.format ?? (values.json ? 'json' : null);
  if (format && !Object.hasOwn(EXPORTS, format)) throw new Error('Choose md, csv or json for --format');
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
    const progress = (m) => console.error(m);
    let result;
    if (values.fixed) {
      // A folder wins over a branch with the same name.
      const after = statSync(values.fixed, { throwIfNoEntry: false })?.isDirectory() ? { ...target, ref: undefined, folder: values.fixed } : { ...target, ref: checkBranch(values.fixed) };
      const before = await scan(target, { router, progress, quick: true });
      result = await scan(after, { router, progress, quick: true });
      result.proof = compareScans(before, result);
    } else result = await scan(target, { router, progress });
    if (format) process.stdout.write(EXPORTS[format].write(result));
    else print(result);
    if (values['fail-on-fix-now'] && result.groups.some((g) => g.tier === 'fix-now')) process.exitCode = 2;
  }
} catch (error) {
  console.error(`\n${error.message}${error.code?.startsWith?.('ERR_PARSE_ARGS') ? `\n\n${USAGE}` : ''}`);
  process.exitCode = 1;
} finally {
  await tools?.close();
}
