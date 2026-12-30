import { connect, Router } from './produck.js';
import { parseRepo } from './repo.js';
import { scan } from './scan.js';

let tools;
try {
  tools = await connect();
  const router = new Router(tools, {
    simulateDown: process.env.PACKTRIAGE_SIMULATE_DOWN?.split(',') ?? [],
    log: (e) => console.error(`  [${e.tool}] ${e.provider} ${e.route} calls=${e.calls ?? 1} failed=${e.failed ?? 0} status=${e.status} ${e.ms}ms try=${e.attempt ?? 1} ${e.message ?? ''}`),
  });
  const result = await scan(parseRepo(process.argv[2] ?? ''), { router, progress: (m) => console.error(m) });
  console.log(`\n${result.repo}: ${result.vulnerable} vulnerable of ${result.packages} packages, ${result.groups.length} upgrades to consider\n`);
  for (const g of result.groups) {
    console.log(`${g.tier.toUpperCase().padEnd(9)} ${g.title}  (${g.severity}${g.score === null ? '' : `, ${g.score}/100`})`);
    for (const f of g.findings) console.log(`            ${f.name}@${f.version}: ${f.fix}`);
    for (const l of g.evidence?.links ?? []) console.log(`            write-up (${g.evidence.cve}): ${l.url}`);
  }
  for (const note of result.notes) console.log(`\nNote: ${note}`);
} catch (error) {
  console.error(`\n${error.message}`);
  process.exitCode = 1;
} finally {
  await tools?.close();
}
