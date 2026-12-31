import { usesText } from './breaking.js';
import { bySeverity } from './rank.js';
import { code, safe } from './issue.js';

const TIERS = { 'fix-now': 'Fix now', schedule: 'Schedule', watch: 'Watch' };
const COMMAND = /^(?:npm|pnpm|yarn|uv|poetry|pipenv) /;

/** The commands to run for some groups, direct packages first, each one once. */
export const commandsFor = (groups) => [...new Set(groups.flatMap((g) => [...g.findings].sort((a, b) => b.direct - a.direct))
  .map((f) => f.fix.split('  (')[0]).filter((fix) => COMMAND.test(fix)))];

// Names and commands stay exactly as typed, so they can be copied.
const exact = (text) => code(text).replace(/\|/g, '\\|');

function toMarkdown(r) {
  const commands = commandsFor(r.groups.filter((g) => g.tier === 'fix-now'));
  const lines = [
    `# PackTriage report: ${safe(r.repo)}`, '',
    `Scanned ${r.scannedAt} from ${r.lockfiles.map(safe).join(', ')}.`, '',
    `- Packages: ${r.packages}`, `- Vulnerable: ${r.vulnerable}`, `- Not checked: ${r.unchecked}`,
    ...(r.proof ? ['', '## Before and after', '', r.proof.text] : []),
    ...(r.notes.length ? ['', '## Limits of this scan', '', ...r.notes.map((n) => `- ${safe(n)}`)] : []),
    ...(commands.length ? ['', '## Run these now', '', '```', ...commands, '```'] : []),
  ];
  for (const [tier, name] of Object.entries(TIERS)) {
    const groups = r.groups.filter((g) => g.tier === tier);
    if (groups.length) lines.push('', `## ${name} (${groups.length})`);
    for (const g of groups) {
      lines.push('', `### ${exact(g.title)} (${g.severity}${g.score === null ? '' : `, ${g.score} out of 100`})`, '',
        `${g.findings[0].reasons.map(safe).join('. ')}.`, '',
        '| Package | How to fix |', '| --- | --- |', ...g.findings.map((f) => `| ${exact(`${f.name}@${f.version}`)} | ${exact(f.fix)} |`), '',
        ...g.findings.filter((f) => f.breaking).flatMap((f) => [
          `**Will upgrading ${code(f.name)} break this code?** ${safe(f.breaking.summary)}.${f.breaking.source ? ` [Changelog](${f.breaking.source})` : ''}`, '',
          ...(f.breaking.changes.length ? [...f.breaking.changes.map((c) => `- ${c.version}: ${safe(c.text)} Used here: ${exact(usesText(c))}`), ''] : [])]),
        '| Score | Threat | Package |', '| --- | --- | --- |',
        ...g.findings.flatMap((f) => f.advisories.map((a) => ({ ...a, on: `${f.name}@${f.version}` }))).sort(bySeverity)
          .map((a) => `| ${a.score ?? a.severity} | [${a.ids[0]}](${a.url}): ${safe(a.summary)} | ${exact(a.on)} |`));
      if (g.evidence?.links.length) lines.push('', `Possible exploit write-ups for ${g.evidence.cve}, found by web search and not checked:`, '', ...g.evidence.links.map((l) => `- [${safe(l.title)}](${new URL(l.url).href.replace(/[()]/g, (c) => (c === '(' ? '%28' : '%29'))})`));
    }
  }
  return `${lines.join('\n')}\n`;
}

// A cell that starts like a formula would run in Excel or Sheets, so it gets a leading quote.
const cell = (value) => {
  const text = String(value ?? '');
  return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
};

function toCsv(r) {
  const rows = r.groups.flatMap((g) => g.findings.flatMap((f) => f.advisories.map((a) => [
    TIERS[g.tier], g.title, f.name, f.version, a.score, a.severity, a.ids.join(' '), a.summary, a.epss, a.fixedIn, f.fix, f.breaking && [f.breaking.summary, ...f.breaking.changes.map((c) => `${c.version}: ${c.text} (${usesText(c)})`)].join('. '), a.url])));
  const head = ['Group', 'Upgrade', 'Package', 'Installed', 'Score', 'Severity', 'IDs', 'Threat', 'Exploit likelihood', 'Fixed in', 'How to fix', 'Will it break', 'Link'];
  // The mark at the start makes Excel read the file as UTF-8.
  return `\uFEFF${[head, ...rows].map((row) => row.map(cell).join(',')).join('\r\n')}\r\n`;
}

export const EXPORTS = {
  md: { type: 'text/markdown; charset=utf-8', write: toMarkdown },
  csv: { type: 'text/csv; charset=utf-8', write: toCsv },
  json: { type: 'application/json', write: (r) => `${JSON.stringify(r, null, 2)}\n` },
};
