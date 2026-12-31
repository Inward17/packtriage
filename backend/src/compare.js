import { code, safe } from './issue.js';
import { CallError } from './retry.js';

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const RANK = ['fix-now', 'schedule', 'watch'];
const keyOf = (f) => `${f.ecosystem}:${f.name}`;
const findingsOf = (result) => result.groups.flatMap((g) => g.findings);

/** Vulnerable packages by name, because one name can be installed at several versions. */
function byPackage(result) {
  const packages = new Map();
  for (const f of findingsOf(result)) {
    const item = packages.get(keyOf(f)) ?? { name: f.name, ecosystem: f.ecosystem, tier: f.tier, threats: [] };
    if (RANK.indexOf(f.tier) < RANK.indexOf(item.tier)) item.tier = f.tier;
    for (const { ids } of f.advisories) if (!item.threats.some((t) => t.some((id) => ids.includes(id)))) item.threats.push(ids);
    packages.set(keyOf(f), item);
  }
  return packages;
}

const versionsIn = (result, { ecosystem, name }) => (result.installed[ecosystem] ?? [])
  .filter((entry) => entry.slice(0, entry.lastIndexOf('@')) === name).map((entry) => entry.slice(entry.lastIndexOf('@') + 1));

const side = (r) => ({ scannedAt: r.scannedAt, source: r.folder ? `local copy ${r.folder}` : r.ref ? `branch ${r.ref}` : 'default branch', commit: r.commit, vulnerable: r.vulnerable, threats: r.advisories, unchecked: r.unchecked + r.skipped });

/** What changed between two scans of one repo. A package counts as fixed only if the second scan really checked it. */
export function compareScans(before, after) {
  if (before.repo.toLowerCase() !== after.repo.toLowerCase()) throw new CallError('These two scans are of different repos', { status: 400 });
  const old = byPackage(before);
  const now = byPackage(after);
  const [fixed, left, unknown, added] = [[], [], [], []];
  for (const [key, item] of old) {
    const current = now.get(key)?.threats ?? [];
    const remaining = item.threats.filter((ids) => current.some((c) => c.some((id) => ids.includes(id)))).length;
    const row = { name: item.name, tier: item.tier, from: versionsIn(before, item), to: versionsIn(after, item), threats: item.threats.length, remaining };
    if (remaining) left.push({ ...row, urgent: item.tier === 'fix-now' || now.get(key).tier === 'fix-now' });
    else if (!after.installed[item.ecosystem] || after.gaps.includes(key)) unknown.push(row);
    else fixed.push(row);
  }
  for (const [key, item] of now) {
    const known = old.get(key)?.threats ?? [];
    const threats = item.threats.filter((ids) => !known.some((k) => k.some((id) => ids.includes(id)))).length;
    if (threats) added.push({ name: item.name, tier: item.tier, from: versionsIn(before, item), to: versionsIn(after, item), threats });
  }

  const urgent = new Set([...left.filter((p) => p.urgent), ...added.filter((p) => p.tier === 'fix-now')].map((p) => p.name)).size;
  const cleared = fixed.filter((p) => p.tier === 'fix-now').length;
  const progress = fixed.length || left.some((p) => p.remaining < p.threats);
  const status = urgent ? (progress ? 'open' : 'unchanged') : unknown.length ? 'unsure' : progress ? 'confirmed' : 'unchanged';
  const title = {
    confirmed: cleared ? `Fix confirmed: ${cleared === 1 ? 'the urgent package is' : `all ${cleared} urgent packages are`} clear` : `Fix confirmed for ${plural(fixed.length, 'package')}`,
    open: `Not finished: ${plural(urgent, 'package')} still ${urgent === 1 ? 'needs' : 'need'} fixing now`,
    unsure: `Could not confirm ${plural(unknown.length, 'package')}`,
    unchanged: 'Nothing is fixed yet',
  }[status];
  const proof = {
    repo: before.repo, status, title, summary: `Vulnerable packages went from ${before.vulnerable} to ${after.vulnerable}, and known threats from ${before.advisories} to ${after.advisories}`,
    before: side(before), after: side(after), fixed, left, unknown, added,
  };
  return { ...proof, text: proofText(proof) };
}

/** "1.0.0 to 2.0.0", or what happened to a package that is gone. */
export const moveText = ({ from, to }) => (!to.length ? `${from.join(', ')}, now removed` : !from.length ? `${to.join(', ')}, new` : from.join() === to.join() ? `still ${to.join(', ')}` : `${from.join(', ')} to ${to.join(', ')}`);

/** The proof as Markdown, for a pull request or a report. */
function proofText({ repo, title, summary, before, after, fixed, left, unknown, added }) {
  const at = (s) => `${safe(s.source)}${s.commit ? `, commit ${code(s.commit.slice(0, 12))}` : ''}, ${s.scannedAt.slice(0, 16).replace('T', ' ')} UTC`;
  const list = (name, rows, note = () => '') => (rows.length ? ['', `**${name}**`, '', ...rows.map((p) => `- ${code(p.name)} ${safe(moveText(p))}${note(p)}`)] : []);
  return [
    `### ${title}`, '', `${summary}.`, '',
    '| | Before | After |', '| --- | --- | --- |',
    `| Vulnerable packages | ${before.vulnerable} | ${after.vulnerable} |`, `| Known threats | ${before.threats} | ${after.threats} |`, `| Not checked | ${before.unchecked} | ${after.unchecked} |`,
    ...list('Fixed', fixed, (p) => ` (${plural(p.threats, 'threat')} gone)`),
    ...list('Still vulnerable', left, (p) => ` (${p.remaining} of ${plural(p.threats, 'threat')} left${p.urgent ? ', fix now' : ''})`),
    ...list('Could not confirm', unknown),
    ...list('Not in the first scan', added, (p) => ` (${plural(p.threats, 'threat')}${p.tier === 'fix-now' ? ', fix now' : ''})`),
    '', `Before: ${at(before)}. After: ${at(after)}. Scanned by PackTriage for ${safe(repo)}. This checks for known vulnerabilities, not that the app still works.`,
  ].join('\n');
}
