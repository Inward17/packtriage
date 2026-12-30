import { bySeverity } from './rank.js';
import { request } from './repo.js';

const marker = (group) => `packtriage:${group.id}`;
// A zero-width space after @ stops GitHub from notifying people named in advisory text.
const safe = (text) => String(text).replace(/@(?=[A-Za-z0-9])/g, '@\u200b').replace(/[<>]/g, '').replace(/[\[\]|`]/g, '\\$&');
const code = (text) => `\`${String(text).replace(/`/g, '')}\``;

export function draftIssue(group) {
  const count = group.findings.length;
  const advisories = group.findings.flatMap((f) => f.advisories).sort(bySeverity);
  const [worst] = advisories;
  const lines = [
    `Upgrading ${code(group.title)} deals with ${count} vulnerable package${count > 1 ? 's' : ''}.`,
    '', '**The main problem**', '', `${safe(worst.summary)}.${worst.meaning ? ` ${worst.meaning}` : ''}`,
    '', '**Why it matters here**', '', ...group.findings[0].reasons.map((r) => `- ${r}`),
    '', '**What to do**', '',
    ...group.findings.map((f) => `- ${code(`${f.name}@${f.version}`)}: ${code(f.fix)}`),
    '', '**Worst advisories**', '',
    ...advisories.slice(0, 8)
      .map((a) => `- [${a.ids[0]}](${a.url}) (${a.severity}${a.score == null ? '' : `, ${a.score} out of 100`}): ${safe(a.summary)}`),
    '', 'Scan again after upgrading to confirm nothing is left.',
    '', `<!-- ${marker(group)} -->`,
  ];
  return { title: `Upgrade ${group.title} to fix known vulnerabilities`, body: lines.join('\n') };
}

/** Prefilled GitHub page. The user reviews and submits it, so we never need write access. */
export const issueUrl = (repo, { title, body }) =>
  `https://github.com/${repo}/issues/new?${new URLSearchParams({ title, body })}`;

/** Look for an open issue we drafted before: through Produck first, then GitHub directly. */
export async function findExisting(repo, group, router) {
  const [owner, name] = repo.split('/');
  const slim = '(body) => body.map((i) => ({ url: i.html_url, body: i.body ?? "" }))';
  const [reply] = await router.callMany('issues', [{ path_params: { owner, repo: name }, query: { state: 'open', per_page: 100 } }], slim);
  let issues = reply.data;
  let source = 'produck';
  if (!reply.ok) {
    source = 'github';
    try {
      const response = await request(`https://api.github.com/repos/${repo}/issues?state=open&per_page=100`);
      issues = (await response.json()).map((i) => ({ url: i.html_url, body: i.body ?? '' }));
    } catch {
      return { checked: false, existing: null, source: null };
    }
  }
  const match = issues.find((i) => i.body.includes(`<!-- ${marker(group)} -->`));
  return { checked: true, existing: match?.url ?? null, source };
}
