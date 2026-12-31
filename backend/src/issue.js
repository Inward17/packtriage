import { usesText } from './breaking.js';
import { bySeverity } from './rank.js';
import { request } from './repo.js';

const marker = (group) => `packtriage:${group.id}`;
// A zero-width space after @ stops GitHub from notifying people named in advisory text.
export const safe = (text) => String(text).replace(/@(?=[A-Za-z0-9])/g, '@\u200b').replace(/[<>]/g, '').replace(/[\[\]|`]/g, '\\$&');
export const code = (text) => `\`${String(text).replace(/`/g, '')}\``;

// GitHub refuses very long links, so big groups list fewer packages and advisories.
const MAX_BODY = 6500;

export function draftIssue(group) {
  for (const limit of [20, 10, 5, 2]) {
    const draft = writeIssue(group, limit);
    if (limit === 2 || encodeURIComponent(draft.body).length <= MAX_BODY) return draft;
  }
}

function writeIssue(group, limit) {
  const count = group.findings.length;
  const advisories = group.findings.flatMap((f) => f.advisories).sort(bySeverity);
  const [worst] = advisories;
  const changes = group.findings.flatMap((f) => f.breaking?.changes ?? []).slice(0, limit);
  const lines = [
    `Upgrading ${code(group.title)} deals with ${count} vulnerable package${count > 1 ? 's' : ''}.`,
    '', '**The main problem**', '', `${safe(worst.summary)}.${worst.meaning ? ` ${worst.meaning}` : ''}`,
    '', '**Why it matters here**', '', ...group.findings[0].reasons.map((r) => `- ${r}`),
    '', '**What to do**', '',
    ...group.findings.slice(0, limit).map((f) => `- ${code(`${f.name}@${f.version}`)}: ${code(f.fix)}`),
    ...(count > limit ? [`- and ${count - limit} more. Scan the repo with PackTriage to see them all`] : []),
    ...(changes.length ? ['', '**Check this code when you upgrade**', '', ...changes.map((c) => `- ${code(usesText(c))}: ${safe(c.text)} (changed in ${c.version})`)] : []),
    '', '**Worst advisories**', '',
    ...advisories.slice(0, Math.min(8, limit))
      .map((a) => `- [${a.ids[0]}](${a.url}) (${a.severity}${a.score == null ? '' : `, ${a.score} out of 100`}): ${safe(a.summary)}`),
    '', 'Scan again after upgrading to confirm nothing is left.',
    '', `<!-- ${marker(group)} -->`,
  ];
  return { title: `Upgrade ${group.title} to fix known vulnerabilities`, body: lines.join('\n') };
}

/** Prefilled GitHub page. The user reviews and submits it, so we never need write access. */
export const issueUrl = (repo, { title, body }) =>
  `https://github.com/${repo}/issues/new?${new URLSearchParams({ title, body })}`;

const MAX_PAGES = 10;

/** Look for an open issue we drafted before: through Produck first, then GitHub directly. */
export async function findExisting(repo, group, router) {
  const [owner, name] = repo.split('/');
  const slim = '(body) => body.map((i) => ({ url: i.html_url, body: i.body ?? "" }))';
  let source = 'produck';
  for (let page = 1; page <= MAX_PAGES; page++) {
    let issues = null;
    if (source === 'produck') {
      const [reply] = await router.callMany('issues', [{ path_params: { owner, repo: name }, query: { state: 'open', per_page: 100, page } }], slim);
      if (reply.ok) issues = reply.data;
      else source = 'github';
    }
    try {
      issues ??= (await (await request(`https://api.github.com/repos/${repo}/issues?state=open&per_page=100&page=${page}`)).json())
        .map((i) => ({ url: i.html_url, body: i.body ?? '' }));
    } catch {
      return { checked: false, existing: null, source: null };
    }
    const match = issues.find((i) => i.body.includes(`<!-- ${marker(group)} -->`));
    if (match || issues.length < 100) return { checked: true, existing: match?.url ?? null, source };
  }
  return { checked: false, existing: null, source };
}
