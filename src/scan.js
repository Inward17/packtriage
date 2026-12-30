import semver from 'semver';
import { parseLockfile } from './lockfile.js';
import { compareFindings, mergeAdvisories, rank } from './rank.js';
import { findUsage, loadRepo, request } from './repo.js';
import { withRetry } from './retry.js';

// Produck rate-limits bursts, so stay well under what it accepts at once.
const BATCH = 40;
const PARALLEL = 4;
const CACHE_MS = 60 * 60 * 1000;
const cache = new Map();
const EVIDENCE_LIMIT = 4;

const chunk = (list, size) =>
  Array.from({ length: Math.ceil(list.length / size) }, (_, i) => list.slice(i * size, (i + 1) * size));

// Runs inside Produck, so only the fields we use travel back.
const projectOsv = `(body) => ({
  next: body.next_page_token ?? null,
  vulns: (body.vulns ?? []).filter((v) => !v.withdrawn).map((v) => ({
    id: v.id, aliases: v.aliases ?? [], summary: (v.summary ?? '').slice(0, 200), severity: v.database_specific?.severity ?? null,
    affected: (v.affected ?? []).filter((a) => a.package?.ecosystem === 'npm').map((a) => ({
      name: a.package.name, ranges: (a.ranges ?? []).filter((r) => r.type === 'SEMVER').map((r) => r.events),
    })),
  })),
})`;

/** The version that fixes the affected range containing `version`, or null. */
export function fixFor(version, name, affected) {
  for (const { name: affectedName, ranges } of affected) {
    if (affectedName !== name) continue;
    for (const events of ranges) {
      let introduced = null;
      for (const event of events) {
        if (event.introduced !== undefined) introduced = event.introduced === '0' ? '0.0.0-0' : event.introduced;
        if (event.fixed && introduced) {
          if (semver.gte(version, introduced) && semver.lt(version, event.fixed)) return event.fixed;
          introduced = null;
        }
      }
    }
  }
  return null;
}

async function matchVulnerabilities(router, packages, progress) {
  const found = new Map();
  const unchecked = [];
  const key = (p) => `${p.name}@${p.version}`;
  const queue = [];
  const known = [];
  packages.forEach((p, i) => {
    const hit = cache.get(key(p));
    if (!hit || Date.now() - hit.at > CACHE_MS) {
      cache.delete(key(p));
      queue.push({ p, i, token: null });
      return;
    }
    if (hit.vulns.length) found.set(p, hit.vulns);
    known.push([i, hit.vulns.length ? 'vulnerable' : 'clean']);
  });
  let done = 0;
  const report = (checked) => {
    done += checked.length;
    progress(`Checked ${done} of ${packages.length} packages`, { checked });
  };
  if (known.length) report(known);

  // Each worker takes the next batch as soon as it is free. Extra result pages rejoin the queue.
  const work = async () => {
    while (queue.length) {
      const group = queue.splice(0, BATCH);
      const replies = await router.callMany('vulnerabilities', group.map(({ p, token }) => ({
        body: { package: { name: p.name, ecosystem: 'npm' }, version: p.version, ...(token && { page_token: token }) },
      })), projectOsv);
      const checked = [];
      replies.forEach((reply, k) => {
        const { p, i } = group[k];
        if (!reply.ok) {
          unchecked.push(key(p));
          checked.push([i, 'unchecked']);
          return;
        }
        if (reply.data.vulns.length) found.set(p, [...(found.get(p) ?? []), ...reply.data.vulns]);
        if (reply.data.next) queue.push({ p, i, token: reply.data.next });
        else checked.push([i, found.has(p) ? 'vulnerable' : 'clean']);
      });
      report(checked);
    }
  };
  await Promise.all(Array.from({ length: PARALLEL }, work));
  const failed = new Set(unchecked);
  for (const p of packages) {
    if (!failed.has(key(p)) && !cache.has(key(p))) cache.set(key(p), { at: Date.now(), vulns: found.get(p) ?? [] });
  }
  return { found, unchecked: [...new Set(unchecked)] };
}

/** Exploit likelihood from FIRST's public EPSS feed. Produck has no route for it. */
async function loadEpss(cves, retry) {
  const scores = new Map();
  await Promise.all(chunk(cves, 80).map(async (group) => {
    const { data } = await withRetry(async () =>
      (await request(`https://api.first.org/data/v1/epss?cve=${group.join(',')}`)).json(), retry);
    for (const row of data) scores.set(row.cve, Number(row.percentile));
  }));
  return scores;
}

/** Plain instruction for getting one package to its fixed version. */
export function fixStep({ name, version, direct, target, requiredBy }) {
  if (!target) return `No fixed version of ${name} yet`;
  if (direct) {
    const major = semver.major(target) !== semver.major(version) || (semver.major(target) === 0 && semver.minor(target) !== semver.minor(version));
    return `npm install ${name}@${target}${major ? '  (breaking release: read its changelog first)' : ''}`;
  }
  const blockers = requiredBy.filter(({ range }) => !semver.satisfies(target, range));
  if (!blockers.length) return `npm update ${name}`;
  const ranges = [...new Set(blockers.map((b) => b.range))].join(' or ');
  return `Upgrade ${blockers.map((b) => b.parent).join(' and ')} (${blockers.length > 1 ? 'they accept' : 'it accepts'} only ${name} ${ranges})`;
}

/** One group per upgrade decision: everything a direct dependency brings in moves together. */
export function groupFindings(findings) {
  const groups = new Map();
  for (const finding of [...findings].sort(compareFindings)) {
    const title = finding.direct ? finding.name : finding.via.join(', ') || finding.name;
    const group = groups.get(title) ?? { title, tier: finding.tier, severity: finding.severity, epss: 0, findings: [] };
    group.epss = Math.max(group.epss, finding.epss);
    group.findings.push(finding);
    groups.set(title, group);
  }
  return [...groups.values()].sort((a, b) => compareFindings({ ...a, name: a.title }, { ...b, name: b.title }));
}

const SEARCHES = [
  {
    need: 'tavily',
    body: (query) => ({ query, max_results: 6 }),
    project: '(body) => (body.results ?? []).map((r) => ({ title: r.title, url: r.url, text: (r.content ?? "").slice(0, 4000) }))',
  },
  {
    need: 'exa',
    body: (query) => ({ query, numResults: 6, contents: { text: { maxCharacters: 2000 } } }),
    project: '(body) => (body.results ?? []).map((r) => ({ title: r.title, url: r.url, text: (r.text ?? "").slice(0, 4000) }))',
  },
];

/** Public write-ups that name the CVE and talk about exploiting it. Tries each search provider in turn. */
async function addEvidence(router, groups, notes) {
  const targets = groups.filter((g) => g.tier === 'fix-now').slice(0, EVIDENCE_LIMIT).map((group) => {
    const all = group.findings.flatMap((f) => f.advisories.map((a) => ({ cve: a.ids.find((id) => id.startsWith('CVE-')), epss: a.epss ?? 0, name: f.name })));
    return { group, ...all.filter((a) => a.cve).sort((a, b) => b.epss - a.epss)[0] };
  }).filter((t) => t.cve);

  let pending = targets;
  for (const { need, body, project } of SEARCHES) {
    if (!pending.length) return;
    const replies = await router.callMany(need, pending.map((t) => ({ body: body(`${t.cve} ${t.name} exploit proof of concept`) })), project);
    pending = pending.filter((target, i) => {
      if (!replies[i].ok) return true;
      target.group.evidence = {
        cve: target.cve,
        provider: need,
        links: replies[i].data
          .filter((r) => /^https:\/\//.test(r.url) && `${r.title} ${r.url} ${r.text}`.toUpperCase().includes(target.cve) && /exploit|proof.of.concept|\bpoc\b/i.test(r.text))
          .slice(0, 3).map(({ title, url }) => ({ title: title || url, url })),
      };
      return false;
    });
  }
  if (pending.length) notes.push('Web search is unavailable, so public exploit write-ups are missing. Ranking is not affected');
}

export async function scan(target, { router, progress = () => {}, retry } = {}) {
  const notes = [];
  progress(`Downloading ${target.owner}/${target.repo}`);
  // Find routes while the repo downloads. A failure surfaces on the first call that needs one.
  router.routes().catch(() => {});
  const { lockfile, otherLockfiles, sources, manifests } = await loadRepo(target, retry);
  if (otherLockfiles.length) notes.push(`Only ${lockfile.path} was scanned. Not scanned: ${otherLockfiles.slice(0, 5).join(', ')}${otherLockfiles.length > 5 ? ` and ${otherLockfiles.length - 5} more` : ''}`);

  const packages = parseLockfile(lockfile.text).filter((p) => semver.valid(p.version))
    // Shipped packages first: if a limit cuts the scan short, they matter most.
    .sort((a, b) => a.dev - b.dev);
  progress(`Checking ${packages.length} packages`, { packages: packages.map((p) => `${p.name}@${p.version}`) });
  const { found, unchecked } = await matchVulnerabilities(router, packages, progress);
  if (unchecked.length === packages.length && packages.length) {
    throw new Error('The vulnerability database did not answer, so nothing was checked. Try again in a few minutes');
  }
  if (unchecked.length) notes.push(`${unchecked.length} packages could not be checked: ${unchecked.slice(0, 5).join(', ')}${unchecked.length > 5 ? '…' : ''}`);

  const cves = [...new Set([...found.values()].flat().flatMap((v) => [v.id, ...v.aliases]).filter((id) => /^CVE-\d{4}-\d+$/.test(id)))];
  progress(`Looking up exploit likelihood for ${cves.length} CVEs`);
  const epss = await loadEpss(cves, retry).catch(() => {
    notes.push('Exploit likelihood is unavailable, so ranking uses severity and usage only');
    return new Map();
  });

  const usage = findUsage([...new Set(packages.flatMap((p) => p.via))], sources, manifests);
  const findings = [...found].map(([p, vulns]) => {
    const advisories = mergeAdvisories(vulns.map((v) => {
      const ids = [v.id, ...v.aliases];
      const scores = ids.map((id) => epss.get(id)).filter((s) => s !== undefined);
      return {
        ids, sources: ['osv'], severity: v.severity?.toLowerCase() ?? 'unknown', epss: scores.length ? Math.max(...scores) : null,
        fixedIn: fixFor(p.version, p.name, v.affected), summary: v.summary, url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
      };
    }));
    const uses = p.via.map((dep) => usage.get(dep));
    const packageUsage = uses.includes('imported') ? 'imported' : uses.includes('unknown') || !uses.length ? 'unknown' : 'not-found';
    const target = advisories.map((a) => a.fixedIn).filter(Boolean).sort(semver.rcompare)[0] ?? null;
    const finding = { ...p, usage: packageUsage, advisories, target, ...rank({ dev: p.dev, usage: packageUsage, advisories }) };
    return { ...finding, fix: fixStep(finding) };
  });

  const groups = groupFindings(findings);
  const result = {
    repo: `${target.owner}/${target.repo}`, lockfile: lockfile.path, scannedAt: new Date().toISOString(),
    packages: packages.length, unchecked: unchecked.length, vulnerable: findings.length,
    advisories: findings.reduce((n, f) => n + f.advisories.length, 0), groups, notes,
  };
  // The ranking is final here. Write-ups only add links, so do not make people wait for them.
  progress('Searching for public exploit write-ups', { result });
  await addEvidence(router, groups, notes);
  return result;
}
