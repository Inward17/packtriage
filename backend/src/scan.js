import { addBreaking } from './breaking.js';
import { bandOf, explain, scoreOf } from './explain.js';
import { MANAGERS } from './managers.js';
import { findPythonUsage, pypiName } from './python.js';
import { bySeverity, compareFindings, mergeAdvisories, rank } from './rank.js';
import { loadReleases, pickRelease } from './releases.js';
import { findUsage, loadRepo, request } from './repo.js';
import { CallError, withRetry } from './retry.js';

// Produck rate-limits bursts, so stay well under what it accepts at once.
const BATCH = 40;
const PARALLEL = 4;
const CACHE_MS = 60 * 60 * 1000;
const CACHE_MAX = 50_000;
const cache = new Map();
const EVIDENCE_LIMIT = 4;
const MANY = 3;

const chunk = (list, size) =>
  Array.from({ length: Math.ceil(list.length / size) }, (_, i) => list.slice(i * size, (i + 1) * size));

// Runs inside Produck, so only the fields we use travel back.
const projectOsv = `(body) => ({
  next: body.next_page_token ?? null,
  vulns: (body.vulns ?? []).filter((v) => !v.withdrawn).map((v) => ({
    id: v.id, aliases: v.aliases ?? [], summary: (v.summary ?? '').slice(0, 200), severity: v.database_specific?.severity ?? null,
    vectors: (v.severity ?? []).map((s) => s.score), cwes: v.database_specific?.cwe_ids ?? [],
    affected: (v.affected ?? []).filter((a) => /^(npm|PyPI)$/.test(a.package?.ecosystem)).map((a) => ({
      ecosystem: a.package.ecosystem, name: a.package.name, ranges: (a.ranges ?? []).filter((r) => r.type !== 'GIT').map((r) => r.events),
    })),
  })),
})`;

const VERSIONS = { npm: MANAGERS.npm.versions, PyPI: MANAGERS.pip.versions };

/** The version that fixes the affected range containing `version`, or null. */
export function fixFor(version, name, affected, ecosystem = 'npm') {
  const { compare, valid } = VERSIONS[ecosystem];
  const same = ecosystem === 'PyPI' ? (a) => pypiName(a) === pypiName(name) : (a) => a === name;
  for (const entry of affected) {
    if ((entry.ecosystem ?? 'npm') !== ecosystem || !same(entry.name)) continue;
    const { ranges } = entry;
    for (const events of ranges) {
      let introduced = null;
      for (const event of events) {
        if (event.introduced !== undefined) introduced = event.introduced;
        if (event.fixed && introduced) {
          const after = introduced === '0' || (valid(introduced) && compare(version, introduced) >= 0);
          if (after && valid(event.fixed) && compare(version, event.fixed) < 0) return event.fixed;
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
  const incomplete = [];
  const key = (p) => `${p.ecosystem}:${p.name}@${p.version}`;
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
        body: { package: { name: p.name, ecosystem: p.ecosystem }, version: p.version, ...(token && { page_token: token }) },
      })), projectOsv);
      const checked = [];
      replies.forEach((reply, k) => {
        const { p, i } = group[k];
        if (!reply.ok) {
          // A later page failed: what the earlier pages found is still true.
          (found.has(p) ? incomplete : unchecked).push(p);
          checked.push([i, found.has(p) ? 'vulnerable' : 'unchecked']);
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
  const failed = new Set([...unchecked, ...incomplete].map(key));
  if (cache.size > CACHE_MAX) cache.clear();
  for (const p of packages) {
    if (!failed.has(key(p)) && !cache.has(key(p))) cache.set(key(p), { at: Date.now(), vulns: found.get(p) ?? [] });
  }
  const names = (list) => [...new Set(list)].map((p) => `${p.name}@${p.version}`);
  return { found, unchecked: names(unchecked), incomplete: names(incomplete), gaps: [...unchecked, ...incomplete].map((p) => `${p.ecosystem}:${p.name}`) };
}

/** Exploit likelihood from FIRST's public EPSS feed. Produck has no route for it. */
async function loadEpss(cves, retry) {
  const scores = new Map();
  const groups = await Promise.allSettled(chunk(cves, 80).map(async (group) => {
    const { data } = await withRetry(async () =>
      (await request(`https://api.first.org/data/v1/epss?cve=${group.join(',')}`, retry)).json(), retry);
    for (const row of data) scores.set(row.cve, Number(row.percentile));
  }));
  return { scores, failed: groups.some((g) => g.status === 'rejected') };
}

/** Plain instruction for getting one package to its fixed version. Notes follow two spaces and an open bracket. */
export function fixStep({ name, version, direct, dev, via = [], target, testFix, release, requiredBy, manager = 'npm', classic, group }) {
  const { versions, install, update } = MANAGERS[manager];
  if (!target) return testFix ? `No stable fix for ${name} yet, only the test release ${testFix}` : `No fixed version of ${name} yet`;
  const spec = MANAGERS[manager].spec(target, release);
  const ago = (days) => (days < 1 ? 'today' : `${days} day${days === 1 ? '' : 's'} ago`);
  if (direct) {
    const warnings = [
      versions.breaking(version, release?.version ?? target) && 'breaking release: read its changelog first',
      release?.fresh && (release.days === null ? 'release date unknown, so check how new it is first' : `released ${ago(release.days)}, so check for reported problems first`),
      release?.skipped && `skips ${release.skipped.version}, ${release.skipped.days === null ? 'release date unknown' : `released ${ago(release.skipped.days)}`}`,
    ].filter(Boolean);
    return `${install(name, spec, dev, group)}${warnings.length ? `  (${warnings.join('; ')})` : ''}`;
  }
  const blockers = requiredBy.filter(({ range }) => range !== null && versions.satisfies(target, range) === false);
  if (!blockers.length) {
    // Some lockfiles leave out which versions a parent accepts.
    const unsure = requiredBy.some(({ range }) => range === null || versions.satisfies(target, range) === null);
    return `${update(name, { classic, spec })}${unsure && via.length ? `  (if ${manager === 'pip' ? 'pip reports a conflict' : 'it stays on the old version'}, upgrade ${via.length > MANY ? 'the packages that pull it in' : via.join(' and ')})` : ''}`;
  }
  const ranges = [...new Set(blockers.map((b) => b.range))].join(' or ');
  return `Upgrade ${blockers.map((b) => b.parent).join(' and ')} (${blockers.length > 1 ? 'they accept' : 'it accepts'} only ${name} ${ranges})`;
}

/** Replace fixes that are only test releases, and choose the release to suggest for packages that are installed by name. */
async function chooseReleases(rows, notes, retry) {
  const isTest = (p, v) => v && !VERSIONS[p.ecosystem].stable(v);
  const named = (p) => p.direct || p.manager === 'pip';
  const wanted = rows.filter(({ p, advisories }) => advisories.some((a) => a.fixedIn && (named(p) || isTest(p, a.fixedIn))));
  const releases = {};
  for (const ecosystem of Object.keys(VERSIONS)) {
    const names = new Set(wanted.filter(({ p }) => p.ecosystem === ecosystem).map(({ p }) => p.name));
    releases[ecosystem] = await loadReleases(ecosystem, names, retry);
    if (releases[ecosystem].size < names.size) notes.push('Release dates are missing for some packages, so check how new those versions are before you upgrade');
  }
  return rows.map(({ p, advisories }) => {
    const { compare, line, valid, stable: isStable } = VERSIONS[p.ecosystem];
    const history = releases[p.ecosystem].get(p.name) ?? [];
    const pick = (version) => pickRelease(VERSIONS[p.ecosystem], history, version);
    const stable = advisories.map((a) => (isTest(p, a.fixedIn) ? { ...a, fixedIn: pick(a.fixedIn)?.version ?? null, testFix: a.fixedIn } : a));
    const last = (list) => list.filter(Boolean).sort(compare).at(-1) ?? null;
    const target = last(stable.map((a) => a.fixedIn));
    const release = target && named(p) ? pick(target) : null;
    if (release) {
      // The first release of every line the upgrade enters: that is where breaking changes are.
      const passed = history.map((r) => r.version).filter((v) => valid(v) && isStable(v) && line(v) !== line(p.version) && compare(v, p.version) > 0 && compare(v, release.version) <= 0);
      release.lines = passed.sort(compare).filter((v, i, all) => !i || line(v) !== line(all[i - 1]));
    }
    return { p, advisories: stable, target, testFix: last(stable.map((a) => a.testFix)), release };
  });
}

/** One group per upgrade decision: everything a direct dependency brings in moves together. */
export function groupFindings(findings) {
  const groups = new Map();
  for (const finding of [...findings].sort(compareFindings)) {
    // Pulled in by many: no single parent is the thing to upgrade, so name the package itself.
    const title = finding.direct || finding.via.length > MANY ? finding.name : finding.via.join(', ') || finding.name;
    const id = `${finding.manager ?? 'npm'}:${title}`;
    const group = groups.get(id) ?? { id, title, manager: finding.manager ?? 'npm', tier: finding.tier, severity: finding.severity, score: finding.score, epss: 0, findings: [] };
    if (bySeverity(finding, group) < 0) Object.assign(group, { severity: finding.severity, score: finding.score });
    group.epss = Math.max(group.epss, finding.epss);
    group.findings.push(finding);
    groups.set(id, group);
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

/** Read every chosen lockfile into one package list, shipped packages first: if a limit cuts the scan short, they matter most. */
function readPackages(locks, notes) {
  const packages = [];
  const gaps = [];
  let skipped = 0;
  let failure = null;
  for (const lock of locks) {
    const { ecosystem, versions, parse } = MANAGERS[lock.manager];
    let list;
    try {
      list = parse(lock);
    } catch (error) {
      failure ??= new CallError(error.message, { status: 422 });
      notes.push(`${lock.path} was not scanned: ${error.message}`);
      skipped++;
      continue;
    }
    const { unpinned = [], classic, note } = list;
    if (note) notes.push(`${lock.path}: ${note}`);
    if (unpinned.length) {
      skipped += unpinned.length;
      gaps.push(...unpinned.map((name) => `${ecosystem}:${name}`));
      notes.push(`${unpinned.length === 1 ? '1 Python package has' : `${unpinned.length} Python packages have`} no exact version in ${lock.path}, so ${unpinned.length === 1 ? 'it was' : 'they were'} not checked: ${unpinned.slice(0, 5).join(', ')}${unpinned.length > 5 ? '…' : ''}`);
    }
    for (const p of list) {
      if (versions.valid(p.version)) packages.push({ ...p, ecosystem, manager: lock.manager, classic });
    }
  }
  if (!packages.length) throw failure ?? new CallError(skipped ? 'No package here has an exact version, so there is nothing to check' : 'The lockfile lists no packages', { status: 422 });
  return { packages: packages.sort((a, b) => a.dev - b.dev), skipped, gaps };
}

/** `target` is { owner, repo } with an optional `ref` (a branch) or `folder` (a local copy). `quick` skips everything that only adds detail. Aborting `signal` stops the downloads. */
export async function scan(target, { router, progress = () => {}, retry: options, quick = false, signal } = {}) {
  const retry = { ...options, signal };
  const notes = [];
  const place = target.folder ?? `${target.owner}/${target.repo}${target.ref ? ` (${target.ref})` : ''}`;
  progress(`${target.folder ? 'Reading' : 'Downloading'} ${place}`);
  // Find routes while the repo downloads. A failure surfaces on the first call that needs one.
  router.routes().catch(() => {});
  const { commit, locks, others, sources, python, manifests } = await loadRepo(target, retry, (mb) => progress(`Downloading ${place} (${mb} MB so far)`));
  if (others.length) notes.push(`Only ${locks.map((l) => l.path).join(' and ')} ${locks.length > 1 ? 'were' : 'was'} scanned. Not scanned: ${others.slice(0, 5).join(', ')}${others.length > 5 ? ` and ${others.length - 5} more` : ''}`);
  const { packages, skipped, gaps } = readPackages(locks, notes);
  progress(`Checking ${packages.length} packages`, { packages: packages.map((p) => `${p.name}@${p.version}`), lockfiles: locks.map((l) => l.path) });
  const { found, unchecked, incomplete, gaps: missed } = await matchVulnerabilities(router, packages, progress);
  if (unchecked.length === packages.length && packages.length) {
    throw new CallError('The vulnerability database did not answer, so nothing was checked. Try again in a few minutes', { status: 503 });
  }
  if (unchecked.length) notes.push(`${unchecked.length} package${unchecked.length === 1 ? '' : 's'} could not be checked: ${unchecked.slice(0, 5).join(', ')}${unchecked.length > 5 ? '…' : ''}`);

  if (incomplete.length) notes.push(`There may be more advisories than shown for ${incomplete.slice(0, 5).join(', ')}${incomplete.length > 5 ? '…' : ''}, because part of the answer did not arrive`);

  const cves = [...new Set([...found.values()].flat().flatMap((v) => [v.id, ...v.aliases]).filter((id) => /^CVE-\d{4}-\d+$/.test(id)))];
  progress(`Looking up exploit likelihood for ${cves.length} CVEs`);
  const { scores: epss, failed } = await loadEpss(cves, retry);
  if (failed) notes.push(epss.size ? 'Exploit likelihood is missing for some vulnerabilities, so those are ranked by severity and usage only' : 'Exploit likelihood is unavailable, so ranking uses severity and usage only');

  const direct = (ecosystem) => [...new Set(packages.filter((p) => p.ecosystem === ecosystem).flatMap((p) => p.via))];
  const usage = { npm: findUsage(direct('npm'), sources.map((s) => s.text), manifests), PyPI: findPythonUsage(direct('PyPI'), python.map((s) => s.text)) };
  const rows = [...found].map(([p, vulns]) => ({ p, advisories: mergeAdvisories(vulns.map((v) => {
      const ids = [v.id, ...v.aliases];
      const score = scoreOf(v.vectors);
      const scores = ids.map((id) => epss.get(id)).filter((s) => s !== undefined);
      return {
        ids, sources: ['osv'], severity: v.severity?.toLowerCase() ?? bandOf(score), score, cwes: v.cwes, epss: scores.length ? Math.max(...scores) : null,
        fixedIn: fixFor(p.version, p.name, v.affected, p.ecosystem), summary: v.summary, url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
      };
    }), VERSIONS[p.ecosystem].compare).map((a) => ({ ...a, meaning: explain(a.cwes) })).sort(bySeverity) }));
  progress('Checking how new the fixed versions are');
  const findings = (await chooseReleases(rows, notes, retry)).map(({ p, advisories, target, testFix, release }) => {
    const uses = p.via.map((dep) => usage[p.ecosystem].get(dep));
    const packageUsage = uses.includes('imported') ? 'imported' : uses.includes('unknown') || !uses.length ? 'unknown' : 'not-found';
    const finding = { ...p, index: packages.indexOf(p), usage: packageUsage, advisories, target, testFix, release, ...rank({ dev: p.dev, usage: packageUsage, advisories }) };
    return { ...finding, fix: fixStep(finding) };
  });

  const groups = groupFindings(findings);
  const result = {
    repo: `${target.owner}/${target.repo}`, lockfiles: locks.map((l) => l.path), scannedAt: new Date().toISOString(),
    commit, ref: target.ref ?? null, folder: target.folder ?? null,
    // What a later scan needs to tell "fixed" from "not checked".
    installed: Object.fromEntries(Object.entries(Object.groupBy(packages, (p) => p.ecosystem)).map(([ecosystem, list]) => [ecosystem, list.map((p) => `${p.name}@${p.version}`)])),
    gaps: [...new Set([...gaps, ...missed])],
    packages: packages.length, unchecked: unchecked.length, skipped, vulnerable: findings.length,
    advisories: findings.reduce((n, f) => n + f.advisories.length, 0), groups, notes,
  };
  if (quick) return result;
  // The ranking is final here, so do not make people wait for the rest.
  progress('Checking what the upgrades could break, and searching for exploit write-ups', { result });
  await Promise.all([
    addBreaking(router, groups.flatMap((g) => g.findings), { versionsOf: (ecosystem) => VERSIONS[ecosystem], code: sources, python, retry }),
    addEvidence(router, groups, notes),
  ]);
  return result;
}
