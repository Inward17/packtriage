import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { get } from 'node:http';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { EXPORTS } from '../src/export.js';
import { draftIssue, findExisting, issueUrl } from '../src/issue.js';
import { MANAGERS } from '../src/managers.js';
import { findPythonUsage, pep440 } from '../src/python.js';
import { pickRelease } from '../src/releases.js';
import { mergeAdvisories } from '../src/rank.js';
import { findUsage } from '../src/repo.js';
import { fixStep, scan } from '../src/scan.js';

const entry = (path, text) => {
  const head = Buffer.alloc(512);
  head.write(`repo-HEAD/${path}`);
  head.write(Buffer.byteLength(text).toString(8).padStart(11, '0'), 124);
  head.write('0', 156);
  const body = Buffer.alloc(Math.ceil(Buffer.byteLength(text) / 512) * 512);
  body.write(text);
  return Buffer.concat([head, body]);
};
const archive = (files) => gzipSync(Buffer.concat([...Object.entries(files).map(([p, t]) => entry(p, t)), Buffer.alloc(1024)]));

const vuln = (id, name, fixed, extra = {}) => ({
  id, aliases: [], summary: `${id} summary`, severity: 'HIGH', vectors: [], cwes: ['CWE-79'],
  affected: [{ ecosystem: 'npm', name, ranges: [[{ introduced: '0' }, { fixed }]] }], ...extra,
});
const lock = (packages, dependencies) => JSON.stringify({
  lockfileVersion: 3, packages: { '': { dependencies }, ...Object.fromEntries(packages.map(([n, version]) => [`node_modules/${n}`, { version }])) },
});

test('scans a repo from download to ranking, and keeps going when parts of it fail', async (t) => {
  const files = {
    'package.json': '{"dependencies":{"part-a":"1","part-b":"1","part-c":"1"}}',
    'package-lock.json': lock([['part-a', '1.0.0'], ['part-b', '1.0.0'], ['part-c', '1.0.0']], { 'part-a': '1', 'part-b': '1', 'part-c': '1' }),
    'examples/package-lock.json': lock([['ignored', '1.0.0']], { ignored: '1' }),
    'src/index.js': "import 'part-a';",
  };
  t.mock.method(globalThis, 'fetch', async (url) => (String(url).includes('codeload') ? new Response(archive(files)) : new Response('', { status: 400 })));
  const router = {
    routes: async () => ({}),
    callMany: async (need, calls) => calls.map(({ body }) => {
      if (need !== 'vulnerabilities') return { ok: false, status: 503 };
      if (body.package.name === 'part-c') return { ok: false, status: 503 };
      // part-a has a second page, and that page never arrives.
      if (body.page_token) return { ok: false, status: 503 };
      if (body.package.name === 'part-a') return { ok: true, data: { next: 'p2', vulns: [vuln('CVE-2020-1', 'part-a', '1.2.0')] } };
      return { ok: true, data: { next: null, vulns: [] } };
    }),
  };
  const result = await scan({ owner: 'o', repo: 'r' }, { router });
  assert.deepEqual([result.packages, result.vulnerable, result.unchecked], [3, 1, 1]);
  assert.deepEqual(result.groups.map((g) => [g.title, g.tier, g.findings[0].fix]), [['part-a', 'fix-now', 'npm install part-a@1']]);
  const notes = result.notes.join('\n');
  assert.match(notes, /1 package could not be checked: part-c/);
  assert.match(notes, /more advisories than shown for part-a/);
  assert.match(notes, /Exploit likelihood is unavailable/);
  assert.match(notes, /Web search is unavailable/);
  assert.doesNotMatch(notes, /examples/);
});

test('a total outage is an expected error, not a clean result', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response(archive({ 'package-lock.json': lock([['out-a', '1.0.0']], { 'out-a': '1' }) })));
  const router = { routes: async () => ({}), callMany: async (_, calls) => calls.map(() => ({ ok: false, status: 503 })) };
  await assert.rejects(scan({ owner: 'o', repo: 'r' }, { router }), { name: 'CallError', status: 503 });
});

test('merged advisories keep the highest fix and exploit likelihood', () => {
  const adv = (over) => ({ ids: ['CVE-1'], sources: ['osv'], severity: 'high', score: null, cwes: [], summary: 's', url: 'u', ...over });
  const [merged] = mergeAdvisories([adv({ fixedIn: '2.0.9', epss: 0.1 }), adv({ fixedIn: '2.0.10', epss: 0.7 })], pep440.compare);
  assert.deepEqual([merged.fixedIn, merged.epss], ['2.0.10', 0.7]);
});

test('a drafted issue always fits in a GitHub link, and keeps its marker', () => {
  const findings = Array.from({ length: 80 }, (_, i) => ({
    name: `some-package-name-${i}`, version: '1.0.0', fix: `Upgrade parent-${i}@1.0.0 (it accepts only some-package-name-${i} ^1.0.0)`, reasons: ['r'],
    advisories: [{ ids: [`GHSA-${i}`], url: `https://osv.dev/vulnerability/GHSA-${i}`, severity: 'high', score: 80, summary: 'x '.repeat(100), meaning: 'm' }],
  }));
  const draft = draftIssue({ id: 'npm:big', title: 'big', findings });
  assert.ok(issueUrl('o/r', draft).length < 8000);
  assert.match(draft.body, /and \d+ more/);
  assert.match(draft.body, /<!-- packtriage:npm:big -->$/);
});

test('looks past the first 100 open issues for an earlier draft', async () => {
  const page = (n, body = '') => Array.from({ length: n }, (_, i) => ({ url: `https://github.com/o/r/issues/${i}`, body }));
  const router = { callMany: async (_, [{ query }]) => [{ ok: true, data: query.page === 1 ? page(100) : page(1, '<!-- packtriage:npm:a -->') }] };
  assert.deepEqual(await findExisting('o/r', { id: 'npm:a' }, router), { checked: true, existing: 'https://github.com/o/r/issues/0', source: 'produck' });
});

test('a package is mentioned only by its whole name', () => {
  const usage = findUsage(['ms', '@types/node', '@scope/cli'], ['const forms = 1;'], ['{"engines":{"node":">=22"},"scripts":{"start":"node x.js","build":"cli run"}}']);
  assert.deepEqual([...usage.values()], ['not-found', 'not-found', 'unknown']);
});

test('finds Python packages imported by a dotted name', () => {
  assert.deepEqual([...findPythonUsage(['zope-interface', 'ruamel-yaml', 'zope-event'], ['from zope.interface import x\nimport ruamel.yaml']).values()], ['imported', 'imported', 'unknown']);
});

test('Python fixes go to the group the package is in', () => {
  const text = '[[package]]\nname = "sphinx"\nversion = "1.0"\n';
  const manifests = [{ path: 'pyproject.toml', text: '[tool.poetry.group.docs.dependencies]\nSphinx = "*"\n' }];
  const [sphinx] = MANAGERS.poetry.parse({ text, manifests });
  assert.equal(fixStep({ ...sphinx, target: '1.2', manager: 'poetry' }), 'poetry add --group docs "sphinx>=1.2,<2"');
});

test('the server answers only this computer and its own page', async (t) => {
  const server = spawn(process.execPath, [fileURLToPath(new URL('../src/server.js', import.meta.url))], { env: { ...process.env, PORT: '43917', PRODUCK_API_KEY: '' } });
  t.after(() => server.kill());
  await new Promise((ready, fail) => { server.stdout.once('data', ready); server.once('exit', fail); });
  const status = (path, headers) => new Promise((done, fail) => get({ port: 43917, host: '127.0.0.1', path, headers }, (res) => { res.resume(); done(res.statusCode); }).on('error', fail));
  assert.equal(await status('/', { host: 'localhost:43917' }), 200);
  assert.equal(await status('/', { host: 'localhost:8080' }), 200);
  assert.equal(await status('/', { host: '[::1]:43917' }), 200);
  for (const host of ['evil.example', 'localhost.evil.example', '127.0.0.1.evil.example:43917']) assert.equal(await status('/', { host }), 403);
  assert.equal(await status('/api/issue', { host: 'localhost' }), 403);
  assert.equal(await status('/api/issue', { host: 'localhost', 'sec-fetch-site': 'cross-site' }), 403);
  assert.equal(await status('/api/issue', { host: 'localhost', 'sec-fetch-site': 'same-origin' }), 405);

  // The page sends its own result, so a server that never ran the scan can still export it.
  const send = (site, body) => fetch('http://localhost:43917/api/export?format=md', { method: 'POST', headers: { 'sec-fetch-site': site }, body });
  const reply = await send('same-origin', JSON.stringify(exported));
  assert.equal(reply.status, 200);
  assert.equal(await reply.text(), EXPORTS.md.write(exported));
  assert.equal((await send('cross-site', JSON.stringify(exported))).status, 403);
  assert.equal((await send('same-origin', '{"repo":1}')).status, 400);
  assert.equal((await send('same-origin', 'no')).status, 400);
});

const exported = {
  repo: 'a/b', scannedAt: '2026-01-01T00:00:00.000Z', lockfiles: ['package-lock.json'], packages: 3, unchecked: 1, vulnerable: 1, notes: ['1 package could not be checked'],
  groups: [{ id: 'x', title: '@x/y', tier: 'fix-now', severity: 'high', score: 81, findings: [{
    name: '@x/y', version: '1.0.0', direct: true, fix: 'npm install @x/y@2  (breaking release: read its changelog first)', reasons: ['High severity'],
    advisories: [{ ids: ['CVE-1'], url: 'https://osv.dev/1', severity: 'high', score: 81, epss: null, fixedIn: '2.0.0', summary: '=HYPERLINK("x") | <b>@someone</b>' }] }] }],
};

test('a Markdown export keeps the gaps and cannot be broken by advisory text', () => {
  const text = EXPORTS.md.write(exported);
  assert.match(text, /1 package could not be checked/);
  assert.match(text, /```\nnpm install @x\/y@2\n```/);
  assert.ok(text.includes('| `@x/y@1.0.0` | `npm install @x/y@2  (breaking'));
  assert.ok(!text.includes('<b>') && !text.includes('@someone') && text.includes('\\| b'));
});

test('a CSV export has one row per threat and no live formulas', () => {
  const [head, row, end] = EXPORTS.csv.write(exported).split('\r\n');
  assert.ok(head.startsWith('\uFEFF"Group"'));
  assert.ok(row.includes(`"'=HYPERLINK(""x"") | <b>@someone</b>"`) && row.includes(`"'@x/y"`));
  assert.equal(end, '');
  assert.deepEqual(JSON.parse(EXPORTS.json.write(exported)), exported);
});

const daysAgo = (days) => new Date(Date.now() - days * 24 * 60 * 60 * 1000 - 60_000).toISOString();

test('suggests the newest stable release that has been out for a week', () => {
  const history = (list) => list.map(([version, days, deprecated = false]) => ({ version, at: Date.parse(daysAgo(days)), deprecated }));
  const pick = (list, target, versions = MANAGERS.npm.versions) => pickRelease(versions, history(list), target);
  const settled = pick([['4.1.0', 90], ['4.2.0', 40], ['4.3.0', 2], ['4.4.0-beta.1', 60], ['5.0.0', 60]], '4.1.0');
  assert.equal(fixStep({ name: 'x', version: '4.0.0', direct: true, target: '4.1.0', release: settled }), 'npm install x@4.2.0  (skips 4.3.0, released 2 days ago)');
  const fresh = pick([['4.3.0', 1]], '4.3.0');
  assert.equal(fixStep({ name: 'x', version: '3.0.0', direct: true, target: '4.3.0', release: fresh }), 'npm install x@4.3.0  (breaking release: read its changelog first; released 1 day ago, so check for reported problems first)');
  assert.equal(pick([['4.1.0', 90], ['4.2.0', 40, true]], '4.1.0').version, '4.1.0');
  assert.equal(pick([['2.0.0-rc.1', 90]], '2.0.0-beta.1'), null);
  const python = pick([['0.23.1', 60], ['0.23.2', 1], ['0.24', 60]], '0.23.1', pep440);
  assert.equal(fixStep({ name: 'x', version: '0.21', direct: true, manager: 'uv', target: '0.23.1', release: python }).split('  (')[0], 'uv add "x==0.23.1"');
});

test('Python test releases are told apart from stable ones', () => {
  assert.deepEqual(['1.0', '1.0.post1', '1.0+local', '1!2.0'].map(pep440.stable), [true, true, true, true]);
  assert.deepEqual(['1.0a1', '1.0rc1', '1.0.dev3', '2.0-beta.2'].map(pep440.stable), [false, false, false, false]);
});

test('a fix that exists only as a test release is not a reason to upgrade now', async (t) => {
  const files = {
    'package-lock.json': lock([['beta-a', '1.0.0'], ['beta-b', '1.0.0']], { 'beta-a': '1', 'beta-b': '1' }),
    'src/index.js': "import 'beta-a'; import 'beta-b';",
  };
  const releases = { 'beta-a': ['2.0.0-beta.1'], 'beta-b': ['2.0.0-beta.1', '2.0.0'] };
  t.mock.method(globalThis, 'fetch', async (url) => {
    if (String(url).includes('codeload')) return new Response(archive(files));
    const name = /packages\/([^/]+)$/.exec(String(url))?.[1];
    return releases[name] ? Response.json({ versions: releases[name].map((version) => ({ versionKey: { version }, publishedAt: daysAgo(30) })) }) : new Response('', { status: 400 });
  });
  const router = { routes: async () => ({}), callMany: async (need, calls) => calls.map(({ body }) => (need === 'vulnerabilities'
    ? { ok: true, data: { next: null, vulns: [vuln(`CVE-${body.package.name}`, body.package.name, '2.0.0-beta.1')] } } : { ok: false, status: 503 })) };
  const { groups } = await scan({ owner: 'o', repo: 'r' }, { router });
  assert.deepEqual(groups.map((g) => [g.title, g.tier, g.findings[0].fix]), [
    ['beta-b', 'fix-now', 'npm install beta-b@2.0.0  (breaking release: read its changelog first)'],
    ['beta-a', 'schedule', 'No stable fix for beta-a yet, only the test release 2.0.0-beta.1'],
  ]);
});

test('a release with no known date is never treated as old enough', () => {
  const old = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const pick = (list) => pickRelease(MANAGERS.npm.versions, list.map(([version, at]) => ({ version, at, deprecated: false })), '1.1.0');
  const step = (release) => fixStep({ name: 'x', version: '1.0.0', direct: true, target: '1.1.0', release });
  assert.equal(step(pick([['1.1.0', old], ['1.2.0', null]])), 'npm install x@1.1.0  (skips 1.2.0, release date unknown)');
  assert.equal(step(pick([['1.1.0', null]])), 'npm install x@1.1.0  (release date unknown, so check how new it is first)');
});

test('a description or keyword does not count as using a package', () => {
  const usage = (json) => [...findUsage(['@babel/core', '@s/cli'], [], [JSON.stringify(json)]).values()];
  assert.deepEqual(usage({ description: 'The core cli', keywords: ['core'], license: 'cli' }), ['not-found', 'not-found']);
  assert.deepEqual(usage({ scripts: { types: 'cli build' }, babel: { extends: '@babel/core' } }), ['unknown', 'unknown']);
});

test('a package only an example app asks for is not the project\'s own', () => {
  const text = '"left@^1":\n  version "1.0.0"\n\n"right@^1":\n  version "1.0.0"\n  dependencies:\n    deep "^1"\n\n"deep@^1":\n  version "1.0.0"\n';
  const manifests = [{ path: 'package.json', text: '{"dependencies":{"right":"^1"}}' }, { path: 'examples/demo/package.json', text: '{"dependencies":{"left":"^1","deep":"^1"}}', example: true }];
  assert.deepEqual(MANAGERS.yarn.parse({ text, manifests }).map((p) => [p.name, p.direct, p.dev]), [['left', false, true], ['right', true, false], ['deep', false, false]]);
});

test('stopping a scan stops its download, and a folder link gets a clear message', async (t) => {
  const stop = new AbortController();
  const signals = [];
  t.mock.method(globalThis, 'fetch', (url, { signal }) => new Promise((_, reject) => {
    signals.push(signal);
    signal.addEventListener('abort', () => reject(signal.reason));
  }));
  const router = { routes: async () => ({}), callMany: async () => assert.fail('no Produck call after a stop') };
  const running = scan({ owner: 'o', repo: 'r' }, { router, signal: stop.signal });
  stop.abort();
  await assert.rejects(running, { name: 'AbortError' });
  assert.deepEqual(signals.map((s) => s.aborted), [true], 'stopped, and not tried again');
  t.mock.method(globalThis, 'fetch', async () => new Response('', { status: 404 }));
  await assert.rejects(scan({ owner: 'o', repo: 'r', ref: 'main/src' }, { router }), /Links to a folder do not work/);
});
