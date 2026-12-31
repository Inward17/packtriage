import test from 'node:test';
import assert from 'node:assert/strict';
import { addBreaking, breakingItems, compareChanges, findCalls, projectPage, readReleases } from '../src/breaking.js';
import { draftIssue } from '../src/issue.js';
import { MANAGERS } from '../src/managers.js';

const npm = MANAGERS.npm.versions;

test('splits changelogs written in different styles', () => {
  const versions = (text) => readReleases(text).map((r) => r.version);
  assert.deepEqual(versions('# Changelog\n## [2.0.0](u) (2024-01-01)\n- a\n## v1.0.0\n- 1.5.0 is not a heading'), ['2.0.0', '1.0.0']);
  assert.deepEqual(versions('5.0.0 / 2024-09-10\n=====\n* a\n5.0.0-beta.1 / 2022\n=====\n'), ['5.0.0', '5.0.0-beta.1']);
  assert.deepEqual(versions('Version 3.0.0\n-------------\n- a\n2.0 (2020)\n~~~~\n'), ['3.0.0', '2.0']);
});

test('picks out breaking changes and leaves housekeeping alone', () => {
  const lines = ['### Breaking changes', '- The verify() function no longer', '  accepts unsigned tokens', '### Fixes', '- fix a typo', '- Removed the old API', '- deps: remove foo', '- remove:', '  - `app.del` - use `app.delete`'];
  assert.deepEqual(breakingItems(lines), ['The verify() function no longer accepts unsigned tokens', 'Removed the old API', 'remove: `app.del` - use `app.delete`']);
  assert.deepEqual(breakingItems(['- Removed a stray file'], true), []);
});

test('finds what the code uses, with places', () => {
  const js = findCalls('pkg', [{ path: 'a.js', text: "const p = require('pkg');\nconst app = p();\n// p.hidden()\napp.del(1);\np.verify(2);" }, { path: 'b.ts', text: "import { sign as s } from 'pkg/sub';\ns(1);" }, { path: 'c.js', text: "const p = require('pkg-other');\np.nope();" }]);
  assert.deepEqual([...js], [['p', ['a.js:2']], ['del', ['a.js:4']], ['verify', ['a.js:5']], ['sign', ['b.ts:2']]]);
  const py = findCalls('pyyaml', [{ path: 'a.py', text: 'import yaml\nfrom yaml import (\n  dump as d,\n)\nyaml.load(x)\nd(x)' }], 'PyPI');
  assert.deepEqual([...py], [['load', ['a.py:5']], ['dump', ['a.py:6']]]);
});

test('follows what a package builds, not what its functions return', () => {
  const used = (name, text, ecosystem) => [...findCalls(name, [{ path: 'a', text }], ecosystem).keys()];
  assert.deepEqual(used('lodash', "const _ = require('lodash');\nconst total = _.sum(list);\ntotal.toFixed(2);"), ['sum']);
  assert.deepEqual(used('axios', "const axios = require('axios');\nconst res = await axios.get(u);\nconst raw = await axios(u);\nuse(res.data, raw.body);"), ['get', 'axios']);
  assert.deepEqual(used('axios', "import axios from 'axios';\nconst api = axios.create();\napi.post(u);"), ['create', 'post']);
  assert.deepEqual(used('express', "import { Router } from 'express';\nconst r = Router();\nr.param(1);"), ['Router', 'param']);
  assert.deepEqual(used('pg', "const { Pool } = require('pg');\nconst db = new Pool();\ndb.query(q);"), ['Pool', 'query']);
  assert.deepEqual(used('requests', 'import requests\ns = requests.Session()\nr = requests.get(u)\ns.mount(a)\nr.json()', 'PyPI'), ['Session', 'get', 'mount']);
});

test('stays fast on large and malformed code', () => {
  const repeat = (n, line) => Array.from({ length: n }, (_, i) => line(i)).join('');
  const files = [
    repeat(5000, (i) => `const v${i} = _.sum(list${i});\n`), repeat(5000, (i) => `const v${i} = _.chain(list${i});\n`), repeat(2000, (i) => `const v${i} = _.create(x);\n`),
    repeat(16000, () => 'const { a\n'), repeat(16000, () => 'import a\n'), `import a${' '.repeat(50000)}b`, 'a'.repeat(300000),
  ].map((text, i) => ({ path: `${i}.js`, text: `const _ = require('lodash');\n${text}` }));
  const started = performance.now();
  assert.equal(findCalls('lodash', files).has('sum'), true);
  // Takes well under a second. Before the names were limited, one of these files took over 20.
  assert.ok(performance.now() - started < 4000);
});

test('never calls an upgrade safe when it could not tell', () => {
  const run = (text, code, lines = ['2.0.0']) => compareChanges({ releases: readReleases(text), from: '1.0.0', to: '3.0.0', lines, versions: npm, calls: new Map(code.map((c) => [c, ['a.js:1']])), source: null });
  const log = '## 2.0.0\n- Removed `old()`, use `verify()` instead\n## 1.0.0\n- Removed `ancient()`';
  assert.equal(run(log, ['old']).status, 'touches');
  assert.deepEqual(run(log, ['old']).changes[0].uses, [{ name: 'old', places: ['a.js:1'], more: 0 }]);
  assert.equal(run(log, ['verify']).status, 'quiet', 'the replacement is not what broke');
  assert.equal(run(log, ['ancient']).status, 'quiet', 'releases already installed do not count');
  assert.equal(run(log, []).status, 'unknown');
  assert.equal(run(log, ['verify'], ['2.0.0', '3.0.0']).status, 'unknown');
  assert.equal(run('## 9.0.0\n- Removed `old()`', ['old']).status, 'unknown');
  assert.equal(run('## 2.0.0\n- faster', ['old']).status, 'unknown');
});

test('reads a page that Produck cut short, wherever the cut falls', () => {
  const project = eval(projectPage);
  const markdown = 'a "quoted" \\ back\u0001 end';
  const full = JSON.stringify({ data: { markdown, n: 1 } });
  assert.deepEqual(project({ data: { markdown } }), { text: markdown, cut: false });
  assert.deepEqual(project(full), { text: markdown, cut: false });
  for (let i = 0; i < full.length; i++) assert.ok(markdown.startsWith(project(full.slice(0, i)).text));
});

test('falls back to GitHub for the changelog, and stays honest when nothing loads', async (t) => {
  const log = '## 2.0.0\n- Removed `old()`\n## 1.0.0\n- first';
  let up = true;
  const asked = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    asked.push(String(url));
    if (!up) return new Response('', { status: 404 });
    if (String(url).includes('deps.dev')) return Response.json({ links: [{ label: 'SOURCE_REPO', url: 'git+https://github.com/o/r.js.git' }] });
    return new Response(log, { status: String(url) === 'https://raw.githubusercontent.com/o/r.js/HEAD/CHANGELOG.md' ? 200 : 404 });
  });
  const router = { callMany: async (_, calls) => calls.map(() => ({ ok: false, status: 503 })) };
  const finding = () => ({ name: 'pkg', version: '1.0.0', ecosystem: 'npm', direct: true, tier: 'fix-now', release: { version: '2.0.0', lines: ['2.0.0'] } });
  const options = { versionsOf: () => npm, code: [{ path: 'a.js', text: "import { old } from 'pkg';\nold();" }], python: [], retry: { sleep: async () => {} } };
  const [good, same, bad] = [finding(), { ...finding(), release: { version: '1.0.1', lines: [] } }, finding()];
  await addBreaking(router, [good, same], options);
  assert.equal(good.breaking.status, 'touches');
  assert.equal(good.breaking.provider, 'GitHub');
  assert.ok(asked.length <= 4, 'stops at the first changelog it finds');
  assert.equal(same.breaking, undefined, 'only breaking releases are checked');
  up = false;
  await addBreaking(router, [bad], options);
  assert.equal(bad.breaking.status, 'unknown');
  const draft = draftIssue({ id: 'npm:pkg', title: 'pkg', findings: [{ ...good, fix: 'x', reasons: ['r'], advisories: [{ ids: ['GHSA-1'], url: 'u', severity: 'high', epss: 0, summary: 's' }] }] });
  assert.match(draft.body, /old in a\.js:2/);
});
