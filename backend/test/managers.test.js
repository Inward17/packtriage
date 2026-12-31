import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePnpm, parseYarn } from '../src/lockfile.js';
import { chooseLocks, MANAGERS } from '../src/managers.js';
import { findPythonUsage, parsePipfile, parsePoetry, parseRequirements, parseUv, pep440 } from '../src/python.js';
import { fixFor, fixStep, groupFindings } from '../src/scan.js';

// name@version, then "dev" if it does not ship, "direct" if listed by the project, and what pulls it in.
const brief = (list) => list.map((p) => `${p.name}@${p.version}${p.dev ? ' dev' : ''}${p.direct ? ' direct' : ''} via ${p.via}`).sort();

test('pnpm 9 and pnpm 8 lockfiles give the same answer', () => {
  const expected = ['@s/b@2.0.0 via a', 'a@1.0.0 direct via a', 'd@3.0.0 dev direct via d'];
  assert.deepEqual(brief(parsePnpm({ text: `
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0(react@18.0.0)}
      ws: {specifier: 'workspace:*', version: link:../ws}
    devDependencies:
      d: {specifier: ^3, version: 3.0.0}
packages: {a@1.0.0: {}, '@s/b@2.0.0': {}, d@3.0.0: {}}
snapshots:
  a@1.0.0(react@18.0.0): {dependencies: {'@s/b': 2.0.0}}
  '@s/b@2.0.0': {}
  d@3.0.0: {}
` })), expected);
  assert.deepEqual(brief(parsePnpm({ text: `
lockfileVersion: '6.0'
dependencies:
  a: {specifier: ^1, version: 1.0.0(react@18.0.0)}
devDependencies:
  d: {specifier: ^3, version: 3.0.0}
packages:
  /a@1.0.0(react@18.0.0): {dependencies: {'@s/b': 2.0.0}}
  /@s/b@2.0.0: {}
  /d@3.0.0: {dev: true}
` })), expected);
  assert.throws(() => parsePnpm({ text: 'lockfileVersion: "13.0"' }), /this is 13\.0/);
  assert.throws(() => parsePnpm({ text: 'lockfileVersion: 5.4' }), /6 to 9/);
});

test('Yarn 1 and Yarn 2+ lockfiles give the same answer', () => {
  const manifests = [{ path: 'package.json', text: '{"dependencies":{"a":"^1"},"devDependencies":{"d":"^3"}}' }];
  const expected = ['@s/b@2.0.0 via a', 'a@1.0.0 direct via a', 'd@3.0.0 dev direct via d'];
  const classic = parseYarn({ manifests, text: `# yarn lockfile v1


a@^1, "a@>=0.5 <2":
  version "1.0.0"
  resolved "https://x/a.tgz#1"
  dependencies:
    "@s/b" "^2.0.0"

"@s/b@^2.0.0":
  version "2.0.0"

d@^3:
  version "3.0.0"
` });
  assert.deepEqual(brief(classic), expected);
  assert.equal(classic.classic, true);
  assert.deepEqual(classic.find((p) => p.name === '@s/b').requiredBy, [{ parent: 'a@1.0.0', range: '^2.0.0' }]);
  const berry = parseYarn({ manifests, text: `
__metadata:
  version: 8

"a@npm:^1":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  dependencies:
    "@s/b": "npm:^2.0.0"

"@s/b@npm:^2.0.0":
  version: 2.0.0
  resolution: "@s/b@npm:2.0.0"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"d@npm:^3":
  version: 3.0.0
  resolution: "d@npm:3.0.0"
` });
  assert.deepEqual(brief(berry), expected);
});

test('uv lockfiles: the project itself is left out, dev groups are marked', () => {
  assert.deepEqual(brief(parseUv({ text: `
version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "flask" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]
[[package]]
name = "flask"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "jinja2", marker = "python_version > '3'" }]
[[package]]
name = "jinja2"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "pytest"
version = "7.0.0"
source = { registry = "https://pypi.org/simple" }
` })), ['flask@2.0.0 direct via flask', 'jinja2@3.0.0 via flask', 'pytest@7.0.0 dev direct via pytest']);
});

test('Poetry lockfiles take direct packages from pyproject.toml', () => {
  const text = `
[[package]]
name = "Flask"
version = "2.0.0"
[package.dependencies]
Jinja2 = ">=3.0,<4.0"
[[package]]
name = "jinja2"
version = "3.0.0"
[[package]]
name = "pytest"
version = "7.0.0"
`;
  const manifests = [{ path: 'pyproject.toml', text: '[tool.poetry.dependencies]\npython = "^3.9"\nflask = "^2"\n[tool.poetry.group.dev.dependencies]\npytest = "*"' }];
  const list = parsePoetry({ text, manifests });
  assert.deepEqual(brief(list), ['flask@2.0.0 direct via flask', 'jinja2@3.0.0 via flask', 'pytest@7.0.0 dev direct via pytest']);
  assert.deepEqual(list.find((p) => p.name === 'jinja2').requiredBy, [{ parent: 'flask@2.0.0', range: '>=3.0,<4.0' }]);
});

test('requirements files: only exact pins are versions, the rest are reported', () => {
  const list = parseRequirements({ files: [
    { path: 'requirements.txt', text: '-r base.txt\n# note\nFlask[async]==2.0.0 ; python_version > "3"\nrequests >= 2.0\nPyYAML===5.3 \\\n    --hash=sha256:abc\nx @ https://e.com/x.whl\ngit+https://e.com/y.git\ndjango==4.*\n' },
    { path: 'requirements-dev.txt', text: 'pytest==7.0.0  # tests\nflask==2.0.0' },
  ] });
  assert.deepEqual(brief(list), ['flask@2.0.0 direct via flask', 'pytest@7.0.0 dev direct via pytest', 'pyyaml@5.3 direct via pyyaml']);
  assert.deepEqual(list.unpinned, ['requests', 'django']);
  assert.deepEqual(brief(parsePipfile({ text: '{"default":{"flask":{"version":"==2.0.0"}},"develop":{"pytest":{"version":"==7.0.0"},"local":{"path":"."}}}' })),
    ['flask@2.0.0 direct via flask', 'pytest@7.0.0 dev direct via pytest']);
});

test('requirements: only whole words mark a development file, and notes are not parents', () => {
  const dev = (path) => parseRequirements({ files: [{ path, text: 'flask==2.0.0\n' }] })[0].dev;
  assert.deepEqual(['requirements-latest.txt', 'requirements/devices.txt', 'requirements.txt'].map(dev), [false, false, false]);
  assert.deepEqual(['requirements-dev.txt', 'requirements/tests.txt', 'requirements_lint.txt', 'requirements.docs.txt'].map(dev), [true, true, true, true]);
  const text = `requests==2.0.0
    # via -r requirements.in
urllib3==1.26.5
    # pinned because of CVE-2021-33503
    # via
    #   requests
    # keep below 2
idna==2.0
    # via requests[socks]
`;
  assert.deepEqual(brief(parseRequirements({ files: [{ path: 'requirements.txt', text }] })), ['idna@2.0 via requests', 'requests@2.0.0 direct via requests', 'urllib3@1.26.5 via requests']);
});

test('a broken Pipfile or pyproject.toml does not stop its lockfile from being read', () => {
  const pipenv = parsePipfile({ text: '{"default":{"flask":{"version":"==2.0.0"}}}', manifests: [{ path: 'Pipfile', text: '[packages' }] });
  const poetry = parsePoetry({ text: '[[package]]\nname = "flask"\nversion = "2.0.0"\n', manifests: [{ path: 'pyproject.toml', text: '[tool' }] });
  for (const list of [pipenv, poetry]) {
    assert.deepEqual(brief(list), ['flask@2.0.0 direct via flask']);
    assert.match(list.note, /not valid TOML/);
  }
});

test('compiled requirements: "# via" comments give the graph', () => {
  const main = `anyio==4.0.0 \\
    --hash=sha256:abc
    # via
    #   httpx
    #   starlette
httpx==0.27.0
    # via app (pyproject.toml)
starlette==0.30.0
    # via -r requirements.in
`;
  const list = parseRequirements({ files: [
    { path: 'requirements.lock', text: main }, { path: 'requirements-dev.lock', text: `${main}pytest==8.0.0\n    # via app (pyproject.toml)\npluggy==1.0\n    # via pytest\n` },
    { path: 'requirements.in.txt', text: 'httpx>=0.2' },
  ] });
  assert.deepEqual(brief(list), ['anyio@4.0.0 via httpx,starlette', 'httpx@0.27.0 direct via httpx', 'pluggy@1.0 dev via pytest', 'pytest@8.0.0 dev direct via pytest', 'starlette@0.30.0 direct via starlette']);
  assert.deepEqual(list.unpinned, []);
});

test('orders Python versions the way PEP 440 does', () => {
  const ordered = ['1.0.dev1', '1.0a1', '1.0b2', '1.0rc1', '1.0', '1.0.post1', '1.0.1', '1.10', '2!0.1'];
  for (let i = 1; i < ordered.length; i++) assert.ok(pep440.compare(ordered[i - 1], ordered[i]) < 0, `${ordered[i - 1]} < ${ordered[i]}`);
  assert.equal(pep440.compare('1.0', '1.0.0'), 0);
  assert.equal(pep440.compare('v1.0-1', '1.0.post1'), 0);
  assert.equal(pep440.valid('not a version'), false);
  assert.equal(pep440.satisfies('3.1', '>=3.0,<4.0'), true);
  assert.equal(pep440.satisfies('4.0', '>=3.0,<4.0'), false);
  assert.equal(pep440.satisfies('4.0', '^3'), null);
});

test('finds Python imports, and never calls a missing one unused', () => {
  const usage = findPythonUsage(['flask', 'pyyaml', 'python-dateutil', 'gunicorn'], ['from flask.views import View\nimport os, yaml as y\n    from dateutil import tz']);
  assert.deepEqual([...usage.values()], ['imported', 'imported', 'imported', 'unknown']);
});

test('matches advisories only within the same ecosystem', () => {
  const affected = [{ ecosystem: 'PyPI', name: 'Flask_X', ranges: [[{ introduced: '0' }, { fixed: '2.0.0.post1' }]] }];
  assert.equal(fixFor('2.0.0', 'flask-x', affected, 'PyPI'), '2.0.0.post1');
  assert.equal(fixFor('1.0.0', 'Flask_X', affected, 'npm'), null);
});

test('gives the right command for each package manager', () => {
  const p = { name: 'x', version: '1.0.0', target: '1.2.0', direct: false, via: ['a'], requiredBy: [{ parent: 'a@1.0.0', range: null }] };
  assert.equal(fixStep({ ...p, manager: 'uv' }), 'uv lock --upgrade-package x  (if it stays on the old version, upgrade a)');
  assert.equal(fixStep({ ...p, manager: 'uv', direct: true }), 'uv add "x>=1.2.0,<2"');
  assert.equal(fixStep({ ...p, manager: 'pnpm', direct: true, dev: true }), 'pnpm add -D x@1');
  assert.match(fixStep({ ...p, manager: 'yarn', classic: true, requiredBy: [{ parent: 'a@1.0.0', range: '^1.0.0' }] }), /^Delete the x entry/);
  assert.match(fixStep({ ...p, manager: 'poetry', requiredBy: [{ parent: 'a@1.0.0', range: '>=1.0,<1.1' }] }), /^Upgrade a@1\.0\.0/);
  assert.match(fixStep({ ...p, manager: 'pip', direct: true, target: '2.0' }), /^Set x==2\.0.*breaking/);
});

test('picks one lockfile per language and keeps their groups apart', () => {
  const file = (path) => ({ path, text: '' });
  const { locks, others } = chooseLocks(
    [file('web/package-lock.json'), file('yarn.lock'), file('docs/uv.lock'), file('requirements/base.txt'), file('requirements-dev.txt')], [file('package.json')]);
  assert.deepEqual(locks.map((l) => [l.manager, l.path]), [['yarn', 'yarn.lock'], ['pip', 'requirements-dev.txt, requirements/base.txt']]);
  assert.equal(locks[1].files.length, 2);
  assert.deepEqual(others, ['web/package-lock.json', 'docs/uv.lock']);
  const f = (manager) => ({ name: 'redis', manager, tier: 'watch', via: ['redis'], direct: true, severity: 'high', epss: 0 });
  assert.equal(groupFindings([f('npm'), f('uv')]).length, 2);
});

test('every manager gives a fix for direct and indirect packages', () => {
  for (const manager of Object.keys(MANAGERS)) {
    for (const direct of [true, false]) {
      const fix = fixStep({ name: 'x', version: '1.0.0', target: '1.2.0', direct, dev: false, via: ['a'], requiredBy: [{ parent: 'a@1.0.0', range: null }], manager });
      assert.match(fix, /\bx\b/, `${manager} direct=${direct}`);
    }
  }
});

test('poetry.lock keeps both versions when a package is locked twice', () => {
  const text = `
[[package]]
name = "app-dep"
version = "1.0"
[package.dependencies]
numpy = ">=2.0"
[[package]]
name = "numpy"
version = "1.26.4"
[[package]]
name = "numpy"
version = "2.1.0"
`;
  const manifests = [{ path: 'pyproject.toml', text: '[tool.poetry.dependencies]\napp-dep = "*"\n' }];
  const list = MANAGERS.poetry.parse({ text, manifests });
  assert.deepEqual(list.filter((p) => p.name === 'numpy').map((p) => [p.version, p.via.join()]), [['1.26.4', ''], ['2.1.0', 'app-dep']]);
});

test('Pipfile.lock marks only what the Pipfile lists as direct', () => {
  const text = JSON.stringify({ default: { flask: { version: '==2.0.0' }, werkzeug: { version: '==2.0.0' } }, develop: { pytest: { version: '==7.0.0' } } });
  const manifests = [{ path: 'Pipfile', text: '[packages]\nFlask = "*"\n[dev-packages]\npytest = "*"\n' }];
  assert.deepEqual(MANAGERS.pipenv.parse({ text, manifests }).map((p) => [p.name, p.direct, p.via.join()]), [['flask', true, 'flask'], ['werkzeug', false, ''], ['pytest', true, 'pytest']]);
  assert.ok(MANAGERS.pipenv.parse({ text, manifests: [] }).every((p) => p.direct));
});
