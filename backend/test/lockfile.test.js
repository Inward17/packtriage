import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLockfile } from '../src/lockfile.js';

const lock = (packages) => JSON.stringify({ lockfileVersion: 3, packages });
const find = (list, name, version) => {
  const { requiredBy, direct, ...rest } = list.find((p) => p.name === name && (!version || p.version === version));
  return rest;
};

test('traces transitive packages to direct dependencies, respecting nesting', () => {
  const list = parseLockfile(lock({
    '': { dependencies: { a: '1' }, devDependencies: { d: '1' } },
    'node_modules/a': { version: '1.0.0', dependencies: { q: '1' } },
    'node_modules/a/node_modules/q': { version: '1.0.0' },
    'node_modules/d': { version: '1.0.0', dev: true, dependencies: { q: '2' } },
    'node_modules/q': { version: '2.0.0', dev: true },
  }));
  assert.deepEqual(find(list, 'q', '1.0.0'), { name: 'q', version: '1.0.0', dev: false, via: ['a'] });
  assert.deepEqual(find(list, 'q', '2.0.0'), { name: 'q', version: '2.0.0', dev: true, via: ['d'] });
});

test('records direct packages and the ranges their parents accept', () => {
  const [a, q] = parseLockfile(lock({
    '': { dependencies: { a: '1' } },
    'node_modules/a': { version: '1.0.0', dependencies: { q: '^1.2.0' } },
    'node_modules/q': { version: '1.2.0' },
  }));
  assert.equal(a.direct, true);
  assert.equal(q.direct, false);
  assert.deepEqual(q.requiredBy, [{ parent: 'a@1.0.0', range: '^1.2.0' }]);
});

test('same version at a dev and a runtime path counts as runtime, without the dev tool', () => {
  const list = parseLockfile(lock({
    '': { dependencies: { a: '1' }, devDependencies: { d: '1' } },
    'node_modules/a': { version: '1.0.0' },
    'node_modules/d': { version: '1.0.0', dev: true, dependencies: { a: '1' } },
    'node_modules/d/node_modules/a': { version: '1.0.0', dev: true },
  }));
  assert.deepEqual(find(list, 'a'), { name: 'a', version: '1.0.0', dev: false, via: ['a'] });
});

test('handles cycles, scopes, aliases and workspaces', () => {
  const list = parseLockfile(lock({
    '': { workspaces: ['apps/web'] },
    'apps/web': { version: '1.0.0', dependencies: { '@s/x': '1', alias: 'npm:real@1' } },
    'node_modules/web': { resolved: 'apps/web', link: true },
    'node_modules/@s/x': { version: '1.0.0', dependencies: { y: '1' } },
    'node_modules/y': { version: '1.0.0', dependencies: { '@s/x': '1' } },
    'node_modules/alias': { name: 'real', version: '1.0.0' },
  }));
  assert.deepEqual(list.map((p) => p.name).sort(), ['@s/x', 'real', 'y']);
  assert.deepEqual(find(list, 'y').via, ['@s/x']);
  assert.deepEqual(find(list, 'real').via, ['alias']);
});

test('rejects unusable lockfiles clearly', () => {
  assert.throws(() => parseLockfile('nope'), /not valid JSON/);
  assert.throws(() => parseLockfile('{"lockfileVersion":1,"dependencies":{}}'), /lockfileVersion 2 or 3/);
});
