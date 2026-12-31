import test from 'node:test';
import assert from 'node:assert/strict';
import { draftIssue, issueUrl } from '../src/issue.js';
import { findUsage, parseRepo, untar } from '../src/repo.js';
import { fixFor, fixStep, groupFindings } from '../src/scan.js';

test('accepts repo names and URLs, rejects everything else', () => {
  assert.deepEqual(parseRepo('a/b.js'), { owner: 'a', repo: 'b.js' });
  assert.deepEqual(parseRepo(' https://github.com/a/b.git '), { owner: 'a', repo: 'b' });
  assert.deepEqual(parseRepo('https://github.com/a/b/tree/fix/x?y=1'), { owner: 'a', repo: 'b', ref: 'fix/x' });
  assert.deepEqual(parseRepo('https://github.com/a/b/blob/main/x.js'), { owner: 'a', repo: 'b' });
  for (const bad of ['', 'a', 'a/..', '../b', 'https://evil.com/a/b', 'a b/c']) assert.throws(() => parseRepo(bad), /owner\/name/);
});

test('reads tar entries, including long paths', () => {
  const entry = (name, type, text) => {
    const head = Buffer.alloc(512);
    head.write(name);
    head.write(Buffer.byteLength(text).toString(8).padStart(11, '0'), 124);
    head.write(type, 156);
    const body = Buffer.alloc(Math.ceil(Buffer.byteLength(text) / 512) * 512);
    body.write(text);
    return Buffer.concat([head, body]);
  };
  const long = `root/${'d'.repeat(150)}/é.js`;
  let record = ` path=${long}\n`;
  const size = Buffer.byteLength(record) + 3;
  record = `${size}${record}`;
  assert.equal(Buffer.byteLength(record), size);
  const tar = Buffer.concat([entry('g', 'g', 'x'), entry('root/a.js', '0', 'one'), entry('x', 'x', record), entry('cut', '0', 'two'), Buffer.alloc(1024)]);
  assert.deepEqual([...untar(tar)].map((f) => [f.path, f.text()]), [['root/a.js', 'one'], [long, 'two']]);
});

test('separates imported, mentioned and unused packages', () => {
  const usage = findUsage(['alpha', '@s/beta', 'gamma', 'delta', 'epsilon', 'zeta'],
    ["import x from 'alpha/sub';\nconst y = require('@s/beta');\nawait import(\"gamma\");", "plugins: ['delta']"],
    ['{"scripts":{"build":"epsilon run"},"dependencies":{"zeta":"1"}}']);
  assert.deepEqual([...usage.values()], ['imported', 'imported', 'imported', 'unknown', 'unknown', 'not-found']);
});

test('picks the fix from the range that covers the installed version', () => {
  const affected = [{ name: 'x', ranges: [[{ introduced: '2.0.0' }, { fixed: '2.5.0' }], [{ introduced: '0' }, { fixed: '1.4.0' }]] }];
  assert.equal(fixFor('1.0.0', 'x', affected), '1.4.0');
  assert.equal(fixFor('2.1.0', 'x', affected), '2.5.0');
  assert.equal(fixFor('1.0.0', 'x', [{ name: 'x', ranges: [[{ introduced: '0' }]] }]), null);
  assert.equal(fixFor('1.0.0', 'x', [{ name: 'other', ranges: [[{ introduced: '0' }, { fixed: '9.0.0' }]] }]), null);
});

test('tells direct, updatable and blocked fixes apart', () => {
  const p = { name: 'x', version: '1.0.0', direct: false, target: '1.2.0' };
  assert.match(fixStep({ ...p, direct: true, requiredBy: [] }), /^npm install x@1$/);
  assert.match(fixStep({ ...p, version: '0.21.0', target: '0.36.0', direct: true, requiredBy: [] }), /^npm install x@0\.36  \(breaking/);
  assert.match(fixStep({ ...p, direct: true, target: '2.0.0', requiredBy: [] }), /breaking/);
  assert.equal(fixStep({ ...p, requiredBy: [{ parent: 'a@1.0.0', range: '^1.0.0' }] }), 'npm update x');
  assert.match(fixStep({ ...p, requiredBy: [{ parent: 'a@1.0.0', range: '1.0.0' }] }), /^Upgrade a@1\.0\.0/);
  assert.match(fixStep({ ...p, target: null, requiredBy: [] }), /No fixed version/);
});

test('groups packages under the dependency that brings them in', () => {
  const f = (name, tier, via, direct = false) => ({ name, tier, via, direct, severity: 'high', epss: 0 });
  const groups = groupFindings([f('q', 'fix-now', ['a']), f('a', 'schedule', ['a'], true), f('m', 'watch', ['d'])]);
  assert.deepEqual(groups.map((g) => [g.title, g.tier, g.findings.length]), [['a', 'fix-now', 2], ['d', 'watch', 1]]);
  assert.equal(groupFindings([f('shared', 'watch', ['a', 'b', 'c', 'd'])])[0].title, 'shared');
});

test('issue drafts cannot notify people or inject markup', () => {
  const draft = draftIssue({ id: 'npm:a', title: 'a', findings: [{ name: 'a', version: '1.0.0', fix: 'npm install a@2.0.0', reasons: ['r'],
    advisories: [{ ids: ['GHSA-1'], url: 'https://osv.dev/x', severity: 'high', epss: 1, summary: '@someone <img src=x> [l](http://e)' }] }] });
  assert.ok(!draft.body.includes('@someone'));
  assert.ok(!draft.body.includes('<img'));
  assert.ok(!draft.body.includes(' [l](http'));
  assert.ok(draft.body.includes('<!-- packtriage:npm:a -->'));
  assert.equal(new URL(issueUrl('o/r', draft)).searchParams.get('body'), draft.body);
});
