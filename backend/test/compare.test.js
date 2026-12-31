import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compareScans } from '../src/compare.js';
import { EXPORTS } from '../src/export.js';
import { loadRepo, parseRepo } from '../src/repo.js';

const result = (installed, findings, extra = {}) => ({
  repo: 'o/r', scannedAt: '2026-01-01T00:00:00.000Z', commit: null, ref: null, folder: null, installed: { npm: installed }, gaps: [], packages: installed.length, unchecked: 0, skipped: 0, notes: [], lockfiles: ['package-lock.json'],
  vulnerable: findings.length, advisories: findings.flatMap((f) => f[2]).length,
  groups: findings.map(([name, tier, ids]) => ({ id: name, title: name, tier, severity: 'high', score: 80, findings: [{ name, ecosystem: 'npm', version: '1.0.0', tier, fix: 'x', reasons: ['r'], advisories: ids.map((id) => ({ ids: [id].flat(), url: 'https://osv.dev/x', severity: 'high', score: 80, summary: 's' })) }] })),
  ...extra,
});
const before = result(['a@1.0.0', 'b@1.0.0'], [['a', 'fix-now', ['CVE-1', 'CVE-2']], ['b', 'watch', ['CVE-3']]]);
const names = (list) => list.map((p) => p.name);

test('confirms a fix only when the second scan checked the package', () => {
  const good = compareScans(before, result(['a@2.0.0', 'b@1.0.0'], [['b', 'watch', [['GHSA-3', 'CVE-3']]]]));
  assert.equal(good.status, 'confirmed');
  assert.deepEqual([names(good.fixed), names(good.left), good.fixed[0].from, good.fixed[0].to], [['a'], ['b'], ['1.0.0'], ['2.0.0']]);
  const missed = compareScans(before, result(['a@2.0.0', 'b@1.0.0'], [['b', 'watch', ['CVE-3']]], { gaps: ['npm:a'] }));
  assert.deepEqual([missed.status, names(missed.fixed), names(missed.unknown)], ['unsure', [], ['a']]);
  const gone = compareScans(before, result([], [], { installed: { PyPI: ['z@1'] } }));
  assert.deepEqual([gone.status, names(gone.unknown)], ['unsure', ['a', 'b']], 'the lockfile itself is missing');
});

test('says what is left, what is new and when nothing changed', () => {
  assert.equal(compareScans(before, before).status, 'unchanged');
  const half = compareScans(before, result(['a@1.5.0'], [['a', 'fix-now', ['CVE-2']]]));
  assert.deepEqual([half.status, half.left[0].remaining, half.left[0].threats, half.fixed[0].to], ['open', 1, 2, []]);
  const swapped = compareScans(before, result(['a@2.0.0', 'c@1.0.0'], [['c', 'fix-now', ['CVE-9']]]));
  assert.deepEqual([swapped.status, names(swapped.added)], ['new', ['c']], 'a new urgent problem is not a confirmed fix');
  assert.doesNotMatch(swapped.title, /still/);
  assert.throws(() => compareScans(before, { ...before, repo: 'o/other' }), /different repos/);
});

test('the title never says more than the second scan showed', () => {
  const first = result(['a@1.0.0'], [['a', 'schedule', ['CVE-1', 'CVE-2']]]);
  const title = (installed, findings, extra) => compareScans(first, result(installed, findings, extra)).title;
  assert.equal(title(['a@2.0.0'], []), 'Fix confirmed for 1 package');
  assert.equal(title(['a@2.0.0', 'b@1.0.0'], [['b', 'schedule', ['CVE-3']]]), '1 fixed, but 1 package has new threats');
  assert.equal(title(['a@2.0.0', 'b@1.0.0'], [['b', 'fix-now', ['CVE-3']]]), '1 fixed, but 1 package has new threats that need fixing now');
  assert.equal(title(['a@2.0.0'], [['b', 'fix-now', ['CVE-3']], ['c', 'watch', ['CVE-5']]]), '1 fixed, but 2 packages have new threats, 1 to fix now');
  assert.equal(title(['a@2.0.0'], [['a', 'schedule', ['CVE-4']]]), '1 fixed, but 1 package has new threats');
  assert.equal(title(['a@1.5.0'], [['a', 'schedule', ['CVE-2']]]), 'Partly fixed: 1 package still vulnerable');
  assert.equal(title(['a@1.5.0'], [['a', 'fix-now', ['CVE-2']], ['b', 'watch', ['CVE-3']]]), 'Not finished: 1 package still needs fixing now, and 1 package has new threats');
});

test('the proof is part of a Markdown report', () => {
  const after = result(['a@2.0.0'], []);
  const text = EXPORTS.md.write({ ...after, proof: compareScans(before, after) });
  assert.match(text, /Fix confirmed: the urgent package is clear/);
  assert.match(text, /- `a` 1\.0\.0 to 2\.0\.0 \(2 threats gone\)/);
  assert.match(text, /- `b` 1\.0\.0, now removed/);
});

test('reads a local folder without installed packages, and refuses odd branch names', async (t) => {
  const folder = mkdtempSync(join(tmpdir(), 'packtriage-'));
  t.after(() => rmSync(folder, { recursive: true }));
  mkdirSync(join(folder, 'node_modules/x'), { recursive: true });
  mkdirSync(join(folder, 'src'));
  writeFileSync(join(folder, 'package-lock.json'), '{}');
  writeFileSync(join(folder, 'node_modules/x/index.js'), 'hidden');
  writeFileSync(join(folder, 'src/a.js'), 'shown');
  const { commit, locks, sources } = await loadRepo({ folder });
  assert.deepEqual([commit, locks.map((l) => l.path), sources], [null, ['package-lock.json'], [{ path: 'src/a.js', text: 'shown' }]]);
  for (const bad of ['a/b/tree/../x', 'a/b/tree/%E0%A4', 'a/b/tree/x%20y']) assert.throws(() => parseRepo(bad), /branch name/);
});
