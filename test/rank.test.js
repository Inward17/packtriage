import test from 'node:test';
import assert from 'node:assert/strict';
import { compareFindings, mergeAdvisories, rank } from '../src/rank.js';

const adv = (over = {}) => ({
  ids: ['GHSA-1'], sources: ['osv'], severity: 'high', epss: null, fixedIn: '2.0.0', summary: 's', url: 'u', ...over,
});
const tier = (over) => rank({ dev: false, usage: 'imported', advisories: [adv()], ...over }).tier;

test('fix-now needs runtime, imported, serious and fixable', () => {
  assert.equal(tier({}), 'fix-now');
  assert.equal(tier({ dev: true }), 'watch');
  assert.equal(tier({ usage: 'not-found' }), 'watch');
  assert.equal(tier({ usage: 'unknown' }), 'schedule');
  assert.equal(tier({ advisories: [adv({ fixedIn: null })] }), 'schedule');
  assert.equal(tier({ advisories: [adv({ severity: 'low' })] }), 'schedule');
  assert.equal(tier({ advisories: [adv({ severity: 'low', epss: 0.95 })] }), 'fix-now');
});

test('a fix for a minor advisory does not make a serious one fixable', () => {
  assert.equal(tier({ advisories: [adv({ fixedIn: null }), adv({ ids: ['GHSA-2'], severity: 'low' })] }), 'schedule');
});

test('merges advisories linked by a third one, keeping the best data', () => {
  const merged = mergeAdvisories([
    adv({ ids: ['GHSA-1'], fixedIn: null, severity: 'moderate' }),
    adv({ ids: ['CVE-1'], sources: ['github'], epss: 0.5 }),
    adv({ ids: ['GHSA-1', 'CVE-1'], severity: 'critical', fixedIn: null }),
    adv({ ids: ['GHSA-9'] }),
  ]);
  assert.equal(merged.length, 2);
  const first = merged.find((a) => a.ids.includes('CVE-1'));
  assert.equal(first.severity, 'critical');
  assert.equal(first.epss, 0.5);
  assert.equal(first.fixedIn, '2.0.0');
  assert.deepEqual(first.sources.sort(), ['github', 'osv']);
});

test('sorts by tier, then severity, then exploit likelihood', () => {
  const f = (name, t, severity, epss = 0) => ({ name, tier: t, severity, epss });
  const sorted = [f('a', 'watch', 'critical'), f('b', 'fix-now', 'high', 0.1), f('c', 'fix-now', 'high', 0.9), f('d', 'fix-now', 'critical')]
    .sort(compareFindings).map((x) => x.name);
  assert.deepEqual(sorted, ['d', 'c', 'b', 'a']);
});
