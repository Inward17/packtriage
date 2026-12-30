import test from 'node:test';
import assert from 'node:assert/strict';
import { bandOf, explain, scoreOf } from '../src/explain.js';
import { bySeverity } from '../src/rank.js';

test('scoreOf gives the official CVSS score out of 100, newest version first', () => {
  const v31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L';
  assert.equal(scoreOf([v31]), 53);
  assert.equal(scoreOf(['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H']), 98);
  assert.equal(scoreOf([v31, 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N']), 93);
  assert.equal(scoreOf([]), null);
  assert.equal(scoreOf(['CVSS:3.1/nonsense']), null);
  assert.deepEqual([98, 70, 40, 39, null].map(bandOf), ['critical', 'high', 'moderate', 'low', 'unknown']);
});

test('explain uses the most specific weakness, and says nothing when it is not known', () => {
  assert.match(explain(['CWE-20', 'CWE-78']), /commands on your server/);
  assert.equal(explain(['CWE-99999']), null);
  assert.equal(explain([]), null);
});

test('bySeverity sorts by score, using the severity word when there is no score', () => {
  const list = [{ id: 'low', severity: 'low', score: 20 }, { id: 'word', severity: 'high', score: null }, { id: 'top', severity: 'critical', score: 98 }, { id: 'none', severity: 'unknown', score: null }, { id: 'mid', severity: 'moderate', score: 53 }];
  assert.deepEqual(list.sort(bySeverity).map((x) => x.id), ['top', 'word', 'mid', 'low', 'none']);
});
