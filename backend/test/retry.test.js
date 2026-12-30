import test from 'node:test';
import assert from 'node:assert/strict';
import { CallError, withRetry } from '../src/retry.js';

const run = async (errors, options = {}) => {
  const waits = [];
  let calls = 0;
  const result = await withRetry(async () => {
    const error = errors[calls++];
    if (error) throw error;
    return 'ok';
  }, { sleep: async (ms) => waits.push(ms), ...options }).catch((e) => e);
  return { result, calls, waits };
};
const http = (status, retryAfter = null) => new CallError(`HTTP ${status}`, { status, retryAfter });

test('retries rate limits, server errors and timeouts, then succeeds', async () => {
  const { result, calls, waits } = await run([http(429, 2), http(503), new CallError('timeout')]);
  assert.equal(result, 'ok');
  assert.equal(calls, 4);
  assert.ok(waits[0] >= 2000 && waits[0] <= 2500);
});

test('does not retry auth errors, bad requests or bugs', async () => {
  for (const error of [http(401), http(403), http(400), new TypeError('bug')]) {
    const { result, calls } = await run([error]);
    assert.equal(result, error);
    assert.equal(calls, 1);
  }
});

test('gives up after the last attempt, or when told to wait too long', async () => {
  assert.equal((await run([http(500), http(500), http(500)], { attempts: 3 })).calls, 3);
  assert.equal((await run([http(429, 3600)])).calls, 1);
});
