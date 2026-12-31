import test from 'node:test';
import assert from 'node:assert/strict';
import { connect, Router } from '../src/produck.js';
import { CallError } from '../src/retry.js';

const ROUTES = {
  osv: [{ routeId: 'osv:q', method: 'POST', path: '/v1/query', auth_status: 'public' }],
  github: [{ routeId: 'gh:locked', method: 'GET', path: '/repos/{owner}/{repo}/issues', auth_status: 'connect_required' }],
  tavily: [{ routeId: 'tv:s', method: 'POST', path: '/search', auth_status: 'instant' }],
};

// Really runs the generated code, against a fake `produck`.
const setup = (call, options = {}) => {
  const stats = { searches: 0, executes: 0, log: [] };
  const produck = { search: async (_, { provider }) => ({ candidates: ROUTES[provider] ?? [] }), call };
  const run = (code) => new Function('produck', `return (${code})()`)(produck);
  const tools = {
    search: (code) => { stats.searches++; return run(code); },
    execute: (code) => { stats.executes++; return run(code); },
  };
  return { stats, router: new Router(tools, { log: (e) => stats.log.push(e), retry: { sleep: async () => {} }, ...options }) };
};
const project = '(body) => body.n';

test('retries only the calls that failed, and keeps order', async () => {
  const seen = [];
  const { router, stats } = setup(async ({ route_id, n }) => {
    assert.equal(route_id, 'osv:q');
    seen.push(n);
    return n === 2 && seen.filter((x) => x === 2).length < 3 ? { status: 503, body: {} } : { status: 200, body: { n } };
  });
  const replies = await router.callMany('vulnerabilities', [{ n: 1 }, { n: 2 }, { n: 3 }], project);
  assert.deepEqual(replies.map((r) => r.data), [1, 2, 3]);
  assert.deepEqual(seen, [1, 2, 3, 2, 2]);
  assert.equal(stats.searches, 1);
});

test('does not retry bad requests or an exhausted hourly quota', async () => {
  for (const reply of [{ status: 400, body: { message: 'bad' } }, { status: 403, body: { message: 'API rate limit exceeded' } }]) {
    const { router, stats } = setup(async () => reply);
    const [result] = await router.callMany('tavily', [{}], project);
    assert.equal(result.ok, false);
    assert.equal(result.message, reply.body.message);
    assert.equal(stats.executes, 1);
  }
});

test('waits as long as Produck asks when it refuses calls itself', async () => {
  const waits = [];
  let count = 0;
  const { router } = setup(async () => (count++ ? { status: 200, body: { n: 1 } } : { error: 'rate_limited', retry_after_seconds: 12 }),
    { retry: { sleep: async (ms) => waits.push(ms) } });
  const [reply] = await router.callMany('vulnerabilities', [{}], project);
  assert.equal(reply.data, 1);
  assert.ok(waits[0] >= 12_000 && waits[0] < 13_000);
});

test('never calls a route that needs a login', async () => {
  const { router, stats } = setup(async () => assert.fail('called'));
  const [reply] = await router.callMany('issues', [{}], project);
  assert.equal(reply.status, 404);
  assert.equal(stats.executes, 0);
});

test('reports failure when the whole router is down', async () => {
  const broken = new Router({
    search: async () => [{ need: 'vulnerabilities', routes: [{ id: 'x', method: 'POST', path: '/v1/query', auth: 'public' }] }],
    execute: async () => { throw new CallError('gateway', { status: 502 }); },
  }, { retry: { sleep: async () => {} } });
  const replies = await broken.callMany('vulnerabilities', [{}, {}], project);
  assert.deepEqual(replies.map((r) => [r.ok, r.status]), [[false, 502], [false, 502]]);
});

test('arguments cannot break out of the generated code', async () => {
  const evil = '"}]; throw new Error("escaped"); //`${1}`\u2028';
  const { router } = setup(async ({ body }) => ({ status: 200, body: { n: body } }));
  const [reply] = await router.callMany('vulnerabilities', [{ body: evil }], project);
  assert.equal(reply.data, evil);
});

test('explains a missing key', async () => {
  await assert.rejects(connect({ apiKey: '' }), /PRODUCK_API_KEY is not set/);
});

test('one wait holds back every batch', async () => {
  let clock = 0;
  const realNow = Date.now;
  Date.now = () => clock;
  try {
    const calledAt = [];
    const { router } = setup(async () => {
      calledAt.push(clock);
      return calledAt.length === 1 ? { error: 'rate_limited', retry_after_seconds: 12 } : { status: 200, body: { n: 1 } };
    }, { retry: { sleep: async (ms) => { clock += ms; } } });
    await router.callMany('vulnerabilities', [{}], project);
    clock = 1000; // A second batch that starts during the same wait.
    await router.callMany('vulnerabilities', [{}], project);
    assert.ok(calledAt[2] >= 12_000, `called at ${calledAt[2]}`);
  } finally {
    Date.now = realNow;
  }
});

test('routers share found routes, but not an incomplete search', async () => {
  const routes = {};
  const first = setup(async () => ({ status: 200, body: {} }), { routes });
  await first.router.routes();
  const second = setup(async () => ({ status: 200, body: {} }), { routes });
  await second.router.routes();
  assert.equal(second.stats.searches, 1); // github and exa had no usable route above

  const complete = {};
  const tools = { search: async () => ['vulnerabilities', 'issues', 'tavily', 'exa'].map((need) => ({ need, routes: [
    { id: need, method: need === 'issues' ? 'GET' : 'POST', path: { vulnerabilities: '/v1/query', issues: '/repos/{owner}/{repo}/issues' }[need] ?? '/search', auth: 'public' }] })) };
  await new Router(tools, { routes: complete }).routes();
  const found = await new Router({ search: async () => assert.fail('searched again') }, { routes: complete }).routes();
  assert.equal(found.issues, 'issues');
});

test('a scan does not inherit a route search that is still running', async () => {
  const routes = {};
  new Router({ search: () => new Promise(() => {}) }, { routes }).routes();
  const { router } = setup(async () => ({ status: 200, body: {} }), { routes });
  assert.equal((await router.routes()).vulnerabilities, 'osv:q');
});

test('an aborted scan makes no more calls and does not carry on with partial results', async () => {
  const stop = new AbortController();
  let calls = 0;
  const { router } = setup(async () => { calls++; stop.abort(); return { status: 503, body: {} }; }, { signal: stop.signal });
  await assert.rejects(router.callMany('vulnerabilities', [{ n: 1 }], project), { name: 'AbortError' });
  assert.equal(calls, 1);
});

test('an outage at Produck gives a short message, not its error page', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('<!DOCTYPE html><p>Error code: 503</p>', { status: 503 }));
  await assert.rejects(connect({ apiKey: 'test' }), (error) => error.status === 503 && /not available right now \(error 503\)/.test(error.message) && !error.message.includes('<'));
});
