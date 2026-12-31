import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { CallError, isRetryable, withRetry } from './retry.js';

const MCP_URL = 'https://agentic.tryproduck.com/mcp';
const CALL_TIMEOUT_MS = 8000;
const ROUTES_MS = 60 * 60 * 1000;

// What the app needs, described for Produck's search. Route IDs are never hardcoded.
const NEEDS = {
  vulnerabilities: { provider: 'osv', query: 'query vulnerabilities for a package version', method: 'POST', path: /\/query$/ },
  issues: { provider: 'github', query: 'list repository issues', method: 'GET', path: /\/repos\/\{owner\}\/\{repo\}\/issues$/ },
  tavily: { provider: 'tavily', query: 'web search', method: 'POST', path: /^\/search$/ },
  reader: { provider: 'firecrawl', query: 'scrape', method: 'POST', path: /^\/scrape$/, timeoutMs: 20_000 },
  exa: { provider: 'exa', query: 'web search', method: 'POST', path: /^\/search$/ },
};

// Produck puts the wait in the reply text, not in a header.
const waitFrom = (text) => Number(/retry_after_sec\w*\W+(\d+)/.exec(text)?.[1]) || null;

function parse(text, name) {
  try {
    return JSON.parse(text);
  } catch {
    throw new CallError(`Produck ${name} sent a reply that is not JSON: ${text.slice(0, 200)}`, { status: 400 });
  }
}

/** Open a Produck MCP session and return its two tools, search and execute. */
export async function connect({ apiKey = process.env.PRODUCK_API_KEY, timeoutMs = 60_000 } = {}) {
  if (!apiKey) {
    throw new CallError('PRODUCK_API_KEY is not set. Create a key at https://agentic.tryproduck.com/quickstart', { status: 401 });
  }
  const client = new Client({ name: 'packtriage', version: '0.1.0' });
  const transport = new StreamableHTTPClientTransport(new URL(MCP_URL), {
    requestInit: { headers: { Authorization: `Bearer ${apiKey}` } },
  });

  const wrap = async (fn) => {
    try {
      return await fn();
    } catch (error) {
      if (error instanceof CallError) throw error;
      const status = error.code >= 400 && error.code < 600 ? error.code : null;
      const message = status === 401 || status === 403
        ? 'Produck refused the request: the API key is wrong, or a route needs a connected account'
        : status === 429 ? 'Produck rate limit reached'
          // The reply is a web page from Produck's host, which tells a person nothing.
          : status >= 500 ? `Produck is not available right now (error ${status}). Try again in a few minutes` : `Produck request failed: ${error.message}`;
      throw new CallError(message, { status, retryAfter: waitFrom(error.message), cause: error });
    }
  };

  await wrap(() => client.connect(transport));

  const tool = (name) => (code) => wrap(async () => {
    const reply = await client.callTool({ name, arguments: { code } }, undefined, { timeout: timeoutMs });
    const text = (reply.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n');
    // 400: the router ran and refused the code, so sending it again cannot help.
    if (reply.isError) throw new CallError(`Produck ${name} failed: ${text.slice(0, 300)}`, { status: 400 });
    const data = reply.structuredContent ?? parse(text, name);
    if (data.error) throw new CallError(`Produck ${name} failed: ${JSON.stringify(data.error).slice(0, 300)}`, { status: 400 });
    return data.result;
  });

  return { search: tool('search'), execute: tool('execute'), close: () => client.close() };
}

/**
 * Finds routes with `search` and calls them with `execute`.
 * `simulateDown` lists providers to treat as failing, for demos and tests.
 * Aborting `signal` stops any further calls.
 * Pass the same `routes` object to several routers to share what `search` found for an hour, and any rate limit wait.
 */
export class Router {
  #tools;
  #routes;
  #finding = null;
  #log;
  #down;
  #retry;
  #signal;

  constructor(tools, { log = () => {}, simulateDown = [], retry = {}, routes = {}, signal } = {}) {
    this.#signal = signal;
    this.#tools = tools;
    this.#log = log;
    this.#down = new Set(simulateDown);
    this.#retry = retry;
    this.#routes = routes;
  }

  async #discover() {
    const needs = Object.entries(NEEDS).map(([need, { provider, query }]) => ({ need, provider, query }));
    const started = Date.now();
    const found = await withRetry(() => this.#tools.search(`async () => {
      const needs = ${JSON.stringify(needs)};
      return Promise.all(needs.map(async ({ need, provider, query }) => {
        const { candidates = [] } = await produck.search(query, { provider, limit: 20 });
        return { need, routes: candidates.map((c) => ({ id: c.routeId, method: c.method, path: c.path, auth: c.auth_status })) };
      }));
    }`), this.#retry);
    const routes = {};
    for (const { need, routes: candidates } of found) {
      const { method, path } = NEEDS[need];
      // One route that needs a login makes Produck reject the whole batch, so never pick those.
      routes[need] = candidates.find((c) => c.method === method && path.test(c.path) && c.auth !== 'connect_required')?.id ?? null;
    }
    this.#log({ tool: 'search', provider: 'produck', route: `found ${Object.values(routes).filter(Boolean).length} of ${needs.length} routes`, status: 200, ms: Date.now() - started });
    return routes;
  }

  /** Find the routes, or reuse them. Call it early so the search overlaps other work. */
  routes() {
    const shared = this.#routes;
    if (shared.found && Date.now() - shared.at < ROUTES_MS) return Promise.resolve(shared.found);
    // Share only a finished, complete search: one still running dies with this router's connection.
    this.#finding ??= this.#discover().then((found) => {
      if (!Object.values(found).includes(null)) Object.assign(shared, { found, at: Date.now() });
      return found;
    }).catch((error) => {
      this.#finding = null;
      throw error;
    });
    return this.#finding;
  }

  /**
   * Call one route many times in a single `execute`. Only failed calls are retried.
   * `project` runs inside Produck and must not use outside variables.
   * Returns one { ok, status, data, message } per call, in order.
   */
  async callMany(need, calls, project) {
    if (!calls.length) return [];
    const route = (await this.routes())[need];
    const { provider, timeoutMs = CALL_TIMEOUT_MS } = NEEDS[need];
    if (!route) return calls.map(() => ({ ok: false, status: 404, message: `Produck has no usable ${provider} route` }));

    const results = new Array(calls.length);
    let pending = calls.map((_, i) => i);
    const { sleep = (ms) => new Promise((done) => setTimeout(done, ms)) } = this.#retry;
    const attemptOnce = async (attempt) => {
      // Batches share one limit, so when one is told to wait they all do.
      const hold = (this.#routes.resumeAt ?? 0) - Date.now();
      if (hold > 0) await sleep(hold);
      // Not a CallError, so it is never retried and ends the whole scan.
      this.#signal?.throwIfAborted();
      const started = Date.now();
      let replies;
      if (this.#down.has(provider)) {
        replies = pending.map(() => ({ status: 503, message: 'simulated outage' }));
      } else {
        try {
          replies = await this.#tools.execute(`async () => {
            const project = ${project};
            const calls = ${JSON.stringify(pending.map((i) => calls[i]))};
            return Promise.all(calls.map(async (args) => {
              try {
                // One stuck call would hold up the whole batch, so give up on it early and retry.
                const r = await Promise.race([
                  produck.call({ route_id: ${JSON.stringify(route)}, ...args }),
                  new Promise((_, reject) => setTimeout(() => reject(new Error('no answer within ${timeoutMs / 1000} s')), ${timeoutMs}).unref?.()),
                ]);
                if (r.status >= 200 && r.status < 300) return { status: r.status, data: project(r.body) };
                const text = JSON.stringify(r.body ?? r);
                // When Produck itself refuses a call, the reply has no status.
                return {
                  status: r.status ?? (/rate_limit/.test(text) ? 429 : null),
                  retryAfter: Number(r.headers?.['retry-after'] ?? /retry_after_sec\\w*\\W+(\\d+)/.exec(text)?.[1]) || null,
                  message: String(r.body?.message ?? r.body?.error ?? r.message ?? r.error ?? '').slice(0, 200),
                };
              } catch (e) {
                return { status: null, message: String(e).slice(0, 200) };
              }
            }));
          }`);
        } catch (error) {
          this.#log({ tool: 'execute', provider, route, calls: pending.length, status: error.status, ms: Date.now() - started, attempt, message: error.message });
          throw error;
        }
      }
      replies.forEach((r, k) => {
        results[pending[k]] = { ...r, ok: r.status >= 200 && r.status < 300 };
      });
      const failed = replies.filter((r) => !(r.status >= 200 && r.status < 300));
      this.#log({
        tool: 'execute', provider, route, calls: replies.length, failed: failed.length,
        status: failed.length ? failed[0].status : 200, ms: Date.now() - started, attempt, message: failed[0]?.message,
      });
      pending = pending.filter((i) => !results[i].ok && isRetryable(results[i].status));
      if (pending.length) {
        const waits = pending.map((i) => results[i].retryAfter ?? 0);
        const first = results[pending[0]];
        throw new CallError(first.message || `${provider} failed`, { status: first.status, retryAfter: Math.max(...waits) || null });
      }
    };

    try {
      await withRetry(attemptOnce, {
        ...this.#retry,
        onRetry: ({ wait, error }) => {
          if (error.status !== 429 || Date.now() + wait < (this.#routes.resumeAt ?? 0) + 1000) return;
          this.#routes.resumeAt = Date.now() + wait;
          this.#log({ tool: 'wait', provider, route, status: 200, ms: wait, message: `Rate limited: waiting ${Math.ceil(wait / 1000)} s` });
        },
      });
    } catch (error) {
      if (!(error instanceof CallError)) throw error;
      // The whole batch may have failed before any reply came back.
      for (const i of pending) results[i] ??= { ok: false, status: error.status, message: error.message };
    }
    return results;
  }
}
