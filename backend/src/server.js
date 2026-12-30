import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { EXPORTS } from './export.js';
import { draftIssue, findExisting, issueUrl } from './issue.js';
import { connect, Router } from './produck.js';
import { parseRepo } from './repo.js';
import { CallError } from './retry.js';
import { scan } from './scan.js';

const PORT = Number(process.env.PORT) || 4310;
// Docker sets HOST, because a container cannot be reached on its own 127.0.0.1.
const HOST = process.env.HOST === '0.0.0.0' ? '0.0.0.0' : '127.0.0.1';
// Any port, because Docker can publish this one under another number.
const LOCAL = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/;
const page = await readFile(new URL('../../frontend/index.html', import.meta.url));
const simulateDown = process.env.PACKTRIAGE_SIMULATE_DOWN?.split(',') ?? [];

// Latest result per repo, so drafting an issue uses exactly what was shown.
const results = new Map();
const remember = (result) => {
  results.delete(result.repo);
  results.set(result.repo, result);
  if (results.size > 20) results.delete(results.keys().next().value);
};
const routes = {};
let scanning = false;

const json = (res, status, data) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
};

async function withRouter(log, fn, { signal, aborted = new Promise(() => {}) } = {}) {
  const tools = await connect();
  try {
    signal?.throwIfAborted();
    // Closing the connection below also drops the calls still in flight.
    return await Promise.race([aborted, fn(new Router(tools, { log, simulateDown, routes, signal }))]);
  } finally {
    await tools.close().catch(() => {});
  }
}

async function handleScan(url, res) {
  const target = parseRepo(url.searchParams.get('repo') ?? '');
  if (scanning) throw new CallError('Another scan is still running. Try again in a minute', { status: 409 });
  scanning = true;
  // The page was closed or the scan cancelled: stop spending Produck credits and let the next scan start.
  const stop = new AbortController();
  const { signal } = stop;
  const aborted = new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
  aborted.catch(() => {});
  res.on('close', () => stop.abort());
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
  const send = (event, data) => signal.aborted || res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  try {
    const result = await Promise.race([aborted, withRouter((entry) => send('call', entry), (router) =>
      scan(target, { router, progress: (text, extra) => {
        if (extra?.result) remember(extra.result);
        send('progress', { text, ...extra });
      } }), { signal, aborted })]);
    remember(result);
    send('result', result);
  } catch (error) {
    if (!(error instanceof CallError) && !signal.aborted) console.error(error);
    send('failed', { message: error.message });
  } finally {
    scanning = false;
    res.end();
  }
}

async function handleIssue(url, res) {
  const repo = url.searchParams.get('repo');
  const group = results.get(repo)?.groups.find((g) => g.id === url.searchParams.get('group'));
  if (!group) throw new CallError('Scan this repo again first', { status: 404 });
  const calls = [];
  const lookup = await withRouter((entry) => calls.push(entry), (router) => findExisting(repo, group, router));
  const draft = draftIssue(group);
  json(res, 200, { ...draft, ...lookup, url: issueUrl(repo, draft), calls });
}

function handleExport(url, res) {
  const format = url.searchParams.get('format');
  if (!Object.hasOwn(EXPORTS, format)) throw new CallError('Choose md, csv or json', { status: 400 });
  const result = results.get(url.searchParams.get('repo'));
  if (!result) throw new CallError('Scan this repo again first', { status: 404 });
  res.writeHead(200, { 'Content-Type': EXPORTS[format].type, 'X-Content-Type-Options': 'nosniff' });
  res.end(EXPORTS[format].write(result));
}

createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    // Other websites must not be able to spend the user's Produck credits.
    const site = req.headers['sec-fetch-site'];
    const foreign = !LOCAL.test(req.headers.host) || (url.pathname.startsWith('/api/') && site !== 'same-origin');
    if (foreign) return json(res, 403, { message: 'Open PackTriage from this computer' });
    if (req.method !== 'GET') return json(res, 405, { message: 'Not allowed' });
    if (url.pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      });
      return res.end(page);
    }
    if (url.pathname === '/api/scan') return await handleScan(url, res);
    if (url.pathname === '/api/issue') return await handleIssue(url, res);
    if (url.pathname === '/api/export') return handleExport(url, res);
    json(res, 404, { message: 'Not found' });
  } catch (error) {
    if (!(error instanceof CallError)) console.error(error);
    if (!res.headersSent) json(res, error.status >= 400 ? error.status : 500, { message: error.message });
    else res.end();
  }
}).listen(PORT, HOST, () => console.log(`PackTriage is running at http://localhost:${PORT}`));

// In a container Node is process 1, which ignores these signals unless they are handled.
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(0));
