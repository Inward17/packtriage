import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { gunzip } from 'node:zlib';
import { chooseLocks } from './managers.js';
import { CallError, withRetry } from './retry.js';

const MAX_DOWNLOAD = 60 * 1024 * 1024;
const MAX_UNPACKED = 400 * 1024 * 1024;
const SOURCE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/;
const SKIP = /(?:^|\/)(?:node_modules|dist|build|vendor|\.yarn|\.?venv|site-packages)\//;
const LOCKFILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|uv\.lock|poetry\.lock|Pipfile\.lock|requirements[\w.-]*\.(?:txt|lock)|requirements\/[^/]+\.(?:txt|lock))$/;
const FILES = 'package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, poetry.lock, Pipfile.lock and requirements.txt';
const TEST_FOLDER = /(?:^|\/)(?:tests?|__tests__|__mocks__|spec|e2e|examples?|benchmarks?)\//;
const TEST = /(?:^|\/)(?:tests?|__tests__|__mocks__|spec|e2e|examples?|benchmarks?)\/|\.(?:test|spec)\.[^/]+$|(?:^|\/)(?:test_[^/]*|[^/]*_test|conftest)\.py$/;

/** A branch name that is safe to put in an address. */
export function checkBranch(name) {
  let branch;
  try {
    branch = decodeURIComponent(name);
  } catch {
    branch = '';
  }
  if (!/^[\w@+][\w.@+/-]{0,199}$/.test(branch) || branch.includes('..') || branch.includes('//')) throw new CallError('That branch name cannot be used', { status: 400 });
  return branch;
}

export function parseRepo(input) {
  const match = /^(?:https?:\/\/(?:www\.)?github\.com\/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:[/?#].*)?$/.exec(String(input).trim());
  if (!match || /^\.+$/.test(match[2])) throw new CallError('Enter a GitHub repo as owner/name or its URL', { status: 400 });
  const target = { owner: match[1], repo: match[2] };
  const [, branch] = /^(?:https?:\/\/(?:www\.)?github\.com\/)?[^/]+\/[^/]+\/tree\/([^?#]+?)\/?(?:[?#].*)?$/.exec(String(input).trim()) ?? [];
  return branch ? { ...target, ref: checkBranch(branch) } : target;
}

/** Fetch with the app's error type, so withRetry knows what is worth retrying. */
export async function request(url, { method, signal, timeoutMs = 60_000 } = {}) {
  let response;
  try {
    response = await fetch(url, { method, headers: { 'User-Agent': 'packtriage' }, signal: AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(signal ? [signal] : [])]) });
  } catch (error) {
    signal?.throwIfAborted();
    throw new CallError(`Could not reach ${new URL(url).host}`, { cause: error });
  }
  if (!response.ok) {
    throw new CallError(`${new URL(url).host} answered ${response.status}`, {
      status: response.status, retryAfter: Number(response.headers.get('retry-after')) || null,
    });
  }
  return response;
}

/** Yield { path, text() } for each regular file in an uncompressed tar buffer. */
export function* untar(buffer) {
  const field = (at, from, length) => buffer.toString('utf8', at + from, at + from + length).replace(/\0.*$/s, '');
  let longPath = null;
  for (let at = 0; at + 512 <= buffer.length && buffer[at] !== 0;) {
    const size = parseInt(field(at, 124, 12), 8) || 0;
    const type = String.fromCharCode(buffer[at + 156]);
    const start = at + 512;
    if (type === 'x') {
      // Extended header: records of "<length> <key>=<value>\n", where length counts bytes.
      for (let p = start; p < start + size;) {
        const length = parseInt(buffer.toString('utf8', p, p + 20), 10);
        if (!length) break;
        const record = buffer.toString('utf8', p, p + length - 1);
        const [, key, value] = /^\d+ ([^=]+)=(.*)$/s.exec(record) ?? [];
        if (key === 'path') longPath = value;
        p += length;
      }
    } else if (type !== 'g') {
      const prefix = field(at, 345, 155);
      const path = longPath ?? (prefix ? `${prefix}/` : '') + field(at, 0, 100);
      longPath = null;
      if (type === '0' || type === '\0') yield { path, text: () => buffer.toString('utf8', start, start + size) };
    }
    at = start + Math.ceil(size / 512) * 512;
  }
}

/** Yield { path, text() } for each file in a local folder. Links are not followed. */
function* walk(folder, inside = '') {
  for (const item of readdirSync(join(folder, inside), { withFileTypes: true })) {
    const path = `${inside}${item.name}`;
    if (item.isDirectory()) {
      if (item.name !== '.git' && !SKIP.test(`${path}/`)) yield* walk(folder, `${path}/`);
    } else if (item.isFile()) yield { path, text: () => readFileSync(join(folder, path), 'utf8') };
  }
}

async function* download({ owner, repo, ref }, retry, onSize) {
  const archive = await withRetry(async () => {
    let response;
    try {
      response = await request(`https://codeload.github.com/${owner}/${repo}/tar.gz/${ref ? ref.split('/').map(encodeURIComponent).join('/') : 'HEAD'}`, retry);
    } catch (error) {
      if (error.status === 404 && ref) throw new CallError(`${owner}/${repo} has no public branch called ${ref}${ref.includes('/') ? '. Links to a folder do not work, so link to the repo or a branch' : ''}`, { status: 404 });
      if (error.status === 404) throw new CallError(`${owner}/${repo} was not found, or it is private. PackTriage reads public repos only`, { status: 404 });
      throw error;
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      const before = Math.floor(size / 1e6);
      size += chunk.length;
      if (Math.floor(size / 1e6) > before) onSize(Math.floor(size / 1e6));
      if (size > MAX_DOWNLOAD) throw new CallError('This repo is too large to scan (over 60 MB compressed)', { status: 413 });
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }, retry);

  let tar;
  try {
    tar = await promisify(gunzip)(archive, { maxOutputLength: MAX_UNPACKED });
  } catch (error) {
    throw new CallError('This repo is too large to scan, or its download was damaged', { status: 413, cause: error });
  }

  for (const file of untar(tar)) yield { path: file.path.slice(file.path.indexOf('/') + 1), text: file.text };
  // GitHub writes the commit into the archive's first header.
  return /comment=([0-9a-f]{40})\n/.exec(tar.toString('latin1', 0, 1024))?.[1] ?? null;
}

/** Read a public repo, one of its branches or a local folder, and return its lockfiles and shipped source. */
export async function loadRepo(target, retry, onSize = () => {}) {
  const files = target.folder ? walk(target.folder) : download(target, retry, onSize);
  const lockfiles = [];
  const sources = [];
  const python = [];
  const manifests = [];
  let commit = null;
  for (;;) {
    const { value: file, done } = await files.next();
    if (done) {
      commit = file ?? null;
      break;
    }
    const { path } = file;
    if (SKIP.test(path)) continue;
    if (LOCKFILE.test(path)) TEST_FOLDER.test(path) || lockfiles.push({ path, text: file.text() });
    else if (/(?:^|\/)(?:package\.json|pyproject\.toml|Pipfile)$/.test(path)) manifests.push({ path, text: file.text(), example: TEST_FOLDER.test(path) });
    else if (TEST.test(path)) continue;
    else if (path.endsWith('.py')) python.push({ path, text: file.text() });
    else if (SOURCE.test(path)) sources.push({ path, text: file.text() });
  }
  if (!lockfiles.length) {
    throw new CallError(`No lockfile in this repo, so installed versions are unknown. Create one (for example with npm install or uv lock), commit it, and scan again. PackTriage reads ${FILES}`, { status: 422 });
  }
  return { commit, ...chooseLocks(lockfiles, manifests), sources, python, manifests: manifests.filter((m) => m.path.endsWith('.json') && !m.example).map((m) => m.text) };
}

// Fields that list packages or describe the project. Everything else can name a tool: scripts, babel, jest, lint-staged.
const NOT_CONFIG = new Set(['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'name', 'engines', 'version', 'description', 'keywords',
  'author', 'contributors', 'maintainers', 'license', 'repository', 'homepage', 'bugs', 'funding', 'files', 'main', 'module', 'types', 'typings', 'exports', 'workspaces']);

const packageOf = (specifier) => specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/');

/**
 * Say how the source uses each direct dependency.
 * Anything mentioned but not clearly imported is 'unknown': plugins and CLIs load by name.
 */
export function findUsage(names, sources, manifests) {
  const imported = new Set();
  for (const text of sources) {
    for (const [, specifier] of text.matchAll(/(?:\bfrom|\bimport|\brequire(?:\.resolve)?\s*\(|\bimport\s*\()\s*['"`]([^'"`\n]+)['"`]/g)) {
      imported.add(packageOf(specifier));
    }
  }
  const scripts = manifests.map((text) => {
    try {
      return JSON.stringify(Object.entries(JSON.parse(text)).filter(([key]) => !NOT_CONFIG.has(key)));
    } catch {
      return text;
    }
  });
  const mentioned = (name) => {
    // Whole names only: "ms" is not mentioned by "forms". A scoped tool often runs under its short name.
    const whole = (text) => new RegExp(`(?<![\\w-])${text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`);
    const short = whole(name.startsWith('@types/') ? name : name.slice(name.indexOf('/') + 1));
    const full = whole(name);
    return scripts.some((s) => short.test(s)) || sources.some((s) => s.includes(name) && full.test(s));
  };
  return new Map(names.map((name) => [name, imported.has(name) ? 'imported' : mentioned(name) ? 'unknown' : 'not-found']));
}
