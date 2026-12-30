import { gunzipSync } from 'node:zlib';
import { CallError, withRetry } from './retry.js';

const MAX_DOWNLOAD = 60 * 1024 * 1024;
const MAX_UNPACKED = 400 * 1024 * 1024;
const SOURCE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/;
const SKIP = /(?:^|\/)(?:node_modules|dist|build|vendor|\.yarn)\//;
const TEST = /(?:^|\/)(?:tests?|__tests__|__mocks__|spec|e2e|examples?|benchmarks?)\/|\.(?:test|spec)\.[^/]+$/;

export function parseRepo(input) {
  const match = /^(?:https?:\/\/(?:www\.)?github\.com\/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:[/?#].*)?$/.exec(String(input).trim());
  if (!match || /^\.+$/.test(match[2])) throw new CallError('Enter a GitHub repo as owner/name or its URL', { status: 400 });
  return { owner: match[1], repo: match[2] };
}

/** Fetch with the app's error type, so withRetry knows what is worth retrying. */
export async function request(url, options = {}) {
  let response;
  try {
    response = await fetch(url, { signal: AbortSignal.timeout(60_000), headers: { 'User-Agent': 'patchfirst' }, ...options });
  } catch (error) {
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

/** Download a public repo and return its lockfile and shipped source. */
export async function loadRepo({ owner, repo }, retry) {
  const archive = await withRetry(async () => {
    let response;
    try {
      response = await request(`https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`);
    } catch (error) {
      if (error.status === 404) throw new CallError(`${owner}/${repo} was not found, or it is private. PatchFirst reads public repos only`, { status: 404 });
      throw error;
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > MAX_DOWNLOAD) throw new CallError('This repo is too large to scan (over 60 MB compressed)', { status: 413 });
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }, retry);

  let tar;
  try {
    tar = gunzipSync(archive, { maxOutputLength: MAX_UNPACKED });
  } catch (error) {
    throw new CallError('This repo is too large to scan, or its download was damaged', { status: 413, cause: error });
  }

  const lockfiles = [];
  const sources = [];
  const manifests = [];
  let otherLock = null;
  for (const file of untar(tar)) {
    const path = file.path.slice(file.path.indexOf('/') + 1);
    if (SKIP.test(path)) continue;
    const name = path.slice(path.lastIndexOf('/') + 1);
    if (name === 'package-lock.json') lockfiles.push({ path, text: file.text() });
    else if (name === 'package.json') manifests.push(file.text());
    else if (name === 'yarn.lock' || name === 'pnpm-lock.yaml') otherLock ??= name;
    else if (SOURCE.test(path) && !TEST.test(path)) sources.push(file.text());
  }
  lockfiles.sort((a, b) => a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path));
  if (!lockfiles.length) {
    throw new CallError(otherLock
      ? `This repo uses ${otherLock}. PatchFirst reads package-lock.json only`
      : 'No package-lock.json in this repo, so installed versions are unknown', { status: 422 });
  }
  return { lockfile: lockfiles[0], otherLockfiles: lockfiles.slice(1).map((l) => l.path), sources, manifests };
}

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
      const { dependencies, devDependencies, peerDependencies, optionalDependencies, name, ...rest } = JSON.parse(text);
      return JSON.stringify(rest);
    } catch {
      return text;
    }
  });
  const mentioned = (name) => {
    const short = name.slice(name.indexOf('/') + 1);
    return scripts.some((s) => s.includes(short)) || sources.some((s) => s.includes(name));
  };
  return new Map(names.map((name) => [name, imported.has(name) ? 'imported' : mentioned(name) ? 'unknown' : 'not-found']));
}
