import { moduleOf } from './python.js';
import { request } from './repo.js';
import { CallError, withRetry } from './retry.js';

const LIMIT = 6;
const MAX_SHOWN = 5;
const MAX_TEXT = 400_000;
const CACHE_MS = 60 * 60 * 1000;
const CACHE_MAX = 50;
const pages = new Map();
const FILES = ['CHANGELOG.md', 'CHANGES.md', 'HISTORY.md', 'History.md', 'changelog.md', 'CHANGELOG.rst', 'CHANGES.rst', 'HISTORY.rst', 'docs/changelog.md', 'docs/changelog.rst', 'docs/CHANGELOG.md'];

const HEADING = /^(#{1,5}\s+|\*\*)?(?:\\?\[)?(?:(?:version|release)\s+)?(?:@?[a-z][\w./-]*[@ ])?v?(\d+\.\d+(?:\.\d+)?(?:[-.]?(?:alpha|beta|rc|a|b|next|canary|preview|dev|post)[\w.-]*)?)(?![\w.]*\w)/i;
const UNDERLINE = /^\s*(?:={3,}|-{3,}|~{3,}|\^{3,}|\*{3,}|\+{3,})\s*$/;
const BREAKING_TITLE = /breaking|incompatib|migrat|\bremov|dropped|backwards?/i;
const BREAKING_TEXT = /\bbreaking\b|\bno longer\b|\b(?:removed?|removes|drop(?:s|ped)?|renamed?|renames)\b|\bnow (?:throws?|requires?|returns?|rejects?|defaults?|raises?)\b|\bmust now\b/i;
const HOUSEKEEPING = /^(?:chore|docs?|refactor|tests?|ci|build|deps|types?|style)\b[^:]{0,40}:/i;
const NOT_BREAKING = /\bnon-breaking\b|\bnot (?:a )?breaking\b|\bdeprecat/i;

/** Split a changelog into { version, lines }, one for each release heading. */
export function readReleases(text) {
  const lines = text.split(/\r?\n/);
  const releases = [];
  let fenced = false;
  lines.forEach((line, i) => {
    if (/^\s*(?:```|~~~\w)/.test(line)) fenced = !fenced;
    const [, mark, version] = (!fenced && HEADING.exec(line)) || [];
    if (version && (mark || UNDERLINE.test(lines[i + 1] ?? ''))) releases.push({ version, lines: [] });
    else releases.at(-1)?.lines.push(line);
  });
  return releases;
}

const clean = (text) => text
  .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/`([^`<]+?)\s*<[^>`]+>`__?/g, '$1')
  .replace(/\(?\[?[0-9a-f]{7,40}\]?(?:\(?https?:\S+)?\)?/g, (hit) => (/\d/.test(hit) ? '' : hit))
  .replace(/https?:\/\/\S+/g, '').replace(/<[^>]*>/g, '').replace(/:\w+:`~?\.?([^`]*)`/g, '`$1`')
  .replace(/\*\*|``/g, (mark) => (mark === '``' ? '`' : '')).replace(/\\([[\]_*`<>])/g, '$1')
  .replace(/\s+\([\s,#\d]*\)/g, '').replace(/\s+/g, ' ').trim();

/** The entries of one release that describe a breaking change. In a patch release, only those that say so outright. */
export function breakingItems(lines, patch = false) {
  const items = [];
  let title = false;
  let parents = [];
  let current = null;
  const close = () => {
    if (!current) return;
    const text = clean(current.text);
    const own = (patch ? /\bbreaking\b/i : BREAKING_TEXT).test(text) && !NOT_BREAKING.test(text) && !HOUSEKEEPING.test(text);
    // "breaking:" introduces the entries nested under it and says nothing itself.
    const label = current.bullet ? parents.at(-1)?.label : null;
    if (current.bullet) parents.push({ indent: current.indent, label: /:$/.test(text) && !/^breaking/i.test(text) ? text : null, breaking: current.inherited || (/:$/.test(text) && BREAKING_TITLE.test(text)) });
    if (text.length > 8 && !/:$/.test(text) && (own || (current.inherited && !NOT_BREAKING.test(text)))) {
      items.push(`${label ? `${label} ` : ''}${text}`);
    }
    current = null;
  };
  lines.forEach((line, i) => {
    const heading = /^#{1,6}\s+(.*)/.exec(line)?.[1] ?? /^\s*\*\*([^*]+)\*\*:?\s*$/.exec(line)?.[1] ?? (UNDERLINE.test(lines[i + 1] ?? '') && line.trim() ? line : null);
    if (heading !== null) {
      close();
      title = BREAKING_TITLE.test(heading) && !NOT_BREAKING.test(heading);
      parents = [];
      return;
    }
    if (UNDERLINE.test(line)) return;
    const [, space, bullet] = /^(\s*)[-*+•]\s+(.*)/.exec(line) ?? [];
    if (bullet !== undefined) {
      close();
      parents = parents.filter((p) => p.indent < space.length);
      current = { bullet: true, indent: space.length, text: bullet, inherited: title || parents.some((p) => p.breaking) };
    } else if (!line.trim()) {
      close();
    } else if (current) {
      current.text += ` ${line.trim()}`;
    } else {
      current = { bullet: false, indent: 0, text: line, inherited: title };
    }
  });
  close();
  return items;
}

// Every repeat here is bounded or stops at the next bracket, so a malformed file cannot make a search crawl.
const MULTILINE_IMPORT = /^[ \t]*from[^\n]+import[ \t]*\([^)]{0,5000}\)|^[ \t]*import\b[^;'"`(){]{0,200}\{[^{}]*\}\s*from\b|^[ \t]*(?:const|let|var)\s*\{[^{}]*\}\s*=\s*(?=(?:await\s+)?(?:require|import)\b)/gm;
const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Local names for a package in one file: { local, exported }, where `exported` is null for the whole module. */
function bindings(text, name, ecosystem) {
  const found = [];
  const add = (list, as) => {
    for (const part of list.replace(/#.*$/gm, '').split(',')) {
      const [exported, local = exported] = part.replace(/^\s*type\s+/, '').trim().split(as);
      if (/^[\w$]+$/.test(exported) && /^[\w$]+$/.test(local)) found.push({ local, exported });
    }
  };
  if (ecosystem === 'PyPI') {
    const module = escape(moduleOf(name));
    for (const [, list] of text.matchAll(new RegExp(`^[ \\t]*from[ \\t]+${module}(?:\\.[\\w.]+)?[ \\t]+import[ \\t]+(\\([^)]{0,5000}\\)|[^\\n]+)`, 'gim'))) add(list.replace(/[()]/g, ''), /\s+as\s+/);
    for (const [, path, local] of text.matchAll(new RegExp(`^[ \\t]*import[ \\t]+(${module}(?:\\.[\\w.]+)?)(?:[ \\t]+as[ \\t]+(\\w+))?`, 'gim'))) found.push({ local: local ?? path, exported: null });
    return found;
  }
  const from = `['"\`]${escape(name)}(?:/[^'"\`]*)?['"\`]`;
  for (const [, whole, list] of text.matchAll(new RegExp(`(?:const|let|var)\\s+(?:([\\w$]+)|\\{([^{}]*)\\})\\s*=\\s*(?:await\\s+)?(?:require|import)\\s*\\(\\s*${from}\\s*\\)`, 'g'))) {
    if (whole) found.push({ local: whole, exported: null });
    else add(list, /\s*:\s*/);
  }
  for (const [, whole, space, list] of text.matchAll(new RegExp(`import\\s+(?:type\\s+)?(?:([\\w$]+)\\s*,?\\s*)?(?:\\*\\s+as\\s+([\\w$]+)|\\{([^{}]*)\\})?\\s*from\\s*${from}`, 'g'))) {
    for (const local of [whole, space]) if (local) found.push({ local, exported: null });
    if (list) add(list, /\s+as\s+/);
  }
  for (const [, member] of text.matchAll(new RegExp(`require\\s*\\(\\s*${from}\\s*\\)\\.([\\w$]+)`, 'g'))) found.push({ local: member, exported: member });
  return found;
}

// Members that build something which still belongs to the package: express.Router(), axios.create(), requests.Session().
const BUILDS = /^(?:[A-Z]|create|(?:connect|session|client)$)/;
const MAX_NAMES = 50;

/** Functions of a package that the code calls or reads, as a Map from name to "file:line" places. */
export function findCalls(name, files, ecosystem = 'npm') {
  const calls = new Map();
  const needle = (ecosystem === 'PyPI' ? moduleOf(name) : name).toLowerCase();
  for (const { path, text } of files) {
    if (!text.toLowerCase().includes(needle)) continue;
    // Long runs of blanks are slow to search and never matter for finding names.
    const compact = text.replace(/\s{20,}/g, (run) => (run.includes('\n') ? '\n' : ' '));
    const names = new Map();
    const bind = ({ local, exported, made }) => {
      if (!names.has(local) && names.size < MAX_NAMES) names.set(local, { exported, made });
    };
    bindings(compact, name, ecosystem).forEach(bind);
    if (!names.size) continue;
    // Longest first, so "google.cloud" wins over "google".
    const any = () => [...names.keys()].sort((a, b) => b.length - a.length).map(escape).join('|');
    // One step further: in "const app = express()", app belongs to the package too. A plain result, as in "total = _.sum(list)", does not.
    for (const [, made, waits, isNew, local, member] of compact.matchAll(new RegExp(`(?<![\\w$.])([\\w$]+)\\s*=\\s*(await\\s+)?(new\\s+)?(${any()})(?:\\.([\\w$]+))?\\(`, 'g'))) {
      const called = member ?? names.get(local)?.exported;
      if (isNew || (called ? BUILDS.test(called) : !waits)) bind({ local: made, exported: null, made: true });
    }
    const use = new RegExp(`(?<![\\w$.])(${any()})(?![\\w$])(?:\\??\\.([A-Za-z_$][\\w$]*)|(\\())?`, 'g');
    // Blank out imports that span lines: listing a name is not using it.
    const body = text.replace(MULTILINE_IMPORT, (hit) => hit.replace(/[^\n]/g, ' '));
    body.split(/\r?\n/).forEach((line, i) => {
      if (/^\s*(?:\/\/|\/?\*|#)/.test(line)) return;
      const note = (used) => calls.set(used, (calls.get(used) ?? new Set()).add(`${path}:${i + 1}`));
      let imports = null;
      for (const [, local, member, called] of line.matchAll(use)) {
        const { exported, made } = names.get(local);
        if (member) note(member);
        imports ??= /^\s*(?:import|from)\b|\brequire\s*\(/.test(line);
        if (imports) continue;
        if (exported) note(exported);
        else if (called && !made) note(local);
      }
    });
  }
  return new Map([...calls].map(([used, places]) => [used, [...places]]));
}

/** Does a change write this name as code, such as verify(), jwt.verify or `verify`? Advice on what to use instead does not count. */
function mentions(change, name) {
  const text = change.replace(/\b(?:use|using|replaced (?:by|with)|in favou?r of|renamed to|instead of using)\s+(?:the\s+)?`[^`]*`/gi, '');
  const end = `${escape(name)}(?![\\w$-]|\\.\\w)`;
  return new RegExp(`(?<![\\w$])${escape(name)}(?=\\()|[\\w)]\\.${end}`).test(text)
    || [...text.matchAll(/`([^`]+)`/g)].some(([, code]) => new RegExp(`(?<![\\w$-])${end}`).test(code));
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const unknown = (why, source = null) => ({ status: 'unknown', summary: `Could not check what this upgrade breaks: ${why}. Read its changelog first`, changes: [], others: [], source });

/** Where the code uses what a change names, such as "verify in src/index.js:15". */
export const usesText = ({ uses }) => uses.map((u) => `${u.name} in ${u.places.join(', ')}${u.more ? ` and ${u.more} more` : ''}`).join('; ');

/** Compare the breaking changes between two versions with the functions the code uses. */
export function compareChanges({ releases, from, to, lines, calls, versions, source }) {
  const full = (v) => [v, `${v}.0`].find((candidate) => versions.valid(candidate));
  const between = releases.map((r) => ({ ...r, version: full(r.version) }))
    .filter((r) => r.version && versions.compare(r.version, from) > 0 && versions.compare(r.version, to) <= 0);
  const missing = lines.filter((v) => !between.some((r) => versions.line(r.version) === versions.line(v)));
  const seen = new Set();
  const items = between.flatMap((r) => breakingItems(r.lines, /^\d+\.\d+\.[1-9]\d*$/.test(r.version)).map((text) => ({ version: r.version, text })))
    .filter(({ text }) => !seen.has(text) && seen.add(text));
  const changes = items.map((item) => ({ ...item, uses: [...calls].filter(([name]) => mentions(item.text, name)).map(([name, places]) => ({ name, places: places.slice(0, 3), more: Math.max(0, places.length - 3) })) }))
    .filter((c) => c.uses.length);
  const others = items.filter((item) => !changes.some((c) => c.text === item.text));
  const short = (list) => list.slice(0, MAX_SHOWN).map((c) => ({ ...c, text: c.text.length > 240 ? `${c.text.slice(0, 237)}...` : c.text }));
  const absent = missing.length > 3 ? `${missing.length} releases from ${missing[0]} to ${missing.at(-1)}` : missing.join(', ');
  const gap = missing.length ? `. No notes were read for ${absent}` : '';
  const result = { changes: short(changes), others: short(others), found: items.length, missing, source };
  if (changes.length) return { status: 'touches', summary: `${plural(changes.length, 'breaking change')} ${changes.length === 1 ? 'names' : 'name'} something your code uses. Check these places first${gap}`, ...result };
  if (!between.length) return unknown('its changelog does not cover these versions', source);
  if (!items.length) return unknown(`no breaking changes could be picked out of its changelog${gap}`, source);
  if (missing.length) return { ...result, status: 'unknown', summary: `Only partly checked. The changelog lists ${plural(items.length, 'possible breaking change')}, and none names a function your code was seen using. But no notes were read for ${absent}, so check those yourself` };
  if (!calls.size) return { ...result, status: 'unknown', summary: `The changelog lists ${plural(items.length, 'possible breaking change')}, but how your code uses this package could not be read. Read them first` };
  return { status: 'quiet', summary: `The changelog lists ${plural(items.length, 'possible breaking change')}. None names a function your code was seen using. Still run your tests`, ...result };
}

// Produck cuts a reply after 50,000 characters, which leaves broken JSON. A changelog starts with the newest release, so the first part is worth keeping.
export const projectPage = `(body) => {
  if (typeof body !== 'string') return { text: body.data?.markdown ?? '', cut: false };
  const at = body.indexOf('"markdown":"');
  if (at < 0) return { text: '', cut: true };
  const rest = body.slice(at + 12);
  let end = 0;
  while (end < rest.length && rest[end] !== '"') {
    const size = rest[end] !== '\\\\' ? 1 : rest[end + 1] === 'u' ? 6 : 2;
    if (end + size > rest.length) break;
    end += size;
  }
  return { text: JSON.parse('"' + rest.slice(0, end) + '"'), cut: rest[end] !== '"' };
}`;

/** Read public pages through Produck, or straight from GitHub when that fails and the page is a plain file. */
async function readPages(router, urls, retry, enough = () => true) {
  const found = new Map(urls.filter((url) => Date.now() - pages.get(url)?.at < CACHE_MS).map((url) => [url, pages.get(url)]));
  const wanted = urls.filter((url) => !found.has(url));
  const replies = await router.callMany('reader', wanted.map((url) => ({ body: { url, formats: ['markdown'], onlyMainContent: true } })), projectPage);
  await Promise.all(wanted.map(async (url, i) => {
    let { text, cut } = replies[i].ok ? replies[i].data : { text: '', cut: false };
    let provider = 'Firecrawl';
    if ((!text || (cut && !enough(text))) && url.startsWith('https://raw.githubusercontent.com/')) {
      provider = 'GitHub';
      text = await withRetry(async () => (await request(url, retry)).text(), retry).then((t) => t.slice(0, MAX_TEXT), () => text);
    }
    if (!text) return;
    found.set(url, { at: Date.now(), text, provider });
    pages.delete(url);
    pages.set(url, found.get(url));
    // The oldest page goes first.
    if (pages.size > CACHE_MAX) pages.delete(pages.keys().next().value);
  }));
  return found;
}

const exists = (url, { signal } = {}) => request(url, { method: 'HEAD', signal, timeoutMs: 10_000 }).then(() => true, () => {
  signal?.throwIfAborted();
  return false;
});

/** Find the changelog in a package's own repository. */
async function locate({ name, ecosystem, release }, retry) {
  const url = `https://api.deps.dev/v3/systems/${ecosystem.toLowerCase()}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(release.version)}`;
  const { links = [] } = await withRetry(async () => (await request(url, retry)).json(), retry);
  const [, owner, repo] = /github\.com[/:]([\w.-]+)\/([\w.-]+)/.exec(links.find((l) => l.label === 'SOURCE_REPO')?.url ?? '') ?? [];
  if (!owner) return null;
  const slug = `${owner}/${repo.replace(/\.git$/, '')}`;
  // In a repo with many packages, the package's own file beats the shared one.
  const files = [`packages/${name.split('/').at(-1)}/CHANGELOG.md`, ...FILES];
  // One at a time: GitHub limits requests, and the first or second name is usually right.
  for (const file of files) if (await exists(`https://raw.githubusercontent.com/${slug}/HEAD/${file}`, retry)) return { slug, file };
  return { slug, file: null };
}

async function check(finding, { router, versions, files, retry }) {
  const { name, version, ecosystem, release } = finding;
  const place = await locate(finding, retry);
  if (!place) return unknown('its source repository is not listed on GitHub');
  const calls = findCalls(name, files, ecosystem);
  const releases = [];
  let source = null;
  let provider = null;
  if (place.file) {
    const raw = `https://raw.githubusercontent.com/${place.slug}/HEAD/${place.file}`;
    const reachesBack = (text) => readReleases(text).some((r) => versions.valid(r.version) && versions.compare(r.version, version) <= 0);
    const page = (await readPages(router, [raw], retry, reachesBack)).get(raw);
    if (page) {
      releases.push(...readReleases(page.text));
      ({ provider } = page);
      source = `https://github.com/${place.slug}/blob/HEAD/${place.file}`;
    }
  }
  // Some projects keep notes on GitHub's release pages. The first release of each line holds the breaking changes.
  const absent = release.lines.filter((v) => !releases.some((r) => versions.valid(r.version) && versions.line(r.version) === versions.line(v)));
  const tags = [];
  let styles = [(v) => `v${v}`, (v) => v, (v) => `${name}@${v}`];
  // Newest first. A project names its tags one way, so the first hit settles it, and a miss on all of them ends the search.
  for (const v of absent.slice(-3).reverse()) {
    for (const style of styles) {
      const url = `https://github.com/${place.slug}/releases/tag/${encodeURIComponent(style(v))}`;
      if (!await exists(url, retry)) continue;
      tags.push({ version: v, url });
      styles = [style];
      break;
    }
    if (!tags.length) break;
  }
  const notes = await readPages(router, tags.map((t) => t.url), retry);
  for (const { version: v, url } of tags) {
    if (!notes.has(url)) continue;
    // Downloads and contributors follow the notes themselves.
    releases.push({ version: v, lines: notes.get(url).text.split(/^#+\s*(?:Assets|(?:New )?Contributors)\b/m)[0].split(/\r?\n/) });
    source ??= url;
    provider ??= 'Firecrawl';
  }
  if (!releases.length) return unknown('it has no changelog file or release notes that could be read');
  return { ...compareChanges({ releases, from: version, to: release.version, lines: release.lines, calls, versions, source }), provider };
}

/** For each upgrade that crosses a breaking release, say which breaking changes touch the repo's own code. */
export async function addBreaking(router, findings, { versionsOf, code, python, retry }) {
  const due = findings.filter((f) => f.direct && f.tier !== 'watch' && f.release && versionsOf(f.ecosystem).breaking(f.version, f.release.version));
  await Promise.all(due.map(async (finding, i) => {
    if (i >= LIMIT) {
      finding.breaking = unknown(`only the ${LIMIT} most urgent upgrades are checked in one scan`);
      return;
    }
    try {
      finding.breaking = await check(finding, { router, versions: versionsOf(finding.ecosystem), files: finding.ecosystem === 'PyPI' ? python : code, retry });
    } catch (error) {
      // Anything else means the scan was stopped.
      if (!(error instanceof CallError || error instanceof SyntaxError)) throw error;
      finding.breaking = unknown('its details did not load');
    }
  }));
}
