import { parse as parseToml } from 'smol-toml';
import { trace } from './trace.js';

/** PyPI treats Flask_Login, flask.login and flask-login as one name. */
export const pypiName = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');

const VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)|-(\d+))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[a-z0-9._-]+)?$/i;

function parts(version) {
  const m = VERSION.exec(version.trim());
  if (!m) return null;
  const [, epoch, release, pre, preN, post, postShort, dev] = m;
  const hasPost = post !== undefined || postShort !== undefined;
  // A dev build sorts before its release, and before that release's alphas.
  const stage = pre ? { a: 1, b: 2 }[pre[0].toLowerCase()] ?? 3 : dev !== undefined && !hasPost ? 0 : 4;
  return {
    release: release.split('.').map(Number),
    rest: [stage, Number(preN || 0), hasPost ? 1 + Number(post || postShort || 0) : 0, dev === undefined ? Infinity : Number(dev || 0)],
    epoch: Number(epoch ?? 0),
  };
}

/** PEP 440 versions, with the few operations the scan needs. */
export const pep440 = {
  valid: (version) => parts(version) !== null,
  compare(a, b) {
    const x = parts(a);
    const y = parts(b);
    if (!x || !y) throw new Error(`Not a Python version: ${x ? b : a}`);
    if (x.epoch !== y.epoch) return x.epoch - y.epoch;
    for (let i = 0; i < Math.max(x.release.length, y.release.length); i++) {
      const diff = (x.release[i] ?? 0) - (y.release[i] ?? 0);
      if (diff) return diff;
    }
    const at = x.rest.findIndex((n, i) => n !== y.rest[i]);
    return at === -1 ? 0 : x.rest[at] - y.rest[at];
  },
  breaking(from, to) {
    const [a, b] = [parts(from).release, parts(to).release];
    return a[0] !== b[0] || (b[0] === 0 && (a[1] ?? 0) !== (b[1] ?? 0));
  },
  /** Not an alpha, beta, release candidate or development build. */
  stable: (version) => /^v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:post|rev|r)[-_.]?\d*|-\d+)?(?:\+.*)?$/i.test(version.trim()),
  /** The release line, such as 4 or 0.23. */
  line(version) {
    const [major, minor = 0] = parts(version).release;
    return major ? `${major}` : `0.${minor}`;
  },
  /** True or false for plain comparisons, null for anything this does not understand. */
  satisfies(version, range) {
    if (!range || range.trim() === '*') return true;
    let ok = true;
    for (const clause of range.split(',')) {
      const [, op, wanted] = /^\s*(>=|<=|==|!=|>|<)\s*([^\s*]+)\s*$/.exec(clause) ?? [];
      if (!op || !pep440.valid(wanted)) return null;
      const diff = pep440.compare(version, wanted);
      ok &&= { '>=': diff >= 0, '<=': diff <= 0, '==': diff === 0, '!=': diff !== 0, '>': diff > 0, '<': diff < 0 }[op];
    }
    return ok;
  },
};

const requirementName = (text) => pypiName(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(text)?.[1] ?? '');

function toml(text, file) {
  try {
    return parseToml(text);
  } catch {
    throw new Error(`${file} is not valid TOML`);
  }
}

export function parseUv({ text }) {
  const packages = toml(text, 'uv.lock').package ?? [];
  const nodes = new Map();
  const byName = new Map();
  for (const p of packages) {
    const id = `${p.name}@${p.version}`;
    nodes.set(id, { name: p.name, version: p.version, entry: p });
    byName.set(p.name, [...(byName.get(p.name) ?? []), id]);
  }
  const ids = (dep) => (dep.version ? [`${dep.name}@${dep.version}`] : byName.get(dep.name) ?? []).filter((id) => nodes.has(id));
  const own = (p) => p.source?.virtual !== undefined || p.source?.editable !== undefined;
  const optional = (p) => Object.values(p['optional-dependencies'] ?? {}).flat();
  const roots = packages.filter(own).flatMap((p) => [
    ...[...(p.dependencies ?? []), ...optional(p)].map((dep) => [dep, true]),
    ...Object.values(p['dev-dependencies'] ?? {}).flat().map((dep) => [dep, false]),
  ]).flatMap(([dep, ships]) => ids(dep).map((id) => ({ label: dep.name, id, ships })));
  // The lockfile does not say which versions a parent accepts, hence the null ranges.
  const next = (id) => {
    const { entry } = nodes.get(id);
    return [...(entry.dependencies ?? []), ...optional(entry)].flatMap(ids).map((child) => [child, null]);
  };
  const local = (p) => own(p) || p.source?.directory !== undefined || p.source?.path !== undefined || p.source?.git !== undefined;
  const groupOf = new Map(packages.filter(own).flatMap((p) => Object.entries(p['dev-dependencies'] ?? {}).flatMap(([group, deps]) => deps.map((d) => [d.name, group]))));
  return trace({ nodes, roots, next }).map((p) => (p.dev && groupOf.has(p.name) ? { ...p, group: groupOf.get(p.name) } : p)).filter((p) => !local(nodes.get(`${p.name}@${p.version}`).entry));
}

export function parsePoetry({ text, manifests }) {
  const packages = toml(text, 'poetry.lock').package ?? [];
  // One name can be locked twice, for different Python versions or platforms.
  const nodes = new Map();
  const byName = new Map();
  for (const p of packages) {
    const name = pypiName(p.name);
    const id = `${name}@${p.version}`;
    nodes.set(id, { name, version: p.version, entry: p });
    byName.set(name, [...(byName.get(name) ?? []), id]);
  }
  let project;
  try {
    project = toml(manifests.find((m) => /(?:^|\/)pyproject\.toml$/.test(m.path))?.text ?? '', 'pyproject.toml');
  } catch (error) {
    return allDirect([...nodes.values()].map((p) => flat(p.name, p.version, false)), error);
  }
  const { poetry = {} } = project.tool ?? {};
  const groups = Object.entries(poetry.group ?? {}).map(([name, g]) => [Object.keys(g.dependencies ?? {}), name === 'main']);
  const roots = [
    [Object.keys(poetry.dependencies ?? {}), true],
    [(project.project?.dependencies ?? []).map(requirementName), true],
    [Object.values(project.project?.['optional-dependencies'] ?? {}).flat().map(requirementName), true],
    [Object.values(project['dependency-groups'] ?? {}).flat().filter((d) => typeof d === 'string').map(requirementName), false],
    [Object.keys(poetry['dev-dependencies'] ?? {}), false],
    ...groups,
  ].flatMap(([names, ships]) => names.map(pypiName).flatMap((name) => (byName.get(name) ?? []).map((id) => ({ label: name, id, ships }))));
  const range = (spec) => (typeof spec === 'string' ? spec : Array.isArray(spec) ? null : spec?.version ?? null);
  const groupOf = new Map([...Object.entries(project['dependency-groups'] ?? {}).map(([name, list]) => [name, list.filter((d) => typeof d === 'string').map(requirementName)]),
    ...Object.entries(poetry.group ?? {}).map(([name, g]) => [name, Object.keys(g.dependencies ?? {}).map(pypiName)])]
    .flatMap(([name, list]) => list.map((dep) => [dep, name])));
  return trace({
    nodes, roots,
    next: (id) => Object.entries(nodes.get(id).entry.dependencies ?? {}).flatMap(([name, spec]) => {
      const accepted = range(spec);
      const all = byName.get(pypiName(name)) ?? [];
      const fits = all.filter((child) => !accepted || !pep440.valid(nodes.get(child).version) || pep440.satisfies(nodes.get(child).version, accepted) !== false);
      return (fits.length ? fits : all).map((child) => [child, accepted]);
    }),
  }).map((p) => (p.dev && groupOf.has(p.name) ? { ...p, group: groupOf.get(p.name) } : p));
}

const flat = (name, version, dev) => ({ name: pypiName(name), version, dev, direct: true, via: [pypiName(name)], requiredBy: [] });

/** The lockfile is fine even when the project file beside it is not, so check everything and say what is unknown. */
const allDirect = (list, error) => Object.assign(list, { note: `${error.message}, so every package it locks is treated as installed by name` });

export function parsePipfile({ text, manifests = [] }) {
  let lock;
  try {
    lock = JSON.parse(text);
  } catch {
    throw new Error('Pipfile.lock is not valid JSON');
  }
  const read = (section, dev) => Object.entries(lock[section] ?? {})
    .filter(([, p]) => p.version).map(([name, p]) => flat(name, p.version.replace(/^==/, ''), dev));
  const main = read('default', false);
  const list = [...main, ...read('develop', true).filter((d) => !main.some((m) => m.name === d.name))];
  const pipfile = manifests.find((m) => /(?:^|\/)Pipfile$/.test(m.path));
  if (!pipfile) return list;
  // The lockfile does not say what pulls a package in, only the Pipfile says what the project asked for.
  let project;
  try {
    project = toml(pipfile.text, 'Pipfile');
  } catch (error) {
    return allDirect(list, error);
  }
  const listed = new Set([project.packages, project['dev-packages']].flatMap((group) => Object.keys(group ?? {})).map(pypiName));
  return list.map((p) => (listed.has(p.name) ? p : { ...p, direct: false, via: [] }));
}

// Whole words only: requirements-latest.txt is not a test file.
const DEV_FILE = /(?:^|[-_.])(?:dev(?:el(?:op(?:ment)?)?)?|test(?:s|ing)?|lint(?:ers?|ing)?|docs?)(?=[-_.]|$)/i;
// What pip-compile and uv write after "# via": a package, a file, or the project with its file in brackets.
const PARENT = /^(?:-[rc]\s+\S.*|[A-Za-z0-9][\w.-]*(?:\[[^\]]*\])?(?:\s+\([^)]*\))?)$/;

/**
 * Only exact pins name an installed version. Everything else is reported back as unpinned.
 * pip-compile and uv note who asked for each package in "# via" comments, which gives the graph.
 */
export function parseRequirements({ files }) {
  const pins = new Map();
  const unpinned = new Set();
  let annotated = false;
  for (const { path, text } of files) {
    const dev = DEV_FILE.test(path.slice(path.lastIndexOf('/') + 1));
    let current = null;
    let inVia = false;
    for (const raw of text.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
      const [, via, listed] = /^\s+#\s*(?:(via)\b)?\s*(.*)$/.exec(raw) ?? [];
      if (listed !== undefined) {
        if (via) annotated = inVia = true;
        // More parents follow on indented lines. Any other comment is a person's note.
        if (via || (inVia && /^\s+#\s{2,}/.test(raw))) {
          for (const parent of listed.split(',').map((p) => p.trim())) if (PARENT.test(parent)) current?.parents.add(parent.replace(/\[.*\]/, ''));
        }
        continue;
      }
      inVia = false;
      const line = raw.replace(/(?:^|\s)#.*$/, '').trim();
      if (!line) continue;
      current = null;
      const [, name, rest] = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$/.exec(line) ?? [];
      if (!name || /^(?:https?:|git\+)/.test(line) || rest.startsWith('@') || /^[:/\\]/.test(rest)) continue;
      const [, version] = /^={2,3}\s*([^\s;,*]+)\s*(?:;|--|$)/.exec(rest) ?? [];
      if (!version) {
        unpinned.add(pypiName(name));
        continue;
      }
      const id = `${pypiName(name)}@${version}`;
      current = pins.get(id) ?? { name: pypiName(name), version, dev: true, parents: new Set() };
      current.dev &&= dev;
      pins.set(id, current);
    }
  }
  const list = annotated ? traceVia(pins) : [...pins.values()].map((p) => flat(p.name, p.version, p.dev));
  list.forEach((p) => unpinned.delete(p.name));
  return Object.assign(list, { unpinned: [...unpinned] });
}

function traceVia(pins) {
  const names = new Set([...pins.values()].map((p) => p.name));
  // Anything that is not another pinned package is a file or the project itself: "-r requirements.in", "app (pyproject.toml)".
  const isRoot = (parent) => /[\s(]/.test(parent) || !names.has(pypiName(parent));
  const children = new Map();
  for (const [id, { parents }] of pins) {
    for (const parent of parents) if (!isRoot(parent)) children.set(pypiName(parent), [...(children.get(pypiName(parent)) ?? []), [id, null]]);
  }
  const roots = [...pins].filter(([, p]) => !p.parents.size || [...p.parents].some(isRoot)).map(([id, p]) => ({ label: p.name, id, ships: !p.dev }));
  return trace({ nodes: pins, roots, next: (id) => children.get(pins.get(id).name) ?? [] });
}

// Packages whose import name is not their package name.
const MODULES = {
  pyyaml: 'yaml', pillow: 'pil', beautifulsoup4: 'bs4', 'scikit-learn': 'sklearn', 'python-dateutil': 'dateutil', 'opencv-python': 'cv2',
  'opencv-python-headless': 'cv2', pyjwt: 'jwt', 'python-jose': 'jose', 'python-dotenv': 'dotenv', djangorestframework: 'rest_framework',
  attrs: 'attr', 'psycopg2-binary': 'psycopg2', pycryptodome: 'crypto', gitpython: 'git', 'python-multipart': 'multipart', mysqlclient: 'mysqldb',
  grpcio: 'grpc', 'websocket-client': 'websocket', pyopenssl: 'openssl', protobuf: 'google',
};

/** The name a package is imported by. */
export const moduleOf = (name) => MODULES[name] ?? name.replace(/-/g, '_');

/** An import name can differ from the package name, so a missing import is 'unknown', never 'not-found'. */
export function findPythonUsage(names, sources) {
  const imported = new Set();
  for (const text of sources) {
    for (const [, from, list] of text.matchAll(/^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b|import[ \t]+([^\n#;]+))/gm)) {
      for (const item of (from ?? list).split(',')) {
        const path = item.trim().split(/\s/)[0].toLowerCase().split('.');
        path.forEach((_, i) => imported.add(path.slice(0, i + 1).join('.')));
      }
    }
  }
  // zope.interface and ruamel.yaml are imported by their dotted name.
  const used = (name) => imported.has(moduleOf(name)) || (name.includes('-') && imported.has(name.replace(/-/g, '.')));
  return new Map(names.map((name) => [name, used(name) ? 'imported' : 'unknown']));
}
