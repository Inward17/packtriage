import { parseAllDocuments } from 'yaml';
import { trace } from './trace.js';

const MARK = 'node_modules/';

const nameFromPath = (path) => path.slice(path.lastIndexOf(MARK) + MARK.length);

// Node's resolution: look in the package's own node_modules, then each parent's.
function resolve(packages, from, dep) {
  let base = from;
  for (;;) {
    const candidate = `${base ? base + '/' : ''}${MARK}${dep}`;
    if (packages[candidate]) return candidate;
    if (!base) return null;
    const cut = base.lastIndexOf('/' + MARK);
    // Workspace folders ("apps/web") fall back to the root node_modules.
    base = cut === -1 ? '' : base.slice(0, cut);
  }
}

/** Every dependency a package.json (or an equal shape) lists, and whether it ships. */
const listed = ({ dependencies, devDependencies, optionalDependencies }) => [
  ...Object.entries({ ...dependencies, ...optionalDependencies }).map(([name, spec]) => [name, spec, true]),
  ...Object.entries(devDependencies ?? {}).filter(([name]) => !dependencies?.[name] && !optionalDependencies?.[name]).map(([name, spec]) => [name, spec, false]),
];

/** Parse a package-lock.json (v2 or v3) into installed packages. */
export function parseLockfile(text) {
  let lock;
  try {
    lock = JSON.parse(text);
  } catch {
    throw new Error('package-lock.json is not valid JSON');
  }
  const packages = lock?.packages;
  if (!packages || typeof packages !== 'object') {
    throw new Error('Unsupported package-lock.json: needs lockfileVersion 2 or 3 (npm 7+)');
  }
  const nodes = new Map(Object.entries(packages)
    .filter(([path, entry]) => path.includes(MARK) && !entry.link)
    .map(([path, entry]) => [path, { name: entry.name ?? nameFromPath(path), version: entry.version, dev: entry.dev === true }]));
  const roots = Object.keys(packages).filter((path) => !path.includes(MARK)).flatMap((root) =>
    listed(packages[root]).map(([label, , ships]) => ({ label, id: resolve(packages, root, label), ships })));
  const next = (path) => {
    const { dependencies, optionalDependencies, peerDependencies } = packages[path];
    return Object.entries({ ...dependencies, ...optionalDependencies, ...peerDependencies })
      .map(([child, range]) => [resolve(packages, path, child), range]);
  };
  return trace({ nodes, roots, next });
}

function yaml(text, file) {
  try {
    // Default alias limit stays on, so a hostile file cannot expand without end.
    // pnpm can put its own tools in a first document; the project is always the last one.
    const doc = parseAllDocuments(text).at(-1);
    if (doc.errors.length) throw doc.errors[0];
    return doc.toJS() ?? {};
  } catch {
    throw new Error(`${file} is not valid YAML`);
  }
}

// "/@s/a@1.2.3(react@18.0.0)" is package @s/a, version 1.2.3.
const splitId = (id) => /^\/?((?:@[^/]+\/)?[^@/]+)@([^(]+)/.exec(id) ?? [];

export function parsePnpm({ text }) {
  const lock = yaml(text, 'pnpm-lock.yaml');
  const format = parseInt(lock.lockfileVersion, 10);
  if (!(format >= 6 && format <= 9)) throw new Error(`Unsupported pnpm-lock.yaml: needs lockfileVersion 6 to 9, and this is ${lock.lockfileVersion}`);
  // Version 9 keeps the graph in `snapshots`; version 6 keeps it in `packages`.
  const graph = lock.snapshots ?? lock.packages ?? {};
  const nodes = new Map();
  for (const id of Object.keys(graph)) {
    const [, name, version] = splitId(id);
    if (name) nodes.set(id, { name, version });
  }
  const find = (name, version) => [`${name}@${version}`, `/${name}@${version}`, version, `/${version}`].find((id) => nodes.has(id));
  const importers = Object.values(lock.importers ?? { '.': lock });
  const roots = importers.flatMap((importer) => listed(importer).map(([label, spec, ships]) =>
    ({ label, id: find(label, spec.version ?? spec), ships })));
  // The lockfile does not say which versions a parent accepts, hence the null ranges.
  const next = (id) => Object.entries({ ...graph[id]?.dependencies, ...graph[id]?.optionalDependencies })
    .map(([name, version]) => [find(name, version), null]);
  return trace({ nodes, roots, next });
}

/** Yarn 1 has its own format: "a@^1", "a@^1.2": / version "1.2.3" / dependencies: / b "^2". */
function parseYarnClassic(text) {
  const entries = {};
  let entry = null;
  let section = null;
  const unquote = (s) => s.replace(/^"|"$/g, '');
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const body = line.trim();
    if (indent === 0) {
      entry = entries[body.replace(/:$/, '').split(', ').map(unquote).join(', ')] = {};
    } else if (indent === 2 && body.endsWith(':')) {
      section = entry[body.slice(0, -1)] = {};
    } else {
      const [, key, value] = /^("[^"]+"|\S+)\s+(.+)$/.exec(body) ?? [];
      if (key) (indent === 2 ? entry : section)[unquote(key)] = unquote(value);
    }
  }
  return entries;
}

export function parseYarn({ text, manifests }) {
  const classic = !/^__metadata:/m.test(text);
  const entries = classic ? parseYarnClassic(text) : yaml(text, 'yarn.lock');
  const nodes = new Map();
  const bySpec = new Map();
  const byName = new Map();
  for (const [key, entry] of Object.entries(entries)) {
    if (key === '__metadata' || !entry?.version || /@(?:workspace|link|portal|file):/.test(entry.resolution ?? '')) continue;
    // `alias@npm:real@^1` installs `real`, so prefer the resolved name.
    const first = key.split(', ')[0];
    const [, alias] = /^(?:@[^/]+\/)?[^@]+@npm:((?:@[^/]+\/)?[^@]+)@/.exec(first) ?? [];
    const [, resolved] = /^((?:@[^/]+\/)?[^@]+)@/.exec(entry.resolution ?? '') ?? [];
    const name = resolved ?? alias ?? /^((?:@[^/]+\/)?[^@]+)@/.exec(first)?.[1];
    if (!name) continue;
    nodes.set(key, { name, version: String(entry.version), entry });
    for (const spec of key.split(', ')) bySpec.set(spec, key);
    byName.set(name, [...(byName.get(name) ?? []), key]);
  }
  // `resolutions` and patches replace the range a package asked for, so fall back to every installed version of that name.
  const find = (name, range) => {
    const exact = bySpec.get(`${name}@${range}`) ?? bySpec.get(`${name}@npm:${range}`);
    return exact ? [exact] : byName.get(name) ?? [];
  };
  const roots = manifests.filter((m) => /(?:^|\/)package\.json$/.test(m.path)).flatMap((m) => {
    try {
      return listed(JSON.parse(m.text)).flatMap(([label, spec, ships]) => find(label, spec).map((id) => ({ label, id, ships: ships && !m.example, own: !m.example })));
    } catch {
      return [];
    }
  });
  const next = (id) => {
    const { dependencies, optionalDependencies } = nodes.get(id).entry;
    return Object.entries({ ...dependencies, ...optionalDependencies }).flatMap(([name, range]) => find(name, range).map((child) => [child, String(range).replace(/^npm:/, '')]));
  };
  return Object.assign(trace({ nodes, roots, next }), { classic });
}
