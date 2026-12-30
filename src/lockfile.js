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

/**
 * Parse a package-lock.json (v2 or v3) into installed packages.
 * `via` lists the direct dependencies that pull each package in, and
 * `requiredBy` the packages that depend on it, with the version range they accept.
 */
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

  const via = new Map();
  const shippedVia = new Map();
  const requiredBy = new Map();
  const directPaths = new Set();
  const roots = Object.keys(packages).filter((p) => !p.includes(MARK));
  for (const root of roots) {
    const { dependencies, devDependencies, optionalDependencies } = packages[root];
    const direct = Object.keys({ ...dependencies, ...devDependencies, ...optionalDependencies });
    for (const dep of direct) {
      const start = resolve(packages, root, dep);
      if (!start) continue;
      directPaths.add(start);
      const ships = Boolean(dependencies?.[dep] ?? optionalDependencies?.[dep]);
      const seen = new Set([start]);
      const queue = [start];
      while (queue.length) {
        const path = queue.pop();
        if (!via.has(path)) via.set(path, new Set());
        via.get(path).add(dep);
        if (ships) shippedVia.set(path, (shippedVia.get(path) ?? new Set()).add(dep));
        const entry = packages[path];
        const next = { ...entry.dependencies, ...entry.optionalDependencies, ...entry.peerDependencies };
        for (const [child, range] of Object.entries(next)) {
          const found = resolve(packages, path, child);
          if (found) {
            if (!requiredBy.has(found)) requiredBy.set(found, new Map());
            requiredBy.get(found).set(`${entry.name ?? nameFromPath(path)}@${entry.version}`, range);
          }
          if (found && !seen.has(found)) {
            seen.add(found);
            queue.push(found);
          }
        }
      }
    }
  }

  // The same name@version can be installed at several paths; report it once.
  const merged = new Map();
  for (const [path, entry] of Object.entries(packages)) {
    if (!path.includes(MARK) || entry.link || !entry.version) continue;
    const name = entry.name ?? nameFromPath(path);
    const key = `${name}@${entry.version}`;
    const item = merged.get(key) ?? { name, version: entry.version, dev: true, direct: false, via: new Set(), shippedVia: new Set(), requiredBy: new Map() };
    item.dev &&= entry.dev === true;
    item.direct ||= directPaths.has(path);
    for (const [parent, range] of requiredBy.get(path) ?? []) item.requiredBy.set(parent, range);
    for (const dep of via.get(path) ?? []) item.via.add(dep);
    for (const dep of shippedVia.get(path) ?? []) item.shippedVia.add(dep);
    merged.set(key, item);
  }
  return [...merged.values()].map(({ shippedVia: shipped, ...p }) => ({
    ...p,
    // A dev tool sharing a shipped package says nothing about how the app uses it.
    via: [...(!p.dev && shipped.size ? shipped : p.via)].sort(),
    requiredBy: [...p.requiredBy].map(([parent, range]) => ({ parent, range })),
  }));
}
