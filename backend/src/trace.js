/**
 * Walk a dependency graph from the project's own dependencies.
 * `nodes` maps an ID to { name, version, dev? }, `next(id)` lists [childId, acceptedRange],
 * and `roots` lists { label, id, ships } for each direct dependency.
 * `own: false` marks one that only an example or test app asks for, which is not the project's own.
 * `via` names the direct dependencies that pull a package in, and `requiredBy` its parents.
 */
export function trace({ nodes, roots, next }) {
  const via = new Map();
  const shippedVia = new Map();
  const requiredBy = new Map();
  const add = (map, key, value) => map.set(key, (map.get(key) ?? new Set()).add(value));
  const direct = new Set();
  for (const { label, id: start, ships, own = true } of roots) {
    if (!nodes.has(start)) continue;
    if (own) direct.add(start);
    const seen = new Set([start]);
    const queue = [start];
    while (queue.length) {
      const id = queue.pop();
      add(via, id, label);
      if (ships) add(shippedVia, id, label);
      const { name, version } = nodes.get(id);
      for (const [child, range] of next(id)) {
        if (!nodes.has(child)) continue;
        if (!requiredBy.has(child)) requiredBy.set(child, new Map());
        requiredBy.get(child).set(`${name}@${version}`, range);
        if (!seen.has(child)) {
          seen.add(child);
          queue.push(child);
        }
      }
    }
  }

  // The same name@version can be installed at several places; report it once.
  const merged = new Map();
  for (const [id, { name, version, dev }] of nodes) {
    if (!version) continue;
    const key = `${name}@${version}`;
    const item = merged.get(key) ?? { name, version, dev: true, direct: false, via: new Set(), shippedVia: new Set(), requiredBy: new Map() };
    // Nothing leads to it: treat it as shipped rather than hide it.
    item.dev &&= dev ?? (via.has(id) && !shippedVia.has(id));
    item.direct ||= direct.has(id);
    for (const [parent, range] of requiredBy.get(id) ?? []) item.requiredBy.set(parent, range);
    for (const dep of via.get(id) ?? []) item.via.add(dep);
    for (const dep of shippedVia.get(id) ?? []) item.shippedVia.add(dep);
    merged.set(key, item);
  }
  return [...merged.values()].map(({ shippedVia: shipped, ...p }) => ({
    ...p,
    // A dev tool sharing a shipped package says nothing about how the app uses it.
    via: [...(!p.dev && shipped.size ? shipped : p.via)].sort(),
    requiredBy: [...p.requiredBy].map(([parent, range]) => ({ parent, range })),
  }));
}
