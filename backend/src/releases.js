import { request } from './repo.js';
import { withRetry } from './retry.js';

// Hacked releases are usually caught within days, so let others try a new one first.
export const WAIT_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;
const PARALLEL = 10;

/** Release history of each package from deps.dev, as a Map by name. Packages it could not answer for are left out. */
export async function loadReleases(ecosystem, names, retry) {
  const found = new Map();
  const queue = [...names];
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    for (let name = queue.shift(); name; name = queue.shift()) {
      try {
        const url = `https://api.deps.dev/v3/systems/${ecosystem.toLowerCase()}/packages/${encodeURIComponent(name)}`;
        const { versions = [] } = await withRetry(async () => (await request(url, retry)).json(), retry);
        found.set(name, versions.map((v) => ({ version: v.versionKey.version, at: Date.parse(v.publishedAt) || null, deprecated: Boolean(v.isDeprecated) })));
      } catch {
        // The caller falls back to the release line and says that dates are missing.
      }
    }
  }));
  return found;
}

/**
 * The safest stable release that is at least `target`: the newest one in the nearest release line that has been out for a week.
 * `fresh` means no fix is known to be that old, and `days` is null when deps.dev has no date. `skipped` is a newer release left out for being too new. Null if none is known.
 */
export function pickRelease(versions, releases, target, now = Date.now()) {
  const fixed = releases.filter((r) => versions.valid(r.version) && versions.stable(r.version) && versions.compare(r.version, target) >= 0);
  const live = fixed.filter((r) => !r.deprecated);
  const usable = (live.length ? live : fixed).sort((a, b) => versions.compare(a.version, b.version))
    .map((r) => ({ version: r.version, days: r.at === null ? null : Math.max(0, Math.floor((now - r.at) / DAY_MS)) }));
  if (!usable.length) return null;
  const line = usable.filter((r) => versions.line(r.version) === versions.line(usable[0].version));
  const newest = line.at(-1);
  const settled = line.filter((r) => r.days !== null && r.days >= WAIT_DAYS).at(-1);
  if (!settled) return { ...line[0], fresh: true, newest: line.length === 1, skipped: null };
  return { ...settled, fresh: false, newest: settled === newest, skipped: settled === newest ? null : newest };
}
