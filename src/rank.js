const SEVERITY = { unknown: 0, low: 1, moderate: 2, medium: 2, high: 3, critical: 4 };
export const TIERS = ['fix-now', 'schedule', 'watch'];

// Top 10% most likely to be exploited, by EPSS percentile.
const LIKELY_EXPLOITED = 0.9;

const level = (severity) => SEVERITY[severity?.toLowerCase()] ?? 0;

/** Merge advisories for one package that share any ID (GHSA, CVE), across sources. */
export function mergeAdvisories(advisories) {
  const merged = [];
  for (const advisory of advisories) {
    let current = { ...advisory, ids: [...advisory.ids], sources: [...advisory.sources] };
    for (let i = merged.length - 1; i >= 0; i--) {
      if (!merged[i].ids.some((id) => current.ids.includes(id))) continue;
      const [other] = merged.splice(i, 1);
      current = {
        ids: [...new Set([...other.ids, ...current.ids])],
        sources: [...new Set([...other.sources, ...current.sources])],
        severity: level(other.severity) >= level(current.severity) ? other.severity : current.severity,
        epss: other.epss ?? current.epss ?? null,
        fixedIn: other.fixedIn ?? current.fixedIn ?? null,
        summary: other.summary || current.summary,
        url: other.url || current.url,
      };
    }
    merged.push(current);
  }
  return merged;
}

/**
 * Decide what to do about one vulnerable package.
 * `usage` is 'imported', 'not-found' or 'unknown'; unknown is never treated as unused.
 */
export function rank({ dev, usage, advisories }) {
  const severity = advisories.reduce(
    (worst, a) => (level(a.severity) > level(worst) ? a.severity : worst), 'unknown');
  const epss = Math.max(0, ...advisories.map((a) => a.epss ?? 0));
  const serious = advisories.filter((a) => level(a.severity) >= 3 || (a.epss ?? 0) >= LIKELY_EXPLOITED);
  const fixable = serious.some((a) => a.fixedIn);

  const reasons = [`Worst severity: ${severity}`];
  if (epss >= LIKELY_EXPLOITED) {
    reasons.push(`More likely to be exploited than ${Math.floor(epss * 100)}% of known vulnerabilities`);
  }

  let tier = 'schedule';
  if (dev) {
    tier = 'watch';
    reasons.push('Only used in development');
  } else if (usage === 'not-found') {
    tier = 'watch';
    reasons.push('No import found in non-test code');
  } else if (usage === 'unknown') {
    reasons.push('Could not confirm whether the code imports it');
  } else {
    reasons.push('Your code imports it, or imports the package that pulls it in');
    if (serious.length && fixable) tier = 'fix-now';
  }
  reasons.push(advisories.some((a) => a.fixedIn) ? 'A fixed version is available' : 'No fixed version yet');
  return { tier, severity, epss, reasons };
}

export function compareFindings(a, b) {
  return TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier)
    || level(b.severity) - level(a.severity)
    || b.epss - a.epss
    || a.name.localeCompare(b.name);
}
