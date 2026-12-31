import semver from 'semver';
import { parseLockfile, parsePnpm, parseYarn } from './lockfile.js';
import { parsePipfile, parsePoetry, parseRequirements, parseUv, pep440 } from './python.js';

const npmVersions = {
  stable: (v) => semver.prerelease(v) === null,
  // The newest version in a line is a better guess than the first fixed one, which can still pull in vulnerable packages.
  line: (v) => (semver.major(v) ? `${semver.major(v)}` : `0.${semver.minor(v)}`),
  valid: (v) => semver.valid(v) !== null,
  compare: semver.compare,
  satisfies: semver.satisfies,
  breaking: (from, to) => semver.major(to) !== semver.major(from) || (semver.major(to) === 0 && semver.minor(to) !== semver.minor(from)),
};
const js = { ecosystem: 'npm', versions: npmVersions, spec: (target, release) => `@${release?.version ?? npmVersions.line(target)}` };

/** Stay in the release line, so an upgrade never jumps further than it has to. */
function range(target, release) {
  // A newer release in this line is too new to trust, and only an exact version keeps it out.
  if (release && !release.newest) return `==${release.version}`;
  const from = release?.version ?? target;
  const line = pep440.line(from).split('.').map(Number);
  line.push(line.pop() + 1);
  return `>=${from}${from.includes('!') ? '' : `,<${line.join('.')}`}`;
}
const python = { ecosystem: 'PyPI', versions: pep440, spec: range };

/** In order of preference when one folder has several. `spec` writes the wanted version, `install` pins a direct dependency, `update` moves an indirect one. */
export const MANAGERS = {
  npm: { ...js, file: /^(?:package-lock|npm-shrinkwrap)\.json$/, parse: (lock) => parseLockfile(lock.text),
    install: (n, v) => `npm install ${n}${v}`, update: (n) => `npm update ${n}` },
  pnpm: { ...js, file: /^pnpm-lock\.yaml$/, parse: parsePnpm,
    install: (n, v, dev) => `pnpm add ${dev ? '-D ' : ''}${n}${v}`, update: (n) => `pnpm update ${n}` },
  yarn: { ...js, file: /^yarn\.lock$/, parse: parseYarn,
    install: (n, v, dev) => `yarn add ${dev ? '-D ' : ''}${n}${v}`,
    update: (n, { classic }) => (classic ? `Delete the ${n} entry from yarn.lock, then run yarn install` : `yarn up -R ${n}`) },
  uv: { ...python, file: /^uv\.lock$/, parse: parseUv,
    install: (n, v, dev, group = 'dev') => `uv add ${dev ? (group === 'dev' ? '--dev ' : `--group ${group} `) : ''}"${n}${v}"`, update: (n) => `uv lock --upgrade-package ${n}` },
  poetry: { ...python, file: /^poetry\.lock$/, parse: parsePoetry,
    install: (n, v, dev, group = 'dev') => `poetry add ${dev ? `--group ${group} ` : ''}"${n}${v}"`, update: (n) => `poetry update ${n}` },
  pipenv: { ...python, file: /^Pipfile\.lock$/, parse: parsePipfile,
    install: (n, v, dev) => `pipenv install ${dev ? '--dev ' : ''}"${n}${v}"`, update: (n) => `pipenv update ${n}` },
  pip: { ...python, parse: parseRequirements, spec: (target, release) => `==${release?.version ?? target}`,
    install: (n, v) => `Set ${n}${v} in your requirements file, then run pip install -r on it`,
    update: (n, { spec }) => MANAGERS.pip.install(n, spec) },
};

const folder = (path) => path.slice(0, path.split(', ')[0].lastIndexOf('/') + 1);
const depth = (path) => path.split(', ')[0].split('/').length;

/** Pick the topmost lockfile for each language. Returns the chosen ones and the paths left out. */
export function chooseLocks(files, manifests) {
  const found = [];
  const requirements = new Map();
  for (const file of files) {
    const name = file.path.slice(file.path.lastIndexOf('/') + 1);
    const manager = Object.keys(MANAGERS).find((m) => MANAGERS[m].file?.test(name));
    if (manager) {
      found.push({ ...file, manager });
      continue;
    }
    // requirements.txt, requirements-dev.txt and requirements/*.txt describe one install.
    const dir = folder(file.path).replace(/(^|\/)requirements\/$/, '$1');
    requirements.set(dir, [...(requirements.get(dir) ?? []), file]);
  }
  for (const [dir, group] of requirements) found.push({ manager: 'pip', path: group.map((f) => f.path).sort((a, b) => a.length - b.length).join(', '), files: group });

  const order = Object.keys(MANAGERS);
  found.sort((a, b) => depth(a.path) - depth(b.path) || order.indexOf(a.manager) - order.indexOf(b.manager) || a.path.localeCompare(b.path));
  const chosen = ['npm', 'PyPI'].map((e) => found.find((l) => MANAGERS[l.manager].ecosystem === e)).filter(Boolean);
  const nearby = [...manifests].sort((a, b) => depth(a.path) - depth(b.path));
  return {
    locks: chosen.map((l) => ({ ...l, manifests: nearby.filter((m) => m.path.startsWith(folder(l.path))) })),
    others: found.filter((l) => !chosen.includes(l)).map((l) => l.path),
  };
}
