# PackTriage

Paste a public GitHub repo. PackTriage tells you which vulnerable packages to fix first, and why, and which lines of your code the upgrade could break. Then it drafts the GitHub issue.

`npm audit` gives every alert the same volume. On the [demo app](https://github.com/Inward17/packtriage-demo) it reports 18 vulnerable packages. PackTriage turns them into **4 upgrades to make now** and 2 to watch.

Built for Quackathon on the [Produck](https://agentic.tryproduck.com/quickstart) MCP router.

## Run it

You need Node 22 or newer and a [Produck API key](https://agentic.tryproduck.com/quickstart).

```sh
npm install
export PRODUCK_API_KEY=your-key      # PowerShell: $env:PRODUCK_API_KEY = 'your-key'
npm start                            # http://localhost:4310
node backend/src/cli.js owner/name   # or use the command line
npm test
```

To keep a result, use the Export buttons above the upgrades: a Markdown report, a CSV for a spreadsheet, or the full data as JSON.

The command line tool takes `--format md`, `--format csv` or `--format json` to print the same files, `--fail-on-fix-now` to exit with code 2 when something needs fixing now (useful in CI), and `--verbose` to show every Produck call.

### Fix with Claude Code

`/fix-vulnerabilities owner/name` does the whole job in [Claude Code](https://claude.com/claude-code): it scans the repo, makes the Fix now upgrades in a local copy under `work/`, checks them, and offers to save the steps with the Produck plugin. The next repo starts from the saved workflow. It never pushes or opens a pull request unless you ask.

It needs the Produck plugin. Install it for this folder only (PowerShell, from this folder):

```powershell
New-Item -ItemType Directory -Force $HOME\.produck | Out-Null
Set-Content -Encoding utf8 $HOME\.produck\capture-directory (Get-Location).Path
claude plugin install produck --marketplace tryproduck/produck-plugin --scope local
```

Start `claude` in this folder and approve your computer in the browser page that opens. The first two lines limit what Produck records to this folder. Inside it, the plugin reads your prompts and tool calls, and sends masked workflow data to Produck. See [its README](https://github.com/tryproduck/produck-plugin/tree/main/plugins/claude-code) for how to turn telemetry off.

### With Docker

Set `PRODUCK_API_KEY` as above, or put it in a `.env` file, then:

```sh
docker compose up --build             # http://localhost:4310
docker compose run --rm packtriage node backend/src/cli.js owner/name
```

The key is passed in when the container starts and is never stored in the image. `compose.yaml` publishes the port on `127.0.0.1`, so only your own computer can reach it. If you use `docker run` instead, write `-p 127.0.0.1:4310:4310`: a plain `-p 4310:4310` lets others on your network start scans with your key.

## Folders

- `frontend/`: the page, one HTML file with no build step
- `backend/src/`: the server, the command line tool, the scan, and the Produck connection (`produck.js`)
- `backend/test/`: the tests

## How a scan works

| Step | Source | Reached through |
|---|---|---|
| Read the lockfiles and source files | GitHub archive | Direct |
| Match every installed version to known vulnerabilities | OSV | **Produck** |
| Look up how likely each CVE is to be exploited | FIRST EPSS | Direct (Produck has no route) |
| Look up how long each fixed version has been out | deps.dev | Direct (Produck has no route) |
| Find public write-ups about exploiting the worst ones | Tavily, then Exa | **Produck** |
| Read the changelog of each breaking upgrade | Firecrawl, then GitHub | **Produck**, then direct |
| Check whether the fix issue already exists | GitHub Issues | **Produck**, then direct |

PackTriage uses both Produck tools. `search` finds the routes when a scan starts, so no route ID is hardcoded, and it skips routes that need a login. `execute` runs up to 40 calls in one request and trims the replies inside Produck, so only the needed fields come back. Four of those requests run at once, routes are searched while the repo downloads, and the ranking appears before the write-up search ends.

## What it reads

| Language | Files |
|---|---|
| JavaScript | `package-lock.json` (npm 7+), `pnpm-lock.yaml` (pnpm 8+, lockfile version 6 to 9), `yarn.lock` (1 and later) |
| Python | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt` and `requirements*.lock` |

A repo with both languages gets both scanned: the topmost lockfile of each. Fix commands match the package manager.

Package managers have their own audits (`npm audit`, `pnpm audit`, `pip-audit`, and `uv audit`, still in preview). Those list alerts. PackTriage checks the same kind of data, then uses your code and exploit likelihood to say what to upgrade first.

## How it ranks

Packages are grouped by the direct dependency that brings them in, because that is what you upgrade.

- **Fix now:** ships to production, your code imports it (or its parent), a fix exists, and it is high or critical severity or in the top 10% for exploit likelihood
- **Schedule:** ships, but is lower risk, has no fix yet, or its use could not be confirmed
- **Watch:** development only, or no import found

Inside each group, the most severe comes first. The score out of 100 is the official CVSS base score times ten (CVSS 4 when the advisory has it, otherwise CVSS 3). A few advisories have no score; those show their severity word instead. Each threat also gets a plain sentence on what it could do, based on the weakness type (CWE) in its advisory.

## Which version it suggests

The safest stable version, not the newest one:

- **Nearest fixed release line:** `express@4.22.3`, not Express 5. Python upgrades get an upper limit too, such as `"docutils>=0.23.2,<0.24"`.
- **Out for at least 7 days:** hacked releases are usually caught within days. If a newer one is skipped, or the only fix is newer than that, the note beside the command says so. A release with no known date counts as too new. When a newer Python release is skipped, the command pins the exact version (`==`), because a range would install the skipped one.
- **Stable only:** alpha, beta and release candidate versions are never suggested. If only a test release has the fix, the package goes to Schedule.

Within that line it takes the newest version that passes, because the first fixed one can still pull in vulnerable packages. If deps.dev does not answer, npm, pnpm and Yarn commands name the line only (`express@4`) and the page says that release dates are missing.

## Will the upgrade break your code?

For each upgrade that crosses a breaking release, PackTriage reads the package's changelog and compares it with the functions your code uses. On the demo app, it points `jsonwebtoken` 9's change to `verify()` at `src/index.js:15`.

There are three answers, and none of them is "safe":

- **Names something your code uses:** the change, and the file and line to check.
- **Names nothing your code was seen using:** still run your tests.
- **Could not check, or only partly:** says why, such as releases with no notes.

It matches names. It does not run your code, so a match can turn out harmless and a change described only in general words can be missed. It checks the 6 most urgent breaking upgrades of direct dependencies in each scan. Produck cuts long pages at 50,000 characters, so when a changelog does not reach back to your version, the whole file comes from GitHub instead.

## Prove the fix worked

Scan the same repo again after upgrading, and PackTriage compares both scans: what is fixed, what is still vulnerable, and what is new. On the page, enter the branch with the upgrades under "Made the upgrades? Prove it". In the terminal, name a branch or a local folder:

```
node backend/src/cli.js owner/name --fixed my-branch
node backend/src/cli.js owner/name --fixed ../my-copy
```

A package counts as fixed only if the second scan really checked it. If the lookup failed, the lockfile is gone or the exact version is no longer recorded, it is listed as "could not confirm". If the second scan finds new threats, the title says so instead of "Fix confirmed". GitHub scans show the commit they read. The result can be copied into a pull request.

This proves the known vulnerabilities are gone, not that the app still works. Run your tests for that.

## When something fails

- **Timeouts, rate limits, server errors:** retried with backoff, for the failed calls only. Produck's own wait time is respected, and one wait holds back every request instead of letting the others fail too.
- **Bad key or bad request:** not retried. You get a message saying what to fix.
- **Tavily down:** Exa takes over. If both fail, the ranking still works and the page says what is missing.
- **Firecrawl down:** changelog files come straight from GitHub. Projects that keep notes only on release pages show as not checked.
- **OSV down:** the scan fails. It never reports "no vulnerabilities" for packages it could not check; those are counted and listed.
- **Duplicate issues:** drafts carry a hidden marker, and open issues (up to 1,000) are checked for it first.

See it happen: `PACKTRIAGE_SIMULATE_DOWN=tavily npm start`. Simulated failures are labelled in the Produck calls panel.

## Limits

- Release age is checked for the packages a command names, not for the indirect packages that come with them.
- JavaScript and Python only. Other lockfiles in the repo are named in the results, not scanned.
- Python packages without an exact version (`requests>=2`) cannot be checked. They are counted and listed.
- A Python import name can differ from the package name, so a package with no import found goes to Schedule, never to Watch.
- `Pipfile.lock` and plain `requirements.txt` files do not record what pulls a package in. With a `Pipfile`, packages it does not list go to Schedule. Without one, and in plain requirements, every package counts as direct.
- Lockfiles in test and example folders are not scanned.
- pnpm and uv lockfiles, and compiled requirements, do not record which versions a parent accepts. The fix command says what to do if it changes nothing.
- "Imported" means the package is loaded, not that the vulnerable function is called.
- Write-up links are search results. They have not been verified.
- PackTriage never posts to GitHub. You review and submit the prefilled issue yourself.
