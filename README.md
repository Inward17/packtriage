# PatchFirst

Paste a public GitHub repo. PatchFirst tells you which vulnerable npm packages to fix first, and why, then drafts the GitHub issue.

`npm audit` gives every alert the same volume. On the [demo app](https://github.com/Inward17/patchfirst-demo) it reports 18 vulnerable packages. PatchFirst turns them into **4 upgrades to make now** and 2 to watch.

Built for Quackathon on the [Produck](https://agentic.tryproduck.com/quickstart) MCP router.

## Run it

You need Node 22 or newer and a [Produck API key](https://agentic.tryproduck.com/quickstart).

```sh
npm install
export PRODUCK_API_KEY=your-key      # PowerShell: $env:PRODUCK_API_KEY = 'your-key'
npm start                            # http://localhost:4310
node src/cli.js owner/name           # or use the command line
npm test
```

## How a scan works

| Step | Source | Reached through |
|---|---|---|
| Read `package-lock.json` and source files | GitHub archive | Direct |
| Match every installed version to known vulnerabilities | OSV | **Produck** |
| Look up how likely each CVE is to be exploited | FIRST EPSS | Direct (Produck has no route) |
| Find public write-ups about exploiting the worst ones | Tavily, then Exa | **Produck** |
| Check whether the fix issue already exists | GitHub Issues | **Produck**, then direct |

PatchFirst uses both Produck tools. `search` finds the routes when a scan starts, so no route ID is hardcoded, and it skips routes that need a login. `execute` runs up to 40 calls in one request and trims the replies inside Produck, so only the needed fields come back. Four of those requests run at once, routes are searched while the repo downloads, and the ranking appears before the write-up search ends.

## How it ranks

There is no hidden score. Packages are grouped by the direct dependency that brings them in, because that is what you upgrade.

- **Fix now:** ships to production, your code imports it (or its parent), a fix exists, and it is high or critical severity or in the top 10% for exploit likelihood
- **Schedule:** ships, but is lower risk, has no fix yet, or its use could not be confirmed
- **Watch:** development only, or no import found

## When something fails

- **Timeouts, rate limits, server errors:** retried with backoff, for the failed calls only. Produck's own wait time is respected, and one wait holds back every request instead of letting the others fail too.
- **Bad key or bad request:** not retried. You get a message saying what to fix.
- **Tavily down:** Exa takes over. If both fail, the ranking still works and the page says what is missing.
- **OSV down:** the scan fails. It never reports "no vulnerabilities" for packages it could not check; those are counted and listed.
- **Duplicate issues:** drafts carry a hidden marker, and open issues are checked for it first.

See it happen: `PATCHFIRST_SIMULATE_DOWN=tavily npm start`. Simulated failures are labelled in the Produck calls panel.

## Limits

- npm only, with a `package-lock.json` from npm 7 or newer. In a repo with several lockfiles, the topmost one is scanned.
- "Imported" means the package is loaded, not that the vulnerable function is called.
- Write-up links are search results. They have not been verified.
- PatchFirst never posts to GitHub. You review and submit the prefilled issue yourself.
