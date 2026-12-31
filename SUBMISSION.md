# PackTriage

**Know which vulnerable package to fix first.**

Code: https://github.com/Inward17/packtriage
Demo app: https://github.com/Inward17/packtriage-demo

## The problem

Run `npm audit` on the small demo app and it reports 18 vulnerable packages, 13 of them marked high. It does not say which one matters. Most teams either upgrade everything and break something, or stop reading the alerts.

## What it does

Paste a public GitHub repo. PackTriage checks every installed package, then sorts the result into three groups:

- **Fix now:** it ships, your code uses it, the risk is serious, and a fix exists
- **Schedule:** it ships, but the risk is lower, there is no fix yet, or its use could not be confirmed
- **Watch:** development only, or never imported

On the demo app, the alerts become **4 upgrades to make now** and 2 to watch. Each one shows a severity score out of 100 (the official CVSS score times ten), what the threat could do in plain words, its reasons, the exact command to run, and a ready-written GitHub issue. You review and submit the issue yourself.

It suggests the safest stable version, not the newest one: a release in the nearest fixed line that has been out for at least a week. Test releases are never suggested, and if the only fix is newer than a week, it says so.

It reads npm, pnpm, Yarn, uv, Poetry, Pipenv and pip files, and runs with Node or Docker.

## How it uses Produck

- **`search`** finds the API routes when a scan starts. No route ID is hardcoded, and routes that need a login are skipped.
- **`execute`** runs up to 40 vulnerability lookups in one call, with four calls at a time. The replies are trimmed inside Produck, so only the fields it uses come back.
- **Real APIs behind it:** OSV for known vulnerabilities, Tavily and Exa for public exploit write-ups, and GitHub to check whether the issue already exists.
- **The Produck plugin** closes the loop in Claude Code. `/fix-vulnerabilities owner/name` looks for a saved workflow, scans the repo, makes the upgrades in a local copy, checks them, and offers to save the steps in Produck for the next repo.

Four things are fetched without Produck: the repo archive, exploit likelihood scores from FIRST and release dates from deps.dev (Produck has no route for either), and GitHub issues when Produck's GitHub route is rate limited.

## When things go wrong

- Only the lookups that failed are retried. If Produck says to wait, every call waits.
- If Tavily is down, Exa takes over. If both are down, the ranking still works and the page says what is missing.
- If a package could not be checked, the result says so. It is never counted as safe.
- A wrong key or a missing repo gives a clear message, not a stack trace.

## How I checked it

- On `django/djangoproject.com`, PackTriage and the official `pip-audit` checked the same 81 packages and found the same 3 vulnerable ones.
- On the demo app, it matches `npm audit` except for `mocha`, which npm counts only because of the packages it depends on.
- On OWASP NodeGoat, it checked all 1,091 packages in 56 seconds, including two rate limit waits.
- In a copy of the demo app, running the 4 suggested upgrades cleared every package marked Fix now, confirmed with `npm audit`.
- `/fix-vulnerabilities` cleared every Fix now package in the demo app twice. The first run had no saved workflow and took 47 turns and 118 seconds. The second reused the one saved in Produck and took 40 turns and 93 seconds. That is one run each, and the permissions and instructions also improved in between, so not all of the gain comes from reuse.
- 61 automated tests cover lockfile reading, ranking, retries, issue drafts, the server and a full scan.

## Limits

- JavaScript and Python only, and public repos only.
- "Uses it" means your code imports the package, not that it calls the vulnerable function.
- Exploit write-ups are search results. Nobody has verified them.
