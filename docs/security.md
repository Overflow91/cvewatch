# Security

This page covers two things: how the GitHub repository is protected, and how the app itself is protected.
The vulnerability reporting policy is in [SECURITY.md](../SECURITY.md).

## 1. GitHub repository protection

GitHub only offers rulesets on **public** repositories on the free plan (private ones need paid GitHub Pro, which
this project doesn't use). The repository has no keys, passwords or tokens in any commit, so it is safe to make public.

### Rulesets (in `.github/rulesets/`)

| Ruleset | Applies to | What it blocks |
| --- | --- | --- |
| `protect-main.json` | the default branch and `main` | deleting the branch, force-pushes (rewriting history), merge commits (linear history), any change that doesn't go through a pull request, merging while the `test` check fails or is out of date, merging with unresolved review comments. Squash merge only. Nobody can bypass it. |
| `protect-tags.json` | every tag | deleting, moving or force-updating a tag. Only the repository admin can bypass (to fix a mistaken tag). |

Pull requests need 0 approvals because the owner is the only maintainer (GitHub doesn't let you approve your own
pull request). If a second maintainer joins, raise `required_approving_review_count` to 1 and set
`require_code_owner_review` to `true`; `.github/CODEOWNERS` already names the owner.

**Order matters.** Import them after the app's pull requests are merged into `main` and `main` is set as the
default branch (Settings → General → Default branch). The default branch is currently the app's work branch, and
`~DEFAULT_BRANCH` would lock that branch too.

**Import them** (once the repository is public): Settings → Rules → Rulesets → New ruleset → **Import a ruleset**,
pick the JSON file, check the summary, then **Create**. Do it for both files.

### Repository settings to switch on (all free on a public repository)

Settings → **General**
- Pull Requests: allow **squash merging** only; tick **Always suggest updating pull request branches** and
  **Automatically delete head branches**.
- Leave **Allow auto-merge** off.

Settings → **Advanced Security** (called "Code security" on some accounts)
- **Private vulnerability reporting**: Enable (the link in SECURITY.md needs it).
- **Dependency graph**, **Dependabot alerts**, **Dependabot security updates**: Enable.
- **Code scanning → CodeQL analysis**: Set up → Default (scans the JavaScript on every pull request).
- **Secret Protection** / **Secret scanning** and **Push protection**: Enable (blocks a push that contains a key).

Settings → **Actions → General**
- Actions permissions: **Allow Overflow91, and select non-Overflow91, actions** with
  "Allow actions created by GitHub" ticked (the CI uses only `actions/checkout` and `actions/setup-node`).
- **Require approval for all external contributors** for fork pull request workflows.
- Workflow permissions: **Read repository contents and packages permissions**, and leave
  **Allow GitHub Actions to create and approve pull requests** unticked.

Your account (github.com/settings/security)
- Two-factor authentication on, preferably with a passkey or security key.
- Review **Applications** and **Sessions** now and then and remove anything you don't recognise.

### Files in the repository that support this

- `.github/workflows/ci.yml` runs `npm test` on every pull request. It has read-only permissions, no secrets,
  doesn't keep the checkout token, and pins each action to a full commit SHA.
- `.github/dependabot.yml` opens weekly update pull requests for those pinned actions (and npm packages if any
  are added).
- `.github/CODEOWNERS` makes the owner the reviewer of every file.
- `SECURITY.md` tells people how to report a problem privately.

## 2. App protection, checked against the website's security baseline

The website's skill file (`zerobrief-cloudflare.skill`) lists a security baseline and related owner rules.
Each item was checked against this app:

| Item from the skill | In this app | Where |
| --- | --- | --- |
| GET/HEAD only, 405 otherwise | Yes. The 405 answer now also carries the security headers and an `Allow` header. | `worker/relay.js` `route()` |
| Per-IP rate limit, 120/min, fails open | Yes, on all `/api/*` routes (`RL` binding). A 429 now carries `Retry-After: 60`. "Heavy routes cost 5" isn't needed: the relay has no heavy routes, feeds are cached for 15 minutes in memory. | `relay.js`, `wrangler.jsonc` |
| Security headers (nosniff, no-referrer, DENY framing, Permissions-Policy, HSTS, COOP, CORP) | Yes on API answers. CORP was missing on the static files and is now added. | `SECH` in `relay.js`, `public/_headers` |
| Strict CSP (`default-src 'none'`, `img-src 'self' data:`) | Yes on the page; scripts are app-only files, `connect-src` lists only the data sources. API answers now also send `default-src 'none'`. | `public/_headers`, `relay.js` |
| Generic error messages | Yes, since code scanning alert 1. The first version passed raw exception text to visitors in two places (`/api/feed` `err` and the brief's `err`). Both now return a fixed message and log the details; a test fails if any exception text reaches a response. | `relay.js`, `test/relay.test.mjs` |
| Visitors can never write | Yes. No write endpoints; KV is written only by the cron. The app has no database. | `relay.js` |
| Refresh button 30 s cooldown | Yes. | `public/app.js` |
| Every value through `esc()` | Yes; every value from a data source is escaped before it goes into the page. | `public/app.js` |
| Only https links rendered | Yes. Links pass `safeUrl()`; NVD/CVE.org references and feed items without `https://` are dropped. | `app.js`, `data.js`, `relay.js` `parseFeed()` |
| Never pay for anything | Yes. Workers Free, one KV namespace, Workers AI free allowance, GitHub free plan. No keyed APIs. | `wrangler.jsonc` |
| Security tests only against this site | Written into SECURITY.md. | `SECURITY.md` |
| Leave the live site and other Workers in the account alone | Yes. The app deploys as its own Worker, `zerobrief-app`. | `wrangler.jsonc` |
| No SSRF through the relay | Yes. `/api/feed` takes only a number that picks from a fixed list of feed URLs. | `relay.js` |

Items from the skill that don't apply to the app: D1 write budget (no database), NVD API key (the app runs in
the browser and NVD blocks the key header there, so none is used).

## 3. Rules for every change

These come from real mistakes in this project. Follow them in every change to the code.

1. **No exception text in responses.** Never put `e.message`, `e.stack`, `String(e)` or an upstream error body
   into anything a visitor can fetch (JSON, headers, KV values that an endpoint returns). Log it with
   `console.error` and return a fixed message such as "Feed temporarily unavailable". A boolean or a fixed code is
   fine when the page needs to know something failed. *(CodeQL alert 1, "Information exposure through a stack
   trace", December 2026.)*
2. **Every value from a data source goes through `esc()`, every link through `safeUrl()`.**
3. **No secrets, account IDs, personal emails or personal details in the repo**, including docs and comments.
   The repo is public. Commit with your GitHub noreply address.
4. **Add a test for every security rule you rely on**, so CI and the `test` check catch a regression.
5. **Read code scanning alerts before merging.** CodeQL runs on every pull request; fix the cause in a normal
   pull request with a test, rather than merging an autofix without one.

## 4. "Use your own AI" (`public/ai.js`)

- **Key**: kept for the browser tab only unless the user ticks Remember; sent only in a header, only to the chosen
  service. It never reaches the relay, a URL, the saved brief or an error message. "Forget my AI" deletes it.
- **Where data can go**: fixed addresses only. The CSP `connect-src` list must match them exactly (tested).
- **Prompt injection**: headlines are untrusted. Hidden characters are removed, items are sent as JSON data, and the
  model has no tools, so the worst a hostile headline can do is change the wording of that user's own brief.
- **Answers are untrusted too**: fixed shape, length limits, web addresses removed, everything through `esc()`, and
  links come only from the real news items by number.

## 5. Shared brief and feeds (`worker/relay.js`)

- Headlines are untrusted. Items that talk to the AI are dropped before the prompt is built, the rest go in as JSON
  data under fixed rules, and the models have no tools, secrets or write access.
- AI output must match a strict shape and cite real items. Web addresses are removed. Output with a phone number or
  talk of its own instructions is rejected and the next model is tried.
- The feed parser is linear-time, so a malformed feed can't tie up the Worker, and it strips hidden characters.
- Visitors can only read. Only the cron writes to KV.
- Every event must match an item it cites, and every number or CVE ID must appear in those items; sentences that fail
  are removed. The page shows which outlets reported each event and says when there is only one.
