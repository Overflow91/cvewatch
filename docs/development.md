# Development and deployment

## Requirements

- Node.js 22 or newer (tests use the built-in `node:test`; there are no npm dependencies).
- A Cloudflare account on the free plan, and `npx wrangler` for deploying.

## Run the tests

```
npm test
```

All outside services (NVD, KEV, EPSS, OSV, CVE.org, HIBP, feeds, Workers AI, KV) are mocked in `test/mock.mjs` and
`test/relay.test.mjs`, so the tests run offline. CI runs the same command on every pull request
(`.github/workflows/ci.yml`), and the `test` check must pass before anything merges into `main`.

| Test file | Covers |
| --- | --- |
| `test/data.test.mjs` | every page request answered by `data.js`, paging across the 6-month window, the NVD rate limit, offline fallback, shared downloads |
| `test/ai.test.mjs` | "Use your own AI": addresses, key storage, hostile headlines and answers, error messages |
| `test/relay.test.mjs` | feed parsing, routes, methods, security headers, rate limiting, the daily cron, AI fallback |

## Run it locally

```
npx wrangler dev
```

This serves `public/` and the relay at http://localhost:8787. The service worker registers only over HTTPS, so
offline mode is tested on the deployed app.

## Deploy (free plan)

1. Create the KV namespace once: `npx wrangler kv namespace create zerobrief-app`, and put its id in
   `wrangler.jsonc`.
2. `npx wrangler deploy` creates or updates the `zerobrief-app` Worker. Nothing else in the account changes: the
   website (`zerobrief`), its D1 database and the other Workers are separate.
3. The brief and trivia appear after the next daily cron run (00:00 to 00:55 UTC).

## Making changes

- Work on a branch and open a pull request into `main`; the ruleset blocks direct pushes and force-pushes.
- After changing any file listed in `SHELL` in `public/sw.js`, nothing else is needed: the service worker serves the
  cached copy and fetches the new one in the background. Bump `VERSION` only when the list of files changes.
- If you add a data source, add its origin to `connect-src` in `public/_headers` and a mock for it in
  `test/mock.mjs`.
- Keep every value that comes from a data source going through `esc()` and every link through `safeUrl()`.
- Follow the rules in [security.md, section 3](security.md#3-rules-for-every-change), for example never return
  exception text to a visitor.
