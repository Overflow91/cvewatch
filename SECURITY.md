# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/Overflow91/zerobrief/security/advisories/new)
rather than in a public issue. Include the page or endpoint, what you did, and what happened.

Only test this app and its own Worker. Don't run load tests or attacks against the public data sources it reads
(NVD, CISA KEV, FIRST EPSS, OSV, CVE.org, Have I Been Pwned or the news feeds).

## What the app does to stay safe

- The relay Worker answers `GET` and `HEAD` only (405 otherwise) and has no endpoint that writes data.
  KV is written only by its own daily cron.
- Per-IP rate limit on `/api/*` (120 requests a minute), which fails open so an outage of the limiter can't take
  the app down.
- Security headers on every response: `X-Content-Type-Options`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY`, `Permissions-Policy`, HSTS, COOP and CORP.
- A strict Content Security Policy on the page (`default-src 'none'`, scripts from the app only, `connect-src`
  limited to the data sources) and `default-src 'none'` on API answers.
- Everything shown on the page goes through `esc()`; only `https://` links are rendered or opened.
- Error messages are generic; details go to the Worker log only.
- The Refresh button has a 30 second cooldown, and NVD calls are queued to stay inside NVD's public limit.
- No API keys or secrets are used anywhere, so there is nothing to leak.

## Repository protection

See [docs/security.md](docs/security.md) for the GitHub rulesets and repository settings.
