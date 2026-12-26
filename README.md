# ZeroBrief app

**Live site: [zerobrief.pages.dev](https://zerobrief.pages.dev)**

This repo holds an installable web app (PWA) version of the [ZeroBrief website](https://zerobrief.pages.dev).
It has the same tabs and design, but it keeps **no CVE database**: every tab reads live from public APIs on the
device, with a short-lived cache so tabs open quickly, stay inside rate limits and still work offline.

The website (Cloudflare Pages, the `zerobrief` Worker and its D1 database) is separate and isn't changed by this app.

**Status:** the app is built and tested, but it hasn't been published yet. To run your own copy, see [Deploy](#deploy-cloudflare-free-plan).

## Where the data comes from

| Data | Source | How |
| --- | --- | --- |
| CVE lists, search, detail | [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | Straight from the device, max 5 requests per 30 s (NVD's public limit) |
| Exploited list, ransomware flag | [CISA KEV](https://github.com/cisagov/kev-data) (official GitHub mirror) | Straight from the device, cached 6 h |
| Exploit probability | [FIRST EPSS](https://www.first.org/epss/api) | Straight from the device |
| Package advisories, affected packages | [OSV](https://google.github.io/osv.dev/api/) | Straight from the device |
| CVEs NVD hasn't processed yet | [CVE.org](https://cveawg.mitre.org/api/cve/) | Fallback in the detail view |
| Breaches | Have I Been Pwned public breach list | Straight from the device, cached 1 day |
| News | Security news feeds | Through the relay Worker (feed sites block browsers) |
| Daily brief, trivia | Workers AI | Made once a day by the relay's cron, kept in KV |
| Your own brief (optional) | Ollama, Claude, Gemini or OpenRouter | Straight from the device with the user's own AI; the key never reaches the relay |

The 6-month CVE window is kept: NVD allows 120 days per query, so the app pages across two date ranges, newest first.

## Layout

- `public/` the app: `index.html` (page and styles), `app.js` (views, ported from the website), `data.js` (live data
  layer that answers the page's `/api/...` calls), `cvemap.js` (CVE parsing shared with the website), `sw.js`
  (offline), `manifest.webmanifest`, icons, `_headers` (security headers and CSP).
- `worker/relay.js` the Worker: serves `public/` and three endpoints, `/api/feed?i=N`, `/api/brief`, `/api/trivia`.
- `test/` `npm test` runs everything against mocked services (no network).

## Differences from the website

- Patch filter and exact score search (9.8, 7-9) aren't available in All CVEs: NVD can't filter on them. A score
  search shows the matching severity band instead. Severity sort orders the CVEs on the current page.
- Trends counts the last 4 weeks from NVD (about 2 minutes the first time, then cached); incident types, vendors and
  patch availability use the last 48 hours. The website covers 6 months and recalculates every Monday.
- Breaches lists only Have I Been Pwned entries. The website adds breaches confirmed or reported in news stories and
  company filings, which needs a daily server job.
- New: people who connect their own AI can write a daily brief whenever they like (Daily brief tab, "Use your own AI").
- New: a Packages tab (OSV) and affected packages in the CVE detail view.
- NVD API keys can't be used from a browser (NVD blocks the header), so the public limit applies.

## Documentation

- [docs/architecture.md](docs/architecture.md) how the app, data layer and relay Worker fit together
- [docs/development.md](docs/development.md) tests, local run, deploy and making changes
- [docs/security.md](docs/security.md) GitHub rulesets and settings, and the app's security checks
- [SECURITY.md](SECURITY.md) how to report a vulnerability

## Deploy (Cloudflare free plan)

1. `npx wrangler kv namespace create zerobrief-app` and put the id in `wrangler.jsonc`.
2. `npx wrangler deploy` creates the `zerobrief-app` Worker. Nothing else in the account changes.

## Licence

The code is available under the [MIT License](LICENSE). It covers this code only: the CVE, breach and news data the app
shows belongs to its sources and keeps their own terms.
