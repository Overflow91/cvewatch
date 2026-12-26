# Architecture

ZeroBrief app is an installable web app (PWA). It shows the same tabs as the ZeroBrief website, but it keeps no
CVE database: the device reads public APIs directly, and a small Cloudflare Worker (the relay) does only what a
browser can't.

```
 Phone / desktop browser                                   Cloudflare (free plan)
 ┌──────────────────────────────────────┐                ┌──────────────────────────────┐
 │ index.html  page, styles             │  static files  │ Worker "zerobrief-app"       │
 │ app.js      tabs and rendering       │◄───────────────┤  public/ (static assets)     │
 │ data.js     answers /api/... locally │                │  relay.js                    │
 │ cvemap.js   CVE record parsing       │  /api/feed     │   /api/feed?i=N  news feeds  │
 │ sw.js       offline cache            │  /api/brief    │   /api/brief     AI brief    │
 └──────┬───────────────────────────────┘  /api/trivia   │   /api/trivia    AI trivia   │
        │ direct HTTPS (CORS)            ◄───────────────┤  KV  brief, trivia, headlines│
        ▼                                                │  AI  Workers AI (cron only)  │
 NVD · CISA KEV (GitHub mirror) · FIRST EPSS ·           │  cron */5 0 * * *  (00:00 UTC)│
 OSV · CVE.org · Have I Been Pwned                       └──────────────────────────────┘
```

## The page (`public/`)

| File | Job |
| --- | --- |
| `index.html` | Page shell and all styles (no external fonts, scripts or images). |
| `app.js` | Tabs: Overview, All CVEs, New (48h), Exploited, Trends, Breaches, Watchlist, News, Daily brief, Trivia, Flagged, Lookup, Packages. Hash routing (`#tab`), the CVE detail drawer, theme toggle, Refresh button (30 s cooldown), install prompt. Watchlist and flagged articles are kept in `localStorage`. |
| `data.js` | The data layer. The page calls `api("/api/...")` exactly as it did on the website; `data.js` answers each call from the public APIs. |
| `ai.js` | Optional "Use your own AI" for the daily brief: talks straight to Ollama, Claude, Gemini or OpenRouter, checks the answer and takes links only from real news items. |
| `cvemap.js` | Turns NVD and CVE.org records into the page's record shape (title, type, severity, affected product, patch status). Ported from the website so both read the same. |
| `sw.js` | Service worker. App files: served from cache and refreshed in the background. Relay answers: network first, last good copy offline. |
| `_headers` | Security headers and Content Security Policy for the static files. |
| `manifest.webmanifest`, icons | Install as an app; shortcuts to New, Exploited and Lookup. |

## Data layer (`data.js`)

- **Cache**: every answer is kept in memory and in Cache Storage with a time limit (10 minutes for CVE pages,
  6 hours for KEV and EPSS, 1 day for breaches and single CVEs). Requests for the same thing at the same time share
  one download. When a source is down the last saved answer is shown and the header says the data is offline.
- **NVD limit**: NVD allows 5 requests per 30 seconds without a key. All NVD calls go through one queue that
  never goes over that, and backs off on 403/429/503.
- **6-month window**: NVD accepts 120 days per query, so the window is split into two ranges. NVD returns results
  oldest first, so `nvdSlice()` reads each range from the end to page newest first.
- **Overview** loads news, the brief and KEV at the same time as the NVD 48-hour list.
- **Trends** counts the last 4 weeks by severity in the background (about 2 minutes the first time, then cached
  for a week per finished week).

| Page request | Source |
| --- | --- |
| `/api/cves`, `/api/new`, `/api/watch`, `/api/trends` | NVD CVE API 2.0 |
| `/api/kev` | CISA KEV via `raw.githubusercontent.com/cisagov/kev-data` |
| `/api/epss`, `/api/epsstop` | FIRST EPSS |
| `/api/cve/<id>` | NVD, falling back to CVE.org, plus OSV packages |
| `/api/packages` | OSV query API |
| `/api/breaches` | Have I Been Pwned public breach list (no key) |
| `/api/news`, `/api/sources` | relay `/api/feed?i=0..18` |
| `/api/brief`, `/api/trivia` | relay |

## Relay Worker (`worker/relay.js`)

- `GET /api/feed?i=N` fetches one of 19 fixed RSS/Atom feeds (15 named sources plus 4 regional ones), parses it and
  keeps it in memory for 15 minutes. Feed sites block browser requests, which is why this goes through the Worker.
- `GET /api/brief` and `GET /api/trivia` return what the cron saved in KV today.
- Everything else is the static files (`run_worker_first` is set only for `/api/*`).
- **Cron** `*/5 0 * * *` runs 12 times between 00:00 and 00:55 UTC. Runs 0 to 4 gather
  headlines from 3 feeds each, runs 5 to 10 make the brief and trivia (retrying if one failed). Each run does one
  small job so it stays inside the free plan's CPU limit.
- **AI models** are tried in order: Mistral Small 3.1 (JSON mode), Llama 3.3 70B, Llama 4 Scout. If all fail, the
  brief lists the top headlines and says so.

## Use your own AI

The shared brief above stays the default. In the Daily brief tab a user can also pick a service, load its model list and
write their own brief from the same headlines. The request goes from the device to that service, so it uses none of the
relay's free allowance. It only runs when the user presses the button, because paid services charge per use. OpenAI isn't
offered directly because browser access to its API has been unreliable; its models are available through OpenRouter.
Ollama must allow the app's address in its `OLLAMA_ORIGINS` setting.

## Regional news

Up to 5 articles a day from the regional feeds (15 to 18) are mixed into News. As on the website they are never
labelled or treated differently on the page. iTnews and The Guardian use a strict headline filter so general news
doesn't slip in.
