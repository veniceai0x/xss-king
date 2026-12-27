# XSS-King

Advanced XSS scanning tool with automatic parameter discovery, hidden parameter detection, and context-aware payload generation.

## Features

- **Automatic parameter discovery** — extracts parameters from HTML forms/links and from JavaScript sources (`req.query`, `URLSearchParams.get()`, `$_GET`, etc.)
- **Hidden parameter detection** — wordlist-based probing with response diffing to find parameters the application reacts to even when not linked
- **Context-aware XSS engine** — detects injection context (HTML body, attribute, tag, script code, script string literals) and crafts payloads that can actually execute in that context (script breakout, quote breakout)
- **Reflected XSS scanning** with evidence URLs and escape-aware verification (escaped/unicode-escaped reflections are not false positives)
- **DOM XSS scanning** — static source-to-sink analysis of inline and external JavaScript with configurable source/sink groups. Sources: `location.*` + `URLSearchParams` (`url`), `document.referrer/URL/documentURI/title/cookie`, `navigator.userAgent/appVersion/platform/language`, `window.name` (`browser`), `localStorage`/`sessionStorage` (`storage`), DOM element `.value` (`element`), function return values (`function`), `postMessage` events (`postmessage`), with expression-level taint propagation. Sinks: `innerHTML`/`outerHTML`/`insertAdjacentHTML` (`html`), `document.write` (`write`), `eval`/`new Function`/string `setTimeout` (`code`), event-handler `setAttribute` (`attribute`), `location` assignment/`window.open`/`srcdoc` (`navigation`), jQuery `.html()`/`.append()`/`.prepend()` (`jquery`). Findings in minified scripts are marked low confidence
- **Crawling** — bare domains auto-crawl up to 5 same-origin pages (links + iframes); `--crawl <n>` / `--no-crawl` to control; each page gets parameter discovery, hidden param probing (configurable via `--hidden-pages`), reflected scanning, and DOM analysis
- **Authenticated scanning** — custom headers (`-H "Name: value"`, repeatable) and cookies (`--cookie "a=b"`) for protected targets; HTTP error statuses surface as clear errors
- **POST form scanning** — parses forms and injects payloads into POST fields, with the same context-aware verification as GET params
- **Multi-step DOM taint** — tracks taint through storage objects (`DB.save(x)` → `DB.getPosts()`), `+=` assignments, and `innerHTML +=` sinks (e.g. XSS Game level 2 stored DOM XSS)
- **Politeness & blind payloads** — `--delay <ms>` between requests; `--blind <callback-url>` adds callback payloads (you host the endpoint)
- **Scan reports** — `-r <dir>` writes a structured `report.json` (summary + per-page params + findings) and a styled `report.html` dashboard (summary cards, findings tables with context/confidence badges, per-page parameter lists), including Content-Security-Policy presence

## Installation

Requires **Node.js 18+**. No dependencies to install.

```bash
git clone https://github.com/veniceai0x/xss-king.git
cd xss-king
node src/cli.js --help
```

## Quick start

Just give it a URL or domain — everything runs automatically and reports are saved:

```bash
node src/cli.js example.com
node src/cli.js https://target.example/page?id=1
```

This runs the full pipeline (parameter discovery + hidden parameters + reflected XSS + DOM XSS) and writes `reports/report.html` (open in a browser) and `reports/report.json` (raw results).

**Bare domains auto-crawl**: when you give only a domain, the tool crawls up to 5 same-origin pages (links + iframes), scans each page for parameters and hidden parameters, validates reflected XSS, and aggregates everything into one structured report.

Optional shortcut after `npm link`: `xss-king example.com`.

### Everything in one command reference

```bash
# Full automated scan with reports (default)
node src/cli.js <url-or-domain>

# Same, explicitly
node src/cli.js -u "https://target.example/page?id=1" -r ./reports

# No report files
node src/cli.js example.com --no-report

# Recon only: params + hidden params, no active payload scanning
node src/cli.js example.com --skip-scan --skip-dom

# Reflected XSS only
node src/cli.js example.com --skip-hidden --skip-dom

# DOM XSS only — fast
node src/cli.js example.com --skip-hidden --skip-scan

# DOM with custom source/sink groups
node src/cli.js example.com --skip-hidden --skip-scan --dom-sources browser --dom-sinks code

# Custom wordlist / param cap
node src/cli.js example.com -w ./my-params.txt --max-params 50

# Crawl control
node src/cli.js example.com --crawl 10     # crawl up to 10 same-origin pages
node src/cli.js example.com --no-crawl     # disable crawling on a bare domain
node src/cli.js example.com --hidden-pages 3   # probe hidden params on 3 pages (default: 1)

# Authenticated scanning
node src/cli.js example.com/admin -H "Authorization: Bearer TOKEN" --cookie "session=abc"

# Politeness and blind XSS payloads
node src/cli.js example.com --delay 200
node src/cli.js example.com --blind "https://your-callback.example/xss"
```

## All commands with examples

### Basic scans

```bash
# Full scan of a URL that already has parameters
node src/cli.js -u "https://target.example/search?q=test"

# Full scan + save reports
node src/cli.js -u "https://target.example/page?id=1" -r ./reports

# Show help
node src/cli.js --help
```

### Hidden parameter discovery

```bash
# Full scan including hidden parameter probing (default behavior)
node src/cli.js -u "https://target.example/panel"

# Hidden parameter probing only (skip reflected + DOM scanning) — fast recon
node src/cli.js -u "https://target.example/panel" --skip-scan --skip-dom

# Use your own parameter wordlist
node src/cli.js -u "https://target.example/panel" -w ./my-params.txt
```

### Reflected XSS scanning only

```bash
# Skip hidden probing and DOM analysis; scan known params only
node src/cli.js -u "https://target.example/search?q=test" --skip-hidden --skip-dom

# Cap the number of params scanned on large sites
node src/cli.js -u "https://target.example/search" --max-params 50
```

### DOM XSS scanning

```bash
# DOM analysis only — fast, no wordlist probing
node src/cli.js -u "https://target.example/page" --skip-hidden --skip-scan

# Only browser-builtin sources (navigator.*, document.title, window.name, ...)
node src/cli.js -u "https://target.example/page" --skip-hidden --skip-scan --dom-sources browser

# Only code-execution sinks (eval, new Function, string setTimeout)
node src/cli.js -u "https://target.example/page" --skip-hidden --skip-scan --dom-sinks code

# Storage sources -> HTML sinks, skipping minified bundles for speed
node src/cli.js -u "https://target.example/page" --skip-hidden --skip-scan \
  --dom-sources storage,element --dom-sinks html --skip-dom-minified
```

**DOM source groups** (`--dom-sources`): `url` (location.*, URLSearchParams), `browser` (navigator.*, document.referrer/URL/documentURI/title/cookie, window.name), `storage` (localStorage/sessionStorage), `element` (DOM .value), `function` (function return values), `postmessage` (postMessage events). Default: all.

**DOM sink groups** (`--dom-sinks`): `html` (innerHTML/outerHTML/insertAdjacentHTML), `write` (document.write), `code` (eval/new Function/string setTimeout), `attribute` (event-handler setAttribute), `navigation` (location assignment/window.open/srcdoc), `jquery` (.html()/.append()/.prepend()). Default: all.

### Combining flags

```bash
# Recon only: discover params + hidden params, no active payload scanning
node src/cli.js -u "https://target.example/" --skip-scan --skip-dom -r ./recon

# DOM-only scan of several pages in a loop
for p in lab1 lab2 lab3; do
  node src/cli.js -u "https://target.example/$p" --skip-hidden --skip-scan
done

# Quick reflected scan, report only (no hidden probing, no DOM)
node src/cli.js -u "https://target.example/search?q=x" --skip-hidden --skip-dom -r ./quick
```

## Reading the output

```
[*] Target: ...              Scan target
[*] HTML params / JS params  Parameters discovered from the page and its scripts
[+] Hidden param: ...        Parameter the app reacts to but is not linked
[+] XSS: param=...           Reflected XSS confirmed; context and payload shown, plus evidence URL
[+] DOM XSS: ...             Static DOM source-to-sink flow; script location and code snippet
[?] possible DOM XSS: ...    Same, but from a minified script (low confidence)
[*] Reports written: ...     report.json and report.html paths
```

Contexts reported for reflected XSS: `html`, `attribute`, `tag`, `script` (code), `script-string:single|double|backtick`.

## Browser mode (optional)

For JavaScript-rendered crawling and live verification that payloads actually execute, install Playwright (optional dependency):

```bash
npm install
npx playwright install chromium
```

```bash
node src/cli.js example.com --browser              # JS-rendered crawl + rendered-DOM discovery + live verification
node src/cli.js example.com/page --browser         # render a single page and verify findings
```

- Crawling follows links and iframes added by JavaScript, not just static HTML
- Parameter discovery runs on the rendered DOM
- Every reflected XSS finding is loaded in a real browser — `VERIFIED` in the report means the payload executed (alert dialog detected)
- `--cookie` and `-H` headers are applied to the browser context too, so authenticated browsing and verification work with your session
- If your network uses a TLS-intercepting proxy, set `XSS_KING_BROWSER_IGNORE_CERT=1`
- The core tool works without Playwright; browser mode prints install instructions if it's missing

## Project structure

```
src/
  cli.js               Entry point / orchestration
  core/
    requester.js       HTTP client + concurrency helper
    parser.js          HTML/JS parameter & script extraction
    context.js         Injection context detection
    generator.js       Context-aware payloads
  modules/
    discovery.js       Parameter discovery from HTML + JS; retains script code
    hidden.js          Hidden parameter detection via response diffing
    scanner.js         Reflected + POST form XSS scanning per parameter
    dom.js             DOM XSS static source-to-sink analysis
    crawler.js         Same-origin crawler (links + iframes)
    browser.js         Optional Playwright browser mode (render, crawl, verify)
    local-proxy.js     Loopback proxy for authenticated upstream proxies
    report.js          JSON + HTML report generation
data/params.txt        Default parameter wordlist (153 entries)
test/                  Module, CLI flag, and browser test suites
```

## Test

```bash
node test/local-test.js    # 14 module test groups
node test/flags-test.js    # 25 CLI flag checks against a live local server
node test/browser-test.js  # 8 browser tests incl. authenticated contexts (skips if Playwright/browser unavailable)
```

All tests spin up loopback-only servers. `local-test.js` covers 14 module test groups (discovery, hidden params, reflected XSS incl. JSON-in-script rejection, DOM XSS taint/propagation/multi-step flows, reports); `flags-test.js` runs 25 CLI flag checks against a live server; `browser-test.js` covers JS rendering, JS-rendered crawling, and live browser verification (skips if Playwright is unavailable).

## Disclaimer

Only use this tool against systems you are authorized to test. The authors are not responsible for misuse.
