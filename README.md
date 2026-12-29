# XSS-King

An advanced, context-aware XSS scanner CLI with HTML/form/API input discovery, encoding-aware GET and POST requests, hidden parameter detection, DOM XSS analysis, file-upload auditing, client-side signature forging, CSP awareness, and **headless-browser verification** that confirms payloads actually execute.

> **Only use against systems you are authorized to test.**

## Features

| Capability | Details |
|---|---|
| Parameter discovery | HTML inputs, JS-referenced params, same-origin API calls, and hidden params confirmed by control + repeatable marker probes |
| Context-aware payloads | HTML, tag, attribute, and JS string contexts (single/double/backtick/template literal) |
| GET & POST scanning | Correctly encoded query URLs; form values/state preservation; URL-encoded, JSON, multipart, and text bodies; cookie jars |
| Param-name injection | Detects server-side evaluation of parameter **names** (e.g. AngularJS `$parse`) |
| DOM XSS analysis | Source→sink taint tracking in inline and external scripts, incl. minified code |
| File-upload auditing | Tests extension/content/null-byte upload vectors; flags files served as `text/html` or `image/svg+xml` |
| Encoding bypasses | Double-URL-encoding pass and overlong UTF-8 pass for filters that decode after filtering |
| Filter fingerprinting | `--fingerprint` probes how each special character is reflected (raw / HTML-encoded / URL-encoded / stripped) and skips payloads containing blocked characters |
| Sanitizer-aware DOM analysis | Detects tainted data flowing through sanitizers (`escapeHtml`, `encodeURIComponent`, `DOMPurify`, `textContent`, …) and downgrades those findings to low confidence, reducing false positives |
| Client-side signatures | Detects hash-based hidden signature fields and forges valid signatures (SHA-256/SHA-1/MD5, multiple encodings) |
| CSP awareness | Parses meta/header CSP, reports the effective script policy (inline blocked/allowed, external hosts, `data:` allowance) and detects server error disclosure (FreeMarker/SSTI surface) |
| Browser verification | Headless Chromium confirms execution with per-probe numeric canaries, dialog-message matching, clean-control checks, and repeated attempts |
| Context-validated variants | Deterministic JavaScript Unicode-escape variants complement the curated HTML/attribute payloads; every candidate still requires reflection and execution checks |
| Evidence reporting | JSON and HTML reports include API inventory, control/attack attempts, dialog messages, repeat counts, and DOM source line/column locations |
| Browser form submission | Fills and submits real forms in the browser so client-side JS runs, then verifies the result page with a canary |
| Reports | Console output plus a self-contained HTML report with evidence links |

## Installation

```bash
# Clone and install
git clone https://github.com/veniceai0x/xss-king.git
cd xss-king
npm install

# Browser mode (optional but recommended for verification)
npx playwright install chromium
```

Requires Node.js >= 18. Playwright is an optional dependency — without it the tool scans with HTTP requests only; with it, findings are verified by actual execution.

### Proxy environments

If `HTTP_PROXY`/`HTTPS_PROXY` are set (with credentials), browser mode automatically routes through a loopback forwarding proxy. For TLS-intercepting proxies set:

```bash
export XSS_KING_BROWSER_IGNORE_CERT=1
```

## Usage

```bash
# One-command scan of a bare domain (auto-crawls up to 5 same-origin pages)
node src/cli.js example.com

# Full scan with browser verification (two consecutive canary executions)
node src/cli.js https://target.example --browser

# Require three consecutive executions for higher confidence
node src/cli.js https://target.example --browser --verify-repeats 3

# Crawl up to 10 pages with JS rendering
node src/cli.js https://target.example --browser --crawl 10

# Discovery only (no payload scanning)
node src/cli.js https://target.example/page --skip-hidden --skip-scan

# Authenticated scan
node src/cli.js https://target.example --browser --cookie "session=abc123"

# Custom headers
node src/cli.js https://target.example -H "Authorization: Bearer <token>"

# Blind XSS payloads (you host the callback endpoint)
node src/cli.js https://target.example --blind https://callback.example/x

# Reports go to ./reports by default; use -r to change, --no-report to disable
node src/cli.js https://target.example -r ./my-report
```

### Flags

| Flag | Description |
|---|---|
| `-u, --url <url>` | Target URL (or pass it as a plain argument; a bare domain auto-crawls up to 5 pages) |
| `-w, --wordlist <file>` | Parameter wordlist for hidden param probing (default `data/params.txt`) |
| `-r, --report <dir>` | Report output dir (default `reports/`) |
| `--no-report` | Disable automatic report writing |
| `--verified-only` | Only show browser-verified findings — hides unconfirmed candidates and excluded results from console and report |
| `--verify-repeats <n>` | Require n consecutive canary executions in browser mode (default 2, maximum 5) |
| `--crawl [n]` | Crawl up to n same-origin pages (default 5) |
| `--no-crawl` | Disable crawling |
| `--hidden-pages <n>` | Pages to probe for hidden params (default 1) |
| `--max-params <n>` | Cap params scanned per page (default: all discovered inputs; use n to limit) |
| `--skip-hidden` | Skip hidden parameter discovery |
| `--skip-scan` | Skip reflected XSS scanning |
| `--skip-dom` | Skip DOM XSS analysis |
| `--dom-sources <list>` | DOM source groups (default: all) |
| `--dom-sinks <list>` | DOM sink groups (default: all) |
| `--skip-dom-minified` | Skip minified script analysis |
| `--fingerprint` | Probe reflection filters/WAF: classify per-character reflection and skip payloads with blocked characters |
| `-H, --header <h>` | Custom header, repeatable |
| `--cookie <string>` | Cookie header value |
| `--delay <ms>` | Delay between requests |
| `--blind <callback-url>` | Add blind XSS callback payloads |
| `--browser` | Headless Chromium: JS rendering, DOM discovery, live verification, form submission testing |
| `-h, --help` | Show help |

## How it works

1. **Discover** — fetch the page, extract HTML inputs, JS parameters, and same-origin API calls; confirm hidden parameters with a control request and two distinct marker reflections instead of treating every response change as a finding.
2. **Analyze** — static DOM XSS taint tracking over inline/external scripts with sanitizer detection (flows through `escapeHtml`/`encodeURIComponent`/`DOMPurify`/`textContent` are downgraded to low confidence); CSP policy parsing; server error disclosure detection.
3. **Scan** — context-aware payload probes for every discovered input by default, including GET actions, non-GET forms, and same-origin APIs with discovered body formats. Requests preserve real form values, serialization, and content types; unrecognized raw API bodies are skipped instead of guessed. Param-name injection, double-encoding/overlong UTF-8 bypasses, optional filter fingerprinting, upload audits, and signature forging are also included. Use `--max-params n` only when a smaller scan is needed.
4. **Verify (browser mode)** — every raw-reflection candidate is loaded in headless Chromium. A numeric canary is embedded in each payload and matched against dialog messages, so unrelated page alerts do not count. GET candidates also receive a clean-control check, and the default oracle requires two consecutive executions (`--verify-repeats` can raise this to five). Forms are filled and submitted in the browser with canary matching as well.
5. **Report** — console summary plus an HTML/JSON report with evidence URLs, control/attack attempts, dialog messages, verification counts, and DOM source locations.

## Research-informed design

- [GenXSS (arXiv:2504.08176)](https://arxiv.org/html/2504.08176v1) inspired validated, context-aware payload variants. XSS-King uses deterministic variants and requires execution evidence rather than trusting generated text.
- [BugBunny](https://bugbunny.ai) inspired repeatable verification, black/white-box evidence, and actionable reporting.
- [Armur AI / Pentest-Swarm](https://github.com/Armur-Ai/Pentest-Swarm-AI) inspired non-LLM verification oracles and evidence-backed follow-up. XSS-King keeps those checks local and does not require an LLM API key.

## Output meanings

Console output is colorized in a terminal (green = verified, yellow = candidates, gray = excluded; disabled when piped or with `NO_COLOR=1`).

- `[+] Verified in browser (n/n canary executions)` — the same payload canary **executed repeatedly** in a real browser, with a clean control where applicable. Highest confidence.
- `[+] VERIFIED via browser form submission` — execution confirmed via real form submit.
- `[?] XSS ...` — raw reflection found, but execution was **not** confirmed (may be blocked by CSP, encoding, or context).
- `[?] Reflected but did not execute in browser (excluded)` — browser verification ran and **failed for every candidate**; the finding is **demoted** from vulnerable to excluded (false positive for this target).
- `[?] Upload XSS` — uploaded file is served with an executable content type (`text/html`, `image/svg+xml`), but execution is not yet confirmed.
- `[?] XSS (forged client-side signature)` — reflection found by forging a client-side signature; browser confirmation is still required.
- `[!] likely DOM XSS` — high-confidence static source-to-sink flow; it remains a candidate until execution is verified.
- `[?] possible DOM XSS` — low-confidence DOM finding: minified script, postMessage source, or tainted flow passed through a sanitizer.
- `[*] Confirmed hidden params` — discovery only: a control request and repeatable marker reflection confirmed the parameter; this is not an XSS verdict.

**Browser-verified triage:** when `--browser` is used, every reflection candidate is execution-tested. Findings that fail all candidates are demoted to *excluded* and no longer counted as vulnerable. The final summary reports `verified / open / excluded` counts. Use `--verified-only` to display and report **only confirmed findings**.

## Benchmark

```bash
npm run benchmark -- --output /tmp/xss-king-benchmark.json
npm run test:benchmark
```

The benchmark starts a loopback-only set of labeled fixtures covering reflected GET, encoded GET, reflected POST, encoded POST, unrelated dialogs, and hidden-parameter noise. It uses browser-verified findings for precision, recall, F1, false-positive rate, and input-discovery coverage, and reports candidates, exclusions, requests, and runtime separately. The default profile uses `--verify-repeats 1`, `--skip-hidden`, `--skip-dom`, `--no-crawl`, and `--max-params 10` for repeatable runtime.

This is a small regression suite, not proof of superiority over another scanner. Cross-scanner comparisons require the same labeled corpus, request/time budgets, configuration, and output adapters for each tool.

## Testing

```bash
node test/local-test.js      # HTTP scanner, forms/APIs, hidden params, uploads, signatures, CSP
node test/flags-test.js      # CLI flag validation
node test/browser-test.js    # browser verification (skips gracefully without Playwright)
node test/benchmark-test.js  # benchmark metric calculation
```

## Troubleshooting

**`BEWARE: your OS is not officially supported by Playwright; downloading fallback build for …`**
This is a **warning, not an error** — the fallback browser build normally works fine. It appears when Playwright can't recognize your OS from `/etc/os-release`. On supported systems (Debian 12/13, Ubuntu 22.04/24.04) with a readable os-release, no warning appears. Verify with:

```bash
npx playwright install chromium   # should complete with no BEWARE lines
```

**Browser fails to launch / missing shared libraries**
```bash
npx playwright install-deps chromium   # needs sudo (apt)
npx playwright install chromium
```

**TLS-intercepting proxy in browser mode**
```bash
export XSS_KING_BROWSER_IGNORE_CERT=1
```

## Limitations

- Verification confirms execution; absence of execution does **not** prove absence of XSS (CSP, filters, or context may block payloads).
- Client-side signature forging covers common hash constructions; exotic signing schemes may need manual analysis.
- Browser form submission testing is capped (3 forms × 3 fields × 2 payloads) to stay fast.

## License

MIT
