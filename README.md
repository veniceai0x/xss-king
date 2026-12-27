# XSS-King

Advanced XSS scanning tool with automatic parameter discovery, hidden parameter detection, and context-aware payload generation.

## Features

- **Automatic parameter discovery** — extracts parameters from HTML forms/links and from JavaScript sources (`req.query`, `URLSearchParams.get()`, `$_GET`, etc.)
- **Hidden parameter detection** — wordlist-based probing with response diffing to find parameters the application reacts to even when not linked
- **Context-aware XSS engine** — detects injection context (HTML body, attribute, tag, script code, script string literals) and crafts payloads that can actually execute in that context (script breakout, quote breakout)
- **Reflected XSS scanning** with evidence URLs and escape-aware verification (escaped/unicode-escaped reflections are not false positives)
- **DOM XSS scanning** — static source-to-sink analysis of inline and external JavaScript. Sources: `location.*`, `document.referrer/URL/documentURI`, `URLSearchParams.get()`, DOM element values, `localStorage`/`sessionStorage`, function return values (with copy propagation). Sinks: `innerHTML`/`outerHTML` (incl. template literals), `document.write`, `insertAdjacentHTML`, `eval`, jQuery `.html()`. Findings in minified scripts are marked low confidence
- **Scan reports** — `-r <dir>` writes `report.json` (full results) and `report.html` (standalone styled report), including Content-Security-Policy presence

## Usage

```bash
node src/cli.js -u "https://target.example/page?id=1"
```

Options:

```
-u, --url <url>        Target URL (required)
-w, --wordlist <file>  Parameter wordlist (default: data/params.txt)
-r, --report <dir>     Write report.json and report.html into <dir>
--skip-hidden          Skip hidden parameter discovery
--skip-scan            Skip reflected XSS scanning
--skip-dom             Skip DOM XSS (source-to-sink) analysis
--max-params <n>       Cap number of params scanned (default: 100)
```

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
    scanner.js         Reflected XSS scanning per parameter
    dom.js             DOM XSS static source-to-sink analysis
    report.js          JSON + HTML report generation
data/params.txt        Default parameter wordlist
test/local-test.js     End-to-end test against a local server
```

## Test

```bash
node test/local-test.js
```

The test spins up a loopback-only server and verifies discovery, hidden parameter detection, and XSS scanning.

## Disclaimer

Only use this tool against systems you are authorized to test. The authors are not responsible for misuse.
