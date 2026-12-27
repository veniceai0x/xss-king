# XSS-King

Advanced XSS scanning tool with automatic parameter discovery, hidden parameter detection, and context-aware payload generation.

## Features

- **Automatic parameter discovery** — wordlist-based fuzzing plus JavaScript source analysis to extract parameter names
- **Hidden parameter detection** — response diffing to find parameters the application reacts to even when not linked
- **Context-aware XSS engine** — HTML/JS parsing to detect injection context (HTML body, attribute, script, etc.) and craft matching payloads
- **Reflected & DOM XSS scanning**

## Usage

```bash
npm install
node src/cli.js -u "https://target.example/page?id=1"
```

## Disclaimer

Only use this tool against systems you are authorized to test. The authors are not responsible for misuse.
