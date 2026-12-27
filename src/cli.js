#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { discoverParams } from './modules/discovery.js';
import { findHiddenParams } from './modules/hidden.js';
import { scanParams } from './modules/scanner.js';
import { scanDomXss } from './modules/dom.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const args = { wordlist: path.join(__dirname, '../data/params.txt'), concurrency: 10 };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-u' || arg === '--url') args.url = argv[++i];
    else if (arg === '-w' || arg === '--wordlist') args.wordlist = argv[++i];
    else if (arg === '--skip-hidden') args.skipHidden = true;
    else if (arg === '--skip-scan') args.skipScan = true;
    else if (arg === '--skip-dom') args.skipDom = true;
    else if (arg === '-h' || arg === '--help') args.help = true;
  }
  return args;
}

function usage() {
  console.log(`Usage: xss-king -u <url> [options]

Options:
  -u, --url <url>        Target URL (required)
  -w, --wordlist <file>  Parameter wordlist (default: data/params.txt)
  --skip-hidden          Skip hidden parameter discovery
  --skip-scan            Skip reflected XSS scanning
  --skip-dom             Skip DOM XSS (source-to-sink) analysis
  -h, --help             Show this help

Only use against systems you are authorized to test.`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.url) {
    usage();
    process.exit(args.help ? 0 : 1);
  }

  console.log(`[*] Target: ${args.url}`);
  const discovered = await discoverParams(args.url);
  console.log(`[*] HTML params: ${discovered.htmlParams.join(', ') || '(none)'}`);
  console.log(`[*] JS params: ${discovered.jsParams.join(', ') || '(none)'}`);

  if (!args.skipDom) {
    const domFindings = scanDomXss(discovered.scripts);
    for (const f of domFindings) {
      console.log(`[+] DOM XSS: sink=${f.sink} source=${f.source}${f.variable ? ` var=${f.variable}` : ''} in ${f.script}`);
      console.log(`    ${f.snippet}`);
    }
    console.log(`[*] DOM XSS findings: ${domFindings.length}`);
  }

  const known = new Set([...discovered.htmlParams, ...discovered.jsParams]);
  let allParams = [...known];

  if (!args.skipHidden) {
    const wordlist = (await readFile(args.wordlist, 'utf8'))
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    const candidates = wordlist.filter((p) => !known.has(p));
    console.log(`[*] Probing ${candidates.length} hidden parameter candidates...`);
    const hidden = await findHiddenParams(args.url, discovered.baseline.body, candidates, {
      limit: args.concurrency,
    });
    for (const h of hidden) {
      console.log(`[+] Hidden param: ${h.param} (similarity ${h.similarity}${h.reflected ? ', reflected' : ''})`);
    }
    allParams = [...allParams, ...hidden.map((h) => h.param)];
  }

  if (!args.skipScan) {
    console.log(`[*] Scanning ${allParams.length} params for XSS...`);
    const results = await scanParams(args.url, allParams);
    for (const r of results) {
      if (r.vulnerable) {
        console.log(`[+] XSS: param="${r.param}" context=${r.context} payload=${r.payload}`);
        console.log(`    ${r.url}`);
      }
    }
    const vulnerable = results.filter((r) => r.vulnerable);
    console.log(`[*] Done. ${vulnerable.length} potentially vulnerable param(s) out of ${allParams.length} scanned.`);
  }
}

main().catch((err) => {
  console.error(`[-] ${err.message}`);
  process.exit(1);
});
