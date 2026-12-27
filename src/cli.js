#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { discoverParams } from './modules/discovery.js';
import { findHiddenParams } from './modules/hidden.js';
import { scanParams } from './modules/scanner.js';
import { scanDomXss, DOM_SOURCE_GROUPS, DOM_SINK_GROUPS } from './modules/dom.js';
import { writeReports } from './modules/report.js';
import { normalizeUrl } from './utils/url.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const args = { wordlist: path.join(__dirname, '../data/params.txt'), concurrency: 10, positionals: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-u' || arg === '--url') args.url = argv[++i];
    else if (arg === '-w' || arg === '--wordlist') args.wordlist = argv[++i];
    else if (arg === '-r' || arg === '--report') args.reportDir = argv[++i];
    else if (arg === '--no-report') args.noReport = true;
    else if (arg === '--max-params') args.maxParams = Number(argv[++i]);
    else if (arg === '--skip-hidden') args.skipHidden = true;
    else if (arg === '--skip-scan') args.skipScan = true;
    else if (arg === '--skip-dom') args.skipDom = true;
    else if (arg === '--dom-sources') args.domSources = argv[++i].split(',').map((s) => s.trim());
    else if (arg === '--dom-sinks') args.domSinks = argv[++i].split(',').map((s) => s.trim());
    else if (arg === '--skip-dom-minified') args.skipDomMinified = true;
    else if (arg === '-h' || arg === '--help') args.help = true;
    else if (!arg.startsWith('-')) args.positionals.push(arg);
  }
  if (!args.url && args.positionals.length > 0) args.url = args.positionals[0];
  if (args.url) args.url = normalizeUrl(args.url);
  if (!args.noReport && !args.help && args.url && !args.reportDir) args.reportDir = 'reports';
  return args;
}

function usage() {
  console.log(`Usage: node src/cli.js <url-or-domain> [options]
       node src/cli.js -u <url> [options]

Examples:
  node src/cli.js example.com
  node src/cli.js https://target.example/page?id=1
  node src/cli.js target.example/page --skip-hidden --skip-scan

Reports are written to ./reports by default (use -r <dir> to change, --no-report to disable).

Options:
  -u, --url <url>        Target URL (or pass it as a plain argument)
  -w, --wordlist <file>  Parameter wordlist (default: data/params.txt)
  -r, --report <dir>     Write report.json and report.html into <dir> (default: reports/)
  --no-report            Disable automatic report writing
  --max-params <n>       Cap number of params scanned (default: 100)
  --skip-hidden          Skip hidden parameter discovery
  --skip-scan            Skip reflected XSS scanning
  --skip-dom             Skip DOM XSS (source-to-sink) analysis
  --dom-sources <list>   DOM source groups: ${DOM_SOURCE_GROUPS.join(',')} (default: all)
  --dom-sinks <list>     DOM sink groups: ${DOM_SINK_GROUPS.join(',')} (default: all)
  --skip-dom-minified    Skip analysis of minified scripts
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

  let domFindings = [];
  if (!args.skipDom) {
    domFindings = scanDomXss(discovered.scripts, {
      groups: args.domSources ? new Set(args.domSources) : null,
      sinkGroups: args.domSinks ? new Set(args.domSinks) : null,
      includeMinified: !args.skipDomMinified,
    });
    for (const f of domFindings) {
      const tag = f.confidence === 'low' ? '[?] possible' : '[+]';
      console.log(`${tag} DOM XSS: sink=${f.sink} source=${f.source}${f.variable ? ` var=${f.variable}` : ''} in ${f.script}`);
      console.log(`    ${f.snippet}`);
    }
    console.log(`[*] DOM XSS findings: ${domFindings.length}`);
  }

  const known = new Set([...discovered.htmlParams, ...discovered.jsParams]);
  let allParams = [...known];
  let hiddenFindings = [];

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
    hiddenFindings = hidden;
    for (const h of hidden) {
      console.log(`[+] Hidden param: ${h.param} (similarity ${h.similarity}${h.reflected ? ', reflected' : ''})`);
    }
    allParams = [...allParams, ...hidden.map((h) => h.param)];
  }

  let scanResults = [];
  if (!args.skipScan) {
    const maxParams = args.maxParams || 100;
    const scanList = allParams.slice(0, maxParams);
    if (allParams.length > scanList.length) {
      console.log(`[*] Param list truncated to ${scanList.length} of ${allParams.length} (use --max-params to raise)`);
    }
    console.log(`[*] Scanning ${scanList.length} params for XSS...`);
    const results = await scanParams(args.url, scanList);
    scanResults = results;
    for (const r of results) {
      if (r.vulnerable) {
        console.log(`[+] XSS: param="${r.param}" context=${r.context} payload=${r.payload}`);
        console.log(`    ${r.url}`);
      }
    }
    const vulnerable = results.filter((r) => r.vulnerable);
    console.log(`[*] Done. ${vulnerable.length} potentially vulnerable param(s) out of ${scanList.length} scanned.`);
  }

  if (args.reportDir) {
    const report = {
      tool: 'xss-king',
      version: '0.1.0',
      generatedAt: new Date().toISOString(),
      target: args.url,
      params: {
        html: discovered.htmlParams,
        js: discovered.jsParams,
        hidden: hiddenFindings,
      },
      reflectedXss: scanResults,
      domXss: domFindings,
      security: {
        csp: Boolean(discovered.baseline.headers['content-security-policy']),
      },
      domConfig: args.skipDom
        ? null
        : {
            sources: args.domSources || DOM_SOURCE_GROUPS,
            sinks: args.domSinks || DOM_SINK_GROUPS,
            includeMinified: !args.skipDomMinified,
          },
      summary: {
        htmlParams: discovered.htmlParams.length,
        jsParams: discovered.jsParams.length,
        hiddenParams: hiddenFindings.length,
        reflectedVulnerable: scanResults.filter((r) => r.vulnerable).length,
        domFindings: domFindings.length,
      },
    };
    const paths = await writeReports(args.reportDir, report);
    console.log(`[*] Reports written: ${paths.jsonPath}, ${paths.htmlPath}`);
  }
}

main().catch((err) => {
  console.error(`[-] ${err.message}`);
  process.exit(1);
});
