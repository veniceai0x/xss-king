#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { discoverParams, getScanParams } from './modules/discovery.js';
import { findHiddenParams } from './modules/hidden.js';
import { scanParams, scanPostForms, scanParamNames, scanApis } from './modules/scanner.js';
import { scanDomXss, DOM_SOURCE_GROUPS, DOM_SINK_GROUPS } from './modules/dom.js';
import { writeReports } from './modules/report.js';
import { crawl } from './modules/crawler.js';
import { normalizeUrl } from './utils/url.js';
import { configureRequests, request, importCookies } from './core/requester.js';
import { extractForms, extractScripts } from './core/parser.js';
import { setExtraPayloads, withCanary } from './core/generator.js';
import { launchBrowser, renderPage, verifyXssWithEvidence, payloadCanary, crawlRendered, submitFormAndVerify } from './modules/browser.js';
import { findFileForms, auditUploads } from './modules/upload.js';
import { detectPageCSP, scriptPolicySummary, detectServerError } from './modules/csp.js';
import { detectSignedForms, forgeAndScan } from './modules/signature.js';
import { c, badge } from './modules/output.js';

let VERIFIED_ONLY = false;

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const args = {
    wordlist: path.join(__dirname, '../data/params.txt'),
    concurrency: 10,
    positionals: [],
    crawlPages: undefined,
    hiddenPages: 1,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-u' || arg === '--url') args.url = argv[++i];
    else if (arg === '-w' || arg === '--wordlist') args.wordlist = argv[++i];
    else if (arg === '-r' || arg === '--report') args.reportDir = argv[++i];
    else if (arg === '--no-report') args.noReport = true;
    else if (arg === '--verified-only') args.verifiedOnly = true;
    else if (arg === '--verify-repeats') args.verifyRepeats = Math.max(1, Math.min(5, Number(argv[++i]) || 2));
    else if (arg === '--max-params') args.maxParams = Number(argv[++i]);
    else if (arg === '--skip-hidden') args.skipHidden = true;
    else if (arg === '--skip-scan') args.skipScan = true;
    else if (arg === '--skip-dom') args.skipDom = true;
    else if (arg === '--dom-sources') args.domSources = argv[++i].split(',').map((s) => s.trim());
    else if (arg === '--dom-sinks') args.domSinks = argv[++i].split(',').map((s) => s.trim());
    else if (arg === '--skip-dom-minified') args.skipDomMinified = true;
    else if (arg === '--fingerprint') args.fingerprint = true;
    else if (arg === '--crawl') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-') && !Number.isNaN(Number(next))) {
        args.crawlPages = Number(next);
        i++;
      } else {
        args.crawlPages = 5;
      }
    } else if (arg === '--no-crawl') args.noCrawl = true;
    else if (arg === '--hidden-pages') args.hiddenPages = Number(argv[++i]);
    else if (arg === '-H' || arg === '--header') {
      args.headers = args.headers || [];
      args.headers.push(argv[++i]);
    } else if (arg === '--cookie') args.cookie = argv[++i];
    else if (arg === '--delay') args.delay = Number(argv[++i]);
    else if (arg === '--blind') args.blind = argv[++i];
    else if (arg === '--browser') args.browser = true;
    else if (arg === '-h' || arg === '--help') args.help = true;
    else if (!arg.startsWith('-')) args.positionals.push(arg);
  }
  if (!args.url && args.positionals.length > 0) args.url = args.positionals[0];
  if (args.url) args.url = normalizeUrl(args.url);
  if (args.url) {
    const u = new URL(args.url);
    const bareDomain = u.pathname === '/' && !u.search;
    if (args.noCrawl) args.crawlPages = 0;
    else if (args.crawlPages === undefined) args.crawlPages = bareDomain ? 5 : 0;
  }
  if (!args.noReport && !args.help && args.url && !args.reportDir) args.reportDir = 'reports';
  return args;
}

function usage() {
  console.log(`Usage: node src/cli.js <url-or-domain> [options]
       node src/cli.js -u <url> [options]

Examples:
  node src/cli.js example.com
  node src/cli.js https://target.example/page?id=1
  node src/cli.js example.com --crawl 10
  node src/cli.js target.example/page --skip-hidden --skip-scan

A bare domain automatically crawls up to 5 same-origin pages.
Reports are written to ./reports by default (-r <dir> to change, --no-report to disable).

Options:
  -u, --url <url>        Target URL (or pass it as a plain argument)
  -w, --wordlist <file>  Parameter wordlist (default: data/params.txt)
  -r, --report <dir>     Report output dir (default: reports/)
  --no-report            Disable automatic report writing
  --verified-only        Only show browser-verified findings (hides unconfirmed candidates)
  --verify-repeats <n>   Require n consecutive canary executions (default: 2; max: 5)
  --crawl [n]            Crawl up to n same-origin pages (default: 5; auto for bare domains)
  --no-crawl             Disable crawling
  --hidden-pages <n>     Pages to probe for hidden params (default: 1)
  --max-params <n>       Cap params scanned per page (default: all; use n to limit)
  --skip-hidden          Skip hidden parameter discovery
  --skip-scan            Skip reflected XSS scanning
  --skip-dom             Skip DOM XSS analysis
  --dom-sources <list>   DOM source groups: ${DOM_SOURCE_GROUPS.join(',')} (default: all)
  --dom-sinks <list>     DOM sink groups: ${DOM_SINK_GROUPS.join(',')} (default: all)
  --skip-dom-minified    Skip analysis of minified scripts
  --fingerprint          Probe reflection filters/WAF: classify how each special
                         character is reflected (raw/encoded/stripped) and skip
                         payloads containing blocked characters
  -H, --header <h>       Custom header, repeatable (e.g. -H "Authorization: Bearer token")
  --cookie <string>      Cookie header value (e.g. --cookie "session=abc")
  --delay <ms>           Delay between requests (politeness/rate limiting)
  --blind <callback-url> Add blind XSS callback payloads (you host the callback endpoint)
  --browser              Use headless Chromium: JS-rendered crawling, rendered-DOM
                         discovery, and live verification that payloads execute.
                         Requires: npm install playwright && npx playwright install chromium
  -h, --help             Show this help

Only use against systems you are authorized to test.`);
}

function domOptions(args) {
  return {
    groups: args.domSources ? new Set(args.domSources) : null,
    sinkGroups: args.domSinks ? new Set(args.domSinks) : null,
    includeMinified: !args.skipDomMinified,
  };
}

async function scanPage(page, args, wordlist, hiddenBudget) {
  console.log(`\n[*] Page: ${page.url}`);
  const discovered = await discoverParams(page.url, page.body ? page : null);
  console.log(`[*] HTML params: ${discovered.htmlParams.join(', ') || '(none)'}`);
  console.log(`[*] JS params: ${discovered.jsParams.join(', ') || '(none)'}`);
  const cspList = detectPageCSP(discovered.baseline.body || '', discovered.baseline.headers || {});
  if (cspList.length > 0) console.log(`[*] ${scriptPolicySummary(cspList)}`);
  const serverError = detectServerError(discovered.baseline.body);
  if (serverError) console.log(`[!] Server error disclosed: ${serverError.type} - ${serverError.hint}`);
  const paramNames = [...discovered.htmlParams, ...discovered.jsParams];
  const forms = (discovered.forms || extractForms(discovered.baseline.body, page.url)).map((form) => ({ ...form, pageUrl: page.url }));

  let domFindings = [];
  if (!args.skipDom) {
    domFindings = scanDomXss(discovered.scripts, { ...domOptions(args), paramNames });
    for (const f of domFindings) {
      const tag = f.confidence === 'low' ? '[?] possible' : '[!] likely';
      console.log(`${tag} DOM XSS: sink=${f.sink} source=${f.source}${f.variable ? ` var=${f.variable}` : ''} in ${f.script}`);
      console.log(`    ${f.snippet}`);
    }
    console.log(`[*] DOM XSS findings: ${domFindings.length}`);
  }

  const known = new Set([...discovered.htmlParams, ...discovered.jsParams]);
  let allParams = getScanParams(discovered, page.url, forms);
  let hiddenFindings = [];
  let hiddenProbed = false;

  if (!args.skipHidden && hiddenBudget > 0) {
    hiddenProbed = true;
    const candidates = wordlist.filter((p) => !known.has(p));
    console.log(`[*] Probing ${candidates.length} hidden parameter candidates...`);
    hiddenFindings = await findHiddenParams(page.url, discovered.baseline, candidates, {
      limit: args.concurrency,
    });
    console.log(`[*] Confirmed hidden params: ${hiddenFindings.length}`);
    for (const h of hiddenFindings.slice(0, 20)) {
      console.log(`  ${c.cyan('-')} ${h.param} ${c.gray('(repeatable reflection)')}`);
    }
    if (hiddenFindings.length > 20) console.log(`  ${c.gray(`... ${hiddenFindings.length - 20} more in report`)}`);
    allParams = [...allParams, ...hiddenFindings.map((h) => h.param)];
  }

  let scanResults = [];
  const probeBodies = [];
  const collectBody = (body) => probeBodies.push(body);
  if (!args.skipScan) {
    const maxParams = args.maxParams ?? 0;
    const scanList = maxParams > 0 ? allParams.slice(0, maxParams) : allParams;
    if (maxParams > 0 && allParams.length > scanList.length) {
      console.log(`[*] Param list truncated to ${scanList.length} of ${allParams.length} (use --max-params to raise)`);
    }
    console.log(`[*] Scanning ${scanList.length} params for XSS (query parameters only)...`);
    scanResults = await scanParams(page.url, scanList, { onResponse: collectBody, fingerprint: args.fingerprint });
    const postForms = forms.filter((f) => f.method !== 'GET');
    if (postForms.length > 0) {
      console.log(`[*] Scanning ${postForms.length} non-GET form(s)...`);
      const formResults = await scanPostForms(postForms, { onResponse: collectBody });
      scanResults = [...scanResults, ...formResults.filter(Boolean)];
    }
    const apiCalls = (discovered.apis || []).filter((api) => (api.fields || []).length > 0);
    if (apiCalls.length > 0) {
      console.log(`[*] Scanning ${apiCalls.length} same-origin API call(s)...`);
      const apiResults = await scanApis(apiCalls, { onResponse: collectBody, fingerprint: args.fingerprint });
      scanResults = [...scanResults, ...apiResults.filter(Boolean)];
    }
    const getForms = forms.filter((f) => f.method === 'GET' && f.action !== page.url);
    if (getForms.length > 0) {
      console.log(`[*] Scanning ${getForms.length} GET form(s)...`);
      for (const form of getForms) {
        const formResults = await scanParams(form.action, form.fields, { onResponse: collectBody, fingerprint: args.fingerprint });
        for (const r of formResults) {
          if (r.vulnerable) {
            console.log(`[?] ${c.yellow(`XSS (GET form): param="${r.param}" context=${r.context} payload=${r.payload}`)}`);
            console.log(`    ${r.url}`);
          }
        }
        scanResults = [...scanResults, ...formResults.filter(Boolean)];
      }
    }
    const signedForms = detectSignedForms(discovered.baseline.body || '', page.url);
    if (signedForms.length > 0) {
      console.log(`[*] Detected ${signedForms.length} form(s) with client-side signatures - forging...`);
      for (const form of signedForms) {
        const forged = await forgeAndScan(form, { onResponse: collectBody });
        for (const r of forged) {
          if (!VERIFIED_ONLY) {
            console.log(`[?] ${c.yellow(`XSS (forged client-side signature): param="${r.param}" context=${r.context}`)}`);
            console.log(`    ${c.gray(r.url)}`);
          }
        }
        scanResults = [...scanResults, ...forged];
      }
    }
    const fileForms = findFileForms(discovered.baseline.body, page.url);
    if (fileForms.length > 0) {
      console.log(`[*] Auditing ${fileForms.length} file upload form(s)...`);
      for (const form of fileForms) {
        const audit = await auditUploads(form, { onResponse: collectBody });
        for (const a of audit.accepted) {
          console.log(`[*] Upload accepted: filename="${a.filename}" -> ${a.url}`);
        }
        for (const e of audit.executable) {
          console.log(`[?] ${c.yellow(`Upload XSS (served as ${e.contentType}): filename="${e.filename}"`)}`);
          console.log(`    ${e.url}`);
          scanResults.push({
            param: `upload:${e.filename}`,
            vulnerable: true,
            context: 'html',
            payload: withCanary('<script>alert(1)</script>', e.canary || 1),
            canary: e.canary,
            url: e.url,
            upload: true,
          });
        }
      }
    }
    if (allParams.length > 0) {
      console.log(`[*] Scanning parameter names for injection...`);
      const nameResults = await scanParamNames(page.url, allParams, { onResponse: collectBody, limit: 3 });
      for (const r of nameResults) {
        if (r.vulnerable) {
          console.log(`[?] ${c.yellow(`XSS (param name): name="${r.param}" trigger="${r.triggerParam}" context=${r.context}`)}`);
          console.log(`    ${r.url}`);
        }
      }
      scanResults = [...scanResults, ...nameResults];
    }
    if (!args.skipDom && probeBodies.length > 0) {
      const extraScripts = [];
      const knownScriptUrls = new Set(discovered.scripts.map((s) => s.url));
      const fetchedSrcs = new Set();
      for (const body of probeBodies) {
        const { srcs, inline } = extractScripts(body);
        for (const code of inline) {
          extraScripts.push({ url: page.url, code });
        }
        for (const src of srcs) {
          let abs;
          try {
            abs = new URL(src, page.url).toString();
          } catch {
            continue;
          }
          if (knownScriptUrls.has(abs) || fetchedSrcs.has(abs)) continue;
          fetchedSrcs.add(abs);
          const res = await request(abs);
          if (res.ok) extraScripts.push({ url: abs, code: res.body });
        }
      }
      if (extraScripts.length > 0) {
        const seen = new Set(domFindings.map((f) => `${f.sink}|${f.source}|${f.script}|${f.snippet}`));
        for (const f of scanDomXss(extraScripts, { ...domOptions(args), paramNames })) {
          const key = `${f.sink}|${f.source}|${f.script}|${f.snippet}`;
          if (!seen.has(key)) {
            domFindings.push(f);
            seen.add(key);
            const tag = f.confidence === 'low' ? '[?] possible' : '[!] likely';
            console.log(`${tag} DOM XSS: sink=${f.sink} source=${f.source}${f.variable ? ` var=${f.variable}` : ''} in ${f.script}`);
            console.log(`    ${f.snippet}`);
          }
        }
        console.log(`[*] DOM XSS findings (incl. probe responses): ${domFindings.length}`);
      }
    }
    if (!VERIFIED_ONLY) {
      for (const r of scanResults) {
        if (r.vulnerable && !r.viaName) {
          const label = r.api
            ? `XSS (API ${r.method || 'POST'})`
            : r.method === 'POST'
              ? 'XSS (POST form)'
              : r.method && r.method !== 'GET'
                ? `XSS (${r.method} form)`
                : 'XSS';
          console.log(`[?] ${c.yellow(`${label}: param="${r.param}" context=${r.context} payload=${r.payload}`)}`);
          console.log(`    ${c.gray(r.url)}`);
        }
      }
    }
    const withProfile = scanResults.filter((r) => r.profileDescription);
    if (withProfile.length > 0) {
      console.log(`[*] Filter fingerprint: ${withProfile[0].profileDescription}`);
    }
    const vulnerable = scanResults.filter((r) => r.vulnerable);
    console.log(`[*] Done. ${vulnerable.length} candidate(s); ${scanList.length} query param(s), ${postForms.length} non-GET form(s), and ${apiCalls.length} API call(s) scanned.`);
  }

  return { url: page.url, discovered, domFindings, hiddenFindings, scanResults, hiddenProbed };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  VERIFIED_ONLY = Boolean(args.verifiedOnly);
  if (args.help || !args.url) {
    usage();
    process.exit(args.help ? 0 : 1);
  }

  console.log(`[*] Target: ${args.url}`);

  const headers = {};
  for (const h of args.headers || []) {
    const idx = h.indexOf(':');
    if (idx > 0) headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
  }
  if (args.cookie) headers.cookie = args.cookie;
  configureRequests({ headers, delay: args.delay || 0 });
  if (args.blind) {
    setExtraPayloads('html', [`<script>fetch('${args.blind}')</script>`]);
    setExtraPayloads('attribute', [`"><img src=x onerror="fetch('${args.blind}')">`]);
  }

  let browserSession = null;
  if (args.browser) {
    console.log('[*] Browser mode: launching headless Chromium...');
    browserSession = await launchBrowser({ headers });
  }

  let pages;
  if (args.crawlPages > 0) {
    console.log(`[*] Crawling up to ${args.crawlPages} same-origin page(s)${args.browser ? ' (JS-rendered)' : ''}...`);
    pages = args.browser
      ? await crawlRendered(browserSession.context, args.url, { maxPages: args.crawlPages })
      : await crawl(args.url, { maxPages: args.crawlPages });
    if (pages.length === 0) throw new Error('Crawl failed: no pages could be fetched');
    console.log(`[*] Crawled ${pages.length} page(s): ${pages.map((p) => p.url).join(', ')}`);
  } else {
    pages = [{ url: args.url }];
  }

  const wordlist = args.skipHidden
    ? []
    : (await readFile(args.wordlist, 'utf8'))
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#'));

  const pageResults = [];
  const allDomFindings = [];
  let hiddenBudget = args.hiddenPages;
  for (const page of pages) {
    let effective = page;
    if (args.browser && !page.body) {
      console.log(`[*] Rendering ${page.url} in browser...`);
      const rendered = await renderPage(browserSession.context, page.url);
      if (rendered) {
        effective = { ...page, ok: true, status: 200, headers: { 'content-type': 'text/html' }, body: rendered.html };
      }
    }
    if (browserSession) importCookies(await browserSession.context.cookies());
    const result = await scanPage(effective, args, wordlist, hiddenBudget);
    if (result.hiddenProbed) hiddenBudget--;
    pageResults.push(result);
    allDomFindings.push(...result.domFindings);
  }

  const allReflected = pageResults.flatMap((r) => r.scanResults);
  if (args.browser) {
    for (const r of allReflected) {
      if (!r.vulnerable || (r.method === 'POST' && !r.stored)) continue;
      const candidateUrls = (r.candidates || []).map((c) => c.url).filter((u) => /^https?:\/\//.test(u));
      if (candidateUrls.length === 0) {
        if (/^https?:\/\//.test(r.url)) candidateUrls.push(r.url);
        else continue;
      }
      r.verificationAttempted = true;
      r.verified = false;
      const evidenceAttempts = [];
      let lastEvidence = null;
      for (const u of candidateUrls) {
        const cand = (r.candidates || []).find((x) => x.url === u);
        const expected = cand?.canary || r.canary || payloadCanary(cand?.payload || r.payload) || null;
        const evidence = await verifyXssWithEvidence(browserSession.context, u, {
          interact: true,
          expected,
          controlUrl: r.controlUrl || null,
          repeats: args.verifyRepeats || 2,
        });
        evidenceAttempts.push(...evidence.attempts);
        lastEvidence = evidence;
        if (evidence.fired) {
          if (cand) {
            r.payload = cand.payload;
            r.context = cand.context;
            r.canary = cand.canary || r.canary;
          }
          r.url = u;
          r.verified = true;
          r.verification = {
            expected,
            controlUrl: r.controlUrl || null,
            verified: evidence.verified,
            required: evidence.required,
            reason: evidence.reason,
            attempts: evidenceAttempts,
          };
          console.log(`${c.green('[+]')} ${c.green(`Verified in browser (${evidence.verified}/${evidence.required} canary executions): ${u}`)}`);
          break;
        }
      }
      if (!r.verified) {
        r.excluded = true;
        r.verification = {
          expected: r.canary || payloadCanary(r.payload) || null,
          controlUrl: r.controlUrl || null,
          verified: lastEvidence?.verified || 0,
          required: lastEvidence?.required || args.verifyRepeats || 2,
          reason: lastEvidence?.reason || 'no browser verification completed',
          attempts: evidenceAttempts,
        };
        if (!VERIFIED_ONLY) console.log(`${c.gray('[?]')} ${c.gray(`Reflected but did not execute in browser (excluded): ${r.url}`)}`);
      }
    }
    const allForms = pageResults.flatMap((r) =>
      extractForms(r.discovered.baseline.body || '', r.url).map((f) => ({ ...f, pageUrl: r.url }))
    );
    const submitTargets = allForms
      .filter((f) => f.fields.some((x) => f.types[x] !== 'hidden' && f.types[x] !== 'file'));
    if (submitTargets.length > 0) console.log(`[*] Browser form submission testing (${submitTargets.length} form(s))...`);
    for (const form of submitTargets) {
      const fields = form.fields.filter((x) => form.types[x] !== 'hidden' && form.types[x] !== 'file');
      for (const field of fields) {
        let done = false;
        for (const template of ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>']) {
          const canary = String(Math.floor(100000000 + Math.random() * 900000000));
          const payload = withCanary(template, canary);
          const res = await submitFormAndVerify(browserSession.context, {
            pageUrl: form.pageUrl,
            formAction: form.action,
            fieldName: field,
            payload,
            expected: canary,
          });
          if (res.fired) {
            console.log(`${c.green('[+]')} ${c.green(`VERIFIED via browser form submission: param="${field}" payload=${payload}`)}`);
            console.log(`    ${res.url}`);
            const finding = {
              param: field,
              vulnerable: true,
              verified: true,
              context: 'html',
              payload,
              canary,
              url: res.url,
              form: form.action,
              pageUrl: form.pageUrl,
              formSubmit: true,
              method: form.method,
              verification: {
                expected: canary,
                attempts: [{ kind: 'form-submit', fired: res.fired, dialogs: res.dialogs, url: res.url, ...(res.error ? { error: res.error } : {}) }],
              },
            };
            for (const existing of allReflected) {
              if (!existing.verified && existing.param === field && existing.method === form.method &&
                  (existing.form === form.action || existing.url === form.action)) {
                existing.excluded = true;
                existing.vulnerable = false;
                existing.supersededBy = res.url;
              }
            }
            allReflected.push(finding);
            const pageResult = pageResults.find((page) => page.url === form.pageUrl);
            if (pageResult) pageResult.scanResults.push(finding);
            done = true;
            break;
          }
        }
        if (done) break;
      }
    }
  }
  for (const r of allReflected) {
    if (r.excluded) r.vulnerable = false;
  }
  if (browserSession) await browserSession.close();
  const vulnerable = allReflected.filter((r) => r.vulnerable);
  const hiddenCount = pageResults.reduce((n, r) => n + r.hiddenFindings.length, 0);
  const verifiedCount = allReflected.filter((r) => r.verified).length;
  const excludedCount = allReflected.filter((r) => r.excluded).length;
  console.log(`\n${c.bold('[*] Scan complete:')} ${pageResults.length} page(s), ${c.green(`${verifiedCount} verified`)}, ${vulnerable.length} open, ${c.gray(`${excludedCount} excluded after browser verification`)}, ${hiddenCount} hidden param(s), ${allDomFindings.length} DOM finding(s)`);

  if (args.reportDir) {
    const report = {
      tool: 'xss-king',
      version: '0.5.0',
      generatedAt: new Date().toISOString(),
      target: args.url,
      crawl: {
        enabled: args.crawlPages > 0,
        maxPages: args.crawlPages,
        pages: pageResults.map((r) => r.url),
      },
      security: {
        csp: Boolean(pageResults[0].discovered.baseline.headers['content-security-policy']),
        cspPolicies: pageResults
          .map((r) => scriptPolicySummary(detectPageCSP(r.discovered.baseline.body || '', r.discovered.baseline.headers || {})))
          .filter((s) => s && s !== 'no CSP detected'),
      },
      domConfig: args.skipDom
        ? null
        : {
            sources: args.domSources || DOM_SOURCE_GROUPS,
            sinks: args.domSinks || DOM_SINK_GROUPS,
            includeMinified: !args.skipDomMinified,
          },
      summary: {
        pages: pageResults.length,
        htmlParams: pageResults.reduce((n, r) => n + r.discovered.htmlParams.length, 0),
        jsParams: pageResults.reduce((n, r) => n + r.discovered.jsParams.length, 0),
        hiddenParams: hiddenCount,
        apis: pageResults.reduce((n, r) => n + (r.discovered.apis?.length || 0), 0),
        reflectedVulnerable: vulnerable.length,
        verifiedXss: allReflected.filter((r) => r.verified).length,
        verificationAttempts: allReflected.reduce((n, r) => n + (r.verification?.attempts?.length || 0), 0),
        domFindings: allDomFindings.length,
      },
      pages: pageResults.map((r) => ({
        url: r.url,
        params: {
          html: r.discovered.htmlParams,
          js: r.discovered.jsParams,
          hidden: r.hiddenFindings,
        },
        apis: (r.discovered.apis || []).map((api) => ({ method: api.method, url: api.url, fields: api.fields })),
        inputSources: {
          get: r.discovered.getParams || [],
          body: r.discovered.bodyParams || [],
        },
        reflectedXss: args.verifiedOnly ? r.scanResults.filter((x) => x.verified) : r.scanResults,
      })),
      domXss: allDomFindings,
    };
    const paths = await writeReports(args.reportDir, report);
    console.log(`[*] Reports written: ${paths.jsonPath}, ${paths.htmlPath}`);
  }
}

main().catch((err) => {
  console.error(`[-] ${err.message}`);
  process.exit(1);
});
