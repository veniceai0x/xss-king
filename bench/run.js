import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateCase, calculateMetrics } from './metrics.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.join(__dirname, '..');
const cli = path.join(repoRoot, 'src/cli.js');
let requestCount = 0;

const cases = [
  { id: 'reflected-get', path: '/cases/reflected-get?q=seed', param: 'q', vulnerable: true },
  { id: 'encoded-get', path: '/cases/encoded-get?name=seed', param: 'name', vulnerable: false },
  { id: 'reflected-post', path: '/cases/post-form', param: 'comment', vulnerable: true },
  { id: 'encoded-post', path: '/cases/safe-post-form', param: 'comment', vulnerable: false },
  { id: 'unrelated-dialog', path: '/cases/noisy?q=seed', param: 'q', vulnerable: false },
];

function encodeHtml(value) {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

const server = http.createServer((req, res) => {
  requestCount++;
  const url = new URL(req.url, 'http://localhost');
  res.setHeader('content-type', 'text/html');
  if (url.pathname === '/cases/reflected-get') {
    const q = url.searchParams.get('q') || '';
    res.end(`<html><body><h1>${q}</h1><form><input name="q"></form></body></html>`);
    return;
  }
  if (url.pathname === '/cases/encoded-get') {
    const name = encodeHtml(url.searchParams.get('name') || '');
    res.end(`<html><body><p>${name}</p><form><input name="name"></form></body></html>`);
    return;
  }
  if (url.pathname === '/cases/post-form') {
    res.end('<html><body><form action="/cases/post-submit" method="POST"><input name="comment"><input type="submit"></form></body></html>');
    return;
  }
  if (url.pathname === '/cases/post-submit' || url.pathname === '/cases/safe-post-submit') {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const comment = new URLSearchParams(body).get('comment') || '';
      const safe = url.pathname === '/cases/safe-post-submit';
      res.end(`<html><body><p>${safe ? encodeHtml(comment) : comment}</p></body></html>`);
    });
    return;
  }
  if (url.pathname === '/cases/safe-post-form') {
    res.end('<html><body><form action="/cases/safe-post-submit" method="POST"><input name="comment"><input type="submit"></form></body></html>');
    return;
  }
  if (url.pathname === '/cases/noisy') {
    const q = url.searchParams.get('q') || '';
    res.end(`<html><body><script>alert(1)</script><textarea>${q}</textarea><p>Noisy</p></body></html>`);
    return;
  }
  if (url.pathname === '/cases/generic') {
    res.end(`<html><body><h1>Generic</h1><p>${url.searchParams.toString()}</p></body></html>`);
    return;
  }
  res.statusCode = 404;
  res.end('not found');
});

function runCli(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], {
      cwd: repoRoot,
      env: { ...process.env, NO_COLOR: '1' },
    });
    let output = '';
    child.stdout.on('data', (data) => { output += data; });
    child.stderr.on('data', (data) => { output += data; });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve(output);
      else reject(new Error(`CLI exited ${code}:\n${output}`));
    });
  });
}

async function readReport(reportDir) {
  return JSON.parse(await readFile(path.join(reportDir, 'report.json'), 'utf8'));
}

async function runCase(testCase, baseUrl) {
  const reportDir = await mkdtemp(path.join(tmpdir(), 'xss-king-bench-'));
  requestCount = 0;
  const started = Date.now();
  try {
    await runCli([
      testCase.path ? `${baseUrl}${testCase.path}` : baseUrl,
      '--browser',
      '--verify-repeats', '1',
      '--skip-hidden',
      '--skip-dom',
      '--no-crawl',
      '--max-params', '10',
      '-r', reportDir,
    ]);
    const report = await readReport(reportDir);
    const findings = report.pages.flatMap((page) => page.reflectedXss || []);
    const discoveredParams = report.pages.flatMap((page) => [
      ...(page.inputSources?.get || []),
      ...(page.inputSources?.body || []),
      ...page.params.html,
      ...page.params.js,
      ...(page.params.hidden || []).map((hidden) => hidden.param),
      ...(page.apis || []).flatMap((api) => api.fields || []),
    ]);
    const evaluation = evaluateCase(testCase, findings, discoveredParams);
    return {
      id: testCase.id,
      ...evaluation,
      candidateFindings: findings.filter((finding) => finding.vulnerable && !finding.verified).length,
      excludedFindings: findings.filter((finding) => finding.excluded).length,
      requests: requestCount,
      durationMs: Date.now() - started,
    };
  } finally {
    await rm(reportDir, { recursive: true, force: true });
  }
}

async function runHiddenCheck(baseUrl, wordlist) {
  const reportDir = await mkdtemp(path.join(tmpdir(), 'xss-king-bench-hidden-'));
  requestCount = 0;
  const started = Date.now();
  try {
    await runCli([
      `${baseUrl}/cases/generic`,
      '--skip-scan',
      '--skip-dom',
      '--no-crawl',
      '-w', wordlist,
      '-r', reportDir,
    ]);
    const report = await readReport(reportDir);
    const hiddenCount = report.pages.reduce((count, page) => count + (page.params.hidden || []).length, 0);
    return { hiddenCount, requests: requestCount, durationMs: Date.now() - started };
  } finally {
    await rm(reportDir, { recursive: true, force: true });
  }
}

export async function runBenchmark({ output } = {}) {
  try {
    await import('playwright');
  } catch {
    throw new Error('Benchmark requires Playwright: npm install playwright && npx playwright install chromium');
  }
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const workDir = await mkdtemp(path.join(tmpdir(), 'xss-king-bench-config-'));
  const wordlist = path.join(workDir, 'params.txt');
  await writeFile(wordlist, 'id\nq\n');
  try {
    const results = [];
    for (const testCase of cases) {
      const result = await runCase(testCase, baseUrl);
      results.push(result);
      const outcome = result.tp ? 'TP' : result.fp ? 'FP' : result.fn ? 'FN' : 'TN';
      console.log(`[${outcome}] ${testCase.id}: requests=${result.requests} ms=${result.durationMs}`);
    }
    const hidden = await runHiddenCheck(baseUrl, wordlist);
    const metrics = calculateMetrics(results);
    const report = {
      tool: 'xss-king',
      profile: {
        localFixtures: true,
        browser: true,
        verifyRepeats: 1,
        skipHidden: true,
        skipDom: true,
        maxParams: 10,
      },
      metrics,
      hiddenDiscovery: {
        cases: 1,
        passed: hidden.hiddenCount === 0 ? 1 : 0,
        hiddenParams: hidden.hiddenCount,
        requests: hidden.requests,
        durationMs: hidden.durationMs,
      },
      cases: results.map((result) => ({
        id: result.id,
        inputDiscovered: result.inputDiscovered,
        tp: result.tp,
        fp: result.fp,
        tn: result.tn,
        fn: result.fn,
        verifiedFindings: result.verifiedFindings.length,
        unexpectedFindings: result.unexpectedFindings.length,
        candidateFindings: result.candidateFindings,
        excludedFindings: result.excludedFindings,
        requests: result.requests,
        durationMs: result.durationMs,
      })),
    };
    if (output) await writeFile(output, JSON.stringify(report, null, 2));
    console.log(JSON.stringify({ metrics: report.metrics, hiddenDiscovery: report.hiddenDiscovery }, null, 2));
    return report;
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(workDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outputIndex = process.argv.indexOf('--output');
  const output = outputIndex === -1 ? undefined : process.argv[outputIndex + 1];
  runBenchmark({ output }).catch((error) => {
    console.error(`[-] ${error.message}`);
    process.exitCode = 1;
  });
}
