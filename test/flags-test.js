import http from 'node:http';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeUrl } from '../src/utils/url.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.join(__dirname, '..');
const cli = path.join(repoRoot, 'src/cli.js');

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  res.setHeader('content-type', 'text/html');
  if (u.pathname === '/min.js') {
    res.setHeader('content-type', 'application/javascript');
    res.end(`var h=location.hash;document.getElementById('m').innerHTML=h;` + 'a'.repeat(2000));
    return;
  }
  if (u.pathname === '/probe-sink.js') {
    res.setHeader('content-type', 'application/javascript');
    res.end(`var h = location.hash; document.getElementById('x').innerHTML = h;`);
    return;
  }
  if (u.pathname === '/probe-ext') {
    const q = u.searchParams.get('q');
    const ext = q ? `<script src="/probe-sink.js"></script>` : '';
    res.end(`<html><body><form><input name="q"></form><div id="x"></div>${ext}</body></html>`);
    return;
  }
  if (u.pathname === '/probe-dom') {
    const q = u.searchParams.get('q');
    const sink = q
      ? `<script>var d = new URLSearchParams(location.search).get('q'); document.getElementById('x').innerHTML = d;</script>`
      : '';
    res.end(`<html><body><form><input name="q"></form><div id="x"></div>${sink}</body></html>`);
    return;
  }
  if (u.pathname === '/auth') {
    const key = req.headers['x-api-key'];
    const cookie = req.headers.cookie || '';
    if (key === 'secret' && cookie.includes('session=abc')) {
      res.end(`<html><body><form><input name="tok"></form><p>ok</p></body></html>`);
    } else {
      res.statusCode = 403;
      res.end('forbidden');
    }
    return;
  }
  if (u.pathname === '/post') {
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const comment = new URLSearchParams(body).get('comment') || '';
        res.end(`<html><body><p>Comment: ${comment}</p></body></html>`);
      });
      return;
    }
    res.end(`<html><body><form method="POST" action="/post"><input name="comment"></form></body></html>`);
    return;
  }
  if (u.pathname === '/') {
    res.end(`<html><body><h1>Index</h1><a href="/full">Full</a> <a href="/about">About</a></body></html>`);
    return;
  }
  if (u.pathname === '/about') {
    res.end(`<html><body><h1>About</h1><form><input name="city"></form></body></html>`);
    return;
  }
  if (u.pathname === '/full') {
    const q = u.searchParams.get('q') || '';
    res.end(`<html><body><h1>Hey ${q}</h1><form><input name="q"></form><div id="x"></div><div id="m"></div>
<script>var h = location.hash; document.getElementById('x').innerHTML = h;</script>
<script src="/min.js"></script></body></html>`);
    return;
  }
  res.statusCode = 404;
  res.end('nf');
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const target = `http://127.0.0.1:${port}/full`;

const workDir = await mkdtemp(path.join(tmpdir(), 'xss-king-flags-'));
await writeFile(path.join(workDir, 'tiny.txt'), 'alpha\nbeta\n');

function run(args) {
  return new Promise((resolve) => {
    const child = spawn('node', [cli, ...args], { cwd: workDir });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.on('close', (code) => resolve({ code, out }));
  });
}

let passed = 0;
function check(name, fn) {
  fn();
  passed++;
  console.log(`PASS ${name}`);
}

try {
  assert.equal(normalizeUrl('example.com'), 'https://example.com');
  assert.equal(normalizeUrl('example.com/path?q=1'), 'https://example.com/path?q=1');
  assert.equal(normalizeUrl('http://x.y/z'), 'http://x.y/z');
  assert.equal(normalizeUrl('https://x.y'), 'https://x.y');
  check('normalizeUrl: domain gets https://, existing protocol preserved', () => {});

  {
    const r = await run([target, '-w', 'tiny.txt']);
    check('positional URL with protocol: full scan works', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('HTML params: q'), r.out);
      assert.ok(r.out.includes('XSS: param="q"'), r.out);
      assert.ok(r.out.includes('DOM XSS'), r.out);
      assert.ok(!r.out.includes('similarity'), 'hidden-param output must not show misleading similarity scores');
    });
    const report = JSON.parse(await readFile(path.join(workDir, 'reports/report.json'), 'utf8'));
    check('default report written to ./reports', () => {
      assert.ok(existsSync(path.join(workDir, 'reports/report.json')));
      assert.ok(existsSync(path.join(workDir, 'reports/report.html')));
      assert.equal(report.target, target);
    });
    await rm(path.join(workDir, 'reports'), { recursive: true, force: true });
  }

  {
    const r = await run(['-u', target, '-w', 'tiny.txt', '-r', 'custom']);
    check('-u flag and -r custom report dir', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('Target: ' + target));
      assert.ok(existsSync(path.join(workDir, 'custom/report.json')));
      assert.ok(r.out.includes('custom/report.json'));
    });
  }

  {
    const r = await run([target, '-w', 'tiny.txt', '--no-report']);
    check('--no-report disables report writing', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(!r.out.includes('Reports written'));
      assert.ok(!existsSync(path.join(workDir, 'reports')));
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--no-report']);
    check('--skip-hidden skips probing', () => {
      assert.ok(!r.out.includes('Probing'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--no-report']);
    check('--skip-scan skips reflected scanning', () => {
      assert.ok(!r.out.includes('Scanning'), r.out);
      assert.ok(!r.out.includes('XSS: param='), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--skip-dom', '--no-report']);
    check('--skip-dom disables DOM analysis', () => {
      assert.ok(!r.out.includes('DOM XSS'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--dom-sources', 'browser', '--no-report']);
    check('--dom-sources browser excludes url sources', () => {
      assert.ok(r.out.includes('DOM XSS findings: 0'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--dom-sinks', 'code', '--no-report']);
    check('--dom-sinks code excludes html sinks', () => {
      assert.ok(r.out.includes('DOM XSS findings: 0'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--dom-sources', 'url', '--dom-sinks', 'html', '--no-report']);
    check('--dom-sources url --dom-sinks html finds inline flow', () => {
      assert.ok(!r.out.includes('DOM XSS findings: 0'), r.out);
      assert.ok(r.out.includes('sink=innerHTML'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--no-report']);
    check('minified script findings marked low confidence by default', () => {
      assert.ok(r.out.includes('[?] possible DOM XSS'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--skip-dom-minified', '--no-report']);
    check('--skip-dom-minified skips minified scripts', () => {
      assert.ok(!r.out.includes('[?] possible DOM XSS'), r.out);
      assert.ok(r.out.includes('sink=innerHTML'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-dom', '--max-params', '1', '--no-report']);
    check('--max-params caps scanned params', () => {
      assert.ok(r.out.includes('Scanning 1 params'), r.out);
    });
  }

  {
    const r = await run([target, '-w', 'tiny.txt', '--skip-scan', '--skip-dom', '--no-report']);
    check('-w custom wordlist controls probing count', () => {
      assert.ok(r.out.includes('Probing 2 hidden parameter candidates'), r.out);
    });
  }

  {
    const base = `http://127.0.0.1:${port}`;
    const r = await run([`${base}/`, '--skip-hidden']);
    check('bare domain auto-crawls same-origin pages', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('Crawled'), r.out);
      assert.ok(r.out.includes(`/about`), r.out);
      assert.ok(r.out.includes(`/full`), r.out);
    });
    const report = JSON.parse(await readFile(path.join(workDir, 'reports/report.json'), 'utf8'));
    check('crawl report contains pages array', () => {
      assert.equal(report.crawl.enabled, true);
      assert.ok(report.pages.length >= 3, JSON.stringify(report.pages.map((p) => p.url)));
      assert.equal(report.summary.pages, report.pages.length);
    });
    await rm(path.join(workDir, 'reports'), { recursive: true, force: true });
  }

  {
    const base = `http://127.0.0.1:${port}`;
    const r = await run([`${base}/`, '--no-crawl', '--skip-hidden', '--no-report']);
    check('--no-crawl scans only the seed page', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(!r.out.includes('Crawled'), r.out);
      assert.equal(r.out.split('[*] Page:').length - 1, 1, r.out);
    });
  }

  {
    const base = `http://127.0.0.1:${port}`;
    const r = await run([`${base}/`, '--crawl', '2', '--skip-hidden', '--no-report']);
    check('--crawl n limits page count', () => {
      assert.equal(r.code, 0, r.out);
      assert.equal(r.out.split('[*] Page:').length - 1, 2, r.out);
    });
  }

  {
    const authUrl = `http://127.0.0.1:${port}/auth`;
    const ok = await run([authUrl, '-H', 'x-api-key: secret', '--cookie', 'session=abc', '--skip-hidden', '--skip-dom', '--no-report']);
    check('-H header and --cookie authenticate requests', () => {
      assert.equal(ok.code, 0, ok.out);
      assert.ok(ok.out.includes('HTML params: tok'), ok.out);
    });
    const denied = await run([authUrl, '--skip-hidden', '--skip-dom', '--no-report']);
    check('missing auth surfaces HTTP 403 error', () => {
      assert.equal(denied.code, 1, denied.out);
      assert.ok(denied.out.includes('403'), denied.out);
    });
  }

  {
    const postUrl = `http://127.0.0.1:${port}/post`;
    const r = await run([postUrl, '--skip-hidden', '--skip-dom', '--no-report']);
    check('POST form fields scanned for XSS', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('POST form'), r.out);
      assert.ok(r.out.includes('param="comment"'), r.out);
    });
  }

  {
    const r = await run([target, '--skip-hidden', '--skip-scan', '--skip-dom', '--delay', '10', '--blind', 'https://callback.example/x', '--no-report']);
    check('--delay and --blind flags accepted', () => {
      assert.equal(r.code, 0, r.out);
    });
  }

  {
    const probeUrl = `http://127.0.0.1:${port}/probe-dom`;
    const r = await run([probeUrl, '--skip-hidden', '--no-report']);
    check('DOM analysis covers parameter-probe responses', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('probe responses'), r.out);
      assert.ok(r.out.includes('sink=innerHTML'), r.out);
    });
  }

  {
    const probeUrl = `http://127.0.0.1:${port}/probe-ext`;
    const r = await run([probeUrl, '--skip-hidden', '--no-report']);
    check('DOM analysis fetches external scripts from probe responses', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('probe-sink.js'), r.out);
      assert.ok(r.out.includes('sink=innerHTML'), r.out);
    });
  }

  {
    const r = await run(['--help']);
    check('--help exits 0 with usage', () => {
      assert.equal(r.code, 0, r.out);
      assert.ok(r.out.includes('Usage:'));
      assert.ok(r.out.includes('--dom-sources'));
    });
  }

  {
    const r = await run([]);
    check('no URL exits 1 with usage', () => {
      assert.equal(r.code, 1, r.out);
      assert.ok(r.out.includes('Usage:'));
    });
  }

  console.log(`\nAll ${passed} flag checks passed.`);
} finally {
  server.close();
  await rm(workDir, { recursive: true, force: true });
}
