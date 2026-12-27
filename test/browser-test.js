import http from 'node:http';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchBrowser, renderPage, verifyXss, crawlRendered } from '../src/modules/browser.js';
import { scanParam } from '../src/modules/scanner.js';
import { buildUrl } from '../src/core/requester.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cli = path.join(__dirname, '../src/cli.js');

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  res.setHeader('content-type', 'text/html');
  if (u.pathname === '/') {
    res.end(`<html><body><a href="/js">JS page</a></body></html>`);
    return;
  }
  if (u.pathname === '/js') {
    res.end(`<html><body><script>document.body.innerHTML += '<p id="rendered">JS-RENDERED</p><a href="/about-js">about</a>';</script></body></html>`);
    return;
  }
  if (u.pathname === '/about-js') {
    res.end(`<html><body><form><input name="fromjs"></form></body></html>`);
    return;
  }
  if (u.pathname === '/search') {
    const q = u.searchParams.get('q') || '';
    res.end(`<html><body><h1>Hey ${q}</h1><form><input name="q"></form></body></html>`);
    return;
  }
  if (u.pathname === '/safe') {
    const name = (u.searchParams.get('name') || '').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.end(`<html><body><p>Hello ${name}</p></body></html>`);
    return;
  }
  res.statusCode = 404;
  res.end('nf');
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

function run(args) {
  return new Promise((resolve) => {
    const child = spawn('node', [cli, ...args]);
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.on('close', (code) => resolve({ code, out }));
  });
}

let session;
try {
  session = await launchBrowser();
} catch (err) {
  console.log(`SKIP browser tests: ${err.message}`);
  server.close();
  process.exit(0);
}

try {
  const rendered = await renderPage(session.browser, `${base}/js`);
  assert.ok(rendered.html.includes('JS-RENDERED'), 'JS-executed content should be in rendered HTML');
  assert.ok(rendered.html.includes('/about-js'), 'JS-added link should be in rendered HTML');
  console.log('PASS browser: JS-rendered page content');

  const pages = await crawlRendered(session.browser, `${base}/`, { maxPages: 5 });
  assert.ok(pages.some((p) => p.url.includes('/about-js')), 'JS-added link should be crawled');
  console.log('PASS browser: JS-rendered crawling found', pages.map((p) => p.url).join(', '));

  const result = await scanParam(`${base}/search`, 'q');
  assert.ok(result && result.vulnerable, 'q should be vulnerable');
  const verified = await verifyXss(session.browser, result.url);
  assert.equal(verified, true, 'alert payload should execute in browser');
  console.log('PASS browser: live verification confirms execution');

  const safeUrl = buildUrl(`${base}/safe`, 'name', '<script>alert(1)</script>');
  const safeVerified = await verifyXss(session.browser, safeUrl);
  assert.equal(safeVerified, false, 'escaped output must not execute');
  console.log('PASS browser: escaped output does not execute');

  const r = await run([`${base}/search?q=test`, '--browser', '--skip-hidden', '--no-report']);
  assert.equal(r.code, 0, r.out);
  assert.ok(r.out.includes('Verified in browser'), r.out);
  console.log('PASS browser: CLI --browser end-to-end verification');

  console.log('\nAll browser tests passed.');
} finally {
  await session.close();
  server.close();
}
