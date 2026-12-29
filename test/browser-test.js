import http from 'node:http';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchBrowser, renderPage, verifyXss, verifyXssWithEvidence, payloadCanary, crawlRendered, submitFormAndVerify } from '../src/modules/browser.js';
import { scanParam } from '../src/modules/scanner.js';
import { buildUrl } from '../src/core/requester.js';
import { payloadVariantsFor, withCanary } from '../src/core/generator.js';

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
  if (u.pathname === '/protected') {
    const cookie = req.headers.cookie || '';
    if (!cookie.includes('session=abc')) {
      res.statusCode = 403;
      res.end('forbidden');
      return;
    }
    res.end(`<html><body><h1>Protected area</h1><form><input name="tok"></form></body></html>`);
    return;
  }
  if (u.pathname === '/click-xss') {
    res.end(`<html><body><a href="javascript:alert(1)">Click me</a></body></html>`);
    return;
  }
  if (u.pathname === '/focus-xss') {
    res.end(`<html><body><input id="f" onfocus="alert(1)"></body></html>`);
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
  if (u.pathname === '/script-string') {
    const c = u.searchParams.get('c') || '';
    res.end(`<html><body><script>var company = '${c}';</script></body></html>`);
    return;
  }
  if (u.pathname === '/safe') {
    const name = (u.searchParams.get('name') || '').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.end(`<html><body><p>Hello ${name}</p></body></html>`);
    return;
  }
  if (u.pathname === '/noisy') {
    res.end('<html><body><script>alert(1)</script><p>Noisy page</p></body></html>');
    return;
  }
  if (u.pathname === '/noisy-form-page') {
    res.end(`<html><body><form action="/noisy-form-target" method="post"><input name="comment"><input type="submit"></form></body></html>`);
    return;
  }
  if (u.pathname === '/noisy-form-target') {
    if (req.method !== 'POST') { res.statusCode = 405; res.end('method not allowed'); return; }
    req.on('data', () => {});
    req.on('end', () => {
      res.end('<html><body><script>alert(1)</script><p>Noisy form result</p></body></html>');
    });
    return;
  }
  if (u.pathname === '/form-page') {
    res.end(`<html><body><form action="/form-target" method="post"><input name="comment"><input type="submit"></form></body></html>`);
    return;
  }
  if (u.pathname === '/form-target') {
    if (req.method !== 'POST') { res.statusCode = 405; res.end('method not allowed'); return; }
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const comment = new URLSearchParams(body).get('comment') || '';
      res.end(`<html><body><p>Hello ${comment}</p></body></html>`);
    });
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
  const rendered = await renderPage(session.context, `${base}/js`);
  assert.ok(rendered.html.includes('JS-RENDERED'), 'JS-executed content should be in rendered HTML');
  assert.ok(rendered.html.includes('/about-js'), 'JS-added link should be in rendered HTML');
  console.log('PASS browser: JS-rendered page content');

  const pages = await crawlRendered(session.context, `${base}/`, { maxPages: 5 });
  assert.ok(pages.some((p) => p.url.includes('/about-js')), 'JS-added link should be crawled');
  console.log('PASS browser: JS-rendered crawling found', pages.map((p) => p.url).join(', '));

  const result = await scanParam(`${base}/search`, 'q');
  assert.ok(result && result.vulnerable, 'q should be vulnerable');
  const verified = await verifyXss(session.context, result.url);
  assert.equal(verified, true, 'alert payload should execute in browser');
  console.log('PASS browser: live verification confirms execution');

  const canaryPayload = '<script>alert(123456)</script>';
  assert.equal(payloadCanary(canaryPayload), '123456', 'numeric canary should be extracted');
  const canaryUrl = buildUrl(`${base}/search`, 'q', canaryPayload);
  const canaryEvidence = await verifyXssWithEvidence(session.context, canaryUrl, {
    expected: '123456',
    controlUrl: `${base}/search`,
    repeats: 2,
  });
  assert.equal(canaryEvidence.fired, true, 'matching canary should execute repeatedly');
  assert.equal(canaryEvidence.verified, 2, 'both attack attempts should be recorded');
  assert.equal(canaryEvidence.attempts[0].kind, 'control', 'control attempt should be recorded first');
  console.log('PASS browser: canary matching, control check, and repeat verification');

  const escapedVariant = payloadVariantsFor('script-string:single').find((p) =>
    p.startsWith("';") && p.includes(String.fromCharCode(92) + 'u0061lert')
  );
  const escapedPayload = withCanary(escapedVariant, '123457');
  assert.ok(escapedPayload.includes('123457'), 'Unicode variant should receive the canary');
  const escapedEvidence = await verifyXssWithEvidence(session.context, buildUrl(`${base}/script-string`, 'c', escapedPayload), {
    expected: '123457',
    controlUrl: `${base}/script-string`,
    repeats: 1,
  });
  assert.equal(escapedEvidence.fired, true, 'Unicode-escaped JavaScript variant should execute');
  console.log('PASS browser: context-valid Unicode variant executes with canary');

  const noisyEvidence = await verifyXssWithEvidence(session.context, `${base}/noisy`, {
    expected: '123456',
    repeats: 2,
  });
  assert.equal(noisyEvidence.fired, false, 'unrelated alert must not confirm XSS');
  assert.ok(noisyEvidence.attempts.some((a) => a.dialogs.some((d) => d.matched === false)), 'unrelated dialog should be recorded as non-matching');
  console.log('PASS browser: unrelated dialogs do not create false positives');

  const safeUrl = buildUrl(`${base}/safe`, 'name', '<script>alert(1)</script>');
  const safeVerified = await verifyXss(session.context, safeUrl);
  assert.equal(safeVerified, false, 'escaped output must not execute');
  console.log('PASS browser: escaped output does not execute');

  const plainClick = await verifyXss(session.context, `${base}/click-xss`);
  assert.equal(plainClick, false, 'load-only verification should not fire for click payload');
  const interactClick = await verifyXss(session.context, `${base}/click-xss`, { interact: true });
  assert.equal(interactClick, true, 'interaction verification should click links and confirm');
  console.log('PASS browser: interaction verification clicks links');

  const plainFocus = await verifyXss(session.context, `${base}/focus-xss`);
  assert.equal(plainFocus, false, 'load-only verification should not fire for focus payload');
  const interactFocus = await verifyXss(session.context, `${base}/focus-xss`, { interact: true });
  assert.equal(interactFocus, true, 'interaction verification should focus inputs and confirm');
  console.log('PASS browser: interaction verification focuses inputs');

  const formResult = await submitFormAndVerify(session.context, {
    pageUrl: `${base}/form-page`,
    formAction: `${base}/form-target`,
    fieldName: 'comment',
    payload: '<script>alert(1)</script>',
  });
  assert.equal(formResult.fired, true, 'form submission with payload should execute alert');
  console.log('PASS browser: form submission testing verifies execution');

  const noisyFormResult = await submitFormAndVerify(session.context, {
    pageUrl: `${base}/noisy-form-page`,
    formAction: `${base}/noisy-form-target`,
    fieldName: 'comment',
    payload: '<script>alert(2)</script>',
  });
  assert.equal(noisyFormResult.fired, false, 'an unrelated dialog must not verify a form payload by default');
  console.log('PASS browser: form verification requires a matching canary by default');

  const r = await run([`${base}/search?q=test`, '--browser', '--skip-hidden', '--no-report']);
  assert.equal(r.code, 0, r.out);
  assert.ok(r.out.includes('Verified in browser'), r.out);
  console.log('PASS browser: CLI --browser end-to-end verification');

  const noAuth = await renderPage(session.context, `${base}/protected`);
  assert.equal(noAuth, null, 'protected page should return null without cookie');
  console.log('PASS browser: protected page blocked without cookie');

  const authSession = await launchBrowser({ headers: { cookie: 'session=abc' } });
  try {
    const authed = await renderPage(authSession.context, `${base}/protected`);
    assert.ok(authed && authed.html.includes('Protected area'), 'cookie should authenticate browser context');
    console.log('PASS browser: --cookie authenticates browser context');

    const r2 = await run([`${base}/protected`, '--browser', '--cookie', 'session=abc', '--skip-hidden', '--no-report']);
    assert.equal(r2.code, 0, r2.out);
    assert.ok(r2.out.includes('HTML params: tok'), r2.out);
    console.log('PASS browser: CLI --cookie + --browser discovers authenticated params');
  } finally {
    await authSession.close();
  }

  console.log('\nAll browser tests passed.');
} finally {
  await session.close();
  server.close();
}
