import http from 'node:http';
import assert from 'node:assert/strict';
import { discoverParams } from '../src/modules/discovery.js';
import { findHiddenParams } from '../src/modules/hidden.js';
import { scanParams } from '../src/modules/scanner.js';

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  res.setHeader('content-type', 'text/html');
  if (u.pathname === '/app.js') {
    res.setHeader('content-type', 'application/javascript');
    res.end(`const uid = new URLSearchParams(location.search).get('uid');\nfetch('/api?ref=' + uid);\n`);
    return;
  }
  if (u.pathname === '/search') {
    const q = u.searchParams.get('q') || '';
    res.end(`<html><body><h1>Results for ${q}</h1><form><input name="q"></form><script src="/app.js"></script></body></html>`);
    return;
  }
  if (u.pathname === '/safe') {
    const name = (u.searchParams.get('name') || '').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.end(`<html><body><p>Hello ${name}</p></body></html>`);
    return;
  }
  if (u.pathname === '/panel') {
    const secret = u.searchParams.get('secret');
    res.end(`<html><body><h1>Panel</h1>${secret ? `<p>Secret area: ${secret}</p>` : ''}</body></html>`);
    return;
  }
  res.statusCode = 404;
  res.end('<html><body>not found</body></html>');
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  const discovered = await discoverParams(`${base}/search?q=test`);
  assert.ok(discovered.htmlParams.includes('q'), 'HTML param q should be discovered');
  assert.ok(discovered.jsParams.includes('uid'), 'JS param uid should be discovered');
  assert.ok(discovered.jsParams.includes('ref'), 'JS param ref should be discovered');
  console.log('PASS discovery: html =', discovered.htmlParams, 'js =', discovered.jsParams);

  const hidden = await findHiddenParams(`${base}/panel`, (await discoverParams(`${base}/panel`)).baseline.body, ['secret', 'id', 'q']);
  assert.ok(hidden.some((h) => h.param === 'secret'), 'hidden param secret should be detected');
  assert.ok(!hidden.some((h) => h.param === 'id'), 'param id should not be flagged');
  console.log('PASS hidden params:', hidden);

  const results = await scanParams(`${base}/search`, ['q']);
  const q = results.find((r) => r.param === 'q');
  assert.ok(q && q.vulnerable, 'q should be flagged vulnerable');
  assert.equal(q.context, 'html');
  console.log('PASS scanner: q vulnerable via', q.payload);

  const safeResults = await scanParams(`${base}/safe`, ['name']);
  const name = safeResults.find((r) => r.param === 'name');
  assert.ok(name && !name.vulnerable, 'name should not be vulnerable (escaped)');
  console.log('PASS scanner: escaped param name not flagged');

  console.log('\nAll tests passed.');
} finally {
  server.close();
}
