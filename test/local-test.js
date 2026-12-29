import http from 'node:http';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { discoverParams, getScanParams } from '../src/modules/discovery.js';
import { findHiddenParams } from '../src/modules/hidden.js';
import { scanParams, scanParam, scanPostParam, scanPostForms, scanParamNames, scanApis } from '../src/modules/scanner.js';
import { extractParamsFromJs, extractForms, extractApiCalls } from '../src/core/parser.js';
import { scanDomXss } from '../src/modules/dom.js';
import { writeReports } from '../src/modules/report.js';
import { buildRawUrl } from '../src/core/requester.js';

let storedComment = '';
let storedComment2 = '';
let sessComment = '';
const uploaded = new Map();
const capturedRequests = {};
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  res.setHeader('content-type', 'text/html');
if (u.pathname === '/sess-form') {
  res.setHeader('set-cookie', 'session=abc123; Path=/');
  res.end(`<html><body><form action="/sess-submit" method="POST"><input name="comment"></form><div id="out">${sessComment}</div></body></html>`);
  return;
}
if (u.pathname === '/sess-submit') {
  if (req.method === 'POST') {
    if (! (req.headers.cookie || '').includes('session=abc123')) {
      res.statusCode = 403;
      res.end('no session');
      return;
    }
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      sessComment = new URLSearchParams(body).get('comment') || '';
      res.end('ok');
    });
    return;
  }
  res.statusCode = 405;
  res.end('method not allowed');
  return;
}
  if (u.pathname === '/shared-inputs') {
    res.end(`<html><body>
      <input name="q">
      <form method="POST" action="/shared-post"><input name="q"><input name="bodyOnly"></form>
      <form method="GET" action="/shared-get"><input name="getOnly"></form>
      <script>req.query.sharedJs; req.body.bodyJs;</script>
    </body></html>`);
    return;
  }
  if (u.pathname === '/api-page') {
    res.end('<html><body><script src="/api.js"></script></body></html>');
    return;
  }
  if (u.pathname === '/api.js') {
    res.setHeader('content-type', 'application/javascript');
    res.end(`fetch('/json-submit', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({comment: 'hello', token: 'abc'})}); fetch('https://outside.example/ignored', {method: 'POST'});`);
    return;
  }
  if (u.pathname === '/generic') {
    res.end(`<html><body><h1>Generic</h1><p>${u.searchParams.toString()}</p></body></html>`);
    return;
  }
  if (u.pathname === '/dynamic') {
    res.end(`<html><body><h1>${Math.random()}</h1></body></html>`);
    return;
  }
  if (u.pathname === '/form-api' || u.pathname === '/text-api') {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      capturedRequests[u.pathname] = { contentType: req.headers['content-type'], body };
      const comment = u.pathname === '/form-api'
        ? new URLSearchParams(body).get('comment') || ''
        : JSON.parse(body || '{}').comment || '';
      res.end(`<html><body><p>${comment}</p></body></html>`);
    });
    return;
  }
  if (u.pathname === '/put-page') {
    capturedRequests.putPageGet = (capturedRequests.putPageGet || 0) + 1;
    res.end('<html><body>put page</body></html>');
    return;
  }
  if (u.pathname === '/put-submit') {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      capturedRequests.putMethod = req.method;
      const comment = new URLSearchParams(body).get('comment') || '';
      res.end(`<html><body><p>${comment}</p></body></html>`);
    });
    return;
  }
  if (u.pathname === '/json-submit') {
    if (req.method !== 'POST') {
      res.statusCode = 405;
      res.end('method not allowed');
      return;
    }
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      capturedRequests.json = { contentType: req.headers['content-type'], body };
      const data = JSON.parse(body || '{}');
      res.end(`<html><body><p>${data.comment || ''}</p></body></html>`);
    });
    return;
  }
  if (u.pathname === '/multipart-submit') {
    if (req.method !== 'POST') {
      res.statusCode = 405;
      res.end('method not allowed');
      return;
    }
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      capturedRequests.multipart = { contentType: req.headers['content-type'], body };
      const comment = body.match(/name="comment"\r\n\r\n([^\r]*)/)?.[1] || '';
      res.end(`<html><body><p>${comment}</p></body></html>`);
    });
    return;
  }
  if (u.pathname === '/state-submit') {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      capturedRequests.state = body;
      res.end('ok');
    });
    return;
  }
  if (u.pathname === '/many-fields') {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const comment = new URLSearchParams(body).get('comment') || '';
      res.end(`<html><body><p>${comment}</p></body></html>`);
    });
    return;
  }
  if (u.pathname === '/getform') {
    res.end(`<html><body><form action="/getform-target" method="GET"><input name="q"></form></body></html>`);
    return;
  }
  if (u.pathname === '/getform-target') {
    const q = u.searchParams.get('q') || '';
    res.end(`<html><body><p>Hello ${q}</p></body></html>`);
    return;
  }
  if (u.pathname === '/double') {
    const raw = u.searchParams.get('name') || '';
    const filtered = raw.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.end(`<html><body><p>Hello ${decodeURIComponent(filtered)}</p></body></html>`);
    return;
  }
  if (u.pathname === '/nameinj') {
    const blocks = [...u.searchParams.entries()]
      .map(([k, v]) => `var key = '${k}'; $scope.query[key] = '${v}'; $scope.value = $parse(key)($scope.query);`)
      .join('\n');
    res.end(`<html><body><script>angular.module('labApp', []).controller('vulnCtrl',function($scope, $parse) { $scope.query = {}; ${blocks} });</script><h1 ng-controller=vulnCtrl>{{value}}</h1><form><input name="search"></form></body></html>`);
    return;
  }
  if (u.pathname === '/multi') {
    const q = (u.searchParams.get('q') || '').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.end(`<html><body><h1>Results for '${q}'</h1><form><input name="q" value="${q}"></form></body></html>`);
    return;
  }
  if (u.pathname === '/csrf-submit') {
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        if (params.get('csrf') !== 'secret-token') {
          res.statusCode = 403;
          res.end('bad csrf');
          return;
        }
        if (! (params.get('email') || '').includes('@')) {
          res.statusCode = 400;
          res.end('bad email');
          return;
        }
        storedComment2 = params.get('comment') || '';
        res.end('ok');
      });
      return;
    }
    res.statusCode = 405;
    res.end('method not allowed');
    return;
  }
  if (u.pathname === '/csrf-form') {
    res.end(`<html><body><form action="/csrf-submit" method="POST"><input type="hidden" name="csrf" value="secret-token"><input type="email" name="email"><input name="comment"></form><div id="out">${storedComment2}</div></body></html>`);
    return;
  }
  if (u.pathname === '/stored2-submit') {
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        storedComment2 = new URLSearchParams(body).get('comment') || '';
        res.end('ok');
      });
      return;
    }
    res.statusCode = 405;
    res.end('method not allowed');
    return;
  }
  if (u.pathname === '/stored2') {
    res.end(`<html><body><form action="/stored2-submit" method="POST"><input name="comment"></form><div id="out">${storedComment2}</div></body></html>`);
    return;
  }
  if (u.pathname === '/stored') {
    if (req.method === 'POST') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        storedComment = new URLSearchParams(body).get('comment') || '';
        res.end('<html><body>stored</body></html>');
      });
      return;
    }
    res.end(`<html><body><form method="POST"><input name="comment"></form><div id="out">${storedComment}</div></body></html>`);
    return;
  }
  if (u.pathname === '/app.js') {
    res.setHeader('content-type', 'application/javascript');
    res.end(`const uid = new URLSearchParams(location.search).get('uid');\nfetch('/api?ref=' + uid);\n`);
    return;
  }
  if (u.pathname === '/dom.js') {
    res.setHeader('content-type', 'application/javascript');
    res.end(`document.write(location.search);\ndocument.write('hello');\n`);
    return;
  }
  if (u.pathname === '/dom') {
    res.end(`<html><body><div id="x"></div><div id="y"></div><input id="inputBox">
<script>
var hash = location.hash;
var copy = hash;
var out = document.getElementById('x');
out.innerHTML = copy;
var name = 'bob';
document.getElementById('y').innerHTML = name;
function reflectInput() {
  const val = document.getElementById("inputBox").value;
  document.getElementById("x").innerHTML = "You entered: " + val;
}
</script>
<script src="/dom.js"></script>
</body></html>`);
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
  if (u.pathname === '/domstore') {
    res.end(`<html><body><div id="out"></div><input id="post-content">
<script>
const DB = { data: [] };
function display() {
  const posts = DB.getPosts();
  let html = '';
  for (let i = 0; i < posts.length; i++) {
    html += '<blockquote>' + posts[i].message + '</blockquote>';
  }
  document.getElementById('out').innerHTML += html;
}
function save() {
  const message = document.getElementById('post-content').value;
  DB.save(message);
}
</script>
</body></html>`);
    return;
  }
  if (u.pathname === '/dommore') {
    res.end(`<html><body><div id="x"></div><div id="y"></div><div id="z"></div><div id="w"></div><div id="v"></div>
<script>
var ua = navigator.userAgent;
document.getElementById('x').innerHTML = \`<b>\${ua}</b>\`;
let t = document.title;
document.getElementById('y').innerHTML = \`<i>\${t}</i>\`;
window.addEventListener('message', function(e) {
  document.getElementById('z').innerHTML = e.data;
});
var h = location.hash;
var combined = h + 'suffix';
document.getElementById('w').innerHTML = combined;
var cb = location.hash;
document.getElementById('v').setAttribute('onmouseover', cb);
$('.back').attr('href', location.search);
$(location.hash);
eval(window.name);
</script>
</body></html>`);
    return;
  }
  if (u.pathname === '/domadv') {
    res.end(`<html><body><div id="x"></div><div id="y"></div>
<script>
function getQ() {
  const p = new URLSearchParams(window.location.search);
  return p.get('q');
}
function refresh() {
  const qValue = getQ();
  document.getElementById('x').innerHTML = \`<code style="color: #f39c12;">\${qValue}</code>\`;
}
var stored = sessionStorage.getItem('k');
document.getElementById('y').innerHTML = \`<code>\${stored}</code>\`;
</script>
</body></html>`);
    return;
  }
  if (u.pathname === '/jsonstring') {
    const q = (u.searchParams.get('q') || '').replace(/</g, '\\u003c').replace(/"/g, '\\"');
    res.end(`<html><body><script>var data = "{\\"q\\":\\"${q}\\"}";</script></body></html>`);
    return;
  }
  if (u.pathname === '/scriptstring') {
    const c = u.searchParams.get('c') || '';
    res.end(`<html><body><script>var company = '${c}';</script></body></html>`);
    return;
  }
  if (u.pathname === '/panel') {
    const secret = u.searchParams.get('secret');
    res.end(`<html><body><h1>Panel</h1>${secret ? `<p>Secret area: ${secret}</p>` : ''}</body></html>`);
    return;
  }
  if (u.pathname === '/sig-form') {
    res.end(`<html><body><script>function hex_sha256(s){return s;}</script><form action="/sig-target" method="GET"><input type="text" name="name"><input type="hidden" name="sig"><input type="submit"></form></body></html>`);
    return;
  }
  if (u.pathname === '/sig-target') {
    const name = u.searchParams.get('name') || '';
    const sig = u.searchParams.get('sig') || '';
    const expected = createHash('sha256').update(`name=${encodeURIComponent(name)}`).digest('hex');
    if (sig !== expected) {
      res.end('<html><body><p>Invalid signature</p></body></html>');
      return;
    }
    res.end(`<html><body><p>Hello ${name}</p></body></html>`);
    return;
  }
  if (u.pathname === '/overlong') {
    const m = req.url.match(/[?&]name=([^&]*)/);
    let val = m ? m[1] : '';
    val = val.replace(/%C0%BC/gi, '\u0001').replace(/%C0%BE/gi, '\u0002')
      .replace(/%C0%BB/gi, '\u0003').replace(/%C0%BD/gi, '\u0004')
      .replace(/%C0%A8/gi, '\u0005').replace(/%C0%A9/gi, '\u0006').replace(/%C0%A0/gi, '\u0007');
    try { val = decodeURIComponent(val); } catch {}
    val = val.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    val = val.replace(/\u0001/g, '<').replace(/\u0002/g, '>').replace(/\u0003/g, '{').replace(/\u0004/g, '}')
      .replace(/\u0005/g, '(').replace(/\u0006/g, ')').replace(/\u0007/g, '`');
    res.end(`<html><body><p>Hello ${val}</p></body></html>`);
    return;
  }
  if (u.pathname === '/upload-form') {
    res.end(`<html><body><form action="/upload-target" method="post" enctype="multipart/form-data"><input type="file" name="file"><input type="submit"></form></body></html>`);
    return;
  }
  if (u.pathname === '/upload-target') {
    if (req.method !== 'POST') { res.statusCode = 405; res.end('method not allowed'); return; }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const head = body.subarray(0, 2000).toString('latin1');
      const fn = head.match(/filename="([^"]*)"/);
      const filename = fn ? fn[1] : 'x';
      const ext = filename.split('.').pop().toLowerCase();
      if (ext === 'html' || ext === 'txt') {
        res.end('<html><body><p>File not allowed</p></body></html>');
        return;
      }
      const saved = filename.includes('\0') ? filename.split('\0')[0] : filename;
      const start = body.indexOf('\r\n\r\n');
      const end = body.lastIndexOf('\r\n--');
      uploaded.set(saved, body.subarray(start + 4, end));
      res.end(`<html><body><p>File uploaded: <a href="/upload/${encodeURIComponent(saved)}">${saved}</a></p></body></html>`);
    });
    return;
  }
  if (u.pathname.startsWith('/upload/')) {
    const name = decodeURIComponent(u.pathname.slice('/upload/'.length));
    const content = uploaded.get(name);
    if (!content) { res.statusCode = 404; res.end('not found'); return; }
    const ext = name.split('.').pop().toLowerCase();
    const types = { svg: 'image/svg+xml', html: 'text/html', js: 'text/javascript', png: 'image/png', txt: 'text/plain', jpg: 'image/jpeg' };
    res.setHeader('content-type', types[ext] || 'application/octet-stream');
    res.end(content);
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
  const genericHidden = await findHiddenParams(`${base}/generic`, (await discoverParams(`${base}/generic`)).baseline, ['id', 'q']);
  assert.equal(genericHidden.length, 0, 'generic query reflection must not create hidden-param findings');
  const dynamicHidden = await findHiddenParams(`${base}/dynamic`, (await discoverParams(`${base}/dynamic`)).baseline, ['id', 'q']);
  assert.equal(dynamicHidden.length, 0, 'dynamic responses without reflection must not create hidden-param findings');
  assert.equal(
    buildRawUrl('https://example.com/path?a=1#section', 'x y', '%C0%BC'),
    'https://example.com/path?a=1&x%20y=%C0%BC#section',
    'raw URLs must place encoded query values before the fragment'
  );
  console.log('PASS hidden params: repeatable evidence, noise rejection, and valid raw URLs');

  const parsedCalls = extractApiCalls(`fetch('/json-submit', {method: 'POST', body: JSON.stringify({comment: 'hello'})}); axios.post('/other', {name: 'x'});`, base);
  assert.ok(!parsedCalls.find((call) => call.url === `${base}/json-submit`).fields.includes('name'), 'fields must not leak between API calls');
  const apiDiscovered = await discoverParams(`${base}/api-page`);
  const apiCall = apiDiscovered.apis.find((api) => api.url === `${base}/json-submit`);
  assert.ok(apiCall, 'same-origin fetch call should be discovered');
  assert.equal(apiCall.method, 'POST', 'API method should be preserved');
  assert.deepEqual([...apiCall.fields].sort(), ['comment', 'token'], 'JSON body fields should be discovered');
  assert.equal(apiCall.values.token, 'abc', 'literal API values should be preserved');
  assert.ok(!apiDiscovered.apis.some((api) => api.url.includes('outside.example')), 'third-party APIs must be excluded');
  const apiResults = await scanApis(apiDiscovered.apis);
  assert.ok(apiResults.some((r) => r?.api && r.vulnerable && r.param === 'comment'), 'discovered JSON API field should be scanned');
  console.log('PASS api: same-origin discovery, literal JSON fields, and scanning');

  const encodedCalls = extractApiCalls(`
    fetch('/form-api', {method: 'POST', body: new URLSearchParams({comment: 'hello'})});
    fetch('/text-api', {method: 'POST', body: JSON.stringify({comment: 'hello'})});
  `, base);
  const formCall = encodedCalls.find((call) => call.url === `${base}/form-api`);
  const textCall = encodedCalls.find((call) => call.url === `${base}/text-api`);
  assert.equal(formCall.enctype, 'application/x-www-form-urlencoded', 'URLSearchParams content type should be preserved');
  assert.equal(formCall.bodyFormat, 'application/x-www-form-urlencoded', 'URLSearchParams serialization should be preserved');
  assert.equal(textCall.enctype, 'text/plain', 'Fetch text content type should be preserved');
  assert.equal(textCall.bodyFormat, 'application/json', 'JSON.stringify serialization should be preserved');
  const encodedResults = await scanApis(encodedCalls);
  assert.ok(encodedResults.some((r) => r?.url === `${base}/form-api` && r.vulnerable), 'URL-encoded API should be scanned');
  assert.ok(encodedResults.some((r) => r?.url === `${base}/text-api` && r.vulnerable), 'JSON body with text content type should be scanned');
  assert.equal(capturedRequests['/form-api'].contentType, 'application/x-www-form-urlencoded', 'URL-encoded API request should use its actual content type');
  assert.ok(capturedRequests['/form-api'].body.includes('comment='), 'URL-encoded API body should use form serialization');
  assert.equal(capturedRequests['/text-api'].contentType, 'text/plain', 'JSON body with text header should retain text content type');
  assert.ok(capturedRequests['/text-api'].body.trim().startsWith('{'), 'JSON.stringify body should remain JSON serialized');
  console.log('PASS api: content-type and body-format preservation');

  const scanTargets = getScanParams({
    getParams: ['q', 'apiGet'],
    htmlParams: ['comment', 'q', 'apiBody', 'apiGet'],
    jsParams: [],
    apis: [
      { method: 'POST', fields: ['apiBody'] },
      { method: 'GET', fields: ['apiGet'] },
    ],
  }, `${base}/search`, [
    { method: 'POST', fields: ['comment'] },
    { method: 'GET', fields: ['q'] },
  ]);
  assert.ok(!scanTargets.includes('comment'), 'POST-only fields must not be sent as GET params');
  assert.ok(!scanTargets.includes('apiBody'), 'JSON-body-only fields must not be sent as page GET params');
  assert.ok(scanTargets.includes('q') && scanTargets.includes('apiGet'), 'GET inputs should remain in scan targets');
  const sharedDiscovered = await discoverParams(`${base}/shared-inputs`);
  const sharedTargets = getScanParams(sharedDiscovered, `${base}/shared-inputs`, sharedDiscovered.forms);
  assert.ok(sharedTargets.includes('q'), 'shared GET/POST names must retain the independent GET input');
  assert.ok(sharedTargets.includes('getOnly') && sharedTargets.includes('sharedJs'), 'GET form and JavaScript query sources should be retained');
  assert.ok(!sharedTargets.includes('bodyOnly') && !sharedTargets.includes('bodyJs'), 'body-only sources must stay out of GET scanning');
  console.log('PASS discovery: source-aware GET and body-only input separation');

  const results = await scanParams(`${base}/search`, ['q']);
  const q = results.find((r) => r.param === 'q');
  assert.ok(q && q.vulnerable, 'q should be flagged vulnerable');
  assert.equal(q.context, 'html');
  console.log('PASS scanner: q vulnerable via', q.payload);

  const safeResults = await scanParams(`${base}/safe`, ['name']);
  const name = safeResults.find((r) => r.param === 'name');
  assert.ok(name && !name.vulnerable, 'name should not be vulnerable (escaped)');
  console.log('PASS scanner: escaped param name not flagged');

  const domDiscovered = await discoverParams(`${base}/dom`);
  const domFindings = scanDomXss(domDiscovered.scripts);
  assert.ok(
    domFindings.some((f) => f.sink === 'innerHTML' && f.variable === 'copy'),
    'copy-propagated taint into innerHTML should be flagged'
  );
  assert.ok(
    domFindings.some((f) => f.sink === 'document.write' && f.source.includes('location.search')),
    'direct location.search into document.write should be flagged'
  );
  assert.ok(
    !domFindings.some((f) => f.variable === 'name'),
    'safe variable name should not be flagged'
  );
  assert.ok(
    !domFindings.some((f) => f.snippet.includes("'hello'")),
    'static document.write should not be flagged'
  );
  assert.ok(
    domFindings.some((f) => f.sink === 'innerHTML' && f.variable === 'val' && f.source.includes('inputBox')),
    'DOM element value source flowing into innerHTML should be flagged'
  );
  console.log('PASS dom xss:', domFindings.map((f) => `${f.sink}<-${f.source}`).join(', '));

  const jsonStringResult = await scanParam(`${base}/jsonstring`, 'q');
  assert.ok(jsonStringResult && !jsonStringResult.vulnerable, 'escaped JSON string reflection must not be flagged');
  console.log('PASS scanner: escaped JSON-in-script reflection not flagged');

  const scriptStringResult = await scanParam(`${base}/scriptstring`, 'c');
  assert.ok(scriptStringResult && scriptStringResult.vulnerable, 'raw single-quote string reflection should be flagged');
  assert.ok(scriptStringResult.context.startsWith('script-string'), 'context should be script-string');
  console.log('PASS scanner: script-string reflection flagged via', scriptStringResult.payload);

  const junkParams = extractParamsFromJs('a?b=c; fetch("?e.name=1"); get("/api?ref=1"); x = y.get("uid");');
  assert.ok(!junkParams.some((p) => p.includes('.')), 'no dotted junk params');
  assert.ok(!junkParams.includes('b'), 'single-char URL param rejected');
  assert.ok(junkParams.includes('ref'), 'real URL param extracted');
  assert.deepEqual(extractParamsFromJs("getParameterByName('uid'"), [], 'malformed getParameterByName call must not produce a param');
  assert.deepEqual(extractParamsFromJs("getParameterByName('uid')"), ['uid'], 'valid getParameterByName call should produce a param');
  console.log('PASS parser: junk param filtering and getParameterByName validation', junkParams);

  const advDiscovered = await discoverParams(`${base}/domadv`);
  const advFindings = scanDomXss(advDiscovered.scripts);
  assert.ok(
    advFindings.some((f) => f.variable === 'qValue'),
    'function-return taint into template-literal innerHTML should be flagged'
  );
  assert.ok(
    advFindings.some((f) => f.variable === 'stored' && f.source.includes('sessionStorage')),
    'sessionStorage source into template-literal innerHTML should be flagged'
  );
  console.log('PASS dom advanced:', advFindings.map((f) => `${f.variable || f.source}<-${f.sink}`).join(', '));

  const moreDiscovered = await discoverParams(`${base}/dommore`);
  const moreFindings = scanDomXss(moreDiscovered.scripts);
  assert.ok(moreFindings.some((f) => f.variable === 'ua' && f.source.includes('userAgent')), 'navigator.userAgent source');
  assert.ok(moreFindings.some((f) => f.variable === 't' && f.source.includes('document.title')), 'document.title source');
  assert.ok(moreFindings.some((f) => f.variable === 'e' && f.source.includes('postMessage')), 'postMessage source');
  assert.ok(moreFindings.some((f) => f.variable === 'e' && f.confidence === 'low'), 'postMessage findings are low confidence');
  assert.ok(moreFindings.some((f) => f.sink === 'jQuery.attr'), 'jQuery.attr sink');
  assert.ok(moreFindings.some((f) => f.sink === 'jQuery.selector'), 'jQuery.selector sink');
  assert.ok(moreFindings.some((f) => f.variable === 'combined'), 'expression-level taint propagation');
  assert.ok(moreFindings.some((f) => f.sink === 'setAttribute' && f.variable === 'cb'), 'setAttribute event handler sink');
  assert.ok(moreFindings.some((f) => f.sink === 'eval' && f.source.includes('window.name')), 'window.name to eval sink');
  console.log('PASS dom extended:', moreFindings.map((f) => `${f.sink}<-${f.variable || f.source}`).join(', '));

  const filtered = scanDomXss(moreDiscovered.scripts, { groups: new Set(['url']), sinkGroups: new Set(['html']) });
  assert.ok(!filtered.some((f) => f.variable === 'ua'), 'source group filter should exclude navigator sources');
  assert.ok(!filtered.some((f) => f.sink === 'eval'), 'sink group filter should exclude eval');
  assert.ok(filtered.some((f) => f.variable === 'combined'), 'url group + html sinks should still match');
  console.log('PASS dom filters: source and sink group selection');

  const storeDiscovered = await discoverParams(`${base}/domstore`);
  const storeFindings = scanDomXss(storeDiscovered.scripts);
  assert.ok(
    storeFindings.some((f) => f.sink === 'innerHTML' && f.variable === 'html'),
    'multi-step flow (input -> DB.save -> DB.getPosts -> html += -> innerHTML +=) should be flagged'
  );
  console.log('PASS dom multi-step:', storeFindings.map((f) => `${f.sink}<-${f.variable || f.source}`).join(', '));

  const minifiedFindings = scanDomXss([{ url: 'http://x/min.js', code: 'var h=location.hash;document.getElementById("x").innerHTML=h;' + 'a'.repeat(1000) }]);
  assert.ok(minifiedFindings.every((f) => f.confidence === 'low'), 'minified script findings should be low confidence');
  console.log('PASS dom: minified findings marked low confidence');

  const reportDir = await mkdtemp(path.join(tmpdir(), 'xss-king-report-'));
  try {
    const report = {
      tool: 'xss-king',
      version: '0.1.0',
      generatedAt: new Date().toISOString(),
      target: `${base}/search?q=test`,
      crawl: { enabled: false, maxPages: 0, pages: [`${base}/search?q=test`] },
      security: { csp: false },
      domConfig: null,
      summary: { pages: 1, htmlParams: 1, jsParams: 2, hiddenParams: hidden.length, reflectedVulnerable: 1, domFindings: domFindings.length },
      pages: [{ url: `${base}/search?q=test`, params: { html: ['q'], js: ['uid'], hidden }, reflectedXss: results }],
      domXss: domFindings,
    };
    const paths = await writeReports(reportDir, report);
    const json = JSON.parse(await readFile(paths.jsonPath, 'utf8'));
    assert.equal(json.target, `${base}/search?q=test`);
    assert.equal(json.summary.reflectedVulnerable, 1);
    assert.ok(json.pages[0].params.hidden.some((h) => h.param === 'secret'));
    const html = await readFile(paths.htmlPath, 'utf8');
    assert.ok(html.includes('XSS-King Scan Report'));
    assert.ok(html.includes('VULNERABLE'));
    assert.ok(html.includes('innerHTML'));
    assert.ok(html.includes('class="cards"'));
    const evidenceReport = {
      ...report,
      summary: { ...report.summary, verificationAttempts: 3 },
      pages: [{
        ...report.pages[0],
        reflectedXss: [{
          ...results[0],
          verified: true,
          verification: {
            verified: 2,
            required: 2,
            controlUrl: `${base}/search`,
            reason: 'canary executed repeatedly',
            attempts: [
              { kind: 'control', dialogs: [] },
              { kind: 'attack', attempt: 1, dialogs: [{ type: 'alert', message: '123456' }] },
              { kind: 'attack', attempt: 2, dialogs: [{ type: 'alert', message: '123456' }] },
            ],
          },
        }],
      }],
    };
    const evidencePaths = await writeReports(reportDir, evidenceReport);
    const evidenceHtml = await readFile(evidencePaths.htmlPath, 'utf8');
    assert.ok(evidenceHtml.includes('Verification evidence'), 'verification evidence section should render');
    assert.ok(evidenceHtml.includes('123456'), 'dialog evidence should render');
    assert.ok(evidenceHtml.includes('2/2'), 'repeat count should render');
    console.log('PASS reports: structured JSON, styled HTML, and verification evidence written and valid');
  } finally {
    await rm(reportDir, { recursive: true, force: true });
  }

  const storedForms = await scanPostForms([{ action: `${base}/stored`, method: 'POST', fields: ['comment'] }]);
  assert.ok(storedForms.some((r) => r && r.stored && r.vulnerable), 'stored XSS via POST should be detected after re-fetch');
  console.log('PASS scanner: stored XSS detection via POST re-fetch');

  const gapForms = await scanPostForms([{ action: `${base}/stored2-submit`, method: 'POST', fields: ['comment'], pageUrl: `${base}/stored2` }]);
  assert.ok(
    gapForms.some((r) => r && r.stored && r.vulnerable && r.url === `${base}/stored2`),
    'stored check must re-fetch the rendered page (pageUrl), not the form action'
  );
  console.log('PASS scanner: stored check re-fetches rendered page, not form action');

  const multiResult = await scanParam(`${base}/multi`, 'q');
  assert.ok(multiResult && multiResult.vulnerable, 'multi-context reflection should be vulnerable');
  assert.equal(multiResult.context, 'attribute', 'should detect attribute context from second occurrence, not first html occurrence');
  console.log('PASS scanner: multi-occurrence reflection checks all contexts');

  const csrfDiscovered = await discoverParams(`${base}/csrf-form`);
  const csrfForms = extractForms(csrfDiscovered.baseline.body, `${base}/csrf-form`);
  const csrfForm = csrfForms.find((f) => f.method === 'POST');
  assert.equal(csrfForm.values.csrf, 'secret-token', 'extractForms should capture hidden input values');
  const csrfResults = await scanPostForms([{ ...csrfForm, pageUrl: `${base}/csrf-form` }]);
  assert.ok(csrfResults.some((r) => r && r.stored && r.vulnerable), 'POST scan must preserve CSRF token for valid requests');
  console.log('PASS scanner: hidden form values (CSRF) preserved in POST requests');

  const complexForm = extractForms(`<form action="/state-submit" method="post" enctype="multipart/form-data">
    <input name="title" value="hello world">
    <input type="checkbox" name="agree" value="yes" checked>
    <select name="city"><option value="london" selected>London</option><option value="paris">Paris</option></select>
    <textarea name="bio">Hello world</textarea>
  </form>`, base)[0];
  assert.equal(complexForm.values.title, 'hello world', 'quoted values with spaces should be preserved');
  assert.equal(complexForm.values.city, 'london', 'selected option should be preserved');
  assert.equal(complexForm.values.bio, 'Hello world', 'textarea value should be preserved');
  assert.equal(complexForm.checked.agree, true, 'checked state should be preserved');
  assert.equal(complexForm.enctype, 'multipart/form-data', 'form encoding should be preserved');
  console.log('PASS parser: complete form values and state');

  const sessDiscovered = await discoverParams(`${base}/sess-form`);
  const sessForms = extractForms(sessDiscovered.baseline.body, `${base}/sess-form`);
  const sessForm = sessForms.find((f) => f.method === 'POST');
  const sessResults = await scanPostForms([{ ...sessForm, pageUrl: `${base}/sess-form` }]);
  assert.ok(sessResults.some((r) => r && r.stored && r.vulnerable), 'cookie jar should maintain session for POST requests');
  console.log('PASS scanner: cookie jar maintains session across requests');

  const gfDiscovered = await discoverParams(`${base}/getform`);
  const gfForms = extractForms(gfDiscovered.baseline.body, `${base}/getform`);
  const gfForm = gfForms.find((f) => f.method === 'GET');
  const gfResults = await scanParams(gfForm.action, gfForm.fields);
  assert.ok(gfResults.some((r) => r && r.vulnerable), 'GET form action scanning should find reflected XSS');
  console.log('PASS scanner: GET form action scanning');

  const jsonResult = await scanPostParam({
    action: `${base}/json-submit`,
    method: 'POST',
    enctype: 'application/json',
    fields: ['comment', 'token'],
    values: { token: 'abc' },
    types: { comment: 'text', token: 'hidden' },
  }, 'comment');
  assert.ok(jsonResult?.vulnerable, 'JSON POST field should be scanned');
  assert.equal(jsonResult.url, `${base}/json-submit`, 'POST evidence must be a valid URL');
  assert.equal(capturedRequests.json.contentType, 'application/json', 'JSON content type should be preserved');
  assert.ok(capturedRequests.json.body.includes('"token":"abc"'), 'JSON hidden values should be preserved');

  const multipartResult = await scanPostParam({
    action: `${base}/multipart-submit`,
    method: 'POST',
    enctype: 'multipart/form-data',
    fields: ['comment', 'token'],
    values: { token: 'abc' },
    types: { comment: 'text', token: 'hidden' },
  }, 'comment');
  assert.ok(multipartResult?.vulnerable, 'multipart POST field should be scanned');
  assert.ok(capturedRequests.multipart.contentType.startsWith('multipart/form-data; boundary='), 'multipart boundary should be generated');
  assert.ok(capturedRequests.multipart.body.includes('name="token"'), 'multipart fields should be preserved');
  assert.ok(capturedRequests.multipart.body.includes('abc'), 'multipart values should be preserved');

  await scanPostParam({
    action: `${base}/state-submit`,
    method: 'POST',
    fields: ['comment', 'agree', 'disabled'],
    types: { comment: 'text', agree: 'checkbox', disabled: 'hidden' },
    values: { disabled: 'secret' },
    checked: { agree: false },
    disabled: { disabled: true },
  }, 'comment');
  assert.ok(!capturedRequests.state.includes('agree='), 'unchecked checkboxes should not be submitted');
  assert.ok(!capturedRequests.state.includes('disabled='), 'disabled fields should not be submitted');

  const skipped = Array.from({ length: 10 }, (_, i) => `skip${i}`);
  const manyResults = await scanPostForms([{
    action: `${base}/many-fields`,
    method: 'POST',
    fields: [...skipped, 'comment'],
    types: Object.fromEntries([...skipped.map((field) => [field, 'submit']), ['comment', 'text']]),
    values: {},
  }]);
  assert.ok(manyResults.some((r) => r?.param === 'comment' && r.vulnerable), 'fields after skipped controls must not be capped out');
  console.log('PASS scanner: valid JSON, multipart, form-state, and uncapped POST coverage');

  const putResult = await scanPostParam({
    action: `${base}/put-submit`,
    method: 'PUT',
    pageUrl: `${base}/put-page`,
    fields: ['comment'],
    types: { comment: 'text' },
    values: {},
  }, 'comment');
  assert.ok(putResult?.vulnerable, 'PUT form field should be scanned with its actual method');
  assert.equal(capturedRequests.putMethod, 'PUT', 'PUT request method should be preserved');
  assert.equal(capturedRequests.putPageGet, undefined, 'non-POST forms must not trigger a GET stored re-fetch');
  console.log('PASS scanner: non-POST methods skip invalid stored re-fetches');

  const doubleResult = await scanParam(`${base}/double`, 'name');
  assert.ok(doubleResult && doubleResult.vulnerable && doubleResult.doubleEncoded, 'double-encode bypass should be detected');
  console.log('PASS scanner: double-encode bypass detection');

  const nameResults = await scanParamNames(`${base}/nameinj`, ['search']);
  assert.ok(nameResults.some((r) => r.vulnerable && r.viaName), 'param-name injection should be detected');
  assert.ok(nameResults.filter((r) => r.vulnerable).every((r) => r.canary && r.payload.includes(r.canary)), 'param-name payloads should carry canaries');
  console.log('PASS scanner: param-name injection scanning with canaries');

  const nameScripts = [{ url: 'http://x/nameinj.js', code: `var key = 'search'; $scope.value = $parse(key)($scope.query);` }];
  const nameFindings = scanDomXss(nameScripts, { paramNames: ['search'] });
  assert.ok(nameFindings.some((f) => f.sink === '$parse' && f.source === 'paramName:search'), 'param name flowing into $parse should be flagged');
  console.log('PASS dom: param-name to $parse taint detection');

  const { setExtraPayloads, payloadsFor, payloadVariantsFor, withCanary, overlongEncode } = await import('../src/core/generator.js');
  assert.equal(withCanary('<script>alert(1)</script>', '123456'), '<script>alert(123456)</script>', 'numeric canary replacement');
  assert.ok(payloadVariantsFor('script').some((p) => p.includes(String.fromCharCode(92) + 'u0061lert(1)')), 'JavaScript Unicode variant should be generated');
  setExtraPayloads('html', [`<script>fetch('https://callback.example/x')</script>`]);
  assert.ok(payloadsFor('html').some((p) => p.includes('callback.example')), 'extra blind payloads included');
  console.log('PASS generator: extra blind payloads');

  assert.equal(overlongEncode('<script>alert(1)</script>'), '%C0%BCscript%C0%BEalert%C0%A81%C0%A9%C0%BC%2Fscript%C0%BE');
  console.log('PASS generator: overlong UTF-8 encoder');

  const overlongResult = await scanParam(`${base}/overlong`, 'name');
  assert.ok(overlongResult && overlongResult.vulnerable, 'overlong UTF-8 bypass should be detected');
  assert.ok(overlongResult.candidates.some((c) => c.overlong), 'overlong candidate should be present');
  console.log('PASS scanner: overlong UTF-8 bypass detection');

  const { findFileForms, auditUploads } = await import('../src/modules/upload.js');
  const upDiscovered = await discoverParams(`${base}/upload-form`);
  const upForms = findFileForms(upDiscovered.baseline.body, `${base}/upload-form`);
  assert.equal(upForms.length, 1, 'file upload form should be found');
  const audit = await auditUploads(upForms[0]);
  assert.ok(audit.accepted.some((a) => a.filename === 'xkm.svg'), 'SVG upload should be accepted');
  assert.ok(!audit.accepted.some((a) => a.filename === 'xkm.html'), 'HTML upload should be blocked');
  assert.ok(audit.executable.some((e) => e.filename === 'xkm.svg' && e.contentType.includes('svg')), 'SVG served as image/svg+xml should be flagged executable');
  assert.ok(audit.executable.some((e) => e.filename.includes('\0') && e.contentType.includes('html')), 'null-byte filename bypass should be flagged executable');
  const svgEvidence = audit.executable.find((e) => e.filename === 'xkm.svg');
  assert.ok(new TextDecoder().decode(uploaded.get('xkm.svg')).includes(`alert(${svgEvidence.canary})`), 'uploaded script should contain its canary');
  console.log('PASS uploads: audit detects executable SVG and null-byte uploads with canaries');

  const { parseCSP, detectPageCSP, scriptPolicySummary, detectServerError } = await import('../src/modules/csp.js');
  const csp1 = parseCSP("default-src https://x.hacky.uk/static/; img-src https://hacky.uk/; style-src 'unsafe-inline';");
  assert.equal(csp1.inlineScriptsAllowed, false, 'inline scripts should be blocked without unsafe-inline in script directives');
  assert.ok(csp1.externalScriptHosts.includes('https://x.hacky.uk/static/'), 'external script host should be parsed');
  const csp2 = parseCSP("default-src 'self'; script-src 'unsafe-inline' data:");
  assert.equal(csp2.inlineScriptsAllowed, true, 'unsafe-inline should allow inline scripts');
  assert.equal(csp2.dataScriptsAllowed, true, 'data: should be allowed for scripts');
  const metaCsp = detectPageCSP('<html><head><meta http-equiv="Content-Security-Policy" content="default-src https://x/static/"></head><body></body></html>', {});
  assert.equal(metaCsp.length, 1, 'meta CSP should be detected');
  assert.equal(metaCsp[0].source, 'meta');
  assert.ok(scriptPolicySummary(metaCsp).includes('inline BLOCKED'), 'policy summary should report inline blocked');
  assert.ok(detectServerError('freemarker.core.InvalidReferenceException: boom'), 'FreeMarker error should be detected');
  assert.equal(detectServerError('<html><body>hello</body></html>'), null, 'normal page should not trigger error detection');
  console.log('PASS csp: policy parsing, meta detection, server error disclosure');

  const { detectSignedForms, forgeAndScan } = await import('../src/modules/signature.js');
  const sigDiscovered = await discoverParams(`${base}/sig-form`);
  const signedForms = detectSignedForms(sigDiscovered.baseline.body, `${base}/sig-form`);
  assert.equal(signedForms.length, 1, 'signed form should be detected');
  assert.equal(signedForms[0].sigField, 'sig');
  const forged = await forgeAndScan(signedForms[0]);
  const forgedResult = forged.find((r) => r.vulnerable && r.viaSignature);
  assert.ok(forgedResult, 'forged signature should yield reflected XSS');
  assert.ok(forgedResult.canary && forgedResult.payload.includes(forgedResult.canary), 'signed payload should carry its canary');
  console.log('PASS signature: client-side signature forging detects reflected XSS with canary');

  const { c, badge } = await import('../src/modules/output.js');
  process.env.NO_COLOR = '1';
  assert.equal(c.green('x'), 'x', 'colors disabled with NO_COLOR');
  assert.equal(badge('+', 'ok'), '[+]', 'badge plain when colors disabled');
  delete process.env.NO_COLOR;
  console.log('PASS output: color helpers respect NO_COLOR and TTY');

  const fp = await import('../src/modules/fingerprint.js');
  assert.equal(fp.classifyCharReflection('Hello xkm123< world', 'xkm123', '<'), 'raw', 'raw char detected');
  assert.equal(fp.classifyCharReflection('Hello xkm123&lt; world', 'xkm123', '<'), 'html', 'HTML-encoded char detected');
  assert.equal(fp.classifyCharReflection('Hello xkm123%3C world', 'xkm123', '<'), 'url', 'URL-encoded char detected');
  assert.equal(fp.analyzeMarkerReflection('Hello xkmabc', 'xkmabc').reflected, true, 'raw marker reflection');
  assert.equal(fp.analyzeMarkerReflection('Hello xkm&lt;abc', 'xkm<abc').encoding, 'html', 'HTML-encoded marker');
  const prof = { blocked: false, raw: ['a'], stripped: ['<'], encoded: { '>': 'html' }, chars: {} };
  assert.equal(fp.payloadBlockedByProfile('<script>', prof), true, 'payload with stripped char blocked');
  assert.equal(fp.payloadBlockedByProfile('hello', prof), false, 'clean payload allowed');
  assert.equal(fp.filterPayloadsByProfile(['<script>alert(1)</script>', 'plain'], prof).length, 1, 'payload list filtered');
  assert.ok(fp.describeProfile(prof).includes('stripped'), 'profile description mentions stripped');
  console.log('PASS fingerprint: reflection classification and profile filtering');

  const sanitizedFindings = scanDomXss([
    {
      url: 'http://x/sanitized.js',
      code: 'var d = escapeHtml(location.hash); element.innerHTML = d;',
    },
  ]);
  const san = sanitizedFindings.find((f) => f.sink === 'innerHTML');
  assert.ok(san, 'sanitized flow still detected as candidate');
  assert.equal(san.confidence, 'low', 'sanitized flow marked low confidence');
  assert.equal(san.sanitized, true, 'sanitized flag set');

  const unsanitizedFindings = scanDomXss([
    {
      url: 'http://x/raw.js',
      code: 'var d = location.hash; element.innerHTML = d;',
    },
  ]);
  const raw = unsanitizedFindings.find((f) => f.sink === 'innerHTML');
  assert.equal(raw.confidence, 'high', 'unsanitized flow marked high confidence');
  assert.equal(raw.sanitized, false, 'sanitized flag false for raw flow');
  console.log('PASS dom: sanitizer-aware confidence downgrade');

  const locatedFindings = scanDomXss([{
    url: 'http://x/lines.js',
    code: 'var h = location.hash;\ndocument.getElementById("x").innerHTML = h;',
  }]);
  assert.equal(locatedFindings[0].line, 2, 'DOM finding should include source line');
  assert.ok(locatedFindings[0].column > 0, 'DOM finding should include source column');
  console.log('PASS dom: source line and column evidence');

  console.log('\nAll tests passed.');
} finally {
  server.close();
}
