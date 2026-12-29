import { request } from '../core/requester.js';

const PNG_1X1 = Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFCSQAAAADElEQVR42mP8z8AQDwAFgwJ/lK3Q6QAAAABJRU5ErkJggg=='), (c) => c.charCodeAt(0));

function withScript(bytes) {
  const script = new TextEncoder().encode('<script>alert(1)</script>');
  const out = new Uint8Array(bytes.length + script.length);
  out.set(bytes);
  out.set(script, bytes.length);
  return out;
}

function replaceAlert(bytes, canary) {
  const needle = new TextEncoder().encode('alert(1)');
  const replacement = new TextEncoder().encode(`alert(${canary})`);
  let index = -1;
  outer: for (let i = 0; i <= bytes.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (bytes[i + j] !== needle[j]) continue outer;
    }
    index = i;
    break;
  }
  if (index === -1) return bytes;
  const out = new Uint8Array(bytes.length - needle.length + replacement.length);
  out.set(bytes.subarray(0, index), 0);
  out.set(replacement, index);
  out.set(bytes.subarray(index + needle.length), index + replacement.length);
  return out;
}

const TESTS = [
  { filename: 'xkm.html', content: new TextEncoder().encode('<script>alert(1)</script>'), type: 'text/html' },
  { filename: 'xkm.svg', content: new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'), type: 'image/svg+xml' },
  { filename: 'xkm.js', content: new TextEncoder().encode('alert(1)'), type: 'text/javascript' },
  { filename: 'xkm.txt', content: new TextEncoder().encode('<script>alert(1)</script>'), type: 'text/plain' },
  { filename: 'xkm.png', content: withScript(PNG_1X1), type: 'image/png' },
  { filename: 'xkm.html\0.jpg', content: new TextEncoder().encode('<script>alert(1)</script>'), type: 'text/html' },
];

export function findFileForms(html, baseUrl) {
  const forms = [];
  for (const m of html.matchAll(/<form[^>]*>[\s\S]*?<\/form>/gi)) {
    const block = m[0];
    const tagEnd = block.indexOf('>');
    const tag = block.slice(0, tagEnd + 1);
    if (!/enctype\s*=\s*["']?multipart\/form-data/i.test(tag)) continue;
    const fileInput = block.match(/<input[^>]*type\s*=\s*["']?file["']?[^>]*>/i);
    if (!fileInput) continue;
    const field = fileInput[0].match(/\bname\s*=\s*["']?([^\s"'>]+)/i);
    const actionMatch = tag.match(/\baction\s*=\s*["']([^"']*)["']/i);
    let action = baseUrl;
    if (actionMatch) {
      try {
        action = new URL(actionMatch[1] || baseUrl, baseUrl).toString();
      } catch {}
    }
    forms.push({ action, field: field ? field[1] : 'file', pageUrl: baseUrl });
  }
  return forms;
}

function multipartBody(field, test, boundary) {
  const enc = new TextEncoder();
  const parts = [
    enc.encode(`--${boundary}\r\nContent-Disposition: form-data; name="${field}"; filename="`),
    enc.encode(test.filename),
    enc.encode(`"\r\nContent-Type: ${test.type}\r\n\r\n`),
    test.content,
    enc.encode(`\r\n--${boundary}--\r\n`),
  ];
  const total = parts.reduce((n, p) => n + p.length, 0);
  const body = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    body.set(p, offset);
    offset += p.length;
  }
  return body;
}

export async function auditUploads(form, { onResponse } = {}) {
  const accepted = [];
  const executable = [];
  for (const baseTest of TESTS) {
    const canary = String(Math.floor(100000000 + Math.random() * 900000000));
    const test = { ...baseTest, content: replaceAlert(baseTest.content, canary) };
    const boundary = `----xkm${Math.random().toString(36).slice(2)}`;
    const res = await request(form.action, {
      method: 'POST',
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      body: multipartBody(form.field, test, boundary),
    });
    onResponse?.(res.body || '');
    if (!res.ok) continue;
    const link = (res.body || '').match(/href="(\/upload\/[^"]*)"/i);
    if (!link) continue;
    accepted.push({ filename: test.filename, url: link[1] });
    let served;
    try {
      served = await request(new URL(link[1], form.action).toString());
    } catch {
      continue;
    }
    onResponse?.(served.body || '');
    if (!served.ok) continue;
    const contentType = (served.headers['content-type'] || '').toLowerCase();
    if (contentType.includes('text/html') || contentType.includes('image/svg+xml')) {
      executable.push({
        filename: test.filename,
        url: new URL(link[1], form.action).toString(),
        contentType,
        canary,
        reason: contentType.includes('svg') ? 'SVG served as image/svg+xml executes scripts' : 'HTML served as text/html executes scripts',
      });
    }
  }
  return { tested: TESTS.length, accepted, executable };
}
