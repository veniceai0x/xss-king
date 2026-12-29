import { createHash } from 'node:crypto';
import { extractForms, extractScripts } from '../core/parser.js';
import { detectContext } from '../core/context.js';
import { request } from '../core/requester.js';
import { withCanary } from '../core/generator.js';

const SIG_NAME = /sig|sign|hash|token|digest/i;
const HASH_ALGOS = [
  { pattern: /sha256|hex_sha256/i, algo: 'sha256' },
  { pattern: /sha1|hex_sha1/i, algo: 'sha1' },
  { pattern: /md5|hex_md5/i, algo: 'md5' },
];

const fullEncode = (v) => encodeURIComponent(v).replace(/\(/g, '%28').replace(/\)/g, '%29');

const CONSTRUCTIONS = [
  (field, value) => `${field}=${fullEncode(value)}`,
  (field, value) => `${field}=${encodeURIComponent(value)}`,
  (field, value) => `${field}=${value}`,
  (field, value) => value,
  (field, value) => `${field}:${value}`,
];

const PROBE_PAYLOADS = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>'];

export function detectSignedForms(html, baseUrl) {
  const inline = extractScripts(html).inline.join('\n');
  const algos = HASH_ALGOS.filter((h) => h.pattern.test(inline)).map((h) => h.algo);
  if (algos.length === 0) return [];
  return extractForms(html, baseUrl)
    .map((f) => ({ ...f, pageUrl: baseUrl }))
    .filter((f) => f.fields.some((field) => f.types[field] === 'hidden' && SIG_NAME.test(field)))
    .map((f) => ({
      ...f,
      sigField: f.fields.find((field) => f.types[field] === 'hidden' && SIG_NAME.test(field)),
      textFields: f.fields.filter((field) => f.types[field] !== 'hidden' && f.types[field] !== 'file'),
      algos,
    }))
    .filter((f) => f.textFields.length > 0);
}

function isRawReflection(body, payload) {
  return body.includes(payload);
}

export async function forgeAndScan(form, { onResponse } = {}) {
  const findings = [];
  for (const field of form.textFields) {
    for (const template of PROBE_PAYLOADS) {
      const canary = String(Math.floor(100000000 + Math.random() * 900000000));
      const payload = withCanary(template, canary);
      for (const algo of form.algos) {
        for (const build of CONSTRUCTIONS) {
          const sig = createHash(algo).update(build(field, payload)).digest('hex');
          const params = new URLSearchParams();
          for (const f of form.fields) {
            if (f === field) params.set(f, payload);
            else if (f === form.sigField) params.set(f, sig);
            else params.set(f, form.values[f] || 'test');
          }
          let res;
          if (form.method === 'POST') {
            res = await request(form.action, {
              method: 'POST',
              headers: { 'content-type': 'application/x-www-form-urlencoded' },
              body: params.toString(),
            });
          } else {
            const u = new URL(form.action);
            u.search = params.toString();
            res = await request(u.toString());
          }
          onResponse?.(res.body || '');
          if (!res.ok || !isRawReflection(res.body || '', payload)) continue;
          const idx = res.body.indexOf(payload);
          findings.push({
            param: field,
            form: form.action,
            method: form.method,
            vulnerable: true,
            context: detectContext(res.body, idx),
            payload,
            canary,
            url: form.method === 'POST' ? form.action : res.url,
            viaSignature: true,
            candidates: form.method === 'POST' ? [] : [{ url: res.url, payload, canary, context: detectContext(res.body, idx) }],
          });
          return findings;
        }
      }
    }
  }
  return findings;
}
