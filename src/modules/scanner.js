import { request, buildUrl, mapLimit } from '../core/requester.js';
import { detectContext } from '../core/context.js';
import { payloadsFor } from '../core/generator.js';

function isRawReflection(body, payload) {
  let index = body.indexOf(payload);
  while (index !== -1) {
    let backslashes = 0;
    for (let i = index - 1; i >= 0 && body[i] === '\\'; i--) backslashes++;
    if (backslashes % 2 === 0) return true;
    index = body.indexOf(payload, index + 1);
  }
  return false;
}

async function probeAndVerify(send, evidenceUrl, onResponse, payloadFn = payloadsFor) {
  const marker = `xkm${Math.random().toString(36).slice(2)}`;
  const probe = await send(marker);
  if (!probe.ok) return null;
  onResponse?.(probe.body);
  const indices = [];
  let idx = probe.body.indexOf(marker);
  while (idx !== -1 && indices.length < 5) {
    indices.push(idx);
    idx = probe.body.indexOf(marker, idx + 1);
  }
  if (indices.length === 0) return null;
  const contexts = [...new Set(indices.map((i) => detectContext(probe.body, i)))];
  for (const context of contexts) {
    for (const payload of payloadFn(context)) {
      const res = await send(payload);
      if (!res.ok) continue;
      onResponse?.(res.body);
      if (isRawReflection(res.body, payload)) {
        return { context, payload, vulnerable: true, url: evidenceUrl(payload) };
      }
    }
  }
  return { context: contexts[0], vulnerable: false, url: evidenceUrl(marker) };
}

export async function scanParam(baseUrl, param, { onResponse } = {}) {
  const result = await probeAndVerify(
    (value) => request(buildUrl(baseUrl, param, value)),
    (value) => buildUrl(baseUrl, param, value),
    onResponse
  );
  if (!result) return null;
  return { param, ...result };
}

export async function scanPostParam(form, field, { onResponse } = {}) {
  const uniq = `xkm${Math.random().toString(36).slice(2)}`;
  const uniquePayloads = (list) => list.map((p) => p.replace(/alert\(1\)/g, `alert('${uniq}')`));
  const send = (value) => {
    const data = new URLSearchParams();
    for (const f of form.fields) {
      let fallback = 'test';
      if (form.types?.[f] === 'email') fallback = 'test@example.com';
      const pattern = form.patterns?.[f] || '';
      if (pattern.includes('http')) fallback = 'https://example.com';
      else if (pattern.includes('@')) fallback = 'test@example.com';
      data.set(f, f === field ? value : (form.values?.[f] ?? fallback));
    }
    return request(form.action, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: data.toString(),
    });
  };
  const result = await probeAndVerify(send, () => `${form.action} (POST field: ${field})`, onResponse, (ctx) => uniquePayloads(payloadsFor(ctx)));

  for (const payload of uniquePayloads(payloadsFor('html').slice(0, 2))) {
    const submit = await send(payload);
    if (!submit.ok) continue;
    onResponse?.(submit.body);
    const viewUrl = form.pageUrl || form.action;
    const view = await request(viewUrl);
    if (!view.ok) continue;
    onResponse?.(view.body);
    if (isRawReflection(view.body, payload)) {
      const idx = view.body.indexOf(payload);
      return {
        param: field,
        form: form.action,
        method: 'POST',
        stored: true,
        vulnerable: true,
        context: detectContext(view.body, idx),
        payload,
        url: viewUrl,
      };
    }
  }

  if (!result) return null;
  return { param: field, form: form.action, method: 'POST', ...result };
}

export async function scanParams(baseUrl, params, { limit = 5, onResponse } = {}) {
  const findings = [];
  let next = 0;
  async function worker() {
    while (next < params.length) {
      const param = params[next++];
      const result = await scanParam(baseUrl, param, { onResponse });
      if (result) findings.push(result);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, params.length) }, worker));
  return findings;
}

export async function scanPostForms(forms, { limit = 5, maxFieldsPerForm = 10, onResponse } = {}) {
  const postForms = forms.filter((f) => f.method === 'POST');
  const jobs = [];
  for (const form of postForms) {
    for (const field of form.fields.slice(0, maxFieldsPerForm)) {
      jobs.push({ form, field });
    }
  }
  return mapLimit(jobs, limit, async ({ form, field }) => scanPostParam(form, field, { onResponse }));
}
