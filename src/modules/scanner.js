import { request, buildUrl } from '../core/requester.js';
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

export async function scanParam(baseUrl, param) {
  const marker = `xkm${Math.random().toString(36).slice(2)}`;
  const probe = await request(buildUrl(baseUrl, param, marker));
  if (!probe.ok) return null;
  const markerIndex = probe.body.indexOf(marker);
  if (markerIndex === -1) return null;
  const context = detectContext(probe.body, markerIndex);
  for (const payload of payloadsFor(context)) {
    const res = await request(buildUrl(baseUrl, param, payload));
    if (!res.ok) continue;
    if (isRawReflection(res.body, payload)) {
      return {
        param,
        context,
        payload,
        url: buildUrl(baseUrl, param, payload),
        vulnerable: true,
      };
    }
  }
  return { param, context, vulnerable: false };
}

export async function scanParams(baseUrl, params, { limit = 5 } = {}) {
  const findings = [];
  let next = 0;
  async function worker() {
    while (next < params.length) {
      const param = params[next++];
      const result = await scanParam(baseUrl, param);
      if (result) findings.push(result);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, params.length) }, worker));
  return findings;
}
