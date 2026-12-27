import { request, buildUrl } from '../core/requester.js';
import { detectContext } from '../core/context.js';
import { payloadsFor } from '../core/generator.js';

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
    if (res.body.includes(payload)) {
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
