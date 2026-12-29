import { request, mapLimit } from '../core/requester.js';
import { extractParamsFromHtml, extractScripts, extractParamsFromJs, extractApiCalls } from '../core/parser.js';

export function getScanParams(discovered, pageUrl, forms) {
  const nonGetFields = new Set(forms.filter((form) => form.method !== 'GET').flatMap((form) => form.fields));
  const getFormFields = new Set(forms.filter((form) => form.method === 'GET').flatMap((form) => form.fields));
  const apiBodyFields = new Set((discovered.apis || []).filter((api) => api.method !== 'GET').flatMap((api) => api.fields || []));
  const getApiFields = new Set((discovered.apis || []).filter((api) => api.method === 'GET').flatMap((api) => api.fields || []));
  const excluded = new Set([...nonGetFields, ...apiBodyFields]);
  const included = new Set([...getFormFields, ...getApiFields, ...new URL(pageUrl).searchParams.keys()]);
  const params = new Set(included);
  for (const param of [...discovered.htmlParams, ...discovered.jsParams]) {
    if (!excluded.has(param) || included.has(param)) params.add(param);
  }
  return [...params];
}

export async function discoverParams(baseUrl, preFetched = null) {
  const baseline = preFetched || await request(baseUrl);
  if (!baseline.ok || baseline.status >= 400) {
    throw new Error(`Failed to fetch target: ${baseline.error || `HTTP ${baseline.status}`}`);
  }
  const htmlParams = extractParamsFromHtml(baseline.body);
  const { srcs, inline } = extractScripts(baseline.body);
  const scripts = inline.map((code, i) => ({ url: `${baseUrl}#inline-${i}`, code }));
  const external = await mapLimit(srcs, 5, async (src) => {
    const jsUrl = new URL(src, baseUrl).toString();
    const res = await request(jsUrl);
    return res.ok ? { url: jsUrl, code: res.body } : null;
  });
  for (const s of external) {
    if (s) scripts.push(s);
  }
  const jsParams = new Set();
  const apis = new Map();
  for (const s of scripts) {
    for (const p of extractParamsFromJs(s.code)) jsParams.add(p);
    for (const api of extractApiCalls(s.code, baseUrl)) {
      const key = `${api.method} ${api.url} ${api.contentType || api.enctype || ''} ${api.bodyFormat || ''}`;
      const existing = apis.get(key);
      if (existing) {
        existing.fields = [...new Set([...existing.fields, ...api.fields])];
        existing.values = { ...existing.values, ...api.values };
      } else {
        apis.set(key, api);
      }
    }
  }
  return {
    url: baseUrl,
    baseline,
    htmlParams,
    jsParams: [...jsParams],
    scripts,
    apis: [...apis.values()],
  };
}
