import { request, mapLimit } from '../core/requester.js';
import { extractParamsFromHtml, extractScripts, extractParamsFromJs, extractParamsFromJsBySource, extractApiCalls, extractForms } from '../core/parser.js';

export function getScanParams(discovered, pageUrl, forms) {
  const params = new Set(Array.isArray(discovered.getParams)
    ? discovered.getParams
    : [...discovered.htmlParams, ...discovered.jsParams]);
  for (const param of new URL(pageUrl).searchParams.keys()) params.add(param);
  for (const form of forms.filter((item) => item.method === 'GET')) {
    for (const field of form.fields) params.add(field);
  }
  for (const api of discovered.apis || []) {
    if (api.method === 'GET') for (const field of api.fields || []) params.add(field);
  }
  return [...params];
}

export async function discoverParams(baseUrl, preFetched = null) {
  const baseline = preFetched || await request(baseUrl);
  if (!baseline.ok || baseline.status >= 400) {
    throw new Error(`Failed to fetch target: ${baseline.error || `HTTP ${baseline.status}`}`);
  }
  const forms = extractForms(baseline.body, baseUrl);
  const htmlForGet = baseline.body.replace(/<form\b[^>]*>[\s\S]*?<\/form>/gi, (block) => {
    const [form] = extractForms(block, baseUrl);
    return form && form.method !== 'GET' ? '' : block;
  });
  const htmlParams = new Set(extractParamsFromHtml(baseline.body));
  for (const param of new URL(baseUrl).searchParams.keys()) htmlParams.add(param);
  const getHtmlParams = extractParamsFromHtml(htmlForGet);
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
  const jsSources = scripts.map((script) => extractParamsFromJsBySource(script.code));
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
  const getParams = new Set([
    ...getHtmlParams,
    ...jsSources.flatMap((source) => source.query),
    ...forms.filter((form) => form.method === 'GET').flatMap((form) => form.fields),
    ...new URL(baseUrl).searchParams.keys(),
  ]);
  const bodyParams = new Set([
    ...forms.filter((form) => form.method !== 'GET').flatMap((form) => form.fields),
    ...jsSources.flatMap((source) => source.body),
  ]);
  for (const api of apis.values()) {
    const target = api.method === 'GET' ? getParams : bodyParams;
    for (const field of api.fields || []) target.add(field);
  }
  return {
    url: baseUrl,
    baseline,
    htmlParams: [...htmlParams],
    jsParams: [...jsParams],
    scripts,
    apis: [...apis.values()],
    forms,
    getParams: [...getParams],
    bodyParams: [...bodyParams],
  };
}
