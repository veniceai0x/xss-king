import { request, mapLimit } from '../core/requester.js';
import { extractParamsFromHtml, extractScripts, extractParamsFromJs } from '../core/parser.js';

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
  for (const s of scripts) {
    for (const p of extractParamsFromJs(s.code)) jsParams.add(p);
  }
  return {
    url: baseUrl,
    baseline,
    htmlParams,
    jsParams: [...jsParams],
    scripts,
  };
}
