import { request, mapLimit } from '../core/requester.js';
import { extractParamsFromHtml, extractScripts, extractParamsFromJs } from '../core/parser.js';

export async function discoverParams(baseUrl) {
  const baseline = await request(baseUrl);
  if (!baseline.ok) {
    throw new Error(`Failed to fetch target: ${baseline.error}`);
  }
  const htmlParams = extractParamsFromHtml(baseline.body);
  const { srcs, inline } = extractScripts(baseline.body);
  const jsParamSets = await mapLimit(srcs, 5, async (src) => {
    const jsUrl = new URL(src, baseUrl).toString();
    const res = await request(jsUrl);
    return res.ok ? extractParamsFromJs(res.body) : [];
  });
  const jsParams = new Set(extractParamsFromJs(inline.join('\n')));
  for (const set of jsParamSets) {
    for (const p of set) jsParams.add(p);
  }
  return {
    url: baseUrl,
    baseline,
    htmlParams,
    jsParams: [...jsParams],
  };
}
