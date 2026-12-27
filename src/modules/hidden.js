import { request, buildUrl, mapLimit } from '../core/requester.js';
import { normalize, similarity } from '../utils/diff.js';

export async function findHiddenParams(baseUrl, baselineBody, candidates, { limit = 10, threshold = 0.98 } = {}) {
  const baseline = normalize(baselineBody);
  const results = await mapLimit(candidates, limit, async (param) => {
    const marker = `xkm${Math.random().toString(36).slice(2)}`;
    const res = await request(buildUrl(baseUrl, param, marker));
    if (!res.ok) return null;
    const sim = similarity(baseline, normalize(res.body));
    if (sim < threshold && res.body.includes(marker)) {
      return { param, similarity: Number(sim.toFixed(4)), reflected: true };
    }
    if (sim < threshold) {
      return { param, similarity: Number(sim.toFixed(4)), reflected: false };
    }
    return null;
  });
  return results.filter(Boolean);
}
