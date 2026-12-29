import { request, buildUrl, mapLimit } from '../core/requester.js';

function usableResponse(response, baseline) {
  if (!response?.ok || response.status >= 400) return false;
  const baselineType = baseline.headers?.['content-type'] || '';
  const responseType = response.headers?.['content-type'] || '';
  if (baselineType && responseType) {
    const baselineKind = baselineType.split(';')[0].split('/')[0];
    const responseKind = responseType.split(';')[0].split('/')[0];
    if (baselineKind !== responseKind) return false;
  }
  return true;
}

export async function findHiddenParams(baseUrl, baselineBody, candidates, { limit = 10 } = {}) {
  const baselineResponse = typeof baselineBody === 'string' ? await request(baseUrl) : baselineBody;
  const baselineText = typeof baselineBody === 'string' ? baselineBody : baselineBody?.body;
  if (!baselineResponse?.ok || baselineResponse.status >= 400 || typeof baselineText !== 'string') return [];
  const controlParam = `xkm_control_${Math.random().toString(36).slice(2)}`;
  const controlMarker = `xkm${Math.random().toString(36).slice(2)}`;
  const control = await request(buildUrl(baseUrl, controlParam, controlMarker));
  if (!usableResponse(control, baselineResponse) || control.body.includes(controlMarker)) return [];

  const results = await mapLimit(candidates, limit, async (param) => {
    const marker = `xkm${Math.random().toString(36).slice(2)}`;
    const response = await request(buildUrl(baseUrl, param, marker));
    if (!usableResponse(response, baselineResponse) || !response.body.includes(marker)) return null;

    const secondMarker = `xkm${Math.random().toString(36).slice(2)}`;
    const second = await request(buildUrl(baseUrl, param, secondMarker));
    if (!usableResponse(second, baselineResponse) || !second.body.includes(secondMarker)) return null;

    return { param, reflected: true, evidence: 'repeatable-marker' };
  });
  return results.filter(Boolean);
}
