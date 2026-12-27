export async function request(url, { timeout = 10000, headers = {} } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const start = Date.now();
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { 'user-agent': 'xss-king/0.1', ...headers },
      redirect: 'follow',
    });
    const body = await res.text();
    return {
      url,
      ok: true,
      status: res.status,
      headers: Object.fromEntries(res.headers),
      body,
      time: Date.now() - start,
    };
  } catch (err) {
    return { url, ok: false, error: err.message, time: Date.now() - start };
  } finally {
    clearTimeout(timer);
  }
}

export function buildUrl(base, param, value) {
  const u = new URL(base);
  u.searchParams.set(param, value);
  return u.toString();
}

export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}
