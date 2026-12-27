let defaults = { headers: {}, delay: 0 };

export function configureRequests({ headers = {}, delay = 0 } = {}) {
  defaults = { headers, delay };
}

export async function request(url, { timeout = 10000, headers = {}, method = 'GET', body = null } = {}) {
  if (defaults.delay > 0) {
    await new Promise((resolve) => setTimeout(resolve, defaults.delay));
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method,
      body,
      signal: controller.signal,
      headers: { 'user-agent': 'xss-king/0.1', ...defaults.headers, ...headers },
      redirect: 'follow',
    });
    const text = await res.text();
    return {
      url,
      ok: true,
      status: res.status,
      headers: Object.fromEntries(res.headers),
      body: text,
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
