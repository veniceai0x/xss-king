let defaults = { headers: {}, delay: 0 };
const cookieStore = new Map();

export function configureRequests({ headers = {}, delay = 0 } = {}) {
  defaults = { headers, delay };
}

function storeCookies(host, res) {
  const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  for (const c of setCookies) {
    const pair = c.split(';')[0];
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    cookieStore.set(`${host}|${name}`, { name, value: pair.slice(eq + 1).trim(), domain: host });
  }
}

export function importCookies(cookies) {
  for (const c of cookies) {
    const domain = (c.domain || '').replace(/^\./, '');
    if (domain) cookieStore.set(`${domain}|${c.name}`, { name: c.name, value: c.value, domain });
  }
}

function cookieHeader(host) {
  const map = new Map();
  for (const c of cookieStore.values()) {
    if (host === c.domain || host.endsWith(`.${c.domain}`)) map.set(c.name, c.value);
  }
  return map.size > 0 ? [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ') : null;
}

export async function request(url, { timeout = 10000, headers = {}, method = 'GET', body = null } = {}) {
  if (defaults.delay > 0) {
    await new Promise((resolve) => setTimeout(resolve, defaults.delay));
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const start = Date.now();
  const host = new URL(url).host;
  const jarCookie = cookieHeader(host);
  const explicitCookie = defaults.headers.cookie || headers.cookie;
  try {
    const res = await fetch(url, {
      method,
      body,
      signal: controller.signal,
      headers: {
        'user-agent': 'xss-king/0.1',
        ...defaults.headers,
        ...headers,
        ...(!explicitCookie && jarCookie ? { cookie: jarCookie } : {}),
      },
      redirect: 'follow',
    });
    storeCookies(host, res);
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

export function buildRawUrl(base, param, rawValue) {
  const u = new URL(base);
  const hash = u.hash;
  u.hash = '';
  const baseWithoutHash = u.toString().replace(/\?$/, '');
  const separator = u.search ? '&' : '?';
  return `${baseWithoutHash}${separator}${encodeURIComponent(param)}=${rawValue}${hash}`;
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
