import { request, mapLimit } from '../core/requester.js';

export function extractTargets(html, baseUrl) {
  const targets = new Set();
  const add = (raw) => {
    try {
      const u = new URL(raw, baseUrl);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
      u.hash = '';
      targets.add(u.toString());
    } catch {}
  };
  for (const m of html.matchAll(/<a[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) add(m[1]);
  for (const m of html.matchAll(/<iframe[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) add(m[1]);
  return [...targets];
}

export async function crawl(seedUrl, { maxPages = 5, limit = 5 } = {}) {
  seedUrl = new URL(seedUrl).toString();
  const origin = new URL(seedUrl).origin;
  const seen = new Set([seedUrl]);
  const queue = [seedUrl];
  const pages = [];
  while (queue.length > 0 && pages.length < maxPages) {
    const batch = queue.splice(0, Math.min(limit, maxPages - pages.length));
    const results = await mapLimit(batch, limit, async (url) => {
      const res = await request(url);
      if (!res.ok || res.status >= 400) return null;
      const contentType = res.headers['content-type'] || '';
      if (!contentType.includes('text/html')) return null;
      return { url, ok: true, status: res.status, headers: res.headers, body: res.body };
    });
    for (const page of results) {
      if (!page) continue;
      pages.push(page);
      for (const link of extractTargets(page.body, page.url)) {
        const u = new URL(link);
        if (u.origin !== origin || seen.has(link)) continue;
        seen.add(link);
        if (pages.length + queue.length < maxPages) queue.push(link);
      }
    }
  }
  return pages;
}
