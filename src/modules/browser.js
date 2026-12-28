import { extractTargets } from './crawler.js';

let playwrightPromise = null;

async function getPlaywright() {
  if (!playwrightPromise) {
    playwrightPromise = import('playwright').catch(() => {
      throw new Error('Browser mode requires Playwright: npm install playwright && npx playwright install chromium');
    });
  }
  return playwrightPromise;
}

export async function launchBrowser({ headers = {} } = {}) {
  const { chromium } = await getPlaywright();
  const proxyEnv = process.env.HTTPS_PROXY || process.env.HTTP_PROXY;
  let proxy = null;
  let localProxy = null;
  if (proxyEnv) {
    const u = new URL(proxyEnv);
    if (u.username || u.password) {
      const { startLocalProxy } = await import('./local-proxy.js');
      localProxy = await startLocalProxy(proxyEnv);
      proxy = { server: `http://127.0.0.1:${localProxy.port}` };
    } else {
      proxy = { server: `${u.protocol}//${u.host}` };
    }
  }
  const ignoreCertErrors = process.env.XSS_KING_BROWSER_IGNORE_CERT === '1';
  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox'],
    ...(proxy ? { proxy } : {}),
  });
  const context = await browser.newContext({
    extraHTTPHeaders: headers,
    ignoreHTTPSErrors: ignoreCertErrors,
  });
  return {
    browser,
    context,
    close: async () => {
      await context.close();
      await browser.close();
      if (localProxy) localProxy.close();
    },
  };
}

export async function renderPage(context, url, { timeout = 15000 } = {}) {
  const page = await context.newPage();
  try {
    const response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
    if (response && response.status() >= 400) return null;
    await page.waitForTimeout(500);
    return { html: await page.content(), url: page.url() };
  } catch {
    return null;
  } finally {
    await page.close();
  }
}

export async function verifyXss(context, url, { timeout = 15000, interact = false } = {}) {
  const page = await context.newPage();
  let fired = false;
  page.on('dialog', async (dialog) => {
    fired = true;
    await dialog.dismiss();
  });
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
    await page.waitForTimeout(1500);
    if (interact && !fired) {
      const inputs = await page.$$('input, textarea, select, [contenteditable="true"]');
      for (const el of inputs.slice(0, 5)) {
        try { await el.hover({ timeout: 1500 }); } catch {}
        try { await el.focus({ timeout: 1500 }); } catch {}
      }
      await page.waitForTimeout(500);
      const links = await page.$$('a');
      for (const link of links.slice(0, 10)) {
        if (fired) break;
        try { await link.click({ timeout: 2000 }); } catch {}
        await page.waitForTimeout(400);
      }
      await page.waitForTimeout(800);
    }
  } catch {}
  await page.close();
  return fired;
}

export async function crawlRendered(context, seedUrl, { maxPages = 5 } = {}) {
  seedUrl = new URL(seedUrl).toString();
  const origin = new URL(seedUrl).origin;
  const seen = new Set([seedUrl]);
  const queue = [seedUrl];
  const pages = [];
  while (queue.length > 0 && pages.length < maxPages) {
    const url = queue.shift();
    const rendered = await renderPage(context, url);
    if (!rendered) continue;
    pages.push({ url, ok: true, status: 200, headers: { 'content-type': 'text/html' }, body: rendered.html });
    for (const link of extractTargets(rendered.html, url)) {
      const u = new URL(link);
      if (u.origin !== origin || seen.has(link)) continue;
      seen.add(link);
      if (pages.length + queue.length < maxPages) queue.push(link);
    }
  }
  return pages;
}
