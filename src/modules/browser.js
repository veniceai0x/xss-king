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

export function payloadCanary(payload) {
  const matches = [...String(payload || '').matchAll(/alert\(\s*(['"]?)([^'")]+)\1\s*\)/g)];
  if (matches.length === 0) return null;
  const match = matches[matches.length - 1];
  return match[2] || null;
}

async function inspectXss(context, url, { timeout = 15000, interact = false, expected = null } = {}) {
  const page = await context.newPage();
  const dialogs = [];
  let error = null;
  page.on('dialog', async (dialog) => {
    const message = dialog.message();
    const matched = expected === null || message.includes(expected);
    dialogs.push({ type: dialog.type(), message: expected !== null && matched ? message : null, matched });
    await dialog.dismiss();
  });
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
    await page.waitForTimeout(1500);
    if (interact && dialogs.length === 0) {
      const inputs = await page.$$('input, textarea, select, [contenteditable="true"]');
      for (const el of inputs.slice(0, 5)) {
        try { await el.hover({ timeout: 1500 }); } catch {}
        try { await el.focus({ timeout: 1500 }); } catch {}
      }
      await page.waitForTimeout(500);
      const links = await page.$$('a');
      for (const link of links.slice(0, 10)) {
        if (dialogs.length > 0) break;
        try { await link.click({ timeout: 2000 }); } catch {}
        await page.waitForTimeout(400);
      }
      await page.waitForTimeout(800);
    }
  } catch (err) {
    error = err.message;
  }
  const finalUrl = page.url();
  await page.close();
  const fired = dialogs.some((dialog) => dialog.matched);
  return { fired, dialogs, url: finalUrl, ...(error ? { error } : {}) };
}

export async function verifyXss(context, url, options = {}) {
  const result = await inspectXss(context, url, options);
  return result.fired;
}

export async function verifyXssWithEvidence(context, url, {
  timeout = 15000,
  interact = false,
  expected = null,
  controlUrl = null,
  repeats = 2,
} = {}) {
  const required = Math.max(1, Math.min(5, Number(repeats) || 1));
  const attempts = [];
  if (controlUrl) {
    const control = await inspectXss(context, controlUrl, { timeout, expected });
    attempts.push({ kind: 'control', ...control });
    if (control.fired) {
      return { fired: false, verified: 0, required, reason: 'control page executed the canary', attempts };
    }
  }
  let verified = 0;
  for (let attempt = 1; attempt <= required; attempt++) {
    const result = await inspectXss(context, url, { timeout, interact, expected });
    attempts.push({ kind: 'attack', attempt, ...result });
    if (!result.fired) break;
    verified++;
  }
  return {
    fired: verified === required,
    verified,
    required,
    reason: verified === required ? 'canary executed repeatedly' : 'canary did not execute repeatedly',
    attempts,
  };
}

export async function submitFormAndVerify(context, { pageUrl, formAction, fieldName, payload, timeout = 15000, expected = null }) {
  const page = await context.newPage();
  const dialogs = [];
  let fired = false;
  let submitStarted = false;
  let navigated = false;
  let initialUrl = pageUrl;
  page.on('dialog', async (dialog) => {
    const message = dialog.message();
    const matched = expected === null || message.includes(expected);
    dialogs.push({ type: dialog.type(), message: expected !== null && matched ? message : null, matched });
    if (submitStarted && (navigated || page.url() !== initialUrl) && matched) fired = true;
    await dialog.dismiss();
  });
  try {
    await page.goto(pageUrl, { waitUntil: 'domcontentloaded', timeout });
    initialUrl = page.url();
    await page.waitForTimeout(800);
    const forms = await page.$$('form');
    let form = forms[0];
    for (const f of forms) {
      const action = await f.getAttribute('action');
      const resolved = action ? new URL(action, page.url()).toString() : page.url();
      if (resolved === formAction) {
        form = f;
        break;
      }
    }
    if (!form) return { fired: false, reason: 'no form found' };
    const field = await form.$(`[name="${fieldName}"]`);
    if (!field) return { fired: false, reason: `field ${fieldName} not found` };
    await field.fill(payload);
    submitStarted = true;
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 8000 }).then(() => { navigated = true; }).catch(() => {}),
      form.evaluate((f) => {
        const btn = f.querySelector('input[type="submit"], button[type="submit"], button:not([type])');
        if (btn) btn.click();
        else f.submit();
      }),
    ]);
    await page.waitForTimeout(1500);
    return { fired, dialogs, url: page.url(), html: await page.content() };
  } catch (err) {
    return { fired, dialogs, error: err.message };
  } finally {
    await page.close();
  }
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
