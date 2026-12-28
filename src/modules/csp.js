const SCRIPT_DIRECTIVES = ['script-src', 'script-src-elem', 'script-src-attr', 'default-src'];

export function parseCSP(value) {
  const directives = {};
  if (!value) return { directives, inlineScriptsAllowed: true, dataScriptsAllowed: true, externalScriptHosts: [] };
  for (const part of value.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    directives[tokens[0].toLowerCase()] = tokens.slice(1);
  }
  const scriptDirectives = SCRIPT_DIRECTIVES.map((d) => directives[d]).filter(Boolean);
  const inlineScriptsAllowed = scriptDirectives.some((list) => list.includes("'unsafe-inline'"));
  const dataScriptsAllowed = scriptDirectives.some((list) => list.some((s) => s.startsWith('data:') || s === '*'));
  const externalScriptHosts = [...new Set(scriptDirectives.flat().filter((s) => !s.startsWith("'") && s !== '*'))];
  return { directives, inlineScriptsAllowed, dataScriptsAllowed, externalScriptHosts };
}

export function detectPageCSP(html, headers = {}) {
  const sources = [];
  const headerCSP = headers['content-security-policy'];
  if (headerCSP) sources.push({ source: 'header', value: headerCSP });
  for (const m of html.matchAll(/<meta[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*content\s*=\s*["']([^"']*)["'][^>]*>/gi)) {
    sources.push({ source: 'meta', value: m[1] });
  }
  for (const m of html.matchAll(/<meta[^>]*content\s*=\s*["']([^"']*)["'][^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi)) {
    sources.push({ source: 'meta', value: m[1] });
  }
  return sources.map((s) => ({ ...s, ...parseCSP(s.value) }));
}

export function scriptPolicySummary(cspList) {
  if (cspList.length === 0) return 'no CSP detected';
  return cspList
    .map((c) => {
      const script = c.directives['script-src'] || c.directives['default-src'] || [];
      const inline = c.inlineScriptsAllowed ? 'inline allowed' : 'inline BLOCKED';
      const hosts = c.externalScriptHosts.length > 0 ? `hosts: ${c.externalScriptHosts.join(', ')}` : 'no external hosts';
      return `${c.source}: script [${script.join(' ') || 'any'}] (${inline}; ${hosts})`;
    })
    .join(' | ');
}

export function detectServerError(body) {
  if (!body) return null;
  const m = body.match(/(freemarker\.core\.[A-Za-z]+|InvalidReferenceException|TemplateException|StackOverflowError|NullPointerException)/);
  if (!m) return null;
  return { type: m[1], hint: /freemarker/i.test(m[1]) ? 'FreeMarker SSTI surface - user input may reach template evaluation' : 'server error disclosed' };
}
