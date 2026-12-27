export function extractParamsFromHtml(html) {
  const params = new Set();
  const addAll = (regex, text) => {
    for (const m of text.matchAll(regex)) params.add(m[1]);
  };
  addAll(/<(?:input|select|textarea)[^>]*\bname\s*=\s*["']?([^\s"'>]+)/gi, html);
  addAll(/[?&]([A-Za-z_][\w.-]*)=/g, html);
  for (const m of html.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1], 'http://placeholder');
      u.searchParams.forEach((_, key) => params.add(key));
    } catch {}
  }
  return [...params];
}

export function extractScripts(html) {
  const srcs = [];
  const inline = [];
  for (const m of html.matchAll(/<script[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
    srcs.push(m[1]);
  }
  for (const m of html.matchAll(/<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi)) {
    inline.push(m[1]);
  }
  return { srcs, inline };
}

export function extractParamsFromJs(js) {
  const params = new Set();
  const patterns = [
    /\breq\.query\.([A-Za-z_][\w-]*)/g,
    /\breq\.query\[['"]([A-Za-z_][\w-]*)['"]\]/g,
    /\breq\.body\.([A-Za-z_][\w-]*)/g,
    /\breq\.body\[['"]([A-Za-z_][\w-]*)['"]\]/g,
    /\$_(?:GET|POST|REQUEST)\[['"]([A-Za-z_][\w-]*)['"]\]/g,
    /searchParams\.get\(['"]([A-Za-z_][\w-]*)['"]\)/g,
    /new\s+URLSearchParams\([^)]*\)\.get\(\s*['"]([A-Za-z_][\w-]*)['"]/g,
    /getParameterByName\(['"]([A-Za-z_][\w-]*)['"]\)/g,
    /['"`][^'"`\n]*[?&]([A-Za-z_][\w-]{1,})=/g,
  ];
  for (const re of patterns) {
    for (const m of js.matchAll(re)) params.add(m[1]);
  }
  const searchParamVars = new Set();
  for (const m of js.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*new\s+URLSearchParams/g)) {
    searchParamVars.add(m[1]);
  }
  for (const v of searchParamVars) {
    const re = new RegExp(`\\b${v}\\.get\\(\\s*['"]([A-Za-z_][\\w-]*)['"]`, 'g');
    for (const m of js.matchAll(re)) params.add(m[1]);
  }
  return [...params];
}
