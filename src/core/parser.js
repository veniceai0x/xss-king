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

export function extractForms(html, baseUrl) {
  const forms = [];
  for (const m of html.matchAll(/<form[^>]*>[\s\S]*?<\/form>/gi)) {
    const block = m[0];
    const tagEnd = block.indexOf('>');
    const tag = block.slice(0, tagEnd + 1);
    const actionMatch = tag.match(/\baction\s*=\s*["']([^"']*)["']/i);
    const methodMatch = tag.match(/\bmethod\s*=\s*["']?(\w+)/i);
    let action = baseUrl;
    if (actionMatch) {
      try {
        action = new URL(actionMatch[1] || baseUrl, baseUrl).toString();
      } catch {}
    }
    const method = (methodMatch ? methodMatch[1] : 'GET').toUpperCase();
    const fields = [
      ...new Set(
        [...block.matchAll(/<(?:input|select|textarea)[^>]*\bname\s*=\s*["']?([^\s"'>]+)/gi)].map((x) => x[1])
      ),
    ];
    const values = {};
    const types = {};
    const patterns = {};
    for (const m of block.matchAll(/<(?:input|select)\b[^>]*>/gi)) {
      const nameM = m[0].match(/\bname\s*=\s*["']?([^\s"'>]+)/i);
      const valM = m[0].match(/\bvalue\s*=\s*["']?([^"'\s>]*)/i);
      const typeM = m[0].match(/\btype\s*=\s*["']?([^\s"'>]+)/i);
      const patM = m[0].match(/\bpattern\s*=\s*["']([^"']*)["']/i);
      if (nameM && valM) values[nameM[1]] = valM[1];
      if (nameM && typeM) types[nameM[1]] = typeM[1].toLowerCase();
      if (nameM && patM) patterns[nameM[1]] = patM[1];
    }
    for (const m of block.matchAll(/<textarea\b[^>]*\bname\s*=\s*["']?([^\s"'>]+)[^>]*>([\s\S]*?)<\/textarea>/gi)) {
      values[m[1]] = m[2];
    }
    if (fields.length > 0) forms.push({ action, method, fields, values, types, patterns });
  }
  return forms;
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
