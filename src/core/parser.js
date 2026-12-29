function attribute(tag, name) {
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const match = tag.match(re);
  return match ? (match[1] ?? match[2] ?? match[3] ?? '') : null;
}

function hasAttribute(tag, name) {
  return new RegExp(`(?:^|\\s)${name}(?:\\s|=|>|/)`, 'i').test(tag);
}

export function extractParamsFromHtml(html) {
  const params = new Set();
  const addAll = (regex, text) => {
    for (const m of text.matchAll(regex)) params.add(m[1]);
  };
  addAll(/<(?:input|select|textarea)[^>]*\bname\s*=\s*["']?([^\s"'>]+)/gi, html);
  for (const form of extractForms(html, 'http://placeholder')) {
    for (const field of form.fields) params.add(field);
  }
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
  for (const m of html.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/gi)) {
    const block = m[0];
    const tagEnd = block.indexOf('>');
    const tag = block.slice(0, tagEnd + 1);
    const actionValue = attribute(tag, 'action');
    let action = baseUrl;
    if (actionValue !== null) {
      try {
        action = new URL(actionValue || baseUrl, baseUrl).toString();
      } catch {}
    }
    const method = (attribute(tag, 'method') || 'GET').toUpperCase();
    const enctype = (attribute(tag, 'enctype') || 'application/x-www-form-urlencoded').toLowerCase();
    const fields = [];
    const values = {};
    const types = {};
    const patterns = {};
    const required = {};
    const checked = {};
    const disabled = {};
    const min = {};
    const max = {};
    const placeholder = {};
    const addField = (name, type) => {
      if (!name) return;
      if (!fields.includes(name)) fields.push(name);
      if (!types[name]) types[name] = type;
    };

    for (const input of block.matchAll(/<input\b[^>]*>/gi)) {
      const name = attribute(input[0], 'name');
      if (!name) continue;
      const type = (attribute(input[0], 'type') || 'text').toLowerCase();
      addField(name, type);
      const value = attribute(input[0], 'value');
      const pattern = attribute(input[0], 'pattern');
      const minValue = attribute(input[0], 'min');
      const maxValue = attribute(input[0], 'max');
      const placeholderValue = attribute(input[0], 'placeholder');
      if (value !== null) values[name] = value;
      if (pattern !== null) patterns[name] = pattern;
      if (minValue !== null) min[name] = minValue;
      if (maxValue !== null) max[name] = maxValue;
      if (placeholderValue !== null) placeholder[name] = placeholderValue;
      required[name] = hasAttribute(input[0], 'required');
      checked[name] = hasAttribute(input[0], 'checked');
      disabled[name] = hasAttribute(input[0], 'disabled');
    }

    for (const textarea of block.matchAll(/<textarea\b([^>]*)>([\s\S]*?)<\/textarea>/gi)) {
      const name = attribute(textarea[1], 'name');
      if (!name) continue;
      addField(name, 'textarea');
      values[name] = textarea[2];
      required[name] = hasAttribute(textarea[1], 'required');
      disabled[name] = hasAttribute(textarea[1], 'disabled');
    }

    for (const select of block.matchAll(/<select\b([^>]*)>([\s\S]*?)<\/select>/gi)) {
      const name = attribute(select[1], 'name');
      if (!name) continue;
      addField(name, 'select');
      required[name] = hasAttribute(select[1], 'required');
      disabled[name] = hasAttribute(select[1], 'disabled');
      const options = [...select[2].matchAll(/<option\b([^>]*)>([\s\S]*?)<\/option>/gi)];
      const selected = options.find((option) => hasAttribute(option[1], 'selected')) || options[0];
      if (selected) {
        const value = attribute(selected[1], 'value');
        values[name] = value !== null ? value : selected[2].trim();
      }
    }

    if (fields.length > 0) {
      forms.push({ action, method, enctype, fields, values, types, patterns, required, checked, disabled, min, max, placeholder });
    }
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

export function extractParamsFromJsBySource(js) {
  const query = new Set();
  const body = new Set();
  const collect = (regex, target) => {
    for (const match of js.matchAll(regex)) target.add(match[1]);
  };
  collect(/\breq\.query\.([A-Za-z_][\w-]*)/g, query);
  collect(/\breq\.query\[['"]([A-Za-z_][\w-]*)['"]\]/g, query);
  collect(/\$_(?:GET|REQUEST)\[['"]([A-Za-z_][\w-]*)['"]\]/g, query);
  collect(/\$_(?:POST|REQUEST)\[['"]([A-Za-z_][\w-]*)['"]\]/g, body);
  collect(/\breq\.body\.([A-Za-z_][\w-]*)/g, body);
  collect(/\breq\.body\[['"]([A-Za-z_][\w-]*)['"]\]/g, body);
  collect(/searchParams\.get\(['"]([A-Za-z_][\w-]*)['"]\)/g, query);
  collect(/new\s+URLSearchParams\([^)]*\)\.get\(\s*['"]([A-Za-z_][\w-]*)['"]/g, query);
  collect(/getParameterByName\(['"]([A-Za-z_][\w-]*)['"]\)/g, query);
  collect(/['"`][^'"`\n]*[?&]([A-Za-z_][\w-]{1,})=/g, query);
  const searchParamVars = new Set();
  for (const match of js.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*new\s+URLSearchParams/g)) {
    searchParamVars.add(match[1]);
  }
  for (const variable of searchParamVars) {
    const regex = new RegExp(`\\b${variable}\\.get\\(\\s*['"]([A-Za-z_][\\w-]*)['"]`, 'g');
    collect(regex, query);
  }
  return { query: [...query], body: [...body] };
}

function callSnippet(js, start) {
  let depth = 0;
  let quote = null;
  let escaped = false;
  for (let i = start; i < js.length; i++) {
    const char = js[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      continue;
    }
    if (char === '(') depth++;
    if (char === ')') {
      depth--;
      if (depth === 0) return js.slice(start, i + 1);
    }
  }
  return js.slice(start, start + 1200);
}

function apiRequestFormat(snippet, method) {
  const explicitType = snippet.match(/content-type['"]?\s*:\s*['"]([^'"]+)['"]/i)?.[1]
    || snippet.match(/contentType\s*:\s*['"]([^'"]+)['"]/i)?.[1];
  let bodyFormat = 'unknown';
  if (/JSON\.stringify\s*\(/.test(snippet)) bodyFormat = 'application/json';
  else if (/new\s+FormData\s*\(/.test(snippet)) bodyFormat = 'multipart/form-data';
  else if (/new\s+URLSearchParams\s*\(/.test(snippet) || /\$\.ajax\s*\(/.test(snippet)) bodyFormat = 'application/x-www-form-urlencoded';
  else if (/\baxios\.(?:post|put|patch|delete)\s*\(/i.test(snippet)) bodyFormat = 'application/json';
  const normalizedExplicitType = explicitType?.split(';')[0].toLowerCase() || null;
  const inferredType = normalizedExplicitType || (bodyFormat === 'multipart/form-data'
    ? 'multipart/form-data'
    : bodyFormat === 'application/x-www-form-urlencoded'
      ? 'application/x-www-form-urlencoded'
      : bodyFormat === 'application/json' && /\baxios\./i.test(snippet)
        ? 'application/json'
        : 'text/plain');
  return {
    enctype: method === 'GET' && bodyFormat === 'unknown' ? null : inferredType,
    contentType: explicitType || inferredType,
    bodyFormat,
  };
}

export function extractApiCalls(js, baseUrl) {
  const calls = new Map();
  const origin = new URL(baseUrl).origin;
  const ignoredKeys = new Set(['method', 'headers', 'credentials', 'mode', 'cache', 'body', 'data', 'url', 'type']);
  const add = (rawUrl, method, snippet) => {
    if (!rawUrl || rawUrl.includes('${')) return;
    let url;
    try {
      url = new URL(rawUrl, baseUrl);
    } catch {
      return;
    }
    if (url.origin !== origin || !['http:', 'https:'].includes(url.protocol)) return;
    url.hash = '';
    method = method.toUpperCase();
    const format = apiRequestFormat(snippet, method);
    const key = `${method} ${url.toString()} ${format.contentType || ''} ${format.bodyFormat}`;
    const existing = calls.get(key) || {
      url: url.toString(),
      method,
      fields: new Set(),
      values: {},
      enctype: format.enctype,
      contentType: format.contentType,
      bodyFormat: format.bodyFormat,
    };
    for (const field of url.searchParams.keys()) existing.fields.add(field);
    const objectPatterns = [
      /JSON\.stringify\(\s*\{([\s\S]*?)\}\s*\)/g,
      /(?:data|body)\s*:\s*\{([\s\S]*?)\}/g,
      /\(\s*['"][^'"]+['"]\s*,\s*\{([\s\S]*?)\}/g,
      /(?:URLSearchParams|FormData)\s*\(\s*\{([\s\S]*?)\}\s*\)/g,
    ];
    for (const pattern of objectPatterns) {
      for (const object of snippet.matchAll(pattern)) {
        const body = object[1];
        for (const entry of body.matchAll(/([A-Za-z_$][\w$]*)\s*:\s*(['"])(.*?)\2/g)) {
          if (!ignoredKeys.has(entry[1])) {
            existing.fields.add(entry[1]);
            existing.values[entry[1]] = entry[3];
          }
        }
        for (const entry of body.matchAll(/([A-Za-z_$][\w$]*)\s*:\s*(-?\d+(?:\.\d+)?|true|false)\b/g)) {
          if (!ignoredKeys.has(entry[1])) {
            existing.fields.add(entry[1]);
            existing.values[entry[1]] = entry[2];
          }
        }
      }
    }
    for (const append of snippet.matchAll(/\.append\(\s*['"]([^'"]+)['"]/g)) existing.fields.add(append[1]);
    for (const append of snippet.matchAll(/\.append\(\s*['"]([^'"]+)['"]\s*,\s*(['"])(.*?)\2/g)) {
      existing.fields.add(append[1]);
      existing.values[append[1]] = append[3];
    }
    if (format.bodyFormat === 'application/x-www-form-urlencoded') {
      const rawBody = snippet.match(/(?:body|data)\s*:\s*['"]([^'"]+)['"]/i)?.[1];
      if (rawBody) {
        try {
          for (const field of new URLSearchParams(rawBody).keys()) existing.fields.add(field);
        } catch {}
      }
    }
    calls.set(key, existing);
  };

  for (const match of js.matchAll(/\bfetch\(\s*['"]([^'"]+)['"]/g)) {
    const snippet = callSnippet(js, match.index);
    const method = snippet.match(/method\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/i)?.[1] || 'GET';
    add(match[1], method, snippet);
  }
  for (const match of js.matchAll(/\bfetch\(\s*`([^`]+)`/g)) {
    const snippet = callSnippet(js, match.index);
    const method = snippet.match(/method\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/i)?.[1] || 'GET';
    add(match[1], method, snippet);
  }
  for (const match of js.matchAll(/\baxios\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]/gi)) {
    add(match[2], match[1], callSnippet(js, match.index));
  }
  for (const match of js.matchAll(/\$\.ajax\(\s*\{([\s\S]*?)\}\s*\)/gi)) {
    const block = match[1];
    const rawUrl = block.match(/(?:^|\s)url\s*:\s*['"]([^'"]+)['"]/i)?.[1];
    const method = block.match(/(?:method|type)\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/i)?.[1] || 'GET';
    if (rawUrl) add(rawUrl, method, match[0]);
  }
  for (const match of js.matchAll(/\.open\(\s*['"](GET|POST|PUT|PATCH|DELETE)['"]\s*,\s*['"]([^'"]+)['"]/gi)) {
    add(match[2], match[1], callSnippet(js, match.index));
  }
  return [...calls.values()].map((call) => ({ ...call, fields: [...call.fields] }));
}
