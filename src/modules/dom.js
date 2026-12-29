const GROUP_SOURCES = {
  url: '(?:window\\.)?location\\.(?:hash|search|href|hostname|pathname)',
  browser: 'document\\.(?:referrer|URL|documentURI|title|cookie)|navigator\\.(?:userAgent|appVersion|platform|language)|window\\.name',
};

const ALL_SOURCE_GROUPS = ['url', 'browser', 'storage', 'element', 'function', 'postmessage'];

const SINK_GROUPS = {
  html: [
    { name: 'innerHTML', re: /\.innerHTML\s*=\s*([^;]+)/g },
    { name: 'innerHTML', re: /\.innerHTML\s*=\s*`([^`]*)`/g },
    { name: 'innerHTML', re: /\.innerHTML\s*\+=\s*([^;]+)/g },
    { name: 'innerHTML', re: /\.innerHTML\s*\+=\s*`([^`]*)`/g },
    { name: 'outerHTML', re: /\.outerHTML\s*=\s*([^;]+)/g },
    { name: 'outerHTML', re: /\.outerHTML\s*=\s*`([^`]*)`/g },
    { name: 'outerHTML', re: /\.outerHTML\s*\+=\s*([^;]+)/g },
    { name: 'insertAdjacentHTML', re: /insertAdjacentHTML\(\s*['"][^'"]*['"]\s*,\s*([^)]+)\)/g },
  ],
  write: [
    { name: 'document.write', re: /document\.write(?:ln)?\(\s*([^)]+)\)/g },
  ],
  code: [
    { name: 'eval', re: /\beval\(\s*([^)]+)\)/g },
    { name: '$parse', re: /\$parse\(\s*([^)]+)\)/g },
    { name: '$eval', re: /\$eval\(\s*([^)]+)\)/g },
    { name: 'Function', re: /\bnew\s+Function\(\s*([^)]+)\)/g },
    { name: 'setTimeout/string', re: /\bset(?:Timeout|Interval)\(\s*([^,;)]+)/g, skipIf: /=>|^\s*function|^\s*\(/ },
  ],
  attribute: [
    { name: 'setAttribute', re: /\.setAttribute\(\s*['"]on\w+['"]\s*,\s*([^)]+)\)/g },
  ],
  navigation: [
    { name: 'location', re: /(?:window\.)?location(?:\.href)?\s*=\s*([^;]+)/g },
    { name: 'window.open', re: /\bwindow\.open\(\s*([^)]+)\)/g },
    { name: 'srcdoc', re: /\.srcdoc\s*=\s*([^;]+)/g },
    { name: 'srcdoc', re: /\.srcdoc\s*=\s*`([^`]*)`/g },
  ],
  jquery: [
    { name: 'jQuery.html', re: /\.html\(\s*([^)]+)\)/g },
    { name: 'jQuery.append', re: /\.(?:append|prepend)\(\s*([^)]+)\)/g },
    { name: 'jQuery.attr', re: /\.attr\(\s*['"](?:href|src|action|formaction)['"]\s*,\s*([^)]+)\)/g },
    { name: 'jQuery.selector', re: /\$\(\s*([^)'"\s][^)]*)\)/g },
  ],
};

const SANITIZER_PATTERNS = [
  /escapeHtml/,
  /escapeHTML/,
  /htmlEncode/,
  /encodeHtml/,
  /encodeURIComponent/,
  /encodeURI\(/,
  /DOMPurify\.sanitize/,
  /\bsanitize\w*\(/,
  /\bsanitise\w*\(/,
  /\bclear\w*\(/,
  /textContent\s*=/,
  /createTextNode/,
  /\.innerText\s*=/,
];

function isSanitizerCall(expr) {
  return SANITIZER_PATTERNS.some((re) => re.test(expr));
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function containsVar(text, v) {
  return new RegExp(`\\b${escapeRegExp(v)}\\b`).test(text);
}

function findTaintedVars(js, groups, paramNames = []) {
  const tainted = new Map();
  const sanitized = new Set();
  const sourceRegex = [...groups].filter((g) => GROUP_SOURCES[g]).map((g) => GROUP_SOURCES[g]).join('|');
  const sourceRe = sourceRegex ? new RegExp(sourceRegex) : null;

  if (sourceRe) {
    const assignRe = new RegExp('(?:^|[;\\s])(?:var\\s+|let\\s+|const\\s+)?([A-Za-z_$][\\w$]*)\\s*=\\s*(' + sourceRegex + ')', 'g');
    for (const m of js.matchAll(assignRe)) {
      tainted.set(m[1], m[2]);
    }
  }
  if (groups.has('storage')) {
    const storageRe = /([A-Za-z_$][\w$]*)\s*=\s*((?:local|session)Storage\.getItem\([^)]*\))/g;
    for (const m of js.matchAll(storageRe)) {
      tainted.set(m[1], m[2]);
    }
  }
  const sparVars = new Set();
  if (groups.has('url')) {
    for (const m of js.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*new\s+URLSearchParams/g)) {
      sparVars.add(m[1]);
    }
    for (const v of sparVars) {
      const getRe = new RegExp('([A-Za-z_$][\\w$]*)\\s*=\\s*' + escapeRegExp(v) + '\\.get\\(', 'g');
      for (const m of js.matchAll(getRe)) {
        tainted.set(m[1], `${v}.get()`);
      }
    }
    const chainRe = /([A-Za-z_$][\w$]*)\s*=\s*new\s+URLSearchParams\([^)]*\)\.get\(/g;
    for (const m of js.matchAll(chainRe)) {
      tainted.set(m[1], 'URLSearchParams.get()');
    }
  }
  if (groups.has('element')) {
    const domValueRe = /([A-Za-z_$][\w$]*)\s*=\s*(document\.(?:getElementById|querySelector)\([^)]*\)\.value|event\.(?:target|currentTarget)\.value)/g;
    for (const m of js.matchAll(domValueRe)) {
      tainted.set(m[1], m[2]);
    }
    const elementVars = new Set();
    for (const m of js.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*document\.(?:getElementById|querySelector)\(/g)) {
      elementVars.add(m[1]);
    }
    for (const v of elementVars) {
      const valueRe = new RegExp('([A-Za-z_$][\\w$]*)\\s*=\\s*' + escapeRegExp(v) + '\\.value\\b', 'g');
      for (const m of js.matchAll(valueRe)) {
        tainted.set(m[1], `${v}.value`);
      }
    }
  }
  if (groups.has('postmessage')) {
    const handlerRes = [
      /addEventListener\(\s*['"]message['"]\s*,\s*(?:function\s*)?\(\s*([A-Za-z_$][\w$]*)/g,
      /onmessage\s*=\s*(?:function\s*)?\(\s*([A-Za-z_$][\w$]*)/g,
    ];
    for (const re of handlerRes) {
      for (const m of js.matchAll(re)) {
        tainted.set(m[1], 'postMessage event');
      }
    }
  }
  for (const pname of paramNames) {
    const nameRe = new RegExp(`(?:var\\s+|let\\s+|const\\s+)?([A-Za-z_$][\\w$]*)\\s*=\\s*['"]${escapeRegExp(pname)}['"]`, 'g');
    for (const m of js.matchAll(nameRe)) {
      tainted.set(m[1], `paramName:${pname}`);
    }
  }
  const taintedFunctions = new Set();
  const taintedObjects = new Set();
  const rhsTainted = (rhs) => {
    for (const [v, src] of tainted) {
      if (containsVar(rhs, v)) return src;
    }
    for (const o of taintedObjects) {
      if (new RegExp(`\\b${escapeRegExp(o)}\\s*\\.\\s*\\w+\\s*\\(`).test(rhs)) return `${o}.*()`;
    }
    return null;
  };
  const rhsSanitized = (rhs) => {
    for (const [v] of tainted) {
      if (containsVar(rhs, v)) {
        const idx = rhs.indexOf(v);
        if (idx > 0 && isSanitizerCall(rhs.slice(0, idx))) return true;
      }
    }
    return isSanitizerCall(rhs);
  };
  let changed = true;
  let rounds = 0;
  while (changed && rounds < 5) {
    changed = false;
    rounds++;
    for (const m of js.matchAll(/([A-Za-z_$][\w$]*)\.(?:save|set|put|store|add)\(\s*([A-Za-z_$][\w$]*)/g)) {
      if (tainted.has(m[2]) && !taintedObjects.has(m[1])) {
        taintedObjects.add(m[1]);
        changed = true;
      }
    }
    const exprRe = /(?:^|[;\s])(?:var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^;]+);/g;
    for (const m of js.matchAll(exprRe)) {
      const [, lhs, rhs] = m;
      if (tainted.has(lhs)) continue;
      let src = rhsTainted(rhs);
      if (!src && sourceRe) {
        const direct = rhs.match(sourceRe);
        if (direct) src = direct[0];
      }
      if (src) {
        tainted.set(lhs, src);
        if (rhsSanitized(rhs)) sanitized.add(lhs);
        changed = true;
      }
    }
    const augRe = /(?:^|[;\s])(?:var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*\+=\s*([^;]+);/g;
    for (const m of js.matchAll(augRe)) {
      const [, lhs, rhs] = m;
      if (tainted.has(lhs)) continue;
      const src = rhsTainted(rhs);
      if (src) {
        tainted.set(lhs, src);
        if (rhsSanitized(rhs)) sanitized.add(lhs);
        changed = true;
      }
    }
    if (groups.has('function')) {
      for (const m of js.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{([\s\S]*?)\n\s*\}/g)) {
        const [, fname, body] = m;
        if (taintedFunctions.has(fname)) continue;
        const returnMatch = body.match(/return\s+([^;]+)/);
        if (!returnMatch) continue;
        const ret = returnMatch[1];
        let isTainted = sourceRe ? sourceRe.test(ret) : false;
        if (!isTainted) {
          for (const v of tainted.keys()) {
            if (containsVar(ret, v)) {
              isTainted = true;
              break;
            }
          }
        }
        if (!isTainted) {
          for (const v of sparVars) {
            if (ret.includes(`${v}.get(`)) {
              isTainted = true;
              break;
            }
          }
        }
        if (!isTainted) {
          for (const tf of taintedFunctions) {
            if (new RegExp(`\\b${escapeRegExp(tf)}\\s*\\(`).test(ret)) {
              isTainted = true;
              break;
            }
          }
        }
        if (isTainted) {
          taintedFunctions.add(fname);
          if (isSanitizerCall(ret)) sanitized.add(fname);
          changed = true;
        }
      }
      const callRe = /(?:^|[;\s])(?:var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\(/g;
      for (const m of js.matchAll(callRe)) {
        if (taintedFunctions.has(m[2]) && !tainted.has(m[1])) {
          tainted.set(m[1], `${m[2]}()`);
          if (sanitized.has(m[2])) sanitized.add(m[1]);
          changed = true;
        }
      }
    }
  }
  return { tainted, sourceRe, sanitized };
}

function findDangerousSinks(js, tainted, sourceRe, sinkPatterns, sanitized = new Set()) {
  const findings = [];
  for (const { name, re, skipIf } of sinkPatterns) {
    for (const m of js.matchAll(re)) {
      const rhs = m[1];
      if (skipIf && skipIf.test(rhs)) continue;
      let source = null;
      let variable = null;
      let isSanitized = false;
      for (const [v, src] of tainted) {
        if (containsVar(rhs, v)) {
          variable = v;
          source = src;
          if (sanitized.has(v)) isSanitized = true;
          break;
        }
      }
      if (!source && sourceRe) {
        const direct = rhs.match(sourceRe);
        if (direct) {
          source = direct[0];
          if (isSanitizerCall(rhs)) isSanitized = true;
        }
      }
      if (source) {
        const before = js.slice(0, m.index);
        const line = before.split('\n').length;
        const column = m.index - before.lastIndexOf('\n');
        findings.push({ sink: name, source, variable, sanitized: isSanitized, line, column, snippet: m[0].slice(0, 120) });
      }
    }
  }
  return findings;
}

function isMinified(code) {
  const lines = code.split('\n');
  if (lines.length === 0) return false;
  return code.length / lines.length > 200;
}

export function scanDomXss(scripts, options = {}) {
  const groups = options.groups ? new Set(options.groups) : new Set(ALL_SOURCE_GROUPS);
  const sinkGroupNames = options.sinkGroups ? [...options.sinkGroups] : Object.keys(SINK_GROUPS);
  const sinkPatterns = sinkGroupNames.flatMap((g) => SINK_GROUPS[g] || []);
  const includeMinified = options.includeMinified !== false;
  const findings = [];
  for (const s of scripts) {
    const minified = isMinified(s.code);
    if (minified && !includeMinified) continue;
    const { tainted, sourceRe, sanitized } = findTaintedVars(s.code, groups, options.paramNames || []);
    for (const f of findDangerousSinks(s.code, tainted, sourceRe, sinkPatterns, sanitized)) {
      const lowConfidence = minified || f.source.includes('postMessage') || f.sanitized;
      findings.push({ ...f, script: s.url, confidence: lowConfidence ? 'low' : 'high' });
    }
  }
  return findings;
}

export const DOM_SOURCE_GROUPS = ALL_SOURCE_GROUPS;
export const DOM_SINK_GROUPS = Object.keys(SINK_GROUPS);
