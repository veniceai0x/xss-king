const SOURCE_RE = '(?:window\\.)?location\\.(?:hash|search|href|hostname|pathname)|document\\.(?:referrer|URL|documentURI)';

const SINK_PATTERNS = [
  { name: 'innerHTML', re: /\.innerHTML\s*=\s*([^;]+)/g },
  { name: 'innerHTML', re: /\.innerHTML\s*=\s*`([^`]*)`/g },
  { name: 'outerHTML', re: /\.outerHTML\s*=\s*([^;]+)/g },
  { name: 'outerHTML', re: /\.outerHTML\s*=\s*`([^`]*)`/g },
  { name: 'document.write', re: /document\.write(?:ln)?\(\s*([^)]+)\)/g },
  { name: 'insertAdjacentHTML', re: /insertAdjacentHTML\(\s*['"][^'"]*['"]\s*,\s*([^)]+)\)/g },
  { name: 'eval', re: /\beval\(\s*([^)]+)\)/g },
  { name: 'jQuery.html', re: /\.html\(\s*([^)]+)\)/g },
];

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function containsVar(text, v) {
  return new RegExp(`\\b${escapeRegExp(v)}\\b`).test(text);
}

function findTaintedVars(js) {
  const tainted = new Map();
  const assignRe = new RegExp('(?:^|[;\\s])(?:var\\s+|let\\s+|const\\s+)?([A-Za-z_$][\\w$]*)\\s*=\\s*(' + SOURCE_RE + ')', 'g');
  for (const m of js.matchAll(assignRe)) {
    tainted.set(m[1], m[2]);
  }
  const storageRe = /([A-Za-z_$][\w$]*)\s*=\s*((?:local|session)Storage\.getItem\([^)]*\))/g;
  for (const m of js.matchAll(storageRe)) {
    tainted.set(m[1], m[2]);
  }
  const sparVars = new Set();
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
  const taintedFunctions = new Set();
  let changed = true;
  let rounds = 0;
  while (changed && rounds < 5) {
    changed = false;
    rounds++;
    const copyRe = /(?:^|[;\s])(?:var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;/g;
    for (const m of js.matchAll(copyRe)) {
      if (tainted.has(m[2]) && !tainted.has(m[1])) {
        tainted.set(m[1], tainted.get(m[2]));
        changed = true;
      }
    }
    for (const m of js.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{([\s\S]*?)\n\s*\}/g)) {
      const [, fname, body] = m;
      if (taintedFunctions.has(fname)) continue;
      const returnMatch = body.match(/return\s+([^;]+)/);
      if (!returnMatch) continue;
      const ret = returnMatch[1];
      let isTainted = new RegExp(SOURCE_RE).test(ret);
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
        changed = true;
      }
    }
    const callRe = /(?:^|[;\s])(?:var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\(/g;
    for (const m of js.matchAll(callRe)) {
      if (taintedFunctions.has(m[2]) && !tainted.has(m[1])) {
        tainted.set(m[1], `${m[2]}()`);
        changed = true;
      }
    }
  }
  return tainted;
}

function findDangerousSinks(js, tainted) {
  const findings = [];
  for (const { name, re } of SINK_PATTERNS) {
    for (const m of js.matchAll(re)) {
      const rhs = m[1];
      let source = null;
      let variable = null;
      for (const [v, src] of tainted) {
        if (containsVar(rhs, v)) {
          variable = v;
          source = src;
          break;
        }
      }
      if (!source) {
        const direct = rhs.match(new RegExp(SOURCE_RE));
        if (direct) source = direct[0];
      }
      if (source) {
        findings.push({ sink: name, source, variable, snippet: m[0].slice(0, 120) });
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

export function scanDomXss(scripts) {
  const findings = [];
  for (const s of scripts) {
    const tainted = findTaintedVars(s.code);
    for (const f of findDangerousSinks(s.code, tainted)) {
      findings.push({ ...f, script: s.url, confidence: isMinified(s.code) ? 'low' : 'high' });
    }
  }
  return findings;
}
