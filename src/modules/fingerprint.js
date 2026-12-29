// Differential reflection analysis and filter/WAF fingerprinting.
// Sends marker probes and classifies how each character is reflected
// (raw, HTML-encoded, URL-encoded, JS-escaped, stripped, or blocked).
// The resulting profile is used to skip payloads containing blocked
// characters and to select encoding bypass passes automatically.

const PROBE_CHARS = ['<', '>', '"', "'", '&', '(', ')', '`', '{', '}', '/', '=', ';', '$', '|'];

function htmlEncodeChar(char) {
  const map = {
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#x27;',
    '&': '&amp;',
    '/': '&#x2F;',
    '`': '&#x60;',
    '=': '&#x3D;',
  };
  return map[char] || char;
}

function htmlEncodeCharNumeric(char) {
  const map = {
    '<': '&#60;',
    '>': '&#62;',
    '"': '&#34;',
    "'": '&#39;',
    '&': '&#38;',
    '/': '&#47;',
    '`': '&#96;',
    '=': '&#61;',
  };
  return map[char] || char;
}

function jsEscapeChar(char) {
  const map = {
    '"': '\\"',
    "'": "\\'",
    '`': '\\`',
    '\\': '\\\\',
    '\n': '\\n',
    '\r': '\\r',
  };
  return map[char] || char;
}

// Classify how a single character appears after the marker in the response body.
export function classifyCharReflection(body, marker, char) {
  const variants = [
    { type: 'raw', value: char },
    { type: 'html', value: htmlEncodeChar(char) },
    { type: 'html', value: htmlEncodeCharNumeric(char) },
    { type: 'url', value: encodeURIComponent(char) },
    { type: 'js', value: jsEscapeChar(char) },
  ];
  for (const { type, value } of variants) {
    if (value !== char && body.includes(marker + value)) return type;
  }
  if (body.includes(marker + char)) return 'raw';
  // Check if the marker appears at all but the char is missing (stripped)
  const idx = body.indexOf(marker);
  if (idx !== -1) {
    const after = body.slice(idx + marker.length, idx + marker.length + 16);
    const hasAnyVariant = variants.some((v) => after.startsWith(v.value));
    if (!hasAnyVariant && after.length > 0 && !/[a-zA-Z0-9]/.test(after[0])) return 'stripped';
  }
  return 'unknown';
}

// Analyze how a full marker string is reflected in the response.
export function analyzeMarkerReflection(body, marker) {
  const idx = body.indexOf(marker);
  if (idx === -1) {
    // Try HTML-encoded marker (for markers containing special chars)
    const encoded = marker
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
    if (body.includes(encoded)) return { reflected: true, encoding: 'html' };
    const urlEncoded = encodeURIComponent(marker);
    if (body.includes(urlEncoded)) return { reflected: true, encoding: 'url' };
    return { reflected: false, encoding: 'none' };
  }
  return { reflected: true, encoding: 'raw' };
}

// Probe a send function with individual characters to build a filter profile.
// send(value) should return { ok, body }.
export async function fingerprintFilters(send, { chars = PROBE_CHARS } = {}) {
  const marker = `xkmfp${Math.random().toString(36).slice(2)}`;
  const profile = { marker, chars: {}, blocked: false, encoded: {}, stripped: [], raw: [] };

  // First: send all chars concatenated after marker in a single probe
  const probeValue = marker + chars.join('');
  const res = await send(probeValue);
  if (!res.ok) {
    profile.blocked = true;
    return profile;
  }
  const body = res.body;

  for (const char of chars) {
    const classification = classifyCharReflection(body, marker, char);
    profile.chars[char] = classification;
    if (classification === 'raw') profile.raw.push(char);
    else if (classification === 'stripped') profile.stripped.push(char);
    else if (classification === 'html' || classification === 'url' || classification === 'js') {
      profile.encoded[char] = classification;
    }
  }
  return profile;
}

// Check if a payload contains any character that the filter profile marks as blocked/stripped.
export function payloadBlockedByProfile(payload, profile) {
  if (!profile || profile.blocked) return true;
  for (const char of profile.stripped || []) {
    if (payload.includes(char)) return true;
  }
  return false;
}

// Filter a list of payloads based on the filter profile.
export function filterPayloadsByProfile(payloads, profile) {
  if (!profile || profile.blocked) return payloads;
  return payloads.filter((p) => !payloadBlockedByProfile(p, profile));
}

// Describe the profile for logging/output.
export function describeProfile(profile) {
  if (!profile) return 'no profile';
  if (profile.blocked) return 'WAF BLOCKED all probe requests';
  const parts = [];
  if (profile.raw.length > 0) parts.push(`raw: ${profile.raw.join(' ')}`);
  const encodedEntries = Object.entries(profile.encoded || {});
  if (encodedEntries.length > 0) {
    parts.push(`encoded: ${encodedEntries.map(([c, t]) => `${c}(${t})`).join(' ')}`);
  }
  if (profile.stripped.length > 0) parts.push(`stripped: ${profile.stripped.join(' ')}`);
  return parts.join(' | ') || 'no reflections detected';
}
