import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function badge(text, kind) {
  return `<span class="badge ${kind}">${esc(text)}</span>`;
}

function card(label, value, kind = '') {
  return `<div class="card ${kind}"><div class="card-value">${esc(value)}</div><div class="card-label">${esc(label)}</div></div>`;
}

function renderHtml(report) {
  const s = report.summary;
  const reflectedRows = report.pages.flatMap((p) =>
    p.reflectedXss.map((r) => `<tr>
      <td class="url">${esc(p.url)}</td>
      <td><code>${esc(r.param)}</code></td>
      <td>${badge(r.context, r.context.startsWith('script') ? 'warn' : 'info')}</td>
      <td><code>${esc(r.payload)}</code></td>
      <td>${r.verified === true ? badge('VERIFIED', 'danger') : r.vulnerable ? badge('VULNERABLE', 'warn') : badge('not vulnerable', 'ok')}</td>
      <td>${r.vulnerable ? `<a href="${esc(r.url)}" target="_blank" rel="noopener">evidence</a>` : '-'}</td>
    </tr>`)
  ).join('\n') || '<tr><td colspan="6" class="empty">No reflected parameters scanned</td></tr>';

  const verificationRows = report.pages.flatMap((p) =>
    p.reflectedXss.filter((r) => r.verification).map((r) => {
      const v = r.verification;
      const attempts = v.attempts || [];
      const dialogs = attempts.flatMap((a) => a.dialogs || []).slice(0, 5).map((d) => d.message).join(', ');
      const result = `${v.verified || 0}/${v.required || 0}${v.reason ? ` · ${v.reason}` : ''}`;
      return `<tr>
        <td class="url">${esc(p.url)}</td>
        <td><code>${esc(r.param)}</code></td>
        <td>${esc(result)}</td>
        <td class="url">${esc(v.controlUrl || 'not used')}</td>
        <td><code>${esc(dialogs || '-')}</code></td>
        <td>${attempts.length}</td>
      </tr>`;
    })
  ).join('\n');
  const verificationSection = verificationRows
    ? `<h2>Verification evidence</h2>
<table><tr><th>Page</th><th>Param</th><th>Result</th><th>Control</th><th>Dialog messages</th><th>Attempts</th></tr>
${verificationRows}
</table>`
    : '';

  const domRows = report.domXss.map((f) => `<tr>
    <td class="url">${esc(f.script)}${f.line ? `:${f.line}:${f.column || 1}` : ''}</td>
    <td><code>${esc(f.sink)}</code></td>
    <td><code>${esc(f.source)}</code></td>
    <td>${esc(f.variable || '-')}</td>
    <td>${f.confidence === 'low' ? badge('low', 'warn') : badge('high', 'ok')}</td>
    <td><code class="snippet">${esc(f.snippet)}</code></td>
  </tr>`).join('\n') || '<tr><td colspan="6" class="empty">No DOM XSS flows found</td></tr>';

  const pageSections = report.pages.map((p) => {
    const paramRows = [
      ...p.params.html.map((x) => ({ name: x, source: 'HTML' })),
      ...p.params.js.map((x) => ({ name: x, source: 'JavaScript' })),
      ...p.params.hidden.map((h) => ({ name: h.param, source: `hidden · ${h.evidence || 'confirmed reflection'}` })),
    ];
    const rows = paramRows.length
      ? paramRows.map((i) => `<tr><td><code>${esc(i.name)}</code></td><td>${esc(i.source)}</td></tr>`).join('\n')
      : '<tr><td colspan="2" class="empty">No parameters found</td></tr>';
    const apiRows = (p.apis || []).map((api) => `<tr><td><code>${esc(api.method)}</code></td><td class="url">${esc(api.url)}</td><td><code>${esc((api.fields || []).join(', '))}</code></td></tr>`).join('\n');
    const apiSection = apiRows
      ? `<h3>API calls</h3><table><tr><th>Method</th><th>URL</th><th>Fields</th></tr>${apiRows}</table>`
      : '';
    return `<h2>Page: <span class="url">${esc(p.url)}</span></h2>
<table><tr><th>Parameter</th><th>Discovered via</th></tr>${rows}</table>${apiSection}`;
  }).join('\n');

  const crawlInfo = report.crawl && report.crawl.enabled
    ? `<p class="meta">Crawl: enabled · ${report.crawl.pages.length} page(s) · max ${report.crawl.maxPages}</p>`
    : '<p class="meta">Crawl: disabled (single page)</p>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>XSS-King Report — ${esc(report.target)}</title>
<style>
:root{color-scheme:dark}
body{font-family:system-ui,-apple-system,sans-serif;margin:0;background:#0b1220;color:#e2e8f0;line-height:1.5}
header{background:linear-gradient(135deg,#0ea5e9,#6366f1);padding:2rem;color:#fff}
header h1{margin:0 0 .25rem;font-size:1.6rem}
header .target{opacity:.9;word-break:break-all}
main{max-width:1100px;margin:0 auto;padding:1.5rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.75rem;margin:1.25rem 0}
.card{background:#111c30;border:1px solid #1e293b;border-radius:.6rem;padding:1rem;text-align:center}
.card-value{font-size:1.7rem;font-weight:700;color:#38bdf8}
.card.danger .card-value{color:#f87171}
.card.ok .card-value{color:#4ade80}
.card-label{font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:#94a3b8;margin-top:.25rem}
h2{margin-top:2rem;color:#7dd3fc;font-size:1.1rem;border-bottom:1px solid #1e293b;padding-bottom:.4rem}
h3{margin:1.25rem 0 .25rem;color:#94a3b8;font-size:.95rem}
table{border-collapse:collapse;width:100%;margin-top:.5rem;font-size:.85rem;background:#111c30}
th,td{border:1px solid #1e293b;padding:.45rem .6rem;text-align:left;vertical-align:top}
th{background:#16233c;color:#7dd3fc}
code{background:#0b1220;padding:.1rem .3rem;border-radius:.25rem;font-size:.8rem;word-break:break-all}
.url{word-break:break-all;color:#94a3b8;font-size:.8rem}
.snippet{display:block;max-width:320px;white-space:normal}
.badge{display:inline-block;padding:.1rem .5rem;border-radius:1rem;font-size:.72rem;font-weight:600}
.badge.danger{background:#7f1d1d;color:#fca5a5}
.badge.ok{background:#14532d;color:#86efac}
.badge.warn{background:#713f12;color:#fcd34d}
.badge.info{background:#0c4a6e;color:#7dd3fc}
.empty{color:#64748b;text-align:center}
.meta{color:#94a3b8;font-size:.85rem}
a{color:#38bdf8}
footer{margin-top:2.5rem;padding-top:1rem;border-top:1px solid #1e293b;color:#64748b;font-size:.8rem}
</style>
</head>
<body>
<header>
  <h1>XSS-King Scan Report</h1>
  <div class="target">${esc(report.target)}</div>
</header>
<main>
  <p class="meta">Generated: ${esc(report.generatedAt)} · Tool: ${esc(report.tool)} v${esc(report.version)} · CSP: ${report.security && report.security.csp ? 'present' : 'not set'}</p>
  ${crawlInfo}
  <div class="cards">
    ${card('Pages', s.pages)}
    ${card('HTML params', s.htmlParams)}
    ${card('JS params', s.jsParams)}
    ${card('Hidden params', s.hiddenParams)}
    ${card('API calls', s.apis || 0)}
    ${card('Reflected XSS', s.reflectedVulnerable, s.reflectedVulnerable ? 'danger' : 'ok')}
    ${card('Browser verified', s.verifiedXss || 0, s.verifiedXss ? 'danger' : 'ok')}
    ${card('Verification attempts', s.verificationAttempts || 0)}
    ${card('DOM findings', s.domFindings, s.domFindings ? 'danger' : 'ok')}
  </div>

  <h2>Reflected XSS findings</h2>
  <table><tr><th>Page</th><th>Param</th><th>Context</th><th>Payload</th><th>Status</th><th>Evidence</th></tr>
  ${reflectedRows}
  </table>
  ${verificationSection}

  <h2>DOM XSS findings</h2>
  <table><tr><th>Script</th><th>Sink</th><th>Source</th><th>Variable</th><th>Confidence</th><th>Evidence</th></tr>
  ${domRows}
  </table>

  <h2>Discovered parameters by page</h2>
  ${pageSections}

  <footer>Generated by XSS-King. Only test systems you are authorized to test.</footer>
</main>
</body>
</html>`;
}

export async function writeReports(reportDir, report) {
  await mkdir(reportDir, { recursive: true });
  const jsonPath = path.join(reportDir, 'report.json');
  const htmlPath = path.join(reportDir, 'report.html');
  await writeFile(jsonPath, JSON.stringify(report, null, 2));
  await writeFile(htmlPath, renderHtml(report));
  return { jsonPath, htmlPath };
}
