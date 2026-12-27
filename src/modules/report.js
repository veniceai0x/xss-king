import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderHtml(report) {
  const rows = (items, cols) =>
    items.length
      ? items.map((item) => `<tr>${cols(item).map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('\n')
      : '<tr><td colspan="6">None found</td></tr>';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>XSS-King Report — ${esc(report.target)}</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;background:#0f172a;color:#e2e8f0}
h1{color:#38bdf8} h2{margin-top:2rem;color:#7dd3fc}
table{border-collapse:collapse;width:100%;margin-top:.5rem}
th,td{border:1px solid #334155;padding:.4rem .6rem;text-align:left;font-size:.85rem}
th{background:#1e293b}.vuln{color:#f87171;font-weight:bold}.ok{color:#4ade80}
.meta{color:#94a3b8;font-size:.85rem}
</style>
</head>
<body>
<h1>XSS-King Scan Report</h1>
<p class="meta">Target: ${esc(report.target)}<br>Generated: ${esc(report.generatedAt)}<br>Tool: ${esc(report.tool)} v${esc(report.version)}<br>Content-Security-Policy: ${report.security && report.security.csp ? 'present' : 'not set'}</p>
<h2>Summary</h2>
<table><tr><th>HTML params</th><th>JS params</th><th>Hidden params</th><th>Reflected XSS</th><th>DOM XSS</th></tr>
<tr><td>${report.summary.htmlParams}</td><td>${report.summary.jsParams}</td><td>${report.summary.hiddenParams}</td><td class="${report.summary.reflectedVulnerable ? 'vuln' : 'ok'}">${report.summary.reflectedVulnerable}</td><td class="${report.summary.domFindings ? 'vuln' : 'ok'}">${report.summary.domFindings}</td></tr></table>
<h2>Discovered parameters</h2>
<table><tr><th>Parameter</th><th>Source</th></tr>
${rows([...report.params.html.map((p) => ({ p, s: 'html' })), ...report.params.js.map((p) => ({ p, s: 'javascript' })), ...report.params.hidden.map((h) => ({ p: h.param, s: `hidden (similarity ${h.similarity})` }))], (i) => [i.p, i.s])}
</table>
<h2>Reflected XSS findings</h2>
<table><tr><th>Parameter</th><th>Context</th><th>Payload</th><th>URL</th><th>Status</th></tr>
${rows(report.reflectedXss, (r) => [r.param, r.context, r.payload, r.url, r.vulnerable ? 'VULNERABLE' : 'not vulnerable'])}
</table>
<h2>DOM XSS findings</h2>
<table><tr><th>Script</th><th>Sink</th><th>Source</th><th>Variable</th><th>Confidence</th><th>Evidence</th></tr>
${rows(report.domXss, (f) => [f.script, f.sink, f.source, f.variable || '-', f.confidence || 'high', f.snippet])}
</table>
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
