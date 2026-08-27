"""
report_html.py
--------------
Render an incident_report.json into a self-contained, offline index.html
security dashboard (dark SOC-console theme, SVG charts, no external deps).

    python report_html.py --report incident_report.json --out index.html
"""
from __future__ import annotations

import argparse
import json
import os

# The page embeds the report JSON and renders everything client-side with
# vanilla JS + inline SVG, so it opens straight from disk with no internet.
_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Incident Report</title>
<style>
  :root{
    --bg:#0b0f17; --panel:#131a26; --panel2:#0f1520; --line:#222e42;
    --txt:#e6edf7; --muted:#8595ad; --accent:#5b8dff;
    --crit:#ff4d6d; --high:#ff9f43; --med:#ffd166; --low:#4dd4ac;
    --grid:#1c2637;
  }
  *{box-sizing:border-box}
  body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#16203400,#0b0f17),var(--bg);
       color:var(--txt);font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
  .wrap{max-width:1180px;margin:0 auto;padding:32px 22px 64px}
  header{display:flex;align-items:center;gap:14px;margin-bottom:6px}
  header .dot{width:11px;height:11px;border-radius:50%;background:var(--crit);
       box-shadow:0 0 0 4px rgba(255,77,109,.15);animation:pulse 2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
  h1{font-size:22px;margin:0;letter-spacing:.2px}
  .meta{color:var(--muted);font-size:13px;margin:2px 0 26px;display:flex;gap:18px;flex-wrap:wrap}
  .meta b{color:var(--txt);font-weight:600}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:22px}
  .kpi{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);
       border-radius:14px;padding:16px 18px}
  .kpi .n{font-size:30px;font-weight:700;letter-spacing:.5px}
  .kpi .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px;margin-top:2px}
  .kpi.crit .n{color:var(--crit)} .kpi.high .n{color:var(--high)}
  .grid2{display:grid;grid-template-columns:1.3fr 1fr;gap:16px;margin-bottom:22px}
  @media(max-width:820px){.grid2{grid-template-columns:1fr}}
  .card{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);
        border-radius:16px;padding:18px 20px}
  .card h2{font-size:13px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);
        margin:0 0 16px;font-weight:600}
  .bar-row{display:flex;align-items:center;gap:12px;margin:9px 0}
  .bar-row .ip{width:130px;font-variant-numeric:tabular-nums;font-size:13px;color:var(--txt)}
  .bar-track{flex:1;background:var(--grid);border-radius:6px;height:20px;overflow:hidden}
  .bar-fill{height:100%;border-radius:6px;background:linear-gradient(90deg,#ff9f43,#ff4d6d);
        transform-origin:left;animation:grow .8s cubic-bezier(.2,.8,.2,1)}
  @keyframes grow{from{transform:scaleX(0)}to{transform:scaleX(1)}}
  .bar-row .v{width:96px;text-align:right;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
  .legend{display:flex;flex-direction:column;gap:10px;margin-top:6px}
  .legend .li{display:flex;align-items:center;gap:10px;font-size:14px}
  .legend .sw{width:12px;height:12px;border-radius:3px}
  .legend .li .c{margin-left:auto;color:var(--muted);font-variant-numeric:tabular-nums}
  .donut-wrap{display:flex;align-items:center;gap:20px}
  table{width:100%;border-collapse:collapse;margin-top:4px}
  th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);
     padding:10px 12px;border-bottom:1px solid var(--line)}
  td{padding:12px;border-bottom:1px solid var(--grid);vertical-align:top;font-size:13.5px}
  tr:hover td{background:rgba(91,141,255,.05)}
  .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;
     text-transform:uppercase;letter-spacing:.5px}
  .b-crit{background:rgba(255,77,109,.15);color:var(--crit);border:1px solid rgba(255,77,109,.4)}
  .b-high{background:rgba(255,159,67,.15);color:var(--high);border:1px solid rgba(255,159,67,.4)}
  .b-med{background:rgba(255,209,102,.13);color:var(--med);border:1px solid rgba(255,209,102,.4)}
  .b-low{background:rgba(77,212,172,.13);color:var(--low);border:1px solid rgba(77,212,172,.4)}
  .ttype{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:var(--accent)}
  .ev{color:var(--muted);font-size:12.5px;margin:2px 0}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .foot{color:var(--muted);font-size:12px;margin-top:26px;text-align:center}
</style>
</head>
<body>
<div class="wrap">
  <header><span class="dot"></span><h1>Security Incident Report</h1></header>
  <div class="meta" id="meta"></div>
  <div class="kpis" id="kpis"></div>
  <div class="grid2">
    <div class="card"><h2>Top offenders — request rate (req/min)</h2><div id="bars"></div></div>
    <div class="card"><h2>Incidents by threat type</h2><div class="donut-wrap">
      <div id="donut"></div><div class="legend" id="legend"></div></div></div>
  </div>
  <div class="card">
    <h2>Incident detail</h2>
    <table><thead><tr><th>Source IP</th><th>Threat</th><th>Severity</th>
      <th>Evidence</th><th>Recommended action</th></tr></thead>
      <tbody id="rows"></tbody></table>
  </div>
  <div class="foot" id="foot"></div>
</div>

<script>
const REPORT = __REPORT_JSON__;
const SEV_ORDER = {critical:0,high:1,medium:2,low:3};
const SEV_CLASS = {critical:'b-crit',high:'b-high',medium:'b-med',low:'b-low'};
const TYPE_COLORS = {rce_exploit:'#ff2d55',brute_force:'#ff4d6d',
  credential_stuffing:'#ff6b6b',vulnerability_scan:'#ff9f43',
  dos_suspected:'#5b8dff',anomalous_origin:'#4dd4ac'};
const el = (h)=>{const t=document.createElement('template');t.innerHTML=h.trim();return t.content.firstChild;};

const st = REPORT.log_stats||{};
document.getElementById('meta').innerHTML =
  `<span>Report <b class="mono">${REPORT.report_id||'-'}</b></span>`+
  `<span>Source <b>${REPORT.source_log||'-'}</b></span>`+
  `<span>Engine <b>${REPORT.analysis_engine||'-'}</b></span>`+
  `<span>Generated <b>${(REPORT.generated_at||'').replace('T',' ').slice(0,19)} UTC</b></span>`;

const incidents = (REPORT.incidents||[]).slice()
  .sort((a,b)=>(SEV_ORDER[a.severity]??9)-(SEV_ORDER[b.severity]??9));
const critN = incidents.filter(i=>i.severity==='critical').length;
const highN = incidents.filter(i=>i.severity==='high').length;

const kpis=[
  ['n', st.total_log_lines_parsed??'-', 'Log lines analyzed'],
  ['n', st.unique_ips??'-', 'Unique source IPs'],
  ['high', incidents.length, 'Incidents flagged'],
  ['crit', critN, 'Critical severity'],
];
document.getElementById('kpis').append(...kpis.map(([c,n,l])=>
  el(`<div class="kpi ${c==='n'?'':c}"><div class="n">${n}</div><div class="l">${l}</div></div>`)));

// ---- Top offenders bar chart (by req/min when available, else priority) ----
function rate(i){const m=(i.evidence||[]).join(' ').match(/~([\d.]+)\s*req\/min/);return m?+m[1]:0;}
const ranked = incidents.map(i=>({ip:i.source_ip,val:rate(i),sev:i.severity}))
  .sort((a,b)=>b.val-a.val).slice(0,10);
const maxV = Math.max(1,...ranked.map(r=>r.val));
document.getElementById('bars').append(...ranked.map(r=>{
  const pct=Math.max(4,(r.val/maxV)*100);
  const col=r.sev==='critical'?'var(--crit)':'linear-gradient(90deg,#ff9f43,#ff4d6d)';
  return el(`<div class="bar-row"><span class="ip mono">${r.ip}</span>
    <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col}"></div></div>
    <span class="v">${r.val?r.val.toLocaleString()+'/min':'—'}</span></div>`);
}));

// ---- Donut: incidents by threat type ----
const counts={};incidents.forEach(i=>counts[i.threat_type]=(counts[i.threat_type]||0)+1);
const entries=Object.entries(counts).sort((a,b)=>b[1]-a[1]);
const total=incidents.length||1; let acc=0; const R=52,C=2*Math.PI*R;
const segs=entries.map(([t,c])=>{const frac=c/total;const seg=
  `<circle r="${R}" cx="70" cy="70" fill="none" stroke="${TYPE_COLORS[t]||'#8595ad'}"
    stroke-width="18" stroke-dasharray="${(frac*C).toFixed(2)} ${C.toFixed(2)}"
    stroke-dashoffset="${(-acc*C).toFixed(2)}" transform="rotate(-90 70 70)"/>`;
  acc+=frac;return seg;}).join('');
document.getElementById('donut').innerHTML=
  `<svg width="140" height="140" viewBox="0 0 140 140">${segs}
   <text x="70" y="66" text-anchor="middle" fill="#e6edf7" font-size="26" font-weight="700">${incidents.length}</text>
   <text x="70" y="86" text-anchor="middle" fill="#8595ad" font-size="11">incidents</text></svg>`;
document.getElementById('legend').append(...entries.map(([t,c])=>
  el(`<div class="li"><span class="sw" style="background:${TYPE_COLORS[t]||'#8595ad'}"></span>
     <span>${t.replace(/_/g,' ')}</span><span class="c">${c}</span></div>`)));

// ---- Incident table ----
document.getElementById('rows').append(...incidents.map(i=>
  el(`<tr><td class="mono">${i.source_ip}</td>
    <td><span class="ttype">${i.threat_type}</span></td>
    <td><span class="badge ${SEV_CLASS[i.severity]||'b-low'}">${i.severity}</span></td>
    <td>${(i.evidence||[]).map(e=>`<div class="ev">• ${e}</div>`).join('')}</td>
    <td>${i.recommended_action||''}</td></tr>`)));

document.getElementById('foot').textContent =
  `Autonomous AI Security Agent · ${incidents.length} incidents · ${critN} critical · ${highN} high`;
</script>
</body>
</html>
"""


def render(report_path: str, out_path: str) -> str:
    with open(report_path, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    html = _TEMPLATE.replace("__REPORT_JSON__", json.dumps(report))
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return out_path


def main() -> int:
    ap = argparse.ArgumentParser(description="Render incident report to HTML dashboard")
    ap.add_argument("--report", default="incident_report.json")
    ap.add_argument("--out", default="index.html")
    args = ap.parse_args()
    if not os.path.exists(args.report):
        print(f"[!] Report not found: {args.report}")
        return 1
    out = render(args.report, args.out)
    print(f"[+] Wrote dashboard to {out} — open it in a browser.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
