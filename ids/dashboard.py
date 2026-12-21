"""Generate the dark-navy SOC dashboard (dashboard/index.html)."""
import json

from .config import ROOT, THEME as T

TEMPLATE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZeroShield SOC Dashboard</title>
<style>
:root{--bg:__bg__;--panel:__panel__;--panel2:__panel2__;--text:__text__;--muted:__muted__;
--blue:__blue__;--cyan:__cyan__;--orange:__orange__;--red:__red__;--green:__green__}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font-family:Inter,system-ui,Segoe UI,Arial,sans-serif;line-height:1.5}
.wrap{max-width:1120px;margin:0 auto;padding:0 20px}
nav{display:flex;align-items:center;justify-content:space-between;padding:18px 0}
.logo{font-weight:800;font-size:20px;display:flex;gap:8px;align-items:center}
.logo i{width:26px;height:26px;border-radius:8px;background:linear-gradient(135deg,var(--blue),var(--cyan));display:inline-block}
nav a{color:var(--muted);text-decoration:none;margin-left:22px;font-size:14px}
nav a.on{color:var(--orange)}
.btn{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:11px 22px;font-weight:600;cursor:pointer;font-size:14px;text-decoration:none;display:inline-block}
.btn.o{background:var(--orange);color:#1a1200}.btn.g{background:transparent;color:var(--text);padding-left:6px}
.btn.s{padding:5px 12px;font-size:12px}.btn.r{background:var(--red)}
.hero{display:grid;grid-template-columns:1.1fr 1fr;gap:30px;align-items:center;padding:36px 0 60px}
.hero h1{font-size:46px;line-height:1.12;margin:0 0 16px}.hero p{color:var(--muted);max-width:460px}
.hero .cta{margin-top:24px;display:flex;gap:10px;align-items:center}
.shield{display:flex;justify-content:center}
.sec{padding:46px 0;border-top:1px solid var(--panel2)}
.eyebrow{color:var(--orange);font-size:12px;letter-spacing:.14em;text-transform:uppercase;text-align:center}
h2{text-align:center;font-size:30px;margin:6px 0 30px}
.grid{display:grid;gap:18px}.g3{grid-template-columns:repeat(3,1fr)}.g4{grid-template-columns:repeat(4,1fr)}.g2{grid-template-columns:1fr 1fr}
.card{background:var(--panel);border:1px solid var(--panel2);border-radius:16px;padding:22px}
.card h3{margin:10px 0 6px;font-size:17px}.card p{color:var(--muted);font-size:14px;margin:0}
.ic{width:46px;height:46px;border-radius:12px;background:var(--panel2);display:grid;place-items:center;font-size:22px}
.stat b{display:block;font-size:30px}.stat span{color:var(--muted);font-size:13px}
.stat.red b{color:var(--red)}.stat.or b{color:var(--orange)}.stat.gr b{color:var(--green)}
img{width:100%;border-radius:12px;border:1px solid var(--panel2);display:block}
table{width:100%;border-collapse:collapse;font-size:14px}
th{color:var(--muted);text-align:left;font-weight:500;padding:8px;border-bottom:1px solid var(--panel2)}
td{padding:9px 8px;border-bottom:1px solid var(--panel2)}
.pill{padding:2px 10px;border-radius:99px;font-size:12px;background:var(--panel2)}
.ok{color:var(--green)}.bad{color:var(--red)}
.bar{height:8px;background:var(--panel2);border-radius:9px;overflow:hidden}.bar i{display:block;height:100%}
footer{color:var(--muted);text-align:center;padding:30px 0;font-size:13px;border-top:1px solid var(--panel2)}
#toast{position:fixed;right:18px;bottom:18px;background:var(--panel2);padding:12px 16px;border-radius:10px;display:none}
@media(max-width:820px){.hero,.g3,.g4,.g2{grid-template-columns:1fr}.hero h1{font-size:34px}}
</style></head><body><div class="wrap">
<nav><div class="logo"><i></i>ZeroShield</div>
<div><a class="on" href="#home">Home</a><a href="#pipeline">Pipeline</a><a href="#perf">Performance</a><a href="#threats">Threats</a><a href="#viz">Analytics</a></div>
<a class="btn o" href="#threats">Analyst Console</a></nav>

<section class="hero" id="home"><div>
<h1>AI Protection<br>Against <span style="color:var(--blue)">Zero-Day</span><br>Attacks.</h1>
<p>Unsupervised machine learning learns what normal traffic looks like, scores every flow from 0 to 100, and blocks high-risk intrusions automatically, with no signatures needed.</p>
<div class="cta"><a class="btn" href="#perf">View Results</a><a class="btn g" href="#threats">Review Threats &rarr;</a></div></div>
<div class="shield"><svg width="330" height="300" viewBox="0 0 330 300"><defs>
<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#60a5fa"/><stop offset="1" stop-color="#2563eb"/></linearGradient>
<linearGradient id="c" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1e2a5e"/><stop offset="1" stop-color="#0f1736"/></linearGradient></defs>
<rect x="30" y="40" width="270" height="190" rx="22" fill="url(#c)" stroke="#2a3a7a"/>
<circle cx="55" cy="62" r="5" fill="#ef4444"/><circle cx="73" cy="62" r="5" fill="#f59e0b"/><circle cx="91" cy="62" r="5" fill="#22c55e"/>
<path d="M165 70 L235 96 V150 C235 190 205 212 165 228 C125 212 95 190 95 150 V96 Z" fill="url(#g)"/>
<path d="M135 150 l22 22 l40 -46" stroke="#fff" stroke-width="12" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
<circle cx="285" cy="62" r="9" fill="#f59e0b"/></svg></div></section>

<section class="sec" id="pipeline"><div class="eyebrow">How it works</div><h2>AI Detection &amp; Prevention Pipeline</h2>
<div class="grid g3">
<div class="card"><div class="ic">🧠</div><h3>1. Learn normal</h3><p>Isolation Forest / One-Class SVM is trained only on benign flows. Anything far from normal is an anomaly, so unseen attacks are caught.</p></div>
<div class="card"><div class="ic">📊</div><h3>2. Score 0-100</h3><p>Weighted model: anomaly magnitude, source/destination context, request rate, and port/payload rarity, calibrated by probability against normal traffic.</p></div>
<div class="card"><div class="ic">🛡️</div><h3>3. Prevent &amp; log</h3><p>Throttle, drop flow, or block IP automatically. Analysts can override. Every action is written to a tamper-evident hash-chained log.</p></div>
</div></section>

<section class="sec" id="perf"><div class="eyebrow">Performance</div><h2>Detection results (unseen attacks)</h2>
<div class="grid g4" id="stats"></div>
<div class="grid g2" style="margin-top:18px"><div class="card"><h3>Per attack type</h3><div id="per"></div></div>
<div class="card"><h3>Model comparison</h3><div id="cmp"></div></div></div></section>

<section class="sec" id="threats"><div class="eyebrow">Forensics</div><h2>Top malicious IPs &amp; analyst override</h2>
<div class="grid g2"><div class="card"><h3>Top malicious IPs</h3><table id="ips"></table></div>
<div class="card"><h3>Peak attack hours</h3><table id="hours"></table>
<h3 style="margin-top:22px">Log integrity</h3><p id="integ"></p>
<h3 style="margin-top:22px">Manual override</h3>
<p>Enter an IP and choose a decision (needs <code>python scripts/serve_dashboard.py</code>).</p>
<div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap"><input id="oip" placeholder="IP address" style="background:var(--panel2);border:1px solid #2a3a7a;color:var(--text);padding:9px;border-radius:8px">
<button class="btn s" onclick="ov('allow')">Allow</button><button class="btn s r" onclick="ov('block')">Block</button><button class="btn s" style="background:var(--panel2)" onclick="ov('clear')">Clear</button></div></div></div></section>

<section class="sec" id="viz"><div class="eyebrow">Analytics</div><h2>Anomaly visualizations</h2>
<div class="grid g2"><img src="../reports/figures/anomaly_clusters.png" alt="clusters"><img src="../reports/figures/threat_heatmap.png" alt="heatmap">
<img src="../reports/figures/timeseries.png" alt="timeseries"><img src="../reports/figures/score_distribution.png" alt="scores">
<img src="../reports/figures/decision_boundary.png" alt="decision boundary"><img src="../reports/figures/roc_curve.png" alt="roc">
<img src="../reports/figures/confusion_matrix.png" alt="confusion matrix"><img src="../reports/figures/detection_per_attack.png" alt="per attack"></div>
<p style="text-align:center;margin-top:22px"><a class="btn" href="../reports/forensic_report.md">Forensic report</a>
<a class="btn" style="background:var(--panel2)" href="../reports/periodic/">Daily / weekly reports</a></p></section>
<footer>ZeroShield AI IDS/IPS &middot; Information Security, Fall 2026 &middot; Complex Computing Problem</footer></div>
<div id="toast"></div>
<script>
const D=__DATA__;const M=D.metrics.iforest,S=D.summary;
const pct=x=>(x*100).toFixed(1)+'%';
const st=[["Detection accuracy",pct(M.detection_accuracy),"gr"],["False positive rate",pct(M.false_positive_rate),"or"],
["Threats detected",S.total_threats_detected.toLocaleString(),"red"],["Zero-day anomalies",S.zero_day_anomalies.toLocaleString(),"red"],
["Packets analyzed",S.total_packets_analyzed.toLocaleString(),""],["Speed",M.processing_speed_pps.toFixed(0)+" pkt/s",""],
["Avg response",M.avg_response_ms+" ms",""],["ROC AUC",M.roc_auc.toFixed(3),"gr"]];
document.getElementById('stats').innerHTML=st.map(s=>`<div class="card stat ${s[2]}"><b>${s[1]}</b><span>${s[0]}</span></div>`).join('');
document.getElementById('per').innerHTML=Object.entries(M.per_attack).map(([k,v])=>{const r=v.flow_detection_rate*100,c=r>=80?'var(--green)':r>=50?'var(--orange)':'var(--red)';
return `<div style="margin:10px 0"><div style="display:flex;justify-content:space-between;font-size:13px"><span>${k}</span><span>${r.toFixed(0)}%</span></div><div class="bar"><i style="width:${r}%;background:${c}"></i></div></div>`}).join('');
document.getElementById('cmp').innerHTML='<table><tr><th>Metric</th><th>Isolation Forest</th><th>One-Class SVM</th></tr>'+
[["Accuracy","detection_accuracy"],["FPR","false_positive_rate"],["Flow recall","recall"],["Macro recall / attack type","macro_recall_per_attack_type"]].map(([n,k])=>`<tr><td>${n}</td><td>${pct(D.metrics.iforest[k])}</td><td>${pct(D.metrics.ocsvm[k])}</td></tr>`).join('')+
`<tr><td>Speed (pkt/s)</td><td>${D.metrics.iforest.processing_speed_pps}</td><td>${D.metrics.ocsvm.processing_speed_pps}</td></tr></table>`;
document.getElementById('ips').innerHTML='<tr><th>IP</th><th>Flows</th><th>Max score</th><th></th></tr>'+S.top_malicious_ips.map(r=>
`<tr><td>${r.ip}</td><td>${r.flagged_flows}</td><td><span class="pill">${r.max_score.toFixed(1)}</span></td><td><button class="btn s" onclick="fill('${r.ip}')">Select</button></td></tr>`).join('');
document.getElementById('hours').innerHTML='<tr><th>Hour</th><th>Flagged flows</th></tr>'+S.peak_attack_hours.map(r=>`<tr><td>${r.hour}</td><td>${r.flagged_flows}</td></tr>`).join('');
document.getElementById('integ').innerHTML=S.log_integrity.ok?`<span class="ok">&#10003; VERIFIED</span> &mdash; ${S.log_integrity.entries.toLocaleString()} entries, hash chain intact`:`<span class="bad">&#10007; TAMPERED</span> ${S.log_integrity.message}`;
function fill(ip){document.getElementById('oip').value=ip}
function toast(t){const e=document.getElementById('toast');e.textContent=t;e.style.display='block';setTimeout(()=>e.style.display='none',3200)}
async function ov(decision){const ip=document.getElementById('oip').value.trim();if(!ip)return toast('Enter an IP');
try{const r=await fetch('/api/override',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,decision,analyst:'dashboard',reason:'manual override'})});
const j=await r.json();toast(j.ok?`Override recorded: ${decision} ${ip}`:'Error: '+j.error)}catch(e){toast('Start scripts/serve_dashboard.py to use overrides')}}
</script></body></html>"""


def build(metrics: dict, summary: dict, path=None):
    html = TEMPLATE
    for k, v in T.items():
        html = html.replace(f"__{k}__", v)
    html = html.replace("__DATA__", json.dumps({"metrics": metrics, "summary": summary}))
    path = path or ROOT / "dashboard" / "index.html"
    path.parent.mkdir(exist_ok=True)
    path.write_text(html)
    return path
