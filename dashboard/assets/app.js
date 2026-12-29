/* ZeroShield dashboard: interactions, animations (GSAP + ScrollTrigger + Lenis) */
(() => {
'use strict';
const D = window.IDS_DATA;
if (!D) { console.error('assets/data.js not found. Run: python -m scripts.evaluate'); return; }
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const rm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const hasG = !!window.gsap;
if (hasG && window.ScrollTrigger) gsap.registerPlugin(ScrollTrigger);
const anim = hasG && !rm;
const touch = matchMedia('(hover: none)').matches;
const M = () => D.metrics[model];
let model = 'iforest';

const ATTACKS = [['syn_flood', 'SYN flood'], ['port_scan', 'Port scan'], ['ssh_bruteforce', 'SSH brute force'],
  ['dns_tunneling', 'DNS tunnelling'], ['data_exfiltration', 'Data exfiltration'], ['c2_beacon', 'C2 beaconing']];
const utc = (ts, n = 8) => new Date(ts * 1000).toISOString().substr(11, n);
const h6 = s => { let h = 2166136261; for (const c of s) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); } return (h >>> 0).toString(16).padStart(8, '0').slice(0, 6); };

function toast(t) { const e = $('#toast'); e.textContent = t; e.classList.add('show'); clearTimeout(toast._t); toast._t = setTimeout(() => e.classList.remove('show'), 3200); }

/* number tween */
function setNum(el, to, dec = 0, suf = '', animate = true) {
  const from = el._v ?? 0; el._v = to;
  const render = v => { el.textContent = (dec ? v.toFixed(dec) : Math.round(v).toLocaleString()) + suf; };
  if (!animate || !anim) { render(to); return; }
  const o = { v: from };
  gsap.to(o, { v: to, duration: 1.5, ease: 'power3.out', onUpdate: () => render(o.v) });
}

/* ---------------- smooth scroll (Lenis) ---------------- */
let lenis = null;
if (!rm && window.Lenis) {
  lenis = new Lenis({ duration: 1.15, easing: t => Math.min(1, 1.001 - Math.pow(2, -10 * t)), smoothWheel: true });
  if (hasG && window.ScrollTrigger) {
    lenis.on('scroll', ScrollTrigger.update);
    gsap.ticker.add(t => lenis.raf(t * 1000));
    gsap.ticker.lagSmoothing(0);
  } else { const raf = t => { lenis.raf(t); requestAnimationFrame(raf); }; requestAnimationFrame(raf); }
}
function goTo(target) {
  const el = typeof target === 'string' ? $(target) : target; if (!el) return;
  if (lenis) lenis.scrollTo(el, { offset: target === '#top' ? 0 : -64, duration: 1.4 });
  else el.scrollIntoView({ behavior: 'smooth' });
}
$$('[data-scroll]').forEach(a => a.addEventListener('click', e => {
  const h = a.getAttribute('href'); if (h && h.startsWith('#')) { e.preventDefault(); goTo(h); $('#links').classList.remove('open'); $('#burger').setAttribute('aria-expanded', 'false'); }
}));
$('#burger').addEventListener('click', e => { const o = $('#links').classList.toggle('open'); e.currentTarget.setAttribute('aria-expanded', o); });
$('#toTop').addEventListener('click', () => goTo('#top'));

/* nav + progress */
const nav = $('#nav'), prog = $('#progress');
function onScroll() {
  const y = scrollY, max = document.documentElement.scrollHeight - innerHeight;
  nav.classList.toggle('scrolled', y > 30);
  prog.style.transform = 'scaleX(' + (max > 0 ? y / max : 0) + ')';
}
addEventListener('scroll', onScroll, { passive: true }); onScroll();

/* cursor glow + spotlight cards */
const glow = $('#glow');
if (!touch) {
  const gx = hasG ? gsap.quickTo(glow, 'x', { duration: .6, ease: 'power3' }) : null;
  const gy = hasG ? gsap.quickTo(glow, 'y', { duration: .6, ease: 'power3' }) : null;
  addEventListener('pointermove', e => {
    if (gx) { gx(e.clientX); gy(e.clientY); } else glow.style.transform = `translate(${e.clientX}px,${e.clientY}px)`;
    const c = e.target.closest && e.target.closest('.spot');
    if (c) { const r = c.getBoundingClientRect(); c.style.setProperty('--mx', e.clientX - r.left + 'px'); c.style.setProperty('--my', e.clientY - r.top + 'px'); }
  }, { passive: true });
} else glow.style.display = 'none';

/* magnetic buttons + tilt */
if (anim && !touch) {
  $$('.magnetic').forEach(b => {
    const qx = gsap.quickTo(b, 'x', { duration: .5, ease: 'power3' }), qy = gsap.quickTo(b, 'y', { duration: .5, ease: 'power3' });
    b.addEventListener('pointermove', e => { const r = b.getBoundingClientRect(); qx((e.clientX - r.left - r.width / 2) * .28); qy((e.clientY - r.top - r.height / 2) * .38); });
    b.addEventListener('pointerleave', () => { qx(0); qy(0); });
  });
}
function bindTilt(els, max = 8) {
  if (!anim || touch) return;
  els.forEach(el => {
    el.addEventListener('pointermove', e => {
      const r = el.getBoundingClientRect(), px = (e.clientX - r.left) / r.width - .5, py = (e.clientY - r.top) / r.height - .5;
      gsap.to(el, { rotationY: px * max, rotationX: -py * max, transformPerspective: 900, duration: .5, ease: 'power2.out' });
    });
    el.addEventListener('pointerleave', () => gsap.to(el, { rotationX: 0, rotationY: 0, duration: .8, ease: 'elastic.out(1,.6)' }));
  });
}

/* ---------------- hero ---------------- */
const IFm = D.metrics.iforest;
function heroStats() {
  const s = [['Accuracy', IFm.detection_accuracy * 100, 1, '%'], ['False positives', IFm.false_positive_rate * 100, 2, '%'],
    ['ROC AUC', IFm.roc_auc, 4, ''], ['Packets analysed', D.summary.total_packets_analyzed, 0, '']];
  $('#heroStats').innerHTML = s.map(x => `<div><b data-to="${x[1]}" data-dec="${x[2]}" data-suf="${x[3]}">0</b><span>${x[0]}</span></div>`).join('');
}
heroStats();
(function chips() {
  const best = [...D.events].filter(e => e.action === 'BLOCK_IP').sort((a, b) => b.score - a.score)[0] || D.events[0];
  if (best) { $('#chipScore').textContent = best.score.toFixed(1); $('#chipAct').textContent = best.action; $('#chipIp').textContent = best.src; }
  $('#chipMs').textContent = IFm.avg_response_ms + ' ms';
})();

function splitChars(el) {
  const walk = node => [...node.childNodes].forEach(n => {
    if (n.nodeType === 3) {
      const frag = document.createDocumentFragment();
      n.textContent.split(/(\s+)/).forEach(tok => {
        if (!tok) return;
        if (/^\s+$/.test(tok)) { frag.appendChild(document.createTextNode(' ')); return; }
        const w = document.createElement('span'); w.style.cssText = 'display:inline-block;white-space:nowrap';
        [...tok].forEach(ch => { const c = document.createElement('span'); c.className = 'ch'; c.textContent = ch; w.appendChild(c); });
        frag.appendChild(w);
      });
      n.replaceWith(frag);
    } else if (n.nodeType === 1) { if (/^(EM|U)$/.test(n.tagName)) n.classList.add('ch'); else walk(n); }
  });
  walk(el);
}
function splitWords(el) {
  const text = el.textContent.trim(); el.setAttribute('aria-label', text); el.textContent = '';
  text.split(/\s+/).forEach((w, i, a) => {
    const o = document.createElement('span'); o.className = 'w'; o.setAttribute('aria-hidden', 'true');
    const n = document.createElement('i'); n.textContent = w; o.appendChild(n); el.appendChild(o);
    if (i < a.length - 1) el.appendChild(document.createTextNode(' '));
  });
}
if (anim) splitChars($('#h1'));
$$('.split').forEach(h => { if (anim) splitWords(h); });

/* network canvas */
(function network() {
  const cv = $('#net'), ctx = cv.getContext('2d'); let W, H, dpr, nodes = [], packets = [], rings = [], mouse = { x: -999, y: -999 }, run = true, last = 0;
  const hero = $('.hero');
  function size() { dpr = Math.min(devicePixelRatio || 1, 2); W = cv.clientWidth; H = cv.clientHeight; cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); init(); }
  function mk(threat) { return { x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .32, vy: (Math.random() - .5) * .32, r: threat ? 3.4 : 1.6 + Math.random() * 1.6, threat, blocked: 0 }; }
  function init() { const n = W < 700 ? 34 : Math.round(Math.min(80, W * H / 15000)); nodes = Array.from({ length: n }, (_, i) => mk(i % 9 === 0)); packets = []; }
  addEventListener('resize', size); size();
  hero.addEventListener('pointermove', e => { const r = cv.getBoundingClientRect(); mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top; });
  hero.addEventListener('pointerleave', () => { mouse.x = mouse.y = -999; });
  new IntersectionObserver(es => { run = es[0].isIntersecting; if (run) requestAnimationFrame(frame); }).observe(hero);
  const LINK = 150;
  function frame(t) {
    if (!run) return; if (!rm) requestAnimationFrame(frame);
    const dt = Math.min((t - last) / 16.7 || 1, 3); last = t;
    ctx.clearRect(0, 0, W, H);
    for (const n of nodes) {
      n.x += n.vx * dt; n.y += n.vy * dt;
      if (n.x < -20) n.x = W + 20; if (n.x > W + 20) n.x = -20; if (n.y < -20) n.y = H + 20; if (n.y > H + 20) n.y = -20;
      const dx = n.x - mouse.x, dy = n.y - mouse.y, d = Math.hypot(dx, dy);
      if (d < 130) { n.x += dx / d * .6 * dt; n.y += dy / d * .6 * dt; }
      if (n.blocked > 0) { n.blocked -= dt; if (n.blocked <= 0) { n.threat = false; } }
    }
    ctx.lineWidth = 1;
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j], d = Math.hypot(a.x - b.x, a.y - b.y);
        if (d < LINK) { ctx.strokeStyle = `rgba(96,165,250,${(1 - d / LINK) * .22})`; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          if (!rm && Math.random() < .0009 * dt && packets.length < 22) packets.push({ a, b, p: 0, s: .012 + Math.random() * .016, bad: a.threat || b.threat }); }
      }
      const dm = Math.hypot(a.x - mouse.x, a.y - mouse.y);
      if (dm < 170) { ctx.strokeStyle = `rgba(34,211,238,${(1 - dm / 170) * .6})`; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke(); }
    }
    for (let i = packets.length - 1; i >= 0; i--) {
      const k = packets[i]; k.p += k.s * dt;
      if (k.p >= 1) { if (k.bad && !k.b.blocked && k.b.threat) { k.b.blocked = 140; rings.push({ x: k.b.x, y: k.b.y, r: 4, a: 1 }); } packets.splice(i, 1); continue; }
      const x = k.a.x + (k.b.x - k.a.x) * k.p, y = k.a.y + (k.b.y - k.a.y) * k.p;
      ctx.fillStyle = k.bad ? '#f87171' : '#67e8f9'; ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = 12;
      ctx.beginPath(); ctx.arc(x, y, 2.2, 0, 6.283); ctx.fill(); ctx.shadowBlur = 0;
    }
    for (const n of nodes) {
      const pulse = n.threat ? 1 + Math.sin(t / 260 + n.x) * .25 : 1;
      ctx.fillStyle = n.blocked > 0 ? '#64748b' : n.threat ? '#ef4444' : 'rgba(147,197,253,.85)';
      if (n.threat && n.blocked <= 0) { ctx.shadowColor = '#ef4444'; ctx.shadowBlur = 16; }
      ctx.beginPath(); ctx.arc(n.x, n.y, n.r * pulse, 0, 6.283); ctx.fill(); ctx.shadowBlur = 0;
    }
    for (let i = rings.length - 1; i >= 0; i--) { const r = rings[i]; r.r += 1.4 * dt; r.a -= .018 * dt; if (r.a <= 0) { rings.splice(i, 1); continue; }
      ctx.strokeStyle = `rgba(34,211,238,${r.a})`; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(r.x, r.y, r.r, 0, 6.283); ctx.stroke(); }
    if (Math.random() < .004 * dt) { const idx = Math.floor(Math.random() * nodes.length); if (!nodes[idx].threat && !nodes[idx].blocked) nodes[idx].threat = true; }
  }
  requestAnimationFrame(frame);
})();

/* hero mouse parallax */
if (anim && !touch) {
  const items = [...$$('.chip'), $('.shield-big')].map(el => ({ el, d: +(el.dataset.depth || (el.classList.contains('shield-big') ? 14 : 30)), x: gsap.quickTo(el, 'x', { duration: .9, ease: 'power3' }), y: gsap.quickTo(el, 'y', { duration: .9, ease: 'power3' }) }));
  $('.hero').addEventListener('pointermove', e => { const nx = e.clientX / innerWidth - .5, ny = e.clientY / innerHeight - .5; items.forEach(i => { i.x(-nx * i.d); i.y(-ny * i.d); }); });
}

/* ---------------- marquee ---------------- */
(function () {
  const words = ['SYN FLOOD', 'PORT SCAN', 'SSH BRUTE FORCE', 'DNS TUNNELLING', 'DATA EXFILTRATION', 'C2 BEACONING', 'ZERO-DAY', 'ANOMALY DETECTION'];
  const set = words.map(w => `<span>${w}</span>`).join('');
  $('#marquee .track').innerHTML = set + set;
})();

/* ---------------- pipeline ---------------- */
const STEPS = [
  ['Capture', 'Packets are read from a PCAP file or a live interface with Scapy. The same streaming code serves both.', 'ids/capture.py', '<path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>'],
  ['Clean & normalise', 'Corrupt and non-IP frames are dropped and counted. Fields are normalised and payload entropy is computed.', 'ids/capture.py', '<path d="M3 5h18l-7 8v6l-4-2v-4z"/>'],
  ['Feature engineering', 'Packets become flows in 10 s windows. Each flow gets 26 features: size and timing statistics, entropy, flags and fan-out context.', 'ids/features.py', '<path d="M5 20V10M12 20V4M19 20v-7"/>'],
  ['ML anomaly detection', 'Isolation Forest or One-Class SVM, trained on normal traffic only, flags anything far from normal behaviour.', 'ids/model.py', '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v5M12 12l-6 5M12 12l6 5"/>'],
  ['Threat scoring', 'A weighted model of anomaly, context, rate and rarity gives a 0-100 score and a class: Normal, Suspicious or Zero-Day.', 'ids/scoring.py', '<path d="M4 17a8 8 0 1 1 16 0"/><path d="M12 17l4-5"/>'],
  ['IPS response', 'Throttle, drop the flow or block the IP, with firewall rules generated. An analyst can override any decision.', 'ids/ips.py', '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>'],
  ['Tamper-evident logging', 'Every action goes into an HMAC hash-chained log. Forensic, daily and weekly reports are generated from it.', 'ids/logger.py', '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'],
];
$('#steps').innerHTML = STEPS.map((s, i) => `<div class="step"><span class="num">0${i + 1}</span><i class="node"></i>
  <div class="card glass spot"><div class="ico"><svg viewBox="0 0 24 24">${s[3]}</svg></div><h3>${s[0]}</h3><p>${s[1]}</p><span class="file">${s[2]}</span></div></div>`).join('');

/* ---------------- score lab ---------------- */
const W4 = D.config.w, COL4 = ['#3b82f6', '#22d3ee', '#f59e0b', '#a78bfa'];
const SL = [['A', 'Anomaly magnitude', 'ML score vs. normal'], ['C', 'Context', 'fan-out / fan-in'], ['R', 'Request rate', 'z-score vs. normal'], ['P', 'Rarity', 'port / payload']];
const vals = { A: .08, C: 0, R: 0, P: 0 };
$('#sliders').innerHTML = SL.map((s, i) => `<div class="slider"><div class="row"><span>${s[0]} &middot; ${s[1]}<small>${s[2]}</small></span><b id="v${s[0]}">0.00</b></div>
  <input type="range" min="0" max="1" step="0.01" value="${vals[s[0]]}" data-k="${s[0]}" style="--c:${COL4[i]}" aria-label="${s[1]}"></div>`).join('');
$('#labLegend').innerHTML = SL.map((s, i) => `<span><i style="background:${COL4[i]}"></i>${s[0]} &times; ${W4[i]}</span>`).join('');
$('#labStack').innerHTML = SL.map((s, i) => `<i id="st${s[0]}" style="background:${COL4[i]};width:0"></i>`).join('');
(function ticks() {
  const g = $('#gTicks'); let h = '';
  [[D.config.suspicious, 'Susp.'], [D.config.zero_day, 'Zero-day'], [D.config.block, 'Block']].forEach(([v, l]) => {
    const f = v / 100, a = Math.PI * (1 - f), c = Math.cos(a), s = Math.sin(a);
    h += `<line x1="${110 + 78 * c}" y1="${110 - 78 * s}" x2="${110 + 102 * c}" y2="${110 - 102 * s}" stroke="rgba(255,255,255,.45)" stroke-width="1.5"/><text x="${110 + 116 * c}" y="${110 - 116 * s + 3}" fill="#6b78a8" font-size="8" text-anchor="middle">${v}</text>`;
  });
  g.innerHTML = h;
})();
let shown = 0;
function labUpdate() {
  const sc = 100 * SL.reduce((a, s, i) => a + W4[i] * vals[s[0]], 0);
  SL.forEach((s, i) => { $('#v' + s[0]).textContent = vals[s[0]].toFixed(2); $('#st' + s[0]).style.width = (W4[i] * vals[s[0]] * 100) + '%'; });
  $$('#sliders input').forEach(r => r.style.setProperty('--p', (r.value * 100) + '%'));
  const cls = sc >= D.config.zero_day ? ['Zero-Day Threat', 'zd'] : sc >= D.config.suspicious ? ['Suspicious', 'susp'] : ['Normal', 'normal'];
  const act = sc >= D.config.block ? 'BLOCK_IP' : sc >= D.config.zero_day ? 'DROP_FLOW' : sc >= D.config.suspicious ? 'THROTTLE' : 'ALLOW';
  const b = $('#labClass'); b.textContent = cls[0]; b.className = 'class-badge ' + cls[1]; $('#labAct').textContent = act;
  $('#gFill').style.strokeDashoffset = 100 - sc;
  $('#gFill').style.transition = 'stroke-dashoffset .6s cubic-bezier(.2,.8,.2,1)';
  if (anim) { const o = { v: shown }; gsap.to(o, { v: sc, duration: .6, ease: 'power2.out', onUpdate: () => { $('#gNum').textContent = o.v.toFixed(1); } }); } else $('#gNum').textContent = sc.toFixed(1);
  shown = sc;
}
$('#sliders').addEventListener('input', e => { if (e.target.dataset.k) { vals[e.target.dataset.k] = +e.target.value; $$('#presets button').forEach(b => b.classList.remove('on')); labUpdate(); } });
$('#presets').innerHTML = D.presets.map((p, i) => `<button data-i="${i}" title="Real mean: ${p.score}">${p.name}</button>`).join('');
$('#presets').addEventListener('click', e => {
  const b = e.target.closest('button'); if (!b) return; const p = D.presets[+b.dataset.i];
  $$('#presets button').forEach(x => x.classList.toggle('on', x === b));
  const rs = $$('#sliders input'), tgt = { A: p.A, C: p.C, R: p.R, P: p.P };
  if (anim) gsap.to(vals, { ...tgt, duration: .7, ease: 'power3.out', onUpdate: () => { rs.forEach(r => r.value = vals[r.dataset.k]); labUpdate(); } });
  else { Object.assign(vals, tgt); rs.forEach(r => r.value = vals[r.dataset.k]); labUpdate(); }
});
labUpdate();

/* ---------------- results ---------------- */
const STATS = [['Detection accuracy', 'detection_accuracy', 100, 2, '%', 'green'], ['False positive rate', 'false_positive_rate', 100, 2, '%', 'orange'],
  ['Recall, all attack flows', 'recall', 100, 1, '%', 'cyan'], ['Zero-day recall per attack type', 'macro_recall_per_attack_type', 100, 1, '%', 'cyan'],
  ['Precision', 'precision', 100, 1, '%', 'green'], ['ROC AUC of threat score', 'roc_auc', 1, 4, '', 'green'],
  ['Packets per second', 'processing_speed_pps', 1, 0, '', ''], ['Response time', 'avg_response_ms', 1, 3, ' ms', '']];
const dotc = { green: '#22c55e', orange: '#f59e0b', cyan: '#22d3ee', '': '#3b82f6' };
$('#stats').innerHTML = STATS.map(s => `<div class="card glass spot stat tilt c-${s[5]}"><div class="k"><i style="background:${dotc[s[5]]}"></i>${s[5] ? '' : ''}${s[0]}</div><b data-k="${s[1]}" data-mul="${s[2]}" data-dec="${s[3]}" data-suf="${s[4]}">0</b></div>`).join('');
$('#per').innerHTML = ATTACKS.map(a => `<div class="bar-row"><div class="t"><span>${a[1]}</span><span data-r="${a[0]}">0%</span></div><div class="b"><i data-b="${a[0]}"></i></div></div>`).join('');
$('#cm').innerHTML = `<span></span><span class="lab-x">Predicted normal</span><span class="lab-x">Predicted threat</span>
  <span class="lab-y">Actual normal</span><div class="cell good"><b data-c="TN">0</b><small>True negative</small></div><div class="cell bad"><b data-c="FP">0</b><small>False positive</small></div>
  <span class="lab-y">Actual attack</span><div class="cell bad"><b data-c="FN">0</b><small>False negative</small></div><div class="cell good"><b data-c="TP">0</b><small>True positive</small></div>`;
function fillResults(animate) {
  const m = M();
  $$('#stats b').forEach(b => setNum(b, m[b.dataset.k] * +b.dataset.mul, +b.dataset.dec, b.dataset.suf, animate));
  ATTACKS.forEach(([k]) => {
    const r = m.per_attack[k].flow_detection_rate * 100, bar = $(`[data-b="${k}"]`), lab = $(`[data-r="${k}"]`);
    setNum(lab, r, 0, '%', animate);
    const c = r >= 80 ? 'linear-gradient(90deg,#22c55e,#86efac)' : r >= 50 ? 'linear-gradient(90deg,#f59e0b,#fcd34d)' : 'linear-gradient(90deg,#ef4444,#fca5a5)';
    bar.style.background = c;
    if (anim && animate) gsap.to(bar, { width: r + '%', duration: 1.3, ease: 'power3.out' }); else bar.style.width = r + '%';
  });
  const c = m.confusion; $$('#cm [data-c]').forEach(e => setNum(e, c[e.dataset.c], 0, '', animate));
  $('#cmNote').textContent = `${c.TP.toLocaleString()} attack flows caught, ${c.FN} missed. ${c.FP} false alarms out of ${(c.TN + c.FP).toLocaleString()} normal flows.`;
}
function movePill(btn) { const p = $('.seg-pill'); p.style.left = btn.offsetLeft + 'px'; p.style.width = btn.offsetWidth + 'px'; }
$('#modelSeg').addEventListener('click', e => {
  const b = e.target.closest('button'); if (!b) return; model = b.dataset.m;
  $$('#modelSeg button').forEach(x => x.classList.toggle('on', x === b)); movePill(b); fillResults(true);
  toast(model === 'iforest' ? 'Isolation Forest: lightest model, fewest false alarms' : 'One-Class SVM: catches almost everything, more false alarms');
});
addEventListener('load', () => movePill($('#modelSeg .on')));
addEventListener('resize', () => movePill($('#modelSeg .on')));
setTimeout(() => movePill($('#modelSeg .on')), 50);
fillResults(false);

/* timeline chart */
const cv = $('#chart'), cctx = cv.getContext('2d'), tip = $('#tip');
let chartP = anim ? 0 : 1, hov = -1, geo = null;
function drawChart() {
  const dpr = Math.min(devicePixelRatio || 1, 2), W = cv.clientWidth, H = cv.clientHeight;
  if (cv.width !== Math.round(W * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); }
  const c = cctx; c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, W, H);
  const T = D.timeline, pl = 44, pr = 44, pt = 12, pb = 30, iw = W - pl - pr, ih = H - pt - pb;
  const maxF = Math.max(...T.map(r => r[1])), sq = v => Math.sqrt(v / maxF);
  const X = i => pl + iw * i / (T.length - 1), YF = v => pt + ih * (1 - sq(v) * chartP), YS = v => pt + ih * (1 - v / 100 * chartP);
  c.font = '11px Inter,sans-serif'; c.fillStyle = '#6b78a8'; c.strokeStyle = 'rgba(255,255,255,.06)'; c.lineWidth = 1;
  [0, 10, 100, 500, maxF].forEach(v => { const y = pt + ih * (1 - sq(v)); c.beginPath(); c.moveTo(pl, y); c.lineTo(W - pr, y); c.stroke(); c.textAlign = 'right'; c.fillText(v >= 1000 ? (v / 1000).toFixed(1) + 'k' : v, pl - 8, y + 4); });
  c.textAlign = 'left'; [0, 50, 100].forEach(v => c.fillText(v, W - pr + 8, pt + ih * (1 - v / 100) + 4));
  c.textAlign = 'center'; const step = Math.ceil(T.length / 7);
  T.forEach((r, i) => { if (i % step === 0) c.fillText(utc(r[0], 5), X(i), H - 8); });
  const area = (idx, col1, col2) => {
    const g = c.createLinearGradient(0, pt, 0, pt + ih); g.addColorStop(0, col1); g.addColorStop(1, col2);
    c.beginPath(); c.moveTo(X(0), pt + ih); T.forEach((r, i) => c.lineTo(X(i), YF(r[idx]))); c.lineTo(X(T.length - 1), pt + ih); c.closePath(); c.fillStyle = g; c.fill();
    c.beginPath(); T.forEach((r, i) => i ? c.lineTo(X(i), YF(r[idx])) : c.moveTo(X(i), YF(r[idx]))); c.strokeStyle = col1; c.lineWidth = 1.6; c.stroke();
  };
  area(1, 'rgba(59,130,246,.85)', 'rgba(59,130,246,.03)'); area(2, 'rgba(239,68,68,.9)', 'rgba(239,68,68,.04)');
  c.beginPath(); T.forEach((r, i) => i ? c.lineTo(X(i), YS(r[3])) : c.moveTo(X(i), YS(r[3])));
  c.strokeStyle = '#f59e0b'; c.lineWidth = 2.2; c.shadowColor = '#f59e0b'; c.shadowBlur = 10; c.stroke(); c.shadowBlur = 0;
  if (hov >= 0) {
    c.strokeStyle = 'rgba(255,255,255,.3)'; c.setLineDash([4, 4]); c.beginPath(); c.moveTo(X(hov), pt); c.lineTo(X(hov), pt + ih); c.stroke(); c.setLineDash([]);
    [[YS(T[hov][3]), '#f59e0b'], [YF(T[hov][2]), '#ef4444'], [YF(T[hov][1]), '#3b82f6']].forEach(([y, col]) => { c.beginPath(); c.arc(X(hov), y, 5, 0, 6.283); c.fillStyle = '#070b1f'; c.fill(); c.strokeStyle = col; c.lineWidth = 2.4; c.stroke(); });
  }
  geo = { pl, iw, n: T.length, X };
}
cv.addEventListener('pointermove', e => {
  if (!geo) return; const r = cv.getBoundingClientRect(), x = e.clientX - r.left;
  const i = Math.max(0, Math.min(geo.n - 1, Math.round((x - geo.pl) / geo.iw * (geo.n - 1)))); hov = i; drawChart();
  const t = D.timeline[i]; tip.innerHTML = `<b>${utc(t[0], 5)} UTC</b><br>${t[1].toLocaleString()} flows<br><span style="color:#fca5a5">${t[2].toLocaleString()} flagged</span><br><span style="color:#fcd34d">max score ${t[3].toFixed(1)}</span>`;
  const cr = cv.parentElement.getBoundingClientRect(); tip.style.left = Math.min(e.clientX - cr.left + 16, cr.width - 150) + 'px'; tip.style.top = (e.clientY - cr.top - 30) + 'px'; tip.style.opacity = 1;
});
cv.addEventListener('pointerleave', () => { hov = -1; tip.style.opacity = 0; drawChart(); });
addEventListener('resize', drawChart);
drawChart();

/* ---------------- feed ---------------- */
const term = $('#term'); let ei = 0, filt = 'all', feedOn = false, feedT = null;
function evLine(e) {
  const zd = e.label === 'Zero-Day Threat', d = document.createElement('div');
  d.className = 'ev ' + (zd ? 'zd' : 'su');
  d.innerHTML = `<span class="ts">${utc(e.ts)}</span><span class="act">${e.action}</span><span class="src">${e.src}</span><span class="ar">&rarr;</span><span>${e.dst}:${e.dport}/${e.proto}</span><span class="sc">${e.score.toFixed(1)}</span>`;
  return d;
}
function addEv() {
  const list = D.events.filter(e => filt === 'all' || e.label === filt); if (!list.length) return;
  const e = list[ei++ % list.length], d = evLine(e); term.appendChild(d);
  while (term.children.length > 20) term.firstChild.remove();
  if (anim) gsap.from(d, { x: -24, opacity: 0, duration: .5, ease: 'power3.out' });
}
function feedReset() { term.innerHTML = ''; ei = 0; for (let i = 0; i < 12; i++) addEv(); }
$('#feedFilter').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; filt = b.dataset.f; $$('#feedFilter button').forEach(x => x.classList.toggle('on', x === b)); feedReset(); });
function feedStart() { if (feedT || rm) return; feedT = setInterval(() => { if (!term.matches(':hover')) addEv(); }, 700); }
function feedStop() { clearInterval(feedT); feedT = null; }
feedReset();
new IntersectionObserver(es => es[0].isIntersecting ? feedStart() : feedStop(), { threshold: .2 }).observe($('.term'));

const tops = D.summary.top_malicious_ips.slice(0, 8);
$('#ips').innerHTML = '<tr><th>IP address</th><th>Flows</th><th>Max score</th></tr>' + tops.map(r => `<tr class="row" data-ip="${r.ip}"><td class="mono">${r.ip}</td><td>${r.flagged_flows}</td><td><span class="pill-s">${r.max_score.toFixed(1)}</span></td></tr>`).join('');
$('#ips').addEventListener('click', e => { const r = e.target.closest('tr.row'); if (r) { $('#oip').value = r.dataset.ip; $('#oip').focus(); } });
const ph = D.summary.peak_attack_hours, pmax = Math.max(...ph.map(h => h.flagged_flows));
$('#hours').innerHTML = ph.map(h => `<div class="hr"><span class="mono">${h.hour.slice(5, 16)}</span><div class="b"><i data-w="${h.flagged_flows / pmax * 100}"></i></div><span>${h.flagged_flows}</span></div>`).join('');
const li = D.summary.log_integrity, iv = $('#integ');
iv.textContent = li.ok ? `\u2713 VERIFIED \u00b7 ${li.entries.toLocaleString()} entries` : '\u2717 TAMPERED'; if (!li.ok) iv.classList.add('bad');
(function chain() {
  const ev = D.events.slice(0, 7);
  $('#chain').innerHTML = ev.map((e, i) => `${i ? '<i class="lnk"></i>' : ''}<div class="blk">#${i}<br>${h6(e.src + e.ts + i)}</div>`).join('');
})();
function replayChain() {
  const bl = $$('#chain .blk'), ln = $$('#chain .lnk'); bl.forEach(b => b.classList.remove('ok')); ln.forEach(l => l.classList.remove('ok'));
  bl.forEach((b, i) => setTimeout(() => { b.classList.add('ok'); if (ln[i - 1]) ln[i - 1].classList.add('ok'); if (i === bl.length - 1) toast('Hash chain intact: every block links to the previous one'); }, 260 * (i + 1)));
}
$('#replayChain').addEventListener('click', replayChain);
window.ov = async function (decision) {
  const ip = $('#oip').value.trim(); if (!ip) return toast('Enter an IP address first');
  try {
    const r = await fetch('/api/override', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip, decision, analyst: 'dashboard', reason: 'manual override from dashboard' }) });
    const j = await r.json(); toast(j.ok ? `Override recorded in the secure log: ${decision} ${ip}` : 'Error: ' + j.error);
  } catch (e) { toast('Override needs the local server (python scripts/serve_dashboard.py); it is not available on the static web version'); }
};

/* ---------------- gallery ---------------- */
const FIGS = [['anomaly_clusters.png', 'Anomaly clusters (PCA)'], ['decision_boundary.png', 'Decision boundary learned from normal traffic'], ['threat_heatmap.png', 'Threat heat map: top source IPs over time'],
  ['roc_curve.png', 'ROC curve of the threat score'], ['timeseries.png', 'Traffic and threats over time'], ['confusion_matrix.png', 'Confusion matrix'],
  ['score_distribution.png', 'Threat score distribution'], ['detection_per_attack.png', 'Detection rate per attack type']];
$('#gallery').innerHTML = FIGS.map(f => `<figure class="shot"><img src="../reports/figures/${f[0]}" alt="${f[1]}" loading="lazy"><figcaption>${f[1]}</figcaption></figure>`).join('');
const lb = $('#lightbox');
$('#gallery').addEventListener('click', e => { const s = e.target.closest('.shot'); if (!s) return; $('img', lb).src = $('img', s).src; $('p', lb).textContent = $('figcaption', s).textContent; lb.classList.add('open'); lb.setAttribute('aria-hidden', 'false'); lenis && lenis.stop(); });
const closeLb = () => { lb.classList.remove('open'); lb.setAttribute('aria-hidden', 'true'); lenis && lenis.start(); };
lb.addEventListener('click', e => { if (e.target !== $('img', lb)) closeLb(); }); addEventListener('keydown', e => { if (e.key === 'Escape') closeLb(); });

/* ---------------- deliverables ---------------- */
const GH = 'https://github.com/Waniza-Khan/ai-ids-ips-zero-day';
const ICO = '<svg viewBox="0 0 24 24"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>';
const DELS = [
  ['Working prototype', 'Complete IDS/IPS in Python', 'A streaming pipeline: capture, features, ML detection, threat score, automated IPS, secure log, reports. Runs on PCAP files or a live interface.', [['GitHub repository', GH, 'open'], ['Core package ids/', GH + '/tree/main/ids', 'ids/'], ['Run scripts scripts/', GH + '/tree/main/scripts', 'scripts/']]],
  ['Dataset', 'Training and testing traffic', 'Two PCAPs generated with Scapy: benign-only training traffic (19,988 packets) and a 6-hour test capture (35,335 packets) with six attack types. Ground-truth labels are used for evaluation only.', [['train_normal.pcap', '../data/train_normal.pcap', '3.1 MB'], ['test_mixed.pcap', '../data/test_mixed.pcap', '5.6 MB'], ['labels.json', '../data/labels.json', 'truth']]],
  ['Visualizations', 'Anomalies and detection patterns', 'Cluster plot, decision boundary, time series, threat heat map, ROC curve, confusion matrix, score distribution and per-attack detection.', [['Open the analytics gallery', '#analytics', 'scroll'], ['All figures (folder)', '../reports/figures/', 'png']]],
  ['Performance evaluation report', 'Metrics and honest analysis', 'Accuracy, false positive rate, zero-day detection rate, speed, response time and log integrity for both models, with per-attack results and limitations.', [['Project report (PDF), section 6', '../docs/AI_IDS_IPS_Report.pdf', 'pdf'], ['performance_evaluation.md', '../reports/performance_evaluation.md', 'md'], ['metrics.json', '../reports/metrics.json', 'json']]],
  ['Documentation', 'Methodology and algorithms', 'Architecture, features, statistics, Isolation Forest and One-Class SVM, probability model, the weighted threat-scoring formula, IPS rules and the secure log design.', [['Project report (PDF)', '../docs/AI_IDS_IPS_Report.pdf', 'pdf'], ['Project report (Word)', '../docs/AI_IDS_IPS_Report.docx', 'docx'], ['README', '../README.md', 'md']]],
  ['Security recommendations', 'Improving enterprise posture', 'Eight recommendations: keep models current, human in the loop, protect log evidence, defence in depth, harden authentication, watch DNS and egress, integrate with the SOC, validate continuously.', [['Project report (PDF), section 9', '../docs/AI_IDS_IPS_Report.pdf', 'pdf'], ['Daily / weekly reports', '../reports/periodic/', 'md'], ['Forensic report', '../reports/forensic_report.md', 'md']]],
];
$('#dTabs').innerHTML = DELS.map((d, i) => `<button class="d-tab${i ? '' : ' on'}" data-i="${i}" role="tab"><span class="n">${i + 1}</span><span><b>${d[0]}</b><small>${d[1]}</small></span></button>`).join('');
function showDel(i, animate) {
  const d = DELS[i], p = $('#dPanel');
  p.innerHTML = `<span class="st">&#10003; Delivered</span><h3>${d[0]}</h3><p>${d[2]}</p><ul>${d[3].map(l => `<li><a href="${l[1]}" ${l[1].startsWith('#') ? 'data-scroll' : 'target="_blank" rel="noopener"'}>${ICO}${l[0]}<span>${l[2]}</span></a></li>`).join('')}</ul>`;
  $$('a[data-scroll]', p).forEach(a => a.addEventListener('click', e => { e.preventDefault(); goTo(a.getAttribute('href')); }));
  if (anim && animate) gsap.from(p.children, { y: 18, opacity: 0, duration: .5, stagger: .07, ease: 'power3.out' });
}
$('#dTabs').addEventListener('click', e => { const b = e.target.closest('.d-tab'); if (!b) return; $$('.d-tab').forEach(x => x.classList.toggle('on', x === b)); showDel(+b.dataset.i, true); });
showDel(0, false);

/* ---------------- team ---------------- */
const TEAM = [['Waniza Khan', '24BSSW079', 'WK'], ['Syeda Siddiqa', '24BSSW007', 'SS'], ['Mariam Memon', '24BSSW029', 'MM']];
$('#teamGrid').innerHTML = TEAM.map(t => `<div class="card glass spot member tilt"><div class="avatar">${t[2]}</div><h3>${t[0]}</h3><span class="roll">${t[1]}</span><p>BS(CS) &middot; Information Security<br>Fall 2026</p></div>`).join('');
bindTilt($$('.member'), 10); bindTilt($$('.stat'), 6);

/* ---------------- scroll animations ---------------- */
function scrollAnims() {
  const ST = ScrollTrigger;
  // hero intro
  const tl = gsap.timeline({ defaults: { ease: 'expo.out' } });
  tl.from('.nav', { y: -60, opacity: 0, duration: 1 }, 0)
    .from('.pill', { y: 20, opacity: 0, duration: .9 }, .15)
    .from('#h1 .ch', { yPercent: 115, rotate: 5, duration: 1.2, stagger: .018 }, .25)
    .fromTo('#h1 u', { '--u': 0 }, { '--u': 1, duration: 1.1, ease: 'power3.inOut' }, 1.1)
    .from('.hero .lead, .hero .cta, .hero-stats', { y: 30, opacity: 0, duration: 1, stagger: .12 }, .8)
    .from('.shield-stage', { scale: .6, opacity: 0, rotate: -10, duration: 1.6, ease: 'elastic.out(1,.7)' }, .5)
    .from('.rings i', { scale: .4, opacity: 0, duration: 1.4, stagger: .15 }, .4)
    .from('.chip', { y: 40, opacity: 0, scale: .8, duration: 1, stagger: .12 }, 1)
    .from('.scroll-cue', { opacity: 0, duration: 1 }, 1.8)
    .add(() => $$('.hero-stats b').forEach(b => setNum(b, +b.dataset.to, +b.dataset.dec, b.dataset.suf, true)), 1.0);
  // hero parallax
  gsap.to('.hero-copy', { yPercent: -14, ease: 'none', scrollTrigger: { trigger: '.hero', start: 'top top', end: 'bottom top', scrub: true } });
  gsap.to('.hero-visual', { yPercent: -26, ease: 'none', scrollTrigger: { trigger: '.hero', start: 'top top', end: 'bottom top', scrub: true } });
  gsap.to('#net', { yPercent: 18, ease: 'none', scrollTrigger: { trigger: '.hero', start: 'top top', end: 'bottom top', scrub: true } });
  gsap.to('.hero-fade', { opacity: .4, ease: 'none', scrollTrigger: { trigger: '.hero', start: 'top top', end: 'bottom top', scrub: true } });
  // generic parallax layers
  $$('.parallax').forEach(el => gsap.to(el, { yPercent: (+el.dataset.speed || .2) * 100, ease: 'none', scrollTrigger: { trigger: el.parentElement, start: 'top bottom', end: 'bottom top', scrub: true } }));
  // headings
  $$('.split').forEach(h => gsap.from($$('.w i', h), { yPercent: 110, duration: 1, stagger: .06, ease: 'expo.out', scrollTrigger: { trigger: h, start: 'top 85%' } }));
  $$('.eyebrow').forEach(el => gsap.from(el, { opacity: 0, letterSpacing: '.5em', duration: 1.1, ease: 'power3.out', scrollTrigger: { trigger: el, start: 'top 90%' } }));
  $$('.reveal').forEach(el => gsap.from(el, { y: 50, opacity: 0, duration: 1, ease: 'power3.out', scrollTrigger: { trigger: el, start: 'top 88%' } }));
  // pipeline
  gsap.to('.t-fill', { scaleY: 1, ease: 'none', scrollTrigger: { trigger: '#timeline', start: 'top 60%', end: 'bottom 70%', scrub: .4 } });
  $$('.step').forEach((s, i) => {
    const dir = i % 2 ? 1 : -1;
    gsap.from($('.card', s), { x: dir * 70, opacity: 0, duration: 1.1, ease: 'power3.out', scrollTrigger: { trigger: s, start: 'top 82%' } });
    gsap.fromTo($('.num', s), { y: 40 }, { y: -40, ease: 'none', scrollTrigger: { trigger: s, start: 'top bottom', end: 'bottom top', scrub: true } });
    ST.create({ trigger: s, start: 'top 62%', onEnter: () => s.classList.add('on'), onLeaveBack: () => s.classList.remove('on') });
  });
  // stats + bars
  ST.create({ trigger: '#stats', start: 'top 82%', once: true, onEnter: () => { fillResults(true); gsap.from('.stat', { y: 40, opacity: 0, duration: .9, stagger: .07, ease: 'power3.out' }); } });
  gsap.from('.cm .cell', { scale: .7, opacity: 0, stagger: .1, duration: .8, ease: 'back.out(1.7)', scrollTrigger: { trigger: '#cm', start: 'top 85%' } });
  ST.create({ trigger: '#chart', start: 'top 85%', once: true, onEnter: () => gsap.to({ p: 0 }, { p: 1, duration: 1.8, ease: 'power3.out', onUpdate() { chartP = this.targets()[0].p; drawChart(); } }) });
  ST.create({ trigger: '#hours', start: 'top 88%', once: true, onEnter: () => $$('#hours [data-w]').forEach((b, i) => gsap.to(b, { width: b.dataset.w + '%', duration: 1.2, delay: i * .1, ease: 'power3.out' })) });
  ST.create({ trigger: '#chain', start: 'top 88%', once: true, onEnter: replayChain });
  // gallery
  $$('.shot').forEach((s, i) => {
    gsap.from(s, { y: 70, opacity: 0, scale: .94, duration: 1, ease: 'power3.out', scrollTrigger: { trigger: s, start: 'top 92%' } });
  });
  // deliverables + team
  gsap.from('.d-tab', { x: -40, opacity: 0, stagger: .08, duration: .8, ease: 'power3.out', scrollTrigger: { trigger: '#dTabs', start: 'top 85%' } });
  gsap.from('.member', { y: 80, opacity: 0, rotationX: -25, transformPerspective: 900, stagger: .15, duration: 1.1, ease: 'power3.out', scrollTrigger: { trigger: '#teamGrid', start: 'top 85%' } });
  // footer
  gsap.fromTo('.foot-bg', { yPercent: 25 }, { yPercent: -10, ease: 'none', scrollTrigger: { trigger: '.footer', start: 'top bottom', end: 'bottom bottom', scrub: true } });
  gsap.from('.foot-grid > *', { y: 40, opacity: 0, stagger: .1, duration: .9, ease: 'power3.out', scrollTrigger: { trigger: '.foot-grid', start: 'top 92%' } });
  // scroll spy
  ['pipeline', 'lab', 'results', 'feed', 'analytics', 'deliver', 'team'].forEach(id => ST.create({ trigger: '#' + id, start: 'top 55%', end: 'bottom 55%',
    onToggle: s => { if (s.isActive) $$('#links a').forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#' + id)); } }));
  ST.create({ trigger: '.hero', start: 'top top', end: 'bottom 55%', onToggle: s => { if (s.isActive) $$('#links a').forEach(a => a.classList.remove('active')); } });
  addEventListener('load', () => ST.refresh());
}
if (anim && window.ScrollTrigger) scrollAnims();
else {
  fillResults(false); $$('.hero-stats b').forEach(b => setNum(b, +b.dataset.to, +b.dataset.dec, b.dataset.suf, false));
  $$('#hours [data-w]').forEach(b => b.style.width = b.dataset.w + '%'); replayChain();
}
if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => window.ScrollTrigger && ScrollTrigger.refresh());
})();
