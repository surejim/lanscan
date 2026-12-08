'use strict';
/* lanscan-web client. No inline scripts (strict CSP); all state-changing calls are POST with X-CSRF-Token.
   0.3.5 (M16): every text shown comes from window.I18N (/static/i18n.js, generated from assets/i18n/*.json). */

const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const csrf = () => { const m = document.querySelector('meta[name=csrf]'); return m ? m.content : ''; };
const p2 = n => String(n).padStart(2, '0');
const I18N = window.I18N || {};
/* text of `k` with {0}, {1}… filled in; a missing key shows the key */
function t(k, ...a) {
  const s = I18N[k];
  if (s == null) return k;
  return a.length ? s.replace(/\{(\d+)\}/g, (m, n) => (a[+n] != null ? a[+n] : m)) : s;
}
const tk = (prefix, code, fallback) => (I18N[prefix + code] != null ? I18N[prefix + code] : (fallback != null ? fallback : code));
function fmtT(ts, long) {
  const d = new Date(ts);
  return long ? `${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}` : `${p2(d.getHours())}:${p2(d.getMinutes())}`;
}
function fmtDT(ts) { const d = new Date(ts); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`; }
function toLocalInput(ts) { const d = new Date(ts); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}T${p2(d.getHours())}:${p2(d.getMinutes())}`; }
function show(el, on) { if (el) el.classList.toggle('hidden', !on); }
const lvName = l => tk('lv.', l in { crit: 1, warn: 1 } ? l : 'info');

let toastTimer = null;
function toast(msg, err) {
  let el = $('toast');
  if (!el) { el = document.createElement('div'); el.id = 'toast'; document.body.appendChild(el); }
  el.className = 'toast' + (err ? ' err' : '');
  el.textContent = msg;
  show(el, true);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => show(el, false), 3200);
}

class ApiError extends Error { constructor(msg, status, body) { super(msg); this.status = status; this.body = body; } }

async function handle(r) {
  let j = {};
  try { j = await r.json(); } catch (e) { j = {}; }
  if (r.status === 401) { location.href = '/login'; throw new ApiError(t('err.not_logged_in'), 401, j); }
  if (r.status === 403 && j.error === 'must_change_password') { location.href = '/settings#password'; throw new ApiError(j.reason, 403, j); }
  if (!r.ok) throw new ApiError(j.reason || j.error || ('HTTP ' + r.status), r.status, j);
  return j;
}
async function api(url) {
  return handle(await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }));
}
async function post(url, data) {
  return handle(await fetch(url, {
    method: 'POST', credentials: 'same-origin',
    headers: { 'X-CSRF-Token': csrf(), 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(data || {}),
  }));
}
async function logout() {
  try { await post('/logout'); } catch (e) { /* ignore */ }
  location.href = '/login';
}

const LV_CLS = { crit: 'lvl-crit', warn: 'lvl-warn', info: 'lvl-info' };

/* ------------------------------------------------------------------ 0.3.5 (F16.1): language switch */
function setLangCookie(v) { document.cookie = `lanscan_lang=${encodeURIComponent(v)}; Path=/; Max-Age=31536000; SameSite=Lax`; }
function initLang() {
  const sel = $('lang-sel');
  if (!sel) return;
  const cur = document.body.dataset.lang || 'zh-CN';
  sel.value = cur;
  sel.addEventListener('change', async () => {
    const v = sel.value;
    if (v === cur) return;
    // the login page only switches this browser; the other pages save ui_lang for the whole box
    if (document.body.dataset.page === 'login') { setLangCookie(v); location.reload(); return; }
    // the page reloads in the new language: unsaved settings would be lost, so ask first
    if (stDirty && !confirm(t('lang.dirty_confirm'))) { sel.value = cur; return; }
    try {
      await post('/api/lang', { lang: v });
      setLangCookie(v);
      stDirty = false; // already confirmed above; do not ask again on unload
      location.reload();
    } catch (e) {
      if (e.status === 409) { // read-only mode: this browser only
        setLangCookie(v);
        toast(t('lang.ro_not_saved'));
        setTimeout(() => location.reload(), 1500);
      } else { toast(t('lang.fail', e.message), true); sel.value = cur; }
    }
  });
}

/* ------------------------------------------------------------------ tab strips (settings page and, since 0.3.5, the main page) */
function tabKeys(strip, tabs, go) {
  strip.addEventListener('keydown', e => {
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    const live = tabs.filter(x => !x.disabled);
    const j = live.indexOf(tabs[i]);
    let n = null;
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') n = live[(j + 1) % live.length];
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') n = live[(j - 1 + live.length) % live.length];
    else if (e.key === 'Home') n = live[0];
    else if (e.key === 'End') n = live[live.length - 1];
    if (!n) return;
    e.preventDefault();
    n.focus(); go(n.dataset.tab);
  });
}
/* phones: keep the selected tab visible in a horizontally scrolling strip */
function keepTabVisible(strip, btn) {
  if (btn && strip.scrollWidth > strip.clientWidth) strip.scrollLeft = Math.max(0, btn.offsetLeft - (strip.clientWidth - btn.offsetWidth) / 2);
}

/* ------------------------------------------------------------------ range controls */
function rangeControl(ctlId, onChange) {
  const ctl = $(ctlId);
  const state = { from: Date.now() - 24 * 3600e3, to: Date.now(), hours: 24 };
  const from = ctl.querySelector('.from'), to = ctl.querySelector('.to');
  from.value = toLocalInput(state.from); to.value = toLocalInput(state.to);
  ctl.querySelectorAll('.range[data-h]').forEach(b => b.addEventListener('click', () => {
    ctl.querySelectorAll('.range').forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    state.hours = +b.dataset.h; state.to = Date.now(); state.from = state.to - state.hours * 3600e3;
    onChange(state);
  }));
  ctl.querySelector('.apply').addEventListener('click', () => {
    const f = new Date(from.value).getTime(), tt = new Date(to.value).getTime();
    if (!f || !tt) return toast(t('range.pick'), true);
    if (tt <= f) return toast(t('range.end_after_start'), true);
    ctl.querySelectorAll('.range').forEach(x => x.classList.remove('active'));
    state.hours = 0; state.from = f; state.to = tt;
    onChange(state);
  });
  state.refresh = () => { if (state.hours) { state.to = Date.now(); state.from = state.to - state.hours * 3600e3; } };
  return state;
}

/* ------------------------------------------------------------------ swimlane chart */
const LANE_H = 30, LANE_GAP = 8, PAD_L = 150, PAD_R = 14, PAD_T = 10, PAD_B = 26;
let seriesData = null, seriesRange = null;
/* F15.3: a dashed vertical line at the mouse with the time at the bottom; an overlay, the chart is not redrawn */
function seriesCursor(cv, mx, on) {
  const cur = $('cursor');
  if (!cur) return;
  if (!on || !seriesData) { show(cur, false); return; }
  const from = seriesData.from, to = seriesData.to, w = cv.clientWidth, h = cv.clientHeight;
  const ts = from + (mx - PAD_L) / (w - PAD_L - PAD_R) * (to - from);
  cur.style.left = (cv.offsetLeft + mx) + 'px';
  cur.style.top = (cv.offsetTop + PAD_T) + 'px';
  cur.style.height = (h - PAD_T - PAD_B) + 'px';
  $('cursor-t').textContent = fmtT(ts, (to - from) > 26 * 3600e3);
  show(cur, true);
}
function drawSeries() {
  const cv = $('chart'), tip = $('tip');
  if (!seriesData) return;
  const devs = seriesData.devices, pts = seriesData.points;
  show($('series-empty'), pts.length === 0);
  const dpr = window.devicePixelRatio || 1;
  const W = Math.max(cv.parentElement.clientWidth, 520);
  const H = PAD_T + Math.max(devs.length, 1) * (LANE_H + LANE_GAP) + PAD_B;
  cv.style.width = W + 'px'; cv.style.height = H + 'px';
  cv.width = W * dpr; cv.height = H * dpr;
  const ctx = cv.getContext('2d'); ctx.scale(dpr, dpr); ctx.clearRect(0, 0, W, H);
  const from = seriesData.from, to = seriesData.to, iw = W - PAD_L - PAD_R;
  const X = ts => PAD_L + (ts - from) / (to - from) * iw;
  const step = seriesData.step || 1800000;
  const lanes = [];
  devs.forEach((d, i) => {
    const yTop = PAD_T + i * (LANE_H + LANE_GAP), yMid = yTop + LANE_H / 2;
    lanes.push({ d, yTop });
    ctx.fillStyle = d.color; ctx.beginPath(); ctx.arc(14, yMid, 5, 0, 7); ctx.fill();
    ctx.fillStyle = '#dde3f0'; ctx.font = '12px "Microsoft YaHei", sans-serif';
    ctx.fillText((d.note || (d.random ? t('dev.random_paren') : d.vendor) || d.mac).slice(0, 14), 26, yMid - 1);
    ctx.fillStyle = '#8a93a8'; ctx.font = '11px monospace'; ctx.fillText(d.ip || '', 26, yMid + 12);
    ctx.strokeStyle = '#232c44'; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(PAD_L, yMid); ctx.lineTo(W - PAD_R, yMid); ctx.stroke();
    ctx.strokeStyle = d.color; ctx.lineWidth = 6; ctx.lineCap = 'round';
    for (let k = 0; k < pts.length; k++) {
      const p = pts[k];
      if (p.gap || !p.v || !p.v[d.mac]) continue;
      const next = pts[k + 1];
      const end = next ? Math.min(next.t, p.t + step) : Math.min(p.t + step, to);
      const x1 = Math.max(X(p.t), PAD_L), x2 = Math.min(X(end), W - PAD_R);
      if (x2 <= x1) continue;
      ctx.beginPath(); ctx.moveTo(x1, yMid); ctx.lineTo(x2, yMid); ctx.stroke();
    }
  });
  const longFmt = (to - from) > 26 * 3600e3;
  ctx.fillStyle = '#8a93a8'; ctx.font = '11px sans-serif'; ctx.lineWidth = 1;
  for (let k = 0; k < 8; k++) {
    const ts = from + (to - from) * k / 7, x = X(ts);
    ctx.fillText(fmtT(ts, longFmt), Math.min(Math.max(x - 18, PAD_L - 10), W - 70), H - 8);
    ctx.strokeStyle = '#232c44'; ctx.beginPath(); ctx.moveTo(x, PAD_T); ctx.lineTo(x, H - PAD_B); ctx.stroke();
  }
  drawMarks(ctx, lanes, X, W); // after the grid so markers stay on top
  cv.onmousemove = e => {
    const r = cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    seriesCursor(cv, mx, mx >= PAD_L && mx <= r.width - PAD_R && my >= PAD_T && my <= r.height - PAD_B);
    const hm = hitMark(mx, my);
    cv.style.cursor = hm ? 'pointer' : '';
    if (hm) {
      tip.textContent = markTip(hm); tip.classList.add('multi');
      tip.style.left = Math.max(0, Math.min(mx + 12, r.width - 340)) + 'px'; tip.style.top = (hm.y + 10) + 'px';
      show(tip, true); return;
    }
    tip.classList.remove('multi');
    const lane = lanes.find(l => my >= l.yTop - LANE_GAP / 2 && my <= l.yTop + LANE_H + LANE_GAP / 2);
    if (!lane || mx < PAD_L || !pts.length) { show(tip, false); return; }
    const ts = from + (mx - PAD_L) / (r.width - PAD_L - PAD_R) * (to - from);
    let best = null, bd = Infinity;
    pts.forEach(p => { const dd = Math.abs(p.t - ts); if (dd < bd) { bd = dd; best = p; } });
    if (!best) { show(tip, false); return; }
    const st = best.gap ? t('chart.no_data') : (best.v && best.v[lane.d.mac] ? t('state.online') : t('state.offline'));
    tip.textContent = t('chart.lane_tip', lane.d.note || t('dev.no_note'), lane.d.ip, lane.d.mac, fmtT(best.t, true), st);
    tip.style.left = Math.min(mx + 12, r.width - 320) + 'px'; tip.style.top = (lane.yTop - 2) + 'px';
    show(tip, true);
  };
  cv.onmouseleave = () => { show(tip, false); seriesCursor(cv, 0, false); };
  cv.onclick = e => {
    const r = cv.getBoundingClientRect(), hm = hitMark(e.clientX - r.left, e.clientY - r.top);
    if (!hm) { mkTapped = null; if (isTouch()) cv.onmousemove(e); return; }
    if (isTouch() && mkTapped !== hm.x + ':' + hm.y) { // first tap shows the tip, the second opens the event
      mkTapped = hm.x + ':' + hm.y; cv.onmousemove(e); return;
    }
    mkTapped = null; show(tip, false);
    // open the event the marker shape stands for: the most severe one, newest on ties
    const evs = hm.items.map(i => seriesData.events[i]).sort((a, b) => (MK_RANK[mkClass(b)] - MK_RANK[mkClass(a)]) || (b.t - a.t));
    openEvent(evs[0], cv);
  };
}
async function loadSeries() {
  seriesRange.refresh();
  const mk = marks.on ? (marks.user ? 2 : 1) : 0;
  try { seriesData = await api(`/api/series?from=${Math.round(seriesRange.from)}&to=${Math.round(seriesRange.to)}&marks=${mk}`); drawSeries(); renderEvents(); }
  catch (e) { toast(t('chart.series_fail', e.message), true); }
}
/* reload the chart only while its tab is shown (F15.1: a hidden tab loads when it is opened) */
function refreshSeries() { if (mTab === 'series') loadSeries(); }

/* ------------------------------------------------------------------ metric charts */
let metricData = null, metricRange = null;
/* F15.4: hover line, dots and a tip with the nearest sample. `tipFmt(p)` gives the values text. */
function metricOverlay(c) {
  const cell = c.parentElement;
  let o = cell.querySelector('.mhover');
  if (!o) {
    o = document.createElement('div'); o.className = 'mhover hidden'; o.setAttribute('aria-hidden', 'true');
    o.innerHTML = '<div class="cursor"></div><div class="mtip"></div>';
    cell.appendChild(o);
  }
  return o;
}
function metricHover(c, e) {
  const m = c._m, o = metricOverlay(c);
  if (!m || !m.data.length) { show(o, false); return; }
  const r = c.getBoundingClientRect(), mx = e.clientX - r.left;
  if (mx < m.padL || mx > m.W - m.padR) { show(o, false); return; }
  const ts = m.from + (mx - m.padL) / m.iw * (m.to - m.from);
  let lo = 0, hi = m.data.length - 1;
  while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (m.data[mid].t < ts) lo = mid; else hi = mid; }
  const p = Math.abs(m.data[lo].t - ts) <= Math.abs(m.data[hi].t - ts) ? m.data[lo] : m.data[hi];
  if (Math.abs(p.t - ts) > 3 * m.step) { show(o, false); return; } // no sample near here
  const x = m.X(p.t);
  const cur = o.querySelector('.cursor');
  cur.style.left = (c.offsetLeft + x) + 'px'; cur.style.top = (c.offsetTop + m.padT) + 'px'; cur.style.height = (m.H - m.padT - m.padB) + 'px';
  o.querySelectorAll('.mdot').forEach(d => d.remove());
  m.series.forEach((f, si) => {
    const d = document.createElement('span'); d.className = 'mdot';
    d.style.left = (c.offsetLeft + x) + 'px'; d.style.top = (c.offsetTop + m.Y(f(p))) + 'px'; d.style.background = m.colors[si];
    o.appendChild(d);
  });
  const tip = o.querySelector('.mtip');
  tip.textContent = `${fmtT(p.t, (m.to - m.from) > 26 * 3600e3)}  ${m.tipFmt(p)}`;
  show(o, true);
  const tw = tip.offsetWidth;
  tip.style.left = Math.max(0, Math.min(c.offsetLeft + x + 10, c.offsetLeft + m.W - tw)) + 'px';
  tip.style.top = (c.offsetTop + 2) + 'px';
}
function drawMetric(cid, series, colors, unit, src, tipFmt) {
  src = src || metricData;
  const c = $(cid), dpr = window.devicePixelRatio || 1, W = c.parentElement.clientWidth, H = 150;
  if (!W) return; // hidden tab: drawn when shown
  c.width = W * dpr; c.height = H * dpr; c.style.width = W + 'px';
  const ctx = c.getContext('2d'); ctx.scale(dpr, dpr); ctx.clearRect(0, 0, W, H);
  const data = src.points, from = src.from, to = src.to;
  const padL = 44, padR = 8, padT = 8, padB = 22, iw = W - padL - padR, ih = H - padT - padB;
  if (!data.length) { c._m = null; ctx.fillStyle = '#5a6378'; ctx.font = '12px sans-serif'; ctx.fillText(t('chart.range_empty'), padL, 30); return; }
  const vals = series.map(f => data.map(f));
  let vmax = 0; vals.forEach(v => v.forEach(x => { if (x > vmax) vmax = x; })); vmax = vmax > 0 ? vmax * 1.2 : 1;
  const X = ts => padL + (ts - from) / (to - from) * iw, Y = v => padT + ih - Math.min(v, vmax) / vmax * ih;
  const longFmt = (to - from) > 26 * 3600e3;
  ctx.strokeStyle = '#232c44'; ctx.fillStyle = '#8a93a8'; ctx.font = '10px sans-serif'; ctx.lineWidth = 1;
  for (let g = 0; g <= 4; g++) { const v = vmax * g / 4, y = Y(v); ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke(); if (g % 2 === 0) ctx.fillText((v >= 100 ? Math.round(v) : v.toFixed(1)) + unit, 4, y + 3); }
  for (let k = 0; k <= 4; k++) { const ts = from + (to - from) * k / 4; ctx.fillText(fmtT(ts, longFmt), Math.min(X(ts) - 16, W - 60), H - 6); }
  vals.forEach((v, si) => {
    const col = colors[si], grad = ctx.createLinearGradient(0, padT, 0, H - padB);
    grad.addColorStop(0, col + '55'); grad.addColorStop(1, col + '06');
    ctx.beginPath(); ctx.moveTo(X(data[0].t), Y(0));
    data.forEach((p, i) => ctx.lineTo(X(p.t), Y(v[i])));
    ctx.lineTo(X(data[data.length - 1].t), Y(0)); ctx.closePath(); ctx.fillStyle = grad; ctx.fill();
    ctx.beginPath(); data.forEach((p, i) => i ? ctx.lineTo(X(p.t), Y(v[i])) : ctx.moveTo(X(p.t), Y(v[i])));
    ctx.strokeStyle = col; ctx.lineWidth = 1.6; ctx.stroke();
  });
  const step = src.step || (data.length > 1 ? (data[data.length - 1].t - data[0].t) / (data.length - 1) : 60000);
  c._m = { data, from, to, padL, padR, padT, padB, W, H, iw, X, Y, series, colors, step, tipFmt: tipFmt || (p => series.map(f => f(p).toFixed(1) + unit).join(' / ')) };
  if (!c._hover) {
    c._hover = true;
    c.addEventListener('mousemove', e => metricHover(c, e));
    c.addEventListener('click', e => metricHover(c, e)); // phones: a tap shows the tip
    c.addEventListener('mouseleave', () => show(metricOverlay(c), false));
  }
  show(metricOverlay(c), false); // a redraw drops a stale tip
}
function drawMetrics() {
  if (!metricData) return;
  drawMetric('chart-cpu', [p => p.cpu], ['#ff6b6b'], '%', null, p => t('chart.tip_cpu', p.cpu.toFixed(1)));
  drawMetric('chart-mem', [p => p.mem], ['#ffd166'], '%', null, p => t('chart.tip_mem', p.mem.toFixed(1)));
  drawMetric('chart-net', [p => p.rx, p => p.tx], ['#3ddc97', '#5ea8ff'], '', null, p => t('chart.tip_net', p.rx.toFixed(1), p.tx.toFixed(1)));
  const last = metricData.points[metricData.points.length - 1];
  $('cpu-now').textContent = last ? last.cpu.toFixed(1) + '%' : '-';
  $('mem-now').textContent = last ? last.mem.toFixed(1) + '%' : '-';
  $('rx-now').textContent = last ? last.rx.toFixed(1) : '-';
  $('tx-now').textContent = last ? last.tx.toFixed(1) : '-';
}
async function loadMetrics() {
  metricRange.refresh();
  try { metricData = await api(`/api/metrics?from=${Math.round(metricRange.from)}&to=${Math.round(metricRange.to)}`); drawMetrics(); }
  catch (e) { toast(t('chart.metrics_fail', e.message), true); }
}

/* ------------------------------------------------------------------ 0.3.0: collapsible sections (F10.9 / F10.10) */
const folds = {};
function fold(id) {
  const root = $(id), head = root.querySelector('.fold-head'), body = root.querySelector('.fold-body');
  const set = open => {
    head.setAttribute('aria-expanded', open ? 'true' : 'false');
    body.classList.toggle('hidden', !open);
    head.querySelector('.fold-arrow').textContent = open ? '▾' : '▸';
    root.classList.toggle('open', open);
  };
  head.addEventListener('click', () => set(head.getAttribute('aria-expanded') !== 'true'));
  set(false); // folded on every page load; the state is not saved
  return { set, isOpen: () => head.getAttribute('aria-expanded') === 'true' };
}
let hlAlert = null;
function highlightAlert(id) {
  hlAlert = id;
  document.querySelectorAll('#alerts .alert.hl').forEach(x => x.classList.remove('hl'));
  const el = [...document.querySelectorAll('#alerts .alert')].find(x => x.dataset.aid === id);
  if (el) { el.classList.add('hl'); el.scrollIntoView({ behavior: 'smooth', block: 'center' }); }
  return !!el;
}

/* ------------------------------------------------------------------ 0.3.2: alert filter / export / clear (F12.1 – F12.5) */
const AKEY = 'lanscan.alertfilter';
const AL_DEFAULT = { lv: ['crit', 'warn', 'info'], status: 'open', type: '', q: '', r: 0, from: null, to: null };
let alState = Object.assign({}, AL_DEFAULT, { lv: AL_DEFAULT.lv.slice() });
let alItems = [], alRes = null, alSum = '', alBusy = false, alSeq = 0, idxRO = false, hlPending = false;
function loadAlState() {
  try { const v = JSON.parse(localStorage.getItem(AKEY) || 'null'); if (v && typeof v === 'object') alState = Object.assign(alState, v); } catch (e) { /* storage unavailable */ }
  if (!Array.isArray(alState.lv)) alState.lv = AL_DEFAULT.lv.slice();
}
function saveAlState() { try { localStorage.setItem(AKEY, JSON.stringify(alState)); } catch (e) { /* ignore */ } }
function alFiltered() {
  const s = alState;
  return (s.lv.length !== 3 && s.lv.length !== 0) || s.status !== 'open' || !!s.type || !!s.q.trim() || s.r !== 0;
}
/* time range as epoch ms: preset hours back from now, or the custom inputs */
function alRange() {
  if (alState.r > 0) return { from: Date.now() - alState.r * 3600e3, to: null };
  if (alState.r < 0) return { from: alState.from, to: alState.to };
  return { from: null, to: null };
}
function alParams() {
  const p = new URLSearchParams(), s = alState, rg = alRange();
  if (s.lv.length && s.lv.length < 3) p.set('level', s.lv.join(','));
  p.set('status', s.status || 'all');
  if (s.type) p.set('type', s.type);
  if (s.q.trim()) p.set('q', s.q.trim());
  if (rg.from) p.set('from', Math.round(rg.from));
  if (rg.to) p.set('to', Math.round(rg.to));
  return p;
}
const typeLabel = raw => (alRes && alRes.type_names && alRes.type_names[raw]) || raw;
function alDescribe() {
  const s = alState, v = [], rg = alRange();
  if (s.lv.length && s.lv.length < 3) v.push(t('al.cond_level', s.lv.map(lvName).join(t('common.list_sep'))));
  if (s.status) v.push(t('al.cond_status', s.status === 'open' ? t('astatus.open') : t('astatus.done')));
  if (s.type) v.push(t('al.cond_type', typeLabel(s.type)));
  if (s.q.trim()) v.push(t('al.cond_q', s.q.trim()));
  v.push(rg.from || rg.to ? t('al.cond_time', rg.from ? fmtDT(rg.from) : t('al.earliest'), rg.to ? fmtDT(rg.to) : t('al.now')) : t('al.cond_time_all'));
  return v.join(t('common.cond_sep'));
}
function renderAlertSum() {
  $('alerts-sum').innerHTML = alSum + (alFiltered() && alRes ? `<span class="al-flt">${esc(t('al.filtered', alRes.total))}</span>` : '');
}
function alertRow(a) {
  const lv = a.level in LV_CLS ? a.level : 'info', done = a.status !== 'open', hasDev = !!a.mac;
  const acts = done ? `<span class="hint">${a.status === 'recovered' ? t('astatus.recovered') : t('al.acked')}</span>` : `<button class="btn sm gray" data-id="${esc(a.id)}" data-act="ack" type="button">${t('al.ack')}</button>`
    + (hasDev && a.type_code !== 'offline' ? `<button class="btn sm gray" data-id="${esc(a.id)}" data-act="baseline" type="button">${t('al.to_baseline')}</button><button class="btn sm gray" data-id="${esc(a.id)}" data-act="ignore" type="button">${t('al.ignore')}</button>` : '');
  const dev = hasDev ? `<button class="lnk" type="button" data-open="${esc(a.mac)}" title="${esc(t('al.open_device'))}">${esc(a.mac)}</button>${a.name ? ` <button class="lnk" type="button" data-open="${esc(a.mac)}"><b>${esc(a.name)}</b></button>` : ''}` : '';
  return `<div class="alert${done ? ' done' : ''}" data-aid="${esc(a.id)}"><span class="lvl ${LV_CLS[lv]}">${lvName(lv)}</span><span class="txt">${fmtDT(a.t)} [${esc(a.type_name || a.type)}] ${esc(a.ip)} ${dev} ${esc(a.vendor)}${a.extra ? ' — ' + esc(a.extra) : ''}</span>${a.count > 1 ? `<span class="hint">×${a.count}</span>` : ''}<span class="acts">${acts}</span></div>`;
}
function renderAlerts() {
  const s = alState;
  document.querySelectorAll('#al-filters [data-lv]').forEach(b => { const on = s.lv.includes(b.dataset.lv); b.classList.toggle('active', on); b.setAttribute('aria-pressed', on ? 'true' : 'false'); });
  document.querySelectorAll('.al-rg [data-r]').forEach(b => b.classList.toggle('active', +b.dataset.r === s.r));
  $('al-apply').classList.toggle('active', s.r < 0);
  $('al-status').value = s.status;
  if (document.activeElement !== $('al-q')) $('al-q').value = s.q;
  if (alRes) {
    const types = alRes.types || [];
    $('al-type').innerHTML = `<option value="">${esc(t('idx.f_type_all'))}</option>` + [...new Set(types.concat(s.type ? [s.type] : []))].map(x => `<option value="${esc(x)}">${esc(typeLabel(x))}</option>`).join('');
    $('al-type').value = s.type;
    $('al-info').textContent = t('al.info', alRes.total, alRes.open) + (alItems.length < alRes.total ? t('al.info_shown', alItems.length) : '');
    const cl = $('al-clear');
    cl.disabled = idxRO || !alRes.open;
    cl.title = idxRO ? t('al.clear_ro') : alRes.open ? t('al.clear_tip', alRes.open) : t('al.clear_none');
    $('al-export').disabled = !alRes.total;
  }
  $('alerts').innerHTML = alItems.length ? alItems.map(alertRow).join('') : `<div class="empty">${esc(alFiltered() ? t('al.empty_filtered') : t('al.empty'))}</div>`;
  show($('al-more'), !!alRes && alItems.length < alRes.total);
  renderAlertSum();
  if (hlAlert) {
    const found = highlightAlert(hlAlert);
    if (hlPending && !found) toast(t('al.not_in_filter'));
    hlPending = false;
  }
}
/* reset = start from the first page; otherwise reload as many rows as are shown (auto refresh) */
async function loadAlerts(reset) {
  const seq = ++alSeq, p = alParams();
  p.set('offset', 0); p.set('limit', reset ? 100 : Math.min(500, Math.max(100, alItems.length)));
  try {
    const j = await api('/api/alerts?' + p);
    if (seq !== alSeq) return; // a newer request is on its way
    alRes = j; alItems = j.items;
    renderAlerts();
  } catch (e) { if (seq === alSeq) $('al-info').textContent = t('al.load_fail', e.message); }
}
async function moreAlerts() {
  const p = alParams(); p.set('offset', alItems.length); p.set('limit', 100);
  try { const j = await api('/api/alerts?' + p); alRes = j; alItems = alItems.concat(j.items); renderAlerts(); } catch (e) { toast(t('common.load_fail', e.message), true); }
}
function alChanged() { saveAlState(); loadAlerts(true); }
async function alExport() {
  const b = $('al-export'); b.disabled = true;
  try {
    const r = await fetch('/api/alerts/export?' + alParams(), { credentials: 'same-origin' });
    if (!r.ok) { let j = {}; try { j = await r.json(); } catch (e) { /* not json */ } throw new Error(j.reason || j.error || ('HTTP ' + r.status)); }
    const m = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
    const url = URL.createObjectURL(await r.blob());
    const a = document.createElement('a'); a.href = url; a.download = m ? m[1] : 'lanscan-alerts.csv';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    toast(t('al.exported', alRes ? alRes.total : ''));
  } catch (e) { toast(t('al.export_fail', e.message), true); }
  b.disabled = !alRes || !alRes.total;
}
async function alClear() {
  if (!alRes || !alRes.open || alBusy) return;
  const r = alRes;
  if (!confirm(t('al.clear_confirm', r.open, r.open_crit, r.open_warn, r.open_info, alDescribe()))) return;
  alBusy = true;
  try {
    const body = {};
    alParams().forEach((v, k) => { body[k] = v; });
    const j = await post('/api/alerts/ack-all', body);
    toast(t('al.cleared', j.acked));
  } catch (e) { toast(t('al.clear_fail', e.message), true); }
  alBusy = false;
  loadIndex(); refreshSeries(); loadAlerts(true);
}
function initAlerts() {
  loadAlState();
  if (alState.r < 0) { if (alState.from) $('al-from').value = toLocalInput(alState.from); if (alState.to) $('al-to').value = toLocalInput(alState.to); }
  document.querySelectorAll('#al-filters [data-lv]').forEach(b => b.addEventListener('click', () => {
    const l = b.dataset.lv, s = alState;
    s.lv = s.lv.includes(l) ? s.lv.filter(x => x !== l) : s.lv.concat([l]);
    if (!s.lv.length) s.lv = AL_DEFAULT.lv.slice(); // none selected = all
    alChanged();
  }));
  $('al-status').addEventListener('change', e => { alState.status = e.target.value; alChanged(); });
  $('al-type').addEventListener('change', e => { alState.type = e.target.value; alChanged(); });
  let qt = null;
  $('al-q').addEventListener('input', e => { clearTimeout(qt); qt = setTimeout(() => { alState.q = e.target.value; alChanged(); }, 500); });
  document.querySelectorAll('.al-rg [data-r]').forEach(b => b.addEventListener('click', () => { alState.r = +b.dataset.r; alState.from = alState.to = null; alChanged(); }));
  $('al-apply').addEventListener('click', () => {
    const f = $('al-from').value ? new Date($('al-from').value).getTime() : null, tt = $('al-to').value ? new Date($('al-to').value).getTime() : null;
    if (!f && !tt) { toast(t('al.pick_time'), true); return; }
    if (f && tt && f > tt) { toast(t('al.start_after_end'), true); return; }
    alState.r = -1; alState.from = f; alState.to = tt; alChanged();
  });
  $('al-reset').addEventListener('click', () => { alState = Object.assign({}, AL_DEFAULT, { lv: AL_DEFAULT.lv.slice() }); $('al-from').value = $('al-to').value = ''; $('al-q').value = ''; alChanged(); });
  $('al-more').addEventListener('click', moreAlerts);
  $('al-export').addEventListener('click', alExport);
  $('al-clear').addEventListener('click', alClear);
  $('alerts').addEventListener('click', e => { const o = e.target.closest('[data-open]'); if (o) openDrawer(o.dataset.open, o); });
}

/* ------------------------------------------------------------------ 0.3.0: baseline dialogs (F10.1 – F10.8) */
let blMode = null, blData = null, blReturn = null, blBusy = false;
const blSel = new Set();
function blRows() { return blData ? (blMode === 'base' ? blData.baseline : blData.outside) : []; }
function renderBaseline() {
  if (!blData) return;
  const rows = blRows(), ro = blData.read_only, base = blMode === 'base';
  const c = blData.counts;
  $('bl-title').textContent = base ? t('bl.title_base', c.baseline, c.baseline_online) : t('bl.title_out', c.outside, c.outside_online);
  $('bl-tcol').textContent = base ? t('col.last_seen') : t('bl.col_first_last');
  const selectable = rows.filter(d => !d.self);
  [...blSel].forEach(m => { if (!selectable.some(d => d.mac === m)) blSel.delete(m); });
  const roTip = ro ? t('common.ro_reason', blData.read_only_reason) : '';
  $('bl-body').innerHTML = rows.length ? rows.map(d => {
    const ck = d.self ? '' : `<input type="checkbox" class="bl-ck" data-mac="${esc(d.mac)}" aria-label="${esc(t('bl.select', d.name))}"${blSel.has(d.mac) ? ' checked' : ''}${ro ? ' disabled' : ''}>`;
    const nm = d.known ? `<button class="lnk" type="button" data-open="${esc(d.mac)}">${esc(d.name)}</button>` : `<span class="hint">${esc(d.name)}</span>`;
    // F11.1: offline rows outside the baseline show when they were last seen, like the baseline list
    const lastSeen = base || !d.online;
    const now = d.online && lastSeen;
    const tt = lastSeen ? (d.online ? t('bl.now') : d.last_seen_ms ? fmtDT(d.last_seen_ms) : '—') : (d.first_seen_ms ? fmtDT(d.first_seen_ms) : '—');
    const sub = `<div class="m-only hint">${esc(d.ip)} · ${esc(d.mac)} ${esc(vendorShort(d.vendor))}<br>${esc(lastSeen ? t('col.last_seen') : t('bl.first_seen'))}: ${esc(tt)}</div>`;
    const st = (d.online ? `<span class="badge b-ok">${t('state.online')}</span>` : `<span class="badge b-rand">${t('state.offline')}</span>`)
      + (d.self ? `<span class="badge b-self">${t('dev.self')}</span>` : '') + (d.gateway ? `<span class="badge b-self">${t('dev.gateway')}</span>` : '');
    const act = d.self ? `<span class="hint" title="${esc(t('bl.self_tip'))}">—</span>`
      : `<button class="btn sm gray bl-one" type="button" data-mac="${esc(d.mac)}"${ro ? ` disabled title="${esc(roTip)}"` : ''}>${base ? t('bl.remove_one') : t('al.to_baseline')}</button>`;
    return `<tr><td class="ck">${ck}</td><td>${typeIcon(d)}</td><td class="note">${nm}${sub}</td><td class="m-hide">${esc(d.ip)}</td><td class="m-hide">${esc(d.mac)}</td>`
      + `<td class="m-hide">${vendorBadge(d)}<span class="vt">${esc(d.vendor)}</span></td><td>${st}</td><td class="m-hide">${now ? `<span class="hint">${t('bl.now')}</span>` : !base && !d.online ? `<span class="hint">${t('col.last_seen')}</span> ${esc(tt)}` : esc(tt)}</td><td>${act}</td></tr>`;
  }).join('') : `<tr><td colspan="9" class="empty">${t('bl.empty')}</td></tr>`;
  updateBlBar();
}
/* toolbar + select-all state only, so ticking a box does not re-render rows (keeps keyboard focus) */
function updateBlBar() {
  if (!blData) return;
  const rows = blRows(), ro = blData.read_only, base = blMode === 'base', selectable = rows.filter(d => !d.self);
  const roTip = ro ? t('common.ro_reason', blData.read_only_reason) : '';
  document.querySelectorAll('#bl-body .bl-ck').forEach(c => { c.checked = blSel.has(c.dataset.mac); });
  const all = $('bl-all');
  all.disabled = ro || !selectable.length;
  all.checked = selectable.length > 0 && selectable.every(d => blSel.has(d.mac));
  all.indeterminate = blSel.size > 0 && !all.checked;
  const b = $('bl-act');
  b.textContent = base ? t('bl.remove_sel', blSel.size) : t('bl.add_sel', blSel.size);
  b.disabled = ro || blSel.size === 0 || blBusy;
  b.title = roTip;
  b.className = base ? 'btn red' : 'btn';
  $('bl-hint').textContent = ro ? '⛔ ' + roTip : base ? t('bl.hint_base') : t('bl.hint_out');
}
async function refreshBaseline() {
  if (!blMode || blBusy) return;
  try { blData = await api('/api/baseline'); renderBaseline(); } catch (e) { toast(t('common.load_fail', e.message), true); }
}
async function openBaseline(mode, from) {
  blMode = mode; blReturn = from || null; blSel.clear(); blData = null;
  $('bl-body').innerHTML = `<tr><td colspan="9" class="empty">${t('common.loading')}</td></tr>`;
  show($('bl-bg'), true); show($('bl-modal'), true); $('bl-modal').focus();
  await refreshBaseline();
}
function closeBaseline() {
  if (!blMode) return;
  blMode = null; show($('bl-modal'), false); show($('bl-bg'), false);
  if (blReturn) blReturn.focus();
}
async function blApply(macs) {
  const base = blMode === 'base';
  const n = macs.length;
  if (!confirm(base ? t('bl.confirm_remove', n) : t('bl.confirm_add', n))) return;
  blBusy = true; renderBaseline();
  try {
    const r = await post('/api/baseline', { action: base ? 'remove' : 'add', macs: macs.join(',') });
    let msg = base ? t('bl.removed', r.changed) : t('bl.added', r.changed) + (r.acked_alerts ? t('bl.auto_acked', r.acked_alerts) : '');
    if (r.skipped && r.skipped.length) msg += t('bl.skipped', r.skipped.length, r.skipped.map(x => x.reason).filter((v, i, a) => a.indexOf(v) === i).join(t('common.list_sep')));
    toast(msg);
    macs.forEach(m => blSel.delete(m));
  } catch (e) { toast(t('common.op_fail', e.message), true); }
  blBusy = false;
  await refreshBaseline();
  loadIndex(); refreshSeries();
}
function initBaseline() {
  $('bl-close').addEventListener('click', closeBaseline);
  $('bl-bg').addEventListener('click', closeBaseline);
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && blMode && !drMac) closeBaseline(); });
  $('bl-all').addEventListener('change', e => { blRows().filter(d => !d.self).forEach(d => { if (e.target.checked) blSel.add(d.mac); else blSel.delete(d.mac); }); updateBlBar(); });
  $('bl-body').addEventListener('change', e => { const c = e.target.closest('.bl-ck'); if (!c) return; if (c.checked) blSel.add(c.dataset.mac); else blSel.delete(c.dataset.mac); updateBlBar(); });
  $('bl-body').addEventListener('click', e => {
    const one = e.target.closest('.bl-one');
    if (one) { blApply([one.dataset.mac]); return; }
    const o = e.target.closest('[data-open]');
    if (o) { const ret = blReturn; closeBaseline(); openDrawer(o.dataset.open, ret); }
  });
  $('bl-act').addEventListener('click', () => { if (blSel.size) blApply([...blSel]); });
}

/* ------------------------------------------------------------------ 0.3.0: chart change markers (F10.12) */
const MKEY = 'lanscan.chartmarks';
let marks = { on: true, user: false }, mkHits = [], mkTapped = null;
function loadMarks() { try { const v = JSON.parse(localStorage.getItem(MKEY) || 'null'); if (v) marks = { on: v.on !== false, user: !!v.user }; } catch (e) { /* storage unavailable: defaults */ } }
function saveMarks() { try { localStorage.setItem(MKEY, JSON.stringify(marks)); } catch (e) { /* ignore */ } }
function initMarks() {
  loadMarks();
  $('mk-on').checked = marks.on; $('mk-user').checked = marks.user; $('mk-user').disabled = !marks.on;
  $('mk-on').addEventListener('change', e => { marks.on = e.target.checked; $('mk-user').disabled = !marks.on; saveMarks(); loadSeries(); });
  $('mk-user').addEventListener('change', e => { marks.user = e.target.checked; saveMarks(); loadSeries(); });
  $('events-body').addEventListener('click', e => { const r = e.target.closest('[data-ev]'); if (r) openEvent(seriesData.events[+r.dataset.ev], r); });
}
const MK_RANK = { crit: 5, down: 4, warn: 3, chg: 2, info: 2, ok: 1, usr: 0 };
function mkClass(ev) {
  if (ev.kind === 'user') return 'usr';
  if (ev.kind === 'change') return 'chg';
  if (ev.kind === 'presence') return ev.level === 'ok' ? 'ok' : 'down';
  return ev.level === 'crit' ? 'crit' : ev.level === 'warn' ? 'warn' : 'info';
}
const MK_SYM = { usr: '◇', chg: '◆', ok: '●', down: '●', crit: '▲', warn: '▲', info: '▲' };
const MK_COLOR = { crit: '#ff5c5c', warn: '#ffc542', info: '#5aa9ff', down: '#ff5c5c', ok: '#3ddc84', usr: '#dde3f0' };
function drawMark(ctx, cls, x, y, r, laneColor) {
  ctx.save();
  ctx.lineWidth = 1.5; ctx.strokeStyle = '#0f1524';
  ctx.fillStyle = cls === 'chg' ? laneColor : MK_COLOR[cls];
  ctx.beginPath();
  if (cls === 'chg' || cls === 'usr') { ctx.moveTo(x, y - r); ctx.lineTo(x + r, y); ctx.lineTo(x, y + r); ctx.lineTo(x - r, y); ctx.closePath(); }
  else if (cls === 'ok' || cls === 'down') { ctx.arc(x, y, r * 0.85, 0, 7); }
  else { ctx.moveTo(x, y - r); ctx.lineTo(x + r, y + r * 0.8); ctx.lineTo(x - r, y + r * 0.8); ctx.closePath(); }
  if (cls === 'usr') { ctx.fillStyle = '#141b2b'; ctx.fill(); ctx.strokeStyle = MK_COLOR.usr; ctx.stroke(); }
  else { ctx.fill(); ctx.stroke(); if (cls === 'chg') { ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 1; ctx.stroke(); } }
  ctx.restore();
}
function evDevName(mac) { const d = seriesData && seriesData.devices.find(x => x.mac === mac); return d ? (d.note || (d.random ? t('dev.random_paren') : d.vendor) || mac) : mac; }
function isTouch() { return matchMedia('(pointer: coarse)').matches || window.innerWidth < 768; }
function drawMarks(ctx, lanes, X, W) {
  mkHits = [];
  const evs = (seriesData && seriesData.events) || [];
  if (!marks.on || !evs.length) return;
  const r = isTouch() ? 6 : 5;
  lanes.forEach(l => {
    const mine = evs.map((e, i) => ({ e, i })).filter(x => x.e.mac === l.d.mac).map(x => ({ e: x.e, i: x.i, x: Math.min(Math.max(X(x.e.t), PAD_L), W - PAD_R) })).sort((a, b) => a.x - b.x);
    const yMid = l.yTop + LANE_H / 2;
    let cl = null;
    const flush = () => {
      if (!cl) return;
      const top = cl.items.reduce((a, b) => (MK_RANK[mkClass(b.e)] > MK_RANK[mkClass(a.e)] ? b : a));
      const cx = cl.items.reduce((s, it) => s + it.x, 0) / cl.items.length;
      drawMark(ctx, mkClass(top.e), cx, yMid, r, l.d.color);
      if (cl.items.length > 1) { ctx.fillStyle = '#dde3f0'; ctx.font = 'bold 10px sans-serif'; ctx.fillText(String(cl.items.length), cx + r + 1, yMid - r + 2); }
      mkHits.push({ x: cx, y: yMid, r: r + 4, items: cl.items.map(it => it.i) });
      cl = null;
    };
    mine.forEach(it => { if (cl && it.x - cl.x0 < 8) cl.items.push(it); else { flush(); cl = { x0: it.x, items: [it] }; } });
    flush();
  });
}
function hitMark(mx, my) { return mkHits.find(h => Math.abs(mx - h.x) <= h.r && Math.abs(my - h.y) <= h.r) || null; }
function markTip(h) {
  const evs = h.items.map(i => seriesData.events[i]).sort((a, b) => b.t - a.t);
  const lines = evs.slice(0, 10).map(e => `${fmtT(e.t, true)}　${MK_SYM[mkClass(e)]} ${e.text}`);
  if (evs.length > 10) lines.push(t('chart.more_marks', evs.length - 10));
  return `${evDevName(evs[0].mac)}\n` + lines.join('\n');
}
/* F15.1: an alert marker opens the 告警 tab with that alert highlighted; a change marker opens the device's changes */
function openEvent(ev, from) {
  if (!ev) return;
  if (ev.kind === 'alert' || ev.kind === 'presence') {
    hlAlert = ev.alert_id || null;
    hlPending = !!hlAlert;
    mShow('alerts');
  } else openDrawer(ev.mac, from, 'changes');
}
function renderEvents() {
  const evs = (seriesData && seriesData.events) || [];
  show($('fold-events'), marks.on);
  show($('mk-legend'), marks.on);
  show($('mk-trunc'), !!(marks.on && seriesData && seriesData.events_truncated));
  $('events-sum').textContent = `(${evs.length})`;
  const order = evs.map((e, i) => i).sort((a, b) => evs[b].t - evs[a].t);
  $('events-body').innerHTML = evs.length ? order.map(i => {
    const e = evs[i], cls = mkClass(e);
    return `<button class="line ev-row" type="button" data-ev="${i}"><span class="mk-l ${cls}">${MK_SYM[cls]}</span> ${fmtDT(e.t)}　<b>${esc(evDevName(e.mac))}</b>　${esc(e.text)}</button>`;
  }).join('') : `<div class="empty">${t('chart.no_events')}</div>`;
}

/* ------------------------------------------------------------------ 0.3.5 (F15.1): main page tabs */
/* 0.3.6 (F18.1): the online chart tab is first and the default */
const M_TABS = ['series', 'devices', 'alerts', 'metrics', 'history'];
let mTab = 'series';
function mRefresh(tab, first) {
  if (tab === 'series') loadSeries();
  else if (tab === 'metrics') loadMetrics();
  else if (tab === 'alerts') loadAlerts(first);
}
function mShow(tab) {
  if (!M_TABS.includes(tab)) tab = M_TABS[0];
  const changed = tab !== mTab;
  mTab = tab;
  document.querySelectorAll('.mtab').forEach(b => {
    const on = b.dataset.tab === tab;
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  });
  document.querySelectorAll('.mpane').forEach(p => show(p, p.dataset.tab === tab));
  keepTabVisible($('m-tabs'), $('mt-' + tab));
  const hash = '#' + tab;
  if (location.hash !== hash) history.replaceState(null, '', hash);
  mRefresh(tab, changed || tab === 'alerts');
}
function initMainTabs() {
  const tabs = [...document.querySelectorAll('.mtab')];
  tabs.forEach(b => b.addEventListener('click', () => mShow(b.dataset.tab)));
  tabKeys($('m-tabs'), tabs, mShow);
  window.addEventListener('hashchange', () => mShow(decodeURIComponent(location.hash.slice(1))));
  const h = decodeURIComponent(location.hash.slice(1));
  mTab = null;
  mShow(M_TABS.includes(h) ? h : M_TABS[0]);
}

/* ------------------------------------------------------------------ index page */
let scanWatch = null;
function setScanning(on, ro) {
  const b = $('scan-btn');
  b.disabled = on || ro;
  b.textContent = on ? t('idx.scanning') : t('idx.scan_now');
  b.title = ro ? t('idx.scan_ro') : '';
}
function fmtUptime(up) {
  return up >= 86400 ? t('fmt.dh', Math.floor(up / 86400), Math.floor(up % 86400 / 3600)) : t('fmt.hm', Math.floor(up / 3600), Math.floor(up % 3600 / 60));
}
function renderIndex(j) {
  $('sub').textContent = t('idx.sub', fmtDT(j.now_ms), j.interval_min, fmtUptime(j.uptime_s), j.scan_mode, j.push_mode, j.push_enabled ? '' : t('idx.push_off'), j.time_source);
  $('sub').classList.remove('red');
  show($('bn-dev'), j.dev);
  $('bn-ro').textContent = t('idx.ro_banner', j.read_only_reason);
  show($('bn-ro'), j.read_only);
  show($('bn-time'), !j.time_trusted);
  $('bn-degrade').textContent = '⚠️ ' + j.degraded;
  show($('bn-degrade'), !!j.degraded);
  $('bn-err').textContent = t('idx.scan_err', j.last_scan_error);
  show($('bn-err'), !!j.last_scan_error);
  $('c-online').textContent = j.counts.online; $('c-base').textContent = j.counts.baseline;
  $('c-out').textContent = j.counts.outside; $('c-out-on').textContent = t('idx.out_online', j.counts.outside_online); $('c-alert').textContent = j.counts.open_alerts;
  setScanning(j.scanning, j.read_only);
  $('bn-passive').textContent = t('idx.passive_banner', j.passive_state || '');
  show($('bn-passive'), j.passive_code === 'err');
  idxRO = j.read_only;
  $('history').innerHTML = j.history.length ? j.history.map(h => `<div class="line">${fmtDT(h.t)}　${esc(t('idx.hist_line', h.online, h.new, h.changed, h.offline))}</div>`).join('') : `<div class="empty">${t('idx.hist_empty')}</div>`;
  // summaries: the 告警 tab badge (F15.1) and the lines on top of the 告警 / 扫描历史 tabs
  const c = j.counts;
  const badge = $('mt-alert-n');
  badge.textContent = c.open_alerts > 999 ? '999+' : c.open_alerts;
  badge.classList.toggle('crit', c.open_crit > 0);
  badge.title = t('idx.badge_tip', c.open_alerts, c.open_crit);
  show(badge, c.open_alerts > 0);
  alSum = c.open_alerts ? t('idx.al_sum', `<b class="${c.open_crit ? 'red' : ''}">${c.open_alerts}</b>`, `<b class="${c.open_crit ? 'red' : ''}">${c.open_crit}</b>`, c.open_warn, c.open_info) : esc(t('idx.al_sum_none'));
  renderAlertSum();
  const h0 = j.history[0];
  $('history-sum').innerHTML = h0 ? t('idx.hist_sum', fmtT(h0.t), h0.online, `<b class="${h0.new ? 'yellow' : ''}">${h0.new}</b>`, `<b class="${h0.changed ? 'yellow' : ''}">${h0.changed}</b>`, h0.offline) : esc(t('idx.hist_sum_none'));
}
async function loadIndex() {
  loadDevices();
  if (blMode) refreshBaseline();
  try { renderIndex(await api('/api')); }
  catch (e) { $('sub').textContent = t('idx.load_fail', e.message); $('sub').classList.add('red'); }
}
function initIndex() {
  $('logout').addEventListener('click', logout);
  $('scan-btn').addEventListener('click', async () => {
    try {
      const r = await post('/scan');
      if (!r.started) toast(t('idx.scan_busy'));
      setScanning(true, false);
      clearTimeout(scanWatch);
      scanWatch = setTimeout(async () => { await loadIndex(); refreshSeries(); setTimeout(async () => { await loadIndex(); refreshSeries(); }, 4000); }, 4000);
    } catch (e) { toast(t('idx.scan_fail', e.message), true); }
  });
  $('alerts').addEventListener('click', async e => {
    const b = e.target.closest('button[data-act]');
    if (!b) return;
    if (b.dataset.act === 'baseline' && !confirm(t('al.baseline_confirm'))) return;
    try { await post('/api/alerts/action', { id: b.dataset.id, action: b.dataset.act }); toast(t('al.done')); loadIndex(); refreshSeries(); loadAlerts(false); }
    catch (err) { toast(t('common.op_fail', err.message), true); }
  });
  const mn = $('mock-next');
  if (mn) mn.addEventListener('click', async () => {
    try { const r = await post('/api/dev/mock-next'); $('mock-name').textContent = t('idx.mock_name', r.sample); } catch (e) { toast(e.message, true); }
  });
  initDevices();
  folds.events = fold('fold-events');
  const cardKey = (el, fn) => { el.addEventListener('click', fn); el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } }); };
  cardKey($('card-base'), () => openBaseline('base', $('card-base')));
  cardKey($('card-out'), () => openBaseline('out', $('card-out')));
  // F12.2 / F15.1: the open-alerts card shows the open alerts in the 告警 tab
  cardKey($('card-alert'), () => { alState.status = 'open'; saveAlState(); mShow('alerts'); });
  initAlerts();
  initBaseline();
  initMarks();
  seriesRange = rangeControl('ctl-series', loadSeries);
  metricRange = rangeControl('ctl-metrics', loadMetrics);
  window.addEventListener('resize', () => { if (mTab === 'series') drawSeries(); if (mTab === 'metrics') drawMetrics(); });
  initMainTabs();
  loadIndex();
  setInterval(() => { loadIndex(); mRefresh(mTab, false); }, 30000);
}

/* ------------------------------------------------------------------ settings page */
let cfgData = null;
function tag(v, ro) { return `<span class="tag${ro ? ' ro' : ''}" data-v="${esc(v)}">${esc(v)}${ro ? '' : ` <b title="${esc(t('common.remove'))}">×</b>`}</span>`; }
const isMac = v => /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(v);
const isIp = v => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split('.').every(x => +x <= 255);
/* the same texts as the real push messages (push.rs) */
function renderPreview() {
  const m = document.querySelector('[data-k=push_mask]').checked;
  const mac = m ? '**:**:**:**:00:01' : 'DE:AD:BE:EF:00:01', ip = m ? '*.*.*.15' : '192.168.1.15';
  const base = $('public_base_url').value.trim();
  const lines = [t('push.title_one', lvName('warn'), t('atype.new')), t('push.time', fmtDT(Date.now())), t('push.ipmac', ip, mac), t('push.vendor_note', 'Unknown', '—')];
  if (base) lines.push(t('push.link', base.replace(/\/$/, '') + '/'));
  $('preview').textContent = lines.join('\n');
  show($('tpl-row'), $('push_channel').value === 'custom');
}
function fillSettings(j) {
  cfgData = j;
  const c = j.config;
  document.querySelectorAll('[data-k]').forEach(el => {
    const k = el.dataset.k, v = c[k];
    if (el.type === 'checkbox') el.checked = !!v;
    else if (k === 'push_url') { el.value = ''; el.placeholder = c.push_url_set ? t('st.url_saved', c.push_url_masked) : t('st.url_unset'); }
    else if (Array.isArray(v)) el.value = v.join(', ');
    else el.value = v == null ? '' : v;
  });
  $('ign').innerHTML = c.ignore.map(v => tag(v)).join('') || `<span class="hint">${t('st.empty_list')}</span>`;
  $('auto-hosts').innerHTML = j.auto_hosts.map(v => tag(v, true)).join('');
  $('notes-body').innerHTML = j.devices.length ? j.devices.map(d => `<tr><td>${esc(d.mac)}${d.random ? ` <span class="badge b-rand">${t('dev.random')}</span>` : ''}</td><td>${esc(d.ip)}</td><td>${esc(d.vendor)}</td><td><input type="text" maxlength="32" data-note="${esc(d.mac)}" value="${esc(d.note)}" placeholder="${esc(t('dev.no_note'))}"></td></tr>`).join('') : `<tr><td colspan="4" class="empty">${t('st.no_devices')}</td></tr>`;
  const um = $('unmapped');
  show(um, j.unmapped_notes.length > 0);
  um.querySelector('.hint').textContent = t('st.unmapped', j.unmapped_notes.length, j.unmapped_notes.join('; '));
  $('bl-info').textContent = t('st.bl_info', j.baseline_count, j.outside_count, j.outside_online);
  $('bl-merge').textContent = t('st.bl_merge', j.outside_count);
  $('push-mode').textContent = t('st.push_mode', j.push_mode);
  if ($('passive-state')) $('passive-state').textContent = t('st.cur_state', j.passive_state || '-');
  if ($('scandet-state')) $('scandet-state').textContent = t('st.cur_state', j.scan_detect_state || '-');
  $('sub').textContent = t('st.sub', j.version, j.scan_mode, j.time_source, j.time_trusted ? '' : t('st.unsynced'));
  show($('force'), j.must_change_password);
  document.body.classList.toggle('locked', j.must_change_password);
  document.querySelectorAll('.st-tab').forEach(x => { x.disabled = j.must_change_password && x.dataset.tab !== 'security'; });
  if (j.must_change_password) { $('back').classList.add('hidden'); stTab('security', 'password'); }
  renderPreview();
  setDirty(false);
}
async function loadAudit() {
  try {
    const a = await api('/api/audit');
    $('audit-sum').textContent = a.length ? t('st.audit_sum', a.length, fmtDT(a[0].t), a[0].action_name || a[0].action) : t('common.no_records');
    $('audit-body').innerHTML = a.length ? a.map(x => `<tr><td>${fmtDT(x.t)}</td><td>${esc(x.ip)}</td><td>${esc(x.action_name || x.action)}</td><td>${esc(x.detail)}</td></tr>`).join('') : `<tr><td colspan="4" class="empty">${t('common.no_records')}</td></tr>`;
  } catch (e) { /* locked before password change */ }
}
async function loadSettings() {
  try { fillSettings(await api('/api/config')); if (!cfgData.must_change_password) loadAudit(); }
  catch (e) { toast(t('st.load_fail', e.message), true); }
}
function clearErrors() { document.querySelectorAll('[data-err]').forEach(e => { e.textContent = ''; }); document.querySelectorAll('input.bad').forEach(e => e.classList.remove('bad')); }
async function saveSettings() {
  clearErrors();
  const data = {};
  document.querySelectorAll('[data-k]').forEach(el => {
    const k = el.dataset.k;
    if (el.type === 'checkbox') data[k] = el.checked ? '1' : '0';
    else if (k === 'push_url') { if (el.value.trim()) data[k] = el.value.trim(); }
    else data[k] = el.value;
  });
  data.ignore = [...$('ign').querySelectorAll('.tag')].map(x => x.dataset.v).join(',');
  document.querySelectorAll('[data-note]').forEach(el => { data['note.' + el.dataset.note] = el.value; });
  try {
    const r = await post('/api/config', data);
    toast(r.restart_required ? t('st.saved_restart') : t('st.saved'));
    loadSettings();
  } catch (e) {
    if (e.status === 400 && e.body && e.body.errors) {
      const errs = e.body.errors;
      Object.keys(errs).forEach(k => {
        const slot = document.querySelector(`[data-err="${CSS.escape(k)}"]`);
        if (slot) slot.textContent = errs[k];
        const inp = document.querySelector(`[data-k="${CSS.escape(k)}"]`);
        if (inp) inp.classList.add('bad');
      });
      toast(t('st.save_fail', Object.values(errs).join('; ')), true);
      // F14.2: show the tab of the first invalid setting
      const first = [...document.querySelectorAll('[data-err]')].find(x => x.textContent);
      const pane = first && first.closest('.st-pane');
      if (pane) {
        stTab(pane.dataset.tab);
        const row = first.closest('.row'), inp = row && row.querySelector('input, select, textarea');
        if (row) row.scrollIntoView({ block: 'center' });
        if (inp) inp.focus();
      }
    } else toast(t('st.save_fail', e.message), true);
  }
}
/* ------------------------------------------------------------------ 0.3.4: settings tabs (F14.2) */
const ST_TABS = ['alerts', 'push', 'devices', 'health', 'security'];
/* old section anchors (and links from other pages) → their tab */
const ST_SECTION_TAB = { rules: 'alerts', scan: 'alerts', push: 'push', baseline: 'devices', devices2: 'devices', notes: 'devices', health2: 'health', password: 'security', access: 'security', audit: 'security' };
let stDirty = false;
function setDirty(on) {
  stDirty = on;
  const d = $('st-dirty');
  if (!d) return;
  d.textContent = on ? t('st.dirty') : t('st.save_hint');
  d.classList.toggle('dirty', on);
}
/* show one tab; `section` (optional) is scrolled into view, the audit section is also unfolded */
function stTab(tab, section) {
  if (!ST_TABS.includes(tab)) tab = 'alerts';
  const btn = $('tab-' + tab);
  if (btn && btn.disabled) return;
  document.querySelectorAll('.st-tab').forEach(x => {
    const on = x.dataset.tab === tab;
    x.setAttribute('aria-selected', on ? 'true' : 'false');
    x.tabIndex = on ? 0 : -1;
  });
  document.querySelectorAll('.st-pane').forEach(p => show(p, p.dataset.tab === tab));
  keepTabVisible($('st-tabs'), btn);
  const hash = '#' + (section && section !== tab ? section : tab);
  if (location.hash !== hash) history.replaceState(null, '', hash);
  if (section === 'audit' && folds.audit) folds.audit.set(true);
  const sec = section && $(section);
  if (sec && section !== tab) sec.scrollIntoView({ block: 'start' });
  else window.scrollTo(0, 0);
}
function stFromHash() {
  const h = decodeURIComponent(location.hash.slice(1));
  if (ST_TABS.includes(h)) stTab(h);
  else if (ST_SECTION_TAB[h]) stTab(ST_SECTION_TAB[h], h);
  else stTab('alerts');
}
function initTabs() {
  const tabs = [...document.querySelectorAll('.st-tab')];
  tabs.forEach(x => x.addEventListener('click', () => stTab(x.dataset.tab)));
  tabKeys($('st-tabs'), tabs, stTab);
  window.addEventListener('hashchange', stFromHash);
  const mq = window.matchMedia('(max-width: 767px)');
  const orient = () => $('st-tabs').setAttribute('aria-orientation', mq.matches ? 'horizontal' : 'vertical');
  if (mq.addEventListener) mq.addEventListener('change', orient);
  orient();
  // unsaved changes: any edit of a saved setting, a note, or the ignore list
  const panes = document.querySelector('.st-panes');
  const mark = e => { if (e.target.closest('[data-k], [data-note]')) setDirty(true); };
  panes.addEventListener('input', mark);
  panes.addEventListener('change', mark);
  window.addEventListener('beforeunload', e => { if (stDirty) { e.preventDefault(); e.returnValue = ''; } });
  stFromHash();
}

function initSettings() {
  folds.audit = fold('audit'); // F11.4: the audit list stays folded inside the security tab
  initTabs();
  $('logout').addEventListener('click', logout);
  $('save').addEventListener('click', saveSettings);
  $('pw-btn').addEventListener('click', async () => {
    const o = $('pw-old').value, n = $('pw-new').value, c = $('pw-cfm').value;
    let err = '';
    if (!o) err = t('pw.need_old'); else if (n.length < 8) err = t('pw.too_short'); else if (n.toLowerCase() === 'admin') err = t('pw.not_admin'); else if (n !== c) err = t('pw.mismatch');
    $('pw-err').textContent = err;
    if (err) return;
    try { await post('/api/password', { old: o, new: n, confirm: c }); toast(t('pw.changed')); setTimeout(() => { location.href = '/login'; }, 1500); }
    catch (e) { $('pw-err').textContent = e.message; }
  });
  $('ign').addEventListener('click', e => { if (e.target.tagName === 'B') { e.target.parentNode.remove(); setDirty(true); } });
  $('ign-in').addEventListener('keydown', e => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    const v = e.target.value.trim();
    if (!v) return;
    if (!isMac(v) && !isIp(v)) return toast(t('st.bad_mac_ip'), true);
    const hint = $('ign').querySelector('.hint'); if (hint) hint.remove();
    $('ign').insertAdjacentHTML('beforeend', tag(isMac(v) ? v.toUpperCase().replace(/-/g, ':') : v));
    e.target.value = '';
    setDirty(true);
  });
  $('bl-merge').addEventListener('click', async () => {
    // D8: offline devices outside the baseline are merged too
    const n = cfgData ? cfgData.outside_count : 0, off = cfgData ? n - cfgData.outside_online : 0;
    if (!confirm(t('st.merge_confirm', n, off ? t('st.merge_offline', off) : ''))) return;
    try { const r = await post('/api/baseline', { action: 'merge' }); toast(t('st.merged', r.baseline)); loadSettings(); } catch (e) { toast(e.message, true); }
  });
  $('bl-reset').addEventListener('click', async () => {
    if (!confirm(t('st.reset_confirm'))) return;
    try { const r = await post('/api/baseline', { action: 'reset' }); toast(t('st.reset_done', r.baseline)); loadSettings(); } catch (e) { toast(e.message, true); }
  });
  $('push-test').addEventListener('click', async () => {
    try { const r = await post('/api/push/test'); toast(t('st.push_sent', r.mode, r.result)); } catch (e) { toast(t('st.push_fail', e.message), true); }
  });
  ['push_channel', 'public_base_url'].forEach(id => $(id).addEventListener('input', renderPreview));
  document.querySelector('[data-k=push_mask]').addEventListener('change', renderPreview);
  loadSettings();
}

/* ------------------------------------------------------------------ phase 2: icons & vendor badges (F3.22) */
const ICON = {
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>',
  pc: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16v4"/>',
  tablet: '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M11 18h2"/>',
  tv: '<rect x="2.5" y="5" width="19" height="12" rx="1.5"/><path d="M8 21h8M9 2l3 3 3-3"/>',
  stb: '<rect x="3" y="9" width="18" height="7" rx="1.5"/><path d="M6 12.5h2M16 12.5h2M6 19h12"/>',
  camera: '<circle cx="11" cy="10" r="5"/><circle cx="11" cy="10" r="1.6"/><path d="M8 19h7M11 15v4"/>',
  router: '<rect x="3" y="13" width="18" height="6" rx="1.5"/><path d="M7 16h.01M10 16h.01M8 13 6 7M16 13l2-6"/>',
  switch: '<rect x="2.5" y="8" width="19" height="8" rx="1.5"/><path d="M6 12h1M9 12h1M12 12h1M15 12h1M18 12h1"/>',
  ap: '<circle cx="12" cy="17" r="1.5"/><path d="M8.5 13.5a5 5 0 0 1 7 0M5.5 10.5a9 9 0 0 1 13 0M3 7.5a12.5 12.5 0 0 1 18 0"/>',
  nas: '<rect x="5" y="3" width="14" height="18" rx="1.5"/><path d="M8 7h8M8 11h8M8 15h8"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  printer: '<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="1.5"/><path d="M7 14h10v7H7z"/>',
  speaker: '<rect x="6" y="2.5" width="12" height="19" rx="2"/><circle cx="12" cy="14" r="3.5"/><circle cx="12" cy="6.5" r="1"/>',
  console: '<path d="M6 8h12a4 4 0 0 1 4 4v1a4 4 0 0 1-7 2.6H9A4 4 0 0 1 2 13v-1a4 4 0 0 1 4-4z"/><path d="M7 11v3M5.5 12.5h3M16 12h.01M18 13.5h.01"/>',
  smarthome: '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/><path d="M10 20v-5h4v5"/>',
  iot: '<rect x="7" y="7" width="10" height="10" rx="1"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/>',
  other: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5V14M12 17h.01"/>',
};
function typeIcon(d) {
  const code = ICON[d.type] ? d.type : 'other';
  const name = d.type ? d.type_name : t('dtype.unknown');
  const auto = d.type_src === 'auto';
  const title = d.type ? name + (auto ? t('dev.type_auto_tip', d.type_reason) : t('dev.type_manual_tip')) : t('dtype.unknown');
  return `<span class="ti${d.type ? '' : ' unk'}" title="${esc(title)}" role="img" aria-label="${esc(title)}"><svg viewBox="0 0 24 24" aria-hidden="true">${ICON[code]}</svg>${auto ? '<i class="dot"></i>' : ''}</span>`;
}
/* vendor badges: a short name per known vendor (vs.* in the language files), else the first letter */
const VENDORS = [[/apple/i, 'apple'], [/huawei/i, 'huawei'], [/honor/i, 'honor'], [/xiaomi/i, 'xiaomi'], [/tp-?link/i, 'tplink'], [/hikvision/i, 'hikvision'], [/dahua/i, 'dahua'], [/ezviz/i, 'ezviz'],
  [/espressif/i, 'espressif'], [/tuya/i, 'tuya'], [/samsung/i, 'samsung'], [/oppo/i, 'oppo'], [/vivo/i, 'vivo'], [/oneplus/i, 'oneplus'], [/lenovo/i, 'lenovo'], [/intel/i, 'intel'],
  [/realtek/i, 'realtek'], [/synology/i, 'synology'], [/qnap/i, 'qnap'], [/zte/i, 'zte'], [/h3c/i, 'h3c'], [/ruijie/i, 'ruijie'], [/netgear/i, 'netgear'], [/asus/i, 'asus'],
  [/d-?link/i, 'dlink'], [/mercury/i, 'mercury'], [/tenda/i, 'tenda'], [/skyworth/i, 'skyworth'], [/hisense/i, 'hisense'], [/tcl/i, 'tcl'], [/sony/i, 'sony'], [/nintendo/i, 'nintendo'],
  [/microsoft/i, 'microsoft'], [/google/i, 'google'], [/amazon/i, 'amazon'], [/raspberry/i, 'raspberry'], [/hon hai|foxconn/i, 'foxconn'], [/liteon/i, 'liteon'], [/azurewave/i, 'azurewave'],
  [/murata/i, 'murata'], [/broadcom/i, 'broadcom'], [/qualcomm/i, 'qualcomm'], [/mediatek/i, 'mediatek'], [/yeelight/i, 'yeelight'], [/aqara|lumi united/i, 'aqara'], [/ubiquiti/i, 'ubiquiti'],
  [/brother/i, 'brother'], [/epson/i, 'epson'], [/canon/i, 'canon'], [/hewlett|hp inc/i, 'hp'], [/dell/i, 'dell']];
function vendorShort(v) {
  if (!v || /^unknown$/i.test(v)) return '';
  const hit = VENDORS.find(x => x[0].test(v));
  return hit ? tk('vs.', hit[1]) : v.trim().charAt(0).toUpperCase();
}
function hashStr(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0; return h; }
function vendorBadge(d) {
  if (d.random && (!d.vendor || /^unknown$/i.test(d.vendor))) return `<span class="vb vbr" title="${esc(t('dev.random_tip'))}">${t('dev.random_short')}</span>`;
  const s = vendorShort(d.vendor);
  if (!s) return `<span class="vb vbu" title="${esc(t('dev.vendor_unknown'))}">?</span>`;
  return `<span class="vb vb${hashStr(s) % 8}" title="${esc(d.vendor)}">${esc(s)}</span>`;
}
function fmtDur(ms) {
  if (!ms || ms < 60e3) return '—';
  const m = Math.round(ms / 60e3), h = Math.floor(m / 60);
  return h ? (m % 60 ? t('fmt.hm', h, m % 60) : t('fmt.h', h)) : t('fmt.m', m);
}

/* ------------------------------------------------------------------ phase 2: device list (F3.18) */
const FKEY = 'lanscan.devfilter';
let devData = null;
let fstate = { status: '', type: '', group: '', owner: '', q: '', sort: 'ip', dir: 1 };
function loadFilter() { try { const v = JSON.parse(localStorage.getItem(FKEY) || 'null'); if (v) fstate = Object.assign(fstate, v); } catch (e) { /* storage unavailable */ } }
function saveFilter() { try { localStorage.setItem(FKEY, JSON.stringify(fstate)); } catch (e) { /* ignore */ } }
const ipNum = ip => (ip || '').split('.').reduce((a, x) => a * 256 + (+x || 0), 0);
const devName = d => d.note || d.hostname || '';
function stateRank(d) { return d.presence === 'down' ? 0 : d.presence === 'pending' ? 1 : d.online ? 2 : 3; }
function fillOptions(sel, values, keep) {
  const cur = keep;
  sel.innerHTML = sel.options[0].outerHTML + values.map(v => `<option value="${esc(v.value)}">${esc(v.label)}</option>`).join('');
  sel.value = values.some(v => v.value === cur) ? cur : '';
}
function renderDevices() {
  if (!devData) return;
  const all = devData.devices;
  const uniq = k => [...new Set(all.map(d => d[k]).filter(Boolean))].sort().map(v => ({ value: v, label: v }));
  fillOptions($('f-type'), devData.types.filter(x => all.some(d => d.type === x.code)).map(x => ({ value: x.code, label: x.name })), fstate.type);
  fillOptions($('f-group'), uniq('group'), fstate.group);
  fillOptions($('f-owner'), uniq('owner'), fstate.owner);
  $('f-status').value = fstate.status; $('f-q').value = fstate.q;
  const q = fstate.q.trim().toLowerCase();
  const v = all.filter(d => {
    if (fstate.status === 'archived') { if (!d.archived) return false; } else if (d.archived) return false;
    if (fstate.status === 'online' && !d.online) return false;
    if (fstate.status === 'offline' && d.online) return false;
    if (fstate.status === 'base' && !d.baseline) return false;
    if (fstate.status === 'new' && d.baseline) return false;
    if (fstate.status === 'down' && d.presence !== 'down') return false;
    if (fstate.status === 'key' && !d.key) return false;
    if (fstate.type && d.type !== fstate.type) return false;
    if (fstate.group && d.group !== fstate.group) return false;
    if (fstate.owner && d.owner !== fstate.owner) return false;
    if (q && ![d.note, d.hostname, d.ip, d.mac, d.vendor, d.owner, d.group, d.location].some(x => (x || '').toLowerCase().includes(q))) return false;
    return true;
  });
  const key = { type: d => d.type_name || '~', name: d => devName(d) || '~', ip: d => ipNum(d.ip), mac: d => d.mac, vendor: d => (d.vendor || '').toLowerCase(), today: d => d.today_ms, state: stateRank }[fstate.sort] || (d => ipNum(d.ip));
  v.sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : ipNum(a.ip) - ipNum(b.ip)) * fstate.dir; });
  document.querySelectorAll('.devlist th[data-sort]').forEach(th => {
    th.classList.toggle('sorted', th.dataset.sort === fstate.sort);
    th.setAttribute('aria-sort', th.dataset.sort === fstate.sort ? (fstate.dir > 0 ? 'ascending' : 'descending') : 'none');
  });
  const unrec = fstate.status === 'base' && devData.baseline_unrecorded ? t('dev.unrecorded', devData.baseline_unrecorded) : '';
  $('dev-count').textContent = t('dev.count', v.length, all.filter(d => !d.archived).length, all.filter(d => d.online && !d.archived).length) + unrec;
  $('devtable').innerHTML = v.length ? v.map(d => {
    let st = d.presence === 'down' ? `<span class="badge b-bad">${t('state.key_down')}</span>` : d.presence === 'pending' ? `<span class="badge b-new">${t('state.pending')}</span>`
      : d.online ? `<span class="badge b-ok">${t('state.online')}</span>` : `<span class="badge b-rand" title="${esc(t('dev.last_seen_tip', fmtDT(d.last_seen_ms)))}">${t('state.offline')}</span>`;
    if (d.archived) st = `<span class="badge b-rand">${t('state.archived')}</span>`;
    const tags = (d.self ? `<span class="badge b-self">${t('dev.self')}</span>` : '') + (d.gateway ? `<span class="badge b-self">${t('dev.gateway')}</span>` : '')
      + (d.key ? `<span class="badge b-key">${t('dev.key')}</span>` : '') + (!d.baseline && !d.self ? `<span class="badge b-new">${t('idx.f_new')}</span>` : '');
    const name = d.note ? esc(d.note) : d.hostname ? `<span class="muted">${esc(d.hostname)}</span>` : `<span class="hint">${t('dev.unnamed')}</span>`;
    return `<tr class="dev" data-mac="${esc(d.mac)}" tabindex="0"><td>${typeIcon(d)}</td><td class="note">${name}</td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td>`
      + `<td>${vendorBadge(d)}<span class="vt">${esc(d.vendor)}</span></td><td>${fmtDur(d.today_ms)}</td><td>${st}${tags}</td></tr>`;
  }).join('') : `<tr><td colspan="7" class="empty">${t('dev.empty_filtered')}</td></tr>`;
  $('bn-down').textContent = t('dev.down_banner', devData.key_down);
  show($('bn-down'), devData.key_down > 0);
}
async function loadDevices() {
  try { devData = await api('/api/devices'); renderDevices(); }
  catch (e) { /* the main loader reports errors */ }
}
function initDevices() {
  loadFilter();
  const upd = (k, v) => { fstate[k] = v; saveFilter(); renderDevices(); };
  $('f-status').addEventListener('change', e => upd('status', e.target.value));
  $('f-type').addEventListener('change', e => upd('type', e.target.value));
  $('f-group').addEventListener('change', e => upd('group', e.target.value));
  $('f-owner').addEventListener('change', e => upd('owner', e.target.value));
  $('f-q').addEventListener('input', e => upd('q', e.target.value));
  $('f-reset').addEventListener('click', () => { fstate = { status: '', type: '', group: '', owner: '', q: '', sort: 'ip', dir: 1 }; saveFilter(); renderDevices(); });
  document.querySelectorAll('.devlist th[data-sort]').forEach(th => {
    const go = () => { if (fstate.sort === th.dataset.sort) fstate.dir = -fstate.dir; else { fstate.sort = th.dataset.sort; fstate.dir = 1; } saveFilter(); renderDevices(); };
    th.addEventListener('click', go);
    th.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
  });
  const tb = $('devtable');
  tb.addEventListener('click', e => { const tr = e.target.closest('tr.dev'); if (tr) openDrawer(tr.dataset.mac, tr); });
  tb.addEventListener('keydown', e => { if (e.key === 'Enter') { const tr = e.target.closest('tr.dev'); if (tr) openDrawer(tr.dataset.mac, tr); } });
  initDrawer();
}

/* ------------------------------------------------------------------ phase 2: device drawer (F3.14) */
const SUGGEST_KEY = ['router', 'switch', 'ap', 'nas', 'camera'];
function ago(ts) { const m = Math.round((Date.now() - ts) / 60e3); return m < 1 ? t('fmt.just_now') : m < 60 ? t('fmt.min_ago', m) : m < 1440 ? t('fmt.h_ago', Math.floor(m / 60)) : t('fmt.d_ago', Math.floor(m / 1440)); }
let drMac = null, drReturn = null, drDev = null;
function srcName(s) { return s.startsWith('user:') ? t('src.user', s.slice(5)) : tk('src.', s); }
function closeDrawer() {
  show($('drawer'), false); show($('drawer-bg'), false); drMac = null;
  if (drReturn) drReturn.focus();
}
function setTab(name) {
  document.querySelectorAll('#drawer .tab').forEach(x => { const on = x.dataset.tab === name; x.classList.toggle('active', on); x.setAttribute('aria-selected', on); });
  document.querySelectorAll('#drawer .tabpane').forEach(p => show(p, p.dataset.pane === name));
  if (name === 'sessions') loadSessions();
}
function fillDrawer(j) {
  const d = j.device; drDev = d;
  $('dr-title').innerHTML = `${typeIcon(d)} ${esc(d.note || d.hostname || d.mac)}`;
  const ev = d.evidence ? t('dr.evidence', srcName(d.evidence), ago(d.evidence_ms), fmtDT(d.evidence_ms)) : '—';
  const facts = [['MAC', d.mac + (d.random ? t('dr.random_suffix') : '')], ['IP', d.ip], [t('dr.vendor_scan'), d.vendor_scan || '—'], [t('field.hostname'), d.hostname || '—'], [t('dr.dhcp_vc'), d.dhcp_vc || '—'],
    [t('col.state'), d.presence === 'down' ? t('state.key_down') : d.presence === 'pending' ? t('dr.pending') : d.online ? t('state.online') : t('state.offline')],
    [t('dr.evidence_label'), ev], [t('bl.first_seen'), fmtDT(d.first_seen_ms)], [t('col.last_seen'), fmtDT(d.last_seen_ms)], [t('col.today'), fmtDur(d.today_ms)],
    [t('field.type_src'), d.type_src === 'manual' ? t('dr.type_manual') : d.type_src === 'auto' ? t('dr.type_auto', d.type_reason) : t('dr.type_none')]];
  $('dr-facts').innerHTML = facts.map(f => `<div class="k">${esc(f[0])}</div><div class="v">${esc(f[1])}</div>`).join('');
  $('e-name').value = d.note; $('e-owner').value = d.owner; $('e-group').value = d.group; $('e-location').value = d.location;
  $('e-vendor').value = d.vendor_locked ? d.vendor : ''; $('e-key').checked = d.key;
  $('e-type').innerHTML = `<option value="auto">${esc(d.type_src !== 'manual' && d.type ? t('dr.type_auto_cur', d.type_name) : t('dr.type_auto_opt'))}</option>` + j.types.map(x => `<option value="${x.code}">${esc(x.name)}</option>`).join('');
  $('e-type').value = d.type_src === 'manual' ? d.type : 'auto';
  $('e-type-hint').textContent = d.type_src === 'manual' ? t('dr.type_locked') : t('dr.type_lock_hint');
  $('e-key-hint').textContent = !d.key && SUGGEST_KEY.includes(d.type) ? t('dr.key_suggest', d.type_name) : '';
  if (devData) {
    const opts = k => [...new Set(devData.devices.map(x => x[k]).filter(Boolean))].map(v => `<option value="${esc(v)}">`).join('');
    $('dl-owner').innerHTML = opts('owner'); $('dl-group').innerHTML = opts('group');
  }
  const empty = t('dr.empty_value');
  $('dr-changes').innerHTML = j.changes.length ? j.changes.map(c => `<div class="line">${fmtDT(c.t)}　${esc(c.field_name || c.field)}: ${esc(c.old_text || empty)} → ${esc(c.new_text || empty)}　<span class="hint">${esc(srcName(c.source))}</span></div>`).join('') : `<div class="empty">${t('dr.no_changes')}</div>`;
  $('op-archive').textContent = d.archived ? t('dr.op_unarchive') : t('dr.op_archive');
  $('op-baseline').disabled = d.baseline;
  $('op-baseline').textContent = d.baseline ? t('dr.op_in_baseline') : t('dr.op_baseline');
  document.querySelectorAll('[data-derr]').forEach(e => { e.textContent = ''; });
}
async function openDrawer(mac, from, tab) {
  drMac = mac; drReturn = from || null;
  try {
    fillDrawer(await api('/api/device?mac=' + encodeURIComponent(mac)));
    setTab(tab || 'info'); show($('drawer-bg'), true); show($('drawer'), true); $('drawer').focus();
  } catch (e) { toast(t('dr.load_fail', e.message), true); }
}
async function loadSessions() {
  if (!drMac) return;
  try {
    const j = await api(`/api/device/sessions?mac=${encodeURIComponent(drMac)}&days=7`);
    $('dr-sess-sum').textContent = t('dr.sess_sum', fmtDur(j.total_ms));
    $('dr-sessions').innerHTML = j.sessions.length ? j.sessions.map(s => `<div class="line">${fmtT(s.start, true)} — ${s.open ? `<b class="green">${t('bl.now')}</b>` : fmtT(s.end, true)}${s.unknown_end ? `<span class="hint">${t('dr.sess_unknown_end')}</span>` : ''}　<span class="muted">${fmtDur(s.end - s.start)}</span></div>`).join('') : `<div class="empty">${t('dr.sess_empty')}</div>`;
  } catch (e) { $('dr-sessions').innerHTML = `<div class="empty">${esc(t('common.load_fail', e.message))}</div>`; }
}
async function refreshAfterEdit() { await loadDevices(); if (drMac) fillDrawer(await api('/api/device?mac=' + encodeURIComponent(drMac))); }
function initDrawer() {
  $('dr-close').addEventListener('click', closeDrawer);
  $('drawer-bg').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && drMac) closeDrawer(); });
  document.querySelectorAll('#drawer .tab').forEach(x => x.addEventListener('click', () => setTab(x.dataset.tab)));
  $('e-save').addEventListener('click', async () => {
    document.querySelectorAll('[data-derr]').forEach(e => { e.textContent = ''; });
    const data = { mac: drMac, name: $('e-name').value, type: $('e-type').value, owner: $('e-owner').value, group: $('e-group').value, location: $('e-location').value, vendor: $('e-vendor').value, key: $('e-key').checked ? '1' : '0' };
    try { await post('/api/device', data); toast(t('dr.saved')); refreshAfterEdit(); }
    catch (e) {
      if (e.body && e.body.errors) Object.keys(e.body.errors).forEach(k => { const s = document.querySelector(`[data-derr="${CSS.escape(k)}"]`); if (s) s.textContent = e.body.errors[k]; });
      toast(t('st.save_fail', e.message), true);
    }
  });
  $('op-baseline').addEventListener('click', async () => {
    try { const r = await post('/api/baseline', { action: 'add', mac: drMac }); toast(t('dr.added_baseline') + (r.acked_alerts ? t('bl.auto_acked', r.acked_alerts) : '')); refreshAfterEdit(); loadIndex(); } catch (e) { toast(e.message, true); }
  });
  $('op-ignore').addEventListener('click', async () => {
    if (!confirm(t('dr.ignore_confirm'))) return;
    try {
      const c = (await api('/api/config')).config;
      if (!c.ignore.includes(drMac)) await post('/api/config', { ignore: c.ignore.concat([drMac]).join(',') });
      toast(t('dr.ignored'));
    } catch (e) { toast(e.message, true); }
  });
  $('op-archive').addEventListener('click', async () => {
    const on = !(drDev && drDev.archived);
    try { await post('/api/device/archive', { mac: drMac, archived: on ? '1' : '0' }); toast(on ? t('dr.archived') : t('dr.unarchived')); refreshAfterEdit(); } catch (e) { toast(e.message, true); }
  });
  $('op-delete').addEventListener('click', async () => {
    if (!confirm(t('dr.delete_confirm', drMac))) return;
    try { await post('/api/device/delete', { mac: drMac }); toast(t('dr.deleted')); closeDrawer(); loadDevices(); } catch (e) { toast(e.message, true); }
  });
}

/* ------------------------------------------------------------------ phase 2: health page (F3.13) */
let healthData = null;
const fmtBytes = b => b >= 1073741824 ? (b / 1073741824).toFixed(1) + ' GB' : b >= 1048576 ? (b / 1048576).toFixed(1) + ' MB' : Math.round(b / 1024) + ' KB';
function drawSelf() {
  if (!healthData) return;
  const now = healthData.now_ms, src = pts => ({ points: pts, from: now - 24 * 3600e3, to: now, step: 60000 });
  const p = healthData.selfstats.map(s => ({ t: s.t, rss: s.rss_kb / 1024, scan: s.scan_ms / 1000, conns: s.conns, threads: s.threads }));
  drawMetric('ch-rss', [x => x.rss], ['#3ddc97'], '', src(p), x => t('chart.tip_rss', x.rss.toFixed(1)));
  drawMetric('ch-scan', [x => x.scan], ['#5ea8ff'], 's', src(p), x => t('chart.tip_scan', x.scan.toFixed(1)));
  drawMetric('ch-conn', [x => x.conns, x => x.threads], ['#ffd166', '#c792ea'], '', src(p), x => t('chart.tip_conn', x.conns, x.threads));
}
/* F15.2: one line on top — all fine, or each problem as a link to its section */
function renderHealthSummary(j) {
  const issues = [];
  j.services.filter(s => s.state === 'bad').forEach(s => issues.push([t('hl.sum_svc', s.name), 'sec-svc']));
  j.disks.filter(d => d.pct > j.disk_pct_limit).forEach(d => issues.push([t('hl.sum_disk', d.path, d.pct.toFixed(0)), 'sec-disk']));
  if (j.cpu_high_now) issues.push([t('hl.sum_cpu', j.cpu_pct_limit), 'sec-top']);
  (j.appliance_issues || []).forEach(x => issues.push([x, 'sec-ap']));
  if (j.boots[0] && j.boots[0].kind_code === 'boot_unexpected') issues.push([t('hl.sum_boot'), 'fold-boots']);
  const el = $('h-summary');
  el.classList.toggle('bad', issues.length > 0);
  if (!issues.length) {
    const known = j.services.filter(s => s.state !== 'unknown');
    const parts = [];
    if (known.length) parts.push(t('hl.sum_ok_svc', known.length, known.length));
    if (j.disks.length) parts.push(t('hl.sum_ok_disk', j.disks.reduce((m, d) => Math.max(m, d.pct), 0).toFixed(0)));
    if (j.cpu_now != null) parts.push(t('hl.sum_ok_cpu', j.cpu_now.toFixed(0)));
    el.textContent = t('hl.sum_ok') + (parts.length ? t('hl.sum_ok_detail', parts.join(t('common.list_sep'))) : '');
    return;
  }
  el.innerHTML = esc(t('hl.sum_bad', issues.length)) + issues.map(x => `<button class="lnk hs-item" type="button" data-sec="${esc(x[1])}">${esc(x[0])}</button>`).join(esc(t('common.list_sep')));
}
function flashSection(id) {
  const sec = $(id);
  if (!sec) return;
  if (id === 'fold-boots' && folds.boots) folds.boots.set(true);
  sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
  sec.classList.remove('flash'); void sec.offsetWidth; sec.classList.add('flash');
  setTimeout(() => sec.classList.remove('flash'), 2000);
}
function renderHealth(j) {
  healthData = j;
  const up = j.uptime_s;
  $('sub').textContent = t('hl.sub', j.version, t('fmt.hm', Math.floor(up / 3600), Math.floor(up % 3600 / 60)), j.scan_mode, j.time_source, j.time_trusted ? '' : t('hl.untrusted'), j.checked_ms ? fmtDT(j.checked_ms) : t('hl.not_checked'));
  renderHealthSummary(j);
  $('bn-slow').textContent = t('hl.slow_banner', (j.scan_dur_ms / 1000).toFixed(1), j.interval_min);
  show($('bn-slow'), j.scan_slow);
  $('bn-passive').textContent = t('idx.passive_banner_short', j.passive_state);
  show($('bn-passive'), j.passive_code === 'err');
  // F13.1: LAN scan detection needs the passive listener
  $('bn-scandet').textContent = t('hl.scandet_banner', j.scan_detect_state || '');
  show($('bn-scandet'), j.scan_detect_code === 'na');
  const last = j.selfstats[j.selfstats.length - 1];
  $('h-rss').textContent = last && last.rss_kb ? (last.rss_kb / 1024).toFixed(1) + ' MB' : '—';
  $('h-scan').textContent = j.scan_dur_ms ? t('fmt.sec', (j.scan_dur_ms / 1000).toFixed(1)) : '—';
  const known = j.services.filter(s => s.state !== 'unknown');
  $('h-svc').textContent = known.length ? `${known.filter(s => s.state === 'ok').length} / ${known.length}` : '—';
  const maxDisk = j.disks.reduce((m, d) => Math.max(m, d.pct), 0);
  $('h-disk').textContent = j.disks.length ? maxDisk.toFixed(0) + '%' : '—';
  $('h-disk').className = 'num ' + (maxDisk > j.disk_pct_limit ? 'red' : 'green');
  const SV = { ok: ['hl.svc_ok', 'b-ok'], bad: ['hl.svc_bad', 'b-bad'], unknown: ['hl.svc_unknown', 'b-rand'] };
  $('svc-body').innerHTML = j.services.length ? j.services.map(s => `<tr><td>${esc(s.name)}</td><td><span class="badge ${SV[s.state][1]}">${t(SV[s.state][0])}</span></td><td class="wrap">${esc(s.detail)}</td><td>${s.restarts_1h}${s.restarts_1h >= 3 ? ` <span class="badge b-new">${t('hl.flapping')}</span>` : ''}</td></tr>`).join('') : `<tr><td colspan="4" class="empty">${t('hl.no_services')}</td></tr>`;
  $('disk-body').innerHTML = j.disks.length ? j.disks.map(d => `<tr><td>${esc(d.path)}</td><td>${fmtBytes(d.used)}</td><td>${fmtBytes(d.total)}</td><td class="${d.pct > j.disk_pct_limit ? 'red' : ''}">${d.pct.toFixed(1)}%</td></tr>`).join('') : `<tr><td colspan="4" class="empty">${t('hl.not_linux')}</td></tr>`;
  $('disk-hint').textContent = t('hl.disk_hint', fmtBytes(j.data_size), j.disk_pct_limit);
  const a = j.appliance, yn = v => v === 'yes' ? t('common.yes') : v === 'no' ? t('common.no') : t('common.unknown');
  const rows = a.supported ? [
    [t('hl.ap_headless'), a.headless_prop || t('hl.ap_unset')], [t('hl.ap_system_server'), yn(a.system_server)],
    [t('hl.ap_fw_mode'), a.fw_mode || t('common.unknown')], [t('hl.ap_fw_chain'), yn(a.fw_chain)], [t('hl.ap_watchdog'), a.watchdog || t('common.unknown')],
    [t('hl.ap_bootfail'), a.bootfail || '0'], [t('hl.ap_force_android'), a.force_android ? t('hl.ap_exists_warn') : t('hl.ap_absent')], [t('hl.ap_safe_mode'), a.safe_mode ? t('hl.ap_yes_warn') : t('common.no')],
    [t('hl.ap_chrony'), j.chrony ? (j.chrony.synced ? t('hl.ap_synced') : t('hl.ap_unsynced')) : t('hl.ap_no_chrony')],
  ] : [[t('col.state'), t('hl.ap_unsupported')]];
  $('ap-body').innerHTML = rows.map(r => `<tr><td class="lab2">${esc(r[0])}</td><td>${esc(r[1])}</td></tr>`).join('');
  // F12.6: summary on the folded header; an unexpected reboot as the latest record is shown in red
  const b0 = j.boots[0];
  $('boots-sum').innerHTML = b0 ? esc(t('hl.boots_sum', j.boots.length, fmtDT(b0.t))) + ` <span class="${b0.kind_code === 'boot_unexpected' ? 'red' : ''}">${esc(b0.kind)}</span>` : esc(t('common.no_records'));
  $('boot-body').innerHTML = j.boots.length ? j.boots.map(b => `<tr><td>${fmtDT(b.t)}</td><td>${esc(b.version)}</td><td>${b.kind_code === 'boot_unexpected' ? `<span class="badge b-bad">${esc(b.kind)}</span>` : esc(b.kind)}</td><td>${b.clean ? t('common.yes') : '—'}</td></tr>`).join('') : `<tr><td colspan="4" class="empty">${t('common.no_records')}</td></tr>`;
  drawSelf();
}
async function loadHealth() {
  try { renderHealth(await api('/api/health')); }
  catch (e) { $('sub').textContent = t('common.load_fail', e.message); }
}
async function loadTop() {
  $('top-body').innerHTML = `<tr><td colspan="4" class="empty">${t('hl.computing')}</td></tr>`;
  try {
    const j = await api('/api/health/top');
    $('top-body').innerHTML = !j.supported ? `<tr><td colspan="4" class="empty">${t('hl.not_linux')}</td></tr>`
      : j.top.map(x => `<tr><td>${x.pid}</td><td>${esc(x.comm)}</td><td>${x.cpu.toFixed(1)}%</td><td>${fmtBytes(x.rss_kb * 1024)}</td></tr>`).join('');
  } catch (e) { $('top-body').innerHTML = `<tr><td colspan="4" class="empty">${esc(e.message)}</td></tr>`; }
}
function initHealth() {
  folds.boots = fold('fold-boots'); // F12.6: folded on every page load; auto refresh keeps the state
  $('logout').addEventListener('click', logout);
  $('top-refresh').addEventListener('click', loadTop);
  $('h-summary').addEventListener('click', e => { const b = e.target.closest('[data-sec]'); if (b) flashSection(b.dataset.sec); });
  window.addEventListener('resize', drawSelf);
  loadHealth(); loadTop();
  setInterval(loadHealth, 30000);
}

/* ------------------------------------------------------------------ login page */
function initLogin() {
  let timer = null;
  const lockFor = s => {
    show($('m-bad'), false); show($('m-lock'), true); $('btn').disabled = true;
    clearInterval(timer);
    const tick = () => { $('wait').textContent = `${Math.floor(s / 60)}:${p2(s % 60)}`; if (s-- <= 0) { clearInterval(timer); show($('m-lock'), false); $('btn').disabled = false; } };
    tick(); timer = setInterval(tick, 1000);
  };
  $('f').addEventListener('submit', async e => {
    e.preventDefault();
    show($('m-csrf'), false);
    const r = await fetch('/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: new URLSearchParams(new FormData($('f'))) });
    let j = {}; try { j = await r.json(); } catch (x) { j = {}; }
    if (r.ok && j.ok) { location.href = j.redirect || '/'; return; }
    if (r.status === 429) return lockFor(j.retry_after_s || 600);
    if (r.status === 401) { $('left').textContent = j.left; show($('m-bad'), true); return; }
    $('m-csrf').textContent = t('login.rejected', j.reason || ('HTTP ' + r.status));
    show($('m-csrf'), true);
  });
}

document.addEventListener('DOMContentLoaded', () => {
  const page = document.body.dataset.page;
  initLang();
  if (page === 'index') initIndex();
  else if (page === 'settings') initSettings();
  else if (page === 'login') initLogin();
  else if (page === 'health') initHealth();
});
