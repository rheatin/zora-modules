'use strict';
'require baseclass';
'require zora.rpc as zrpc';
'require zora.i18n as zi18n';
'require zora.dom as dom';
'require zora.ui_controls as zui';

var esc = (dom && dom.esc) ? dom.esc : zrpc.esc;
var safeCall = zrpc.safeCall;
var toast = zrpc.toast;
var MODULE_ID = 'zora.bufferbloat';
var LIVE_POLL_MS = 500;
var MAX_CUSTOM = 16;

var CLOSE_SVG = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="display:block;" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>';
var PLAY_SVG = '<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" style="display:block;" aria-hidden="true"><path d="M6 4.5v15a1 1 0 0 0 1.52.85l12.2-7.5a1 1 0 0 0 0-1.7L7.52 3.65A1 1 0 0 0 6 4.5Z"/></svg>';
var STOP_SVG = '<svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor" style="display:block;" aria-hidden="true"><rect x="5" y="5" width="14" height="14" rx="2.5"/></svg>';
var CHECK_SVG = '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="display:block;" aria-hidden="true"><path d="m5 12 4.5 4.5L19 7"/></svg>';
var WARN_SVG = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="display:block;flex-shrink:0;" aria-hidden="true"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/></svg>';
var TRASH_SVG = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block;" aria-hidden="true"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/></svg>';

function L(zh, en) { return zi18n.isEn() ? en : zh; }
function asArr(v) { return Array.isArray(v) ? v : []; }
function asObj(v) { return (v && typeof v === 'object' && !Array.isArray(v)) ? v : {}; }
function gEl(id) { return (typeof document !== 'undefined' && document) ? document.getElementById(id) : null; }

function unwrapRead(res) {
	if (!res || typeof res !== 'object') return null;
	if (res.success === false || res.ok === false) return null;
	if (res.data && typeof res.data === 'object' && !Array.isArray(res.data)) return res.data;
	return res;
}

function respErr(res, fallback) {
	var src = (res && typeof res === 'object' && res.data && typeof res.data === 'object' && res.data.ok === false) ? res.data : res;
	var e = (src && typeof src === 'object') ? (src.error || src.message || src.detail) : '';
	return String(e == null ? '' : e).trim() || fallback;
}

function zConfirm(msg, opts) {
	if (zui && typeof zui.confirm === 'function') return zui.confirm(msg, opts || {});
	return Promise.resolve(typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(msg) : false);
}

function callRead(action, params) {
	return safeCall(zrpc.callModuleRead(MODULE_ID, action, JSON.stringify(params || {})));
}

function callWrite(action, params) {
	return Promise.resolve(zrpc.callModuleWrite(MODULE_ID, action, JSON.stringify(params || {}))).then(function(res) {
		if (!res || res.success === false) throw new Error(respErr(res, action + ' failed'));
		var data = unwrapRead(res);
		if (data && data.ok === false) throw new Error(respErr(data, action + ' failed'));
		return data || res;
	});
}

function fmtNum(v, d) {
	var n = Number(v);
	if (!isFinite(n)) return '—';
	return d > 0 ? n.toFixed(d) : String(Math.round(n));
}

function fmtMs(v, signed) {
	var n = Number(v);
	if (!isFinite(n)) return '—';
	return (signed && n > 0 ? '+' : '') + n.toFixed(n >= 100 ? 0 : 1) + ' ms';
}

function fmtMbps(v) {
	var n = Number(v);
	if (!isFinite(n) || n <= 0) return '0';
	return n >= 100 ? n.toFixed(0) : n.toFixed(1);
}

function fmtClock(ts) {
	var n = Number(ts);
	if (!isFinite(n) || n <= 0) return '—';
	if (typeof zrpc.fmtTime === 'function') return zrpc.fmtTime(n);
	var d = new Date(n > 1e12 ? n : n * 1000);
	var p = function(x) { return (x < 10 ? '0' : '') + x; };
	return p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}

function gradeMeta(g) {
	switch (String(g || '').toUpperCase()) {
		case 'A+': return { cls: 'is-ok', color: 'var(--ok)', pct: 100, label: L('极佳 · 零膨胀', 'Excellent · Minimal bloat') };
		case 'A':  return { cls: 'is-ok', color: 'var(--ok)', pct: 86, label: L('优秀 · 几乎无感', 'Great · Low bloat') };
		case 'B':  return { cls: 'is-accent', color: 'var(--accent)', pct: 68, label: L('良好 · 轻微排队', 'Good · Mild bloat') };
		case 'C':  return { cls: 'is-warn', color: 'var(--warn)', pct: 48, label: L('一般 · 游戏易抖动', 'Fair · Noticeable bloat') };
		case 'D':  return { cls: 'is-bad', color: 'var(--danger)', pct: 28, label: L('偏高 · 建议调 SQM', 'Poor · Tune SQM') };
		case 'F':  return { cls: 'is-bad', color: 'var(--danger)', pct: 12, label: L('严重膨胀 · 急需整形', 'Severe bloat') };
		default:   return { cls: 'is-muted', color: 'var(--ink-muted)', pct: 0, label: L('准备就绪', 'Ready to test') };
	}
}

function gradeOfDelta(delta) {
	var d = Math.max(0, Number(delta) || 0);
	if (d < 5) return 'A+';
	if (d < 30) return 'A';
	if (d < 60) return 'B';
	if (d < 200) return 'C';
	if (d < 400) return 'D';
	return 'F';
}

function scaleMarkerPct(delta) {
	var d = Math.max(0, Number(delta) || 0);
	// Piecewise linear matching 6 equal visual bands: A+(0-5), A(5-30), B(30-60), C(60-200), D(200-400), F(400+)
	var w = 100 / 6;
	if (d <= 5) return (d / 5) * w;
	if (d <= 30) return w + ((d - 5) / 25) * w;
	if (d <= 60) return 2 * w + ((d - 30) / 30) * w;
	if (d <= 200) return 3 * w + ((d - 60) / 140) * w;
	if (d <= 400) return 4 * w + ((d - 200) / 200) * w;
	return Math.min(99, 5 * w + (Math.min(d - 400, 400) / 400) * w);
}

function phaseLabel(phase) {
	switch (String(phase || '')) {
		case 'idle': return L('正在采集空载基线', 'Sampling idle baseline');
		case 'download': return L('正在压测下行带宽', 'Saturating download');
		case 'upload': return L('正在压测上行带宽', 'Saturating upload');
		case 'done': return L('压测完成', 'Completed');
		case 'cancelled': return L('已取消', 'Cancelled');
		case 'error': return L('测试出错', 'Error');
		default: return L('等待开始', 'Idle · Ready');
	}
}

function injectStyles() {
	if (typeof document === 'undefined' || !document || gEl('zora-bb-native-css')) return;
	var st = document.createElement('style');
	st.id = 'zora-bb-native-css';
	st.textContent = [
		'@keyframes zoraBbSpin{to{transform:rotate(360deg)}}',
		'@keyframes zoraBbPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.5;transform:scale(1.35)}}',
		'.zbb-root{display:flex;flex-direction:column;gap:14px}',
		'.zbb-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}',
		'.zbb-hero-l{display:flex;align-items:center;gap:12px;min-width:0;flex:1 1 240px}',
		'.zbb-ring{position:relative;width:58px;height:58px;flex-shrink:0;display:flex;align-items:center;justify-content:center}',
		'.zbb-ring svg{width:58px;height:58px;display:block;transform:rotate(-90deg)}',
		'.zbb-ring.is-spin svg{animation:zoraBbSpin 1.15s linear infinite}',
		'.zbb-ring-txt{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums}',
		'.zbb-ring-txt.is-sm{font-size:12px;font-weight:600}',
		'.zbb-hero-meta{min-width:0;display:flex;flex-direction:column;gap:2px}',
		'.zbb-title{font-size:15px;font-weight:600;color:var(--ink-primary);line-height:1.25}',
		'.zbb-sub{font-size:12px;color:var(--ink-muted);line-height:1.35}',
		'.zbb-ctrls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}',
		'.zbb-ctrls .zora-select{min-width:190px;max-width:260px;height:32px;min-height:32px}',
		'.zbb-run-btn{display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 14px;white-space:nowrap}',
		'.zbb-banner{display:flex;align-items:flex-start;gap:8px;padding:9px 11px;border-radius:10px;font-size:12px;line-height:1.45;border:1px solid var(--hairline);background:var(--surface-recessed);color:var(--ink-secondary)}',
		'.zbb-banner.is-warn{background:color-mix(in srgb,var(--warn) 10%,transparent);border-color:color-mix(in srgb,var(--warn) 32%,transparent);color:var(--warn)}',
		'.zbb-banner.is-bad{background:var(--danger-soft);border-color:color-mix(in srgb,var(--danger) 30%,transparent);color:var(--danger)}',
		'.zbb-banner.is-ok{background:var(--ok-soft);border-color:color-mix(in srgb,var(--ok) 28%,transparent);color:var(--ok)}',
		'.zbb-stepper{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}',
		'@media (max-width:640px){.zbb-stepper{grid-template-columns:1fr}}',
		'.zbb-step{position:relative;display:flex;flex-direction:column;gap:5px;padding:10px 11px;border-radius:12px;background:var(--surface-recessed);border:1px solid var(--hairline);transition:border-color 180ms ease,background 180ms ease}',
		'.zbb-step.is-active{border-color:rgba(var(--accent-rgb),.5);background:var(--accent-soft)}',
		'.zbb-step.is-done{border-color:color-mix(in srgb,var(--ok) 32%,transparent)}',
		'.zbb-step.is-skip,.zbb-step.is-unsat{border-style:dashed;opacity:.88}',
		'.zbb-step-top{display:flex;align-items:center;justify-content:space-between;gap:6px}',
		'.zbb-step-name{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;color:var(--ink-primary)}',
		'.zbb-step-dot{width:16px;height:16px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;background:var(--surface-pure);border:1px solid var(--hairline-strong);color:var(--ink-muted);flex-shrink:0}',
		'.zbb-step.is-active .zbb-step-dot{background:var(--accent);border-color:var(--accent);color:#fff;animation:zoraBbPulse 1.2s ease-in-out infinite}',
		'.zbb-step.is-done .zbb-step-dot{background:var(--ok);border-color:var(--ok);color:#fff}',
		'.zbb-step-val{display:flex;align-items:baseline;justify-content:space-between;gap:6px;font-variant-numeric:tabular-nums}',
		'.zbb-step-big{font-size:17px;font-weight:700;color:var(--ink-primary);letter-spacing:-.02em}',
		'.zbb-step-rtt{font-size:11.5px;color:var(--ink-muted)}',
		'.zbb-sat{height:4px;border-radius:999px;background:color-mix(in srgb,var(--ink-muted) 16%,transparent);overflow:hidden}',
		'.zbb-sat-fill{height:100%;border-radius:999px;background:var(--accent);transition:width 260ms ease}',
		'.zbb-sat-fill.is-ul{background:var(--ok)}',
		'.zbb-sat-fill.is-warn{background:var(--warn)}',
		'.zbb-chart-card{position:relative;padding:12px;border-radius:14px;background:var(--surface-recessed);border:1px solid var(--hairline);display:flex;flex-direction:column;gap:8px}',
		'.zbb-chart-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}',
		'.zbb-chart-title{font-size:12px;font-weight:600;color:var(--ink-primary)}',
		'.zbb-legend{display:flex;align-items:center;gap:10px;font-size:11px;color:var(--ink-muted);flex-wrap:wrap}',
		'.zbb-leg-i{display:inline-flex;align-items:center;gap:4px}',
		'.zbb-leg-sw{width:8px;height:8px;border-radius:2px;display:inline-block}',
		'.zbb-svg-wrap{position:relative;width:100%;user-select:none}',
		'.zbb-svg-wrap svg{width:100%;height:auto;display:block}',
		'.zbb-tip{position:absolute;pointer-events:none;z-index:20;padding:5px 8px;border-radius:8px;font-size:11px;line-height:1.35;background:var(--overlay-fill);border:1px solid var(--overlay-border);box-shadow:var(--overlay-shadow);color:var(--ink-primary);white-space:nowrap;transform:translate(-50%,-108%)}',
		'.zbb-scale{display:flex;flex-direction:column;gap:5px;padding:10px 12px;border-radius:12px;background:var(--surface-recessed);border:1px solid var(--hairline)}',
		'.zbb-scale-bar{position:relative;display:grid;grid-template-columns:repeat(6,1fr);height:10px;border-radius:999px;overflow:visible}',
		'.zbb-scale-seg:first-child{border-radius:999px 0 0 999px}',
		'.zbb-scale-seg:last-child{border-radius:0 999px 999px 0}',
		'.zbb-scale-mark{position:absolute;top:-5px;width:2px;height:20px;border-radius:2px;background:var(--ink-primary);box-shadow:0 0 0 2px var(--surface-pure);transform:translateX(-50%);transition:left 320ms ease}',
		'.zbb-scale-lbls{display:grid;grid-template-columns:repeat(6,1fr);font-size:10.5px;color:var(--ink-muted);text-align:center;font-variant-numeric:tabular-nums}',
		'.zbb-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}',
		'@media (max-width:640px){.zbb-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}',
		'.zbb-kpi{padding:9px 11px;border-radius:11px;background:var(--surface-recessed);border:1px solid var(--hairline);display:flex;flex-direction:column;gap:2px;min-width:0}',
		'.zbb-kpi-l{font-size:11px;color:var(--ink-muted)}',
		'.zbb-kpi-v{font-size:16px;font-weight:700;color:var(--ink-primary);font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
		'.zbb-kpi-s{font-size:11px;color:var(--ink-muted);font-variant-numeric:tabular-nums}',
		'.zbb-advice{display:flex;flex-direction:column;gap:4px;padding:10px 12px;border-radius:11px;background:var(--surface-recessed);border:1px solid var(--hairline);font-size:12px;line-height:1.45;color:var(--ink-secondary)}',
		'.zbb-tabs{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}',
		'.zbb-cmp{padding:11px 12px;border-radius:12px;background:var(--surface-recessed);border:1px solid rgba(var(--accent-rgb),.28);display:flex;flex-direction:column;gap:8px}',
		'.zbb-cmp-row{display:grid;grid-template-columns:92px 1fr 1fr 80px;gap:8px;align-items:center;font-size:12px;font-variant-numeric:tabular-nums}',
		'@media (max-width:640px){.zbb-cmp-row{grid-template-columns:72px 1fr 1fr 64px;font-size:11px}}',
		'.zbb-cmp-bar{height:6px;border-radius:999px;background:color-mix(in srgb,var(--ink-muted) 16%,transparent);overflow:hidden}',
		'.zbb-cmp-fill{height:100%;border-radius:999px}',
		'.zbb-hist-list{display:flex;flex-direction:column}',
		'.zbb-hist-row{position:relative;display:flex;align-items:center;gap:10px;padding:9px 8px;border-radius:10px;transition:background 140ms ease;flex-wrap:wrap}',
		'.zbb-hist-row:hover{background:var(--surface-recessed-hover)}',
		'.zbb-hist-row:not(:last-child)::after{content:"";position:absolute;left:8px;right:8px;bottom:0;height:1px;background:var(--hairline);opacity:.45;pointer-events:none}',
		'.zbb-hist-row:hover::after,.zbb-hist-row:has(+ .zbb-hist-row:hover)::after{opacity:0}',
		'.zbb-grade-pill{display:inline-flex;align-items:center;justify-content:center;min-width:34px;height:22px;padding:0 7px;border-radius:7px;font-size:12px;font-weight:700;font-variant-numeric:tabular-nums}',
		'.zbb-grade-pill.is-ok{color:var(--ok);background:var(--ok-soft)}',
		'.zbb-grade-pill.is-accent{color:var(--accent);background:var(--accent-soft)}',
		'.zbb-grade-pill.is-warn{color:var(--warn);background:color-mix(in srgb,var(--warn) 14%,transparent)}',
		'.zbb-grade-pill.is-bad{color:var(--danger);background:var(--danger-soft)}',
		'.zbb-grade-pill.is-muted{color:var(--ink-muted);background:var(--surface-recessed)}',
		'.zbb-hist-main{flex:1 1 200px;min-width:0;display:flex;flex-direction:column;gap:2px}',
		'.zbb-hist-t{font-size:12.5px;font-weight:500;color:var(--ink-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
		'.zbb-hist-m{font-size:11px;color:var(--ink-muted);font-variant-numeric:tabular-nums}',
		'.zbb-note-inp{height:26px;padding:0 8px;font-size:11.5px;width:128px;max-width:100%}',
		'.zbb-form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}',
		'@media (max-width:640px){.zbb-form-grid{grid-template-columns:1fr}}',
		'.zbb-ico-btn{width:28px;height:28px;min-height:28px;padding:0;display:inline-flex;align-items:center;justify-content:center;border-radius:8px}'
	].join('');
	document.head.appendChild(st);
}

function buildRingHtml(live, lastRec) {
	var running = !!live.running;
	var pct = Math.max(0, Math.min(100, Number(live.progress_pct) || 0));
	var grade = !running && lastRec && lastRec.grade ? lastRec.grade : null;
	var gm = gradeMeta(grade);
	var r = 24, circ = 2 * Math.PI * r;
	var dash = running ? (circ * 0.28) : (circ * (grade ? gm.pct : 0) / 100);
	var stroke = running ? 'var(--accent)' : (grade ? gm.color : 'var(--hairline-strong)');
	var inner = running ? (Math.round(pct) + '%') : (grade || '—');
	var cls = 'zbb-ring' + (running ? ' is-spin' : '');
	var tCls = 'zbb-ring-txt' + (running ? ' is-sm' : '');
	return '<div class="' + cls + '">' +
		'<svg viewBox="0 0 58 58" aria-hidden="true">' +
			'<circle cx="29" cy="29" r="' + r + '" fill="none" stroke="color-mix(in srgb,var(--ink-muted) 18%,transparent)" stroke-width="4.5"/>' +
			'<circle cx="29" cy="29" r="' + r + '" fill="none" stroke="' + stroke + '" stroke-width="4.5" stroke-linecap="round" stroke-dasharray="' + dash.toFixed(1) + ' ' + circ.toFixed(1) + '"/>' +
		'</svg>' +
		'<span class="' + tCls + '" style="color:' + (running ? 'var(--accent)' : (grade ? gm.color : 'var(--ink-muted)')) + ';">' + esc(inner) + '</span>' +
	'</div>';
}

function buildWaveformSvg(samples, idleP50, running, phase) {
	var W = 680, H = 228;
	var padL = 42, padR = 12, padT = 16, midY = 148, barTop = 162, barBot = 204;
	var plotW = W - padL - padR, rttH = midY - padT, barH = barBot - barTop;
	var pts = asArr(samples);

	if (!pts.length) {
		return '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Ping & throughput waveform">' +
			'<rect x="' + padL + '" y="' + padT + '" width="' + plotW + '" height="' + rttH + '" rx="8" fill="none" stroke="var(--hairline)" stroke-dasharray="3 4"/>' +
			'<line x1="' + padL + '" y1="' + (padT + rttH * 0.5) + '" x2="' + (W - padR) + '" y2="' + (padT + rttH * 0.5) + '" stroke="var(--hairline)" stroke-dasharray="4 4"/>' +
			'<text x="' + (padL + plotW / 2) + '" y="' + (padT + rttH / 2 + 4) + '" text-anchor="middle" fill="var(--ink-muted)" font-size="12">' +
				esc(running ? L('正在等待首个 Ping 采样…', 'Waiting for first RTT sample…') : L('点击右上角「开始测试」，实时绘制 Ping 与吞吐波形', 'Click Start Test to stream live Ping & throughput')) +
			'</text>' +
			'<text x="' + (padL + 6) + '" y="' + (barTop + barH / 2 + 4) + '" fill="var(--ink-muted)" font-size="10.5">' + esc(L('吞吐 (Mbps)', 'Throughput (Mbps)')) + '</text>' +
		'</svg>';
	}

	var maxT = Math.max(3000, Number(pts[pts.length - 1].t_ms) || 1);
	var maxRtt = 30, maxMbps = 10;
	pts.forEach(function(p) {
		if (p.rtt_ms != null && isFinite(p.rtt_ms)) maxRtt = Math.max(maxRtt, Number(p.rtt_ms) * 1.18);
		if (p.mbps != null && isFinite(p.mbps)) maxMbps = Math.max(maxMbps, Number(p.mbps) * 1.15);
	});
	if (idleP50 > 0) maxRtt = Math.max(maxRtt, idleP50 * 1.6);
	var xOf = function(t) { return padL + (Math.max(0, Number(t) || 0) / maxT) * plotW; };
	var yRtt = function(r) { return padT + rttH - (Math.max(0, Math.min(maxRtt, Number(r) || 0)) / maxRtt) * rttH; };
	var hBar = function(m) { return (Math.max(0, Math.min(maxMbps, Number(m) || 0)) / maxMbps) * barH; };

	// Phase background bands
	var bands = [], curBand = null;
	pts.forEach(function(p) {
		var ph = p.phase || 'idle';
		if (!curBand || curBand.phase !== ph) {
			curBand = { phase: ph, t0: Number(p.t_ms) || 0, t1: Number(p.t_ms) || 0 };
			bands.push(curBand);
		} else {
			curBand.t1 = Number(p.t_ms) || curBand.t0;
		}
	});
	var bandFill = function(ph) {
		if (ph === 'download') return 'rgba(59,130,246,0.10)';
		if (ph === 'upload') return 'rgba(16,185,129,0.11)';
		return 'rgba(148,163,184,0.08)';
	};
	var bandLbl = function(ph) {
		if (ph === 'download') return L('下载压测', 'DL');
		if (ph === 'upload') return L('上传压测', 'UL');
		return L('空载', 'Idle');
	};
	var bandsSvg = bands.map(function(b, i) {
		var x0 = i === 0 ? padL : xOf(b.t0);
		var x1 = i === bands.length - 1 ? (W - padR) : xOf(bands[i + 1].t0);
		var bw = Math.max(2, x1 - x0);
		return '<rect x="' + x0.toFixed(1) + '" y="' + padT + '" width="' + bw.toFixed(1) + '" height="' + (barBot - padT) + '" fill="' + bandFill(b.phase) + '"/>' +
			(bw > 34 ? '<text x="' + (x0 + 6).toFixed(1) + '" y="' + (padT + 12) + '" font-size="10" fill="var(--ink-muted)" font-weight="600">' + esc(bandLbl(b.phase)) + '</text>' : '');
	}).join('');

	// Horizontal grid lines + labels
	var gridSvg = [0, 0.5, 1].map(function(f) {
		var val = maxRtt * f, y = yRtt(val);
		return '<line x1="' + padL + '" y1="' + y.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + y.toFixed(1) + '" stroke="var(--hairline)" stroke-opacity="0.65"/>' +
			'<text x="' + (padL - 6) + '" y="' + (y + 3.5).toFixed(1) + '" text-anchor="end" font-size="10" fill="var(--ink-muted)">' + Math.round(val) + '</text>';
	}).join('');

	var baseSvg = '';
	if (idleP50 > 0) {
		var by = yRtt(idleP50);
		baseSvg = '<line x1="' + padL + '" y1="' + by.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + by.toFixed(1) + '" stroke="var(--ok)" stroke-width="1.2" stroke-dasharray="4 3" stroke-opacity="0.85"/>';
	}

	// Ping line + area
	var rttPts = pts.filter(function(p) { return p.rtt_ms != null && isFinite(p.rtt_ms); });
	var lineD = '', areaD = '', lastX = 0, lastY = 0;
	if (rttPts.length) {
		lineD = rttPts.map(function(p, idx) {
			var x = xOf(p.t_ms), y = yRtt(p.rtt_ms);
			lastX = x; lastY = y;
			return (idx === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1);
		}).join(' ');
		areaD = lineD + ' L' + lastX.toFixed(1) + ' ' + midY + ' L' + xOf(rttPts[0].t_ms).toFixed(1) + ' ' + midY + ' Z';
	}

	// Throughput bars
	var bwBar = Math.max(2.5, Math.min(10, (plotW / Math.max(12, pts.length)) * 0.72));
	var barsSvg = pts.map(function(p) {
		var m = Number(p.mbps) || 0;
		if (m <= 0) return '';
		var bh = Math.max(1.5, hBar(m));
		var x = xOf(p.t_ms) - bwBar / 2;
		var col = p.phase === 'upload' ? 'var(--ok)' : 'var(--accent)';
		return '<rect x="' + x.toFixed(1) + '" y="' + (barBot - bh).toFixed(1) + '" width="' + bwBar.toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="1.2" fill="' + col + '" fill-opacity="0.72"/>';
	}).join('');

	var liveDot = (running && rttPts.length)
		? ('<circle cx="' + lastX.toFixed(1) + '" cy="' + lastY.toFixed(1) + '" r="6" fill="var(--accent)" fill-opacity="0.22"/><circle cx="' + lastX.toFixed(1) + '" cy="' + lastY.toFixed(1) + '" r="3.2" fill="var(--accent)"/>')
		: (rttPts.length ? '<circle cx="' + lastX.toFixed(1) + '" cy="' + lastY.toFixed(1) + '" r="2.8" fill="var(--ink-primary)"/>' : '');

	// Time ticks
	var tickSvg = [0, 0.25, 0.5, 0.75, 1].map(function(f) {
		var t = (maxT * f) / 1000, x = padL + plotW * f;
		return '<text x="' + x.toFixed(1) + '" y="' + (H - 4) + '" text-anchor="' + (f === 0 ? 'start' : (f === 1 ? 'end' : 'middle')) + '" font-size="10" fill="var(--ink-muted)">' + t.toFixed(1) + 's</text>';
	}).join('');

	return '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Live Ping and throughput chart" data-zbb-max-t="' + maxT + '">' +
		bandsSvg + gridSvg + baseSvg +
		'<text x="4" y="' + (padT + 8) + '" font-size="9.5" fill="var(--ink-muted)">ms</text>' +
		'<line x1="' + padL + '" y1="' + barBot + '" x2="' + (W - padR) + '" y2="' + barBot + '" stroke="var(--hairline)"/>' +
		'<text x="' + (padL - 6) + '" y="' + (barTop + 8) + '" text-anchor="end" font-size="9.5" fill="var(--ink-muted)">' + Math.round(maxMbps) + '</text>' +
		'<text x="' + (padL - 6) + '" y="' + barBot + '" text-anchor="end" font-size="9.5" fill="var(--ink-muted)">0</text>' +
		barsSvg +
		(areaD ? '<path d="' + areaD + '" fill="var(--accent)" fill-opacity="0.14"/>' : '') +
		(lineD ? '<path d="' + lineD + '" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>' : '') +
		liveDot +
		tickSvg +
		'<line id="zbb-crosshair" x1="0" y1="' + padT + '" x2="0" y2="' + barBot + '" stroke="var(--ink-muted)" stroke-dasharray="2 3" opacity="0"/>' +
	'</svg>';
}

function buildStepperHtml(live, rec, refDl, refUl) {
	var runPhase = live.running ? String(live.phase || 'idle') : '';
	var idleS = live.idle || (rec && rec.idle) || null;
	var dlS = live.download || (rec && rec.download) || null;
	var ulS = live.upload || (rec && rec.upload) || null;

	var stepCls = function(key, st) {
		if (runPhase === key) return 'zbb-step is-active';
		if (st && st.status === 'ok') return 'zbb-step is-done';
		if (st && st.status === 'skipped') return 'zbb-step is-skip';
		if (st && st.status === 'unsatisfied') return 'zbb-step is-unsat';
		if (key === 'idle' && idleS && idleS.samples > 0 && !live.running) return 'zbb-step is-done';
		return 'zbb-step';
	};
	var dotHtml = function(key, num, st) {
		if (runPhase === key) return '<span class="zbb-step-dot">' + num + '</span>';
		if (key === 'idle' && idleS && idleS.samples > 0) return '<span class="zbb-step-dot">' + CHECK_SVG + '</span>';
		if (st && st.status === 'ok') return '<span class="zbb-step-dot">' + CHECK_SVG + '</span>';
		return '<span class="zbb-step-dot">' + num + '</span>';
	};
	var satBar = function(mbps, ref, isUl) {
		var pct = ref > 0 ? Math.min(100, Math.round((mbps / ref) * 100)) : (mbps > 0 ? 100 : 0);
		var warn = ref > 0 && mbps > 0 && (mbps / ref) < 0.75;
		return '<div class="zbb-sat"><div class="zbb-sat-fill' + (isUl ? ' is-ul' : '') + (warn ? ' is-warn' : '') + '" style="width:' + pct + '%;"></div></div>';
	};

	// Step 1: Idle
	var s1Big = idleS && idleS.samples > 0 ? fmtMs(idleS.p50_ms) : (runPhase === 'idle' && live.current_rtt_ms != null ? fmtMs(live.current_rtt_ms) : '—');
	var s1Sub = idleS && idleS.samples > 0 ? ('p95 ' + fmtMs(idleS.p95_ms) + ' · ' + L('抖动', 'jitter') + ' ' + fmtNum(idleS.jitter_ms, 1) + 'ms') : L('基线探测 3s', 'Baseline 3s');

	// Step 2: Download
	var dlLiveMbps = runPhase === 'download' ? Number(live.current_mbps) || 0 : (dlS ? Number(dlS.mbps_avg) || 0 : 0);
	var dlPeak = dlS ? Number(dlS.mbps_peak) || dlLiveMbps : dlLiveMbps;
	var dlRtt = dlS && dlS.status === 'ok' ? ('Δ ' + fmtMs(dlS.delta_ms, true)) : (runPhase === 'download' && live.current_rtt_ms != null ? fmtMs(live.current_rtt_ms) : (dlS && dlS.reason ? dlS.reason : L('压测 8s · 4 并发', '8s · 4 streams')));
	var dlBadge = dlS && dlS.status === 'ok' ? ('<span class="zbb-grade-pill ' + gradeMeta(gradeOfDelta(dlS.delta_ms)).cls + '">' + gradeOfDelta(dlS.delta_ms) + '</span>') : '';

	// Step 3: Upload
	var ulLiveMbps = runPhase === 'upload' ? Number(live.current_mbps) || 0 : (ulS ? Number(ulS.mbps_avg) || 0 : 0);
	var ulPeak = ulS ? Number(ulS.mbps_peak) || ulLiveMbps : ulLiveMbps;
	var ulSub = ulS && ulS.status === 'ok'
		? ('Δ ' + fmtMs(ulS.delta_ms, true))
		: (ulS && ulS.status === 'skipped' ? L('未配置上传源', 'No upload URL')
			: (ulS && ulS.status === 'unsatisfied' ? (L('未达标: ', 'Failed: ') + (ulS.reason || ''))
				: (runPhase === 'upload' && live.current_rtt_ms != null ? fmtMs(live.current_rtt_ms) : L('压测 8s · 4 并发', '8s · 4 streams'))));
	var ulBadge = ulS && ulS.status === 'ok' ? ('<span class="zbb-grade-pill ' + gradeMeta(gradeOfDelta(ulS.delta_ms)).cls + '">' + gradeOfDelta(ulS.delta_ms) + '</span>') : '';

	return '<div class="zbb-stepper">' +
		'<div class="' + stepCls('idle', null) + '">' +
			'<div class="zbb-step-top"><span class="zbb-step-name">' + dotHtml('idle', '1', null) + esc(L('空载基线', 'Idle Baseline')) + '</span><span class="zbb-step-rtt">3s</span></div>' +
			'<div class="zbb-step-val"><span class="zbb-step-big">' + esc(s1Big) + '</span><span class="zbb-step-rtt">' + esc(s1Sub) + '</span></div>' +
		'</div>' +
		'<div class="' + stepCls('download', dlS) + '">' +
			'<div class="zbb-step-top"><span class="zbb-step-name">' + dotHtml('download', '2', dlS) + esc(L('下载压测', 'Download')) + '</span>' + dlBadge + '</div>' +
			'<div class="zbb-step-val"><span class="zbb-step-big">' + esc(dlLiveMbps > 0 ? (fmtMbps(dlLiveMbps) + ' Mbps') : '—') + '</span><span class="zbb-step-rtt">' + esc(dlRtt) + '</span></div>' +
			satBar(dlPeak, refDl, false) +
		'</div>' +
		'<div class="' + stepCls('upload', ulS) + '">' +
			'<div class="zbb-step-top"><span class="zbb-step-name">' + dotHtml('upload', '3', ulS) + esc(L('上传压测', 'Upload')) + '</span>' + ulBadge + '</div>' +
			'<div class="zbb-step-val"><span class="zbb-step-big">' + esc(ulLiveMbps > 0 ? (fmtMbps(ulLiveMbps) + ' Mbps') : (ulS && ulS.status === 'skipped' ? L('跳过', 'Skip') : '—')) + '</span><span class="zbb-step-rtt" title="' + esc(ulSub) + '">' + esc(ulSub) + '</span></div>' +
			satBar(ulPeak, refUl, true) +
		'</div>' +
	'</div>';
}

function buildCompareHtml(a, b) {
	if (!a || !b) return '';
	var bar = function(val, max, color) {
		var pct = max > 0 ? Math.min(100, Math.round((Math.max(0, Number(val) || 0) / max) * 100)) : 0;
		return '<div class="zbb-cmp-bar"><div class="zbb-cmp-fill" style="width:' + pct + '%;background:' + color + ';"></div></div>';
	};
	var row = function(label, av, bv, unit, betterLower) {
		var max = Math.max(1, Number(av) || 0, Number(bv) || 0);
		var diff = (Number(bv) || 0) - (Number(av) || 0);
		var good = betterLower ? diff <= 0 : diff >= 0;
		var dTxt = (diff > 0 ? '+' : '') + (Math.abs(diff) >= 100 ? Math.round(diff) : diff.toFixed(1)) + unit;
		return '<div class="zbb-cmp-row">' +
			'<span style="color:var(--ink-muted);">' + esc(label) + '</span>' +
			'<div><div>' + esc(fmtNum(av, Math.abs(av) >= 100 ? 0 : 1) + unit) + '</div>' + bar(av, max, 'var(--ink-muted)') + '</div>' +
			'<div><div>' + esc(fmtNum(bv, Math.abs(bv) >= 100 ? 0 : 1) + unit) + '</div>' + bar(bv, max, good ? 'var(--ok)' : 'var(--warn)') + '</div>' +
			'<span style="text-align:right;font-weight:600;color:' + (good ? 'var(--ok)' : 'var(--warn)') + ';">' + esc(dTxt) + '</span>' +
		'</div>';
	};
	var nameA = a.note || fmtClock(a.ts), nameB = b.note || fmtClock(b.ts);
	return '<div class="zbb-cmp">' +
		'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
			'<span style="font-size:12px;font-weight:600;color:var(--ink-primary);">' + esc(L('调参前后对比', 'Before / After Comparison')) + '</span>' +
			'<span style="font-size:12px;display:inline-flex;align-items:center;gap:6px;">' +
				'<span class="zbb-grade-pill ' + gradeMeta(a.grade).cls + '">' + esc(a.grade) + '</span>' +
				'<span style="color:var(--ink-muted);">→</span>' +
				'<span class="zbb-grade-pill ' + gradeMeta(b.grade).cls + '">' + esc(b.grade) + '</span>' +
			'</span>' +
		'</div>' +
		'<div class="zbb-cmp-row" style="font-size:11px;color:var(--ink-muted);"><span></span><span>A: ' + esc(nameA) + '</span><span>B: ' + esc(nameB) + '</span><span style="text-align:right;">Δ (B−A)</span></div>' +
		row(L('下载膨胀', 'DL Δ'), a.download && a.download.delta_ms, b.download && b.download.delta_ms, ' ms', true) +
		row(L('下载均速', 'DL Avg'), a.download && a.download.mbps_avg, b.download && b.download.mbps_avg, ' M', false) +
		row(L('上传膨胀', 'UL Δ'), a.upload && a.upload.delta_ms, b.upload && b.upload.delta_ms, ' ms', true) +
		row('RPM', a.rpm_loaded, b.rpm_loaded, '', false) +
	'</div>';
}

return baseclass.extend({
	_stopPoll: function(ctrl) {
		if (ctrl && ctrl._bbPollTimer) {
			clearTimeout(ctrl._bbPollTimer);
			ctrl._bbPollTimer = null;
		}
	},

	_isOpen: function(ctrl, el) {
		return !!(el && !el.hidden && el.isConnected && (!ctrl || (!ctrl._destroyed && ctrl.section === 'modules' && ctrl._activeModuleConfig === MODULE_ID)));
	},

	_startPoll: function(ctrl, el) {
		var self = this;
		this._stopPoll(ctrl);
		if (!ctrl || !this._isOpen(ctrl, el)) return;
		var tick = function() {
			if (!self._isOpen(ctrl, el)) { self._stopPoll(ctrl); return; }
			var st = ctrl._bbState;
			if (!st || !st.live || !st.live.running) { self._stopPoll(ctrl); return; }
			callRead('live', {}).then(function(res) {
				if (!self._isOpen(ctrl, el)) return;
				var lv = unwrapRead(res);
				if (!lv) return;
				var wasRunning = !!(st.live && st.live.running);
				st.live = lv;
				self._patchLive(ctrl, el);
				if (wasRunning && !lv.running) {
					return callRead('history', { limit: 90 }).then(function(hRes) {
						var hd = unwrapRead(hRes);
						if (hd && Array.isArray(hd.items)) st.history = hd.items;
						if (self._isOpen(ctrl, el)) self.paintConfigCard(ctrl, el);
					});
				}
			}).finally(function() {
				if (self._isOpen(ctrl, el) && ctrl._bbState && ctrl._bbState.live && ctrl._bbState.live.running) {
					ctrl._bbPollTimer = setTimeout(tick, LIVE_POLL_MS);
				}
			});
		};
		ctrl._bbPollTimer = setTimeout(tick, LIVE_POLL_MS);
	},

	_patchLive: function(ctrl, el) {
		var st = ctrl._bbState;
		if (!st) return;
		var lv = asObj(st.live);
		var rec = lv.running ? null : (lv.last_result || st.history[0] || null);
		var cfg = asObj(st.config);

		var ringHost = el.querySelector('#zbb-ring-host');
		if (ringHost) ringHost.innerHTML = buildRingHtml(lv, rec);
		var titleEl = el.querySelector('#zbb-hero-title');
		if (titleEl) {
			titleEl.textContent = lv.running
				? (phaseLabel(lv.phase) + ' · ' + ((Number(lv.elapsed_ms) || 0) / 1000).toFixed(1) + 's')
				: (rec ? (L('评级 ', 'Grade ') + rec.grade + ' · ' + gradeMeta(rec.grade).label) : L('尚未测试', 'Not tested yet'));
		}
		var subEl = el.querySelector('#zbb-hero-sub');
		if (subEl) {
			if (lv.running) {
				subEl.textContent = (lv.current_rtt_ms != null ? ('Ping ' + fmtMs(lv.current_rtt_ms)) : L('探测中…', 'Probing…')) +
					(Number(lv.current_mbps) > 0 ? (' · ' + fmtMbps(lv.current_mbps) + ' Mbps') : '');
			} else if (lv.phase === 'cancelled') {
				subEl.textContent = L('上次压测已手动取消', 'Last run cancelled');
			} else if (lv.error) {
				subEl.textContent = String(lv.error);
			} else if (rec) {
				subEl.textContent = (rec.source_name || rec.source_id || '') + ' · ' + fmtClock(rec.ts);
			}
		}
		var stepHost = el.querySelector('#zbb-stepper-host');
		if (stepHost) stepHost.innerHTML = buildStepperHtml(lv, rec, Number(cfg.reference_dl_mbps) || 0, Number(cfg.reference_ul_mbps) || 0);
		var waveHost = el.querySelector('#zbb-wave-host');
		if (waveHost) {
			var pts = (lv.running || (lv.samples && lv.samples.length)) ? asArr(lv.samples) : (rec ? asArr(rec.samples) : []);
			var idleP50 = (lv.idle && Number(lv.idle.p50_ms)) || (rec && rec.idle && Number(rec.idle.p50_ms)) || 0;
			waveHost.innerHTML = buildWaveformSvg(pts, idleP50, !!lv.running, lv.phase);
			this._bindWaveformHover(waveHost, pts);
		}
	},

	_bindWaveformHover: function(host, pts) {
		var svg = host.querySelector('svg');
		var tip = host.querySelector('.zbb-tip');
		if (!svg || !pts || !pts.length) return;
		if (!tip) {
			tip = document.createElement('div');
			tip.className = 'zbb-tip';
			tip.hidden = true;
			host.appendChild(tip);
		}
		var ch = svg.querySelector('#zbb-crosshair');
		var maxT = Number(svg.getAttribute('data-zbb-max-t')) || 1;
		svg.onpointermove = function(ev) {
			var r = svg.getBoundingClientRect();
			if (!r.width) return;
			var vx = ((ev.clientX - r.left) / r.width) * 680;
			var frac = Math.max(0, Math.min(1, (vx - 42) / (680 - 54)));
			var tTarget = frac * maxT;
			var best = pts[0], bestD = Infinity;
			for (var i = 0; i < pts.length; i++) {
				var d = Math.abs((Number(pts[i].t_ms) || 0) - tTarget);
				if (d < bestD) { bestD = d; best = pts[i]; }
			}
			var cx = 42 + ((Number(best.t_ms) || 0) / maxT) * (680 - 54);
			if (ch) { ch.setAttribute('x1', cx.toFixed(1)); ch.setAttribute('x2', cx.toFixed(1)); ch.setAttribute('opacity', '0.65'); }
			var phTxt = best.phase === 'download' ? L('下载', 'DL') : (best.phase === 'upload' ? L('上传', 'UL') : L('空载', 'Idle'));
			tip.textContent = ((Number(best.t_ms) || 0) / 1000).toFixed(1) + 's · ' + phTxt +
				' · Ping ' + (best.rtt_ms != null ? fmtMs(best.rtt_ms) : '—') +
				(Number(best.mbps) > 0 ? (' · ' + fmtMbps(best.mbps) + ' Mbps') : '');
			tip.style.left = Math.max(12, Math.min(88, (cx / 680) * 100)) + '%';
			tip.style.top = '26%';
			tip.hidden = false;
		};
		svg.onpointerleave = function() {
			if (ch) ch.setAttribute('opacity', '0');
			tip.hidden = true;
		};
	},

	closeConfig: function(ctrl, card) {
		this._stopPoll(ctrl);
		if (ctrl && ctrl._activeModuleConfig === MODULE_ID) ctrl._activeModuleConfig = null;
		var el = card || gEl('zora-ext-mod-set-card');
		if (el) {
			el.hidden = true;
			el.innerHTML = '';
		}
	},

	openConfig: function(ctrl, card) {
		injectStyles();
		var self = this;
		var el = card || gEl('zora-ext-mod-set-card');
		if (!el) return Promise.resolve();
		this._stopPoll(ctrl);
		if (ctrl && typeof ctrl._closeAutoDirectConfig === 'function') ctrl._closeAutoDirectConfig({ keepDrawer: true });
		if (ctrl) ctrl._activeModuleConfig = MODULE_ID;
		el.hidden = false;
		el.innerHTML = '<div class="zora-empty"><div class="spinning">' + esc(L('正在加载 Bufferbloat 控制台…', 'Loading Bufferbloat…')) + '</div></div>';
		var reqSeq = ((ctrl && ctrl._bbSeq) || 0) + 1;
		if (ctrl) ctrl._bbSeq = reqSeq;

		return Promise.all([
			callRead('live', {}),
			callRead('config_get', {}),
			callRead('history', { limit: 90 })
		]).then(function(arr) {
			if (ctrl && (ctrl._destroyed || ctrl.section !== 'modules' || ctrl._bbSeq !== reqSeq || ctrl._activeModuleConfig !== MODULE_ID)) return;
			var lv = unwrapRead(arr[0]) || {};
			var cfgResp = unwrapRead(arr[1]) || {};
			var histResp = unwrapRead(arr[2]) || {};
			ctrl._bbState = {
				live: lv,
				config: asObj(cfgResp.config || cfgResp),
				presets: asArr(cfgResp.presets),
				history: asArr(histResp.items),
				tab: (ctrl._bbState && ctrl._bbState.tab) || 'history',
				compareIds: (ctrl._bbState && ctrl._bbState.compareIds) || []
			};
			self.paintConfigCard(ctrl, el);
			try { el.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (e) {}
		}).catch(function(err) {
			el.innerHTML = '<div class="zora-empty">' + esc(L('加载失败: ', 'Load failed: ') + ((err && err.message) || '')) + '</div>';
		});
	},

	paintConfigCard: function(ctrl, card) {
		var self = this, el = card || gEl('zora-ext-mod-set-card');
		if (!el || !ctrl || !ctrl._bbState || ctrl._destroyed || ctrl.section !== 'modules') return;
		var st = ctrl._bbState;
		var lv = asObj(st.live), cfg = asObj(st.config), presets = asArr(st.presets), hist = asArr(st.history);
		var custom = asArr(cfg.custom_sources);
		var running = !!lv.running;
		var rec = running ? null : (lv.last_result || hist[0] || null);
		var refDl = Number(cfg.reference_dl_mbps) || 0, refUl = Number(cfg.reference_ul_mbps) || 0;

		var allSources = presets.concat(custom.map(function(c) {
			return { id: c.id, name: L('[自定义] ', '[Custom] ') + c.name, download_url: c.download_url, upload_url: c.upload_url, probe_url: c.probe_url, note: L('自定义 HTTPS 测速源', 'Custom HTTPS endpoint'), proxy_warning: null };
		}));
		var selId = String(cfg.preset_id || (presets[0] && presets[0].id) || 'apple_cn');
		var curSrc = allSources.find(function(s) { return s.id === selId; }) || allSources[0] || null;
		var wavePts = (running || (lv.samples && lv.samples.length)) ? asArr(lv.samples) : (rec ? asArr(rec.samples) : []);
		var idleP50 = (lv.idle && Number(lv.idle.p50_ms)) || (rec && rec.idle && Number(rec.idle.p50_ms)) || 0;

		var warnHtml = '';
		if (curSrc && curSrc.proxy_warning) {
			warnHtml += '<div class="zbb-banner is-warn">' + WARN_SVG + '<span>' + esc(curSrc.proxy_warning) + '</span></div>';
		}
		if (!running && rec && rec.saturation_warning) {
			warnHtml += '<div class="zbb-banner is-warn">' + WARN_SVG + '<span>' + esc(L('本次压测峰值低于参考带宽 75%，可能未打满 WAN 队列，评级仅供参考。', 'Peak throughput stayed below 75% of reference rate; WAN queue may not be saturated.')) + '</span></div>';
		}
		if (lv.error) {
			warnHtml += '<div class="zbb-banner is-bad">' + WARN_SVG + '<span>' + esc(lv.error) + '</span></div>';
		}

		var gradeScaleHtml = '';
		if (rec && rec.grade) {
			var mp = scaleMarkerPct(rec.worst_delta_ms);
			var segs = [
				{ k: 'A+', c: '#10b981', r: '<5' },
				{ k: 'A',  c: '#34d399', r: '5–30' },
				{ k: 'B',  c: '#3b82f6', r: '30–60' },
				{ k: 'C',  c: '#f59e0b', r: '60–200' },
				{ k: 'D',  c: '#f97316', r: '200–400' },
				{ k: 'F',  c: '#ef4444', r: '≥400ms' }
			];
			gradeScaleHtml = '<div class="zbb-scale">' +
				'<div class="zbb-scale-bar">' +
					segs.map(function(s) { return '<div class="zbb-scale-seg" style="background:' + s.c + ';opacity:.82;"></div>'; }).join('') +
					'<div class="zbb-scale-mark" style="left:' + mp.toFixed(1) + '%;"></div>' +
				'</div>' +
				'<div class="zbb-scale-lbls">' + segs.map(function(s) { return '<span><strong style="color:' + (s.k === rec.grade ? 'var(--ink-primary)' : 'inherit') + ';">' + s.k + '</strong> ' + s.r + '</span>'; }).join('') + '</div>' +
			'</div>';
		}

		var kpiHtml = '';
		if (rec) {
			var dlOk = rec.download && rec.download.status === 'ok';
			var ulOk = rec.upload && rec.upload.status === 'ok';
			kpiHtml = '<div class="zbb-kpis">' +
				'<div class="zbb-kpi"><span class="zbb-kpi-l">' + esc(L('空载延迟 (p50)', 'Idle RTT (p50)')) + '</span><span class="zbb-kpi-v">' + esc(fmtMs(rec.idle && rec.idle.p50_ms)) + '</span><span class="zbb-kpi-s">p95 ' + esc(fmtMs(rec.idle && rec.idle.p95_ms)) + '</span></div>' +
				'<div class="zbb-kpi"><span class="zbb-kpi-l">' + esc(L('下载膨胀 (+Δ)', 'DL Bloat (+Δ)')) + '</span><span class="zbb-kpi-v">' + esc(dlOk ? fmtMs(rec.download.delta_ms, true) : '—') + '</span><span class="zbb-kpi-s">' + esc(dlOk ? (fmtMbps(rec.download.mbps_avg) + ' / ' + fmtMbps(rec.download.mbps_peak) + ' Mbps') : (rec.download && rec.download.reason || '—')) + '</span></div>' +
				'<div class="zbb-kpi"><span class="zbb-kpi-l">' + esc(L('上传膨胀 (+Δ)', 'UL Bloat (+Δ)')) + '</span><span class="zbb-kpi-v">' + esc(ulOk ? fmtMs(rec.upload.delta_ms, true) : (rec.upload && rec.upload.status === 'skipped' ? L('已跳过', 'Skipped') : L('未达标', 'Failed'))) + '</span><span class="zbb-kpi-s">' + esc(ulOk ? (fmtMbps(rec.upload.mbps_avg) + ' / ' + fmtMbps(rec.upload.mbps_peak) + ' Mbps') : (rec.upload && rec.upload.reason || '—')) + '</span></div>' +
				'<div class="zbb-kpi"><span class="zbb-kpi-l">' + esc(L('负载响应 (RPM)', 'Loaded RPM')) + '</span><span class="zbb-kpi-v">' + esc(rec.rpm_loaded ? String(rec.rpm_loaded) : '—') + '</span><span class="zbb-kpi-s">' + esc(L('空载 ', 'Idle ') + (rec.rpm_idle || '—')) + '</span></div>' +
			'</div>';
		}

		var adviceHtml = (rec && asArr(rec.advice).length)
			? ('<div class="zbb-advice">' + rec.advice.map(function(line) { return '<div>• ' + esc(line) + '</div>'; }).join('') + '</div>')
			: '';

		var cmpIds = asArr(st.compareIds).filter(function(id) { return hist.some(function(h) { return h.id === id; }); }).slice(0, 2);
		st.compareIds = cmpIds;
		var cmpA = cmpIds.length === 2 ? hist.find(function(h) { return h.id === cmpIds[0]; }) : null;
		var cmpB = cmpIds.length === 2 ? hist.find(function(h) { return h.id === cmpIds[1]; }) : null;

		var histPanelHtml = (cmpA && cmpB ? buildCompareHtml(cmpB, cmpA) : (hist.length >= 2 ? '<div class="zora-muted-note">' + esc(L('勾选任意两条历史记录，即可并排对比调参前后差异。', 'Select any two runs to compare Before / After.')) + '</div>' : '')) +
			'<div class="zbb-hist-list">' + (hist.length ? hist.map(function(h) {
				var checked = cmpIds.indexOf(h.id) !== -1;
				var gm = gradeMeta(h.grade);
				var dlTxt = h.download && h.download.status === 'ok' ? ('↓ ' + fmtMbps(h.download.mbps_avg) + 'M (' + fmtMs(h.download.delta_ms, true) + ')') : '↓ —';
				var ulTxt = h.upload && h.upload.status === 'ok' ? ('↑ ' + fmtMbps(h.upload.mbps_avg) + 'M (' + fmtMs(h.upload.delta_ms, true) + ')') : (h.upload && h.upload.status === 'skipped' ? '↑ ' + L('跳过', 'Skip') : '↑ —');
				return '<div class="zbb-hist-row">' +
					'<input type="checkbox" data-zbb-cmp="' + esc(h.id) + '"' + (checked ? ' checked' : '') + ' title="' + esc(L('勾选参与对比', 'Select to compare')) + '">' +
					'<span class="zbb-grade-pill ' + gm.cls + '">' + esc(h.grade) + '</span>' +
					'<div class="zbb-hist-main"><span class="zbb-hist-t">' + esc(h.source_name || h.source_id) + (h.note ? (' · ' + esc(h.note)) : '') + '</span>' +
						'<span class="zbb-hist-m mono">' + esc(fmtClock(h.ts) + ' · ' + dlTxt + ' · ' + ulTxt + ' · RPM ' + (h.rpm_loaded || '—')) + '</span></div>' +
					'<input type="text" class="zora-input zbb-note-inp" data-zbb-note-inp="' + esc(h.id) + '" value="' + esc(h.note || '') + '" placeholder="' + esc(L('备注如 cake 90%', 'Note e.g. cake 90%')) + '">' +
					'<button type="button" class="btn-ghost is-xs" data-zbb-note-save="' + esc(h.id) + '">' + esc(L('保存', 'Save')) + '</button>' +
					'<button type="button" class="btn-ghost is-xs is-danger-txt zbb-ico-btn" data-zbb-del="' + esc(h.id) + '" aria-label="' + esc(L('删除', 'Delete')) + '">' + TRASH_SVG + '</button>' +
				'</div>';
			}).join('') : '<div class="zora-muted-note" style="padding:12px 4px;">' + esc(L('暂无测速记录，点上方「开始测试」跑出第一条基线吧。', 'No runs yet. Click Start Test above.')) + '</div>') + '</div>';

		var advPanelHtml =
			'<div class="zbb-form-grid">' +
				'<label class="zora-field"><span>' + esc(L('参考下行带宽 (Mbps，用于饱和度告警)', 'Reference Download (Mbps)')) + '</span><input type="number" min="0" step="1" class="zora-input tabular" id="zbb-ref-dl" value="' + esc(refDl > 0 ? String(refDl) : '') + '" placeholder="930"></label>' +
				'<label class="zora-field"><span>' + esc(L('参考上行带宽 (Mbps，用于饱和度告警)', 'Reference Upload (Mbps)')) + '</span><input type="number" min="0" step="1" class="zora-input tabular" id="zbb-ref-ul" value="' + esc(refUl > 0 ? String(refUl) : '') + '" placeholder="93"></label>' +
			'</div>' +
			'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:6px 0;">' +
				'<label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;color:var(--ink-primary);cursor:pointer;"><input type="checkbox" id="zbb-sched-on"' + (cfg.schedule_enabled ? ' checked' : '') + '><span>' + esc(L('启用每日低频定时自检（默认关闭）', 'Enable daily scheduled test (off by default)')) + '</span></label>' +
				'<div style="display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--ink-muted);"><span>' + esc(L('执行小时 (0–23)', 'Hour')) + '</span><input type="number" min="0" max="23" class="zora-input tabular" id="zbb-sched-hr" style="width:68px;height:30px;" value="' + esc(String(cfg.schedule_hour != null ? cfg.schedule_hour : 4)) + '"><button type="button" class="btn-tactile is-primary is-sm" id="zbb-save-cfg">' + esc(L('保存设置', 'Save')) + '</button></div>' +
			'</div>' +
			'<div class="zora-divider"></div>' +
			'<div style="font-size:12px;font-weight:600;color:var(--ink-primary);">' + esc(L('自定义测速源（可选，最多 ' + MAX_CUSTOM + ' 个）', 'Custom Sources (optional)')) + '</div>' +
			'<div class="zora-muted-note">' + esc(L('提示：请填写公网/VPS/LibreSpeed 地址，局域网地址不经过 PPPoE WAN，无法检验 SQM/QoSmate。', 'Use public/VPS HTTPS endpoints; LAN endpoints bypass PPPoE WAN and cannot grade SQM.')) + '</div>' +
			'<div class="zbb-form-grid">' +
				'<input type="text" class="zora-input" id="zbb-cs-name" placeholder="' + esc(L('名称，如：自建 VPS', 'Name, e.g. My VPS')) + '">' +
				'<input type="text" class="zora-input" id="zbb-cs-probe" placeholder="' + esc(L('延迟探针 URL（必填，如 https://.../204）', 'Probe URL (required)')) + '">' +
				'<input type="text" class="zora-input" id="zbb-cs-dl" placeholder="' + esc(L('下载压测 URL（HTTPS GET）', 'Download URL (HTTPS GET)')) + '">' +
				'<input type="text" class="zora-input" id="zbb-cs-ul" placeholder="' + esc(L('上传压测 URL（HTTPS POST，可留空）', 'Upload URL (HTTPS POST, optional)')) + '">' +
			'</div>' +
			'<div style="display:flex;justify-content:flex-end;"><button type="button" class="btn-ghost is-sm" id="zbb-cs-add">' + esc(L('+ 添加自定义源', '+ Add Custom Source')) + '</button></div>' +
			(custom.length ? ('<div class="zbb-hist-list">' + custom.map(function(cs) {
				return '<div class="zbb-hist-row"><div class="zbb-hist-main"><span class="zbb-hist-t">' + esc(cs.name) + '</span><span class="zbb-hist-m mono">' + esc(cs.probe_url) + '</span></div>' +
					'<button type="button" class="btn-ghost is-xs is-danger-txt zbb-ico-btn" data-zbb-cs-del="' + esc(cs.id) + '">' + TRASH_SVG + '</button></div>';
			}).join('') + '</div>') : '');

		el.innerHTML = '<div class="zbb-root">' +
			'<div class="zbb-head">' +
				'<div class="zbb-hero-l">' +
					'<div id="zbb-ring-host">' + buildRingHtml(lv, rec) + '</div>' +
					'<div class="zbb-hero-meta">' +
						'<div class="zbb-title" id="zbb-hero-title">' + esc(running ? (phaseLabel(lv.phase) + ' · ' + ((Number(lv.elapsed_ms) || 0) / 1000).toFixed(1) + 's') : (rec ? (L('评级 ', 'Grade ') + rec.grade + ' · ' + gradeMeta(rec.grade).label) : L('尚未测试', 'Not tested yet'))) + '</div>' +
						'<div class="zbb-sub" id="zbb-hero-sub">' + esc(running ? (L('正在实时采样…', 'Sampling live…')) : (curSrc ? curSrc.note : '')) + '</div>' +
					'</div>' +
				'</div>' +
				'<div class="zbb-ctrls">' +
					'<select class="zora-select" id="zbb-preset-sel"' + (running ? ' disabled' : '') + ' aria-label="' + esc(L('测速源预设', 'Test source')) + '">' +
						allSources.map(function(s) { return '<option value="' + esc(s.id) + '"' + (s.id === selId ? ' selected' : '') + '>' + esc(s.name) + '</option>'; }).join('') +
					'</select>' +
					(running
						? '<button type="button" class="btn-tactile is-danger zbb-run-btn" id="zbb-cancel-btn">' + STOP_SVG + '<span>' + esc(L('取消', 'Cancel')) + '</span></button>'
						: '<button type="button" class="btn-tactile is-primary zbb-run-btn" id="zbb-start-btn">' + PLAY_SVG + '<span>' + esc(L('开始测试', 'Start Test')) + '</span></button>') +
					'<button type="button" class="btn-ghost is-sm zbb-ico-btn" id="zbb-close-btn" aria-label="' + esc(L('收起', 'Close')) + '">' + CLOSE_SVG + '</button>' +
				'</div>' +
			'</div>' +
			warnHtml +
			'<div id="zbb-stepper-host">' + buildStepperHtml(lv, rec, refDl, refUl) + '</div>' +
			'<div class="zbb-chart-card">' +
				'<div class="zbb-chart-head">' +
					'<span class="zbb-chart-title">' + esc(L('实时 Ping (RTT ms) 与吞吐波形', 'Live Ping (RTT ms) & Throughput')) + '</span>' +
					'<div class="zbb-legend">' +
						'<span class="zbb-leg-i"><i class="zbb-leg-sw" style="background:var(--accent);"></i>' + esc(L('Ping 曲线 / 下载 Mbps', 'Ping / DL Mbps')) + '</span>' +
						'<span class="zbb-leg-i"><i class="zbb-leg-sw" style="background:var(--ok);"></i>' + esc(L('空载基线 / 上传 Mbps', 'Baseline / UL Mbps')) + '</span>' +
					'</div>' +
				'</div>' +
				'<div class="zbb-svg-wrap" id="zbb-wave-host">' + buildWaveformSvg(wavePts, idleP50, running, lv.phase) + '</div>' +
			'</div>' +
			gradeScaleHtml + kpiHtml + adviceHtml +
			'<div class="zbb-tabs">' +
				'<div class="seg-control">' +
					'<button type="button" class="seg-btn' + (st.tab === 'history' ? ' is-active' : '') + '" data-zbb-tab="history">' + esc(L('历史与对比', 'History & Compare') + ' (' + hist.length + ')') + '</button>' +
					'<button type="button" class="seg-btn' + (st.tab === 'advanced' ? ' is-active' : '') + '" data-zbb-tab="advanced">' + esc(L('高级设置', 'Advanced')) + '</button>' +
				'</div>' +
				(st.tab === 'history' && hist.length ? '<button type="button" class="btn-ghost is-xs is-danger-txt" id="zbb-clear-all">' + esc(L('清空历史', 'Clear All')) + '</button>' : '') +
			'</div>' +
			(st.tab === 'advanced' ? advPanelHtml : histPanelHtml) +
		'</div>';

		var waveHost = el.querySelector('#zbb-wave-host');
		if (waveHost) this._bindWaveformHover(waveHost, wavePts);

		var closeBtn = el.querySelector('#zbb-close-btn');
		if (closeBtn) closeBtn.addEventListener('click', function() { self.closeConfig(ctrl, el); });

		var presetSel = el.querySelector('#zbb-preset-sel');
		if (presetSel) presetSel.addEventListener('change', function() {
			var nextId = String(presetSel.value || '');
			cfg.preset_id = nextId;
			callWrite('config_set', { preset_id: nextId }).then(function(res) {
				if (res && res.config) st.config = res.config;
				self.paintConfigCard(ctrl, el);
			}).catch(function(err) { toast(L('切换测速源失败: ', 'Failed: ') + err.message, 'danger'); });
		});

		var startBtn = el.querySelector('#zbb-start-btn');
		if (startBtn) startBtn.addEventListener('click', function() {
			startBtn.disabled = true;
			callWrite('run_start', { source_id: String(cfg.preset_id || 'apple_cn') }).then(function(res) {
				st.live = { running: true, job_id: res.job_id, phase: 'idle', progress_pct: 0, elapsed_ms: 0, samples: [], last_result: st.live.last_result };
				self.paintConfigCard(ctrl, el);
				self._startPoll(ctrl, el);
			}).catch(function(err) {
				startBtn.disabled = false;
				toast(L('启动测试失败: ', 'Start failed: ') + err.message, 'danger');
			});
		});

		var cancelBtn = el.querySelector('#zbb-cancel-btn');
		if (cancelBtn) cancelBtn.addEventListener('click', function() {
			cancelBtn.disabled = true;
			callWrite('run_cancel', {}).then(function() {
				toast(L('正在取消测试…', 'Cancelling…'), 'ok');
			}).catch(function(err) {
				cancelBtn.disabled = false;
				toast(L('取消失败: ', 'Cancel failed: ') + err.message, 'danger');
			});
		});

		el.querySelectorAll('[data-zbb-tab]').forEach(function(tb) {
			tb.addEventListener('click', function() {
				st.tab = tb.getAttribute('data-zbb-tab') || 'history';
				self.paintConfigCard(ctrl, el);
			});
		});

		el.querySelectorAll('[data-zbb-cmp]').forEach(function(cb) {
			cb.addEventListener('change', function() {
				var id = cb.getAttribute('data-zbb-cmp');
				if (cb.checked) {
					if (st.compareIds.indexOf(id) === -1) st.compareIds.push(id);
					if (st.compareIds.length > 2) st.compareIds.shift();
				} else {
					st.compareIds = st.compareIds.filter(function(x) { return x !== id; });
				}
				self.paintConfigCard(ctrl, el);
			});
		});

		el.querySelectorAll('[data-zbb-note-save]').forEach(function(btn) {
			btn.addEventListener('click', function() {
				var id = btn.getAttribute('data-zbb-note-save');
				var inp = el.querySelector('[data-zbb-note-inp="' + id + '"]');
				var note = inp ? String(inp.value || '').trim() : '';
				btn.disabled = true;
				callWrite('history_note', { id: id, note: note }).then(function() {
					hist.forEach(function(h) { if (h.id === id) h.note = note; });
					toast(L('备注已保存', 'Note saved'), 'ok');
					self.paintConfigCard(ctrl, el);
				}).catch(function(err) { btn.disabled = false; toast(err.message, 'danger'); });
			});
		});

		el.querySelectorAll('[data-zbb-del]').forEach(function(btn) {
			btn.addEventListener('click', function() {
				var id = btn.getAttribute('data-zbb-del');
				btn.disabled = true;
				callWrite('history_delete', { id: id }).then(function() {
					st.history = st.history.filter(function(h) { return h.id !== id; });
					st.compareIds = st.compareIds.filter(function(x) { return x !== id; });
					if (st.live && st.live.last_result && st.live.last_result.id === id) st.live.last_result = null;
					self.paintConfigCard(ctrl, el);
				}).catch(function(err) { btn.disabled = false; toast(err.message, 'danger'); });
			});
		});

		var clearAllBtn = el.querySelector('#zbb-clear-all');
		if (clearAllBtn) clearAllBtn.addEventListener('click', function() {
			zConfirm(L('确认清空全部 Bufferbloat 测试历史？', 'Clear all Bufferbloat history?'), { title: L('清空历史', 'Clear History'), confirmText: L('清空', 'Clear'), danger: true }).then(function(ok) {
				if (!ok) return;
				callWrite('history_clear', {}).then(function() {
					st.history = []; st.compareIds = [];
					if (st.live) st.live.last_result = null;
					toast(L('已清空历史记录', 'History cleared'), 'ok');
					self.paintConfigCard(ctrl, el);
				}).catch(function(err) { toast(err.message, 'danger'); });
			});
		});

		var saveCfgBtn = el.querySelector('#zbb-save-cfg');
		if (saveCfgBtn) saveCfgBtn.addEventListener('click', function() {
			var dlV = Number((el.querySelector('#zbb-ref-dl') || {}).value);
			var ulV = Number((el.querySelector('#zbb-ref-ul') || {}).value);
			var schOn = !!(el.querySelector('#zbb-sched-on') || {}).checked;
			var schHr = Math.max(0, Math.min(23, Math.floor(Number((el.querySelector('#zbb-sched-hr') || {}).value) || 0)));
			saveCfgBtn.disabled = true;
			callWrite('config_set', {
				reference_dl_mbps: dlV > 0 ? dlV : null,
				reference_ul_mbps: ulV > 0 ? ulV : null,
				schedule_enabled: schOn,
				schedule_hour: schHr
			}).then(function(res) {
				if (res && res.config) st.config = res.config;
				toast(L('设置已保存', 'Settings saved'), 'ok');
				self.paintConfigCard(ctrl, el);
			}).catch(function(err) { saveCfgBtn.disabled = false; toast(err.message, 'danger'); });
		});

		var addCsBtn = el.querySelector('#zbb-cs-add');
		if (addCsBtn) addCsBtn.addEventListener('click', function() {
			var nm = String((el.querySelector('#zbb-cs-name') || {}).value || '').trim();
			var pr = String((el.querySelector('#zbb-cs-probe') || {}).value || '').trim();
			var dl = String((el.querySelector('#zbb-cs-dl') || {}).value || '').trim();
			var ul = String((el.querySelector('#zbb-cs-ul') || {}).value || '').trim();
			if (!nm || !pr) { toast(L('请填写名称和延迟探针 URL', 'Enter name and probe URL'), 'warn'); return; }
			var next = custom.concat([{ id: 'custom_' + Date.now(), name: nm, probe_url: pr, download_url: dl, upload_url: ul }]);
			addCsBtn.disabled = true;
			callWrite('config_set', { custom_sources: next }).then(function(res) {
				if (res && res.config) st.config = res.config;
				toast(L('自定义测速源已添加', 'Custom source added'), 'ok');
				self.paintConfigCard(ctrl, el);
			}).catch(function(err) { addCsBtn.disabled = false; toast(err.message, 'danger'); });
		});

		el.querySelectorAll('[data-zbb-cs-del]').forEach(function(btn) {
			btn.addEventListener('click', function() {
				var cid = btn.getAttribute('data-zbb-cs-del');
				var next = custom.filter(function(c) { return c.id !== cid; });
				var patch = { custom_sources: next };
				if (cfg.preset_id === cid) patch.preset_id = 'apple_cn';
				callWrite('config_set', patch).then(function(res) {
					if (res && res.config) st.config = res.config;
					self.paintConfigCard(ctrl, el);
				}).catch(function(err) { toast(err.message, 'danger'); });
			});
		});

		if (running) this._startPoll(ctrl, el);
	}
});
