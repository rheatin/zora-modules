'use strict';
'require baseclass';
'require zora.rpc as zrpc';
'require zora.i18n as zi18n';
'require zora.ui_controls as zui';

var esc = zrpc.esc, safeCall = zrpc.safeCall, toast = zrpc.toast;
var MODULE_ID = 'zora.bufferbloat';
var WIDGET_ID = 'bufferbloat';
var POLL_INTERVAL_MS = 600;

var SVG_PLAY = '<svg class="zora-bb-ico" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" style="display:block;flex-shrink:0;" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
var SVG_STOP = '<svg class="zora-bb-ico" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" style="display:block;flex-shrink:0;" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>';
var SVG_PLUS = '<svg class="zora-bb-ico" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" style="display:block;flex-shrink:0;" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>';
var SVG_TRASH = '<svg class="zora-bb-ico" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block;flex-shrink:0;" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>';

function ensureBbStyles() {
	if (typeof document === 'undefined' || !document.head || document.getElementById('zora-bb-styles')) return;
	var st = document.createElement('style');
	st.id = 'zora-bb-styles';
	st.textContent =
		'.zora-bb-shell{container-type:inline-size;display:flex;flex-direction:column;gap:10px;min-width:0;max-width:100%;}' +
		'.zora-bb-main{display:flex;flex-direction:column;gap:10px;min-width:0;}' +
		'.zora-bb-col-left{display:flex;flex-direction:column;gap:10px;min-width:0;}' +
		'.zora-bb-col-stack{display:flex;flex-direction:column;gap:8px;min-width:0;}' +
		'.zora-bb-col-right{display:flex;flex-direction:column;gap:8px;min-width:0;}' +
		'.zora-bb-top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px 12px;min-width:0;}' +
		'.zora-bb-head{flex:1 1 220px;min-width:0;}' +
		'.zora-bb-head-row{display:flex;align-items:center;gap:10px;min-width:0;}' +
		'.zora-bb-ring-svg,.zora-bb-ico{display:block;flex-shrink:0;}' +
		'.zora-bb-controls{display:flex;align-items:center;gap:8px;flex:0 1 auto;min-width:0;max-width:100%;flex-wrap:wrap;}' +
		'.zora-bb-controls .zora-cselect-wrap{max-width:200px;min-width:0;}' +
		'.zora-bb-stepper{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;border-top:1px solid var(--hairline);border-bottom:1px solid var(--hairline);min-width:0;}' +
		'.zora-bb-stepper.is-rrul{grid-template-columns:repeat(2,minmax(0,1fr));}' +
		'.zora-bb-step{background:transparent;border:none;border-radius:0;padding:7px 10px;min-width:0;display:flex;flex-direction:column;gap:2px;}' +
		'.zora-bb-step-head{display:flex;align-items:center;justify-content:space-between;gap:4px;min-width:0;line-height:1.25;}' +
		'.zora-bb-step-hero{font-size:var(--fs-title);font-weight:600;line-height:1.2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;}' +
		'.zora-bb-step-rate{font-size:var(--fs-xs);font-weight:500;line-height:1.3;color:var(--ink-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;}' +
		'.zora-bb-step-sub{font-size:var(--fs-xs);line-height:1.3;color:var(--ink-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;}' +
		'.zora-bb-stepper:not(.is-rrul) .zora-bb-step:not(:first-child){border-left:1px solid var(--hairline);}' +
		'.zora-bb-stepper:not(.is-rrul) .zora-bb-step:first-child{border-left:none;padding-left:2px;}' +
		'.zora-bb-stepper:not(.is-rrul) .zora-bb-step:last-child{padding-right:2px;}' +
		'.zora-bb-stepper.is-rrul .zora-bb-step:nth-child(odd){border-left:none;padding-left:2px;padding-right:10px;}' +
		'.zora-bb-stepper.is-rrul .zora-bb-step:nth-child(even){border-left:1px solid var(--hairline);padding-left:10px;padding-right:2px;}' +
		'.zora-bb-stepper.is-rrul .zora-bb-step:nth-child(n+3){border-top:1px solid var(--hairline);}' +
		'.zora-bb-step.is-active{box-shadow:inset 0 2px 0 0 var(--accent);background:color-mix(in srgb,var(--accent) 4%,transparent);}' +
		'.zora-bb-chart-wrap{position:relative;background:transparent;border:none;border-radius:0;padding:2px 0 0;min-width:0;overflow:visible;}' +
		'.zora-bb-chart-grid{display:grid;grid-template-columns:40px minmax(0,1fr);gap:4px 6px;align-items:stretch;min-width:0;}' +
		'.zora-bb-yaxis{display:flex;flex-direction:column;justify-content:space-between;min-width:0;text-align:right;font-size:var(--fs-pill);line-height:1;color:var(--ink-muted);user-select:none;padding:2px 0;}' +
		'.zora-bb-yaxis-rtt{flex:84 1 0;display:flex;flex-direction:column;justify-content:space-between;min-height:0;padding:2px 0;white-space:nowrap;}' +
		'.zora-bb-yaxis-rate{flex:46 1 0;display:flex;flex-direction:column;justify-content:space-between;min-height:0;padding:4px 0 2px;white-space:nowrap;}' +
		'.zora-bb-xaxis{grid-column:2;display:flex;align-items:center;justify-content:space-between;font-size:var(--fs-pill);line-height:1.1;color:var(--ink-muted);user-select:none;min-width:0;}' +
		'.zora-bb-chart-stage{position:relative;min-width:0;}' +
		'.zora-bb-chart-svg{display:block;width:100%;height:118px;}' +
		'.zora-bb-chart-empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;padding:0 14px;text-align:center;font-size:var(--fs-xs);color:var(--ink-muted);pointer-events:none;}' +
		'.zora-bb-scenarios{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0;border-bottom:1px solid var(--hairline);min-width:0;}' +
		'.zora-bb-scenario{display:flex;align-items:center;justify-content:space-between;gap:6px;padding:6px 10px;border:none;border-radius:0;background:transparent;border-left:1px solid var(--hairline);min-width:0;}' +
		'.zora-bb-scenario:first-child{border-left:none;padding-left:2px;}' +
		'.zora-bb-scenario:last-child{padding-right:2px;}' +
		'.zora-bb-dscp{display:flex;align-items:center;justify-content:space-between;gap:6px 8px;flex-wrap:wrap;padding:7px 2px 2px;border:none;border-top:1px solid var(--hairline);border-radius:0;background:transparent;min-width:0;}' +
		'.zora-bb-dscp-main{display:flex;align-items:flex-start;gap:6px;min-width:0;flex:1 1 180px;font-size:var(--fs-xs);line-height:1.4;color:var(--ink-primary);}' +
		'.zora-bb-dscp-main>.z-status-dot{margin-top:5px;flex-shrink:0;}' +
		'.zora-bb-dscp-chips{display:flex;align-items:center;gap:4px;flex-wrap:wrap;min-width:0;}' +
		'.zora-bb-dscp.is-ok .z-status-dot{background:var(--ok);}' +
		'.zora-bb-dscp.is-warn .z-status-dot{background:var(--warn);}' +
		'.zora-bb-dscp.is-danger .z-status-dot{background:var(--danger);}' +
		'.zora-bb-dscp.is-accent .z-status-dot{background:var(--accent);}' +
		'.zora-bb-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;min-width:0;padding-top:2px;}' +
		'.zora-bb-hist-list{display:flex;flex-direction:column;gap:0;min-width:0;}' +
		'.zora-bb-hist-card{display:flex;flex-direction:column;gap:7px;padding:10px 2px;border-radius:0;background:transparent;border:none;min-width:0;}' +
		'.zora-bb-hist-card:not(:last-child){border-bottom:1px solid var(--hairline);}' +
		'.zora-bb-section{display:flex;flex-direction:column;gap:10px;padding-top:14px;border-top:1px solid var(--hairline);min-width:0;}' +
		'.zora-bb-st-list{display:flex;flex-direction:column;gap:0;min-width:0;}' +
		'.zora-bb-st-row{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:8px 4px;background:transparent;border:none;border-radius:0;min-width:0;transition:background-color var(--dur-base) var(--ease-out);}' +
		'.zora-bb-st-row:not(:last-child){border-bottom:1px solid var(--hairline);}' +
		'@media (hover:hover){.zora-bb-st-row:hover{background:var(--surface-recessed-hover);}}' +
		'.zora-bb-hist-row1{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;min-width:0;}' +
		'.zora-bb-hist-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;cursor:pointer;}' +
		'.zora-bb-hist-row2{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;min-width:0;}' +
		'.zora-bb-hist-metrics{font-size:var(--fs-xs);color:var(--ink-secondary);line-height:1.45;overflow-wrap:anywhere;min-width:0;flex:1 1 200px;}' +
		'.zora-bb-hist-row3{display:flex;align-items:center;gap:6px;min-width:0;}' +
		'.bento-h-2 .zora-bb-shell{gap:8px;}' +
		'.bento-h-2 .zora-bb-main{gap:8px;}' +
		'.bento-h-2 .zora-bb-col-left{gap:8px;}' +
		'.bento-h-2 .zora-bb-col-stack,.bento-h-2 .zora-bb-col-right{gap:7px;}' +
		'.bento-h-2 .zora-bb-top{gap:8px 10px;}' +
		'.bento-h-2 .zora-bb-step{padding-top:5px;padding-bottom:5px;gap:2px;}' +
		'.bento-h-2 .zora-bb-scenario{padding-top:5px;padding-bottom:5px;}' +
		'.bento-h-2 .zora-bb-dscp{padding:6px 2px 2px;}' +
		'.bento-h-2 .zora-bb-chart-wrap{padding:0;}' +
		'.bento-h-2 .zora-bb-chart-svg{height:88px;}' +
		'@container (max-width:459px){' +
			'.zora-bb-controls{width:100%;}' +
			'.zora-bb-controls .zora-cselect-wrap{flex:1 1 130px;min-width:0;max-width:none;}' +
			'.zora-bb-controls .zora-cselect-trigger{width:100%;}' +
			'.zora-bb-stepper:not(.is-rrul){grid-template-columns:repeat(2,minmax(0,1fr));}' +
			'.zora-bb-stepper:not(.is-rrul) .zora-bb-step.zora-bb-step-span{grid-column:1 / -1;border-left:none;padding-left:2px;padding-right:2px;}' +
			'.zora-bb-stepper:not(.is-rrul) .zora-bb-step:nth-child(2){border-top:1px solid var(--hairline);border-left:none;padding-left:2px;padding-right:10px;}' +
			'.zora-bb-stepper:not(.is-rrul) .zora-bb-step:nth-child(3){border-top:1px solid var(--hairline);border-left:1px solid var(--hairline);padding-left:10px;padding-right:2px;}' +
			'.zora-bb-chart-svg{height:96px;}' +
			'.zora-bb-scenarios{grid-template-columns:repeat(2,minmax(0,1fr));}' +
			'.zora-bb-scenario:nth-child(odd){border-left:none;padding-left:2px;padding-right:10px;}' +
			'.zora-bb-scenario:nth-child(even){border-left:1px solid var(--hairline);padding-left:10px;padding-right:2px;}' +
			'.zora-bb-scenario:nth-child(n+3){border-top:1px solid var(--hairline);}' +
		'}' +
		'@container (min-width:760px){' +
			'.zora-bb-chart-svg{height:144px;}' +
			'.bento-h-2 .zora-bb-main{display:grid;grid-template-columns:minmax(0,1.02fr) minmax(0,1.18fr);gap:10px 14px;align-items:start;}' +
			'.bento-h-2 .zora-bb-chart-svg{height:112px;}' +
		'}' +
		'@container (min-width:760px) and (max-width:979px){' +
			'.bento-h-2 .zora-bb-scenarios{grid-template-columns:repeat(2,minmax(0,1fr));}' +
			'.bento-h-2 .zora-bb-scenario:nth-child(odd){border-left:none;padding-left:2px;padding-right:10px;}' +
			'.bento-h-2 .zora-bb-scenario:nth-child(even){border-left:1px solid var(--hairline);padding-left:10px;padding-right:2px;}' +
			'.bento-h-2 .zora-bb-scenario:nth-child(n+3){border-top:1px solid var(--hairline);}' +
			'.bento-h-2 .zora-bb-controls .zora-cselect-wrap,.bento-h-2 .zora-bb-preset-sel{max-width:168px;}' +
		'}' +
		'@media (min-resolution:2dppx){' +
			'.zora-bb-stepper,.zora-bb-shell .zora-bb-stepper .zora-bb-step:nth-child(n),.zora-bb-scenarios,.zora-bb-shell .zora-bb-scenarios .zora-bb-scenario:nth-child(n),.zora-bb-dscp{border-width:0.5px;}' +
			'.zora-bb-section{border-top-width:0.5px;}' +
			'.zora-bb-st-row:not(:last-child),.zora-bb-hist-card:not(:last-child){border-bottom-width:0.5px;}' +
		'}' +
		'@media (prefers-contrast:more){' +
			'.zora-bb-stepper,.zora-bb-shell .zora-bb-stepper .zora-bb-step:nth-child(n),.zora-bb-scenarios,.zora-bb-shell .zora-bb-scenarios .zora-bb-scenario:nth-child(n),.zora-bb-dscp{border-width:1px;}' +
			'.zora-bb-section{border-top-width:1px;}' +
			'.zora-bb-st-row:not(:last-child),.zora-bb-hist-card:not(:last-child){border-bottom-width:1px;}' +
		'}';
	document.head.appendChild(st);
}

function normalizeTestMode(mode) {
	return String(mode || '').toLowerCase() === 'rrul' ? 'rrul' : 'standard';
}
function resolveTestMode(d, lv) {
	if (lv && lv.running && lv.test_mode) return normalizeTestMode(lv.test_mode);
	if (d && d.config && d.config.test_mode) return normalizeTestMode(d.config.test_mode);
	if (lv && lv.test_mode) return normalizeTestMode(lv.test_mode);
	if (lv && lv.last_result && lv.last_result.test_mode) return normalizeTestMode(lv.last_result.test_mode);
	return 'standard';
}

var SCENARIO_DEFS = [
	{ key: 'gaming', zh: '低延迟网游', en: 'Gaming' },
	{ key: 'video_call', zh: '视频会议', en: 'Video Call' },
	{ key: 'voice_call', zh: '语音通话', en: 'Voice Call' },
	{ key: 'streaming_4k', zh: '4K 流媒体', en: '4K Streaming' }
];

function isEn() { return !!(zi18n && typeof zi18n.isEn === 'function' && zi18n.isEn()); }
function L(zh, en) { return isEn() ? en : zh; }
function asArray(v) { return Array.isArray(v) ? v : []; }
function gEl(id) { return (typeof document !== 'undefined' && document.getElementById) ? document.getElementById(id) : null; }
function byHostId(host, id) {
	if (host && host.ov && typeof host.ov.byId === 'function') {
		var found = host.ov.byId(id);
		if (found) return found;
	}
	return gEl(id);
}
function finishSpin(btn, startTs) {
	if (!btn) return;
	var wait = Math.max(0, 420 - (Date.now() - (startTs || 0)));
	setTimeout(function() { btn.classList.remove('is-spinning'); btn.disabled = false; }, wait);
}
function responseError(res, fallback) {
	var src = (res && typeof res === 'object' && res.data && typeof res.data === 'object' && res.data.ok === false) ? res.data : res;
	var e = (src && typeof src === 'object') ? (src.error || src.message || src.status || src.detail) : '';
	e = String(e == null ? '' : e).trim();
	return e || fallback;
}
function unwrapRes(r) {
	if (!r || typeof r !== 'object' || r.success === false) return null;
	var body = (r.data && typeof r.data === 'object' && !Array.isArray(r.data)) ? r.data : r;
	if (!body || typeof body !== 'object' || body.ok === false) return null;
	return body;
}
function zConfirm(msg, opts) {
	if (zui && typeof zui.confirm === 'function') return zui.confirm(msg, opts || {});
	return Promise.resolve(typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(msg) : false);
}
function setStatusBadge(el, toneCls, text, extraCls) {
	if (!el) return;
	var cls = 'z-status' + (toneCls ? (' ' + toneCls) : '') + (extraCls ? (' ' + extraCls) : '');
	if (el.className !== cls) el.className = cls;
	var lbl = el.querySelector ? el.querySelector('.z-status-lbl') : null;
	var dot = el.querySelector ? el.querySelector('.z-status-dot') : null;
	if (lbl && dot) {
		if (lbl.textContent !== text) lbl.textContent = text;
	} else {
		el.innerHTML = '<span class="z-status-dot" aria-hidden="true"></span><span class="z-status-lbl">' + esc(text) + '</span>';
	}
}
function statusPillHtml(toneCls, text, extraCls) {
	var cls = 'z-status' + (toneCls ? (' ' + toneCls) : '') + (extraCls ? (' ' + extraCls) : '');
	return '<span class="' + cls + '"><span class="z-status-dot" aria-hidden="true"></span><span>' + esc(text) + '</span></span>';
}
function fmtNum(v, digits) {
	var n = Number(v);
	return isFinite(n) ? n.toFixed(digits == null ? 1 : digits) : '—';
}
function fmtSignedMs(v) {
	var n = Number(v);
	if (!isFinite(n)) return '—';
	return (n >= 0 ? '+' : '') + n.toFixed(1) + ' ms';
}
function fmtTs(ts) {
	var n = Number(ts);
	if (!isFinite(n) || n <= 0) return '—';
	var d = new Date(n * 1000);
	var p = function(x) { return x < 10 ? ('0' + x) : String(x); };
	return p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}
function gradeTone(grade) {
	var g = String(grade || '').toUpperCase();
	if (g === 'A+' || g === 'A') return 'ok';
	if (g === 'B' || g === 'C') return 'warn';
	if (g === 'D' || g === 'F') return 'danger';
	return 'muted';
}
function gradeStroke(grade) {
	var t = gradeTone(grade);
	if (t === 'ok') return 'var(--ok)';
	if (t === 'warn') return 'var(--warn)';
	if (t === 'danger') return 'var(--danger)';
	return 'var(--ink-muted)';
}
function gradeProgress(grade) {
	var map = { 'A+': 1.0, 'A': 0.88, 'B': 0.72, 'C': 0.56, 'D': 0.36, 'F': 0.18 };
	return map[String(grade || '').toUpperCase()] || 0;
}
function gradeDesc(grade) {
	var g = String(grade || '').toUpperCase();
	if (g === 'A+') return L('极佳队列控制', 'Excellent Queue Control');
	if (g === 'A') return L('良好队列控制', 'Low Bufferbloat');
	if (g === 'B') return L('轻微缓冲膨胀', 'Mild Bufferbloat');
	if (g === 'C') return L('明显缓冲膨胀', 'Noticeable Bufferbloat');
	if (g === 'D') return L('严重缓冲膨胀', 'Heavy Bufferbloat');
	if (g === 'F') return L('极重缓冲膨胀', 'Severe Bufferbloat');
	return L('缓冲区膨胀测速', 'Bufferbloat Benchmark');
}
function phaseLabel(phase) {
	var p = String(phase || '');
	if (p === 'idle') return L('空闲延迟基线探测中…', 'Measuring idle baseline…');
	if (p === 'download') return L('下载满载压测中…', 'Download load testing…');
	if (p === 'upload') return L('上传满载压测中…', 'Upload load testing…');
	if (p === 'bidirectional') return L('双向满载压测中…', 'Bidirectional load testing…');
	if (p === 'done') return L('测速完成', 'Benchmark complete');
	if (p === 'cancelled') return L('已取消测速', 'Benchmark cancelled');
	if (p === 'error') return L('测速异常', 'Benchmark error');
	return L('就绪', 'Ready');
}
function dscpTone(dscpOrStatus) {
	var isObj = dscpOrStatus && typeof dscpOrStatus === 'object';
	var s = String(isObj ? (dscpOrStatus.status || '') : (dscpOrStatus || '')).toLowerCase();
	if (s === 'verified') {
		if (isObj) {
			var v = String(dscpOrStatus.verdict || '').toLowerCase();
			if (v === 'upload_unsaturated' || v === 'no_egress_phase' || v === 'ef_worse' || dscpOrStatus.egress_saturated === false) {
				return 'is-warn';
			}
		}
		return 'is-ok';
	}
	if (s === 'tagged_no_qos' || s === 'bypassed_wan') return 'is-warn';
	return 'is-muted';
}
function dscpLabel(status) {
	var s = String(status || '').toLowerCase();
	if (s === 'verified') return L('DSCP 已验证', 'DSCP Verified');
	if (s === 'tagged_no_qos') return L('已标记未命中队列', 'Tagged · No QoS');
	if (s === 'bypassed_wan') return L('探针绕过 WAN 队列', 'Bypassed WAN');
	if (s === 'disabled') return L('DSCP 探针已关闭', 'DSCP Disabled');
	return L('DSCP 不可用', 'DSCP Unavailable');
}
var PRESET_EN_META = {
	apple_cn: {
		name: 'Apple CN Bidirectional (Recommended)',
		desc: 'Direct Apple mensura CN CDN bidirectional test (100M–1000M DL + /slurp saturates typical 50–100M+ residential UL) + HiCloud 204 probe; switch to cn_dual or a nearby full-rate Speedtest server if your ISP throttles /slurp',
		warn: ''
	},
	cn_dual: {
		name: 'CN Download + Cloudflare Upload',
		desc: 'Direct Apple CDN Gigabit downlink + Cloudflare /__up upload + HiCloud 204 probe; alternate full-rate uplink node when /slurp is throttled',
		warn: 'Upload uses Cloudflare edge; if proxy routing matches, uplink reflects the proxy path'
	},
	cloudflare: {
		name: 'Cloudflare Global Bidirectional',
		desc: 'Cloudflare global edge bidirectional download, upload, and latency probe for overseas or cross-border full-rate benchmarks',
		warn: 'Cloudflare nodes from Mainland CN may hit proxy routing or cross-border paths'
	}
};
function localizeSourceName(sourceId, rawName) {
	if (isEn() && sourceId && PRESET_EN_META[sourceId]) return PRESET_EN_META[sourceId].name;
	return String(rawName || sourceId || '—');
}
function localizePhaseReason(reason, isUpload, isBidir) {
	var raw = String(reason || '').trim();
	if (!raw) {
		if (isBidir) return L('已跳过（需上下行源）', 'Upload URL required for RRUL bidirectional load');
		return isUpload ? L('已跳过（未配上传源）', 'No upload URL configured (add in Settings)') : L('已跳过', 'Skipped');
	}
	if (!isEn()) {
		if (raw === 'no_download_url') return '未配置下载源';
		if (raw === 'no_upload_url') return '未配置上传源（可在设置中添加自定义上传 URL）';
		return raw;
	}
	if (raw.indexOf('未配置上传') >= 0 && (raw.indexOf('RRUL') >= 0 || raw.indexOf('双向') >= 0 || isBidir)) {
		return 'Upload URL required for RRUL bidirectional load';
	}
	if (raw.indexOf('未配置下载') >= 0 && (raw.indexOf('RRUL') >= 0 || raw.indexOf('双向') >= 0 || isBidir)) {
		return 'Download URL required for RRUL bidirectional load';
	}
	if (raw.indexOf('未配置上传') >= 0 || raw === 'no_upload_url') {
		return 'No upload URL configured (add in Settings)';
	}
	if (raw.indexOf('未配置下载') >= 0 || raw === 'no_download_url') {
		return 'No download URL configured';
	}
	return raw;
}
function fmtCompactSignedMs(v) {
	var n = Number(v);
	if (!isFinite(n)) return '—';
	return (n >= 0 ? '+' : '') + n.toFixed(1) + 'ms';
}
function shortQosName(qos) {
	var kind = String((qos && qos.kind) || '').toLowerCase();
	if (kind === 'qosmate') return 'QoSmate';
	if (kind === 'sqm_cake_diffserv') return 'SQM CAKE';
	if (kind === 'cake_besteffort') return 'CAKE';
	return 'QoS';
}
function formatDscpSummary(dscp) {
	if (!dscp || !dscp.status) {
		return L('测速时自动探测 WAN QoS 优先队列', 'WAN QoS priority queue is checked during benchmarks');
	}
	var st = String(dscp.status).toLowerCase();
	var qos = dscp.qos_consumer || {};
	var wan = String(qos.wan_iface || '').trim() || 'WAN';
	var qosShort = shortQosName(qos);
	if (st === 'verified') {
		var verdict = String(dscp.verdict || '').toLowerCase();
		var egressPhase = String(dscp.egress_phase || '').toLowerCase();
		var phaseTxt = egressPhase === 'bidirectional' ? L('双向', 'bidir') : L('上行', 'upload');
		var noiseSuffix = '';
		if (dscp.idle_baseline_noisy) {
			var sp = Number(dscp.idle_spread_ms);
			noiseSuffix = (isFinite(sp) && sp > 2.0)
				? L(' · 空载基线差 ' + sp.toFixed(1) + 'ms', ' · idle spread ' + sp.toFixed(1) + 'ms')
				: L(' · 空载单轨尖峰', ' · idle track spike');
		}
		if (verdict === 'no_egress_phase' || egressPhase === 'none') {
			return L(
				'队列已命中，本次未完成上行压测 · 下行不受本地出向 DSCP 影响',
				'Queues hit, no upload phase — local outbound DSCP only shapes egress (download unaffected)'
			);
		}
		if (verdict === 'upload_unsaturated' || dscp.egress_saturated === false) {
			var ulAvg = Number(dscp.egress_ul_mbps_avg);
			var refUl = Number(dscp.reference_ul_mbps);
			var rateTxt = (isFinite(ulAvg) ? ulAvg.toFixed(1) : '0.0') +
				((dscp.reference_ul_mbps != null && isFinite(refUl) && refUl > 0) ? (' / ' + Math.round(refUl) + ' Mbps') : ' Mbps');
			return L(
				'上行未打满（' + rateTxt + '），DSCP 队列优势未充分触发 · 下行不受出向 DSCP 影响',
				'Upload unsaturated (' + rateTxt + ') — egress DSCP priority not triggered · download unaffected'
			);
		}
		if (verdict === 'ef_worse') {
			return L(
				qosShort + ' 出向队列已命中 · EF 增量高于 CS0/CS1（排查路径抖动或队列限速）',
				qosShort + ' egress hit · EF delta exceeded CS0/CS1 (check path jitter or shaper)'
			) + noiseSuffix;
		}
		var efVal = (dscp.ef_delta_ms != null && isFinite(Number(dscp.ef_delta_ms))) ? Number(dscp.ef_delta_ms) : null;
		var cs0Val = (dscp.cs0_delta_ms != null && isFinite(Number(dscp.cs0_delta_ms))) ? Number(dscp.cs0_delta_ms) : null;
		var cs1Val = (dscp.cs1_delta_ms != null && isFinite(Number(dscp.cs1_delta_ms))) ? Number(dscp.cs1_delta_ms) : null;
		var benefit = (cs0Val != null && efVal != null) ? (cs0Val - efVal) : null;
		var cs1Gap = (cs1Val != null && efVal != null) ? (cs1Val - efVal) : null;
		if (verdict === 'ef_advantage' || (!verdict && ((benefit != null && benefit >= 2.0) || (cs1Gap != null && cs1Gap >= 3.0)))) {
			var bestGap = (benefit != null && benefit >= 2.0)
				? benefit.toFixed(1)
				: ((cs1Gap != null && cs1Gap >= 3.0) ? cs1Gap.toFixed(1) : Math.max(benefit || 0, cs1Gap || 0).toFixed(1));
			return L(
				'出向 QoS 优先队列生效（' + phaseTxt + '）· EF 比默认/后台快 ' + bestGap + ' ms',
				'Egress QoS priority active (' + phaseTxt + ') · EF ' + bestGap + ' ms faster vs idle'
			) + noiseSuffix;
		}
		return L(
			qosShort + ' 出向队列已命中 · 上行压测下各档延迟一致（下行不受出向 DSCP 影响）',
			qosShort + ' egress hit · all tiers flat under upload (download unaffected)'
		) + noiseSuffix;
	}
	if (st === 'tagged_no_qos') {
		return L(
			'已发出 EF 优先标记，但未检测到 QoSmate / CAKE 分级队列',
			'EF tag sent, but no active QoSmate / CAKE diffserv queue detected'
		);
	}
	if (st === 'bypassed_wan') {
		return L(
			'优先探针未经过 ' + wan + '（可能走代理出口，无法验证 QoS）',
			'Priority probe bypassed ' + wan + ' (likely routed via proxy)'
		);
	}
	if (st === 'disabled') {
		return L('DSCP 队列验证已关闭', 'DSCP queue check disabled');
	}
	if (st === 'unavailable') {
		return L('当前环境无法检测 WAN 队列', 'WAN queue inspection unavailable');
	}
	return dscp.summary ? String(dscp.summary) : dscpLabel(st);
}
function buildDscpTooltip(dscp) {
	if (!dscp) return '';
	var bits = [L('出向扣除空载基线 Δ · 下行不受本地出向 DSCP 影响', 'Egress Δ minus per-track idle p50 · download unaffected by local outbound DSCP')];
	var idleParts = [];
	if (dscp.cs0_idle_p50_ms != null && isFinite(Number(dscp.cs0_idle_p50_ms))) idleParts.push('CS0 ' + Number(dscp.cs0_idle_p50_ms).toFixed(1) + 'ms');
	if (dscp.ef_idle_p50_ms != null && isFinite(Number(dscp.ef_idle_p50_ms))) idleParts.push('EF ' + Number(dscp.ef_idle_p50_ms).toFixed(1) + 'ms');
	if (dscp.cs1_idle_p50_ms != null && isFinite(Number(dscp.cs1_idle_p50_ms))) idleParts.push('CS1 ' + Number(dscp.cs1_idle_p50_ms).toFixed(1) + 'ms');
	if (idleParts.length) bits.push(L('空载 p50: ', 'Idle p50: ') + idleParts.join(' / '));
	if (dscp.probe_resolved_ip) bits.push(L('探针 IP: ', 'Probe IP: ') + String(dscp.probe_resolved_ip));
	if (dscp.idle_noise_note) bits.push(String(dscp.idle_noise_note));
	return bits.join(' · ');
}
function localizeScenarioReason(reason) {
	var raw = String(reason || '').trim();
	if (!raw) return L('完成测速后生成场景评估', 'Available after benchmark completes');
	if (!isEn()) return raw;
	if (raw.indexOf('未完成有效压测') >= 0) return 'No completed load phase';
	return raw
		.replace(/（未测上行）/g, ' (UL skipped)')
		.replace(/抖动\s*/g, 'Jitter ')
		.replace(/丢包\s*/g, 'Loss ')
		.replace(/空闲\s*/g, 'Idle ')
		.replace(/上行\s*/g, 'UL ')
		.replace(/下行稳态\s*/g, 'DL steady ');
}
function localizeFooterNote(msg, rec) {
	var raw = String(msg || '').trim();
	if (!raw || !isEn()) return raw;
	if (!/[\u4e00-\u9fff]/.test(raw)) return raw;
	var dl = rec && rec.download;
	var ul = rec && rec.upload;
	var bi = rec && rec.bidirectional;
	if (raw.indexOf('下载与上传阶段均未完成') >= 0) return 'Both download and upload load phases failed — check connectivity or switch test source.';
	if (raw.indexOf('低于目标带宽 75%') >= 0 || raw.indexOf('未达目标参考带宽') >= 0) return 'Peak throughput was under 75% of reference bandwidth — WAN queue may not be fully saturated.';
	if (raw.indexOf('上行负载延迟偏高') >= 0 && ul) return 'High upload bufferbloat (' + fmtSignedMs(ul.delta_ms) + '): reduce QoSmate / SQM CAKE uplink shaper by 5–10% and enable diffserv4 + nat.';
	if (raw.indexOf('下行负载延迟偏高') >= 0 && dl) return 'High download bufferbloat (' + fmtSignedMs(dl.delta_ms) + '): reduce QoSmate / SQM CAKE downlink shaper by 5–10% and confirm ingress mode.';
	if (raw.indexOf('RRUL 双向并发满载延迟偏高') >= 0 && bi) return 'High RRUL bidirectional bloat (' + fmtSignedMs(bi.delta_ms) + '): check CAKE ack-filter or reduce uplink shaper by 5%.';
	if (raw.indexOf('双向队列控制良好') >= 0) return 'Bidirectional queue control is healthy (Δ ≤ 15 ms) — no QoSmate / SQM reduction needed.';
	if (raw.indexOf('下行队列控制良好') >= 0) return 'Download queue control is healthy (Δ ≤ 15 ms); switch to Apple CDN DL + Cloudflare UL or add an upload URL in Settings to test uplink bloat.';
	if (raw.indexOf('上行阶段未完成压测') >= 0 || raw.indexOf('上传阶段未完成') >= 0) return 'Upload phase skipped — switch to Apple CDN DL + Cloudflare UL or add an upload URL in Settings to measure uplink bufferbloat.';
	if (raw.indexOf('DSCP EF 探针未经过 WAN') >= 0) return 'DSCP EF probe bypassed WAN egress (likely via proxy) — switch to a direct source to test real WAN queues.';
	if (raw.indexOf('未检测到活跃 diffserv 队列') >= 0) return 'DSCP probe packets were tagged, but no active diffserv qdisc was detected on WAN — enable QoSmate or SQM CAKE (diffserv4).';
	if (raw.indexOf('DSCP 三轨隔离生效') >= 0) return 'DSCP 3-track isolation verified: EF & CS0 outperformed CS1 Bulk under load.';
	if (raw.indexOf('DSCP EF 优先队列生效') >= 0) return 'DSCP EF priority queue verified: realtime traffic stayed isolated under load.';
	if (raw.indexOf('Cloudflare (__up)') >= 0 || raw.indexOf('上传使用 Cloudflare 节点') >= 0) return PRESET_EN_META.cn_dual.warn;
	if (raw.indexOf('国内直连 Cloudflare') >= 0 || raw.indexOf('Cloudflare 节点在国内') >= 0) return PRESET_EN_META.cloudflare.warn;
	return raw;
}
function scenarioLevelInfo(item) {
	var lv = String((item && item.level) || '').toLowerCase();
	if (lv === 'ok') return { tone: 'is-ok', color: 'var(--ok)', short: L('优', 'Great') };
	if (lv === 'warn') return { tone: 'is-warn', color: 'var(--warn)', short: L('良', 'Fair') };
	if (lv === 'fail') return { tone: 'is-danger', color: 'var(--danger)', short: L('差', 'Poor') };
	return { tone: 'is-muted', color: 'var(--ink-muted)', short: '—' };
}
function allSourcesList(presets, config) {
	var out = [], seen = Object.create(null);
	asArray(presets).forEach(function(p) {
		if (!p || !p.id || seen[p.id]) return;
		seen[p.id] = true;
		var enMeta = isEn() ? PRESET_EN_META[String(p.id)] : null;
		out.push({
			id: String(p.id),
			name: enMeta ? enMeta.name : String(p.name || p.id),
			builtin: true,
			description: enMeta ? enMeta.desc : (p.description || p.note || ''),
			proxy_warning: enMeta ? enMeta.warn : (p.proxy_warning || '')
		});
	});
	asArray(config && config.custom_sources).forEach(function(c) {
		if (!c || !c.id || seen[c.id]) return;
		seen[c.id] = true;
		out.push({ id: String(c.id), name: String(c.name || c.id), builtin: false, description: '', proxy_warning: '' });
	});
	return out;
}
function sourcesSig(list) {
	return list.map(function(s) { return s.id + ':' + s.name; }).join('|');
}
function presetSigOf(d) {
	if (!d) return '';
	var lv = d.live || {};
	var sources = allSourcesList(d.presets, d.config);
	var activePreset = String((d.config && d.config.preset_id) || lv.preset_id || lv.source_id || (sources[0] && sources[0].id) || '');
	return activePreset + '::' + sourcesSig(sources);
}
function swapHtmlPreserveScroll(el, nextHtml, opts) {
	if (!el) return false;
	var skipSame = !opts || opts.skipSame !== false;
	var hasChildren = el.childNodes ? el.childNodes.length > 0 : Boolean(el.innerHTML);
	if (skipSame && el._bbLastHtml === nextHtml && hasChildren) return false;
	if (typeof window !== 'undefined' && window.ZoraShell && typeof window.ZoraShell.patchHtmlAnchored === 'function') {
		var patched = window.ZoraShell.patchHtmlAnchored(el, nextHtml);
		el._bbLastHtml = nextHtml;
		return patched !== false;
	}
	var hasWin = typeof window !== 'undefined' && typeof window.scrollTo === 'function';
	var prevScrollY = hasWin ? (window.scrollY != null ? window.scrollY : (window.pageYOffset || 0)) : 0;
	var prevH = el.offsetHeight || 0;
	var prevMinH = el.style ? el.style.minHeight : '';
	if (el.style && prevH > 0) el.style.minHeight = prevH + 'px';
	el.innerHTML = nextHtml;
	el._bbLastHtml = nextHtml;
	if (el.style) el.style.minHeight = prevMinH || '';
	if (hasWin && prevScrollY > 0) {
		var afterScrollY = window.scrollY != null ? window.scrollY : (window.pageYOffset || 0);
		if (Math.abs(afterScrollY - prevScrollY) > 1) {
			try { window.scrollTo(window.scrollX || 0, prevScrollY); } catch (e) {}
		}
	}
	return true;
}
function makeCustomSourceId(name, existing) {
	var used = Object.create(null);
	asArray(existing).forEach(function(c) { if (c && c.id) used[c.id] = true; });
	var slug = String(name || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 18);
	var base = slug ? ('custom_' + slug) : 'custom_src';
	if (!used[base]) return base;
	for (var i = 2; i < 99; i++) {
		var cand = base.slice(0, 28) + '_' + i;
		if (!used[cand]) return cand;
	}
	return 'custom_' + String(Date.now()).slice(-6);
}
function deltaColor(val, lowerIsBetter) {
	var n = Number(val);
	if (!isFinite(n) || Math.abs(n) < 0.05) return 'var(--ink-secondary)';
	var good = lowerIsBetter ? (n < 0) : (n > 0);
	return good ? 'var(--ok)' : 'var(--danger)';
}

/* ---------- Pure HTML Builders for Overview Bento Card ---------- */

function buildGradeRingSvg(running, progressPct, grade) {
	var r = 20, circ = 2 * Math.PI * r;
	var frac = running ? Math.max(0.05, Math.min(1, (Number(progressPct) || 0) / 100)) : gradeProgress(grade);
	var offset = circ * (1 - frac);
	var stroke = running ? 'var(--accent)' : gradeStroke(grade);
	var centerText = running ? (Math.round(Number(progressPct) || 0) + '%') : (grade ? String(grade) : '—');
	var centerSize = running ? 'var(--fs-xs)' : 'var(--fs-title)';
	var centerColor = running ? 'var(--accent)' : (grade ? stroke : 'var(--ink-muted)');
	return '<svg class="zora-bb-ring-svg" width="50" height="50" viewBox="0 0 50 50" style="display:block;flex-shrink:0;" aria-hidden="true">' +
		'<circle cx="25" cy="25" r="20" fill="none" stroke="var(--hairline-strong)" stroke-width="3.5"/>' +
		(frac > 0
			? '<circle cx="25" cy="25" r="20" fill="none" stroke="' + stroke + '" stroke-width="3.5" stroke-linecap="round" stroke-dasharray="' + circ.toFixed(2) + '" stroke-dashoffset="' + offset.toFixed(2) + '" transform="rotate(-90 25 25)"/>'
			: '') +
		'<text x="25" y="26" text-anchor="middle" dominant-baseline="central" class="mono tabular" style="font-size:' + centerSize + ';font-weight:600;fill:' + centerColor + ';">' + esc(centerText) + '</text>' +
	'</svg>';
}

function buildHeadSummaryHtml(lv) {
	var running = !!(lv && lv.running);
	var rec = (!running && lv && lv.last_result) ? lv.last_result : null;
	var grade = rec ? rec.grade : '';
	var ring = buildGradeRingSvg(running, lv ? lv.progress_pct : 0, grade);
	var titleHtml, subHtml;
	if (running) {
		var rttBit = (lv.current_rtt_ms != null && isFinite(Number(lv.current_rtt_ms)))
			? ('CS0 ' + fmtNum(lv.current_rtt_ms, 1) + ' ms')
			: L('采样中…', 'Sampling…');
		var efBit = (lv.current_ef_rtt_ms != null && isFinite(Number(lv.current_ef_rtt_ms)))
			? (' · EF ' + fmtNum(lv.current_ef_rtt_ms, 1) + ' ms')
			: '';
		var cs1Bit = (lv.current_cs1_rtt_ms != null && isFinite(Number(lv.current_cs1_rtt_ms)))
			? (' · CS1 ' + fmtNum(lv.current_cs1_rtt_ms, 1) + ' ms')
			: '';
		var mbpsBit = (lv.current_mbps != null && isFinite(Number(lv.current_mbps)) && Number(lv.current_mbps) > 0)
			? (' · ' + fmtNum(lv.current_mbps, 1) + ' Mbps')
			: '';
		var secBit = lv.elapsed_ms ? ((Number(lv.elapsed_ms) / 1000).toFixed(1) + 's · ') : '';
		titleHtml = '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
			'<span style="font-size:var(--fs-title);font-weight:600;color:var(--ink-primary);">' + esc(phaseLabel(lv.phase)) + '</span>' +
			(normalizeTestMode(lv.test_mode) === 'rrul' ? '<span class="z-tag is-mono">RRUL</span>' : '') +
			((lv.source_name || lv.source_id) ? '<span class="z-tag">' + esc(localizeSourceName(lv.source_id, lv.source_name)) + '</span>' : '') +
		'</div>';
		subHtml = '<div class="mono tabular" style="font-size:var(--fs-xs);color:var(--ink-secondary);margin-top:2px;">' +
			esc(secBit + rttBit + efBit + cs1Bit + mbpsBit) +
		'</div>';
	} else if (rec) {
		var deltaTxt = fmtSignedMs(rec.worst_delta_ms);
		var rpmTxt = (rec.rpm_loaded != null && isFinite(Number(rec.rpm_loaded))) ? (Math.round(Number(rec.rpm_loaded)) + ' RPM') : '— RPM';
		var idleTxt = (rec.idle && isFinite(Number(rec.idle.p50_ms))) ? (L('空闲 ', 'Idle ') + fmtNum(rec.idle.p50_ms, 1) + ' ms') : '';
		var tsTxt = rec.ts ? fmtTs(rec.ts) : '';
		var parts = [deltaTxt, rpmTxt];
		if (idleTxt) parts.push(idleTxt);
		if (tsTxt) parts.push(tsTxt);
		titleHtml = '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
			'<span style="font-size:var(--fs-title);font-weight:600;color:var(--ink-primary);">' + esc(gradeDesc(grade)) + '</span>' +
			(normalizeTestMode(rec.test_mode) === 'rrul' ? '<span class="z-tag is-mono">RRUL</span>' : '') +
			((rec.source_name || rec.source_id) ? '<span class="z-tag">' + esc(localizeSourceName(rec.source_id, rec.source_name)) + '</span>' : '') +
		'</div>';
		subHtml = '<div class="mono tabular" style="font-size:var(--fs-xs);color:var(--ink-secondary);margin-top:2px;">' +
			esc(parts.join(' · ')) +
		'</div>';
	} else {
		titleHtml = '<div style="font-size:var(--fs-title);font-weight:600;color:var(--ink-primary);">' + esc(L('缓冲区膨胀测速', 'Bufferbloat Benchmark')) + '</div>';
		subHtml = '<div style="font-size:var(--fs-xs);color:var(--ink-muted);margin-top:2px;">' +
			esc(L('测量空闲与满载延迟膨胀、Apple RPM 与 DSCP 队列优先级', 'Measure idle vs loaded latency bloat, Apple RPM, and DSCP queue priority')) +
		'</div>';
	}
	return '<div class="zora-bb-head-row">' +
		ring +
		'<div style="min-width:0;">' + titleHtml + subHtml + '</div>' +
	'</div>';
}

function buildLossTag(stats) {
	if (!stats || !(Number(stats.lost) > 0)) return '';
	var pct = isFinite(Number(stats.loss_pct)) ? Number(stats.loss_pct).toFixed(1) : '0.0';
	return '<span class="mono tabular" style="font-size:var(--fs-pill);font-weight:600;color:var(--danger);white-space:nowrap;flex-shrink:0;">' +
		esc(L('丢包 ', 'Loss ') + pct + '%') +
	'</span>';
}

function buildStepperHtml(lv, rec, activeMode) {
	var running = !!(lv && lv.running);
	var curPhase = running ? String(lv.phase || '') : '';
	var idleStats = (lv && lv.idle) || (rec && rec.idle) || null;
	var dlPhase = (lv && lv.download) || (rec && rec.download) || null;
	var ulPhase = (lv && lv.upload) || (rec && rec.upload) || null;
	var bidirPhase = (lv && lv.bidirectional) || (rec && rec.bidirectional) || null;
	var showBidir = normalizeTestMode(activeMode || (lv && lv.test_mode) || (rec && rec.test_mode)) === 'rrul' ||
		!!(bidirPhase && bidirPhase.status) || (running && curPhase === 'bidirectional');

	var buildStepHead = function(dotCls, titleZh, titleEn, stats) {
		return '<div class="zora-bb-step-head">' +
			'<span class="z-status ' + dotCls + '" style="border:none;background:transparent;padding:0;height:auto;min-width:0;"><span class="z-status-dot" aria-hidden="true"></span><span style="font-size:var(--fs-xs);font-weight:500;color:var(--ink-secondary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">' + esc(L(titleZh, titleEn)) + '</span></span>' +
			buildLossTag(stats) +
		'</div>';
	};
	var buildLiveTrackSub = function() {
		var tracks = [];
		if (lv && lv.current_ef_rtt_ms != null && isFinite(Number(lv.current_ef_rtt_ms))) {
			tracks.push('EF ' + fmtNum(lv.current_ef_rtt_ms, 1) + ' ms');
		}
		if (lv && lv.current_cs1_rtt_ms != null && isFinite(Number(lv.current_cs1_rtt_ms))) {
			tracks.push('CS1 ' + fmtNum(lv.current_cs1_rtt_ms, 1) + ' ms');
		}
		if (!tracks.length) return '<div class="zora-bb-step-sub mono tabular">&nbsp;</div>';
		var txt = tracks.join(' · ');
		return '<div class="zora-bb-step-sub mono tabular" title="' + esc(txt) + '">' + esc(txt) + '</div>';
	};

	// 1. Idle step
	var idleActive = running && curPhase === 'idle';
	var idleDotCls = idleActive ? 'is-accent' : (idleStats && idleStats.samples > 0 ? 'is-ok' : 'is-muted');
	var idleHead = buildStepHead(idleDotCls, '空闲延迟', 'Idle Latency', idleStats);
	var idleHero, idleRate, idleSub;
	if (idleActive) {
		var liveIdleRtt = (lv.current_rtt_ms != null && isFinite(Number(lv.current_rtt_ms))) ? (fmtNum(lv.current_rtt_ms, 1) + ' ms') : '…';
		idleHero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--accent);" title="' + esc(liveIdleRtt) + '">' + esc(liveIdleRtt) + '</div>';
		idleRate = '<div class="zora-bb-step-rate" style="color:var(--ink-secondary);">' + esc(L('基线采集中…', 'Probing baseline…')) + '</div>';
		idleSub = buildLiveTrackSub();
	} else if (idleStats && (idleStats.samples > 0 || isFinite(Number(idleStats.p50_ms)) && Number(idleStats.p50_ms) > 0)) {
		var idleP50Txt = fmtNum(idleStats.p50_ms, 1) + ' ms';
		var idleJitterTxt = isFinite(Number(idleStats.jitter_ms)) ? (L('抖动 ±', 'Jitter ±') + fmtNum(idleStats.jitter_ms, 1) + ' ms') : '—';
		var idleSubTxt = 'p95 ' + fmtNum(idleStats.p95_ms, 1) + ' · p99 ' + fmtNum(idleStats.p99_ms, 1) + ' ms';
		var idleSubTip = 'p50 ' + fmtNum(idleStats.p50_ms, 1) + ' · p95 ' + fmtNum(idleStats.p95_ms, 1) + ' · p99 ' + fmtNum(idleStats.p99_ms, 1) + ' · ±' + fmtNum(idleStats.jitter_ms, 1) + ' ms';
		idleHero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--ink-primary);" title="' + esc('p50 ' + idleP50Txt) + '">' + esc(idleP50Txt) + '</div>';
		idleRate = '<div class="zora-bb-step-rate mono tabular" title="' + esc(idleJitterTxt) + '">' + esc(idleJitterTxt) + '</div>';
		idleSub = '<div class="zora-bb-step-sub mono tabular" title="' + esc(idleSubTip) + '">' + esc(idleSubTxt) + '</div>';
	} else {
		idleHero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--ink-muted);">—</div>';
		idleRate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);">' + esc(L('等待测速', 'Waiting')) + '</div>';
		idleSub = '<div class="zora-bb-step-sub">&nbsp;</div>';
	}

	// 2 & 3. Loaded phase builder
	var buildLoadStep = function(phaseKey, titleZh, titleEn, pm, active, isUpload) {
		var status = pm ? String(pm.status || '') : '';
		var skipped = status === 'skipped' || (isUpload && !running && rec && rec.upload_skipped && (!pm || status !== 'ok'));
		var dotCls = active ? 'is-accent' : (status === 'ok' ? (Number(pm.delta_ms) <= 15 ? 'is-ok' : (Number(pm.delta_ms) <= 60 ? 'is-warn' : 'is-danger')) : (status === 'error' ? 'is-danger' : 'is-muted'));
		var lat = pm && pm.latency ? pm.latency : null;
		var head = buildStepHead(dotCls, titleZh, titleEn, lat);
		var hero, rate, sub;
		if (active) {
			var liveRate = (lv && isFinite(Number(lv.current_mbps))) ? (fmtNum(lv.current_mbps, 1) + ' Mbps') : '—';
			var liveRtt = (lv && lv.current_rtt_ms != null && isFinite(Number(lv.current_rtt_ms))) ? (fmtNum(lv.current_rtt_ms, 1) + ' ms') : '…';
			hero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--accent);" title="' + esc(liveRate) + '">' + esc(liveRate) + '</div>';
			rate = '<div class="zora-bb-step-rate mono tabular">' + esc('RTT ' + liveRtt) + '</div>';
			sub = buildLiveTrackSub();
		} else if (skipped) {
			var skipMsg = localizePhaseReason(pm && pm.reason, isUpload, false);
			var skipHint = L('可在设置中配置上传 URL', 'Configure upload URL in Settings');
			hero = '<div class="zora-bb-step-hero" style="color:var(--ink-muted);">' + esc(L('已跳过', 'Skipped')) + '</div>';
			rate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);" title="' + esc(skipMsg) + '">' + esc(skipMsg) + '</div>';
			sub = '<div class="zora-bb-step-sub" title="' + esc(skipHint) + '">' + esc(skipHint) + '</div>';
		} else if (status === 'ok' && pm) {
			var dColor = Number(pm.delta_ms) <= 15 ? 'var(--ok)' : (Number(pm.delta_ms) <= 60 ? 'var(--warn)' : 'var(--danger)');
			var deltaTxt = fmtSignedMs(pm.delta_ms);
			var rateTxt = fmtNum(pm.mbps_avg, 1) + ' / ' + fmtNum(pm.mbps_peak, 1) + ' Mbps';
			hero = '<div class="zora-bb-step-hero mono tabular" style="color:' + dColor + ';" title="' + esc(deltaTxt) + '">' + esc(deltaTxt) + '</div>';
			rate = '<div class="zora-bb-step-rate mono tabular" title="' + esc(rateTxt) + '">' + esc(rateTxt) + '</div>';
			if (lat) {
				var latTxt = 'p50 ' + fmtNum(lat.p50_ms, 1) + ' · p95 ' + fmtNum(lat.p95_ms, 1) + ' ms';
				var latTip = 'p50 ' + fmtNum(lat.p50_ms, 1) + ' · p95 ' + fmtNum(lat.p95_ms, 1) + ' · p99 ' + fmtNum(lat.p99_ms, 1) + ' ms';
				sub = '<div class="zora-bb-step-sub mono tabular" title="' + esc(latTip) + '">' + esc(latTxt) + '</div>';
			} else {
				sub = '<div class="zora-bb-step-sub mono tabular">&nbsp;</div>';
			}
		} else if (status === 'error' || status === 'unsatisfied') {
			var errReason = localizePhaseReason(pm && pm.reason, isUpload, false);
			hero = '<div class="zora-bb-step-hero" style="color:var(--danger);">' + esc(status === 'error' ? L('阶段失败', 'Phase Error') : L('未满载', 'Unsaturated')) + '</div>';
			rate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);" title="' + esc(errReason) + '">' + esc(errReason || '—') + '</div>';
			sub = '<div class="zora-bb-step-sub">&nbsp;</div>';
		} else {
			hero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--ink-muted);">—</div>';
			rate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);">' + esc(running ? L('排队中', 'Queued') : L('等待测速', 'Waiting')) + '</div>';
			sub = '<div class="zora-bb-step-sub">&nbsp;</div>';
		}
		return '<div class="zora-bb-step' + (active ? ' is-active' : '') + '" data-bb-phase="' + phaseKey + '">' + head + hero + rate + sub + '</div>';
	};

	// 4. Optional RRUL bidirectional phase
	var buildBidirStep = function() {
		var pm = bidirPhase;
		var active = running && curPhase === 'bidirectional';
		var status = pm ? String(pm.status || '') : '';
		var dotCls = active ? 'is-accent' : (status === 'ok' ? (Number(pm.delta_ms) <= 15 ? 'is-ok' : (Number(pm.delta_ms) <= 60 ? 'is-warn' : 'is-danger')) : (status === 'error' ? 'is-danger' : 'is-muted'));
		var lat = pm && pm.latency ? pm.latency : null;
		var head = buildStepHead(dotCls, '双向满载', 'Bidirectional', lat);
		var hero, rate, sub;
		if (active) {
			var liveList = lv && asArray(lv.samples);
			var lastPt = liveList && liveList.length ? liveList[liveList.length - 1] : null;
			var dlLive = (lv && isFinite(Number(lv.current_mbps))) ? fmtNum(lv.current_mbps, 1) : '—';
			var ulLive = (lastPt && lastPt.phase === 'bidirectional' && lastPt.ul_mbps != null && isFinite(Number(lastPt.ul_mbps))) ? fmtNum(lastPt.ul_mbps, 1) : null;
			var rateTxt = ulLive != null ? ('↓' + dlLive + ' ↑' + ulLive + ' Mbps') : (dlLive + ' Mbps');
			var liveRtt = (lv && lv.current_rtt_ms != null && isFinite(Number(lv.current_rtt_ms))) ? (fmtNum(lv.current_rtt_ms, 1) + ' ms') : '…';
			hero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--accent);" title="' + esc(rateTxt) + '">' + esc(rateTxt) + '</div>';
			rate = '<div class="zora-bb-step-rate mono tabular">' + esc('RTT ' + liveRtt) + '</div>';
			sub = buildLiveTrackSub();
		} else if (status === 'skipped') {
			var skipMsg = localizePhaseReason(pm && pm.reason, false, true);
			var skipHint = L('需要同时配置下载与上传 URL', 'Requires both download & upload URLs');
			hero = '<div class="zora-bb-step-hero" style="color:var(--ink-muted);">' + esc(L('已跳过', 'Skipped')) + '</div>';
			rate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);" title="' + esc(skipMsg) + '">' + esc(skipMsg) + '</div>';
			sub = '<div class="zora-bb-step-sub" title="' + esc(skipHint) + '">' + esc(skipHint) + '</div>';
		} else if (status === 'ok' && pm) {
			var dColor = Number(pm.delta_ms) <= 15 ? 'var(--ok)' : (Number(pm.delta_ms) <= 60 ? 'var(--warn)' : 'var(--danger)');
			var deltaTxt = fmtSignedMs(pm.delta_ms);
			var biRateTxt = '↓' + fmtNum(pm.dl_mbps_avg, 1) + ' ↑' + fmtNum(pm.ul_mbps_avg, 1) + ' Mbps';
			hero = '<div class="zora-bb-step-hero mono tabular" style="color:' + dColor + ';" title="' + esc(deltaTxt) + '">' + esc(deltaTxt) + '</div>';
			rate = '<div class="zora-bb-step-rate mono tabular" title="' + esc(biRateTxt) + '">' + esc(biRateTxt) + '</div>';
			if (lat) {
				var latTxt = 'p50 ' + fmtNum(lat.p50_ms, 1) + ' · p95 ' + fmtNum(lat.p95_ms, 1) + ' ms';
				var latTip = 'p50 ' + fmtNum(lat.p50_ms, 1) + ' · p95 ' + fmtNum(lat.p95_ms, 1) + ' · p99 ' + fmtNum(lat.p99_ms, 1) + ' ms';
				sub = '<div class="zora-bb-step-sub mono tabular" title="' + esc(latTip) + '">' + esc(latTxt) + '</div>';
			} else {
				sub = '<div class="zora-bb-step-sub mono tabular">&nbsp;</div>';
			}
		} else if (status === 'error' || status === 'unsatisfied') {
			var errReason = localizePhaseReason(pm && pm.reason, false, true);
			hero = '<div class="zora-bb-step-hero" style="color:var(--danger);">' + esc(status === 'error' ? L('阶段失败', 'Phase Error') : L('未满载', 'Unsaturated')) + '</div>';
			rate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);" title="' + esc(errReason) + '">' + esc(errReason || '—') + '</div>';
			sub = '<div class="zora-bb-step-sub">&nbsp;</div>';
		} else {
			hero = '<div class="zora-bb-step-hero mono tabular" style="color:var(--ink-muted);">—</div>';
			rate = '<div class="zora-bb-step-rate" style="color:var(--ink-muted);">' + esc(running ? L('排队中', 'Queued') : L('等待测速', 'Waiting')) + '</div>';
			sub = '<div class="zora-bb-step-sub">&nbsp;</div>';
		}
		return '<div class="zora-bb-step' + (active ? ' is-active' : '') + '" data-bb-phase="bidirectional">' + head + hero + rate + sub + '</div>';
	};

	return '<div class="zora-bb-stepper' + (showBidir ? ' is-rrul' : '') + '">' +
		'<div class="zora-bb-step' + (!showBidir ? ' zora-bb-step-span' : '') + (idleActive ? ' is-active' : '') + '" data-bb-phase="idle">' + idleHead + idleHero + idleRate + idleSub + '</div>' +
		buildLoadStep('download', '下载满载', 'Download Load', dlPhase, running && curPhase === 'download', false) +
		buildLoadStep('upload', '上传满载', 'Upload Load', ulPhase, running && curPhase === 'upload', true) +
		(showBidir ? buildBidirStep() : '') +
	'</div>';
}

function buildWaveformHtml(samples, idleP50, host) {
	var list = asArray(samples).filter(function(s) { return s && isFinite(Number(s.t_ms)); });
	var W = 560, H = 132, x0 = 6, x1 = 554, plotW = x1 - x0;
	var rttTop = 8, rttBot = 84, rttH = rttBot - rttTop;
	var rateTop = 90, rateBot = 124, rateH = rateBot - rateTop;

	var hasEf = false, hasCs1 = false, maxRtt = 40, maxMbps = 10, maxT = 1000;
	if (isFinite(Number(idleP50)) && Number(idleP50) > 0) maxRtt = Math.max(maxRtt, Number(idleP50) * 1.4);
	list.forEach(function(s) {
		var t = Number(s.t_ms); if (t > maxT) maxT = t;
		var r = Number(s.rtt_ms); if (isFinite(r) && r > maxRtt) maxRtt = r;
		if (s.ef_rtt_ms != null && isFinite(Number(s.ef_rtt_ms))) {
			hasEf = true;
			var ef = Number(s.ef_rtt_ms); if (ef > maxRtt) maxRtt = ef;
		}
		if (s.cs1_rtt_ms != null && isFinite(Number(s.cs1_rtt_ms))) {
			hasCs1 = true;
			var cs1 = Number(s.cs1_rtt_ms); if (cs1 > maxRtt) maxRtt = cs1;
		}
		var m = Number(s.mbps); if (isFinite(m) && m > maxMbps) maxMbps = m;
		var um = (s.ul_mbps != null && isFinite(Number(s.ul_mbps))) ? Number(s.ul_mbps) : 0;
		if (um > maxMbps) maxMbps = um;
	});
	maxRtt = Math.ceil(maxRtt * 1.12 / 5) * 5;
	maxMbps = Math.ceil(maxMbps * 1.12 / 10) * 10;

	var toX = function(tMs) { return x0 + (maxT > 0 ? (Math.max(0, tMs) / maxT) * plotW : 0); };
	var toRttY = function(ms) { return rttBot - Math.max(0, Math.min(1, ms / maxRtt)) * rttH; };
	var toRateH = function(mbps) { return Math.max(0, Math.min(1, mbps / maxMbps)) * rateH; };

	var bgBands = '';
	var barsSvg = '';
	var cs0Pts = [];
	var efPts = [];
	var cs1Pts = [];
	var chartMeta = [];

	if (list.length > 0) {
		// Phase & warm-up shading spans
		var spanStart = 0;
		var emitBand = function(aIdx, bIdx) {
			var sA = list[aIdx], sB = list[bIdx];
			var bx = toX(Number(sA.t_ms));
			var bx2 = (bIdx + 1 < list.length) ? toX(Number(list[bIdx + 1].t_ms)) : toX(Number(sB.t_ms));
			var bw = Math.max(2, bx2 - bx);
			var fill = '';
			if (sA.warmup) fill = 'color-mix(in srgb, var(--warn) 11%, transparent)';
			else if (sA.phase === 'download') fill = 'color-mix(in srgb, var(--accent) 6%, transparent)';
			else if (sA.phase === 'upload') fill = 'color-mix(in srgb, var(--wg-color) 7%, transparent)';
			else if (sA.phase === 'bidirectional') fill = 'color-mix(in srgb, var(--ok) 7%, transparent)';
			if (fill) bgBands += '<rect x="' + bx.toFixed(1) + '" y="' + rttTop + '" width="' + bw.toFixed(1) + '" height="' + rttH + '" fill="' + fill + '"/>';
		};
		for (var i = 1; i <= list.length; i++) {
			var prev = list[i - 1], cur = list[i];
			if (!cur || cur.phase !== prev.phase || !!cur.warmup !== !!prev.warmup) {
				emitBand(spanStart, i - 1);
				spanStart = i;
			}
		}

		var barW = Math.max(2.5, Math.min(8, plotW / Math.max(list.length, 16) - 1.2));
		list.forEach(function(s) {
			var px = toX(Number(s.t_ms));
			var rVal = (s.rtt_ms != null && isFinite(Number(s.rtt_ms))) ? Number(s.rtt_ms) : null;
			var efVal = (s.ef_rtt_ms != null && isFinite(Number(s.ef_rtt_ms))) ? Number(s.ef_rtt_ms) : null;
			var cs1Val = (s.cs1_rtt_ms != null && isFinite(Number(s.cs1_rtt_ms))) ? Number(s.cs1_rtt_ms) : null;
			var mVal = (s.mbps != null && isFinite(Number(s.mbps))) ? Math.max(0, Number(s.mbps)) : 0;
			var ulVal = (s.ul_mbps != null && isFinite(Number(s.ul_mbps))) ? Math.max(0, Number(s.ul_mbps)) : 0;
			var pyCs0 = rVal != null ? toRttY(rVal) : null;
			var pyEf = efVal != null ? toRttY(efVal) : null;
			var pyCs1 = cs1Val != null ? toRttY(cs1Val) : null;
			if (pyCs0 != null) cs0Pts.push(px.toFixed(1) + ',' + pyCs0.toFixed(1));
			if (pyEf != null) efPts.push(px.toFixed(1) + ',' + pyEf.toFixed(1));
			if (pyCs1 != null) cs1Pts.push(px.toFixed(1) + ',' + pyCs1.toFixed(1));
			if (s.phase === 'bidirectional' && (mVal > 0.05 || ulVal > 0.05)) {
				var halfW = Math.max(1.5, barW * 0.48);
				if (mVal > 0.05) {
					var dlH = Math.max(1.5, toRateH(mVal));
					barsSvg += '<rect x="' + (px - halfW).toFixed(1) + '" y="' + (rateBot - dlH).toFixed(1) + '" width="' + halfW.toFixed(1) + '" height="' + dlH.toFixed(1) + '" rx="1" fill="var(--accent)" opacity="0.68"/>';
				}
				if (ulVal > 0.05) {
					var ulH = Math.max(1.5, toRateH(ulVal));
					barsSvg += '<rect x="' + (px + 0.3).toFixed(1) + '" y="' + (rateBot - ulH).toFixed(1) + '" width="' + halfW.toFixed(1) + '" height="' + ulH.toFixed(1) + '" rx="1" fill="var(--wg-color)" opacity="0.72"/>';
				}
			} else if (mVal > 0.05) {
				var bh = Math.max(1.5, toRateH(mVal));
				var bFill = s.phase === 'upload' ? 'var(--wg-color)' : 'var(--accent)';
				barsSvg += '<rect x="' + (px - barW / 2).toFixed(1) + '" y="' + (rateBot - bh).toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="1" fill="' + bFill + '" opacity="0.68"/>';
			}
			chartMeta.push({
				x: px,
				t_ms: Number(s.t_ms),
				phase: String(s.phase || ''),
				warmup: !!s.warmup,
				rtt_ms: rVal,
				ef_rtt_ms: efVal,
				cs1_rtt_ms: cs1Val,
				mbps: mVal,
				ul_mbps: ulVal,
				yCs0: pyCs0,
				yEf: pyEf,
				yCs1: pyCs1
			});
		});
	}

	if (host) host._bbChartPts = chartMeta;

	var baseLineSvg = '';
	if (isFinite(Number(idleP50)) && Number(idleP50) > 0) {
		var by = toRttY(Number(idleP50));
		baseLineSvg = '<line x1="' + x0 + '" y1="' + by.toFixed(1) + '" x2="' + x1 + '" y2="' + by.toFixed(1) + '" stroke="var(--ink-muted)" stroke-width="1" stroke-dasharray="3 3" opacity="0.7"/>';
	}

	var emptyOverlayHtml = !list.length
		? ('<div class="zora-bb-chart-empty">' +
			esc(L('点击「开始测速」采集实时 CS0 / EF / CS1 延迟与速率波形', 'Click Start Test to capture live CS0 / EF / CS1 latency & throughput waveform')) +
		'</div>')
		: '';

	var rttMid = (rttTop + rttBot) / 2;
	var midRtt = Math.round(maxRtt / 2);
	var totalS = Math.max(1, Math.round(maxT / 1000));
	var midS = Math.round(totalS / 2);

	var gridSvg =
		'<line x1="' + x0 + '" y1="' + rttTop + '" x2="' + x1 + '" y2="' + rttTop + '" stroke="var(--hairline)" stroke-width="1" stroke-dasharray="2 3"/>' +
		'<line x1="' + x0 + '" y1="' + rttMid + '" x2="' + x1 + '" y2="' + rttMid + '" stroke="var(--hairline)" stroke-width="1" stroke-dasharray="2 3"/>' +
		'<line x1="' + x0 + '" y1="' + rttBot + '" x2="' + x1 + '" y2="' + rttBot + '" stroke="var(--hairline)" stroke-width="1"/>' +
		'<line x1="' + x0 + '" y1="' + rateBot + '" x2="' + x1 + '" y2="' + rateBot + '" stroke="var(--hairline)" stroke-width="1" opacity="0.6"/>';

	var svgHtml = '<svg class="zora-bb-chart-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" width="100%" data-bb-chart-svg="1" style="overflow:visible;" role="img" aria-label="' + esc(L('延迟与吞吐三轨波形图', 'Three-track latency and throughput waveform')) + '">' +
		bgBands +
		gridSvg +
		baseLineSvg +
		barsSvg +
		(cs1Pts.length > 1 ? '<polyline data-bb-line-cs1="1" fill="none" stroke="var(--warn)" stroke-width="1.5" stroke-dasharray="4 2" stroke-linecap="round" stroke-linejoin="round" points="' + cs1Pts.join(' ') + '"/>' : '') +
		(cs0Pts.length > 1 ? '<polyline data-bb-line-cs0="1" fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" points="' + cs0Pts.join(' ') + '"/>' : '') +
		(efPts.length > 1 ? '<polyline data-bb-line-ef="1" fill="none" stroke="var(--ok)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points="' + efPts.join(' ') + '"/>' : '') +
		'<line data-bb-crosshair="1" x1="0" y1="' + rttTop + '" x2="0" y2="' + rateBot + '" stroke="var(--ink-muted)" stroke-width="1" stroke-dasharray="2 2" style="display:none;"/>' +
		'<circle data-bb-dot-cs1="1" cx="0" cy="0" r="3" fill="var(--warn)" stroke="var(--surface-pure)" stroke-width="1.2" style="display:none;"/>' +
		'<circle data-bb-dot-cs0="1" cx="0" cy="0" r="3" fill="var(--accent)" stroke="var(--surface-pure)" stroke-width="1.2" style="display:none;"/>' +
		'<circle data-bb-dot-ef="1" cx="0" cy="0" r="3" fill="var(--ok)" stroke="var(--surface-pure)" stroke-width="1.2" style="display:none;"/>' +
	'</svg>';

	var yAxisHtml = '<div class="zora-bb-yaxis mono tabular" aria-hidden="true">' +
		'<div class="zora-bb-yaxis-rtt">' +
			'<span>' + esc(String(maxRtt)) + '</span>' +
			'<span>' + esc(String(midRtt)) + '</span>' +
			'<span>0 ms</span>' +
		'</div>' +
		'<div class="zora-bb-yaxis-rate">' +
			'<span>' + esc(String(maxMbps) + 'M') + '</span>' +
			'<span>0</span>' +
		'</div>' +
	'</div>';

	var xAxisHtml = '<div class="zora-bb-xaxis mono tabular" aria-hidden="true">' +
		(list.length
			? ('<span>0s</span><span>' + esc(midS + 's') + '</span><span>' + esc(totalS + 's') + '</span>')
			: '<span>0s</span><span>—</span><span>—</span>') +
	'</div>';

	var legendHtml = '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:4px;font-size:var(--fs-xs);color:var(--ink-muted);">' +
		'<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">' +
			'<span style="display:inline-flex;align-items:center;gap:4px;"><span style="display:inline-block;width:10px;height:2px;border-radius:1px;background:var(--accent);"></span><span>' + esc(L('CS0 延迟', 'CS0 RTT')) + '</span></span>' +
			(hasEf ? '<span style="display:inline-flex;align-items:center;gap:4px;"><span style="display:inline-block;width:10px;height:2px;border-radius:1px;background:var(--ok);"></span><span>' + esc(L('EF 优先', 'EF Priority')) + '</span></span>' : '') +
			(hasCs1 ? '<span style="display:inline-flex;align-items:center;gap:4px;"><span style="display:inline-block;width:10px;height:0;border-top:2px dashed var(--warn);"></span><span>' + esc(L('CS1 后台', 'CS1 Bulk')) + '</span></span>' : '') +
			'<span style="display:inline-flex;align-items:center;gap:4px;"><span style="display:inline-block;width:8px;height:6px;border-radius:1px;background:var(--accent);opacity:0.7;"></span><span>' + esc(L('下载', 'DL')) + '</span><span style="display:inline-block;width:8px;height:6px;border-radius:1px;background:var(--wg-color);opacity:0.75;margin-left:2px;"></span><span>' + esc(L('上传 Mbps', 'UL Mbps')) + '</span></span>' +
		'</div>' +
		'<span class="mono tabular">' + esc('0–' + maxRtt + ' ms · 0–' + maxMbps + ' Mbps') + '</span>' +
	'</div>';

	return '<div class="zora-bb-chart-wrap" data-bb-chart-wrap="1">' +
		legendHtml +
		'<div class="zora-bb-chart-grid">' +
			yAxisHtml +
			'<div class="zora-bb-chart-stage">' +
				svgHtml +
				emptyOverlayHtml +
			'</div>' +
			xAxisHtml +
		'</div>' +
		'<div data-bb-tooltip="1" hidden style="position:absolute;top:28px;left:8px;pointer-events:none;background:var(--surface-pure);border:1px solid var(--hairline-strong);border-radius:10px;padding:5px 8px;font-size:var(--fs-xs);color:var(--ink-primary);box-shadow:var(--well-shadow);white-space:nowrap;z-index:5;"></div>' +
	'</div>';
}

function buildScenariosHtml(lv, rec) {
	var sc = (lv && lv.scenarios && lv.scenarios.gaming && lv.scenarios.gaming.level)
		? lv.scenarios
		: ((rec && rec.scenarios) ? rec.scenarios : {});
	var cells = SCENARIO_DEFS.map(function(def) {
		var item = sc && sc[def.key] ? sc[def.key] : null;
		var info = scenarioLevelInfo(item);
		var reason = localizeScenarioReason(item && item.reason);
		var title = L(def.zh, def.en);
		return '<div class="zora-bb-scenario" title="' + esc(reason) + '">' +
			'<span class="z-status ' + info.tone + '" style="border:none;background:transparent;padding:0;height:auto;min-width:0;"><span class="z-status-dot" aria-hidden="true"></span><span style="font-size:var(--fs-xs);font-weight:500;color:var(--ink-primary);">' + esc(title) + '</span></span>' +
			'<span style="font-size:var(--fs-xs);font-weight:600;color:' + info.color + ';flex-shrink:0;">' + esc(info.short) + '</span>' +
		'</div>';
	}).join('');
	return '<div class="zora-bb-scenarios">' + cells + '</div>';
}

function buildDscpBarHtml(lv, rec) {
	var dscp = (lv && lv.dscp) || (rec && rec.dscp) || null;
	var tone = dscp ? dscpTone(dscp) : 'is-muted';
	var summary = formatDscpSummary(dscp);
	var tip = buildDscpTooltip(dscp);
	var metricsHtml = '';
	if (dscp) {
		var qos = dscp.qos_consumer || {};
		var hasEgress = String(dscp.egress_phase || '').toLowerCase() !== 'none';
		var hasCs1Delta = dscp.cs1_delta_ms != null && isFinite(Number(dscp.cs1_delta_ms));
		var hasEfDelta = dscp.ef_loaded_p50_ms > 0 || dscp.status === 'verified' || hasCs1Delta;
		if (hasEgress && hasEfDelta) {
			metricsHtml += '<span class="z-tag is-mono tabular" title="' + esc(tip) + '">' + esc('EF ' + fmtCompactSignedMs(dscp.ef_delta_ms)) + '</span>';
			metricsHtml += '<span class="z-tag is-mono tabular" title="' + esc(tip) + '">' + esc('CS0 ' + fmtCompactSignedMs(dscp.cs0_delta_ms)) + '</span>';
			if (hasCs1Delta) {
				metricsHtml += '<span class="z-tag is-mono tabular" title="' + esc(tip) + '">' + esc('CS1 ' + fmtCompactSignedMs(dscp.cs1_delta_ms)) + '</span>';
			}
		} else if (hasEgress && dscp.benefit_ms != null && isFinite(Number(dscp.benefit_ms)) && Math.abs(Number(dscp.benefit_ms)) >= 0.1) {
			var b = Number(dscp.benefit_ms);
			metricsHtml += '<span class="z-tag is-mono tabular" title="' + esc(tip) + '">' + esc('EF ' + (b >= 0 ? ('-' + b.toFixed(1)) : ('+' + Math.abs(b).toFixed(1))) + 'ms') + '</span>';
		}
		if (dscp.nft_applied) {
			var voicePkts = Number(dscp.voice_qdisc_delta_pkts || 0);
			var bulkPkts = Number(dscp.bulk_qdisc_delta_pkts || 0);
			var tagPkts = Number(dscp.nft_tagged_packets || 0);
			if (qos.kind === 'qosmate' || voicePkts > 0) {
				var qdiscTip = '1:11 +' + voicePkts + ' pkt' + ((bulkPkts > 0 || hasCs1Delta) ? (' · 1:15 +' + bulkPkts + ' pkt') : '');
				metricsHtml += '<span class="z-tag is-mono tabular" title="' + esc(qdiscTip) + '">' + esc('1:11 +' + voicePkts) + '</span>';
			} else if (tagPkts > 0) {
				var tagTip = 'EF +' + tagPkts + ' pkt';
				metricsHtml += '<span class="z-tag is-mono tabular" title="' + esc(tagTip) + '">' + esc('EF +' + tagPkts) + '</span>';
			}
		}
	}
	return '<div class="zora-bb-dscp ' + tone + '" data-bb-dscp-bar="1"' + (tip ? (' title="' + esc(tip) + '"') : '') + '>' +
		'<div class="zora-bb-dscp-main">' +
			'<span class="z-status-dot" aria-hidden="true"></span><span>' + esc(summary) + '</span>' +
		'</div>' +
		(metricsHtml ? '<div class="zora-bb-dscp-chips">' + metricsHtml + '</div>' : '') +
	'</div>';
}

function buildFooterHtml(lv, rec) {
	var errHtml = '';
	if (lv && lv.phase === 'error' && lv.error) {
		errHtml = '<div class="z-banner is-compact is-danger"><span class="z-banner-dot" aria-hidden="true"></span><div class="z-banner-body">' + esc(lv.error) + '</div></div>';
	}
	var noteMsg = '';
	var isWarn = false;
	if (lv && !lv.running && rec) {
		var warns = asArray(rec.warnings).filter(Boolean);
		var advice = asArray(rec.advice).filter(Boolean);
		noteMsg = localizeFooterNote(advice[0] || warns[0] || '', rec);
		isWarn = !advice.length && !!warns.length;
	}
	var noteHtml = noteMsg
		? ('<div style="flex:1 1 200px;min-width:0;font-size:var(--fs-xs);line-height:1.4;color:' + (isWarn ? 'var(--warn)' : 'var(--ink-secondary)') + ';">' + esc(noteMsg) + '</div>')
		: '';
	return errHtml +
		'<div class="zora-bb-foot">' +
			noteHtml +
			'<button type="button" class="btn-ghost is-xs is-bare is-accent-txt" data-bb-open-settings="1" style="flex-shrink:0;margin-left:auto;">' + esc(L('配置与历史 →', 'Config & History →')) + '</button>' +
		'</div>';
}

function buildLiveLeftHtml(lv, rec, activeMode) {
	return buildStepperHtml(lv, rec, activeMode) + buildScenariosHtml(lv, rec);
}

function buildLiveRightHtml(lv, rec, host) {
	var samples = (lv && asArray(lv.samples).length) ? lv.samples : (rec ? asArray(rec.samples) : []);
	var idleP50 = (lv && lv.idle && isFinite(Number(lv.idle.p50_ms)))
		? Number(lv.idle.p50_ms)
		: ((rec && rec.idle && isFinite(Number(rec.idle.p50_ms))) ? Number(rec.idle.p50_ms) : 0);
	return buildWaveformHtml(samples, idleP50, host) +
		buildDscpBarHtml(lv, rec) +
		buildFooterHtml(lv, rec);
}

function updatePill(pill, lv) {
	if (!pill) return;
	if (!lv) {
		setStatusBadge(pill, 'is-muted', L('就绪', 'Ready'), 'mono tabular');
		return;
	}
	if (lv.running) {
		var pct = Math.round(Number(lv.progress_pct) || 0);
		setStatusBadge(pill, 'is-accent', L('测速中 ', 'Testing ') + pct + '%', 'mono tabular');
		return;
	}
	if (lv.phase === 'error') {
		setStatusBadge(pill, 'is-danger', L('异常', 'Error'));
		return;
	}
	var rec = lv.last_result;
	if (rec && rec.grade) {
		var t = gradeTone(rec.grade);
		setStatusBadge(pill, 'is-' + t, rec.grade + ' · ' + fmtSignedMs(rec.worst_delta_ms), 'mono tabular');
		return;
	}
	setStatusBadge(pill, 'is-muted', L('就绪', 'Ready'));
}

function syncActionButton(btn, running) {
	if (!btn) return;
	var nextCls = running ? 'btn-tactile is-sm is-danger-soft' : 'btn-tactile is-sm is-primary';
	if (btn.className !== nextCls) btn.className = nextCls;
	btn.setAttribute('data-bb-action', running ? 'stop' : 'start');
	var label = running ? L('停止', 'Stop') : L('开始测速', 'Start Test');
	var html = '<span style="display:inline-flex;align-items:center;gap:5px;">' + (running ? SVG_STOP : SVG_PLAY) + '<span>' + esc(label) + '</span></span>';
	if (btn._bbLastHtml !== html) {
		btn.innerHTML = html;
		btn._bbLastHtml = html;
	}
}

function bindChartHover(box, host) {
	if (!box) return;
	var wrap = box.querySelector ? box.querySelector('[data-bb-chart-wrap="1"]') : null;
	if (!wrap || wrap._bbHoverBound) return;
	wrap._bbHoverBound = true;
	var svg = wrap.querySelector('[data-bb-chart-svg="1"]');
	var tip = wrap.querySelector('[data-bb-tooltip="1"]');
	var line = wrap.querySelector('[data-bb-crosshair="1"]');
	var dotCs0 = wrap.querySelector('[data-bb-dot-cs0="1"]');
	var dotEf = wrap.querySelector('[data-bb-dot-ef="1"]');
	var dotCs1 = wrap.querySelector('[data-bb-dot-cs1="1"]');
	if (!svg || !tip) return;

	var onMove = function(ev) {
		var pts = host && asArray(host._bbChartPts);
		if (!pts.length || !svg.getBoundingClientRect) return;
		var rect = svg.getBoundingClientRect();
		if (!rect || rect.width <= 0) return;
		var relX = ((ev.clientX - rect.left) / rect.width) * 560;
		var best = pts[0], bestDist = Math.abs(pts[0].x - relX);
		for (var i = 1; i < pts.length; i++) {
			var d = Math.abs(pts[i].x - relX);
			if (d < bestDist) { best = pts[i]; bestDist = d; }
		}
		if (line) {
			line.setAttribute('x1', best.x.toFixed(1));
			line.setAttribute('x2', best.x.toFixed(1));
			line.style.display = '';
		}
		if (dotCs0) {
			if (best.yCs0 != null) {
				dotCs0.setAttribute('cx', best.x.toFixed(1));
				dotCs0.setAttribute('cy', best.yCs0.toFixed(1));
				dotCs0.style.display = '';
			} else {
				dotCs0.style.display = 'none';
			}
		}
		if (dotEf) {
			if (best.yEf != null) {
				dotEf.setAttribute('cx', best.x.toFixed(1));
				dotEf.setAttribute('cy', best.yEf.toFixed(1));
				dotEf.style.display = '';
			} else {
				dotEf.style.display = 'none';
			}
		}
		if (dotCs1) {
			if (best.yCs1 != null) {
				dotCs1.setAttribute('cx', best.x.toFixed(1));
				dotCs1.setAttribute('cy', best.yCs1.toFixed(1));
				dotCs1.style.display = '';
			} else {
				dotCs1.style.display = 'none';
			}
		}
		var bits = [(best.t_ms / 1000).toFixed(1) + 's'];
		if (best.rtt_ms != null) bits.push('CS0 ' + best.rtt_ms.toFixed(1) + ' ms');
		if (best.ef_rtt_ms != null) bits.push('EF ' + best.ef_rtt_ms.toFixed(1) + ' ms');
		if (best.cs1_rtt_ms != null) bits.push('CS1 ' + best.cs1_rtt_ms.toFixed(1) + ' ms');
		if (best.phase === 'bidirectional' && (best.mbps > 0.05 || best.ul_mbps > 0.05)) {
			bits.push('↓' + best.mbps.toFixed(1) + ' ↑' + (best.ul_mbps || 0).toFixed(1) + ' Mbps');
		} else if (best.mbps > 0.05) {
			bits.push(best.mbps.toFixed(1) + ' Mbps');
		}
		if (best.warmup) bits.push(L('预热', 'Warm-up'));
		tip.textContent = bits.join(' · ');
		tip.hidden = false;
		var wrapRect = wrap.getBoundingClientRect ? wrap.getBoundingClientRect() : rect;
		var wrapW = wrap.clientWidth || (wrapRect && wrapRect.width) || rect.width || 320;
		var tipW = tip.offsetWidth || 160;
		var cursorX = (rect.left - wrapRect.left) + (best.x / 560) * rect.width;
		var left = Math.max(8, Math.min(Math.max(8, wrapW - tipW - 8), cursorX - tipW / 2));
		tip.style.left = Math.round(left) + 'px';
	};
	var onLeave = function() {
		tip.hidden = true;
		if (line) line.style.display = 'none';
		if (dotCs0) dotCs0.style.display = 'none';
		if (dotEf) dotEf.style.display = 'none';
		if (dotCs1) dotCs1.style.display = 'none';
	};
	wrap.addEventListener('pointermove', onMove);
	wrap.addEventListener('mousemove', onMove);
	wrap.addEventListener('pointerleave', onLeave);
	wrap.addEventListener('mouseleave', onLeave);
}

/* ---------- Settings Drawer Pure Helpers ---------- */

function buildComparisonHtml(items, cmpIds) {
	var ids = asArray(cmpIds);
	if (ids.length !== 2) return '';
	var byId = Object.create(null);
	asArray(items).forEach(function(r) { if (r && r.id) byId[r.id] = r; });
	var r1 = byId[ids[0]], r2 = byId[ids[1]];
	if (!r1 || !r2) return '';
	var before = Number(r1.ts || 0) <= Number(r2.ts || 0) ? r1 : r2;
	var after = before === r1 ? r2 : r1;

	var idleDiff = Number((after.idle && after.idle.p50_ms) || 0) - Number((before.idle && before.idle.p50_ms) || 0);
	var dlDeltaDiff = Number((after.download && after.download.delta_ms) || 0) - Number((before.download && before.download.delta_ms) || 0);
	var dlMbpsDiff = Number((after.download && after.download.mbps_avg) || 0) - Number((before.download && before.download.mbps_avg) || 0);
	var ulOk = before.upload && before.upload.status === 'ok' && after.upload && after.upload.status === 'ok';
	var ulDeltaDiff = ulOk ? (Number(after.upload.delta_ms || 0) - Number(before.upload.delta_ms || 0)) : null;
	var hasBidir = !!((before.bidirectional && before.bidirectional.status === 'ok') || (after.bidirectional && after.bidirectional.status === 'ok'));
	var bidirOk = before.bidirectional && before.bidirectional.status === 'ok' && after.bidirectional && after.bidirectional.status === 'ok';
	var bidirDeltaDiff = bidirOk ? (Number(after.bidirectional.delta_ms || 0) - Number(before.bidirectional.delta_ms || 0)) : null;
	var rpmDiff = Number(after.rpm_loaded || 0) - Number(before.rpm_loaded || 0);

	var row = function(label, bVal, aVal, diffTxt, diffCol) {
		return '<div style="display:grid;grid-template-columns:1.1fr 1fr 1fr 0.9fr;gap:8px;align-items:center;padding:6px 0;border-top:1px solid var(--hairline);font-size:var(--fs-xs);">' +
			'<span style="color:var(--ink-secondary);font-weight:500;">' + esc(label) + '</span>' +
			'<span class="mono tabular" style="color:var(--ink-primary);">' + bVal + '</span>' +
			'<span class="mono tabular" style="color:var(--ink-primary);">' + aVal + '</span>' +
			'<span class="mono tabular" style="font-weight:600;color:' + (diffCol || 'var(--ink-secondary)') + ';text-align:right;">' + esc(diffTxt) + '</span>' +
		'</div>';
	};

	var fmtUl = function(r) {
		if (!r || !r.upload || r.upload.status !== 'ok') return esc(L('已跳过', 'Skipped'));
		return esc(fmtSignedMs(r.upload.delta_ms) + ' · ' + fmtNum(r.upload.mbps_avg, 1) + ' Mbps');
	};
	var fmtBidir = function(r) {
		if (!r || !r.bidirectional || r.bidirectional.status !== 'ok') return esc('—');
		return esc(fmtSignedMs(r.bidirectional.delta_ms) + ' · ↓' + fmtNum(r.bidirectional.dl_mbps_avg, 1) + ' ↑' + fmtNum(r.bidirectional.ul_mbps_avg, 1) + 'M');
	};
	var modeTag = function(r) {
		return normalizeTestMode(r && r.test_mode) === 'rrul' ? ' · RRUL' : '';
	};
	var fmtDscp = function(r) {
		var d = r && r.dscp;
		if (!d) return '—';
		var ben = (d.benefit_ms != null && isFinite(Number(d.benefit_ms))) ? (' (' + fmtSignedMs(-Number(d.benefit_ms)) + ')') : '';
		return dscpLabel(d.status) + ben;
	};

	return '<div data-bb-compare-card="1" style="border-radius:14px;background:var(--surface-recessed);border:1px solid var(--hairline-strong);padding:12px 14px;display:flex;flex-direction:column;gap:6px;">' +
		'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
			'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
				'<strong style="font-size:var(--fs-base);font-weight:600;color:var(--ink-primary);">' + esc(L('QoS 调优前后对比', 'Before / After QoS Comparison')) + '</strong>' +
				'<span class="z-tag is-mono">' + esc(fmtTs(before.ts) + modeTag(before) + (before.note ? (' · ' + before.note) : '')) + '</span>' +
				'<span style="font-size:var(--fs-xs);color:var(--ink-muted);">→</span>' +
				'<span class="z-tag is-mono">' + esc(fmtTs(after.ts) + modeTag(after) + (after.note ? (' · ' + after.note) : '')) + '</span>' +
			'</div>' +
			'<button type="button" class="btn-ghost is-xs" id="zora-bb-cmp-clear">' + esc(L('清除对比', 'Clear Compare')) + '</button>' +
		'</div>' +
		'<div style="display:grid;grid-template-columns:1.1fr 1fr 1fr 0.9fr;gap:8px;font-size:var(--fs-pill);color:var(--ink-muted);padding-top:2px;">' +
			'<span>' + esc(L('指标', 'Metric')) + '</span>' +
			'<span>' + esc(L('调优前 (Before)', 'Before')) + '</span>' +
			'<span>' + esc(L('调优后 (After)', 'After')) + '</span>' +
			'<span style="text-align:right;">' + esc(L('变化', 'Delta')) + '</span>' +
		'</div>' +
		row(L('综合评级', 'Grade'), statusPillHtml('is-' + gradeTone(before.grade), before.grade || '—', 'is-xs'), statusPillHtml('is-' + gradeTone(after.grade), after.grade || '—', 'is-xs'), (before.grade || '—') + ' → ' + (after.grade || '—'), gradeStroke(after.grade)) +
		row(L('空闲延迟 p50', 'Idle p50'), esc(fmtNum(before.idle && before.idle.p50_ms, 1) + ' ms'), esc(fmtNum(after.idle && after.idle.p50_ms, 1) + ' ms'), fmtSignedMs(idleDiff), deltaColor(idleDiff, true)) +
		row(L('下载 +Δ · 速率', 'DL +Δ · Rate'), esc(fmtSignedMs(before.download && before.download.delta_ms) + ' · ' + fmtNum(before.download && before.download.mbps_avg, 1) + ' Mbps'), esc(fmtSignedMs(after.download && after.download.delta_ms) + ' · ' + fmtNum(after.download && after.download.mbps_avg, 1) + ' Mbps'), fmtSignedMs(dlDeltaDiff) + ' / ' + (dlMbpsDiff >= 0 ? '+' : '') + dlMbpsDiff.toFixed(1) + 'M', deltaColor(dlDeltaDiff, true)) +
		row(L('上传 +Δ · 速率', 'UL +Δ · Rate'), fmtUl(before), fmtUl(after), ulDeltaDiff != null ? fmtSignedMs(ulDeltaDiff) : '—', ulDeltaDiff != null ? deltaColor(ulDeltaDiff, true) : 'var(--ink-muted)') +
		(hasBidir ? row(L('双向 +Δ · 速率', 'Bidir +Δ · Rate'), fmtBidir(before), fmtBidir(after), bidirDeltaDiff != null ? fmtSignedMs(bidirDeltaDiff) : '—', bidirDeltaDiff != null ? deltaColor(bidirDeltaDiff, true) : 'var(--ink-muted)') : '') +
		row(L('满载 RPM', 'Loaded RPM'), esc(String(Math.round(Number(before.rpm_loaded || 0)))), esc(String(Math.round(Number(after.rpm_loaded || 0)))), (rpmDiff >= 0 ? '+' : '') + Math.round(rpmDiff), deltaColor(rpmDiff, false)) +
		row(L('DSCP 队列验证', 'DSCP Proof'), esc(fmtDscp(before)), esc(fmtDscp(after)), after.dscp ? String(after.dscp.status || '—') : '—', after.dscp && dscpTone(after.dscp) === 'is-ok' ? 'var(--ok)' : (after.dscp && dscpTone(after.dscp) === 'is-warn' ? 'var(--warn)' : 'var(--ink-secondary)')) +
	'</div>';
}

/* ---------- Exported LuCI Module ---------- */

return baseclass.extend({
	id: MODULE_ID,
	widgetId: WIDGET_ID,
	defW: 6,
	defH: 3,
	defaultScope: 'remote',

	_stopLivePoll: function(host) {
		if (host && host._bbPollTimer) {
			clearInterval(host._bbPollTimer);
			host._bbPollTimer = null;
		}
		if (host) host._bbPollBusy = false;
	},

	_startLivePoll: function(host) {
		var self = this;
		if (!host || host._bbPollTimer) return;
		host._bbPollTimer = setInterval(function() {
			var box = byHostId(host, 'zora-ext-' + WIDGET_ID + '-body');
			if (!box || box.isConnected === false) {
				self._stopLivePoll(host);
				return;
			}
			if (host._bbPollBusy || typeof zrpc.callModuleRead !== 'function') return;
			host._bbPollBusy = true;
			Promise.resolve(safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}'))).then(function(res) {
				var lv = unwrapRes(res);
				if (!lv) return;
				if (!host.data) host.data = {};
				if (!host.data.bufferbloat) host.data.bufferbloat = { available: true, config: {}, presets: [] };
				host.data.bufferbloat.live = lv;
				self._patchLive(host);
				if (!lv.running) self._stopLivePoll(host);
			}).catch(function() {
				// Transient read hiccup; keep polling until next tick or detach
			}).finally(function() {
				host._bbPollBusy = false;
			});
		}, POLL_INTERVAL_MS);
	},

	_patchLive: function(host) {
		var box = byHostId(host, 'zora-ext-' + WIDGET_ID + '-body');
		var pill = byHostId(host, 'zora-ext-' + WIDGET_ID + '-pill');
		var d = host && host.data && host.data.bufferbloat;
		if (!box || !d || !d.available) return;
		var lv = d.live || {};
		var activeMode = resolveTestMode(d, lv);
		var hasWin = typeof window !== 'undefined' && typeof window.scrollTo === 'function';
		var prevScrollY = hasWin ? (window.scrollY != null ? window.scrollY : (window.pageYOffset || 0)) : 0;

		var shell = box.querySelector ? box.querySelector('.zora-bb-shell') : null;
		if (shell && shell.style && lv.running) {
			// Lock a monotonic height floor while live samples stream so iOS Safari cannot clamp scrollY upward.
			var prevH = shell.offsetHeight || 0;
			var floorH = Math.max(prevH, parseFloat(shell.style.minHeight) || 0);
			if (floorH > 0) shell.style.minHeight = floorH + 'px';
		}

		updatePill(pill, lv);

		var headSlot = box.querySelector ? box.querySelector('[data-bb-live-head="1"]') : null;
		if (headSlot) swapHtmlPreserveScroll(headSlot, buildHeadSummaryHtml(lv));

		var actBtn = box.querySelector ? box.querySelector('[data-bb-run-btn="1"]') : null;
		if (actBtn) syncActionButton(actBtn, !!lv.running);

		var sel = box.querySelector ? box.querySelector('[data-bb-preset="1"]') : null;
		if (sel) sel.disabled = !!lv.running;

		if (box.querySelectorAll) {
			box.querySelectorAll('[data-bb-mode]').forEach(function(mb) {
				var isAct = mb.getAttribute('data-bb-mode') === activeMode;
				if (mb.classList && mb.classList.toggle) mb.classList.toggle('is-active', isAct);
				else mb.className = 'seg-btn' + (isAct ? ' is-active' : '');
				mb.setAttribute('aria-pressed', isAct ? 'true' : 'false');
				mb.disabled = !!lv.running;
			});
		}

		var rec = (lv && !lv.running && lv.last_result) ? lv.last_result : null;
		var leftSlot = box.querySelector ? box.querySelector('[data-bb-live-left="1"]') : null;
		if (leftSlot) swapHtmlPreserveScroll(leftSlot, buildLiveLeftHtml(lv, rec, activeMode));

		var rightSlot = box.querySelector ? box.querySelector('[data-bb-live-right="1"]') : null;
		if (rightSlot && swapHtmlPreserveScroll(rightSlot, buildLiveRightHtml(lv, rec, host))) {
			bindChartHover(rightSlot, host);
		}

		if (shell && shell.style) {
			if (lv.running) {
				var nowH = shell.offsetHeight || 0;
				var curFloor = parseFloat(shell.style.minHeight) || 0;
				if (nowH > curFloor) shell.style.minHeight = nowH + 'px';
			} else {
				shell.style.minHeight = '';
			}
		}

		if (hasWin && prevScrollY > 0) {
			var afterScrollY = window.scrollY != null ? window.scrollY : (window.pageYOffset || 0);
			if (Math.abs(afterScrollY - prevScrollY) > 1) {
				try { window.scrollTo(window.scrollX || 0, prevScrollY); } catch (e) {}
			}
		}
	},

	_openSettings: function(host) {
		if (typeof window !== 'undefined') window.__zoraPendingModuleConfig = MODULE_ID;
		if (host && host.ov) {
			if (typeof host.ov.switchSurface === 'function') {
				host.ov.switchSurface('settings', false, 'modules');
				return;
			}
			if (typeof host.ov.openSettings === 'function') {
				host.ov.openSettings('modules');
			}
		}
	},

	_handleRunToggle: function(host, btn) {
		var self = this;
		if (typeof zrpc.callModuleWrite !== 'function') {
			toast(L('模块写入 RPC 不可用', 'module_write RPC unavailable'), 'warn');
			return;
		}
		var box = byHostId(host, 'zora-ext-' + WIDGET_ID + '-body');
		var sel = box && box.querySelector ? box.querySelector('[data-bb-preset="1"]') : null;
		var d = host && host.data && host.data.bufferbloat;
		var running = !!(d && d.live && d.live.running);
		var action = (btn && btn.getAttribute('data-bb-action')) || (running ? 'stop' : 'start');

		if (btn) btn.disabled = true;
		if (action === 'stop') {
			Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'run_cancel', '{}')).then(function(res) {
				if (res && (res.success === false || (res.data && res.data.ok === false))) {
					throw new Error(responseError(res, L('停止测速失败', 'Failed to stop benchmark')));
				}
				toast(L('已请求停止测速', 'Stop requested'), 'ok');
				return safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}'));
			}).then(function(lvRes) {
				var lv = unwrapRes(lvRes);
				if (lv && host && host.data && host.data.bufferbloat) {
					host.data.bufferbloat.live = lv;
					self._patchLive(host);
					if (!lv.running) self._stopLivePoll(host);
				}
			}).catch(function(err) {
				toast(L('停止测速失败: ', 'Stop failed: ') + ((err && err.message) || ''), 'danger');
			}).finally(function() {
				if (btn) btn.disabled = false;
			});
			return;
		}

		var srcId = (sel && sel.value) || (d && d.config && d.config.preset_id) || (d && d.live && d.live.preset_id) || '';
		var activeMode = resolveTestMode(d, d && d.live);
		var payload = srcId ? { source_id: srcId, test_mode: activeMode } : { test_mode: activeMode };
		Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'run_start', JSON.stringify(payload))).then(function(res) {
			if (res && (res.success === false || (res.data && res.data.ok === false))) {
				throw new Error(responseError(res, L('启动测速失败', 'Failed to start benchmark')));
			}
			return safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}'));
		}).then(function(lvRes) {
			var lv = unwrapRes(lvRes);
			if (lv && host && host.data && host.data.bufferbloat) {
				host.data.bufferbloat.live = lv;
				self._patchLive(host);
				if (lv.running) self._startLivePoll(host);
			}
		}).catch(function(err) {
			toast(L('启动测速失败: ', 'Start failed: ') + ((err && err.message) || ''), 'danger');
		}).finally(function() {
			if (btn) btn.disabled = false;
		});
	},

	_handleModeChange: function(host, btn) {
		var self = this;
		var d = host && host.data && host.data.bufferbloat;
		if (!btn || (d && d.live && d.live.running)) return;
		var nextMode = normalizeTestMode(btn.getAttribute('data-bb-mode'));
		var prevMode = resolveTestMode(d, d && d.live);
		if (nextMode === prevMode) return;
		if (d) {
			if (!d.config) d.config = {};
			d.config.test_mode = nextMode;
		}
		self._patchLive(host);
		if (typeof zrpc.callModuleWrite !== 'function') return;
		Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'config_set', JSON.stringify({ test_mode: nextMode }))).then(function(res) {
			if (res && (res.success === false || (res.data && res.data.ok === false))) {
				throw new Error(responseError(res, L('切换测速模式失败', 'Failed to switch mode')));
			}
			var body = unwrapRes(res);
			if (d) {
				if (body && body.config) d.config = body.config;
				else if (d.config) d.config.test_mode = nextMode;
				if (body && Array.isArray(body.presets)) d.presets = body.presets;
			}
			self._patchLive(host);
			toast(nextMode === 'rrul' ? L('已切换为 RRUL 双向三轨模式', 'Switched to RRUL bidirectional mode') : L('已切换为标准测速模式', 'Switched to Standard mode'), 'ok');
		}).catch(function(err) {
			if (d && d.config) d.config.test_mode = prevMode;
			self._patchLive(host);
			toast(L('切换测速模式失败: ', 'Switch mode failed: ') + ((err && err.message) || ''), 'danger');
		});
	},

	_handlePresetChange: function(host, sel) {
		var d = host && host.data && host.data.bufferbloat;
		if (!sel || (d && d.live && d.live.running)) return;
		var nextId = String(sel.value || '').trim();
		if (!nextId || typeof zrpc.callModuleWrite !== 'function') return;
		Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'config_set', JSON.stringify({ preset_id: nextId }))).then(function(res) {
			if (res && (res.success === false || (res.data && res.data.ok === false))) {
				throw new Error(responseError(res, L('切换测速源失败', 'Failed to switch source')));
			}
			var body = unwrapRes(res);
			if (d) {
				if (body && body.config) d.config = body.config;
				else if (d.config) d.config.preset_id = nextId;
				if (body && Array.isArray(body.presets)) d.presets = body.presets;
				var box = byHostId(host, 'zora-ext-' + WIDGET_ID + '-body');
				if (box) box._bbPresetSig = presetSigOf(d);
			}
			toast(L('已切换测速源', 'Test source updated'), 'ok');
		}).catch(function(err) {
			if (d && d.config && d.config.preset_id) sel.value = d.config.preset_id;
			toast(L('切换测速源失败: ', 'Switch source failed: ') + ((err && err.message) || ''), 'danger');
		});
	},

	_syncOverviewConfig: function(d) {
		var host = this._lastHost;
		if (!host || !d || !d.config) return;
		if (!host.data) host.data = {};
		if (!host.data.bufferbloat) return;
		host.data.bufferbloat.config = d.config;
		if (Array.isArray(d.presets) && d.presets.length) host.data.bufferbloat.presets = d.presets;
		this.renderCard(host);
	},

	refresh: function(host, btn) {
		this._lastHost = host;
		var self = this, startTs = Date.now();
		if (typeof zrpc.callModuleRead !== 'function') return Promise.resolve(false);
		// Skip 30s background Lane C polls while a live test runs; the 600ms live poller owns d.live.
		if (!btn && host && host.data && host.data.bufferbloat && host.data.bufferbloat.live && host.data.bufferbloat.live.running) {
			return Promise.resolve(true);
		}
		if (host._bbPromise) return host._bbPromise;
		if (btn) { btn.disabled = true; btn.classList.add('is-spinning'); }
		if (!host.data) host.data = {};
		if (!host.data.bufferbloat) self.renderCard(host);
		host._bbPromise = Promise.all([
			safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}')),
			safeCall(zrpc.callModuleRead(MODULE_ID, 'config_get', '{}'))
		]).then(function(arr) {
			var lv = unwrapRes(arr[0]);
			var cfgRes = unwrapRes(arr[1]);
			var prev = host.data && host.data.bufferbloat;
			if (!lv && !cfgRes) {
				// Keep the last healthy card mounted on transient RPC timeouts under heavy WAN load.
				if (prev && prev.available && (prev.live || prev.config)) {
					return false;
				}
				host.data.bufferbloat = { available: false };
				self._stopLivePoll(host);
				self.renderCard(host);
				return false;
			}
			host.data.bufferbloat = {
				available: true,
				live: lv || (prev && prev.live) || {},
				config: (cfgRes && cfgRes.config) || (prev && prev.config) || {},
				presets: cfgRes ? asArray(cfgRes.presets) : asArray(prev && prev.presets)
			};
			var box = byHostId(host, 'zora-ext-' + WIDGET_ID + '-body');
			var mountedShell = box && box.querySelector ? box.querySelector('.zora-bb-shell') : null;
			var nextPresetSig = presetSigOf(host.data.bufferbloat);
			if (mountedShell && box._bbPresetSig === nextPresetSig) {
				self._patchLive(host);
			} else {
				self.renderCard(host);
			}
			if (host.data.bufferbloat.live && host.data.bufferbloat.live.running) self._startLivePoll(host);
			else self._stopLivePoll(host);
			return true;
		}, function() {
			return false;
		}).finally(function() {
			host._bbPromise = null;
			finishSpin(btn, startTs);
		});
		return host._bbPromise;
	},

	renderCard: function(host) {
		this._lastHost = host;
		ensureBbStyles();
		var self = this;
		var box = byHostId(host, 'zora-ext-' + WIDGET_ID + '-body');
		var pill = byHostId(host, 'zora-ext-' + WIDGET_ID + '-pill');
		if (!box) return;
		var d = host && host.data && host.data.bufferbloat;

		if (!d) {
			setStatusBadge(pill, 'is-muted', L('连接中…', 'Connecting…'), 'mono tabular');
			swapHtmlPreserveScroll(box, '<div class="zora-empty"><div class="spinning">' + esc(L('正在连接测速模块…', 'Connecting to Bufferbloat…')) + '</div></div>');
			return;
		}
		if (!d.available) {
			setStatusBadge(pill, 'is-muted', L('未启用', 'Offline'));
			if (typeof host.renderInactiveCard === 'function') {
				if (swapHtmlPreserveScroll(box, host.renderInactiveCard(WIDGET_ID, L('缓冲膨胀模块未运行', 'Bufferbloat Module Inactive'), L('请在「设置 → 模块」中启用 zora.bufferbloat', 'Enable zora.bufferbloat in Settings → Modules')))) {
					if (typeof host.bindHideButtons === 'function') host.bindHideButtons(box);
				}
			} else {
				swapHtmlPreserveScroll(box, '<div class="zora-empty">' + esc(L('缓冲膨胀模块暂不可用', 'Bufferbloat module unavailable')) + '</div>');
			}
			return;
		}

		var lv = d.live || {};
		var sources = allSourcesList(d.presets, d.config);
		var activePreset = String((d.config && d.config.preset_id) || lv.preset_id || lv.source_id || (sources[0] && sources[0].id) || '');
		var activeMode = resolveTestMode(d, lv);
		var sig = sourcesSig(sources);
		var pSig = activePreset + '::' + sig;

		// Preserve existing DOM shell & <select> when already mounted with same source list
		var existingShell = box.querySelector ? box.querySelector('[data-bb-shell="1"]') : null;
		if (existingShell && box._bbSourcesSig === sig) {
			var selKeep = box.querySelector('[data-bb-preset="1"]');
			if (selKeep && activePreset && selKeep.value !== activePreset && !lv.running) selKeep.value = activePreset;
			box._bbPresetSig = pSig;
			this._patchLive(host);
			if (lv.running) this._startLivePoll(host);
			else this._stopLivePoll(host);
			return;
		}

		var optHtml = sources.length
			? sources.map(function(s) {
				return '<option value="' + esc(s.id) + '"' + (s.id === activePreset ? ' selected' : '') + '>' + esc(s.name) + '</option>';
			}).join('')
			: ('<option value="' + esc(activePreset || 'apple_cn') + '">' + esc(lv.source_name || activePreset || 'Apple CN') + '</option>');

		var rec = (lv && !lv.running && lv.last_result) ? lv.last_result : null;
		var headHtml = buildHeadSummaryHtml(lv);
		var leftHtml = buildLiveLeftHtml(lv, rec, activeMode);
		var rightHtml = buildLiveRightHtml(lv, rec, host);
		var shellHtml =
			'<div class="zora-bb-shell" data-bb-shell="1">' +
				'<div class="zora-bb-main">' +
					'<div class="zora-bb-col-left">' +
						'<div class="zora-bb-top">' +
							'<div class="zora-bb-head" data-bb-live-head="1">' + headHtml + '</div>' +
							'<div class="zora-bb-controls">' +
								'<div class="seg-control zora-mini-seg" data-bb-mode-seg="1" role="group" aria-label="' + esc(L('测速模式', 'Test mode')) + '">' +
									'<button type="button" class="seg-btn' + (activeMode === 'standard' ? ' is-active' : '') + '" data-bb-mode="standard" aria-pressed="' + (activeMode === 'standard' ? 'true' : 'false') + '"' + (lv.running ? ' disabled' : '') + '>' + esc(L('标准', 'Std')) + '</button>' +
									'<button type="button" class="seg-btn' + (activeMode === 'rrul' ? ' is-active' : '') + '" data-bb-mode="rrul" aria-pressed="' + (activeMode === 'rrul' ? 'true' : 'false') + '"' + (lv.running ? ' disabled' : '') + '>RRUL</button>' +
								'</div>' +
								'<select class="micro-pill zora-sort-select zora-bb-preset-sel" data-bb-preset="1" aria-label="' + esc(L('选择测速源', 'Select test source')) + '" style="width:auto;min-width:0;max-width:200px;"' + (lv.running ? ' disabled' : '') + '>' + optHtml + '</select>' +
								'<button type="button" class="' + (lv.running ? 'btn-tactile is-sm is-danger-soft' : 'btn-tactile is-sm is-primary') + '" data-bb-run-btn="1" data-bb-action="' + (lv.running ? 'stop' : 'start') + '">' +
									'<span style="display:inline-flex;align-items:center;gap:5px;">' + (lv.running ? SVG_STOP : SVG_PLAY) + '<span>' + esc(lv.running ? L('停止', 'Stop') : L('开始测速', 'Start Test')) + '</span></span>' +
								'</button>' +
							'</div>' +
						'</div>' +
						'<div class="zora-bb-col-stack" data-bb-live-left="1">' + leftHtml + '</div>' +
					'</div>' +
					'<div class="zora-bb-col-right" data-bb-live-right="1">' + rightHtml + '</div>' +
				'</div>' +
			'</div>';
		box._bbSourcesSig = sig;
		box._bbPresetSig = pSig;
		swapHtmlPreserveScroll(box, shellHtml, { skipSame: false });

		if (box.querySelector) {
			var hSlot = box.querySelector('[data-bb-live-head="1"]');
			if (hSlot) hSlot._bbLastHtml = headHtml;
			var lSlot = box.querySelector('[data-bb-live-left="1"]');
			if (lSlot) lSlot._bbLastHtml = leftHtml;
			var rSlot = box.querySelector('[data-bb-live-right="1"]');
			if (rSlot) rSlot._bbLastHtml = rightHtml;
			var mounted = box.querySelector('.zora-bb-shell');
			if (mounted && mounted.style && lv.running && mounted.offsetHeight > 0) {
				mounted.style.minHeight = mounted.offsetHeight + 'px';
			}
		}

		updatePill(pill, lv);
		bindChartHover(box, host);

		if (!box._zoraBbBound) {
			box._zoraBbBound = true;
			box.addEventListener('click', function(ev) {
				var t = ev && ev.target;
				if (!t || !t.closest) return;
				var modeBtn = t.closest('[data-bb-mode]');
				if (modeBtn) {
					self._handleModeChange(host, modeBtn);
					return;
				}
				var runBtn = t.closest('[data-bb-run-btn="1"]');
				if (runBtn) {
					self._handleRunToggle(host, runBtn);
					return;
				}
				var cfgBtn = t.closest('[data-bb-open-settings="1"]');
				if (cfgBtn) {
					self._openSettings(host);
				}
			});
			box.addEventListener('change', function(ev) {
				var t = ev && ev.target;
				if (!t || !t.closest) return;
				var sel = t.closest('[data-bb-preset="1"]');
				if (sel) self._handlePresetChange(host, sel);
			});
		}

		if (lv.running) this._startLivePoll(host);
		else this._stopLivePoll(host);
	},

	/* === Settings Drawer (Pure CDN Config & History Only) === */

	closeConfig: function(ctrl, card) {
		if (ctrl && ctrl._activeModuleConfig === MODULE_ID) ctrl._activeModuleConfig = null;
		var el = card || gEl('zora-ext-mod-set-card');
		if (el) { el.hidden = true; el.innerHTML = ''; }
	},

	openConfig: function(ctrl, card) {
		ensureBbStyles();
		var self = this, el = card || gEl('zora-ext-mod-set-card');
		if (!el) return Promise.resolve();
		if (ctrl && typeof ctrl._closeAutoDirectConfig === 'function') ctrl._closeAutoDirectConfig({ keepDrawer: true });
		if (ctrl) {
			ctrl._activeModuleConfig = MODULE_ID;
			if (ctrl._bbCfgTab !== 'history') ctrl._bbCfgTab = 'sources';
			if (!Array.isArray(ctrl._bbCompareIds)) ctrl._bbCompareIds = [];
		}
		el.hidden = false;
		el.innerHTML = '<div class="zora-empty"><div class="spinning">' + esc(L('正在加载测速源与历史记录…', 'Loading sources & history…')) + '</div></div>';
		var reqSeq = ((ctrl && ctrl._bbCfgSeq) || 0) + 1;
		if (ctrl) ctrl._bbCfgSeq = reqSeq;
		if (typeof zrpc.callModuleRead !== 'function') {
			el.innerHTML = '<div class="zora-empty">' + esc(L('模块读取 RPC 不可用', 'module_read RPC unavailable')) + '</div>';
			return Promise.resolve();
		}
		return Promise.all([
			safeCall(zrpc.callModuleRead(MODULE_ID, 'config_get', '{}')),
			safeCall(zrpc.callModuleRead(MODULE_ID, 'history', JSON.stringify({ limit: 90, include_samples: false })))
		]).then(function(arr) {
			if (ctrl && (ctrl._destroyed || (ctrl.section && ctrl.section !== 'modules') || ctrl._bbCfgSeq !== reqSeq || ctrl._activeModuleConfig !== MODULE_ID)) return;
			var cfgRes = unwrapRes(arr[0]) || {};
			var histRes = unwrapRes(arr[1]) || {};
			var data = {
				config: cfgRes.config || {},
				presets: asArray(cfgRes.presets),
				history: asArray(histRes.items),
				historyCount: Number(histRes.count != null ? histRes.count : asArray(histRes.items).length),
				maxItems: Number(histRes.max_items || 90)
			};
			if (ctrl) ctrl._bbConfigData = data;
			self.paintConfigCard(ctrl, el, data);
			try { el.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (e) {}
		});
	},

	paintConfigCard: function(ctrl, card, dataInput) {
		ensureBbStyles();
		var self = this, el = card || gEl('zora-ext-mod-set-card');
		if (!el || (ctrl && (ctrl._destroyed || (ctrl.section && ctrl.section !== 'modules')))) return;
		var d = dataInput || (ctrl && ctrl._bbConfigData) || { config: {}, presets: [], history: [], historyCount: 0, maxItems: 90 };
		var cfg = d.config || {};
		var activeTab = (ctrl && ctrl._bbCfgTab === 'history') ? 'history' : 'sources';
		var modeTagTxt = normalizeTestMode(cfg.test_mode) === 'rrul' ? 'RRUL' : L('标准', 'Standard');

		el.innerHTML =
			'<div class="card-head">' +
				'<div style="min-width:0;flex:1;">' +
					'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
						'<h2 class="card-title">' + esc(L('缓冲区膨胀测速', 'Bufferbloat')) + '</h2>' +
						'<span class="z-tag is-mono">' + esc(cfg.preset_id || 'apple_cn') + '</span>' +
						'<span class="z-tag is-mono">' + esc(modeTagTxt) + '</span>' +
						'<span class="z-tag is-mono tabular">' + esc(String(asArray(d.history).length) + ' ' + L('条历史', 'runs')) + '</span>' +
					'</div>' +
					'<p class="zora-card-desc">' + esc(L('配置测速源、压测参数与历史对比；实时测速请在首页卡片操作', 'Configure CDN sources, test parameters, and history comparison; run benchmarks from Overview')) + '</p>' +
				'</div>' +
				'<div class="zora-btn-row"><button type="button" class="btn-ghost is-sm" id="zora-ext-mod-set-close">' + esc(L('收起', 'Close')) + '</button></div>' +
			'</div>' +
			'<div style="margin-bottom:12px;">' +
				'<div class="seg-control" id="zora-bb-cfg-tabs" role="tablist">' +
					'<button type="button" class="seg-btn' + (activeTab === 'sources' ? ' is-active' : '') + '" role="tab" aria-selected="' + (activeTab === 'sources' ? 'true' : 'false') + '" data-bb-cfg-tab="sources">' + esc(L('测速源与参数', 'Sources & Params')) + '</button>' +
					'<button type="button" class="seg-btn' + (activeTab === 'history' ? ' is-active' : '') + '" role="tab" aria-selected="' + (activeTab === 'history' ? 'true' : 'false') + '" data-bb-cfg-tab="history">' + esc(L('历史记录与对比', 'History & Compare')) + '</button>' +
				'</div>' +
			'</div>' +
			'<div id="zora-bb-cfg-panel"></div>';

		var tabBar = el.querySelector ? el.querySelector('[id="zora-bb-cfg-tabs"]') : gEl('zora-bb-cfg-tabs');
		if (tabBar && tabBar.querySelectorAll) {
			tabBar.querySelectorAll('[data-bb-cfg-tab]').forEach(function(tb) {
				tb.addEventListener('click', function() {
					var nextTab = tb.getAttribute('data-bb-cfg-tab') === 'history' ? 'history' : 'sources';
					if (ctrl) ctrl._bbCfgTab = nextTab;
					self.paintConfigCard(ctrl, el, d);
				});
			});
		}

		var panel = el.querySelector ? el.querySelector('[id="zora-bb-cfg-panel"]') : gEl('zora-bb-cfg-panel');
		if (!panel) return;
		if (activeTab === 'history') this._paintHistoryTab(ctrl, el, panel, d);
		else this._paintSourcesTab(ctrl, el, panel, d);
	},

	_paintSourcesTab: function(ctrl, el, panel, d) {
		var self = this;
		var cfg = d.config || {};
		var presets = asArray(d.presets);
		var customList = asArray(cfg.custom_sources).map(function(c) {
			return {
				id: String((c && c.id) || ''),
				name: String((c && c.name) || ''),
				probe_url: String((c && c.probe_url) || ''),
				download_url: String((c && c.download_url) || ''),
				upload_url: String((c && c.upload_url) || '')
			};
		});
		var stState = (ctrl && ctrl._bbStState) || { query: '', nodes: null, warning: '', loading: false };
		if (ctrl) ctrl._bbStState = stState;

		var buildSpeedtestResultsHtml = function() {
			if (stState.loading) {
				return '<div class="zora-muted-note" style="font-size:var(--fs-xs);">' +
					esc(L('正在探测附近 Ookla Speedtest 双向节点…', 'Probing nearby Ookla Speedtest nodes…')) +
				'</div>';
			}
			var parts = [];
			if (stState.warning) {
				parts.push('<div class="z-banner is-compact is-warn"><span class="z-banner-dot" aria-hidden="true"></span><div class="z-banner-body">' + esc(stState.warning) + '</div></div>');
			}
			var list = asArray(stState.nodes);
			if (list.length) {
				var rows = [];
				list.forEach(function(node, idx) {
					var sponsorTxt = String((node && (node.sponsor || node.name || node.host)) || 'Speedtest');
					var locTxt = String((node && node.location) || '');
					var rttVal = Number(node && node.rtt_ms);
					var rttColor = (isFinite(rttVal) && rttVal <= 50) ? 'var(--ok)' : 'var(--warn)';
					rows.push(
						'<div class="zora-bb-st-row">' +
							'<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;flex:1 1 200px;">' +
								'<strong style="font-size:var(--fs-base);font-weight:600;color:var(--ink-primary);">' + esc(sponsorTxt) + '</strong>' +
								(locTxt ? ('<span class="z-tag">' + esc(locTxt) + '</span>') : '') +
								'<span class="z-tag">DL+UL</span>' +
								'<span class="mono tabular" style="font-size:var(--fs-xs);font-weight:600;color:' + rttColor + ';">' + esc(fmtNum(node && node.rtt_ms, 1) + ' ms') + '</span>' +
							'</div>' +
							'<button type="button" class="btn-ghost is-xs" data-bb-use-st="' + idx + '" style="flex-shrink:0;">' + esc(L('设为测速源', 'Use')) + '</button>' +
						'</div>'
					);
				});
				parts.push('<div class="zora-bb-st-list">' + rows.join('') + '</div>');
			} else if (stState.nodes !== null && !stState.warning) {
				parts.push('<div class="zora-muted-note" style="font-size:var(--fs-xs);">' + esc(L('未发现可达的 Speedtest 节点，请尝试更换城市或运营商关键词', 'No reachable Speedtest nodes found — try another city or ISP')) + '</div>');
			}
			return parts.join('');
		};

		var renderSourcesBody = function() {
			var allSrc = allSourcesList(presets, { custom_sources: customList });
			var curPreset = String(cfg.preset_id || (allSrc[0] && allSrc[0].id) || '');
			var activeMeta = allSrc.filter(function(s) { return s.id === curPreset; })[0] || null;
			var optHtml = allSrc.map(function(s) {
				return '<option value="' + esc(s.id) + '"' + (s.id === curPreset ? ' selected' : '') + '>' + esc(s.name + (s.builtin ? '' : (' [' + L('自定义', 'Custom') + ']'))) + '</option>';
			}).join('');

			var customRowsHtml = customList.length
				? customList.map(function(c, idx) {
					return '<div class="zora-compact-row" data-bb-custom-row="' + idx + '" style="align-items:flex-start;">' +
						'<div class="zora-compact-main" style="display:flex;flex-direction:column;gap:3px;min-width:0;">' +
							'<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
								'<strong style="font-size:var(--fs-base);font-weight:600;color:var(--ink-primary);">' + esc(c.name) + '</strong>' +
								'<span class="z-tag is-mono">' + esc(c.id) + '</span>' +
							'</div>' +
							'<div class="mono" style="font-size:var(--fs-xs);color:var(--ink-muted);word-break:break-all;">' +
								esc([c.download_url ? ('DL ' + c.download_url) : '', c.upload_url ? ('UL ' + c.upload_url) : '', 'Probe ' + c.probe_url].filter(Boolean).join(' · ')) +
							'</div>' +
						'</div>' +
						'<button type="button" class="btn-ghost is-xs is-danger-txt" data-bb-del-src="' + idx + '" style="flex-shrink:0;">' + esc(L('移除', 'Remove')) + '</button>' +
					'</div>';
				}).join('')
				: '<div class="zora-muted-note" style="font-size:var(--fs-xs);">' + esc(L('尚未添加自定义测速源', 'No custom CDN sources added')) + '</div>';

			var warnHtml = (activeMeta && activeMeta.proxy_warning)
				? ('<div class="z-banner is-compact is-warn"><span class="z-banner-dot" aria-hidden="true"></span><div class="z-banner-body">' + esc(activeMeta.proxy_warning) + '</div></div>')
				: '';

			var stVisible = !!(stState.loading || stState.nodes !== null || stState.warning);
			var curMode = normalizeTestMode(cfg.test_mode);
			panel.innerHTML =
				'<div class="zora-set-stack" style="gap:14px;">' +
					'<div style="display:flex;flex-direction:column;gap:10px;">' +
						'<div class="zora-form-grid-2">' +
							'<label class="zora-field"><span>' + esc(L('默认测速源', 'Default Test Source')) + '</span><select class="zora-select" id="zora-bb-cfg-preset">' + optHtml + '</select></label>' +
							'<label class="zora-field"><span>' + esc(L('默认测速模式', 'Default Test Mode')) + '</span><select class="zora-select" id="zora-bb-cfg-mode">' +
								'<option value="standard"' + (curMode === 'standard' ? ' selected' : '') + '>' + esc(L('标准 · Waveform (5s+15s+15s)', 'Standard · Waveform (5s+15s+15s)')) + '</option>' +
								'<option value="rrul"' + (curMode === 'rrul' ? ' selected' : '') + '>' + esc(L('深度 · RRUL 双向三轨 (39s)', 'Pro · RRUL Bidirectional 3-Track (39s)')) + '</option>' +
							'</select></label>' +
						'</div>' +
						(activeMeta && activeMeta.description ? ('<div class="zora-muted-note" style="font-size:var(--fs-xs);">' + esc(activeMeta.description) + '</div>') : '') +
						warnHtml +
						'<div class="zora-form-grid-2">' +
							'<label class="zora-field" style="grid-column:1 / -1;"><span>' + esc(L('下载 URL 覆盖（可选）', 'Download URL Override (optional)')) + '</span><input type="url" class="zora-input mono" id="zora-bb-cfg-dl-ov" value="' + esc(cfg.download_url_override || '') + '" placeholder="' + esc(L('留空使用测速源默认下载 URL', 'Leave blank to use source default')) + '"></label>' +
							'<label class="zora-field"><span>' + esc(L('上传 URL 覆盖（可选）', 'Upload URL Override (optional)')) + '</span><input type="url" class="zora-input mono" id="zora-bb-cfg-ul-ov" value="' + esc(cfg.upload_url_override || '') + '" placeholder="' + esc(L('留空使用测速源默认上传 URL', 'Leave blank to use source default')) + '"></label>' +
							'<label class="zora-field"><span>' + esc(L('探针 URL 覆盖（可选）', 'Probe URL Override (optional)')) + '</span><input type="url" class="zora-input mono" id="zora-bb-cfg-probe-ov" value="' + esc(cfg.probe_url_override || '') + '" placeholder="' + esc(L('留空使用测速源默认探针 URL', 'Leave blank to use source default')) + '"></label>' +
						'</div>' +
						'<div class="zora-field-hint">' + esc(L('提示：国内运营商公开无鉴权上传口普遍已关闭，若需满速打满百兆电信/联通/移动上行，可填入自建 VPS/NAS 的任意 HTTP 200/204 POST 端点（如 Nginx return 204）', 'Tip: Public unauthenticated CN ISP upload endpoints are mostly closed; to saturate 100M+ domestic upstream, point Upload URL to any HTTP 200/204 POST sink (e.g. Nginx return 204)')) + '</div>' +
					'</div>' +

					'<div class="zora-bb-section">' +
						'<div style="font-size:var(--fs-sm);font-weight:600;color:var(--ink-primary);">' + esc(L('Speedtest 附近节点发现', 'Discover Speedtest Nodes')) + '</div>' +
						'<div style="display:flex;gap:6px;align-items:center;min-width:0;">' +
							'<input type="text" class="zora-input" id="zora-bb-st-query" value="' + esc(stState.query || '') + '" style="flex:1 1 auto;min-width:0;" placeholder="' + esc(L('城市或运营商（留空自动就近）…', 'City or ISP (blank = nearest)…')) + '">' +
							'<button type="button" class="btn-ghost" id="zora-bb-st-discover" style="flex-shrink:0;"' + (stState.loading ? ' disabled' : '') + '>' + esc(stState.loading ? L('探测中…', 'Probing…') : L('发现节点', 'Discover')) + '</button>' +
						'</div>' +
						'<div class="zora-field-hint">' + esc(L('自动探测附近 Ookla Speedtest 双向节点（需 speedtest.net 直连才能匹配本地运营商）；部分校园/教育网或运营商节点（如 st_30852 等）可通过 /hello 与下载但会对无鉴权 /upload 限速至数 Mbps——验证出向 DSCP 队列请选用上行接近带宽上限的节点（或填写参考上行带宽）', 'Probes nearby Ookla Speedtest bidirectional nodes (direct speedtest.net routing matches your local ISP); some campus/education/ISP servers (e.g. st_30852) accept /hello and download but throttle unauthenticated /upload to a few Mbps — pick a server whose upload approaches your line rate (or set Reference Uplink Mbps) for valid egress DSCP verification')) + '</div>' +
						'<div id="zora-bb-st-results"' + (stVisible ? '' : ' hidden') + ' style="' + (stVisible ? 'display:flex;' : 'display:none;') + 'flex-direction:column;gap:6px;min-width:0;">' + (stVisible ? buildSpeedtestResultsHtml() : '') + '</div>' +
					'</div>' +

					'<div class="zora-bb-section">' +
						'<div style="font-size:var(--fs-sm);font-weight:600;color:var(--ink-primary);">' + esc(L('自定义 CDN 测速源', 'Custom CDN Sources')) + '</div>' +
						'<div class="zora-list-stack" id="zora-bb-custom-list">' + customRowsHtml + '</div>' +
						'<div class="zora-form-grid-2">' +
							'<label class="zora-field"><span>' + esc(L('名称', 'Name')) + '</span><input type="text" class="zora-input" id="zora-bb-new-name" placeholder="' + esc(L('自建测速节点', 'My Speed Node')) + '"></label>' +
							'<label class="zora-field"><span>' + esc(L('探针 URL（必填）', 'Probe URL (required)')) + '</span><input type="url" class="zora-input mono" id="zora-bb-new-probe" placeholder="https://example.com/generate_204"></label>' +
							'<label class="zora-field"><span>' + esc(L('下载 URL', 'Download URL')) + '</span><input type="url" class="zora-input mono" id="zora-bb-new-dl" placeholder="https://example.com/100mb.bin"></label>' +
							'<label class="zora-field"><span>' + esc(L('上传 URL（可选）', 'Upload URL (optional)')) + '</span><input type="url" class="zora-input mono" id="zora-bb-new-ul" placeholder="https://example.com/upload"></label>' +
						'</div>' +
						'<div class="zora-btn-row">' +
							'<button type="button" class="btn-ghost is-sm" id="zora-bb-add-src"><span style="display:inline-flex;align-items:center;gap:5px;">' + SVG_PLUS + '<span>' + esc(L('添加自定义源', 'Add Custom Source')) + '</span></span></button>' +
						'</div>' +
					'</div>' +

					'<div class="zora-bb-section">' +
						'<div class="zora-form-grid-2">' +
						'<label class="zora-field"><span>' + esc(L('DSCP EF 队列验证', 'DSCP EF Queue Probe')) + '</span><div style="padding-top:6px;"><button type="button" class="zora-switch" id="zora-bb-cfg-dscp" role="switch" aria-checked="' + (cfg.dscp_probe_enabled !== false ? 'true' : 'false') + '"></button></div></label>' +
						'<label class="zora-field"><span>' + esc(L('并发连接数 (1–8)', 'Concurrency (1–8)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-conc" min="1" max="8" value="' + esc(String(cfg.concurrency != null ? cfg.concurrency : 4)) + '"></label>' +
						'<label class="zora-field"><span>' + esc(L('TCP 预热丢弃 (ms, 0–4000)', 'Warm-up Discard (ms, 0–4000)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-warmup" min="0" max="4000" step="100" value="' + esc(String(cfg.warmup_ms != null ? cfg.warmup_ms : 2000)) + '" placeholder="2000"></label>' +
						'<label class="zora-field"><span>' + esc(L('下载流量上限 (MB)', 'Download Cap (MB)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-dlmax" min="16" max="4096" value="' + esc(String(cfg.dl_max_mb != null ? cfg.dl_max_mb : 1024)) + '"></label>' +
						'<label class="zora-field"><span>' + esc(L('上传流量上限 (MB)', 'Upload Cap (MB)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-ulmax" min="8" max="2048" value="' + esc(String(cfg.ul_max_mb != null ? cfg.ul_max_mb : 256)) + '"></label>' +
						'<label class="zora-field"><span>' + esc(L('参考下行带宽 (Mbps)', 'Reference Downlink (Mbps)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-refdl" min="1" max="100000" value="' + esc(cfg.reference_dl_mbps != null ? String(cfg.reference_dl_mbps) : '') + '" placeholder="1000"></label>' +
						'<label class="zora-field"><span>' + esc(L('参考上行带宽 (Mbps)', 'Reference Uplink (Mbps)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-reful" min="1" max="100000" value="' + esc(cfg.reference_ul_mbps != null ? String(cfg.reference_ul_mbps) : '') + '" placeholder="100"></label>' +
						'<label class="zora-field"><span>' + esc(L('定时自动测速', 'Scheduled Auto-Test')) + '</span><div style="padding-top:6px;"><button type="button" class="zora-switch" id="zora-bb-cfg-sched" role="switch" aria-checked="' + (cfg.schedule_enabled ? 'true' : 'false') + '"></button></div></label>' +
						'<label class="zora-field"><span>' + esc(L('定时执行小时 (0–23)', 'Schedule Hour (0–23)')) + '</span><input type="number" class="zora-input mono tabular" id="zora-bb-cfg-hour" min="0" max="23" value="' + esc(String(cfg.schedule_hour != null ? cfg.schedule_hour : 4)) + '"></label>' +
						'</div>' +
					'</div>' +

					'<div class="zora-btn-row">' +
						'<button type="button" class="btn-tactile is-primary" id="zora-bb-cfg-save">' + esc(L('保存设置', 'Save Settings')) + '</button>' +
					'</div>' +
				'</div>';

			var q = function(id) { return (panel.querySelector && panel.querySelector('[id="' + id + '"]')) || gEl(id); };
			var bindSwitch = function(id) {
				var sw = q(id);
				if (sw) sw.addEventListener('click', function() {
					sw.setAttribute('aria-checked', String(sw.getAttribute('aria-checked') !== 'true'));
				});
			};
			bindSwitch('zora-bb-cfg-dscp');
			bindSwitch('zora-bb-cfg-sched');

			var syncDraftFromDom = function() {
				var pSel = q('zora-bb-cfg-preset'); if (pSel && pSel.value) cfg.preset_id = pSel.value;
				var mSel = q('zora-bb-cfg-mode'); if (mSel && mSel.value) cfg.test_mode = normalizeTestMode(mSel.value);
				var dlOv = q('zora-bb-cfg-dl-ov'); if (dlOv) cfg.download_url_override = dlOv.value.trim() || null;
				var ulOv = q('zora-bb-cfg-ul-ov'); if (ulOv) cfg.upload_url_override = ulOv.value.trim() || null;
				var prOv = q('zora-bb-cfg-probe-ov'); if (prOv) cfg.probe_url_override = prOv.value.trim() || null;
				var dscpSw = q('zora-bb-cfg-dscp'); if (dscpSw) cfg.dscp_probe_enabled = dscpSw.getAttribute('aria-checked') === 'true';
				var schedSw = q('zora-bb-cfg-sched'); if (schedSw) cfg.schedule_enabled = schedSw.getAttribute('aria-checked') === 'true';
				var numVal = function(id, fallback) { var f = q(id); var n = f ? Number(f.value) : NaN; return isFinite(n) ? n : fallback; };
				cfg.concurrency = Math.max(1, Math.min(8, Math.round(numVal('zora-bb-cfg-conc', 4))));
				cfg.warmup_ms = Math.max(0, Math.min(4000, Math.round(numVal('zora-bb-cfg-warmup', 2000))));
				cfg.dl_max_mb = Math.max(16, Math.min(4096, Math.round(numVal('zora-bb-cfg-dlmax', 1024))));
				cfg.ul_max_mb = Math.max(8, Math.min(2048, Math.round(numVal('zora-bb-cfg-ulmax', 256))));
				cfg.schedule_hour = Math.max(0, Math.min(23, Math.round(numVal('zora-bb-cfg-hour', 4))));
				var refDlEl = q('zora-bb-cfg-refdl');
				cfg.reference_dl_mbps = (refDlEl && refDlEl.value.trim() !== '' && isFinite(Number(refDlEl.value)) && Number(refDlEl.value) > 0) ? Number(refDlEl.value) : null;
				var refUlEl = q('zora-bb-cfg-reful');
				cfg.reference_ul_mbps = (refUlEl && refUlEl.value.trim() !== '' && isFinite(Number(refUlEl.value)) && Number(refUlEl.value) > 0) ? Number(refUlEl.value) : null;
				var stQEl = q('zora-bb-st-query');
				if (stQEl) stState.query = String(stQEl.value || '').trim();
			};

			var refreshStResultsDom = function() {
				var resBox = q('zora-bb-st-results');
				var discBtn = q('zora-bb-st-discover');
				var show = !!(stState.loading || stState.nodes !== null || stState.warning);
				if (resBox) {
					resBox.hidden = !show;
					resBox.style.display = show ? 'flex' : 'none';
					resBox.innerHTML = show ? buildSpeedtestResultsHtml() : '';
				}
				if (discBtn) {
					discBtn.disabled = !!stState.loading;
					discBtn.textContent = stState.loading ? L('探测中…', 'Probing…') : L('发现节点', 'Discover');
				}
			};

			var triggerSpeedtestDiscover = function() {
				if (stState.loading) return;
				if (typeof zrpc.callModuleRead !== 'function') {
					toast(L('模块读取 RPC 不可用', 'module_read RPC unavailable'), 'warn');
					return;
				}
				var stQEl = q('zora-bb-st-query');
				stState.query = String((stQEl && stQEl.value) || '').trim();
				stState.loading = true;
				stState.warning = '';
				refreshStResultsDom();
				var payload = stState.query ? { query: stState.query, limit: 8 } : { limit: 8 };
				Promise.resolve(safeCall(zrpc.callModuleRead(MODULE_ID, 'speedtest_discover', JSON.stringify(payload)))).then(function(res) {
					var body = unwrapRes(res);
					if (!body) {
						stState.nodes = [];
						stState.warning = responseError(res, L('Speedtest 节点探测失败', 'Speedtest node discovery failed'));
					} else {
						stState.nodes = asArray(body.nodes);
						stState.warning = String(body.warning || '');
					}
				}).catch(function(err) {
					stState.nodes = [];
					stState.warning = (err && err.message) || L('Speedtest 节点探测失败', 'Speedtest node discovery failed');
				}).finally(function() {
					stState.loading = false;
					refreshStResultsDom();
				});
			};

			var stDiscBtn = q('zora-bb-st-discover');
			if (stDiscBtn) stDiscBtn.addEventListener('click', triggerSpeedtestDiscover);
			var stQueryEl = q('zora-bb-st-query');
			if (stQueryEl) stQueryEl.addEventListener('keydown', function(ev) {
				if (ev && ev.key === 'Enter') {
					ev.preventDefault();
					triggerSpeedtestDiscover();
				}
			});

			var stResBox = q('zora-bb-st-results');
			if (stResBox) stResBox.addEventListener('click', function(ev) {
				var t = ev && ev.target;
				var useBtn = (t && t.closest) ? t.closest('[data-bb-use-st]') : null;
				if (!useBtn) return;
				if (typeof zrpc.callModuleWrite !== 'function') {
					toast(L('模块写入 RPC 不可用', 'module_write RPC unavailable'), 'warn');
					return;
				}
				var idx = Number(useBtn.getAttribute('data-bb-use-st'));
				var list = asArray(stState.nodes);
				if (!isFinite(idx) || idx < 0 || idx >= list.length) return;
				var node = list[idx];
				if (!node || !node.probe_url) return;

				syncDraftFromDom();
				var safeNodeId = String(node.id || '').replace(/[^A-Za-z0-9_-]+/g, '').slice(0, 32) || String(idx + 1);
				var srcId = 'st_' + safeNodeId;
				var sponsorTxt = String(node.sponsor || node.name || node.host || 'Speedtest');
				var locTxt = String(node.location || '');
				var srcName = ('Speedtest · ' + sponsorTxt + (locTxt ? (' (' + locTxt + ')') : '')).slice(0, 64);
				var entry = {
					id: srcId,
					name: srcName,
					download_url: String(node.download_url || ''),
					upload_url: String(node.upload_url || ''),
					probe_url: String(node.probe_url || '')
				};
				var nextCustom = customList.slice();
				var existIdx = -1;
				for (var i = 0; i < nextCustom.length; i++) {
					if (nextCustom[i] && nextCustom[i].id === srcId) { existIdx = i; break; }
				}
				if (existIdx >= 0) {
					nextCustom[existIdx] = entry;
				} else {
					if (nextCustom.length >= 16) {
						var stOldIdx = -1;
						for (var j = 0; j < nextCustom.length; j++) {
							if (nextCustom[j] && String(nextCustom[j].id || '').indexOf('st_') === 0) { stOldIdx = j; break; }
						}
						if (stOldIdx >= 0) nextCustom.splice(stOldIdx, 1);
						else {
							toast(L('自定义测速源已达上限 (16)，请先移除一条', 'Custom source limit (16) reached — remove one first'), 'warn');
							return;
						}
					}
					nextCustom.push(entry);
				}

				useBtn.disabled = true;
				Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'config_set', JSON.stringify({
					custom_sources: nextCustom,
					preset_id: srcId
				}))).then(function(res) {
					if (res && (res.success === false || (res.data && res.data.ok === false))) {
						throw new Error(responseError(res, L('设置测速源失败', 'Failed to apply source')));
					}
					var body = unwrapRes(res);
					if (body && body.config) d.config = body.config;
					else {
						d.config = cfg;
						d.config.custom_sources = nextCustom;
						d.config.preset_id = srcId;
					}
					if (body && Array.isArray(body.presets)) d.presets = body.presets;
					if (ctrl) ctrl._bbConfigData = d;
					self._syncOverviewConfig(d);
					toast(L('已设为默认测速源: ', 'Selected test source: ') + entry.name, 'ok');
					self.paintConfigCard(ctrl, el, d);
				}).catch(function(err) {
					toast(L('设置测速源失败: ', 'Apply source failed: ') + ((err && err.message) || ''), 'danger');
					useBtn.disabled = false;
				});
			});

			var presetSel = q('zora-bb-cfg-preset');
			if (presetSel) presetSel.addEventListener('change', function() {
				syncDraftFromDom();
				renderSourcesBody();
			});

			if (panel.querySelectorAll) {
				panel.querySelectorAll('[data-bb-del-src]').forEach(function(btn) {
					btn.addEventListener('click', function() {
						syncDraftFromDom();
						var idx = Number(btn.getAttribute('data-bb-del-src'));
						if (!isFinite(idx) || idx < 0 || idx >= customList.length) return;
						var removed = customList.splice(idx, 1)[0];
						if (removed && cfg.preset_id === removed.id) {
							cfg.preset_id = (presets[0] && presets[0].id) || 'apple_cn';
						}
						cfg.custom_sources = customList.slice();
						renderSourcesBody();
					});
				});
			}

			var addBtn = q('zora-bb-add-src');
			if (addBtn) addBtn.addEventListener('click', function() {
				syncDraftFromDom();
				var nEl = q('zora-bb-new-name'), pEl = q('zora-bb-new-probe'), dEl = q('zora-bb-new-dl'), uEl = q('zora-bb-new-ul');
				var name = String((nEl && nEl.value) || '').trim();
				var probe = String((pEl && pEl.value) || '').trim();
				var dl = String((dEl && dEl.value) || '').trim();
				var ul = String((uEl && uEl.value) || '').trim();
				if (!name) { toast(L('请填写测速源名称', 'Source name is required'), 'warn'); return; }
				if (!probe) { toast(L('请填写探针 URL', 'Probe URL is required'), 'warn'); return; }
				if (!dl && !ul) { toast(L('请至少填写下载 URL 或上传 URL', 'Provide at least download_url or upload_url'), 'warn'); return; }
				var newId = makeCustomSourceId(name, customList);
				customList.push({ id: newId, name: name, probe_url: probe, download_url: dl, upload_url: ul });
				cfg.custom_sources = customList.slice();
				renderSourcesBody();
			});

			var saveBtn = q('zora-bb-cfg-save');
			if (saveBtn) saveBtn.addEventListener('click', function() {
				if (typeof zrpc.callModuleWrite !== 'function') {
					toast(L('模块写入 RPC 不可用', 'module_write RPC unavailable'), 'warn');
					return;
				}
				syncDraftFromDom();
				var payload = {
					preset_id: cfg.preset_id,
					test_mode: normalizeTestMode(cfg.test_mode),
					custom_sources: customList,
					download_url_override: cfg.download_url_override,
					upload_url_override: cfg.upload_url_override,
					probe_url_override: cfg.probe_url_override,
					dscp_probe_enabled: !!cfg.dscp_probe_enabled,
					concurrency: cfg.concurrency,
					warmup_ms: cfg.warmup_ms,
					dl_max_mb: cfg.dl_max_mb,
					ul_max_mb: cfg.ul_max_mb,
					reference_dl_mbps: cfg.reference_dl_mbps,
					reference_ul_mbps: cfg.reference_ul_mbps,
					schedule_enabled: !!cfg.schedule_enabled,
					schedule_hour: cfg.schedule_hour
				};
				saveBtn.disabled = true;
				Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'config_set', JSON.stringify(payload))).then(function(res) {
					if (res && (res.success === false || (res.data && res.data.ok === false))) {
						throw new Error(responseError(res, L('保存设置失败', 'Failed to save settings')));
					}
					var body = unwrapRes(res);
					if (body && body.config) d.config = body.config;
					else d.config = payload;
					if (body && Array.isArray(body.presets)) d.presets = body.presets;
					if (ctrl) ctrl._bbConfigData = d;
					self._syncOverviewConfig(d);
					toast(L('设置已保存', 'Settings saved'), 'ok');
					self.paintConfigCard(ctrl, el, d);
				}).catch(function(err) {
					toast(L('保存设置失败: ', 'Save failed: ') + ((err && err.message) || ''), 'danger');
				}).finally(function() {
					if (saveBtn) saveBtn.disabled = false;
				});
			});
		};

		renderSourcesBody();
	},

	_paintHistoryTab: function(ctrl, el, panel, d) {
		var self = this;
		var items = asArray(d.history).slice(0, 90);
		var cmpIds = (ctrl && Array.isArray(ctrl._bbCompareIds)) ? ctrl._bbCompareIds.filter(function(id) {
			return items.some(function(r) { return r && r.id === id; });
		}) : [];
		if (ctrl) ctrl._bbCompareIds = cmpIds;

		var cmpHtml = buildComparisonHtml(items, cmpIds);
		var rowsHtml = items.length
			? items.map(function(r) {
				var checked = cmpIds.indexOf(r.id) >= 0;
				var dlTxt = (r.download && r.download.status === 'ok')
					? ('DL ' + fmtSignedMs(r.download.delta_ms) + ' (' + fmtNum(r.download.mbps_avg, 1) + ' Mbps)')
					: ('DL ' + L('跳过', 'Skipped'));
				var ulTxt = (r.upload && r.upload.status === 'ok')
					? ('UL ' + fmtSignedMs(r.upload.delta_ms) + ' (' + fmtNum(r.upload.mbps_avg, 1) + ' Mbps)')
					: ('UL ' + L('跳过', 'Skipped'));
				var biTxt = (r.bidirectional && r.bidirectional.status === 'ok')
					? ('Bi ' + fmtSignedMs(r.bidirectional.delta_ms) + ' (↓' + fmtNum(r.bidirectional.dl_mbps_avg, 1) + ' ↑' + fmtNum(r.bidirectional.ul_mbps_avg, 1) + ' Mbps)')
					: '';
				var metaParts = [
					L('空闲 ', 'Idle ') + fmtNum(r.idle && r.idle.p50_ms, 1) + ' ms',
					dlTxt,
					ulTxt
				];
				if (biTxt) metaParts.push(biTxt);
				metaParts.push(Math.round(Number(r.rpm_loaded || 0)) + ' RPM');
				var metaTxt = metaParts.join(' · ');
				var rowModeBadge = normalizeTestMode(r.test_mode) === 'rrul'
					? '<span class="z-tag is-mono">RRUL</span>'
					: '<span class="z-tag is-mono">' + esc(L('标准', 'Std')) + '</span>';
				return '<div class="zora-bb-hist-card" data-bb-hist-id="' + esc(r.id) + '">' +
					'<div class="zora-bb-hist-row1">' +
						'<label class="zora-bb-hist-head">' +
							'<input type="checkbox" data-bb-cmp-chk="' + esc(r.id) + '"' + (checked ? ' checked' : '') + ' aria-label="' + esc(L('选择用于对比', 'Select for comparison')) + '" style="flex-shrink:0;">' +
							statusPillHtml('is-' + gradeTone(r.grade), r.grade || '—', 'is-xs') +
							rowModeBadge +
							'<span class="z-tag">' + esc(localizeSourceName(r.source_id, r.source_name)) + '</span>' +
							(r.triggered_by === 'schedule' ? ('<span class="z-tag">' + esc(L('定时', 'Scheduled')) + '</span>') : '') +
							'<span class="mono tabular" style="font-size:var(--fs-xs);color:var(--ink-muted);">' + esc(fmtTs(r.ts)) + '</span>' +
						'</label>' +
						'<button type="button" class="btn-ghost is-xs is-danger-txt" data-bb-hist-del="' + esc(r.id) + '" title="' + esc(L('删除记录', 'Delete run')) + '" style="flex-shrink:0;"><span style="display:inline-flex;align-items:center;gap:4px;">' + SVG_TRASH + '<span>' + esc(L('删除', 'Delete')) + '</span></span></button>' +
					'</div>' +
					'<div class="zora-bb-hist-row2">' +
						'<div class="zora-bb-hist-metrics mono tabular">' + esc(metaTxt) + '</div>' +
						(r.dscp && r.dscp.status ? ('<span class="z-tag is-mono" style="flex-shrink:0;">' + esc(dscpLabel(r.dscp.status)) + '</span>') : '') +
					'</div>' +
					'<div class="zora-bb-hist-row3">' +
						'<input type="text" class="zora-input" data-bb-note-input="' + esc(r.id) + '" value="' + esc(r.note || '') + '" placeholder="' + esc(L('备注（例如：QoSmate 90M / 关闭 SQM）', 'Note (e.g. QoSmate 90M / SQM off)…')) + '" style="flex:1 1 auto;min-width:0;font-size:var(--fs-xs);">' +
						'<button type="button" class="btn-ghost" data-bb-note-save="' + esc(r.id) + '" style="flex-shrink:0;">' + esc(L('保存备注', 'Save Note')) + '</button>' +
					'</div>' +
				'</div>';
			}).join('')
			: '<div class="zora-empty">' + esc(L('暂无测速历史记录，请先在首页运行一次缓冲区膨胀测速', 'No benchmark history yet — run a test from Overview first')) + '</div>';

		panel.innerHTML =
			'<div class="zora-set-stack" style="gap:12px;">' +
				'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
					'<span style="font-size:var(--fs-xs);color:var(--ink-secondary);">' + esc(L('勾选任意 2 条记录即可进行 QoS 调优前后对比', 'Check any 2 runs to compare Before / After QoS')) + '</span>' +
					'<div class="zora-btn-row">' +
						'<button type="button" class="btn-ghost is-sm" id="zora-bb-hist-refresh">' + esc(L('刷新', 'Refresh')) + '</button>' +
						(items.length ? '<button type="button" class="btn-ghost is-sm is-danger-txt" id="zora-bb-hist-clear">' + esc(L('清空全部', 'Clear All')) + '</button>' : '') +
					'</div>' +
				'</div>' +
				'<div id="zora-bb-compare-box">' + cmpHtml + '</div>' +
				'<div class="zora-bb-hist-list" id="zora-bb-hist-list">' + rowsHtml + '</div>' +
			'</div>';

		var q = function(id) { return (panel.querySelector && panel.querySelector('[id="' + id + '"]')) || gEl(id); };

		var clearCmpBtn = q('zora-bb-cmp-clear');
		if (clearCmpBtn) clearCmpBtn.addEventListener('click', function() {
			if (ctrl) ctrl._bbCompareIds = [];
			self._paintHistoryTab(ctrl, el, panel, d);
		});

		if (panel.querySelectorAll) {
			panel.querySelectorAll('[data-bb-cmp-chk]').forEach(function(chk) {
				chk.addEventListener('change', function() {
					var id = chk.getAttribute('data-bb-cmp-chk') || '';
					var next = (ctrl && Array.isArray(ctrl._bbCompareIds)) ? ctrl._bbCompareIds.slice() : [];
					if (chk.checked) {
						if (next.indexOf(id) === -1) next.push(id);
						if (next.length > 2) next.shift();
					} else {
						next = next.filter(function(x) { return x !== id; });
					}
					if (ctrl) ctrl._bbCompareIds = next;
					self._paintHistoryTab(ctrl, el, panel, d);
				});
			});

			panel.querySelectorAll('[data-bb-note-save]').forEach(function(btn) {
				btn.addEventListener('click', function() {
					if (typeof zrpc.callModuleWrite !== 'function') return;
					var id = btn.getAttribute('data-bb-note-save') || '';
					var inp = panel.querySelector('[data-bb-note-input="' + id + '"]');
					var note = inp ? String(inp.value || '').trim() : '';
					btn.disabled = true;
					Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'history_note', JSON.stringify({ id: id, note: note }))).then(function(res) {
						if (res && (res.success === false || (res.data && res.data.ok === false))) {
							throw new Error(responseError(res, L('保存备注失败', 'Failed to save note')));
						}
						items.forEach(function(r) { if (r && r.id === id) r.note = note; });
						toast(L('备注已保存', 'Note saved'), 'ok');
						if (ctrl && Array.isArray(ctrl._bbCompareIds) && ctrl._bbCompareIds.indexOf(id) >= 0) {
							self._paintHistoryTab(ctrl, el, panel, d);
						}
					}).catch(function(err) {
						toast(L('保存备注失败: ', 'Save note failed: ') + ((err && err.message) || ''), 'danger');
					}).finally(function() {
						btn.disabled = false;
					});
				});
			});

			panel.querySelectorAll('[data-bb-hist-del]').forEach(function(btn) {
				btn.addEventListener('click', function() {
					if (typeof zrpc.callModuleWrite !== 'function') return;
					var id = btn.getAttribute('data-bb-hist-del') || '';
					btn.disabled = true;
					Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'history_delete', JSON.stringify({ id: id }))).then(function(res) {
						if (res && (res.success === false || (res.data && res.data.ok === false))) {
							throw new Error(responseError(res, L('删除失败', 'Delete failed')));
						}
						d.history = asArray(d.history).filter(function(r) { return r && r.id !== id; });
						d.historyCount = d.history.length;
						if (ctrl && Array.isArray(ctrl._bbCompareIds)) {
							ctrl._bbCompareIds = ctrl._bbCompareIds.filter(function(x) { return x !== id; });
						}
						toast(L('已删除记录', 'Run deleted'), 'ok');
						self.paintConfigCard(ctrl, el, d);
					}).catch(function(err) {
						toast(L('删除失败: ', 'Delete failed: ') + ((err && err.message) || ''), 'danger');
						btn.disabled = false;
					});
				});
			});
		}

		var refBtn = q('zora-bb-hist-refresh');
		if (refBtn) refBtn.addEventListener('click', function() {
			if (typeof zrpc.callModuleRead !== 'function') return;
			refBtn.disabled = true;
			Promise.resolve(safeCall(zrpc.callModuleRead(MODULE_ID, 'history', JSON.stringify({ limit: 90, include_samples: false })))).then(function(res) {
				var body = unwrapRes(res);
				if (body) {
					d.history = asArray(body.items);
					d.historyCount = Number(body.count != null ? body.count : d.history.length);
					self.paintConfigCard(ctrl, el, d);
				}
			}).finally(function() {
				if (refBtn) refBtn.disabled = false;
			});
		});

		var clearBtn = q('zora-bb-hist-clear');
		if (clearBtn) clearBtn.addEventListener('click', function() {
			if (typeof zrpc.callModuleWrite !== 'function') return;
			zConfirm(L('确认清空所有缓冲区膨胀测速历史记录？', 'Clear all bufferbloat benchmark history?'), {
				title: L('清空历史记录', 'Clear History'),
				confirmText: L('清空', 'Clear'),
				danger: true
			}).then(function(ok) {
				if (!ok) return;
				clearBtn.disabled = true;
				return Promise.resolve(zrpc.callModuleWrite(MODULE_ID, 'history_clear', '{}')).then(function(res) {
					if (res && (res.success === false || (res.data && res.data.ok === false))) {
						throw new Error(responseError(res, L('清空失败', 'Clear failed')));
					}
					d.history = [];
					d.historyCount = 0;
					if (ctrl) ctrl._bbCompareIds = [];
					toast(L('已清空历史记录', 'History cleared'), 'ok');
					self.paintConfigCard(ctrl, el, d);
				}).catch(function(err) {
					toast(L('清空失败: ', 'Clear failed: ') + ((err && err.message) || ''), 'danger');
					clearBtn.disabled = false;
				});
			});
		});
	}
});
