'use strict';
'require baseclass';
'require zora.rpc as zrpc';
'require zora.i18n as zi18n';
'require zora.dom as dom';
'require zora.ui_controls as zui';

var esc = (dom && dom.esc) ? dom.esc : zrpc.esc;
var safeCall = zrpc.safeCall;
var toast = zrpc.toast;
var MODULE_ID = 'zora.game.radar';
var LIVE_POLL_MS = 3000;

function L(zh, en) { return zi18n.isEn() ? en : zh; }
function asArray(v) { return Array.isArray(v) ? v : []; }
function asObject(v) { return (v && typeof v === 'object' && !Array.isArray(v)) ? v : {}; }
function gEl(id) { return (typeof document !== 'undefined' && document) ? document.getElementById(id) : null; }

function unwrapRead(res) {
	if (!res || typeof res !== 'object') return null;
	if (res.success === false || res.ok === false) return null;
	if (res.data && typeof res.data === 'object' && !Array.isArray(res.data)) return res.data;
	return res;
}

function responseError(res, fallback) {
	var src = (res && typeof res === 'object' && res.data && typeof res.data === 'object' && res.data.ok === false) ? res.data : res;
	var e = (src && typeof src === 'object') ? (src.error || src.message || src.detail || src.status) : '';
	e = String(e == null ? '' : e).trim();
	return e || fallback;
}

function zConfirm(msg, opts) {
	if (zui && typeof zui.confirm === 'function') return zui.confirm(msg, opts || {});
	return Promise.resolve(typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(msg) : false);
}

function fmtBytes(n) {
	var v = Number(n);
	if (!isFinite(v) || v < 0) return '0 B';
	if (typeof zrpc.fmtBytes === 'function') return zrpc.fmtBytes(v);
	if (v < 1024) return Math.round(v) + ' B';
	if (v < 1048576) return (v / 1024).toFixed(1) + ' KB';
	if (v < 1073741824) return (v / 1048576).toFixed(2) + ' MB';
	return (v / 1073741824).toFixed(2) + ' GB';
}

function fmtMb(n) {
	var v = Number(n);
	if (!isFinite(v) || v <= 0) return '0.00 MB';
	if (v < 10240) return fmtBytes(v);
	return (v / 1048576).toFixed(2) + ' MB';
}

function fmtCount(n) {
	var v = Number(n);
	if (!isFinite(v) || v < 0) return '0';
	if (v >= 1000000) return (v / 1000000).toFixed(2) + 'M';
	if (v >= 10000) return (v / 1000).toFixed(1) + 'k';
	return String(Math.round(v));
}

function fmtNum(n, digits) {
	var v = Number(n);
	if (!isFinite(v)) return '0';
	return digits > 0 ? v.toFixed(digits) : String(Math.round(v));
}

function fmtDuration(sec) {
	var s = Math.max(0, Math.floor(Number(sec) || 0));
	var h = Math.floor(s / 3600);
	var m = Math.floor((s % 3600) / 60);
	var r = s % 60;
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + r + 's';
	return r + 's';
}

function fmtClock(ts) {
	var n = Number(ts);
	if (!isFinite(n) || n <= 0) return '—';
	if (typeof zrpc.fmtTime === 'function') return zrpc.fmtTime(n);
	if (dom && typeof dom.fmtClockHM === 'function') return dom.fmtClockHM(n);
	var d = new Date(n > 1e12 ? n : n * 1000);
	var pad = function(x) { return (x < 10 ? '0' : '') + x; };
	return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function fmtPortRange(minP, maxP) {
	var lo = Number(minP), hi = Number(maxP);
	if (!isFinite(lo) || lo <= 0) return '—';
	if (!isFinite(hi) || hi <= 0 || hi === lo) return ':' + Math.round(lo);
	return ':' + Math.round(lo) + '–' + Math.round(hi);
}

function nftStatusMeta(live, cfg) {
	var raw = String((live && live.nft_status) || '').trim().toLowerCase();
	var enabled = live && typeof live.enabled === 'boolean' ? live.enabled : (cfg && typeof cfg.enabled === 'boolean' ? cfg.enabled : true);
	var autoTag = live && typeof live.auto_tag_ef === 'boolean' ? live.auto_tag_ef : (cfg && typeof cfg.auto_tag_ef === 'boolean' ? cfg.auto_tag_ef : true);
	if (raw === 'active' || raw === 'ok' || raw === 'enabled' || raw === 'applied' || raw === 'ready') {
		return { cls: 'is-ok', text: L('EF 精准加标生效', 'EF Tagging Active'), raw: raw };
	}
	if (raw === 'disabled' || raw === 'off' || raw === 'inactive' || raw === 'paused' || (!enabled || !autoTag)) {
		return { cls: '', text: L('未启用', 'Disabled'), raw: raw || 'disabled' };
	}
	if (raw === 'unavailable' || raw === 'error' || raw === 'failed' || raw === 'missing' || raw === 'no_nft' || raw === 'no_wan') {
		return { cls: 'is-warn', text: L('不可用', 'Unavailable'), raw: raw };
	}
	if (raw) return { cls: 'is-warn', text: L('不可用', 'Unavailable') + ' (' + raw + ')', raw: raw };
	return { cls: '', text: L('未启用', 'Disabled'), raw: '' };
}

function parseTargetIps(raw) {
	var parts = String(raw == null ? '' : raw).split(/[,\s;]+/);
	var out = [], seen = Object.create(null);
	for (var i = 0; i < parts.length; i++) {
		var ip = parts[i].trim();
		if (!ip || seen[ip]) continue;
		seen[ip] = true;
		out.push(ip);
	}
	return out;
}

function renderLiveInnerHtml(live, cfg) {
	var lv = asObject(live);
	var cf = asObject(cfg);
	var st = nftStatusMeta(lv, cf);
	var wan = String(lv.wan_iface || cf.resolved_wan_iface || cf.wan_iface || 'auto');
	var efPkts = Number(lv.ef_packets || 0);
	var efBytes = Number(lv.ef_bytes || 0);
	var flows = asArray(lv.active_flows);

	var statusBar =
		'<div class="zora-compact-row" style="gap:8px;align-items:center;">' +
			'<div class="zora-compact-main" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;">' +
				'<span class="badge-pill ' + st.cls + '"' + (st.raw ? (' title="' + esc(st.raw) + '"') : '') + '>' + esc(st.text) + '</span>' +
				'<span class="micro-pill mono">WAN ' + esc(wan) + '</span>' +
				'<span class="micro-pill mono tabular" title="' + esc(L('累计 EF 命中包数与流量', 'Cumulative EF tagged packets & bytes')) + '">EF ' + esc(fmtCount(efPkts)) + ' pkts · ' + esc(fmtBytes(efBytes)) + '</span>' +
			'</div>' +
			'<span class="zora-muted-note mono" style="font-size:11px;white-space:nowrap;">' + esc(L('3s 实时轮询', '3s live poll')) + '</span>' +
		'</div>';

	var flowsHtml = '';
	if (!flows.length) {
		flowsHtml = '<div class="zora-empty" style="padding:14px 12px;">' + esc(L('等待游戏对局流…', 'Waiting for game match flows…')) + '</div>';
	} else {
		flowsHtml = '<div class="zora-list-stack">' + flows.map(function(f) {
			var srcIp = String(f.src_ip || '—');
			var dstIp = String(f.dst_ip || '—');
			var dport = f.dport != null ? String(f.dport) : '—';
			var tagText = String(f.label || '').trim() || String(f.dst_subnet || '').trim();
			var txPps = fmtNum(f.tx_pps, 1), rxPps = fmtNum(f.rx_pps, 1);
			var txAvg = fmtNum(f.tx_avg, 0), rxAvg = fmtNum(f.rx_avg, 0);
			var ratio = fmtNum(f.rx_tx_ratio, 2);
			var dur = fmtDuration(f.duration_s);
			var totalBytes = (Number(f.tx_bytes) || 0) + (Number(f.rx_bytes) || 0);
			return '<div class="zora-compact-row" style="align-items:flex-start;">' +
				'<div class="zora-compact-main" style="display:flex;flex-direction:column;gap:4px;min-width:0;flex:1;">' +
					'<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;">' +
						'<strong class="mono tabular" style="font-size:12.5px;overflow-wrap:anywhere;">' + esc(srcIp + ' → ' + dstIp + ':' + dport) + '</strong>' +
						(tagText ? ('<span class="badge-pill is-xs">' + esc(tagText) + '</span>') : '') +
						(f.ef_tagged ? '<span class="badge-pill is-xs is-ok mono">EF</span>' : '') +
						(f.is_sibling ? ('<span class="badge-pill is-xs is-accent">' + esc(L('备用通道', 'Sibling')) + '</span>') : '') +
						(f.fast_path ? ('<span class="badge-pill is-xs is-ok">' + esc(L('秒命中', 'Fast-Path')) + '</span>') : '') +
					'</div>' +
					'<div class="zora-muted-note mono tabular" style="font-size:11.5px;display:flex;gap:8px;flex-wrap:wrap;">' +
						'<span>' + esc('TX/RX ' + txPps + '/' + rxPps + ' pps') + '</span>' +
						'<span>' + esc('Avg ' + txAvg + '/' + rxAvg + ' B') + '</span>' +
						'<span>' + esc('RX/TX ' + ratio + '×') + '</span>' +
						'<span>' + esc(dur) + '</span>' +
						'<span>' + esc(fmtBytes(totalBytes)) + '</span>' +
					'</div>' +
				'</div>' +
			'</div>';
		}).join('') + '</div>';
	}

	return statusBar + flowsHtml;
}

function renderLearnedInnerHtml(items) {
	var list = asArray(items);
	if (!list.length) {
		return '<div class="zora-muted-note">' + esc(L('尚未学习到游戏服务器特征，完成对局后自动沉淀。', 'No learned game server signatures yet. Confirmed match endpoints are recorded automatically.')) + '</div>';
	}
	return list.map(function(it) {
		var id = String(it.id || '');
		var subnet = String(it.subnet || '—');
		var ports = fmtPortRange(it.port_min, it.port_max);
		var label = String(it.label || '');
		var excluded = !!it.excluded;
		var hits = Number(it.hits || 0);
		var txAvg = fmtNum(it.sample_tx_avg, 0);
		var rxAvg = fmtNum(it.sample_rx_avg, 0);
		return '<div class="zora-compact-row" style="flex-direction:column;align-items:stretch;gap:8px;' + (excluded ? 'opacity:0.72;' : '') + '">' +
			'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;min-width:0;">' +
				'<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;">' +
					'<strong class="mono tabular" style="font-size:12.5px;overflow-wrap:anywhere;">' + esc(subnet + ports) + '</strong>' +
					'<span class="micro-pill mono tabular">' + esc(L(hits + ' 次命中', hits + ' hits')) + '</span>' +
					'<span class="zora-muted-note mono tabular" style="font-size:11.5px;">' + esc('TX/RX ' + txAvg + '/' + rxAvg + ' B') + '</span>' +
					(excluded ? ('<span class="badge-pill is-xs is-warn">' + esc(L('已排除', 'Excluded')) + '</span>') : '') +
				'</div>' +
				'<div class="zora-btn-row">' +
					'<button type="button" class="btn-ghost is-sm" data-gr-exclude="' + esc(id) + '" data-gr-excluded="' + (excluded ? '1' : '0') + '">' + esc(excluded ? L('恢复', 'Restore') : L('排除', 'Exclude')) + '</button>' +
					'<button type="button" class="btn-ghost is-sm is-danger-txt" data-gr-del="' + esc(id) + '">' + esc(L('删除', 'Delete')) + '</button>' +
				'</div>' +
			'</div>' +
			'<div class="zora-inline-form">' +
				'<input type="text" class="zora-input" data-gr-label-input="' + esc(id) + '" value="' + esc(label) + '" placeholder="' + esc(L('备注游戏名称（如：王者荣耀）', 'Game label (e.g. Honor of Kings)')) + '" style="min-width:120px;flex:1 1 140px;">' +
				'<button type="button" class="micro-pill" data-gr-label-save="' + esc(id) + '" style="cursor:pointer;">' + esc(L('保存标签', 'Save Label')) + '</button>' +
			'</div>' +
		'</div>';
	}).join('');
}

function renderSessionsInnerHtml(items) {
	var list = asArray(items);
	if (!list.length) {
		return '<div class="zora-muted-note">' + esc(L('暂无最近对局记录。', 'No recent match sessions.')) + '</div>';
	}
	return list.map(function(s) {
		var when = fmtClock(s.started_at || s.ended_at);
		var dur = fmtDuration(s.duration_s);
		var srcIp = String(s.src_ip || '—');
		var dstIp = String(s.dst_ip || '—');
		var dport = s.dport != null ? String(s.dport) : '—';
		var label = String(s.label || '').trim() || String(s.dst_subnet || '').trim();
		var peakTx = fmtNum(s.peak_tx_pps, 0), peakRx = fmtNum(s.peak_rx_pps, 0);
		var totalBytes = (Number(s.tx_bytes) || 0) + (Number(s.rx_bytes) || 0);
		var siblings = Number(s.sibling_count || 0);
		return '<div class="zora-compact-row" style="align-items:flex-start;">' +
			'<div class="zora-compact-main" style="display:flex;flex-direction:column;gap:4px;min-width:0;flex:1;">' +
				'<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;">' +
					'<span class="mono tabular" style="font-size:12px;font-weight:600;">' + esc(when) + '</span>' +
					'<span class="micro-pill mono tabular">' + esc(dur) + '</span>' +
					(label ? ('<span class="badge-pill is-xs">' + esc(label) + '</span>') : '') +
					(s.ef_tagged ? '<span class="badge-pill is-xs is-ok mono">EF</span>' : '') +
					(siblings > 0 ? ('<span class="badge-pill is-xs is-accent mono">+' + esc(String(siblings)) + '</span>') : '') +
				'</div>' +
				'<div class="zora-muted-note mono tabular" style="font-size:11.5px;display:flex;gap:8px;flex-wrap:wrap;overflow-wrap:anywhere;">' +
					'<span style="overflow-wrap:anywhere;">' + esc(srcIp + ' → ' + dstIp + ':' + dport) + '</span>' +
					'<span>' + esc(L('峰值 ', 'Peak ') + peakTx + '/' + peakRx + ' pps') + '</span>' +
					'<span>' + esc(fmtMb(totalBytes)) + '</span>' +
				'</div>' +
			'</div>' +
		'</div>';
	}).join('');
}

function sessionsSignature(list) {
	var arr = asArray(list);
	if (!arr.length) return '0';
	var first = arr[0] || {};
	return arr.length + ':' + String(first.id || first.ended_at || first.started_at || '');
}

return baseclass.extend({
	id: MODULE_ID,
	widgetId: '',
	defaultScope: 'local',

	refresh: function() {
		return Promise.resolve(false);
	},

	_stopPoll: function(ctrl) {
		if (ctrl && ctrl._grPollTimer) {
			clearInterval(ctrl._grPollTimer);
			ctrl._grPollTimer = null;
		}
		if (this._pollTimer) {
			clearInterval(this._pollTimer);
			this._pollTimer = null;
		}
		if (ctrl) ctrl._grPollInFlight = false;
	},

	_isDrawerOpen: function(ctrl, el) {
		if (!el || el.hidden) return false;
		if (typeof el.isConnected === 'boolean' && !el.isConnected) return false;
		if (ctrl && (ctrl._destroyed || ctrl.section !== 'modules' || ctrl._activeModuleConfig !== MODULE_ID)) return false;
		return true;
	},

	_startPoll: function(ctrl, el) {
		var self = this;
		this._stopPoll(ctrl);
		if (!this._isDrawerOpen(ctrl, el) || typeof zrpc.callModuleRead !== 'function') return;
		var timer = setInterval(function() {
			if (!self._isDrawerOpen(ctrl, el)) {
				self._stopPoll(ctrl);
				return;
			}
			if (ctrl && ctrl._grPollInFlight) return;
			if (ctrl) ctrl._grPollInFlight = true;
			safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}')).then(function(res) {
				if (!self._isDrawerOpen(ctrl, el)) {
					self._stopPoll(ctrl);
					return;
				}
				var lv = unwrapRead(res);
				if (!lv) return;
				if (ctrl && ctrl._grData) ctrl._grData.live = lv;
				self._patchLiveView(ctrl, el, lv);
			}).finally(function() {
				if (ctrl) ctrl._grPollInFlight = false;
			});
		}, LIVE_POLL_MS);
		this._pollTimer = timer;
		if (ctrl) ctrl._grPollTimer = timer;
	},

	_patchLiveView: function(ctrl, el, lv) {
		var cfg = (ctrl && ctrl._grData && ctrl._grData.config) ? ctrl._grData.config : {};
		var panel = el.querySelector ? el.querySelector('#zora-gr-live-panel') : gEl('zora-gr-live-panel');
		if (panel) panel.innerHTML = renderLiveInnerHtml(lv, cfg);

		var headSt = el.querySelector ? el.querySelector('#zora-gr-head-status') : gEl('zora-gr-head-status');
		var st = nftStatusMeta(lv, cfg);
		if (headSt) {
			headSt.className = 'badge-pill' + (st.cls ? (' ' + st.cls) : '');
			headSt.textContent = st.text;
		}

		var headFlows = el.querySelector ? el.querySelector('#zora-gr-head-flows') : gEl('zora-gr-head-flows');
		var activeCnt = asArray(lv.active_flows).length;
		if (headFlows) {
			headFlows.className = 'badge-pill mono tabular' + (activeCnt > 0 ? ' is-ok' : '');
			headFlows.textContent = L(activeCnt + ' 条对局流', activeCnt + ' active');
		}

		if (Array.isArray(lv.recent_sessions)) {
			var nextSig = sessionsSignature(lv.recent_sessions);
			var prevSig = ctrl ? ctrl._grSessionsSig : '';
			if (nextSig !== prevSig) {
				if (ctrl) {
					ctrl._grSessionsSig = nextSig;
					if (ctrl._grData) ctrl._grData.sessions = lv.recent_sessions;
				}
				var sessList = el.querySelector ? el.querySelector('#zora-gr-sessions-list') : gEl('zora-gr-sessions-list');
				if (sessList) sessList.innerHTML = renderSessionsInnerHtml(lv.recent_sessions);
				var sessCnt = el.querySelector ? el.querySelector('#zora-gr-sessions-count') : gEl('zora-gr-sessions-count');
				if (sessCnt) sessCnt.textContent = String(lv.recent_sessions.length);
				var clrBtn = el.querySelector ? el.querySelector('#zora-gr-clear-sessions') : gEl('zora-gr-clear-sessions');
				if (clrBtn) clrBtn.disabled = lv.recent_sessions.length === 0;
			}
		}
	},

	closeConfig: function(ctrl, card) {
		this._stopPoll(ctrl);
		if (ctrl && ctrl._activeModuleConfig === MODULE_ID) ctrl._activeModuleConfig = null;
		var el = card || gEl('zora-ext-mod-set-card');
		if (el) { el.hidden = true; el.innerHTML = ''; }
	},

	openConfig: function(ctrl, card) {
		var self = this;
		var el = card || gEl('zora-ext-mod-set-card');
		if (!el) return Promise.resolve();
		this._stopPoll(ctrl);
		if (ctrl && typeof ctrl._closeAutoDirectConfig === 'function') ctrl._closeAutoDirectConfig({ keepDrawer: true });
		if (ctrl) ctrl._activeModuleConfig = MODULE_ID;
		el.hidden = false;
		el.innerHTML = '<div class="zora-empty"><div class="spinning">' + esc(L('正在加载游戏雷达数据…', 'Loading Game Radar…')) + '</div></div>';
		var reqSeq = ((ctrl && ctrl._grCfgSeq) || 0) + 1;
		if (ctrl) ctrl._grCfgSeq = reqSeq;
		if (typeof zrpc.callModuleRead !== 'function') {
			el.innerHTML = '<div class="zora-empty">' + esc(L('模块读取 RPC 不可用', 'module_read RPC unavailable')) + '</div>';
			return Promise.resolve();
		}
		return Promise.all([
			safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}')),
			safeCall(zrpc.callModuleRead(MODULE_ID, 'config_get', '{}')),
			safeCall(zrpc.callModuleRead(MODULE_ID, 'learned_list', '{}')),
			safeCall(zrpc.callModuleRead(MODULE_ID, 'sessions_list', '{}'))
		]).then(function(arr) {
			if (ctrl && (ctrl._destroyed || ctrl.section !== 'modules' || ctrl._grCfgSeq !== reqSeq || ctrl._activeModuleConfig !== MODULE_ID)) return;
			var liveData = unwrapRead(arr[0]) || {};
			var cfgResp = unwrapRead(arr[1]) || {};
			var cfgData = asObject(cfgResp.config || cfgResp);
			var learnedResp = unwrapRead(arr[2]) || {};
			var sessionsResp = unwrapRead(arr[3]) || {};
			var sessions = Array.isArray(sessionsResp.items) ? sessionsResp.items : asArray(liveData.recent_sessions);
			var bundle = {
				live: liveData,
				config: cfgData,
				learned: asArray(learnedResp.items),
				sessions: sessions
			};
			if (ctrl) {
				ctrl._grData = bundle;
				ctrl._grSessionsSig = sessionsSignature(sessions);
			}
			self.paintConfigCard(ctrl, el, bundle);
			try { el.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (e) {}
		});
	},

	paintConfigCard: function(ctrl, card, dataInput) {
		var self = this;
		var el = card || gEl('zora-ext-mod-set-card');
		if (!el || (ctrl && (ctrl._destroyed || ctrl.section !== 'modules'))) return;
		var d = asObject(dataInput);
		var live = asObject(d.live);
		var cfg = asObject(d.config);
		var learned = asArray(d.learned);
		var sessions = asArray(d.sessions);
		var st = nftStatusMeta(live, cfg);
		var activeCnt = asArray(live.active_flows).length;

		var enabled = typeof cfg.enabled === 'boolean' ? cfg.enabled : (typeof live.enabled === 'boolean' ? live.enabled : true);
		var autoTagEf = typeof cfg.auto_tag_ef === 'boolean' ? cfg.auto_tag_ef : (typeof live.auto_tag_ef === 'boolean' ? live.auto_tag_ef : true);
		var targetIps = asArray(cfg.target_ips).join(', ');
		var wanIface = String(cfg.wan_iface != null ? cfg.wan_iface : 'auto');
		var resolvedWan = String(cfg.resolved_wan_iface || live.wan_iface || '').trim();
		var wanPlaceholder = resolvedWan ? ('auto (' + resolvedWan + ')') : 'auto';

		el.innerHTML =
			'<div class="card-head">' +
				'<div style="min-width:0;flex:1;">' +
					'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
						'<h2 class="card-title">' + esc(L('游戏雷达', 'Game Radar')) + '</h2>' +
						'<span class="badge-pill' + (st.cls ? (' ' + st.cls) : '') + '" id="zora-gr-head-status">' + esc(st.text) + '</span>' +
						'<span class="badge-pill mono tabular' + (activeCnt > 0 ? ' is-ok' : '') + '" id="zora-gr-head-flows">' + esc(L(activeCnt + ' 条对局流', activeCnt + ' active')) + '</span>' +
					'</div>' +
					'<p class="zora-card-desc">' + esc(L('被动识别局域网游戏对局 UDP 流，单流精准加标 EF 直通 qosmate 1:11。', 'Detects LAN game match UDP flows and applies single-flow DSCP EF tagging into qosmate 1:11.')) + '</p>' +
				'</div>' +
				'<div class="zora-btn-row">' +
					'<button type="button" class="btn-ghost is-sm" id="zora-gr-refresh">' + esc(L('刷新', 'Refresh')) + '</button>' +
					'<button type="button" class="btn-ghost is-sm" id="zora-ext-mod-set-close">' + esc(L('收起', 'Close')) + '</button>' +
				'</div>' +
			'</div>' +
			'<div class="zora-set-stack" style="gap:16px;">' +
				'<section class="zora-set-stack" style="gap:8px;" aria-label="' + esc(L('实时对局监测', 'Live Match Radar')) + '">' +
					'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
						'<span class="zora-field-label" style="margin:0;">' + esc(L('实时对局监测', 'Live Match Radar')) + '</span>' +
					'</div>' +
					'<div class="zora-set-stack" id="zora-gr-live-panel" style="gap:8px;">' + renderLiveInnerHtml(live, cfg) + '</div>' +
				'</section>' +

				'<section class="zora-set-stack" style="gap:10px;" aria-label="' + esc(L('规则与范围', 'Rules & Scope')) + '">' +
					'<span class="zora-field-label" style="margin:0;">' + esc(L('规则与范围', 'Rules & Scope')) + '</span>' +
					'<div class="switch-row">' +
						'<div class="switch-info" style="min-width:0;flex:1;">' +
							'<span class="switch-title">' + esc(L('启用监测', 'Enable Radar')) + '</span>' +
							'<span class="switch-desc">' + esc(L('自动跟踪局域网游戏对局特征与历史记录', 'Automatically detect LAN game match flows and record history')) + '</span>' +
						'</div>' +
						'<button type="button" class="zora-switch" id="zora-gr-enabled" role="switch" aria-checked="' + String(enabled) + '"></button>' +
					'</div>' +
					'<div class="switch-row">' +
						'<div class="switch-info" style="min-width:0;flex:1;">' +
							'<span class="switch-title">' + esc(L('精准单流 EF 加标（inet zora_game_radar → qosmate 1:11）', 'Single-Flow EF Tagging (inet zora_game_radar → qosmate 1:11)')) + '</span>' +
							'<span class="switch-desc">' + esc(L('仅对命中的游戏对局五元组写入 DSCP EF，避免整机抢占队列', 'Tags only confirmed game tuples with DSCP EF without boosting bulk traffic')) + '</span>' +
						'</div>' +
						'<button type="button" class="zora-switch" id="zora-gr-autotag" role="switch" aria-checked="' + String(autoTagEf) + '"></button>' +
					'</div>' +
					'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;">' +
						'<label class="zora-field">' +
							'<span>' + esc(L('监听终端 IP（留空监测全部局域网设备，逗号分隔）', 'Monitored Client IPs (blank = all LAN devices, comma-separated)')) + '</span>' +
							'<input type="text" class="zora-input mono" id="zora-gr-targets" value="' + esc(targetIps) + '" placeholder="192.168.1.10, 192.168.1.25">' +
						'</label>' +
						'<label class="zora-field">' +
							'<span>' + esc(L('WAN 出口接口（默认 auto 自动探测）', 'WAN Egress Interface (default: auto)')) + '</span>' +
							'<input type="text" class="zora-input mono" id="zora-gr-wan" value="' + esc(wanIface) + '" placeholder="' + esc(wanPlaceholder) + '">' +
						'</label>' +
					'</div>' +
					'<div class="zora-btn-row">' +
						'<button type="button" class="btn-tactile is-primary" id="zora-gr-save">' + esc(L('保存设置', 'Save Settings')) + '</button>' +
					'</div>' +
				'</section>' +

				'<section class="zora-set-stack" style="gap:8px;" aria-label="' + esc(L('已学习对局特征', 'Learned Game Servers')) + '">' +
					'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
						'<span class="zora-field-label" style="margin:0;">' + esc(L('已学习对局特征', 'Learned Game Servers')) + '</span>' +
						'<span class="badge-pill is-xs mono tabular" id="zora-gr-learned-count">' + esc(String(learned.length)) + '</span>' +
					'</div>' +
					'<div class="zora-list-stack" id="zora-gr-learned-list">' + renderLearnedInnerHtml(learned) + '</div>' +
				'</section>' +

				'<section class="zora-set-stack" style="gap:8px;" aria-label="' + esc(L('最近对局记录', 'Recent Match History')) + '">' +
					'<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
						'<div style="display:flex;align-items:center;gap:8px;">' +
							'<span class="zora-field-label" style="margin:0;">' + esc(L('最近对局记录', 'Recent Match History')) + '</span>' +
							'<span class="badge-pill is-xs mono tabular" id="zora-gr-sessions-count">' + esc(String(sessions.length)) + '</span>' +
						'</div>' +
						'<button type="button" class="btn-ghost is-sm is-danger-txt" id="zora-gr-clear-sessions"' + (sessions.length ? '' : ' disabled') + '>' + esc(L('清空记录', 'Clear History')) + '</button>' +
					'</div>' +
					'<div class="zora-list-stack" id="zora-gr-sessions-list">' + renderSessionsInnerHtml(sessions) + '</div>' +
				'</section>' +
			'</div>';

		var bindSwitch = function(id) {
			var sw = gEl(id);
			if (!sw) return null;
			sw.addEventListener('click', function() {
				sw.setAttribute('aria-checked', String(sw.getAttribute('aria-checked') !== 'true'));
			});
			return sw;
		};
		var enSw = bindSwitch('zora-gr-enabled');
		var efSw = bindSwitch('zora-gr-autotag');

		var closeBtn = gEl('zora-ext-mod-set-close');
		if (closeBtn) {
			closeBtn.addEventListener('click', function() {
				self._stopPoll(ctrl);
				if (!ctrl || typeof ctrl._closeApConfig !== 'function') self.closeConfig(ctrl, el);
			});
		}

		var refBtn = gEl('zora-gr-refresh');
		if (refBtn) {
			refBtn.addEventListener('click', function() { self.openConfig(ctrl, el); });
		}

		var callWrite = function(action, payload) {
			if (typeof zrpc.callModuleWrite !== 'function') {
				return Promise.reject(new Error(L('模块写入 RPC 不可用', 'module_write RPC unavailable')));
			}
			return Promise.resolve(zrpc.callModuleWrite(MODULE_ID, action, JSON.stringify(payload || {}))).then(function(res) {
				if (!res || res.success === false || res.ok === false || (res.data && res.data.ok === false)) {
					throw new Error(responseError(res, L('操作失败', 'Operation failed')));
				}
				return res;
			});
		};

		var reloadLearned = function() {
			return safeCall(zrpc.callModuleRead(MODULE_ID, 'learned_list', '{}')).then(function(res) {
				if (!self._isDrawerOpen(ctrl, el)) return;
				var parsed = unwrapRead(res) || {};
				var items = asArray(parsed.items);
				if (ctrl && ctrl._grData) ctrl._grData.learned = items;
				var box = gEl('zora-gr-learned-list');
				if (box) box.innerHTML = renderLearnedInnerHtml(items);
				var cnt = gEl('zora-gr-learned-count');
				if (cnt) cnt.textContent = String(items.length);
			});
		};

		var reloadLive = function() {
			return safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}')).then(function(res) {
				if (!self._isDrawerOpen(ctrl, el)) return;
				var lv = unwrapRead(res);
				if (!lv) return;
				if (ctrl && ctrl._grData) ctrl._grData.live = lv;
				self._patchLiveView(ctrl, el, lv);
			});
		};

		var saveBtn = gEl('zora-gr-save');
		if (saveBtn) {
			saveBtn.addEventListener('click', function() {
				var targetsEl = gEl('zora-gr-targets');
				var wanEl = gEl('zora-gr-wan');
				var payload = {
					enabled: enSw ? (enSw.getAttribute('aria-checked') === 'true') : true,
					auto_tag_ef: efSw ? (efSw.getAttribute('aria-checked') === 'true') : true,
					wan_iface: (wanEl ? String(wanEl.value || '').trim() : '') || 'auto',
					target_ips: parseTargetIps(targetsEl ? targetsEl.value : '')
				};
				saveBtn.disabled = true;
				callWrite('config_set', payload).then(function() {
					toast(L('游戏雷达配置已保存', 'Game Radar settings saved'), 'ok');
					return Promise.all([
						safeCall(zrpc.callModuleRead(MODULE_ID, 'config_get', '{}')),
						safeCall(zrpc.callModuleRead(MODULE_ID, 'live', '{}'))
					]).then(function(pair) {
						if (!self._isDrawerOpen(ctrl, el)) return;
						var cResp = unwrapRead(pair[0]) || {};
						var nextCfg = asObject(cResp.config || cResp);
						var nextLive = unwrapRead(pair[1]) || {};
						if (ctrl && ctrl._grData) {
							ctrl._grData.config = nextCfg;
							ctrl._grData.live = nextLive;
						}
						if (wanEl && nextCfg.resolved_wan_iface) wanEl.placeholder = 'auto (' + nextCfg.resolved_wan_iface + ')';
						self._patchLiveView(ctrl, el, nextLive);
					});
				}).catch(function(err) {
					toast(L('保存失败: ', 'Save failed: ') + ((err && err.message) || ''), 'danger');
				}).finally(function() {
					if (saveBtn) saveBtn.disabled = false;
				});
			});
		}

		var learnedBox = gEl('zora-gr-learned-list');
		if (learnedBox) {
			var saveLabelFor = function(targetId, triggerBtn) {
				if (!targetId) return;
				var inp = null;
				var inputs = learnedBox.querySelectorAll('[data-gr-label-input]');
				for (var i = 0; i < inputs.length; i++) {
					if (inputs[i].getAttribute('data-gr-label-input') === targetId) { inp = inputs[i]; break; }
				}
				var labelVal = inp ? String(inp.value || '').trim() : '';
				if (triggerBtn) triggerBtn.disabled = true;
				callWrite('learned_label', { id: targetId, label: labelVal }).then(function() {
					toast(L('标签已更新', 'Label updated'), 'ok');
					return Promise.all([reloadLearned(), reloadLive()]);
				}).catch(function(err) {
					toast(L('更新标签失败: ', 'Failed to update label: ') + ((err && err.message) || ''), 'danger');
				}).finally(function() {
					if (triggerBtn) triggerBtn.disabled = false;
				});
			};

			learnedBox.addEventListener('click', function(ev) {
				var t = ev.target;
				if (!t || !t.closest) return;
				var lblBtn = t.closest('[data-gr-label-save]');
				if (lblBtn) {
					saveLabelFor(lblBtn.getAttribute('data-gr-label-save'), lblBtn);
					return;
				}
				var exBtn = t.closest('[data-gr-exclude]');
				if (exBtn) {
					var exId = exBtn.getAttribute('data-gr-exclude');
					var wasExcluded = exBtn.getAttribute('data-gr-excluded') === '1';
					exBtn.disabled = true;
					callWrite('learned_exclude', { id: exId, excluded: !wasExcluded }).then(function() {
						toast(wasExcluded ? L('已恢复该服务器特征', 'Server signature restored') : L('已排除该服务器特征', 'Server signature excluded'), 'ok');
						return Promise.all([reloadLearned(), reloadLive()]);
					}).catch(function(err) {
						toast(L('更新状态失败: ', 'Update failed: ') + ((err && err.message) || ''), 'danger');
					}).finally(function() {
						exBtn.disabled = false;
					});
					return;
				}
				var delBtn = t.closest('[data-gr-del]');
				if (delBtn) {
					var delId = delBtn.getAttribute('data-gr-del');
					zConfirm(
						L('确认删除该已学习对局特征？', 'Delete this learned server signature?'),
						{ title: L('删除特征', 'Delete Signature'), confirmText: L('删除', 'Delete'), danger: true }
					).then(function(ok) {
						if (!ok || !self._isDrawerOpen(ctrl, el)) return;
						delBtn.disabled = true;
						return callWrite('learned_delete', { id: delId }).then(function() {
							toast(L('已删除服务器特征', 'Signature deleted'), 'ok');
							return Promise.all([reloadLearned(), reloadLive()]);
						}).catch(function(err) {
							toast(L('删除失败: ', 'Delete failed: ') + ((err && err.message) || ''), 'danger');
						}).finally(function() {
							delBtn.disabled = false;
						});
					});
				}
			});

			learnedBox.addEventListener('keydown', function(ev) {
				if (!ev || ev.key !== 'Enter') return;
				var inp = ev.target && ev.target.closest ? ev.target.closest('[data-gr-label-input]') : null;
				if (!inp) return;
				ev.preventDefault();
				saveLabelFor(inp.getAttribute('data-gr-label-input'), null);
			});
		}

		var clrBtn = gEl('zora-gr-clear-sessions');
		if (clrBtn) {
			clrBtn.addEventListener('click', function() {
				zConfirm(
					L('确认清空全部最近对局记录？已学习的游戏服务器特征不会受影响。', 'Clear all recent match sessions? Learned game server signatures are preserved.'),
					{ title: L('清空对局记录', 'Clear Match History'), confirmText: L('清空', 'Clear'), danger: true }
				).then(function(ok) {
					if (!ok || !self._isDrawerOpen(ctrl, el)) return;
					clrBtn.disabled = true;
					return callWrite('sessions_clear', {}).then(function() {
						toast(L('对局记录已清空', 'Match history cleared'), 'ok');
						if (ctrl) {
							ctrl._grSessionsSig = '0';
							if (ctrl._grData) ctrl._grData.sessions = [];
						}
						var sBox = gEl('zora-gr-sessions-list');
						if (sBox) sBox.innerHTML = renderSessionsInnerHtml([]);
						var sCnt = gEl('zora-gr-sessions-count');
						if (sCnt) sCnt.textContent = '0';
					}).catch(function(err) {
						clrBtn.disabled = false;
						toast(L('清空失败: ', 'Clear failed: ') + ((err && err.message) || ''), 'danger');
					});
				});
			});
		}

		this._startPoll(ctrl, el);
	}
});
