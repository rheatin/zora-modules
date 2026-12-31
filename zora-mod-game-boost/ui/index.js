// CSP-safe external UI script for the sandboxed zora.game.boost module iframe.
// Talks only through the host postMessage bridge, uses textContent for every
// dynamic value, and never accesses host credentials.
(function () {
  'use strict';

  var MODULE_ID = 'zora.game.boost';
  var REQUEST_TIMEOUT_MS = 15000;
  var LIVE_POLL_MS = 3000;
  var pending = Object.create(null);
  var seq = 0;
  var pollTimer = null;
  var pollInFlight = false;

  // The host broker wraps module_read/module_write responses as
  // { success, id, action, data: <module_data> }. Unwrap that envelope while
  // remaining tolerant of direct module_data in standalone fixture tests.
  function payloadOf(r) {
    if (r && typeof r === 'object' && Object.prototype.hasOwnProperty.call(r, 'data') &&
        r.data && typeof r.data === 'object' && !Array.isArray(r.data) &&
        (r.success === true || r.id !== undefined || r.action !== undefined)) {
      return r.data;
    }
    return (r && typeof r === 'object') ? r : {};
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setText(id, text) {
    var node = byId(id);
    if (node) node.textContent = String(text);
  }

  function setHidden(id, hidden) {
    var node = byId(id);
    if (node) node.hidden = !!hidden;
  }

  function fmtBytes(v) {
    var n = Number(v);
    if (!isFinite(n) || n < 0) return '0 B';
    if (n < 1024) return Math.round(n) + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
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

  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return '—';
    var d = new Date(n > 1e12 ? n : n * 1000);
    var pad = function (x) { return (x < 10 ? '0' : '') + x; };
    return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function fmtNum(v, digits) {
    var n = Number(v);
    if (!isFinite(n)) return '0';
    return digits > 0 ? n.toFixed(digits) : String(Math.round(n));
  }

  function fmtPorts(minP, maxP) {
    var lo = Number(minP);
    var hi = Number(maxP);
    if (!isFinite(lo) || lo <= 0) return '—';
    if (!isFinite(hi) || hi <= 0 || hi === lo) return ':' + Math.round(lo);
    return ':' + Math.round(lo) + '–' + Math.round(hi);
  }

  function fmtGeoBadgeText(ccRaw, geoRaw) {
    var cc = String(ccRaw || '').trim().toUpperCase();
    var geo = String(geoRaw || '').trim();
    if (!cc && !geo) return '';
    if (cc && geo) return '[' + cc + '] ' + geo;
    return geo || ('[' + cc + ']');
  }

  function makeTextWithGeoCell(primaryText, primaryCls, ccRaw, geoRaw, appRaw, hasManualLabel) {
    var geoTxt = fmtGeoBadgeText(ccRaw, geoRaw);
    var appTxt = String(appRaw || '').trim();
    if (!geoTxt && !appTxt) {
      return el('td', primaryCls || null, primaryText);
    }
    var td = el('td');
    var wrap = el('div', 'gb-inline');
    wrap.appendChild(el('span', primaryCls || null, primaryText));
    if (appTxt) {
      wrap.appendChild(el('span', hasManualLabel ? 'gb-pill' : 'gb-pill is-accent', appTxt));
    }
    if (geoTxt) {
      wrap.appendChild(el('span', 'gb-pill', geoTxt));
    }
    td.appendChild(wrap);
    return td;
  }

  function makeLabelAppGeoCell(labelRaw, appRaw, fallbackText, ccRaw, geoRaw) {
    var lbl = String(labelRaw || '').trim();
    var app = String(appRaw || '').trim();
    var geoTxt = fmtGeoBadgeText(ccRaw, geoRaw);
    if (!lbl && !app && !geoTxt) {
      return el('td', null, fallbackText || '—');
    }
    var td = el('td');
    var wrap = el('div', 'gb-inline');
    if (lbl) {
      wrap.appendChild(el('span', 'gb-pill is-accent', lbl));
      if (app && app !== lbl) {
        wrap.appendChild(el('span', 'gb-pill', app));
      }
    } else if (app) {
      wrap.appendChild(el('span', 'gb-pill is-accent', app));
    } else {
      wrap.appendChild(el('span', null, fallbackText || '—'));
    }
    if (geoTxt) {
      wrap.appendChild(el('span', 'gb-pill', geoTxt));
    }
    td.appendChild(wrap);
    return td;
  }

  function parseIps(raw) {
    var parts = String(raw || '').split(/[,\s;]+/);
    var out = [];
    var seen = Object.create(null);
    for (var i = 0; i < parts.length; i++) {
      var ip = parts[i].trim();
      if (!ip || seen[ip]) continue;
      seen[ip] = true;
      out.push(ip);
    }
    return out;
  }

  function request(action, params) {
    return new Promise(function (resolve, reject) {
      var requestId = ++seq;
      var timer = setTimeout(function () {
        var slot = pending[requestId];
        if (!slot) return;
        delete pending[requestId];
        slot.reject(new Error('module request timed out: ' + action));
      }, REQUEST_TIMEOUT_MS);
      pending[requestId] = { resolve: resolve, reject: reject, timer: timer };
      var target = (window.parent && window.parent !== window) ? window.parent : window;
      try {
        target.postMessage({
          type: 'zora-module-request',
          requestId: requestId,
          moduleId: MODULE_ID,
          action: action,
          params: params || {}
        }, '*');
      } catch (err) {
        var slot = pending[requestId];
        if (slot) {
          clearTimeout(slot.timer);
          delete pending[requestId];
        }
        reject(err);
      }
    });
  }

  window.addEventListener('message', function (ev) {
    if (window.parent && window.parent !== window && !(ev.source === window.parent)) {
      return;
    }
    var msg = ev.data;
    if (!msg || typeof msg !== 'object') {
      return;
    }
    if (msg.type === 'zora-theme' && (msg.mode === 'dark' || msg.mode === 'light')) {
      document.documentElement.setAttribute('data-theme', msg.mode);
      return;
    }
    if (msg.type !== 'zora-module-response') {
      return;
    }
    var slot = pending[msg.requestId];
    if (!slot) return;
    clearTimeout(slot.timer);
    delete pending[msg.requestId];
    if (msg.ok) slot.resolve(msg.data);
    else slot.reject(new Error(msg.error || 'module request failed'));
  });

  var state = {
    live: {},
    config: {},
    learned: [],
    sessions: []
  };

  function showError(msg) {
    var box = byId('error');
    if (!box) return;
    if (!msg) {
      box.textContent = '';
      box.hidden = true;
      return;
    }
    box.textContent = String(msg);
    box.hidden = false;
  }

  function qosConsumerInfo(live) {
    var raw = (live && live.qos_consumer && typeof live.qos_consumer === 'object') ? live.qos_consumer : {};
    var kind = String(raw.kind || 'none').trim().toLowerCase() || 'none';
    var active = raw.active === true;
    var detail = String(raw.detail || '').trim() || 'No DSCP-aware QoS shaper detected';
    var display = active
      ? detail
      : (kind === 'cake_besteffort'
          ? 'CAKE besteffort (ignores DSCP EF) — tagging only, no queue priority'
          : 'No QoSmate / SQM CAKE (diffserv) detected — tagging only, no queue priority');
    return {
      kind: kind,
      active: active,
      detail: detail,
      display: display,
      cls: active ? 'is-ok' : 'is-warn'
    };
  }

  function nftStatusInfo(live) {
    var raw = String((live && live.nft_status) || '').trim().toLowerCase();
    if (raw === 'disabled' || raw === 'off' || raw === 'inactive' || raw === 'paused' || live.enabled === false || live.auto_tag_ef === false) {
      return { text: 'Disabled', cls: '' };
    }
    if (raw === 'active' || raw === 'ok' || raw === 'enabled' || raw === 'applied' || raw === 'ready') {
      var hasQos = !!(live && live.qos_consumer && typeof live.qos_consumer === 'object');
      if (hasQos && live.qos_consumer.active !== true) {
        return { text: 'Tagging EF · No QoS Shaper', cls: 'is-warn' };
      }
      return { text: 'EF Tagging Active', cls: 'is-ok' };
    }
    return { text: raw ? ('Unavailable (' + raw + ')') : 'Unavailable', cls: 'is-warn' };
  }

  function renderLiveSummary() {
    var host = byId('live-summary');
    clear(host);
    var lv = state.live || {};
    var cf = state.config || {};
    var info = nftStatusInfo(lv);
    var qc = qosConsumerInfo(lv);
    var pill = byId('nft-pill');
    if (pill) {
      pill.className = 'gb-pill' + (info.cls ? (' ' + info.cls) : '');
      pill.textContent = info.text;
    }
    var qosPill = byId('qos-pill');
    if (qosPill) {
      qosPill.className = 'gb-pill ' + qc.cls;
      qosPill.textContent = 'QoS: ' + qc.detail;
    }

    var cards = [
      { label: 'Boost State', value: lv.enabled === false ? 'Paused' : 'Monitoring' },
      { label: 'WAN Interface', value: String(lv.wan_iface || cf.resolved_wan_iface || cf.wan_iface || 'auto'), mono: true },
      { label: 'EF Tagged Packets', value: String(Number(lv.ef_packets || 0)), mono: true },
      { label: 'EF Tagged Traffic', value: fmtBytes(lv.ef_bytes || 0), mono: true }
    ];
    for (var i = 0; i < cards.length; i++) {
      var c = el('article', 'gb-card gb-kpi');
      c.appendChild(el('span', 'gb-kpi-label', cards[i].label));
      c.appendChild(el('strong', 'gb-kpi-val' + (cards[i].mono ? ' mono' : ''), cards[i].value));
      host.appendChild(c);
    }

    var mechBox = byId('qos-mechanism');
    if (mechBox) {
      clear(mechBox);
      var row1 = el('div', 'gb-kv-row');
      row1.appendChild(el('span', 'gb-kv-key', 'QoS Consumer'));
      row1.appendChild(el('span', 'gb-kv-val ' + qc.cls, qc.display));
      var row2 = el('div', 'gb-kv-row');
      row2.appendChild(el('span', 'gb-kv-key', 'Mechanism'));
      row2.appendChild(el('span', 'gb-kv-val is-muted', 'Direct UDP match flows tagged DSCP EF (90s expiry) · Proxied & bulk update traffic excluded'));
      mechBox.appendChild(row1);
      mechBox.appendChild(row2);
    }
  }

  function renderFlows() {
    var tbody = byId('flows');
    clear(tbody);
    var list = Array.isArray(state.live && state.live.active_flows) ? state.live.active_flows : [];
    setText('flows-count', list.length);
    setHidden('flows-empty', list.length > 0);
    setHidden('flows-wrap', list.length === 0);

    for (var i = 0; i < list.length; i++) {
      var f = list[i];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono', (f.src_ip || '—') + ' → ' + (f.dst_ip || '—') + ':' + (f.dport != null ? f.dport : '—')));
      tr.appendChild(makeLabelAppGeoCell(f.label, f.app_name, f.dst_subnet || '—', f.geo_cc, f.geo));
      tr.appendChild(el('td', 'mono', fmtNum(f.tx_pps, 1) + ' / ' + fmtNum(f.rx_pps, 1)));
      tr.appendChild(el('td', 'mono', fmtNum(f.tx_avg, 0) + ' / ' + fmtNum(f.rx_avg, 0) + ' B'));
      tr.appendChild(el('td', 'mono', fmtNum(f.rx_tx_ratio, 2) + '×'));
      tr.appendChild(el('td', 'mono', fmtDuration(f.duration_s)));

      var flagCell = el('td', 'gb-flags');
      if (f.ef_tagged) flagCell.appendChild(el('span', 'gb-pill is-ok', 'EF'));
      if (f.is_sibling) flagCell.appendChild(el('span', 'gb-pill is-accent', 'Sibling'));
      if (f.fast_path) flagCell.appendChild(el('span', 'gb-pill is-ok', 'Fast-Path'));
      if (!f.ef_tagged && !f.is_sibling && !f.fast_path) flagCell.appendChild(el('span', 'gb-muted', '—'));
      tr.appendChild(flagCell);
      tbody.appendChild(tr);
    }
  }

  function renderConfig() {
    var cf = state.config || {};
    var enEl = byId('cfg-enabled');
    var efEl = byId('cfg-autotag');
    var tgtEl = byId('cfg-targets');
    var wanEl = byId('cfg-wan');
    if (enEl) enEl.checked = cf.enabled !== false;
    if (efEl) efEl.checked = cf.auto_tag_ef !== false;
    if (tgtEl) tgtEl.value = Array.isArray(cf.target_ips) ? cf.target_ips.join(', ') : '';
    if (wanEl) {
      wanEl.value = cf.wan_iface != null ? String(cf.wan_iface) : 'auto';
      wanEl.placeholder = cf.resolved_wan_iface ? ('auto (' + cf.resolved_wan_iface + ')') : 'auto';
    }
  }

  function renderLearned() {
    var tbody = byId('learned');
    clear(tbody);
    var list = Array.isArray(state.learned) ? state.learned : [];
    setText('learned-count', list.length);
    setHidden('learned-empty', list.length > 0);
    setHidden('learned-wrap', list.length === 0);

    for (var i = 0; i < list.length; i++) {
      (function (item) {
        var tr = el('tr', item.excluded ? 'is-muted' : null);
        var hasManualLbl = !!String(item.label || '').trim();
        var itemApp = String(item.app_name || '').trim();
        tr.appendChild(makeTextWithGeoCell(
          (item.subnet || '—') + fmtPorts(item.port_min, item.port_max),
          'mono',
          item.geo_cc,
          item.geo,
          (hasManualLbl && itemApp === String(item.label || '').trim()) ? '' : itemApp,
          hasManualLbl
        ));
        tr.appendChild(el('td', 'mono', String(Number(item.hits || 0))));
        tr.appendChild(el('td', 'mono', fmtNum(item.sample_tx_avg, 0) + ' / ' + fmtNum(item.sample_rx_avg, 0) + ' B'));

        var labelTd = el('td');
        var labelWrap = el('div', 'gb-inline');
        var inp = el('input', 'gb-input gb-input-sm');
        inp.type = 'text';
        inp.value = item.label || '';
        inp.placeholder = itemApp ? ('AppID: ' + itemApp) : 'Game label';
        var saveLbl = el('button', 'gb-btn is-sm', 'Save');
        saveLbl.type = 'button';
        saveLbl.addEventListener('click', function () {
          saveLbl.disabled = true;
          request('learned_label', { id: item.id, label: String(inp.value || '').trim() })
            .then(function () { return refresh(); })
            .catch(function (err) { showError('Label update failed: ' + (err && err.message ? err.message : String(err))); })
            .finally(function () { saveLbl.disabled = false; });
        });
        labelWrap.appendChild(inp);
        labelWrap.appendChild(saveLbl);
        labelTd.appendChild(labelWrap);
        tr.appendChild(labelTd);

        var actTd = el('td');
        var actWrap = el('div', 'gb-inline');
        var exBtn = el('button', 'gb-btn is-sm', item.excluded ? 'Restore' : 'Exclude');
        exBtn.type = 'button';
        exBtn.addEventListener('click', function () {
          exBtn.disabled = true;
          request('learned_exclude', { id: item.id, excluded: !item.excluded })
            .then(function () { return refresh(); })
            .catch(function (err) { showError('Exclude toggle failed: ' + (err && err.message ? err.message : String(err))); })
            .finally(function () { exBtn.disabled = false; });
        });
        var delBtn = el('button', 'gb-btn is-sm is-danger', 'Delete');
        delBtn.type = 'button';
        delBtn.addEventListener('click', function () {
          delBtn.disabled = true;
          request('learned_delete', { id: item.id })
            .then(function () { return refresh(); })
            .catch(function (err) { showError('Delete failed: ' + (err && err.message ? err.message : String(err))); })
            .finally(function () { delBtn.disabled = false; });
        });
        actWrap.appendChild(exBtn);
        actWrap.appendChild(delBtn);
        actTd.appendChild(actWrap);
        tr.appendChild(actTd);

        tbody.appendChild(tr);
      })(list[i]);
    }
  }

  function renderSessions() {
    var tbody = byId('sessions');
    clear(tbody);
    var list = Array.isArray(state.sessions) ? state.sessions : [];
    setText('sessions-count', list.length);
    setHidden('sessions-empty', list.length > 0);
    setHidden('sessions-wrap', list.length === 0);
    var clrBtn = byId('clear-sessions');
    if (clrBtn) clrBtn.disabled = list.length === 0;

    for (var i = 0; i < list.length; i++) {
      var s = list[i];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono', fmtTime(s.started_at || s.ended_at)));
      tr.appendChild(el('td', 'mono', fmtDuration(s.duration_s)));
      tr.appendChild(el('td', 'mono', (s.src_ip || '—') + ' → ' + (s.dst_ip || '—') + ':' + (s.dport != null ? s.dport : '—')));
      tr.appendChild(makeLabelAppGeoCell(s.label, s.app_name, s.dst_subnet || '—', s.geo_cc, s.geo));
      tr.appendChild(el('td', 'mono', fmtNum(s.peak_tx_pps, 0) + ' / ' + fmtNum(s.peak_rx_pps, 0)));
      tr.appendChild(el('td', 'mono', fmtBytes((Number(s.tx_bytes) || 0) + (Number(s.rx_bytes) || 0))));
      var efTd = el('td');
      efTd.appendChild(el('span', 'gb-pill' + (s.ef_tagged ? ' is-ok' : ''), s.ef_tagged ? 'EF' : '—'));
      tr.appendChild(efTd);
      tbody.appendChild(tr);
    }
  }

  function renderAll() {
    renderLiveSummary();
    renderFlows();
    renderConfig();
    renderLearned();
    renderSessions();
  }

  function refreshLiveOnly() {
    if (pollInFlight) return Promise.resolve();
    pollInFlight = true;
    return request('live', {}).then(function (res) {
      state.live = payloadOf(res);
      renderLiveSummary();
      renderFlows();
      var cnt = Array.isArray(state.live.active_flows) ? state.live.active_flows.length : 0;
      setText('status', cnt + ' active flow' + (cnt === 1 ? '' : 's'));
    }).catch(function () {
      // Keep last known live view on transient poll error.
    }).finally(function () {
      pollInFlight = false;
    });
  }

  function refresh() {
    showError('');
    setText('status', 'Loading…');
    var btn = byId('refresh');
    if (btn) btn.disabled = true;
    return Promise.all([
      request('live', {}),
      request('config_get', {}),
      request('learned_list', {}),
      request('sessions_list', {})
    ]).then(function (results) {
      var live = payloadOf(results[0]);
      var cfgWrap = payloadOf(results[1]);
      var learned = payloadOf(results[2]);
      var sessions = payloadOf(results[3]);
      state.live = live;
      state.config = (cfgWrap && typeof cfgWrap.config === 'object' && cfgWrap.config) ? cfgWrap.config : cfgWrap;
      state.learned = Array.isArray(learned.items) ? learned.items : [];
      state.sessions = Array.isArray(sessions.items) ? sessions.items : (Array.isArray(live.recent_sessions) ? live.recent_sessions : []);
      renderAll();
      var activeCnt = Array.isArray(live.active_flows) ? live.active_flows.length : 0;
      setText('status', activeCnt + ' active flow' + (activeCnt === 1 ? '' : 's'));
    }).catch(function (err) {
      showError('Failed to load Game Boost data: ' + (err && err.message ? err.message : String(err)));
      setText('status', 'Error');
    }).finally(function () {
      if (btn) btn.disabled = false;
    });
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(function () {
      refreshLiveOnly();
    }, LIVE_POLL_MS);
  }

  window.ZoraGameBoostUI = {
    request: request,
    refresh: refresh,
    payloadOf: payloadOf,
    REQUEST_TIMEOUT_MS: REQUEST_TIMEOUT_MS,
    getState: function () { return state; }
  };

  document.addEventListener('DOMContentLoaded', function () {
    var refBtn = byId('refresh');
    if (refBtn) refBtn.addEventListener('click', function () { refresh(); });

    var saveBtn = byId('save-config');
    if (saveBtn) {
      saveBtn.addEventListener('click', function () {
        var enEl = byId('cfg-enabled');
        var efEl = byId('cfg-autotag');
        var tgtEl = byId('cfg-targets');
        var wanEl = byId('cfg-wan');
        var payload = {
          enabled: enEl ? !!enEl.checked : true,
          auto_tag_ef: efEl ? !!efEl.checked : true,
          wan_iface: (wanEl ? String(wanEl.value || '').trim() : '') || 'auto',
          target_ips: parseIps(tgtEl ? tgtEl.value : '')
        };
        saveBtn.disabled = true;
        showError('');
        request('config_set', payload)
          .then(function () { return refresh(); })
          .catch(function (err) { showError('Failed to save config: ' + (err && err.message ? err.message : String(err))); })
          .finally(function () { saveBtn.disabled = false; });
      });
    }

    var clrBtn = byId('clear-sessions');
    if (clrBtn) {
      clrBtn.addEventListener('click', function () {
        clrBtn.disabled = true;
        showError('');
        request('sessions_clear', {})
          .then(function () { return refresh(); })
          .catch(function (err) {
            clrBtn.disabled = false;
            showError('Failed to clear history: ' + (err && err.message ? err.message : String(err)));
          });
      });
    }

    window.addEventListener('pagehide', stopPolling);
    window.addEventListener('beforeunload', stopPolling);
    refresh();
    startPolling();
  });
})();
