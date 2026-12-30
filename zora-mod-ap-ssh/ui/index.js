// CSP-safe external UI script for the sandboxed zora.ap.ssh module iframe.
// Talks only through the host postMessage bridge, uses textContent for every
// dynamic value, and never accesses host credentials.
(function () {
  'use strict';

  var MODULE_ID = 'zora.ap.ssh';
  var REQUEST_TIMEOUT_MS = 15000;
  var pending = Object.create(null);
  var seq = 0;

  // The host broker wraps module_read responses as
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

  function fmtUptime(sec) {
    var n = Number(sec);
    if (!isFinite(n) || n <= 0) return '—';
    var d = Math.floor(n / 86400);
    var h = Math.floor((n % 86400) / 3600);
    var m = Math.floor((n % 3600) / 60);
    if (d > 0) return d + 'd ' + h + 'h ' + m + 'm';
    if (h > 0) return h + 'h ' + m + 'm';
    return m + 'm';
  }

  function fmtRate(v) {
    var n = Number(v);
    if (!isFinite(n) || n <= 0) return '—';
    if (n >= 1000) return (n / 1000).toFixed(1) + ' Gbps';
    return n.toFixed(0) + ' Mbps';
  }

  function fmtDbm(v) {
    var n = Number(v);
    return isFinite(n) && v !== null && v !== undefined ? n.toFixed(0) + ' dBm' : '—';
  }

  function fmtNum(v, suffix) {
    var n = Number(v);
    return isFinite(n) && v !== null && v !== undefined ? n.toFixed(1) + (suffix || '') : '—';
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
    aps: [],
    health: [],
    radios: [],
    stations: [],
    fixtureMode: false
  };

  function apName(apId) {
    for (var i = 0; i < state.aps.length; i++) {
      if (state.aps[i].id === apId) return state.aps[i].name || state.aps[i].id;
    }
    return apId || '—';
  }

  function renderHealth() {
    var host = byId('health');
    clear(host);
    setText('health-count', state.health.length);
    for (var i = 0; i < state.health.length; i++) {
      var h = state.health[i];
      var card = el('article', 'ap-card ap-health-card');
      var head = el('div', 'ap-card-head');
      head.appendChild(el('h3', 'ap-card-title', apName(h.ap_id)));
      var pill = el('span', 'ap-pill ' + (h.status === 'online' ? 'is-ok' : (h.status === 'degraded' ? 'is-warn' : 'is-bad')), h.status || 'unknown');
      head.appendChild(pill);
      card.appendChild(head);
      card.appendChild(el('div', 'ap-meta', 'driver: ' + (h.driver || '—')));
      var grid = el('dl', 'ap-kv');
      function addKv(label, value) {
        grid.appendChild(el('dt', null, label));
        grid.appendChild(el('dd', null, value));
      }
      addKv('Uptime', fmtUptime(h.uptime_sec));
      addKv('Load', h.loadavg || '—');
      var mem = '—';
      if (h.memory_total_mb !== undefined && h.memory_total_mb !== null) {
        mem = String(h.memory_used_mb !== undefined && h.memory_used_mb !== null ? h.memory_used_mb : '?') +
          ' / ' + String(h.memory_total_mb) + ' MB';
        if (h.memory_available_mb !== undefined && h.memory_available_mb !== null) {
          mem += ' (' + String(h.memory_available_mb) + ' free)';
        }
      }
      addKv('Memory', mem);
      addKv('Max temp', fmtNum(h.max_temp_c, ' °C'));
      addKv('Temps', (h.temperatures_c && h.temperatures_c.length) ? h.temperatures_c.map(function (t) { return fmtNum(t, '°C'); }).join(' · ') : '—');
      card.appendChild(grid);
      if (h.error) card.appendChild(el('div', 'ap-card-error', h.error));
      host.appendChild(card);
    }
  }

  function renderRadios() {
    var host = byId('radios');
    clear(host);
    setText('radio-count', state.radios.length);
    for (var i = 0; i < state.radios.length; i++) {
      var r = state.radios[i];
      var card = el('article', 'ap-card ap-radio-card');
      var head = el('div', 'ap-card-head');
      head.appendChild(el('h3', 'ap-card-title', apName(r.ap_id) + ' · ' + r.iface));
      head.appendChild(el('span', 'ap-pill', r.band || 'band n/a'));
      card.appendChild(head);
      var grid = el('dl', 'ap-kv');
      function addKv(label, value) {
        grid.appendChild(el('dt', null, label));
        grid.appendChild(el('dd', null, value));
      }
      addKv('Channel', r.channel !== undefined && r.channel !== null ? String(r.channel) : '—');
      addKv('Frequency', r.freq_mhz !== undefined && r.freq_mhz !== null ? String(r.freq_mhz) + ' MHz' : '—');
      addKv('Width', r.width_mhz !== undefined && r.width_mhz !== null ? String(r.width_mhz) + ' MHz' : '—');
      addKv('TX power', r.txpower_dbm !== undefined && r.txpower_dbm !== null ? fmtNum(r.txpower_dbm, ' dBm') : '—');
      addKv('MLD addr', r.mld_addr || '—');
      addKv('MiMesh', r.mimesh || r.mesh || '—');
      addKv('Type / SSID', [r.iface_type || '—', r.ssid || '—'].join(' · '));
      card.appendChild(grid);
      host.appendChild(card);
    }
  }

  function renderTopology() {
    var host = byId('topology');
    clear(host);
    setText('topology-count', state.aps.length);
    for (var a = 0; a < state.aps.length; a++) {
      var ap = state.aps[a];
      var apNode = el('div', 'ap-tree-ap');
      apNode.appendChild(el('div', 'ap-tree-title', (ap.name || ap.id) + ' · ' + ap.host + ' · ' + (ap.driver || 'auto')));
      var radios = state.radios.filter(function (r) { return r.ap_id === ap.id; });
      if (!radios.length) {
        apNode.appendChild(el('div', 'ap-tree-empty', 'No radio data'));
      }
      for (var r = 0; r < radios.length; r++) {
        var radio = radios[r];
        var radioNode = el('div', 'ap-tree-radio');
        radioNode.appendChild(el('div', 'ap-tree-radio-title',
          radio.iface + ' · ' + (radio.band || 'band n/a') +
          (radio.channel !== undefined && radio.channel !== null ? ' · ch ' + radio.channel : '') +
          (radio.width_mhz !== undefined && radio.width_mhz !== null ? ' · ' + radio.width_mhz + 'MHz' : '')));
        var stations = state.stations.filter(function (s) {
          return s.ap_id === ap.id && s.iface === radio.iface;
        });
        if (!stations.length) {
          radioNode.appendChild(el('div', 'ap-tree-empty', 'No associated stations'));
        }
        for (var s = 0; s < stations.length; s++) {
          var st = stations[s];
          radioNode.appendChild(el('div', 'ap-tree-station',
            st.mac + ' · RSSI ' + fmtDbm(st.rssi) +
            (st.snr !== undefined && st.snr !== null ? ' · SNR ' + fmtNum(st.snr, ' dB') : '') +
            (st.mlo ? ' · MLO ' + st.mlo : '')));
        }
        apNode.appendChild(radioNode);
      }
      host.appendChild(apNode);
    }
  }

  function renderStations() {
    var tbody = byId('stations');
    clear(tbody);
    setText('station-count', state.stations.length);
    for (var i = 0; i < state.stations.length; i++) {
      var s = state.stations[i];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono', apName(s.ap_id) + ' / ' + s.iface));
      tr.appendChild(el('td', 'mono', s.mac));
      tr.appendChild(el('td', null, (s.band || '—') + ' · ' + (s.mode || '—')));
      tr.appendChild(el('td', 'mono', fmtDbm(s.rssi) + (s.min_rssi !== undefined && s.max_rssi !== undefined ? ' (' + s.min_rssi + '…' + s.max_rssi + ')' : '')));
      var tx = s.txrate_mbps !== undefined && s.txrate_mbps !== null ? fmtRate(s.txrate_mbps) : (s.txrate || '—');
      var rx = s.rxrate_mbps !== undefined && s.rxrate_mbps !== null ? fmtRate(s.rxrate_mbps) : (s.rxrate || '—');
      tr.appendChild(el('td', 'mono', tx + ' / ' + rx));
      tr.appendChild(el('td', 'mono', s.snr !== undefined && s.snr !== null ? fmtNum(s.snr, ' dB') : '—'));
      tr.appendChild(el('td', 'mono', s.assoc_time || (s.assoc_time_sec !== undefined && s.assoc_time_sec !== null ? fmtUptime(s.assoc_time_sec) : '—')));
      var nss = '—';
      if (s.tx_nss !== undefined && s.tx_nss !== null || s.rx_nss !== undefined && s.rx_nss !== null) {
        nss = (s.tx_nss !== undefined && s.tx_nss !== null ? s.tx_nss : '?') + ' / ' + (s.rx_nss !== undefined && s.rx_nss !== null ? s.rx_nss : '?');
      }
      tr.appendChild(el('td', 'mono', nss));
      tr.appendChild(el('td', 'mono', s.mlo || '—'));
      tbody.appendChild(tr);
    }
  }

  function renderAll() {
    renderHealth();
    renderRadios();
    renderTopology();
    renderStations();
    var empty = state.aps.length === 0;
    setHidden('empty', !empty);
    setHidden('health-section', empty);
    setHidden('radios-section', empty);
    setHidden('topology-section', empty);
    setHidden('stations-section', empty);
  }

  function refresh() {
    setHidden('error', true);
    setText('status', 'Loading…');
    var btn = byId('refresh');
    if (btn) btn.disabled = true;
    return Promise.all([
      request('ap_list', {}),
      request('ap_health', {}),
      request('ap_radios', {}),
      request('ap_stations', {})
    ]).then(function (results) {
      var list = payloadOf(results[0]);
      var health = payloadOf(results[1]);
      var radios = payloadOf(results[2]);
      var stations = payloadOf(results[3]);
      state.aps = Array.isArray(list.aps) ? list.aps : [];
      state.health = Array.isArray(health.aps) ? health.aps : [];
      state.radios = Array.isArray(radios.radios) ? radios.radios : [];
      state.stations = Array.isArray(stations.stations) ? stations.stations : [];
      state.fixtureMode = !!list.fixture_mode;
      renderAll();
      setText('status', state.aps.length + ' AP' + (state.aps.length === 1 ? '' : 's') + (state.fixtureMode ? ' · fixture' : ''));
    }).catch(function (err) {
      var box = byId('error');
      if (box) {
        box.textContent = 'Failed to load AP data: ' + (err && err.message ? err.message : String(err));
        box.hidden = false;
      }
      setText('status', 'Error');
    }).finally(function () {
      if (btn) btn.disabled = false;
    });
  }

  window.ZoraApSshUI = {
    request: request,
    refresh: refresh,
    payloadOf: payloadOf,
    REQUEST_TIMEOUT_MS: REQUEST_TIMEOUT_MS,
    getState: function () { return state; }
  };

  document.addEventListener('DOMContentLoaded', function () {
    var btn = byId('refresh');
    if (btn) btn.addEventListener('click', function () { refresh(); });
    refresh();
  });
})();
