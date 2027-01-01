// CSP-safe external UI script for the sandboxed zora.bufferbloat module iframe.
// Uses only the host postMessage bridge and textContent/createElementNS (zero innerHTML / zero .svg files).
(function () {
  'use strict';

  var MODULE_ID = 'zora.bufferbloat';
  var REQUEST_TIMEOUT_MS = 15000;
  var LIVE_POLL_MS = 1000;
  var SVG_NS = 'http://www.w3.org/2000/svg';

  var pending = Object.create(null);
  var seq = 0;
  var pollTimer = null;
  var pollInFlight = false;

  var state = {
    live: {},
    config: { preset_id: 'apple_cn', custom_sources: [] },
    presets: [],
    history: [],
    selectedId: null,
    compareIds: []
  };

  function payloadOf(r) {
    if (r && typeof r === 'object' && Object.prototype.hasOwnProperty.call(r, 'data') &&
        r.data && typeof r.data === 'object' && !Array.isArray(r.data) &&
        (r.success === true || r.id !== undefined || r.action !== undefined)) {
      return r.data;
    }
    return (r && typeof r === 'object') ? r : {};
  }

  function byId(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setText(id, text) {
    var n = byId(id);
    if (n) n.textContent = String(text);
  }

  function setHidden(id, hidden) {
    var n = byId(id);
    if (n) n.hidden = !!hidden;
  }

  function fmtMs(v) {
    var n = Number(v);
    if (!isFinite(n)) return '—';
    return n.toFixed(1) + ' ms';
  }

  function fmtDelta(v) {
    var n = Number(v);
    if (!isFinite(n)) return '—';
    return '+' + n.toFixed(1) + ' ms';
  }

  function fmtMbps(v) {
    var n = Number(v);
    if (!isFinite(n)) return '—';
    return n.toFixed(1) + ' Mbps';
  }

  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return '—';
    var d = new Date(n > 1e12 ? n : n * 1000);
    var p = function (x) { return (x < 10 ? '0' : '') + x; };
    return p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  function gradeTone(grade) {
    var g = String(grade || '').toUpperCase();
    if (g === 'A+' || g === 'A') return 'is-ok';
    if (g === 'B') return 'is-accent';
    if (g === 'C') return 'is-warn';
    if (g === 'D' || g === 'F') return 'is-bad';
    return 'is-muted';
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
    if (window.parent && window.parent !== window && ev.source !== window.parent) return;
    var msg = ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'zora-theme' && (msg.mode === 'dark' || msg.mode === 'light')) {
      document.documentElement.setAttribute('data-theme', msg.mode);
      return;
    }
    if (msg.type !== 'zora-module-response') return;
    var slot = pending[msg.requestId];
    if (!slot) return;
    clearTimeout(slot.timer);
    delete pending[msg.requestId];
    if (msg.ok) slot.resolve(msg.data);
    else slot.reject(new Error(msg.error || 'module request failed'));
  });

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

  function allSources() {
    var out = [];
    (state.presets || []).forEach(function (p) { out.push(p); });
    (state.config.custom_sources || []).forEach(function (c) {
      out.push({
        id: c.id,
        name: '[自定义] ' + c.name,
        download_url: c.download_url,
        upload_url: c.upload_url,
        probe_url: c.probe_url,
        note: '自定义源 · DL: ' + (c.download_url || '无') + ' · UL: ' + (c.upload_url || '无'),
        proxy_warning: null
      });
    });
    return out;
  }

  function activeRecord() {
    if (state.selectedId) {
      for (var i = 0; i < state.history.length; i++) {
        if (state.history[i].id === state.selectedId) return state.history[i];
      }
    }
    return (state.live && state.live.last_result) || state.history[0] || null;
  }

  function renderPresetSelector() {
    var sel = byId('preset-select');
    if (!sel) return;
    var sources = allSources();
    var cur = sel.value || state.config.preset_id || 'apple_cn';
    clear(sel);
    sources.forEach(function (s) {
      var opt = el('option', null, s.name);
      opt.value = s.id;
      if (s.id === cur || (!cur && s.id === state.config.preset_id)) opt.selected = true;
      sel.appendChild(opt);
    });
    if (state.config.preset_id && !sel.value) sel.value = state.config.preset_id;
    renderPresetNote();
  }

  function renderPresetNote() {
    var sel = byId('preset-select');
    var chosenId = (sel && sel.value) || state.config.preset_id;
    var src = allSources().filter(function (s) { return s.id === chosenId; })[0];
    setText('preset-note', src && src.note ? src.note : '');
    renderWarnings(src);
  }

  function renderWarnings(selectedSource) {
    var box = byId('warnings');
    if (!box) return;
    clear(box);
    var msgs = [];
    if (selectedSource && selectedSource.proxy_warning) msgs.push(selectedSource.proxy_warning);
    var rec = activeRecord();
    if (rec && Array.isArray(rec.warnings)) {
      rec.warnings.forEach(function (w) {
        if (msgs.indexOf(w) === -1) msgs.push(w);
      });
    }
    if (!msgs.length) {
      box.hidden = true;
      return;
    }
    msgs.forEach(function (m) {
      box.appendChild(el('div', 'bb-banner is-warn', m));
    });
    box.hidden = false;
  }

  function renderHero() {
    var lv = state.live || {};
    var running = !!lv.running;
    var startBtn = byId('start-btn');
    var cancelBtn = byId('cancel-btn');
    if (startBtn) startBtn.disabled = running;
    if (cancelBtn) cancelBtn.hidden = !running;

    setHidden('progress-wrap', !running);
    if (running) {
      var phLabel = lv.phase === 'idle' ? 'Phase 1/3 · 空闲基线 (3s)'
        : (lv.phase === 'download' ? 'Phase 2/3 · 下载满载 (8s)'
        : (lv.phase === 'upload' ? 'Phase 3/3 · 上传满载 (8s)' : String(lv.phase || '')));
      setText('progress-phase', phLabel);
      setText('progress-live', 'RTT: ' + (lv.current_rtt_ms != null ? fmtMs(lv.current_rtt_ms) : '—') +
        ' · ' + fmtMbps(lv.current_mbps) + ' · ' + (lv.progress_pct || 0) + '%');
      var fill = byId('progress-fill');
      if (fill) fill.style.width = Math.max(4, Math.min(100, Number(lv.progress_pct) || 0)) + '%';
    }

    var rec = activeRecord();
    var badge = byId('grade-badge');
    if (badge) {
      badge.textContent = rec ? (rec.grade || '—') : '—';
      badge.className = 'bb-grade ' + gradeTone(rec && rec.grade);
    }
    if (rec) {
      var subParts = [rec.source_name || rec.source_id, fmtTime(rec.ts)];
      if (rec.upload_skipped) subParts.push('仅下载评级（上传未测）');
      if (rec.saturation_warning) subParts.push('未打满 75% 目标带宽');
      if (rec.note) subParts.push('标签: ' + rec.note);
      setText('grade-title', 'Waveform 评级 ' + rec.grade + ' · 最差膨胀 ' + fmtDelta(rec.worst_delta_ms));
      setText('grade-sub', subParts.join(' · '));
    } else {
      setText('grade-title', running ? '正在压测中…' : '尚未测试');
      setText('grade-sub', running ? '每 200 ms 独立连接探测 RTT' : '选择测速源后点击「开始压测」');
    }

    var kpis = byId('kpi-grid');
    if (kpis) {
      clear(kpis);
      var addKpi = function (lbl, val, sub) {
        var c = el('div', 'bb-kpi');
        c.appendChild(el('span', 'bb-kpi-lbl', lbl));
        c.appendChild(el('span', 'bb-kpi-val mono', val));
        c.appendChild(el('span', 'bb-kpi-sub mono', sub));
        kpis.appendChild(c);
      };
      if (rec) {
        addKpi('空闲延迟 (Idle)', fmtMs(rec.idle && rec.idle.p50_ms),
          'p95 ' + fmtMs(rec.idle && rec.idle.p95_ms) + ' · 抖动 ' + fmtMs(rec.idle && rec.idle.jitter_ms));
        var dl = rec.download || {};
        addKpi('下载负载 (DL)', dl.status === 'ok' ? fmtDelta(dl.delta_ms) : String(dl.status || '—'),
          dl.status === 'ok' ? (fmtMbps(dl.mbps_avg) + ' (峰 ' + fmtMbps(dl.mbps_peak) + ')') : String(dl.reason || '未完成'));
        var ul = rec.upload || {};
        addKpi('上传负载 (UL)', ul.status === 'ok' ? fmtDelta(ul.delta_ms) : String(ul.status || 'skipped'),
          ul.status === 'ok' ? (fmtMbps(ul.mbps_avg) + ' (峰 ' + fmtMbps(ul.mbps_peak) + ')') : String(ul.reason || '未配置/受限'));
        addKpi('Apple RPM', String(rec.rpm_loaded || 0) + ' RPM', '空闲基线 ' + String(rec.rpm_idle || 0) + ' RPM');
      } else {
        addKpi('空闲延迟 (Idle)', '—', '3s 基线');
        addKpi('下载负载 (DL)', '—', '4 并发 GET 8s');
        addKpi('上传负载 (UL)', '—', '4 并发 POST 8s');
        addKpi('Apple RPM', '—', '60000 / avg_rtt');
      }
    }

    var adv = byId('advice-box');
    if (adv) {
      clear(adv);
      if (rec && Array.isArray(rec.advice) && rec.advice.length) {
        adv.appendChild(el('div', 'bb-advice-title', 'QoSmate / SQM 调参建议（只读参考）'));
        rec.advice.forEach(function (line) {
          adv.appendChild(el('div', null, '• ' + line));
        });
        adv.hidden = false;
      } else {
        adv.hidden = true;
      }
    }
    renderPresetNote();
  }

  function renderWaveform() {
    var lv = state.live || {};
    var rec = activeRecord();
    var pts = (lv.running && Array.isArray(lv.samples) && lv.samples.length)
      ? lv.samples
      : ((rec && Array.isArray(rec.samples)) ? rec.samples : []);

    var host = byId('chart-host');
    if (!host) return;
    clear(host);
    if (!pts.length) {
      setHidden('chart-empty', false);
      host.hidden = true;
      return;
    }
    setHidden('chart-empty', true);
    host.hidden = false;

    var W = 760, H = 190, padL = 42, padR = 44, padT = 14, padB = 22;
    var plotW = W - padL - padR, plotH = H - padT - padB;
    var maxT = Math.max(100, pts[pts.length - 1].t_ms || 100);
    var maxRtt = 20, maxMbps = 10;
    pts.forEach(function (p) {
      if (p.rtt_ms != null && p.rtt_ms > maxRtt) maxRtt = p.rtt_ms;
      if (p.mbps > maxMbps) maxMbps = p.mbps;
    });
    maxRtt = Math.ceil(maxRtt * 1.15);
    maxMbps = Math.ceil(maxMbps * 1.15);

    var xOf = function (t) { return padL + (t / maxT) * plotW; };
    var yRtt = function (v) { return padT + plotH - (v / maxRtt) * plotH; };
    var yMbps = function (v) { return padT + plotH - (v / maxMbps) * plotH; };

    var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, 'class': 'bb-chart-svg', role: 'img', 'aria-label': 'Latency and throughput waveform' });

    // Phase background zones (Idle / Download / Upload).
    var zones = [];
    pts.forEach(function (p) {
      var last = zones[zones.length - 1];
      if (!last || last.phase !== p.phase) zones.push({ phase: p.phase, t0: p.t_ms, t1: p.t_ms });
      else last.t1 = p.t_ms;
    });
    var zoneColors = { idle: 'rgba(107,114,128,0.10)', download: 'rgba(45,109,246,0.12)', upload: 'rgba(124,58,237,0.12)' };
    zones.forEach(function (z) {
      var x0 = xOf(z.t0), x1 = Math.max(x0 + 2, xOf(z.t1));
      svg.appendChild(svgEl('rect', { x: x0.toFixed(1), y: padT, width: (x1 - x0).toFixed(1), height: plotH, fill: zoneColors[z.phase] || 'transparent' }));
    });

    // Horizontal grid lines.
    [0, 0.5, 1].forEach(function (f) {
      var y = padT + plotH * (1 - f);
      svg.appendChild(svgEl('line', { x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1), stroke: 'currentColor', 'stroke-opacity': '0.10', 'stroke-width': '1' }));
      var lblL = svgEl('text', { x: padL - 6, y: (y + 3).toFixed(1), 'text-anchor': 'end', fill: 'currentColor', 'fill-opacity': '0.55', 'font-size': '10' });
      lblL.textContent = Math.round(maxRtt * f) + 'ms';
      svg.appendChild(lblL);
      var lblR = svgEl('text', { x: W - padR + 6, y: (y + 3).toFixed(1), 'text-anchor': 'start', fill: 'currentColor', 'fill-opacity': '0.55', 'font-size': '10' });
      lblR.textContent = Math.round(maxMbps * f) + 'M';
      svg.appendChild(lblR);
    });

    // Throughput area path.
    var mbpsPts = pts.map(function (p) { return xOf(p.t_ms).toFixed(1) + ',' + yMbps(p.mbps || 0).toFixed(1); });
    if (mbpsPts.length >= 2) {
      var areaD = 'M' + xOf(pts[0].t_ms).toFixed(1) + ',' + (padT + plotH) + ' L' + mbpsPts.join(' L') +
        ' L' + xOf(pts[pts.length - 1].t_ms).toFixed(1) + ',' + (padT + plotH) + ' Z';
      svg.appendChild(svgEl('path', { d: areaD, fill: '#2D6DF6', 'fill-opacity': '0.18' }));
      svg.appendChild(svgEl('polyline', { points: mbpsPts.join(' '), fill: 'none', stroke: '#2D6DF6', 'stroke-width': '1.6' }));
    }

    // RTT polyline.
    var rttPts = pts.filter(function (p) { return p.rtt_ms != null; }).map(function (p) {
      return xOf(p.t_ms).toFixed(1) + ',' + yRtt(p.rtt_ms).toFixed(1);
    });
    if (rttPts.length >= 2) {
      svg.appendChild(svgEl('polyline', { points: rttPts.join(' '), fill: 'none', stroke: '#D97706', 'stroke-width': '2' }));
    }

    host.appendChild(svg);
  }

  function renderCompare() {
    var sec = byId('compare-section');
    var grid = byId('compare-grid');
    if (!sec || !grid) return;
    if (state.compareIds.length !== 2) {
      sec.hidden = true;
      return;
    }
    var pair = state.compareIds.map(function (id) {
      return state.history.filter(function (r) { return r.id === id; })[0];
    }).filter(Boolean);
    if (pair.length !== 2) {
      sec.hidden = true;
      return;
    }
    // Chronological order: older = Before, newer = After.
    pair.sort(function (a, b) { return (a.ts || 0) - (b.ts || 0); });
    var before = pair[0], after = pair[1];
    clear(grid);

    var mkCol = function (heading, rec) {
      var col = el('div', 'bb-cmp-col');
      col.appendChild(el('strong', null, heading + ' · ' + (rec.note || fmtTime(rec.ts))));
      var row = function (k, v) {
        var r = el('div', 'bb-cmp-row');
        r.appendChild(el('span', 'bb-muted', k));
        r.appendChild(el('span', 'mono', v));
        col.appendChild(r);
      };
      row('评级', rec.grade);
      row('空闲 p50', fmtMs(rec.idle && rec.idle.p50_ms));
      row('下载 Δ / 均速', (rec.download && rec.download.status === 'ok') ? (fmtDelta(rec.download.delta_ms) + ' / ' + fmtMbps(rec.download.mbps_avg)) : 'skipped');
      row('上传 Δ / 均速', (rec.upload && rec.upload.status === 'ok') ? (fmtDelta(rec.upload.delta_ms) + ' / ' + fmtMbps(rec.upload.mbps_avg)) : 'skipped');
      row('Apple RPM', String(rec.rpm_loaded || 0) + ' RPM');
      return col;
    };

    var diffCol = el('div', 'bb-cmp-col');
    diffCol.appendChild(el('strong', null, '变化对比 (After − Before)'));
    var addDiff = function (k, diff, unit, lowerIsBetter) {
      var r = el('div', 'bb-cmp-row');
      r.appendChild(el('span', 'bb-muted', k));
      var sign = diff > 0 ? '+' : '';
      var good = lowerIsBetter ? diff < -0.5 : diff > 0.5;
      var bad = lowerIsBetter ? diff > 0.5 : diff < -0.5;
      r.appendChild(el('span', 'bb-pill ' + (good ? 'is-ok' : (bad ? 'is-bad' : '')), sign + diff.toFixed(1) + ' ' + unit));
      diffCol.appendChild(r);
    };
    var gRow = el('div', 'bb-cmp-row');
    gRow.appendChild(el('span', 'bb-muted', '评级变化'));
    gRow.appendChild(el('span', 'bb-pill is-accent', before.grade + ' → ' + after.grade));
    diffCol.appendChild(gRow);
    if (before.download && after.download && before.download.status === 'ok' && after.download.status === 'ok') {
      addDiff('下载延迟膨胀', after.download.delta_ms - before.download.delta_ms, 'ms', true);
      addDiff('下载均速', after.download.mbps_avg - before.download.mbps_avg, 'Mbps', false);
    }
    if (before.upload && after.upload && before.upload.status === 'ok' && after.upload.status === 'ok') {
      addDiff('上传延迟膨胀', after.upload.delta_ms - before.upload.delta_ms, 'ms', true);
      addDiff('上传均速', after.upload.mbps_avg - before.upload.mbps_avg, 'Mbps', false);
    }
    addDiff('Apple RPM', (after.rpm_loaded || 0) - (before.rpm_loaded || 0), 'RPM', false);

    grid.appendChild(mkCol('Before', before));
    grid.appendChild(mkCol('After', after));
    grid.appendChild(diffCol);
    sec.hidden = false;
  }

  function renderHistory() {
    var tbody = byId('history-body');
    var clearBtn = byId('history-clear');
    setText('history-count', state.history.length + ' / 90');
    if (clearBtn) clearBtn.disabled = state.history.length === 0;
    if (!tbody) return;
    clear(tbody);
    if (!state.history.length) {
      setHidden('history-empty', false);
      setHidden('history-wrap', true);
      renderCompare();
      return;
    }
    setHidden('history-empty', true);
    setHidden('history-wrap', false);

    state.history.forEach(function (r) {
      var tr = el('tr', r.id === state.selectedId ? 'is-selected' : '');
      var tdChk = el('td');
      var chk = el('input');
      chk.type = 'checkbox';
      chk.checked = state.compareIds.indexOf(r.id) !== -1;
      chk.addEventListener('change', function () {
        var idx = state.compareIds.indexOf(r.id);
        if (chk.checked && idx === -1) {
          if (state.compareIds.length >= 2) state.compareIds.shift();
          state.compareIds.push(r.id);
        } else if (!chk.checked && idx >= 0) {
          state.compareIds.splice(idx, 1);
        }
        renderHistory();
      });
      tdChk.appendChild(chk);
      tr.appendChild(tdChk);

      var tdTs = el('td', 'mono', fmtTime(r.ts));
      tdTs.addEventListener('click', function () {
        state.selectedId = r.id;
        renderHero();
        renderWaveform();
        renderHistory();
      });
      tr.appendChild(tdTs);

      var tdGrade = el('td');
      tdGrade.appendChild(el('span', 'bb-pill ' + gradeTone(r.grade), r.grade));
      tr.appendChild(tdGrade);

      tr.appendChild(el('td', 'mono', fmtMs(r.idle && r.idle.p50_ms)));
      tr.appendChild(el('td', 'mono', (r.download && r.download.status === 'ok')
        ? (fmtDelta(r.download.delta_ms) + ' / ' + fmtMbps(r.download.mbps_avg)) : String((r.download && r.download.status) || '—')));
      tr.appendChild(el('td', 'mono', (r.upload && r.upload.status === 'ok')
        ? (fmtDelta(r.upload.delta_ms) + ' / ' + fmtMbps(r.upload.mbps_avg)) : String((r.upload && r.upload.status) || 'skipped')));
      tr.appendChild(el('td', 'mono', String(r.rpm_loaded || 0)));

      var tdNote = el('td');
      var noteWrap = el('div', 'bb-row-actions');
      var noteIn = el('input', 'bb-input bb-note-in');
      noteIn.type = 'text';
      noteIn.value = r.note || '';
      noteIn.placeholder = '如 cake 90%';
      var saveNoteBtn = el('button', 'bb-btn is-xs', '保存');
      saveNoteBtn.type = 'button';
      saveNoteBtn.addEventListener('click', function () {
        saveNoteBtn.disabled = true;
        request('history_note', { id: r.id, note: noteIn.value }).then(function () {
          r.note = noteIn.value.trim();
          renderHero();
          renderCompare();
        }).catch(function (err) { showError(err.message); }).finally(function () { saveNoteBtn.disabled = false; });
      });
      noteWrap.appendChild(noteIn);
      noteWrap.appendChild(saveNoteBtn);
      tdNote.appendChild(noteWrap);
      tr.appendChild(tdNote);

      var tdAct = el('td');
      var delBtn = el('button', 'bb-btn is-danger is-xs', '删除');
      delBtn.type = 'button';
      delBtn.addEventListener('click', function () {
        delBtn.disabled = true;
        request('history_delete', { id: r.id }).then(function () {
          state.compareIds = state.compareIds.filter(function (x) { return x !== r.id; });
          if (state.selectedId === r.id) state.selectedId = null;
          return loadAll();
        }).catch(function (err) { showError(err.message); });
      });
      tdAct.appendChild(delBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
    renderCompare();
  }

  function renderAdvancedConfig() {
    var c = state.config || {};
    var setVal = function (id, v) { var n = byId(id); if (n) n.value = (v === null || v === undefined) ? '' : String(v); };
    setVal('cfg-ref-dl', c.reference_dl_mbps);
    setVal('cfg-ref-ul', c.reference_ul_mbps);
    setVal('cfg-conc', c.concurrency || 4);
    setVal('cfg-dl-cap', c.dl_max_mb || 1024);
    var schedEn = byId('cfg-sched-en');
    if (schedEn) schedEn.checked = !!c.schedule_enabled;
    setVal('cfg-sched-hour', c.schedule_hour != null ? c.schedule_hour : 4);
    setVal('cfg-sched-cd', c.cooldown_min || 360);

    var list = byId('custom-list');
    if (!list) return;
    clear(list);
    var items = c.custom_sources || [];
    if (!items.length) {
      list.appendChild(el('div', 'bb-muted', '暂无自定义测速源'));
      return;
    }
    items.forEach(function (src, idx) {
      var row = el('div', 'bb-custom-row');
      var info = el('div');
      info.appendChild(el('strong', null, src.name + ' (' + src.id + ')'));
      info.appendChild(el('div', 'mono bb-muted', 'Probe: ' + src.probe_url +
        (src.download_url ? (' | DL: ' + src.download_url) : '') +
        (src.upload_url ? (' | UL: ' + src.upload_url) : '')));
      var del = el('button', 'bb-btn is-danger is-xs', '移除');
      del.type = 'button';
      del.addEventListener('click', function () {
        var next = items.slice();
        next.splice(idx, 1);
        var nextPreset = (state.config.preset_id === src.id) ? 'apple_cn' : state.config.preset_id;
        request('config_set', { preset_id: nextPreset, custom_sources: next }).then(function (r) {
          var d = payloadOf(r);
          state.config = d.config || state.config;
          renderPresetSelector();
          renderAdvancedConfig();
        }).catch(function (err) { showError(err.message); });
      });
      row.appendChild(info);
      row.appendChild(del);
      list.appendChild(row);
    });
  }

  function schedulePoll(active) {
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
    if (!active) return;
    pollTimer = setTimeout(function () {
      if (pollInFlight) return;
      pollInFlight = true;
      request('live', {}).then(function (r) {
        var d = payloadOf(r);
        var wasRunning = !!(state.live && state.live.running);
        state.live = d;
        renderHero();
        renderWaveform();
        if (d.running) {
          setText('status', '压测中 (' + (d.progress_pct || 0) + '%)');
          schedulePoll(true);
        } else {
          setText('status', d.phase === 'cancelled' ? '已取消' : (d.error ? '失败' : '已完成'));
          if (d.error) showError(d.error);
          if (wasRunning) loadAll();
        }
      }).catch(function (err) {
        showError(err.message);
      }).finally(function () {
        pollInFlight = false;
      });
    }, LIVE_POLL_MS);
  }

  function loadAll() {
    setText('status', '同步中…');
    return Promise.all([
      request('live', {}),
      request('config_get', {}),
      request('history', { limit: 90 })
    ]).then(function (res) {
      showError('');
      state.live = payloadOf(res[0]);
      var cfgRes = payloadOf(res[1]);
      state.config = cfgRes.config || state.config;
      state.presets = cfgRes.presets || state.presets;
      var histRes = payloadOf(res[2]);
      state.history = Array.isArray(histRes.items) ? histRes.items : [];
      renderPresetSelector();
      renderHero();
      renderWaveform();
      renderHistory();
      renderAdvancedConfig();
      if (state.live.running) {
        setText('status', '压测中 (' + (state.live.progress_pct || 0) + '%)');
        schedulePoll(true);
      } else {
        setText('status', '就绪');
        schedulePoll(false);
      }
    }).catch(function (err) {
      showError(err.message || '加载失败');
      setText('status', '错误');
    });
  }

  function bindEvents() {
    var sel = byId('preset-select');
    if (sel) sel.addEventListener('change', renderPresetNote);

    var refBtn = byId('refresh');
    if (refBtn) refBtn.addEventListener('click', function () { loadAll(); });

    var startBtn = byId('start-btn');
    if (startBtn) {
      startBtn.addEventListener('click', function () {
        showError('');
        var chosen = (sel && sel.value) || state.config.preset_id || 'apple_cn';
        state.selectedId = null;
        startBtn.disabled = true;
        request('run_start', { source_id: chosen }).then(function () {
          state.live = { running: true, phase: 'idle', progress_pct: 2, samples: [] };
          renderHero();
          renderWaveform();
          setText('status', '压测启动中…');
          schedulePoll(true);
        }).catch(function (err) {
          showError(err.message);
          startBtn.disabled = false;
        });
      });
    }

    var cancelBtn = byId('cancel-btn');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', function () {
        cancelBtn.disabled = true;
        request('run_cancel', {}).then(function () {
          setText('status', '正在取消…');
        }).catch(function (err) { showError(err.message); }).finally(function () { cancelBtn.disabled = false; });
      });
    }

    var cmpClear = byId('compare-clear');
    if (cmpClear) {
      cmpClear.addEventListener('click', function () {
        state.compareIds = [];
        renderHistory();
      });
    }

    var histClear = byId('history-clear');
    if (histClear) {
      histClear.addEventListener('click', function () {
        histClear.disabled = true;
        request('history_clear', {}).then(function () {
          state.compareIds = [];
          state.selectedId = null;
          return loadAll();
        }).catch(function (err) { showError(err.message); });
      });
    }

    var saveCfg = byId('save-config');
    if (saveCfg) {
      saveCfg.addEventListener('click', function () {
        showError('');
        saveCfg.disabled = true;
        var numOrNull = function (id) {
          var n = byId(id);
          var v = n ? Number(n.value) : 0;
          return (isFinite(v) && v > 0) ? v : null;
        };
        var payload = {
          preset_id: (sel && sel.value) || state.config.preset_id || 'apple_cn',
          reference_dl_mbps: numOrNull('cfg-ref-dl'),
          reference_ul_mbps: numOrNull('cfg-ref-ul'),
          concurrency: Math.max(1, Math.min(8, Number((byId('cfg-conc') || {}).value) || 4)),
          dl_max_mb: Math.max(16, Math.min(4096, Number((byId('cfg-dl-cap') || {}).value) || 1024)),
          schedule_enabled: !!((byId('cfg-sched-en') || {}).checked),
          schedule_hour: Math.max(0, Math.min(23, Number((byId('cfg-sched-hour') || {}).value) || 0)),
          cooldown_min: Math.max(60, Math.min(10080, Number((byId('cfg-sched-cd') || {}).value) || 360))
        };
        request('config_set', payload).then(function (r) {
          var d = payloadOf(r);
          state.config = d.config || state.config;
          renderPresetSelector();
          renderAdvancedConfig();
          setText('status', '配置已保存');
        }).catch(function (err) { showError(err.message); }).finally(function () { saveCfg.disabled = false; });
      });
    }

    var addCs = byId('cs-add');
    if (addCs) {
      addCs.addEventListener('click', function () {
        showError('');
        var name = String((byId('cs-name') || {}).value || '').trim();
        var probe = String((byId('cs-probe') || {}).value || '').trim();
        var dl = String((byId('cs-dl') || {}).value || '').trim();
        var ul = String((byId('cs-ul') || {}).value || '').trim();
        if (!name || !probe || (!dl && !ul)) {
          showError('请填写名称、探针 URL，并至少提供下载或上传 URL');
          return;
        }
        var next = (state.config.custom_sources || []).slice();
        var id = 'custom_' + (Date.now() % 1000000);
        next.push({ id: id, name: name, probe_url: probe, download_url: dl, upload_url: ul });
        addCs.disabled = true;
        request('config_set', { preset_id: id, custom_sources: next }).then(function (r) {
          var d = payloadOf(r);
          state.config = d.config || state.config;
          ['cs-name', 'cs-probe', 'cs-dl', 'cs-ul'].forEach(function (k) { var n = byId(k); if (n) n.value = ''; });
          renderPresetSelector();
          renderAdvancedConfig();
          setText('status', '自定义测速源已添加');
        }).catch(function (err) { showError(err.message); }).finally(function () { addCs.disabled = false; });
      });
    }
  }

  bindEvents();
  loadAll();
})();
