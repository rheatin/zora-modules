import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uiPath = path.resolve(__dirname, '../ui/index.js');
const htmlPath = path.resolve(__dirname, '../ui/index.html');
const source = fs.readFileSync(uiPath, 'utf8');
const html = fs.readFileSync(htmlPath, 'utf8');

// Static CSP contract checks on index.html.
assert.match(html, /data-zora-module="zora\.game\.boost"/, 'declares zora.game.boost module attribute');
assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i, 'must not contain inline <script>');
assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'must not contain inline event handlers');
assert.doesNotMatch(html, /\.svg\b/i, 'must not reference .svg assets');

function makeElement() {
  const el = {
    tagName: 'DIV',
    className: '',
    textContent: '',
    value: '',
    placeholder: '',
    type: '',
    checked: false,
    hidden: false,
    disabled: false,
    firstChild: null,
    children: [],
    appendChild(child) {
      this.children.push(child);
      this.firstChild = this.children[0] || null;
      return child;
    },
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      this.firstChild = this.children[0] || null;
      return child;
    },
    addEventListener() {}
  };
  return el;
}

const elements = new Map();
function byId(id) {
  if (!elements.has(id)) elements.set(id, makeElement());
  return elements.get(id);
}

const listeners = {};
const timers = new Map();
let timerSeq = 0;
const ctx = {
  console,
  Promise,
  Object,
  Array,
  String,
  Number,
  Date,
  Math,
  Error,
  isFinite,
  setTimeout(fn, ms) {
    const id = ++timerSeq;
    timers.set(id, { fn: () => { timers.delete(id); fn(); }, ms });
    return id;
  },
  clearTimeout(id) { timers.delete(id); },
  setInterval() { return ++timerSeq; },
  clearInterval() {},
  document: {
    documentElement: { setAttribute() {} },
    getElementById: byId,
    createElement: makeElement,
    addEventListener(type, fn) { listeners['doc:' + type] = fn; }
  }
};
ctx.window = ctx;
ctx.parent = ctx;
ctx.addEventListener = function (type, fn) { listeners['win:' + type] = fn; };
ctx.postMessage = function (msg) {
  const handler = listeners['win:message'];
  if (!handler) return;
  assert.equal(msg.type, 'zora-module-request');
  assert.equal(msg.moduleId, 'zora.game.boost');
  let data;
  if (msg.action === 'live') {
    data = {
      success: true,
      id: 'zora.game.boost',
      action: 'live',
      data: {
        ok: true,
        ts: 1798625000,
        enabled: true,
        auto_tag_ef: true,
        wan_iface: 'pppoe-wan',
        nft_status: 'active',
        qos_consumer: {
          kind: 'qosmate',
          active: true,
          detail: 'QoSmate (HFSC+CAKE · EF → 1:11)'
        },
        ef_packets: 1240,
        ef_bytes: 186400,
        active_flows: [{
          src_ip: '192.168.1.10',
          dst_ip: '101.226.10.5',
          dst_subnet: '101.226.10.0/24',
          dport: 10086,
          sport: 54321,
          tx_pps: 32.5,
          rx_pps: 41.2,
          tx_avg: 96,
          rx_avg: 184,
          rx_tx_ratio: 1.92,
          tx_packets: 650,
          rx_packets: 824,
          tx_bytes: 62400,
          rx_bytes: 151616,
          duration_s: 20,
          is_sibling: false,
          fast_path: true,
          label: 'Honor of Kings',
          ef_tagged: true
        }],
        recent_sessions: []
      }
    };
  } else if (msg.action === 'config_get') {
    data = {
      success: true,
      id: 'zora.game.boost',
      action: 'config_get',
      data: {
        ok: true,
        config: {
          enabled: true,
          auto_tag_ef: true,
          wan_iface: 'auto',
          resolved_wan_iface: 'pppoe-wan',
          target_ips: ['192.168.1.10']
        }
      }
    };
  } else if (msg.action === 'learned_list') {
    data = {
      success: true,
      id: 'zora.game.boost',
      action: 'learned_list',
      data: {
        ok: true,
        items: [{
          id: 'sig-1',
          subnet: '101.226.10.0/24',
          port_min: 10080,
          port_max: 10090,
          label: 'Honor of Kings',
          excluded: false,
          hits: 4,
          first_seen: 1798620000,
          last_seen: 1798625000,
          sample_tx_avg: 96,
          sample_rx_avg: 184
        }]
      }
    };
  } else {
    data = {
      success: true,
      id: 'zora.game.boost',
      action: 'sessions_list',
      data: {
        ok: true,
        items: [{
          id: 'sess-1',
          src_ip: '192.168.1.10',
          dst_ip: '101.226.10.5',
          dst_subnet: '101.226.10.0/24',
          dport: 10086,
          label: 'Honor of Kings',
          started_at: 1798624000,
          ended_at: 1798624900,
          duration_s: 900,
          peak_tx_pps: 38,
          peak_rx_pps: 45,
          tx_avg: 96,
          rx_avg: 184,
          tx_packets: 28000,
          rx_packets: 35000,
          tx_bytes: 2688000,
          rx_bytes: 6440000,
          sibling_count: 1,
          ef_tagged: true
        }]
      }
    };
  }
  handler({ source: ctx.parent, data: { type: 'zora-module-response', requestId: msg.requestId, ok: true, data } });
};
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(source, ctx, { filename: uiPath });

const ui = ctx.window.ZoraGameBoostUI;
assert.ok(ui, 'UI export present');
assert.equal(ui.REQUEST_TIMEOUT_MS, 15000);

// 1. Direct payload and broker envelope unwrapping.
const direct = { ok: true, active_flows: [{ src_ip: '192.168.1.10' }] };
assert.equal(ui.payloadOf(direct), direct);
const envelope = { success: true, id: 'zora.game.boost', action: 'live', data: direct };
assert.equal(ui.payloadOf(envelope), direct);

// 2. Refresh must unwrap all 4 broker envelopes cleanly.
await ui.refresh();
const state = ui.getState();
assert.equal(state.live.wan_iface, 'pppoe-wan');
assert.equal(state.live.qos_consumer.kind, 'qosmate');
assert.equal(state.live.qos_consumer.active, true);
assert.equal(byId('nft-pill').className, 'gb-pill is-ok');
assert.match(byId('qos-pill').textContent, /QoSmate/);
assert.equal(byId('qos-pill').className, 'gb-pill is-ok');
assert.equal(byId('qos-mechanism').children.length, 2);
assert.equal(state.live.active_flows.length, 1);
assert.equal(state.live.active_flows[0].ef_tagged, true);
assert.equal(state.config.resolved_wan_iface, 'pppoe-wan');
assert.deepEqual(Array.from(state.config.target_ips), ['192.168.1.10']);
assert.equal(state.learned.length, 1);
assert.equal(state.learned[0].id, 'sig-1');
assert.equal(state.sessions.length, 1);
assert.equal(state.sessions[0].id, 'sess-1');
assert.equal(timers.size, 0, 'resolved requests clear all timers');

// 3. Out-of-order request/response correlation and error rejection.
const sent = [];
ctx.postMessage = function (msg) { sent.push(msg); };
const reqA = ui.request('live', {});
const reqB = ui.request('config_get', {});
assert.equal(sent.length, 2);
assert.notEqual(sent[0].requestId, sent[1].requestId);
const handler = listeners['win:message'];
// Reply to B first (ok), then A (error).
handler({ source: ctx.parent, data: { type: 'zora-module-response', requestId: sent[1].requestId, ok: true, data: { ok: true, marker: 'B' } } });
handler({ source: ctx.parent, data: { type: 'zora-module-response', requestId: sent[0].requestId, ok: false, error: 'backend busy' } });
assert.equal((await reqB).marker, 'B');
await assert.rejects(reqA, /backend busy/);
assert.equal(timers.size, 0, 'correlated responses clear all timers');

// 4. Dropped reply must time out and clear pending state instead of hanging.
ctx.postMessage = function () {};
const pendingReq = ui.request('live', {});
assert.equal(timers.size >= 1, true, 'request scheduled timeout');
const timerEntry = [...timers.values()].find((t) => t.ms === ui.REQUEST_TIMEOUT_MS);
assert.ok(timerEntry, 'timeout uses configured duration');
timerEntry.fn();
await assert.rejects(pendingReq, /timed out/);
assert.equal(timers.size, 0, 'timeout cleared from timer map');

console.log('ui_bridge_ok');
