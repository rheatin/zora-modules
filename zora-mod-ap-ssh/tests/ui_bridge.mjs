import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uiPath = path.resolve(__dirname, '../ui/index.js');
const source = fs.readFileSync(uiPath, 'utf8');

function makeElement() {
  const el = {
    tagName: 'DIV',
    className: '',
    textContent: '',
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
  Error,
  isFinite,
  setTimeout(fn, ms) {
    const id = ++timerSeq;
    timers.set(id, { fn: () => { timers.delete(id); fn(); }, ms });
    return id;
  },
  clearTimeout(id) { timers.delete(id); },
  document: {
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
  const data = msg.action === 'ap_list'
    ? { success: true, id: 'zora.ap.ssh', action: 'ap_list', data: { aps: [{ id: 'ap1', name: 'AP1', host: '192.0.2.10', driver: 'qca_wlanconfig' }], count: 1, fixture_mode: false } }
    : msg.action === 'ap_health'
      ? { success: true, id: 'zora.ap.ssh', action: 'ap_health', data: { aps: [{ ap_id: 'ap1', status: 'online', driver: 'qca_wlanconfig' }], count: 1 } }
      : msg.action === 'ap_radios'
        ? { success: true, id: 'zora.ap.ssh', action: 'ap_radios', data: { radios: [], count: 0 } }
        : { success: true, id: 'zora.ap.ssh', action: 'ap_stations', data: { stations: [], count: 0 } };
  handler({ source: ctx.parent, data: { type: 'zora-module-response', requestId: msg.requestId, ok: true, data } });
};
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(source, ctx, { filename: uiPath });

const ui = ctx.window.ZoraApSshUI;
assert.ok(ui, 'UI export present');
assert.equal(ui.REQUEST_TIMEOUT_MS, 15000);

// Direct payload and broker envelope unwrapping.
const direct = { aps: [{ id: 'ap1' }] };
assert.equal(ui.payloadOf(direct), direct);
const envelope = { success: true, id: 'zora.ap.ssh', action: 'ap_list', data: direct };
assert.equal(ui.payloadOf(envelope), direct);

// Refresh must unwrap broker envelopes before reading .aps/.radios/.stations.
await ui.refresh();
const state = ui.getState();
assert.equal(state.aps.length, 1);
assert.equal(state.aps[0].id, 'ap1');
assert.equal(state.health.length, 1);
assert.equal(state.health[0].ap_id, 'ap1');

// A dropped reply must time out and clear pending state instead of hanging.
ctx.postMessage = function () {};
const pendingReq = ui.request('ap_list', {});
assert.equal(timers.size >= 1, true, 'request scheduled timeout');
const timerEntry = [...timers.values()].find((t) => t.ms === ui.REQUEST_TIMEOUT_MS);
assert.ok(timerEntry, 'timeout uses configured duration');
timerEntry.fn();
await assert.rejects(pendingReq, /timed out/);
assert.equal(timers.size, 0, 'timeout cleared from timer map');

console.log('ui_bridge_ok');
