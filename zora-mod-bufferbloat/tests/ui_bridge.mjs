import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const modRoot = path.resolve(__dirname, '..');
const uiPath = path.resolve(__dirname, '../ui/index.js');
const htmlPath = path.resolve(__dirname, '../ui/index.html');
const cssPath = path.resolve(__dirname, '../ui/style.css');
const source = fs.readFileSync(uiPath, 'utf8');
const html = fs.readFileSync(htmlPath, 'utf8');
const css = fs.readFileSync(cssPath, 'utf8');

// 1. Static CSP & asset contract checks.
assert.match(html, /data-zora-module="zora\.bufferbloat"/, 'declares zora.bufferbloat module attribute');
assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i, 'must not contain inline <script>');
assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'must not contain inline event handlers');
assert.doesNotMatch(html, /\.svg\b/i, 'must not reference .svg assets');
assert.doesNotMatch(source, /\.\s*innerHTML\b/, 'ui/index.js must not use .innerHTML');
assert.doesNotMatch(css, /\.svg\b/i, 'ui/style.css must not reference .svg assets');

// Ensure no standalone .svg files exist anywhere in zora-mod-bufferbloat (excluding target/).
function walkNoSvg(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'target' || entry.name === '.git') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkNoSvg(full);
    else assert.ok(!entry.name.toLowerCase().endsWith('.svg'), `standalone SVG file forbidden: ${full}`);
  }
}
walkNoSvg(modRoot);

function makeElement(tag = 'DIV') {
  const listeners = {};
  const attrs = {};
  const el = {
    tagName: String(tag).toUpperCase(),
    className: '',
    textContent: '',
    value: '',
    placeholder: '',
    type: '',
    checked: false,
    hidden: false,
    disabled: false,
    selected: false,
    style: {},
    attrs,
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
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k] ?? null; },
    addEventListener(type, fn) {
      (listeners[type] ||= []).push(fn);
    },
    trigger(type, ev = {}) {
      for (const fn of listeners[type] || []) fn(ev);
    }
  };
  return el;
}

const elements = new Map();
function byId(id) {
  if (!elements.has(id)) elements.set(id, makeElement());
  return elements.get(id);
}

const winListeners = {};
const docListeners = {};
const rootAttrs = {};
const seenActions = [];

const sampleRecordA = {
  id: 'bb-1001',
  ts: 1798625000,
  source_id: 'apple_cn',
  source_name: 'Apple CDN (国内直连推荐)',
  grade: 'C',
  worst_delta_ms: 82.4,
  idle: { samples: 15, min_ms: 19.8, p50_ms: 21.5, p95_ms: 24.1, avg_ms: 21.8, max_ms: 25.0, jitter_ms: 1.2 },
  rpm_idle: 2752,
  rpm_loaded: 576,
  download: {
    status: 'ok', bytes: 800000000, duration_ms: 8000, mbps_avg: 800.0, mbps_peak: 860.5,
    latency: { samples: 40, min_ms: 40.0, p50_ms: 103.9, p95_ms: 145.0, avg_ms: 104.2, max_ms: 162.0, jitter_ms: 18.3 },
    delta_ms: 82.4, rpm: 576, saturated: true
  },
  upload: {
    status: 'skipped', reason: '未配置上传压测源', bytes: 0, duration_ms: 0, mbps_avg: 0, mbps_peak: 0,
    latency: { samples: 0, min_ms: 0, p50_ms: 0, p95_ms: 0, avg_ms: 0, max_ms: 0, jitter_ms: 0 },
    delta_ms: 0, rpm: 0, saturated: null
  },
  upload_skipped: true,
  saturation_warning: false,
  warnings: ['上传阶段已跳过（未配置上传 URL），评级仅反映下载队列。'],
  advice: ['下行满载延迟膨胀 +82.4ms，建议将 QoSmate/SQM 下行整形带宽调至实测峰值的 85%–90%。'],
  note: '关 SQM',
  triggered_by: 'manual',
  samples: [
    { t_ms: 200, phase: 'idle', rtt_ms: 21.5, mbps: 0 },
    { t_ms: 3400, phase: 'download', rtt_ms: 103.9, mbps: 810.0 }
  ]
};

const sampleRecordB = {
  ...sampleRecordA,
  id: 'bb-1002',
  ts: 1798625600,
  grade: 'A+',
  worst_delta_ms: 3.1,
  rpm_loaded: 2410,
  download: { ...sampleRecordA.download, mbps_avg: 785.0, mbps_peak: 820.0, delta_ms: 3.1, rpm: 2410 },
  warnings: [],
  advice: ['当前队列控制良好，无需下调整形带宽。'],
  note: 'cake 90%'
};

let isRunning = false;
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
  confirm() { return true; },
  setTimeout(fn) { return 1; },
  clearTimeout() {},
  setInterval() { return 1; },
  clearInterval() {},
  document: {
    documentElement: {
      setAttribute(k, v) { rootAttrs[k] = String(v); }
    },
    getElementById: byId,
    createElement: makeElement,
    createElementNS(_ns, tag) { return makeElement(tag); },
    addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); }
  }
};
ctx.window = ctx;
ctx.parent = ctx;
ctx.addEventListener = function (type, fn) { (winListeners[type] ||= []).push(fn); };
ctx.postMessage = function (msg) {
  assert.equal(msg.type, 'zora-module-request');
  assert.equal(msg.moduleId, 'zora.bufferbloat');
  seenActions.push(msg.action);

  let data;
  if (msg.action === 'config_get') {
    data = {
      success: true,
      id: 'zora.bufferbloat',
      action: 'config_get',
      data: {
        ok: true,
        config: {
          preset_id: 'apple_cn',
          custom_sources: [],
          reference_dl_mbps: 930,
          reference_ul_mbps: 93,
          concurrency: 4,
          dl_max_mb: 1024,
          ul_max_mb: 256,
          schedule_enabled: false,
          schedule_hour: 4,
          cooldown_min: 360
        },
        presets: [
          {
            id: 'apple_cn',
            name: 'Apple CDN (国内直连推荐)',
            download_url: 'https://mensura.cdn-apple.com/api/v1/gm/large',
            upload_url: '',
            probe_url: 'https://connectivitycheck.platform.hicloud.com/generate_204',
            note: '默认开箱即用，4 并发可打满千兆',
            proxy_warning: null
          },
          {
            id: 'cloudflare',
            name: 'Cloudflare Speed (海外)',
            download_url: 'https://speed.cloudflare.com/__down?bytes=25000000',
            upload_url: '',
            probe_url: 'https://connectivitycheck.platform.hicloud.com/generate_204',
            note: '海外节点',
            proxy_warning: '国内直连可能跑不满或命中代理，测的是节点而非宽带。'
          }
        ]
      }
    };
  } else if (msg.action === 'live') {
    data = {
      success: true,
      id: 'zora.bufferbloat',
      action: 'live',
      data: {
        ok: true,
        running: isRunning,
        job_id: isRunning ? 'bb-live-1' : null,
        phase: isRunning ? 'download' : 'done',
        progress_pct: isRunning ? 45 : 100,
        source_id: 'apple_cn',
        source_name: 'Apple CDN (国内直连推荐)',
        current_rtt_ms: 24.6,
        current_mbps: 785.0,
        samples: sampleRecordB.samples,
        last_result: sampleRecordB
      }
    };
  } else if (msg.action === 'history') {
    data = {
      success: true,
      id: 'zora.bufferbloat',
      action: 'history',
      data: { ok: true, count: 2, max: 90, items: [sampleRecordB, sampleRecordA] }
    };
  } else if (msg.action === 'run_start') {
    isRunning = true;
    data = { success: true, id: 'zora.bufferbloat', action: 'run_start', data: { ok: true, job_id: 'bb-live-1' } };
  } else if (msg.action === 'run_cancel') {
    isRunning = false;
    data = { success: true, id: 'zora.bufferbloat', action: 'run_cancel', data: { ok: true, cancelled: true } };
  } else if (msg.action === 'history_note') {
    data = { success: true, id: 'zora.bufferbloat', action: 'history_note', data: { ok: true } };
  } else {
    data = { success: true, id: 'zora.bufferbloat', action: msg.action, data: { ok: true } };
  }

  for (const fn of winListeners.message || []) {
    fn({ source: ctx, data: { type: 'zora-module-response', requestId: msg.requestId, ok: true, data } });
  }
};

vm.runInNewContext(source, ctx, { filename: 'ui/index.js' });

// Wait for initial Promise microtasks to settle.
await new Promise((r) => setImmediate(r));
await new Promise((r) => setImmediate(r));

assert.ok(seenActions.includes('config_get'), 'initializes via config_get');
assert.ok(seenActions.includes('live'), 'initializes via live');
assert.ok(seenActions.includes('history'), 'initializes via history');
assert.equal(byId('grade-badge').textContent, 'A+', 'renders Waveform grade badge');
assert.equal(byId('history-count').textContent, '2 / 90', 'renders 90-item rolling history count');
assert.equal(byId('chart-host').hidden, false, 'renders inline SVG waveform chart');
assert.equal(byId('chart-host').children[0]?.tagName, 'SVG', 'chart host contains inline SVG element');
assert.equal(byId('history-body').children.length, 2, 'renders both history rows');

// Test zora-theme sync.
for (const fn of winListeners.message || []) {
  fn({ source: ctx, data: { type: 'zora-theme', mode: 'dark' } });
}
assert.equal(rootAttrs['data-theme'], 'dark', 'applies dark theme via postMessage');

// Test start & cancel buttons.
byId('start-btn').trigger('click');
await new Promise((r) => setImmediate(r));
assert.ok(seenActions.includes('run_start'), 'clicking start dispatches run_start');

byId('cancel-btn').trigger('click');
await new Promise((r) => setImmediate(r));
assert.ok(seenActions.includes('run_cancel'), 'clicking cancel dispatches run_cancel');

// Test Cloudflare preset warning visibility.
byId('preset-select').value = 'cloudflare';
byId('preset-select').trigger('change');
assert.equal(byId('warnings').hidden, false, 'shows Cloudflare proxy warning banner');

console.log('ui_bridge.mjs PASS: CSP, zero-SVG, grade/chart/history, run_start/run_cancel, theme & warnings verified.');
