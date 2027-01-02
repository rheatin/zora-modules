//! Zora L2 remote standalone WAN bufferbloat benchmark module (`zora.bufferbloat`).
//!
//! Read actions: `status`, `live`, `history`, `config_get`, `ui_schema`, `speedtest_discover`.
//! Write actions: `run_start`, `run_cancel`, `config_set`, `history_note`,
//! `history_delete`, `history_clear`.
//!
//! Transport is the `zora-module` L2 UDS wire protocol: 4-byte big-endian length
//! plus UTF-8 JSON frames (`hello`, `status`, `read`, `write`, `stop`).
//!
//! State (`config.json`, `history.json`) is persisted atomically inside one flat
//! confined data directory (`ConfinedDir`), zero root / zero `CAP_NET_RAW` / zero
//! firewall mutation.

pub mod dscp;
pub mod engine;
pub mod http;
pub mod speedtest;

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use zora_module::{
    authorize_read, authorize_write, read_frame_opt, write_frame, ConfinedDir, ErrorCode,
    ModuleContext, ModuleError, ModuleKind, ModuleManifest, WireRequest, WireResponse, ZoraModule,
    L2_PROTOCOL_VERSION,
};

use crate::engine::{
    builtin_presets, execute_benchmark, normalize_preset_id, normalize_test_mode, now_unix_secs,
    timing_for_mode, BufferbloatConfig, BufferbloatRunRecord, CustomSource, LiveRunState,
    RunTiming, ScenarioScores, MAX_CUSTOM_SOURCES, MAX_HISTORY, MAX_NOTE_CHARS, MAX_WARMUP_MS,
};
use crate::http::ParsedUrl;

pub const MODULE_ID: &str = "zora.bufferbloat";
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MANIFEST_JSON: &str = include_str!("../manifest.json");

const CONFIG_FILE: &str = "config.json";
const CONFIG_TMP: &str = "config.json.tmp";
const HISTORY_FILE: &str = "history.json";
const HISTORY_TMP: &str = "history.json.tmp";

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_HISTORY_BYTES: usize = 4 * 1024 * 1024;
const SCHED_POLL_SLICE_MS: u64 = 250;

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parsed bundled manifest.
pub fn module_manifest() -> ModuleManifest {
    serde_json::from_str(MANIFEST_JSON)
        .expect("bundled zora.bufferbloat manifest must be valid JSON")
}

/// Runtime options supplied by CLI or unit tests.
#[derive(Debug, Clone)]
pub struct BufferbloatRuntimeConfig {
    /// Module root or `<root>/data` directory (normalized flat — never `data/data/`).
    pub data_dir: PathBuf,
    /// Optional timing override (used by unit tests for fast deterministic loopback benchmarks).
    pub timing_override: Option<RunTiming>,
}

impl BufferbloatRuntimeConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            timing_override: None,
        }
    }

    pub fn with_timing(mut self, timing: RunTiming) -> Self {
        self.timing_override = Some(timing);
        self
    }
}

/// Normalize `--data-dir` so both `/etc/zora/modules/zora.bufferbloat` and
/// `/etc/zora/modules/zora.bufferbloat/data` resolve to the same flat `.../data`
/// directory with `0700` permissions and owner/non-symlink verification.
pub fn resolve_storage_dir(input: &Path) -> Result<PathBuf, ModuleError> {
    let uid = unsafe { libc::getuid() };
    let ends_with_data = input.file_name() == Some(OsStr::new("data"));

    let ensure_dir = |dir: &Path, recursive: bool| -> Result<PathBuf, ModuleError> {
        let mut created = false;
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ModuleError::eacces(format!(
                        "module data directory {} must be a real directory",
                        dir.display()
                    )));
                }
                if meta.uid() != uid {
                    return Err(ModuleError::eacces(format!(
                        "module data directory {} must be owned by current uid",
                        dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(recursive).mode(0o700);
                builder
                    .create(dir)
                    .map_err(|e| ModuleError::from_io("create module data dir", e))?;
                created = true;
            }
            Err(e) => return Err(ModuleError::from_io("stat module data dir", e)),
        }
        let canon = fs::canonicalize(dir)
            .map_err(|e| ModuleError::from_io("canonicalize module data dir", e))?;
        if created {
            let _ = fs::set_permissions(&canon, fs::Permissions::from_mode(0o700));
        }
        Ok(canon)
    };

    let storage = if ends_with_data {
        ensure_dir(input, true)?
    } else {
        let root_canon = ensure_dir(input, true)?;
        ensure_dir(&root_canon.join("data"), false)?
    };
    fs::set_permissions(&storage, fs::Permissions::from_mode(0o700))
        .map_err(|e| ModuleError::from_io("chmod storage dir 0700", e))?;
    Ok(storage)
}

fn read_json_confined<T: DeserializeOwned>(
    confined: &ConfinedDir,
    rel: &str,
    max_bytes: usize,
) -> Result<Option<T>, ModuleError> {
    match confined.open_read(rel) {
        Ok(file) => {
            if let Ok(meta) = file.metadata() {
                if meta.len() > max_bytes as u64 {
                    return Err(ModuleError::einval(format!(
                        "{rel} exceeds {max_bytes} byte cap"
                    )));
                }
            }
            let mut limited = file.take((max_bytes + 1) as u64);
            let mut bytes = Vec::new();
            limited
                .read_to_end(&mut bytes)
                .map_err(|e| ModuleError::from_io(&format!("read {rel}"), e))?;
            if bytes.len() > max_bytes {
                return Err(ModuleError::einval(format!(
                    "{rel} exceeds {max_bytes} byte cap"
                )));
            }
            let parsed = serde_json::from_slice(&bytes)
                .map_err(|e| ModuleError::einval(format!("parse {rel}: {e}")))?;
            Ok(Some(parsed))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ModuleError::from_io(&format!("open {rel}"), err)),
    }
}

fn write_json_atomic_confined<T: Serialize>(
    confined: &ConfinedDir,
    storage_dir: &Path,
    rel: &str,
    tmp_rel: &str,
    value: &T,
    max_bytes: usize,
) -> Result<(), ModuleError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| ModuleError::eio(format!("serialize {rel}: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(ModuleError::einval(format!(
            "{rel} exceeds {max_bytes} byte cap"
        )));
    }
    let dst = storage_dir.join(rel);
    if let Ok(meta) = fs::symlink_metadata(&dst) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ModuleError::eacces(format!(
                "{rel} must be a regular file (symlinks rejected)"
            )));
        }
    }
    let mut file = confined
        .open_write(tmp_rel)
        .map_err(|e| ModuleError::from_io(&format!("open {tmp_rel}"), e))?;
    file.write_all(&bytes)
        .map_err(|e| ModuleError::from_io(&format!("write {tmp_rel}"), e))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| ModuleError::from_io(&format!("chmod {tmp_rel} 0600"), e))?;
    file.sync_all()
        .map_err(|e| ModuleError::from_io(&format!("sync {tmp_rel}"), e))?;
    drop(file);
    let src = storage_dir.join(tmp_rel);
    fs::rename(&src, &dst).map_err(|e| ModuleError::from_io(&format!("rename {rel}"), e))?;
    Ok(())
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_custom_sources(raw: &[CustomSource]) -> Result<Vec<CustomSource>, ModuleError> {
    if raw.len() > MAX_CUSTOM_SOURCES {
        return Err(ModuleError::einval(format!(
            "custom_sources exceeds max {MAX_CUSTOM_SOURCES}"
        )));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = std::collections::HashSet::new();
    for (idx, item) in raw.iter().enumerate() {
        let id = if item.id.trim().is_empty() {
            format!("custom_{}", idx + 1)
        } else {
            item.id.trim().to_string()
        };
        if !is_safe_id(&id) {
            return Err(ModuleError::einval(format!(
                "invalid custom source id '{id}'"
            )));
        }
        if !seen.insert(id.clone()) {
            return Err(ModuleError::einval(format!(
                "duplicate custom source id '{id}'"
            )));
        }
        let name = sanitize_text(&item.name, 64);
        if name.is_empty() {
            return Err(ModuleError::einval(format!(
                "custom source '{id}' requires a non-empty name"
            )));
        }
        let probe_url = item.probe_url.trim().to_string();
        ParsedUrl::parse(&probe_url)
            .map_err(|e| ModuleError::einval(format!("custom source '{id}' probe_url: {e}")))?;
        let download_url = item.download_url.trim().to_string();
        if !download_url.is_empty() {
            ParsedUrl::parse(&download_url).map_err(|e| {
                ModuleError::einval(format!("custom source '{id}' download_url: {e}"))
            })?;
        }
        let upload_url = item.upload_url.trim().to_string();
        if !upload_url.is_empty() {
            ParsedUrl::parse(&upload_url).map_err(|e| {
                ModuleError::einval(format!("custom source '{id}' upload_url: {e}"))
            })?;
        }
        if download_url.is_empty() && upload_url.is_empty() {
            return Err(ModuleError::einval(format!(
                "custom source '{id}' must specify at least download_url or upload_url"
            )));
        }
        out.push(CustomSource {
            id,
            name,
            download_url,
            upload_url,
            probe_url,
        });
    }
    Ok(out)
}

#[allow(deprecated)]
fn local_day_and_hour(ts: u64) -> (String, u8) {
    let t = ts as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::localtime_r(&t, &mut tm) };
    if ptr.is_null() {
        return ("1970-01-01".to_string(), 0);
    }
    let day = format!(
        "{:04}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday
    );
    (day, tm.tm_hour.clamp(0, 23) as u8)
}

struct SharedState {
    config: BufferbloatConfig,
    history: Vec<BufferbloatRunRecord>,
    confined: Option<ConfinedDir>,
    storage_dir: Option<PathBuf>,
    requests: u64,
    last_scheduled_day: String,
    active_cancel: Option<Arc<AtomicBool>>,
    active_thread: Option<JoinHandle<()>>,
}

impl SharedState {
    fn persist_config(&self) -> Result<(), ModuleError> {
        let (Some(ref c), Some(ref dir)) = (&self.confined, &self.storage_dir) else {
            return Ok(());
        };
        write_json_atomic_confined(c, dir, CONFIG_FILE, CONFIG_TMP, &self.config, MAX_CONFIG_BYTES)
    }

    fn persist_history(&self) -> Result<(), ModuleError> {
        let (Some(ref c), Some(ref dir)) = (&self.confined, &self.storage_dir) else {
            return Ok(());
        };
        write_json_atomic_confined(
            c,
            dir,
            HISTORY_FILE,
            HISTORY_TMP,
            &self.history,
            MAX_HISTORY_BYTES,
        )
    }

    fn push_record(&mut self, rec: BufferbloatRunRecord) {
        self.history.insert(0, rec);
        if self.history.len() > MAX_HISTORY {
            self.history.truncate(MAX_HISTORY);
        }
        let _ = self.persist_history();
    }
}

pub struct BufferbloatModule {
    manifest: ModuleManifest,
    runtime_cfg: BufferbloatRuntimeConfig,
    started_at: Option<Instant>,
    state: Arc<Mutex<SharedState>>,
    live: Arc<Mutex<LiveRunState>>,
    sched_stop: Arc<AtomicBool>,
    sched_thread: Option<JoinHandle<()>>,
}

impl BufferbloatModule {
    pub fn new(runtime_cfg: BufferbloatRuntimeConfig) -> Self {
        Self {
            manifest: module_manifest(),
            runtime_cfg,
            started_at: None,
            state: Arc::new(Mutex::new(SharedState {
                config: BufferbloatConfig::default(),
                history: Vec::new(),
                confined: None,
                storage_dir: None,
                requests: 0,
                last_scheduled_day: String::new(),
                active_cancel: None,
                active_thread: None,
            })),
            live: Arc::new(Mutex::new(LiveRunState::default())),
            sched_stop: Arc::new(AtomicBool::new(false)),
            sched_thread: None,
        }
    }

    fn spawn_run(
        state_arc: &Arc<Mutex<SharedState>>,
        live_arc: &Arc<Mutex<LiveRunState>>,
        timing_override: Option<RunTiming>,
        source_override: Option<&str>,
        mode_override: Option<&str>,
        triggered_by: &str,
    ) -> Result<Value, ModuleError> {
        let mut st = state_arc.lock().unwrap_or_else(|e| e.into_inner());
        {
            let lv = live_arc.lock().unwrap_or_else(|e| e.into_inner());
            if lv.running {
                return Err(ModuleError::einval("a bufferbloat benchmark is already running"));
            }
        }
        // Reap previous finished worker handle if any.
        if let Some(h) = st.active_thread.take() {
            let _ = h.join();
        }

        let source = st
            .config
            .resolve_source(source_override)
            .map_err(ModuleError::einval)?;
        let mut cfg = st.config.clone();
        let effective_mode = mode_override
            .map(normalize_test_mode)
            .unwrap_or_else(|| cfg.normalized_mode());
        cfg.test_mode = effective_mode.to_string();
        let timing = timing_override
            .unwrap_or_else(|| timing_for_mode(effective_mode, cfg.concurrency));

        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("bb_{}_{}", now_unix_secs(), seq);
        let cancel = Arc::new(AtomicBool::new(false));
        st.active_cancel = Some(Arc::clone(&cancel));

        {
            let mut lv = live_arc.lock().unwrap_or_else(|e| e.into_inner());
            *lv = LiveRunState {
                running: true,
                job_id: Some(job_id.clone()),
                test_mode: effective_mode.to_string(),
                phase: "idle".to_string(),
                progress_pct: 0,
                source_id: source.id.clone(),
                source_name: source.name.clone(),
                started_ts: now_unix_secs(),
                elapsed_ms: 0,
                current_rtt_ms: None,
                current_ef_rtt_ms: None,
                current_cs1_rtt_ms: None,
                current_mbps: 0.0,
                idle: None,
                download: None,
                upload: None,
                bidirectional: None,
                samples: Vec::new(),
                error: None,
                last_result: lv.last_result.clone(),
                dscp: None,
                scenarios: ScenarioScores::default(),
            };
        }

        let state_bg = Arc::clone(state_arc);
        let live_bg = Arc::clone(live_arc);
        let job_bg = job_id.clone();
        let source_bg = source.clone();
        let trig_bg = triggered_by.to_string();

        let handle = thread::spawn(move || {
            let res = execute_benchmark(
                job_bg,
                source_bg,
                cfg,
                timing,
                trig_bg,
                Arc::clone(&live_bg),
                Arc::clone(&cancel),
            );
            match res {
                Ok(rec) => {
                    {
                        let mut s = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        s.push_record(rec.clone());
                        s.active_cancel = None;
                    }
                    let mut lv = live_bg.lock().unwrap_or_else(|e| e.into_inner());
                    lv.running = false;
                    lv.test_mode = rec.test_mode.clone();
                    lv.phase = "done".to_string();
                    lv.progress_pct = 100;
                    lv.idle = Some(rec.idle.clone());
                    lv.download = Some(rec.download.clone());
                    lv.upload = Some(rec.upload.clone());
                    lv.bidirectional = rec.bidirectional.clone();
                    lv.dscp = Some(rec.dscp.clone());
                    lv.scenarios = rec.scenarios.clone();
                    lv.error = None;
                    lv.last_result = Some(rec);
                }
                Err(err) => {
                    let was_cancel = cancel.load(Ordering::Acquire) || err == "cancelled";
                    {
                        let mut s = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        s.active_cancel = None;
                    }
                    let mut lv = live_bg.lock().unwrap_or_else(|e| e.into_inner());
                    lv.running = false;
                    lv.phase = if was_cancel {
                        "cancelled".to_string()
                    } else {
                        "error".to_string()
                    };
                    lv.error = if was_cancel { None } else { Some(err) };
                }
            }
        });
        st.active_thread = Some(handle);

        Ok(json!({
            "ok": true,
            "job_id": job_id,
            "test_mode": effective_mode,
            "source_id": source.id,
            "source_name": source.name,
            "running": true,
        }))
    }

    fn cancel_active_run(&self) -> Value {
        let cancel_opt = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active_cancel.clone()
        };
        if let Some(flag) = cancel_opt {
            flag.store(true, Ordering::Release);
            json!({ "ok": true, "cancelled": true })
        } else {
            json!({ "ok": true, "cancelled": false })
        }
    }

    fn action_status(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let lv = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let latest = st.history.first();
        json!({
            "ok": true,
            "module_id": MODULE_ID,
            "version": MODULE_VERSION,
            "running": lv.running,
            "phase": lv.phase,
            "progress_pct": lv.progress_pct,
            "uptime_s": self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
            "requests": st.requests,
            "history_count": st.history.len(),
            "preset_id": st.config.preset_id,
            "test_mode": st.config.normalized_mode(),
            "schedule_enabled": st.config.schedule_enabled,
            "dscp_probe_enabled": st.config.dscp_probe_enabled,
            "latest_grade": latest.map(|r| r.grade.as_str()),
            "latest_ts": latest.map(|r| r.ts),
            "latest_rpm": latest.map(|r| r.rpm_loaded),
            "latest_test_mode": latest.map(|r| r.test_mode.as_str()),
            "latest_dscp_status": latest.map(|r| r.dscp.status.as_str()),
        })
    }

    fn action_live(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut lv = self.live.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if lv.last_result.is_none() {
            lv.last_result = st.history.first().cloned();
        }
        if lv.test_mode.is_empty() {
            lv.test_mode = st.config.normalized_mode().to_string();
        }
        if let (false, Some(r)) = (lv.running, lv.last_result.as_ref()) {
            if lv.bidirectional.is_none() {
                lv.bidirectional = r.bidirectional.clone();
            }
            if lv.dscp.is_none() {
                lv.dscp = Some(r.dscp.clone());
            }
            if lv.scenarios.gaming.level.is_empty() {
                lv.scenarios = r.scenarios.clone();
            }
        }
        let mut out = serde_json::to_value(&lv).unwrap_or_else(|_| json!({}));
        if let Some(obj) = out.as_object_mut() {
            obj.insert("ok".to_string(), json!(true));
            obj.insert("history_count".to_string(), json!(st.history.len()));
            obj.insert("preset_id".to_string(), json!(st.config.preset_id));
        }
        out
    }

    fn action_history(&self, params: &Value) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let limit = params
            .get("limit")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(MAX_HISTORY as u64)
            .clamp(1, MAX_HISTORY as u64) as usize;
        let include_samples = params
            .get("include_samples")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let items: Vec<Value> = st
            .history
            .iter()
            .take(limit)
            .map(|r| {
                let mut v = serde_json::to_value(r).unwrap_or_else(|_| json!({}));
                if let (false, Some(obj)) = (include_samples, v.as_object_mut()) {
                    obj.remove("samples");
                }
                v
            })
            .collect();
        json!({
            "ok": true,
            "count": st.history.len(),
            "max_items": MAX_HISTORY,
            "items": items,
        })
    }

    fn action_config_get(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "ok": true,
            "config": st.config,
            "presets": builtin_presets(),
        })
    }

    fn action_config_set(&self, params: &Value) -> Result<Value, ModuleError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = st.config.clone();

        if let Some(arr) = params.get("custom_sources") {
            let parsed: Vec<CustomSource> = serde_json::from_value(arr.clone())
                .map_err(|e| ModuleError::einval(format!("invalid custom_sources: {e}")))?;
            next.custom_sources = validate_custom_sources(&parsed)?;
        }

        if let Some(pid) = params.get("preset_id").and_then(Value::as_str) {
            let clean = pid.trim();
            if !clean.is_empty() {
                next.preset_id = clean.to_string();
            }
        }
        if !next.custom_sources.iter().any(|s| s.id == next.preset_id) {
            next.preset_id = normalize_preset_id(&next.preset_id).to_string();
        }
        if let Some(mode) = params.get("test_mode").and_then(Value::as_str) {
            next.test_mode = normalize_test_mode(mode).to_string();
        }
        // Validate that selected preset_id exists in builtins or custom_sources.
        next.resolve_source(None).map_err(ModuleError::einval)?;

        if let Some(v) = params.get("reference_dl_mbps") {
            next.reference_dl_mbps = parse_opt_positive_f64(v, 100_000.0)?;
        }
        if let Some(v) = params.get("reference_ul_mbps") {
            next.reference_ul_mbps = parse_opt_positive_f64(v, 100_000.0)?;
        }
        if let Some(n) = params.get("concurrency").and_then(Value::as_u64) {
            next.concurrency = (n as u8).clamp(1, 8);
        }
        if let Some(n) = params.get("dl_max_mb").and_then(Value::as_u64) {
            next.dl_max_mb = n.clamp(16, 4096);
        }
        if let Some(n) = params.get("ul_max_mb").and_then(Value::as_u64) {
            next.ul_max_mb = n.clamp(8, 2048);
        }
        if let Some(b) = params.get("schedule_enabled").and_then(Value::as_bool) {
            next.schedule_enabled = b;
        }
        if let Some(h) = params.get("schedule_hour").and_then(Value::as_u64) {
            if h > 23 {
                return Err(ModuleError::einval("schedule_hour must be 0..=23"));
            }
            next.schedule_hour = h as u8;
        }
        if let Some(cd) = params.get("cooldown_min").and_then(Value::as_u64) {
            next.cooldown_min = (cd as u32).clamp(60, 10_080);
        }
        if let Some(b) = params.get("dscp_probe_enabled").and_then(Value::as_bool) {
            next.dscp_probe_enabled = b;
        }
        if let Some(w) = params
            .get("warmup_ms")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        {
            next.warmup_ms = w.min(MAX_WARMUP_MS);
        }
        if let Some(v) = params.get("download_url_override") {
            next.download_url_override = parse_opt_url_override(v, "download_url_override")?;
        }
        if let Some(v) = params.get("upload_url_override") {
            next.upload_url_override = parse_opt_url_override(v, "upload_url_override")?;
        }
        if let Some(v) = params.get("probe_url_override") {
            next.probe_url_override = parse_opt_url_override(v, "probe_url_override")?;
        }

        // Re-validate final resolved source with overrides applied.
        next.resolve_source(None).map_err(ModuleError::einval)?;

        st.config = next;
        st.persist_config()?;
        Ok(json!({
            "ok": true,
            "config": st.config,
            "presets": builtin_presets(),
        }))
    }

    fn action_history_note(&self, params: &Value) -> Result<Value, ModuleError> {
        let id = params
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if id.is_empty() {
            return Err(ModuleError::einval("id is required"));
        }
        let note = sanitize_text(
            params.get("note").and_then(Value::as_str).unwrap_or(""),
            MAX_NOTE_CHARS,
        );
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.history.iter_mut().find(|r| r.id == id) else {
            return Err(ModuleError::einval("history record not found"));
        };
        rec.note = note.clone();
        st.persist_history()?;
        Ok(json!({ "ok": true, "id": id, "note": note }))
    }

    fn action_history_delete(&self, params: &Value) -> Result<Value, ModuleError> {
        let id = params
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if id.is_empty() {
            return Err(ModuleError::einval("id is required"));
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = st.history.len();
        st.history.retain(|r| r.id != id);
        if st.history.len() == before {
            return Err(ModuleError::einval("history record not found"));
        }
        st.persist_history()?;
        Ok(json!({ "ok": true, "count": st.history.len() }))
    }

    fn action_history_clear(&self) -> Result<Value, ModuleError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.history.clear();
        st.persist_history()?;
        let mut lv = self.live.lock().unwrap_or_else(|e| e.into_inner());
        lv.last_result = None;
        lv.bidirectional = None;
        lv.dscp = None;
        lv.scenarios = ScenarioScores::default();
        Ok(json!({ "ok": true, "count": 0 }))
    }

    fn action_ui_schema(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let lv = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let latest = lv.last_result.as_ref().or_else(|| st.history.first());
        let (status_pill, kpis) = if lv.running {
            (
                json!({
                    "text": format!("Testing {} ({}%)", lv.phase, lv.progress_pct),
                    "tone": "accent",
                }),
                vec![
                    json!({ "label": { "zh": "阶段", "en": "Phase" }, "value": lv.phase }),
                    json!({
                        "label": { "zh": "实时延迟", "en": "Live RTT" },
                        "value": lv.current_rtt_ms.map(|v| format!("{v:.1} ms")).unwrap_or_else(|| "—".to_string())
                    }),
                    json!({ "label": { "zh": "实时速率", "en": "Live Rate" }, "value": format!("{:.1} Mbps", lv.current_mbps) }),
                ],
            )
        } else if let Some(r) = latest {
            let tone = match r.grade.as_str() {
                "A+" | "A" => "ok",
                "B" | "C" => "warn",
                "D" | "F" => "danger",
                _ => "muted",
            };
            (
                json!({ "text": format!("Grade {}", r.grade), "tone": tone }),
                vec![
                    json!({ "label": { "zh": "空闲", "en": "Idle" }, "value": format!("{:.1} ms", r.idle.p50_ms) }),
                    json!({ "label": { "zh": "下行Δ", "en": "DL Δ" }, "value": format!("+{:.1} ms", r.download.delta_ms) }),
                    json!({ "label": { "zh": "RPM", "en": "RPM" }, "value": r.rpm_loaded.to_string() }),
                ],
            )
        } else {
            (
                json!({ "text": "Ready", "tone": "muted" }),
                vec![
                    json!({ "label": { "zh": "评级", "en": "Grade" }, "value": "—" }),
                    json!({ "label": { "zh": "历史", "en": "History" }, "value": "0" }),
                    json!({ "label": { "zh": "预设", "en": "Preset" }, "value": st.config.preset_id }),
                ],
            )
        };

        json!({
            "ok": true,
            "schema_version": 1,
            "module_id": MODULE_ID,
            "title": { "zh": "Bufferbloat 压测", "en": "Bufferbloat" },
            "badge": "L2 · Bufferbloat",
            "description": {
                "zh": "测量 WAN 空闲与满载下载/上传延迟膨胀，输出 Waveform A+~F 评级、Apple RPM 与 QoSmate/SQM 调参建议。",
                "en": "Measures WAN idle vs loaded download/upload latency, Waveform A+~F grade, Apple RPM, and QoSmate/SQM advice.",
            },
            "poll_sec": if lv.running { 1 } else { 15 },
            "card": {
                "widget_id": "bufferbloat",
                "def_w": 6,
                "def_h": 3,
                "status_pill": status_pill,
                "blocks": [
                    { "type": "kpi_row", "items": kpis }
                ],
            },
            "config": {
                "read_action": "ui_schema",
                "write_action": "config_set",
                "submit_label": { "zh": "保存配置", "en": "Save Settings" },
                "fields": [
                    {
                        "key": "test_mode",
                        "type": "select",
                        "label": { "zh": "压测模式", "en": "Test Mode" },
                        "value": st.config.normalized_mode(),
                        "options": [
                            {
                                "value": "standard",
                                "label": {
                                    "zh": "标准 · Waveform (5s+15s+15s)",
                                    "en": "Standard · Waveform (5s+15s+15s)"
                                }
                            },
                            {
                                "value": "rrul",
                                "label": {
                                    "zh": "深度 · RRUL 双向满载 (5s+12s+12s+10s · 三轨 DSCP)",
                                    "en": "Deep · RRUL Bidirectional (5s+12s+12s+10s · 3-Track DSCP)"
                                }
                            }
                        ],
                    },
                    {
                        "key": "preset_id",
                        "type": "text",
                        "label": { "zh": "默认测速源 ID", "en": "Preset Source ID" },
                        "value": st.config.preset_id,
                    },
                    {
                        "key": "schedule_enabled",
                        "type": "bool",
                        "label": { "zh": "每日低频定时自检", "en": "Daily Scheduled Test" },
                        "value": st.config.schedule_enabled,
                    },
                    {
                        "key": "dscp_probe_enabled",
                        "type": "bool",
                        "label": { "zh": "DSCP 优先队列探针 (EF / CS1)", "en": "DSCP Priority Probe (EF / CS1)" },
                        "value": st.config.dscp_probe_enabled,
                    },
                ],
                "sections": [],
            },
        })
    }
    fn action_speedtest_discover(&self, params: &Value) -> Value {
        let query = params
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("");
        let limit = params
            .get("limit")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            })
            .unwrap_or(8) as usize;
        crate::speedtest::discover_speedtest_nodes(query, limit)
    }

    pub fn read_action(&self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.requests = st.requests.saturating_add(1);
        }
        match action {
            "status" => Ok(self.action_status()),
            "live" => Ok(self.action_live()),
            "history" => Ok(self.action_history(params)),
            "config_get" => Ok(self.action_config_get()),
            "ui_schema" => Ok(self.action_ui_schema()),
            "speedtest_discover" => Ok(self.action_speedtest_discover(params)),
            other => Err(ModuleError::eacces(format!(
                "unknown read action '{other}'"
            ))),
        }
    }

    pub fn write_action(&mut self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.requests = st.requests.saturating_add(1);
        }
        match action {
            "run_start" => {
                let src = params.get("source_id").and_then(Value::as_str);
                let mode = params.get("test_mode").and_then(Value::as_str);
                Self::spawn_run(
                    &self.state,
                    &self.live,
                    self.runtime_cfg.timing_override,
                    src,
                    mode,
                    "manual",
                )
            }
            "run_cancel" => Ok(self.cancel_active_run()),
            "config_set" => self.action_config_set(params),
            "history_note" => self.action_history_note(params),
            "history_delete" => self.action_history_delete(params),
            "history_clear" => self.action_history_clear(),
            other => Err(ModuleError::eacces(format!(
                "unknown write action '{other}'"
            ))),
        }
    }
}

fn parse_opt_positive_f64(v: &Value, max_val: f64) -> Result<Option<f64>, ModuleError> {
    if v.is_null() {
        return Ok(None);
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() || t == "0" {
            return Ok(None);
        }
        let n: f64 = t
            .parse()
            .map_err(|_| ModuleError::einval("expected positive number"))?;
        if !n.is_finite() || n <= 0.0 || n > max_val {
            return Err(ModuleError::einval(format!(
                "bandwidth reference must be 0 or 1..={max_val}"
            )));
        }
        return Ok(Some(n));
    }
    if let Some(n) = v.as_f64() {
        if !n.is_finite() || n < 0.0 || n > max_val {
            return Err(ModuleError::einval(format!(
                "bandwidth reference must be 0 or 1..={max_val}"
            )));
        }
        return Ok(if n == 0.0 { None } else { Some(n) });
    }
    Err(ModuleError::einval("expected number or null"))
}

fn parse_opt_url_override(v: &Value, field: &str) -> Result<String, ModuleError> {
    if v.is_null() {
        return Ok(String::new());
    }
    let Some(s) = v.as_str() else {
        return Err(ModuleError::einval(format!(
            "{field} must be a string or null"
        )));
    };
    let clean = s.trim();
    if clean.is_empty() {
        return Ok(String::new());
    }
    ParsedUrl::parse(clean).map_err(|e| ModuleError::einval(format!("{field}: {e}")))?;
    Ok(clean.to_string())
}

impl ZoraModule for BufferbloatModule {
    fn id(&self) -> &str {
        MODULE_ID
    }

    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn start(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleError> {
        let storage_dir = resolve_storage_dir(&self.runtime_cfg.data_dir)?;
        let confined = ConfinedDir::open(&storage_dir)
            .map_err(|e| ModuleError::from_io("open confined module data dir", e))?;

        let mut cfg = read_json_confined::<BufferbloatConfig>(&confined, CONFIG_FILE, MAX_CONFIG_BYTES)?
            .unwrap_or_default();
        cfg.test_mode = normalize_test_mode(&cfg.test_mode).to_string();
        cfg.warmup_ms = cfg.warmup_ms.min(MAX_WARMUP_MS);
        let mut migrated_preset = false;
        if !cfg.custom_sources.iter().any(|s| s.id == cfg.preset_id.trim()) {
            let mapped = normalize_preset_id(&cfg.preset_id);
            if mapped != cfg.preset_id {
                cfg.preset_id = mapped.to_string();
                migrated_preset = true;
            }
        }
        let mut hist = read_json_confined::<Vec<BufferbloatRunRecord>>(
            &confined,
            HISTORY_FILE,
            MAX_HISTORY_BYTES,
        )?
        .unwrap_or_default();
        if hist.len() > MAX_HISTORY {
            hist.truncate(MAX_HISTORY);
        }

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.config = cfg;
            st.history = hist.clone();
            st.confined = Some(confined);
            st.storage_dir = Some(storage_dir);
            if migrated_preset {
                let _ = st.persist_config();
            }
        }
        {
            let mut lv = self.live.lock().unwrap_or_else(|e| e.into_inner());
            lv.last_result = hist.into_iter().next();
        }
        self.started_at = Some(Instant::now());

        // Spawn lightweight low-frequency scheduler thread (idle unless schedule_enabled=true).
        self.sched_stop.store(false, Ordering::Release);
        let stop = Arc::clone(&self.sched_stop);
        let state_bg = Arc::clone(&self.state);
        let live_bg = Arc::clone(&self.live);
        let timing_ov = self.runtime_cfg.timing_override;
        self.sched_thread = Some(thread::spawn(move || {
            let mut last_check = Instant::now() - Duration::from_secs(60);
            while !stop.load(Ordering::Acquire) {
                if last_check.elapsed() >= Duration::from_secs(30) {
                    last_check = Instant::now();
                    let should_run = {
                        let st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        let lv = live_bg.lock().unwrap_or_else(|e| e.into_inner());
                        if !st.config.schedule_enabled || lv.running {
                            false
                        } else {
                            let now = now_unix_secs();
                            let (day, hour) = local_day_and_hour(now);
                            let cooldown_s = (st.config.cooldown_min.max(60) as u64) * 60;
                            let last_ts = st.history.first().map(|r| r.ts).unwrap_or(0);
                            hour == st.config.schedule_hour
                                && st.last_scheduled_day != day
                                && now.saturating_sub(last_ts) >= cooldown_s
                        }
                    };
                    if should_run {
                        let (day, _) = local_day_and_hour(now_unix_secs());
                        {
                            let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                            st.last_scheduled_day = day;
                        }
                        let _ = Self::spawn_run(&state_bg, &live_bg, timing_ov, None, None, "schedule");
                    }
                }
                thread::sleep(Duration::from_millis(SCHED_POLL_SLICE_MS));
            }
        }));

        Ok(())
    }

    fn read(
        &mut self,
        action: &str,
        params: &Value,
        _ctx: &ModuleContext,
    ) -> Result<Value, ModuleError> {
        self.read_action(action, params)
    }

    fn write(
        &mut self,
        action: &str,
        params: &Value,
        _ctx: &ModuleContext,
    ) -> Result<Value, ModuleError> {
        self.write_action(action, params)
    }

    fn stop(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleError> {
        self.sched_stop.store(true, Ordering::Release);
        let _ = self.cancel_active_run();
        if let Some(h) = self.sched_thread.take() {
            let _ = h.join();
        }
        let active_h = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active_thread.take()
        };
        if let Some(h) = active_h {
            let _ = h.join();
        }
        self.started_at = None;
        Ok(())
    }
}

pub fn handle_request(module: &mut BufferbloatModule, req: &WireRequest) -> WireResponse {
    let manifest = module.manifest().clone();
    match req {
        WireRequest::Hello { protocol } => {
            if *protocol != L2_PROTOCOL_VERSION {
                return WireResponse::Error {
                    code: ErrorCode::Einval.as_str().to_string(),
                    message: format!(
                        "unsupported protocol version {protocol} (expected {L2_PROTOCOL_VERSION})"
                    ),
                };
            }
            WireResponse::Hello {
                protocol: L2_PROTOCOL_VERSION,
                id: manifest.id,
                version: manifest.version,
                kind: ModuleKind::L2,
                read_actions: manifest.read_actions,
                write_actions: manifest.write_actions,
            }
        }
        WireRequest::Status => {
            let details = module.action_status();
            WireResponse::Status {
                status: if module.started_at.is_some() {
                    "running"
                } else {
                    "ready"
                }
                .to_string(),
                details,
            }
        }
        WireRequest::Read { action, params } => {
            if let Err(err) = authorize_read(&manifest, action) {
                return WireResponse::from_error(&err);
            }
            match module.read_action(action, params) {
                Ok(data) => WireResponse::Read { data },
                Err(err) => WireResponse::from_error(&err),
            }
        }
        WireRequest::Write { action, params } => {
            if let Err(err) = authorize_write(&manifest, action) {
                return WireResponse::from_error(&err);
            }
            match module.write_action(action, params) {
                Ok(data) => WireResponse::Write { data },
                Err(err) => WireResponse::from_error(&err),
            }
        }
        WireRequest::Stop => {
            let ctx = ModuleContext::new("/nonexistent-module-data", MODULE_ID);
            let _ = module.stop(&ctx);
            WireResponse::Stop { ok: true }
        }
    }
}

/// Serve one connected L2 client until `stop` or clean EOF.
pub fn serve_connection(
    mut stream: UnixStream,
    module: &mut BufferbloatModule,
) -> Result<(), ModuleError> {
    loop {
        let Some(request) = read_frame_opt::<_, WireRequest>(&mut stream)? else {
            return Ok(());
        };
        let is_stop = matches!(request, WireRequest::Stop);
        let response = handle_request(module, &request);
        write_frame(&mut stream, &response)?;
        if is_stop {
            return Ok(());
        }
    }
}

/// Serve one connected L2 client sharing module state with other connections.
pub fn serve_connection_shared(
    mut stream: UnixStream,
    module: Arc<Mutex<BufferbloatModule>>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), ModuleError> {
    loop {
        let Some(request) = read_frame_opt::<_, WireRequest>(&mut stream)? else {
            return Ok(());
        };
        let is_stop = matches!(request, WireRequest::Stop);
        let response = {
            let mut guard = module.lock().unwrap_or_else(|e| e.into_inner());
            handle_request(&mut guard, &request)
        };
        write_frame(&mut stream, &response)?;
        if is_stop {
            shutdown.store(true, Ordering::SeqCst);
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use zora_module::{validate_manifest, ModuleKind, ModuleScope};

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(tag: &str) -> Self {
            let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zora-bufferbloat-test-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockServer {
        port: u16,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockServer {
        fn start(
            base_probe_ms: u64,
            loaded_extra_ms: u64,
            upload_status: u16,
            dl_chunk_delay_ms: u64,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let active_loads = Arc::new(AtomicUsize::new(0));
            let stop_bg = Arc::clone(&stop);
            let loads_bg = Arc::clone(&active_loads);

            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let s_stop = Arc::clone(&stop_bg);
                            let s_loads = Arc::clone(&loads_bg);
                            thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
                                let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
                                handle_mock_http(
                                    stream,
                                    s_stop,
                                    s_loads,
                                    base_probe_ms,
                                    loaded_extra_ms,
                                    upload_status,
                                    dl_chunk_delay_ms,
                                );
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                port,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn handle_mock_http(
        stream: std::net::TcpStream,
        stop: Arc<AtomicBool>,
        active_loads: Arc<AtomicUsize>,
        base_probe_ms: u64,
        loaded_extra_ms: u64,
        upload_status: u16,
        dl_chunk_delay_ms: u64,
    ) {
        let mut reader = BufReader::new(stream);
        while !stop.load(Ordering::Acquire) {
            let mut req_line = String::new();
            match reader.read_line(&mut req_line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            if parts.len() < 2 {
                break;
            }
            let method = parts[0];
            let path = parts[1];
            let mut content_len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }

            if path == "/probe" {
                let extra = if active_loads.load(Ordering::Acquire) > 0 {
                    loaded_extra_ms
                } else {
                    0
                };
                if base_probe_ms + extra > 0 {
                    thread::sleep(Duration::from_millis(base_probe_ms + extra));
                }
                let resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                if reader.get_mut().write_all(resp).is_err() {
                    break;
                }
            } else if path == "/dl" {
                struct LoadGuard(Arc<AtomicUsize>);
                impl Drop for LoadGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                active_loads.fetch_add(1, Ordering::AcqRel);
                let _g = LoadGuard(Arc::clone(&active_loads));
                let body_total = 8 * 1024 * 1024usize;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {body_total}\r\nConnection: close\r\n\r\n"
                );
                if reader.get_mut().write_all(head.as_bytes()).is_err() {
                    break;
                }
                let chunk = [0x42u8; 32768];
                let mut sent = 0usize;
                while sent < body_total && !stop.load(Ordering::Acquire) {
                    if reader.get_mut().write_all(&chunk).is_err() {
                        break;
                    }
                    sent += chunk.len();
                    if dl_chunk_delay_ms > 0 {
                        thread::sleep(Duration::from_millis(dl_chunk_delay_ms));
                    }
                }
                break;
            } else if method == "POST" && path == "/ul" {
                struct LoadGuard(Arc<AtomicUsize>);
                impl Drop for LoadGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                active_loads.fetch_add(1, Ordering::AcqRel);
                let _g = LoadGuard(Arc::clone(&active_loads));
                if upload_status != 200 {
                    let resp = format!(
                        "HTTP/1.1 {upload_status} Rejected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes());
                    break;
                }
                let mut rem = content_len;
                let mut sink = [0u8; 32768];
                while rem > 0 && !stop.load(Ordering::Acquire) {
                    let want = rem.min(sink.len());
                    match reader.read(&mut sink[..want]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => rem -= n,
                    }
                }
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                break;
            } else {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                break;
            }
        }
    }

    #[test]
    fn manifest_validates_and_matches_contract() {
        let m = module_manifest();
        validate_manifest(&m).expect("manifest must validate");
        assert_eq!(m.id, "zora.bufferbloat");
        assert_eq!(m.version, "0.2.8");
        assert_eq!(m.kind, ModuleKind::L2);
        assert_eq!(m.scope, ModuleScope::Remote);
        assert_eq!(m.min_zorad_version.as_deref(), Some("4.4.0"));
        assert_eq!(m.limits.mem_mb, 32);
        assert_eq!(m.limits.rpc_timeout_ms, 8000);
        assert_eq!(m.limits.job_timeout_ms, 90000);
        assert_eq!(
            m.read_actions,
            vec![
                "status",
                "live",
                "history",
                "config_get",
                "ui_schema",
                "speedtest_discover"
            ]
        );
        assert_eq!(
            m.write_actions,
            vec![
                "run_start",
                "run_cancel",
                "config_set",
                "history_note",
                "history_delete",
                "history_clear"
            ]
        );
        for r in &m.read_actions {
            assert!(!m.write_actions.contains(r), "read/write actions must be disjoint");
        }
    }

    #[test]
    fn waveform_grade_and_rpm_boundaries() {
        assert_eq!(crate::engine::waveform_grade(0.0), "A+");
        assert_eq!(crate::engine::waveform_grade(4.9), "A+");
        assert_eq!(crate::engine::waveform_grade(5.0), "A");
        assert_eq!(crate::engine::waveform_grade(29.9), "A");
        assert_eq!(crate::engine::waveform_grade(30.0), "B");
        assert_eq!(crate::engine::waveform_grade(59.9), "B");
        assert_eq!(crate::engine::waveform_grade(60.0), "C");
        assert_eq!(crate::engine::waveform_grade(199.9), "C");
        assert_eq!(crate::engine::waveform_grade(200.0), "D");
        assert_eq!(crate::engine::waveform_grade(399.9), "D");
        assert_eq!(crate::engine::waveform_grade(400.0), "F");
        assert_eq!(crate::engine::compute_rpm(20.0), 3000);
    }

    #[test]
    fn loopback_full_benchmark_grade_saturation_history_and_persistence() {
        // Inject 85 ms extra latency under load -> Waveform grade C (60..200 ms).
        let srv = MockServer::start(5, 85, 200, 1);
        let root = TempRoot::new("loopback-full");
        let timing = RunTiming {
            idle_ms: 260,
            dl_ms: 420,
            ul_ms: 420,
            bidir_ms: 0,
            probe_interval_ms: 50,
            concurrency: 2,
        };
        let mut module =
            BufferbloatModule::new(BufferbloatRuntimeConfig::new(&root.0).with_timing(timing));
        let ctx = ModuleContext::new(&root.0, MODULE_ID);
        module.start(&ctx).unwrap();

        let base = format!("http://127.0.0.1:{}", srv.port);
        let cfg_res = module
            .write_action(
                "config_set",
                &json!({
                    "preset_id": "local_mock",
                    "reference_dl_mbps": 99999.0, // trigger Saturation Guard honestly
                    "custom_sources": [{
                        "id": "local_mock",
                        "name": "Loopback Mock",
                        "download_url": format!("{base}/dl"),
                        "upload_url": format!("{base}/ul"),
                        "probe_url": format!("{base}/probe")
                    }]
                }),
            )
            .expect("config_set");
        assert_eq!(cfg_res["ok"], true);

        let started = module.write_action("run_start", &json!({})).expect("run_start");
        assert_eq!(started["ok"], true);
        let job_id = started["job_id"].as_str().unwrap().to_string();

        // Poll live until completed (bounded timeout).
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut done = false;
        while Instant::now() < deadline {
            let lv = module.read_action("live", &json!({})).unwrap();
            if lv["running"] == false && lv["phase"] == "done" {
                done = true;
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(done, "benchmark did not finish in time");

        let hist = module.read_action("history", &json!({})).unwrap();
        assert_eq!(hist["count"], 1);
        let rec = &hist["items"][0];
        assert_eq!(rec["id"], job_id);
        assert_eq!(rec["download"]["status"], "ok");
        assert_eq!(rec["upload"]["status"], "ok");
        assert_eq!(rec["upload_skipped"], false);
        assert_eq!(rec["saturation_warning"], true);
        assert!(
            matches!(rec["grade"].as_str(), Some("C" | "D")),
            "expected C/D with +85ms injected bloat, got {}",
            rec["grade"]
        );
        assert!(rec["rpm_loaded"].as_u64().unwrap_or(0) > 0);
        let samples = rec["samples"].as_array().unwrap();
        assert!(!samples.is_empty());
        assert!(
            samples.iter().any(|s| s["ef_rtt_ms"].as_f64().is_some()),
            "expected dual-track ef_rtt_ms in timeline samples"
        );
        assert!(rec["idle"]["attempted"].as_u64().unwrap_or(0) > 0);
        assert!(rec["download"]["latency"]["p99_ms"].as_f64().is_some());
        assert!(matches!(
            rec["dscp"]["status"].as_str(),
            Some("unavailable" | "bypassed_wan" | "tagged_no_qos" | "verified")
        ));
        assert_eq!(rec["dscp"]["probe_resolved_ip"].as_str(), Some("127.0.0.1"));
        assert_eq!(rec["dscp"]["egress_phase"].as_str(), Some("upload"));
        assert!(matches!(
            rec["scenarios"]["gaming"]["level"].as_str(),
            Some("ok" | "warn" | "fail")
        ));
        assert!(matches!(
            rec["scenarios"]["streaming_4k"]["level"].as_str(),
            Some("ok" | "warn" | "fail")
        ));

        // Live endpoint also exposes scenarios and dscp cleanly.
        let lv_done = module.read_action("live", &json!({})).unwrap();
        assert!(lv_done["scenarios"]["gaming"]["level"].is_string());
        assert!(lv_done["dscp"]["status"].is_string());

        // Note edit + restart persistence check.
        module
            .write_action("history_note", &json!({ "id": job_id, "note": "cake 90%" }))
            .unwrap();
        module.stop(&ctx).unwrap();

        let mut reloaded =
            BufferbloatModule::new(BufferbloatRuntimeConfig::new(&root.0).with_timing(timing));
        reloaded.start(&ctx).unwrap();
        let hist2 = reloaded.read_action("history", &json!({})).unwrap();
        assert_eq!(hist2["count"], 1);
        assert_eq!(hist2["items"][0]["note"], "cake 90%");

        // Delete & clear checks.
        reloaded
            .write_action("history_delete", &json!({ "id": job_id }))
            .unwrap();
        assert_eq!(
            reloaded.read_action("history", &json!({})).unwrap()["count"],
            0
        );
        reloaded.stop(&ctx).unwrap();
    }

    #[test]
    fn upload_403_marks_unsatisfied_and_run_cancel_aborts_cleanly() {
        // Server returns 403 on upload -> must mark upload unsatisfied, never fake upload ok!
        let srv = MockServer::start(2, 0, 403, 1);
        let root = TempRoot::new("upload-403-cancel");
        let timing = RunTiming {
            idle_ms: 150,
            dl_ms: 250,
            ul_ms: 250,
            bidir_ms: 0,
            probe_interval_ms: 40,
            concurrency: 2,
        };
        let mut module =
            BufferbloatModule::new(BufferbloatRuntimeConfig::new(&root.0).with_timing(timing));
        let ctx = ModuleContext::new(&root.0, MODULE_ID);
        module.start(&ctx).unwrap();

        let base = format!("http://127.0.0.1:{}", srv.port);
        module
            .write_action(
                "config_set",
                &json!({
                    "preset_id": "mock403",
                    "custom_sources": [{
                        "id": "mock403",
                        "name": "Upload 403",
                        "download_url": format!("{base}/dl"),
                        "upload_url": format!("{base}/ul"),
                        "probe_url": format!("{base}/probe")
                    }]
                }),
            )
            .unwrap();

        module.write_action("run_start", &json!({})).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let lv = module.read_action("live", &json!({})).unwrap();
            if lv["running"] == false {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let hist = module.read_action("history", &json!({})).unwrap();
        let rec = &hist["items"][0];
        assert_eq!(rec["download"]["status"], "ok");
        assert_eq!(rec["upload"]["status"], "unsatisfied");
        assert_eq!(rec["upload_skipped"], true);
        assert!(rec["upload"]["reason"].as_str().unwrap_or("").contains("403"));
        module.stop(&ctx).unwrap();

        // Test cancellation mid-run on a longer phase.
        let cancel_root = TempRoot::new("cancel-run");
        let long_timing = RunTiming {
            idle_ms: 3_000,
            dl_ms: 3_000,
            ul_ms: 3_000,
            bidir_ms: 0,
            probe_interval_ms: 50,
            concurrency: 2,
        };
        let mut m2 = BufferbloatModule::new(
            BufferbloatRuntimeConfig::new(&cancel_root.0).with_timing(long_timing),
        );
        m2.start(&ctx).unwrap();
        m2.write_action(
            "config_set",
            &json!({
                "preset_id": "mock_cancel",
                "custom_sources": [{
                    "id": "mock_cancel",
                    "name": "Cancel Mock",
                    "download_url": format!("{base}/dl"),
                    "upload_url": "",
                    "probe_url": format!("{base}/probe")
                }]
            }),
        )
        .unwrap();
        m2.write_action("run_start", &json!({})).unwrap();
        thread::sleep(Duration::from_millis(120));
        let c_res = m2.write_action("run_cancel", &json!({})).unwrap();
        assert_eq!(c_res["cancelled"], true);

        let wait_end = Instant::now() + Duration::from_secs(2);
        let mut cancelled_phase = false;
        while Instant::now() < wait_end {
            let lv = m2.read_action("live", &json!({})).unwrap();
            if lv["running"] == false && lv["phase"] == "cancelled" {
                cancelled_phase = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(cancelled_phase, "expected cancelled state promptly");
        m2.stop(&ctx).unwrap();
    }

    #[test]
    fn wire_protocol_acl_and_presets_contract() {
        let root = TempRoot::new("wire-acl");
        let mut module = BufferbloatModule::new(BufferbloatRuntimeConfig::new(&root.0));
        let ctx = ModuleContext::new(&root.0, MODULE_ID);
        module.start(&ctx).unwrap();

        match handle_request(
            &mut module,
            &WireRequest::Hello {
                protocol: L2_PROTOCOL_VERSION,
            },
        ) {
            WireResponse::Hello {
                protocol,
                id,
                kind,
                read_actions,
                write_actions,
                ..
            } => {
                assert_eq!(protocol, L2_PROTOCOL_VERSION);
                assert_eq!(id, MODULE_ID);
                assert_eq!(kind, ModuleKind::L2);
                assert!(read_actions.contains(&"live".to_string()));
                assert!(write_actions.contains(&"run_start".to_string()));
            }
            other => panic!("expected Hello response, got {other:?}"),
        }

        // Reject unsupported protocol version.
        assert!(matches!(
            handle_request(&mut module, &WireRequest::Hello { protocol: 999 }),
            WireResponse::Error { .. }
        ));

        // Status & config_get read.
        assert!(matches!(
            handle_request(&mut module, &WireRequest::Status),
            WireResponse::Status { .. }
        ));
        let cfg_resp = handle_request(
            &mut module,
            &WireRequest::Read {
                action: "config_get".to_string(),
                params: json!({}),
            },
        );
        let WireResponse::Read { data } = cfg_resp else {
            panic!("expected Read response");
        };
        let presets = data["presets"].as_array().expect("presets array");
        assert_eq!(presets.len(), 3);
        // No preset should hardcode LAN 192.168.1.80; all 3 built-ins are bidirectional; Cloudflare & cn_dual carry explicit warnings.
        let mut saw_cf_warn = false;
        let mut saw_cn_dual = false;
        let mut saw_apple_bidir = false;
        let mut bidir_count = 0usize;
        let mut dl_only_count = 0usize;
        for p in presets {
            let s = p.to_string();
            assert!(!s.contains("192.168.1.80"), "preset must not hardcode LAN IP");
            let has_ul = !p["upload_url"].as_str().unwrap_or("").is_empty();
            if has_ul {
                bidir_count += 1;
            } else {
                dl_only_count += 1;
            }
            if p["id"] == "apple_cn" {
                saw_apple_bidir = !p["download_url"].as_str().unwrap_or("").is_empty()
                    && p["upload_url"].as_str() == Some("https://mensura.cdn-apple.com/api/v1/gm/slurp")
                    && p["proxy_warning"].is_null();
            }
            if p["id"] == "cloudflare" {
                saw_cf_warn = p["proxy_warning"]
                    .as_str()
                    .map(|w| !w.is_empty())
                    .unwrap_or(false);
            }
            if p["id"] == "cn_dual" {
                saw_cn_dual = !p["download_url"].as_str().unwrap_or("").is_empty()
                    && has_ul
                    && p["proxy_warning"]
                        .as_str()
                        .map(|w| !w.is_empty())
                        .unwrap_or(false);
            }
        }
        assert_eq!(bidir_count, 3, "expected 3 bidirectional presets");
        assert_eq!(dl_only_count, 0, "expected 0 download-only presets");
        assert!(saw_apple_bidir, "apple_cn default must be bidirectional with mensura /slurp");
        assert!(saw_cf_warn, "cloudflare preset must include explicit warning");
        assert!(saw_cn_dual, "cn_dual preset must configure both download and upload URLs with warning");

        // Legacy removed presets ustc_cn / tuna_cn / aliyun_cn migrate seamlessly via config_set & start().
        let mig_ustc = module
            .write_action("config_set", &json!({ "preset_id": "ustc_cn" }))
            .expect("config_set ustc_cn must migrate");
        assert_eq!(mig_ustc["config"]["preset_id"], "apple_cn");
        let mig_tuna = module
            .write_action("config_set", &json!({ "preset_id": "tuna_cn" }))
            .expect("config_set tuna_cn must migrate");
        assert_eq!(mig_tuna["config"]["preset_id"], "apple_cn");
        let mig_aliyun = module
            .write_action("config_set", &json!({ "preset_id": "aliyun_cn" }))
            .expect("config_set aliyun_cn must migrate");
        assert_eq!(mig_aliyun["config"]["preset_id"], "apple_cn");

        // Verify start() auto-migrates persisted legacy config.json containing aliyun_cn / ustc_cn.
        for legacy_id in ["ustc_cn", "aliyun_cn"] {
            let mig_root = TempRoot::new(&format!("legacy-preset-{legacy_id}"));
            let mig_data = mig_root.0.join("data");
            fs::create_dir_all(&mig_data).unwrap();
            fs::write(
                mig_data.join("config.json"),
                format!(r#"{{"preset_id":"{legacy_id}"}}"#),
            )
            .unwrap();
            let mut mig_mod = BufferbloatModule::new(BufferbloatRuntimeConfig::new(&mig_root.0));
            let mig_ctx = ModuleContext::new(&mig_root.0, MODULE_ID);
            mig_mod.start(&mig_ctx).unwrap();
            let mig_cfg = mig_mod.read_action("config_get", &json!({})).unwrap();
            assert_eq!(mig_cfg["config"]["preset_id"], "apple_cn");
            mig_mod.stop(&mig_ctx).unwrap();
        }

        // Config overrides & test_mode/warmup/dscp validation.
        let cfg_upd = module
            .write_action(
                "config_set",
                &json!({
                    "test_mode": "rrul",
                    "dscp_probe_enabled": false,
                    "warmup_ms": 9999,
                    "upload_url_override": "https://example.com/upload",
                }),
            )
            .expect("config_set new fields");
        assert_eq!(cfg_upd["config"]["test_mode"], "rrul");
        assert_eq!(cfg_upd["config"]["dscp_probe_enabled"], false);
        assert_eq!(cfg_upd["config"]["warmup_ms"], MAX_WARMUP_MS);
        assert_eq!(
            cfg_upd["config"]["upload_url_override"],
            "https://example.com/upload"
        );
        // Legacy/invalid test_mode normalizes cleanly back to "standard".
        let cfg_norm = module
            .write_action("config_set", &json!({ "test_mode": "quick" }))
            .expect("config_set legacy mode fallback");
        assert_eq!(cfg_norm["config"]["test_mode"], "standard");
        assert_eq!(
            module.read_action("status", &json!({})).unwrap()["test_mode"],
            "standard"
        );
        assert!(
            module
                .write_action("config_set", &json!({ "upload_url_override": "ftp://bad" }))
                .is_err(),
            "non-http URL override must be rejected"
        );

        let ui = module.read_action("ui_schema", &json!({})).unwrap();
        assert_eq!(ui["schema_version"], 1);
        let ui_fields = ui["config"]["fields"].as_array().expect("ui_schema fields");
        let mode_field = ui_fields
            .iter()
            .find(|f| f["key"] == "test_mode")
            .expect("test_mode field in ui_schema");
        assert_eq!(mode_field["type"], "select");
        assert_eq!(mode_field["options"].as_array().unwrap().len(), 2);

        // ACL enforcement: write action via Read must be rejected; read action via Write must be rejected.
        assert!(matches!(
            handle_request(
                &mut module,
                &WireRequest::Read {
                    action: "run_start".to_string(),
                    params: json!({}),
                },
            ),
            WireResponse::Error { .. }
        ));
        assert!(matches!(
            handle_request(
                &mut module,
                &WireRequest::Write {
                    action: "history".to_string(),
                    params: json!({}),
                },
            ),
            WireResponse::Error { .. }
        ));

        // Rolling 90-record history cap & history_clear.
        {
            let mut st = module.state.lock().unwrap();
            for i in 0..95u64 {
                st.push_record(BufferbloatRunRecord {
                    id: format!("rec-{i}"),
                    ts: 1_700_000_000 + i,
                    test_mode: "standard".to_string(),
                    source_id: "apple_cn".to_string(),
                    source_name: "Apple CDN".to_string(),
                    grade: "A".to_string(),
                    worst_delta_ms: 8.5,
                    idle: crate::engine::LatencyStats::default(),
                    rpm_idle: 3000,
                    rpm_loaded: 2400,
                    download: crate::engine::PhaseMetrics::skipped("synthetic"),
                    upload: crate::engine::PhaseMetrics::skipped("no upload url"),
                    bidirectional: None,
                    upload_skipped: true,
                    saturation_warning: false,
                    warnings: Vec::new(),
                    advice: Vec::new(),
                    note: String::new(),
                    triggered_by: "manual".to_string(),
                    samples: Vec::new(),
                    dscp: crate::engine::DscpVerification::default(),
                    scenarios: ScenarioScores::default(),
                });
            }
            assert_eq!(st.history.len(), MAX_HISTORY);
            assert_eq!(st.history[0].id, "rec-94");
        }
        let clear_res = module.write_action("history_clear", &json!({})).unwrap();
        assert_eq!(clear_res["count"], 0);

        assert!(matches!(
            handle_request(&mut module, &WireRequest::Stop),
            WireResponse::Stop { ok: true }
        ));
    }

    #[test]
    fn loopback_rrul_bidirectional_and_three_track_probes_and_skip_without_upload() {
        let srv = MockServer::start(4, 35, 200, 1);
        let root = TempRoot::new("loopback-rrul");
        let timing = RunTiming {
            idle_ms: 200,
            dl_ms: 300,
            ul_ms: 300,
            bidir_ms: 350,
            probe_interval_ms: 50,
            concurrency: 4,
        };
        let mut module =
            BufferbloatModule::new(BufferbloatRuntimeConfig::new(&root.0).with_timing(timing));
        let ctx = ModuleContext::new(&root.0, MODULE_ID);
        module.start(&ctx).unwrap();

        let base = format!("http://127.0.0.1:{}", srv.port);
        module
            .write_action(
                "config_set",
                &json!({
                    "preset_id": "rrul_dual",
                    "test_mode": "standard",
                    "warmup_ms": 0,
                    "custom_sources": [
                        {
                            "id": "rrul_dual",
                            "name": "RRUL Dual",
                            "download_url": format!("{base}/dl"),
                            "upload_url": format!("{base}/ul"),
                            "probe_url": format!("{base}/probe")
                        },
                        {
                            "id": "rrul_dl_only",
                            "name": "RRUL DL Only",
                            "download_url": format!("{base}/dl"),
                            "upload_url": "",
                            "probe_url": format!("{base}/probe")
                        }
                    ]
                }),
            )
            .expect("config_set");

        // Trigger RRUL via run_start test_mode override (while config stays "standard").
        let started = module
            .write_action("run_start", &json!({ "test_mode": "rrul" }))
            .expect("run_start rrul");
        assert_eq!(started["test_mode"], "rrul");

        let deadline = Instant::now() + Duration::from_secs(8);
        let mut done = false;
        while Instant::now() < deadline {
            let lv = module.read_action("live", &json!({})).unwrap();
            if lv["running"] == false && lv["phase"] == "done" {
                done = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(done, "rrul benchmark did not finish in time");

        let hist = module.read_action("history", &json!({})).unwrap();
        let rec = &hist["items"][0];
        assert_eq!(rec["test_mode"], "rrul");
        assert_eq!(rec["bidirectional"]["status"], "ok");
        assert!(rec["bidirectional"]["dl_mbps_avg"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(rec["bidirectional"]["ul_mbps_avg"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(rec["bidirectional"]["rpm"].as_u64().unwrap_or(0) > 0);

        let samples = rec["samples"].as_array().unwrap();
        let bidir_pts: Vec<&Value> = samples
            .iter()
            .filter(|s| s["phase"] == "bidirectional")
            .collect();
        assert!(!bidir_pts.is_empty(), "expected bidirectional timeline samples");
        assert!(
            bidir_pts.iter().any(|s| s["cs1_rtt_ms"].as_f64().is_some()),
            "expected cs1_rtt_ms in RRUL timeline samples"
        );
        assert!(
            bidir_pts.iter().any(|s| s["ul_mbps"].as_f64().is_some()),
            "expected ul_mbps in bidirectional timeline samples"
        );

        let lv = module.read_action("live", &json!({})).unwrap();
        assert_eq!(lv["test_mode"], "rrul");
        assert_eq!(lv["bidirectional"]["status"], "ok");

        // RRUL with no upload URL must mark bidirectional skipped honestly.
        let started2 = module
            .write_action(
                "run_start",
                &json!({ "source_id": "rrul_dl_only", "test_mode": "rrul" }),
            )
            .expect("run_start rrul dl only");
        assert_eq!(started2["test_mode"], "rrul");
        let deadline2 = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline2 {
            let lv2 = module.read_action("live", &json!({})).unwrap();
            if lv2["running"] == false && lv2["phase"] == "done" {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let hist2 = module.read_action("history", &json!({})).unwrap();
        let rec2 = &hist2["items"][0];
        assert_eq!(rec2["test_mode"], "rrul");
        assert_eq!(rec2["bidirectional"]["status"], "skipped");
        assert!(rec2["bidirectional"]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("未配置上传源"));

        module.stop(&ctx).unwrap();
    }
}
