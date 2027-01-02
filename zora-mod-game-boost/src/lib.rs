//! Zora L2 local hot-loadable mobile game UDP radar module (`zora.game.boost`).
//!
//! Read actions: `status`, `live`, `config_get`, `learned_list`, `sessions_list`, `ui_schema`.
//! Write actions: `config_set`, `learned_label`, `learned_exclude`,
//! `learned_delete`, `sessions_clear`.
//!
//! Transport is the `zora-module` L2 UDS wire protocol: 4-byte big-endian length
//! plus UTF-8 JSON frames (`hello`, `status`, `read`, `write`, `stop`).
//!
//! State (`config.json`, `learned.json`, `sessions.json`) is persisted atomically
//! inside one flat confined data directory (`ConfinedDir`).

pub mod nft;
pub mod radar;

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use zora_geoip::{GeoIpConfig, GeoIpManager};
use zora_module::{
    authorize_read, authorize_write, read_frame_opt, write_frame, ConfinedDir, ErrorCode,
    ModuleContext, ModuleError, ModuleKind, ModuleManifest, WireRequest, WireResponse, ZoraModule,
    L2_PROTOCOL_VERSION,
};

use crate::nft::{
    detect_wan_iface, validate_config_wan_iface, NftController, QosConsumerStatus, COUNTER_POLL_MS,
    COUNTER_RPC_MIN_MS, QOS_PROBE_MS,
};
use crate::radar::{
    parse_conntrack_udp, AppIdMatcher, GameSession, LearnedServer, RadarConfig, RadarEngine,
    MAX_LEARNED, MAX_SESSIONS,
};

pub const MODULE_ID: &str = "zora.game.boost";
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MANIFEST_JSON: &str = include_str!("../manifest.json");

const CONFIG_FILE: &str = "config.json";
const CONFIG_TMP: &str = "config.json.tmp";
const LEARNED_FILE: &str = "learned.json";
const LEARNED_TMP: &str = "learned.json.tmp";
const SESSIONS_FILE: &str = "sessions.json";
const SESSIONS_TMP: &str = "sessions.json.tmp";

pub const MAX_TARGET_IPS: usize = 32;
pub const MAX_LABEL_CHARS: usize = 48;
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_DATA_BYTES: usize = 1024 * 1024;

const RADAR_TICK_MS: u64 = 2_000;
const RADAR_SLEEP_SLICE_MS: u64 = 50;

/// Parsed bundled manifest.
pub fn module_manifest() -> ModuleManifest {
    serde_json::from_str(MANIFEST_JSON).expect("bundled zora.game.boost manifest must be valid JSON")
}

/// Runtime options supplied by CLI or tests.
#[derive(Debug, Clone)]
pub struct GameBoostConfig {
    /// Module root or `<root>/data` directory (normalized flat — never `data/data/`).
    pub data_dir: PathBuf,
    /// Optional fixture directory providing `nf_conntrack` and `route` files.
    pub fixture_dir: Option<PathBuf>,
}

impl GameBoostConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            fixture_dir: None,
        }
    }

    pub fn with_fixture_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.fixture_dir = Some(dir.into());
        self
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Normalize `--data-dir` so both `/etc/zora/modules/zora.game.boost` and
/// `/etc/zora/modules/zora.game.boost/data` resolve to the same flat `.../data`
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
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ModuleError::from_io(&format!("open {rel}"), e)),
    }
}

fn write_json_atomic<T: Serialize>(
    confined: &ConfinedDir,
    storage_dir: &Path,
    rel: &str,
    tmp_rel: &str,
    value: &T,
    max_bytes: usize,
) -> Result<(), ModuleError> {
    let payload = serde_json::to_vec_pretty(value)
        .map_err(|e| ModuleError::eio(format!("serialize {rel}: {e}")))?;
    if payload.len() > max_bytes {
        return Err(ModuleError::einval(format!(
            "{rel} exceeds {max_bytes} byte cap"
        )));
    }
    let target_path = storage_dir.join(rel);
    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ModuleError::eacces(format!(
                "{rel} must be a regular file (symlinks rejected)"
            )));
        }
    }
    let tmp_path = storage_dir.join(tmp_rel);
    let mut file = confined
        .open_write(tmp_rel)
        .map_err(|e| ModuleError::from_io(&format!("open {tmp_rel}"), e))?;
    file.write_all(&payload)
        .map_err(|e| ModuleError::from_io(&format!("write {tmp_rel}"), e))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| ModuleError::from_io(&format!("chmod {tmp_rel} 0600"), e))?;
    file.sync_all()
        .map_err(|e| ModuleError::from_io(&format!("sync {tmp_rel}"), e))?;
    drop(file);
    fs::rename(&tmp_path, &target_path)
        .map_err(|e| ModuleError::from_io(&format!("activate {rel}"), e))?;
    Ok(())
}

fn fmt_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1_048_576 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if n < 1_073_741_824 {
        format!("{:.2} MB", n as f64 / 1_048_576.0)
    } else {
        format!("{:.2} GB", n as f64 / 1_073_741_824.0)
    }
}

fn fmt_mb(n: u64) -> String {
    if n == 0 {
        "0.00 MB".to_string()
    } else if n < 10_240 {
        fmt_bytes(n)
    } else {
        format!("{:.2} MB", n as f64 / 1_048_576.0)
    }
}

fn fmt_duration(sec: u64) -> String {
    let h = sec / 3600;
    let m = (sec % 3600) / 60;
    let r = sec % 60;
    if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {r}s")
    } else {
        format!("{r}s")
    }
}

fn fmt_port_range(min_p: u16, max_p: u16) -> String {
    if min_p == 0 {
        "—".to_string()
    } else if max_p == 0 || max_p == min_p {
        format!(":{min_p}")
    } else {
        format!(":{min_p}–{max_p}")
    }
}

fn build_geoip_manager(fixture_dir: Option<&Path>) -> Arc<GeoIpManager> {
    match fixture_dir {
        Some(dir) => Arc::new(GeoIpManager::new(GeoIpConfig {
            cfg_file: dir.join("geoip.json"),
            managed_dir: dir.join("ipdb"),
            dl_status_file: dir.join("geoip-dl.json"),
            v4_candidates: vec![
                dir.join("ip2region_v4.xdb"),
                dir.join("ipdb/ip2region_v4.xdb"),
            ],
            v6_candidates: vec![
                dir.join("ip2region_v6.xdb"),
                dir.join("ipdb/ip2region_v6.xdb"),
            ],
            overlay_path: dir.to_path_buf(),
        })),
        None => Arc::new(GeoIpManager::with_defaults()),
    }
}

fn build_appid_matcher(fixture_dir: Option<&Path>) -> AppIdMatcher {
    AppIdMatcher::for_fixture_dir(fixture_dir)
}

fn push_label_and_app_badges(badges: &mut Vec<Value>, label: &str, app_name: &str) {
    let lbl = label.trim();
    let app = app_name.trim();
    if !lbl.is_empty() {
        if !app.is_empty() && app == lbl {
            badges.push(json!({ "text": app, "kind": "app", "app_class": "game" }));
        } else {
            badges.push(json!({ "text": lbl, "tone": "accent" }));
            if !app.is_empty() {
                badges.push(json!({ "text": app, "kind": "app", "app_class": "game" }));
            }
        }
    } else if !app.is_empty() {
        badges.push(json!({ "text": app, "kind": "app", "app_class": "game" }));
    }
}

fn geo_badge(geo_cc: &str, geo: &str) -> Option<Value> {
    let cc = geo_cc.trim();
    let region = geo.trim();
    if cc.is_empty() && region.is_empty() {
        return None;
    }
    let text = if !cc.is_empty() && !region.is_empty() {
        format!("{cc} · {region}")
    } else if !region.is_empty() {
        region.to_string()
    } else {
        cc.to_string()
    };
    Some(json!({
        "text": text,
        "tone": "muted",
        "geo_cc": cc,
    }))
}

struct SharedState {
    storage_dir: PathBuf,
    confined: ConfinedDir,
    config: RadarConfig,
    resolved_wan_iface: String,
    engine: RadarEngine,
    requests: u64,
}

impl SharedState {
    fn persist_config(&self) -> Result<(), ModuleError> {
        write_json_atomic(
            &self.confined,
            &self.storage_dir,
            CONFIG_FILE,
            CONFIG_TMP,
            &self.config,
            MAX_CONFIG_BYTES,
        )
    }

    fn persist_learned(&self) -> Result<(), ModuleError> {
        write_json_atomic(
            &self.confined,
            &self.storage_dir,
            LEARNED_FILE,
            LEARNED_TMP,
            &json!({ "items": self.engine.learned() }),
            MAX_DATA_BYTES,
        )
    }

    fn persist_sessions(&self) -> Result<(), ModuleError> {
        write_json_atomic(
            &self.confined,
            &self.storage_dir,
            SESSIONS_FILE,
            SESSIONS_TMP,
            &json!({ "items": self.engine.sessions() }),
            MAX_DATA_BYTES,
        )
    }

    fn config_json(&self) -> Value {
        json!({
            "enabled": self.config.enabled,
            "auto_tag_ef": self.config.auto_tag_ef,
            "wan_iface": self.config.wan_iface,
            "resolved_wan_iface": self.resolved_wan_iface,
            "target_ips": self.config.target_ips,
        })
    }

    fn action_ui_schema(
        &self,
        now_mono: u64,
        nft_status: &str,
        ef_packets: u64,
        ef_bytes: u64,
        qos_consumer: &QosConsumerStatus,
    ) -> Value {
        let active_flows = self.engine.active_flow_views(now_mono);
        let active_cnt = active_flows.len();
        let learned = self.engine.learned_sorted();
        let sessions = self.engine.sessions();
        let recent_top3 = self.engine.recent_sessions(3);
        let cfg = &self.config;

        let status_pill = if !cfg.enabled {
            json!({
                "text": { "zh": "已停用", "en": "Paused" },
                "tone": "muted",
            })
        } else if !cfg.auto_tag_ef {
            if active_cnt > 0 {
                json!({
                    "text": {
                        "zh": format!("对局中 · {active_cnt} 流"),
                        "en": format!("In Match · {active_cnt}"),
                    },
                    "tone": "ok",
                })
            } else {
                json!({
                    "text": { "zh": "仅监测", "en": "Monitor Only" },
                    "tone": "muted",
                })
            }
        } else if nft_status == "unavailable" {
            json!({
                "text": { "zh": "未启用", "en": "Disabled" },
                "tone": "warn",
            })
        } else if !qos_consumer.active {
            json!({
                "text": {
                    "zh": "仅打标",
                    "en": "Tagging Only",
                },
                "tone": "warn",
            })
        } else if active_cnt > 0 {
            json!({
                "text": {
                    "zh": format!("对局中 · {active_cnt} 流"),
                    "en": format!("In Match · {active_cnt}"),
                },
                "tone": "ok",
            })
        } else if nft_status == "active" {
            json!({
                "text": { "zh": "守护中", "en": "Ready" },
                "tone": "ok",
            })
        } else {
            json!({
                "text": { "zh": "待命中", "en": "Standby" },
                "tone": "muted",
            })
        };

        let mut ef_kpi = json!({
            "label": { "zh": "EF 命中", "en": "EF Hits" },
            "value": fmt_count(ef_packets),
            "sub": fmt_bytes(ef_bytes),
        });
        if ef_packets > 0 {
            ef_kpi["tone"] = json!("ok");
        }

        let kpi_block = json!({
            "type": "kpi",
            "items": [
                ef_kpi,
                {
                    "label": { "zh": "已学习", "en": "Learned" },
                    "value": fmt_count(learned.len() as u64),
                    "sub": { "zh": "网段", "en": "subnets" },
                },
                {
                    "label": { "zh": "近期对局", "en": "Matches" },
                    "value": fmt_count(sessions.len() as u64),
                    "sub": { "zh": "局", "en": "sessions" },
                },
            ],
        });

        let mut blocks = vec![kpi_block];

        if !active_flows.is_empty() {
            let flow_items: Vec<Value> = active_flows
                .iter()
                .map(|f| {
                    let mut badges = Vec::new();
                    if f.ef_tagged {
                        badges.push(json!({ "text": "EF", "tone": "ok" }));
                    }
                    if f.fast_path {
                        badges.push(json!({
                            "text": { "zh": "秒命中", "en": "Fast" },
                            "tone": "ok",
                        }));
                    }
                    if f.is_sibling {
                        badges.push(json!({
                            "text": { "zh": "备用", "en": "Backup" },
                            "tone": "accent",
                        }));
                    }
                    push_label_and_app_badges(&mut badges, &f.label, &f.app_name);
                    if let Some(gb) = geo_badge(&f.geo_cc, &f.geo) {
                        badges.push(gb);
                    }
                    json!({
                        "title": format!("{} → {}:{}", f.src_ip, f.dst_ip, f.dport),
                        "meta": format!(
                            "{:.1}/{:.1} pps · {:.0}/{:.0} B",
                            f.tx_pps, f.rx_pps, f.tx_avg, f.rx_avg
                        ),
                        "app_name": f.app_name,
                        "geo_cc": f.geo_cc,
                        "geo": f.geo,
                        "badges": badges,
                        "inspect_ip": f.src_ip,
                    })
                })
                .collect();

            blocks.push(json!({
                "type": "list",
                "title": { "zh": "活跃对局流", "en": "Active Match Flows" },
                "collapsible": false,
                "items": flow_items,
            }));
        }

        let recent_card_items: Vec<Value> = recent_top3
            .iter()
            .map(|s| {
                let lbl = s.label.trim();
                let title = if !lbl.is_empty() {
                    lbl.to_string()
                } else {
                    format!("{}:{}", s.dst_ip, s.dport)
                };
                let peak_pps = s.peak_tx_pps.max(s.peak_rx_pps);
                let total_bytes = s.tx_bytes.saturating_add(s.rx_bytes);
                let mut badges = Vec::new();
                push_label_and_app_badges(&mut badges, &s.label, &s.app_name);
                if s.ef_tagged {
                    badges.push(json!({ "text": "EF", "tone": "ok" }));
                }
                if let Some(gb) = geo_badge(&s.geo_cc, &s.geo) {
                    badges.push(gb);
                }
                json!({
                    "title": title,
                    "meta": format!(
                        "{} · {:.0} pps · {}",
                        fmt_duration(s.duration_s),
                        peak_pps,
                        fmt_mb(total_bytes)
                    ),
                    "app_name": s.app_name,
                    "geo_cc": s.geo_cc,
                    "geo": s.geo,
                    "badges": badges,
                    "inspect_ip": s.src_ip,
                })
            })
            .collect();

        blocks.push(json!({
            "type": "list",
            "title": { "zh": "最近对局", "en": "Recent Matches" },
            "collapsible": true,
            "empty": {
                "zh": format!("等待手游直连对局流… · 出口 {}", self.resolved_wan_iface),
                "en": format!("Waiting for mobile game UDP flows… · egress {}", self.resolved_wan_iface),
            },
            "items": recent_card_items,
        }));

        let qos_value = if qos_consumer.active {
            json!(qos_consumer.detail)
        } else if qos_consumer.kind == "cake_besteffort" {
            json!({
                "zh": "CAKE besteffort（忽略 DSCP EF），仅打标不排队",
                "en": "CAKE besteffort (ignores DSCP EF) — tagging only, no queue priority",
            })
        } else {
            json!({
                "zh": "未检测到 QoSmate / SQM CAKE (diffserv)，仅打标不排队",
                "en": "No QoSmate / SQM CAKE (diffserv) detected — tagging only, no queue priority",
            })
        };
        blocks.push(json!({
            "type": "kv",
            "rows": [
                {
                    "key": { "zh": "QoS 消费端", "en": "QoS Consumer" },
                    "value": qos_value,
                    "tone": if qos_consumer.active { "ok" } else { "warn" },
                    "mono": false,
                },
            ],
        }));

        let learned_items: Vec<Value> = learned
            .iter()
            .map(|it| {
                let mut badges = Vec::new();
                push_label_and_app_badges(&mut badges, &it.label, &it.app_name);
                if let Some(gb) = geo_badge(&it.geo_cc, &it.geo) {
                    badges.push(gb);
                }
                if it.excluded {
                    badges.push(json!({
                        "text": { "zh": "已排除", "en": "Excluded" },
                        "tone": "warn",
                    }));
                }
                let toggle_action = if it.excluded {
                    json!({
                        "label": { "zh": "恢复", "en": "Restore" },
                        "action": "learned_exclude",
                        "params": { "id": it.id, "excluded": false },
                        "tone": "ok",
                    })
                } else {
                    json!({
                        "label": { "zh": "排除", "en": "Exclude" },
                        "action": "learned_exclude",
                        "params": { "id": it.id, "excluded": true },
                        "tone": "muted",
                    })
                };
                json!({
                    "title": format!("{}{}", it.subnet, fmt_port_range(it.port_min, it.port_max)),
                    "meta": format!(
                        "{}× · TX/RX {:.0}/{:.0} B",
                        it.hits, it.sample_tx_avg, it.sample_rx_avg
                    ),
                    "app_name": it.app_name,
                    "geo_cc": it.geo_cc,
                    "geo": it.geo,
                    "badges": badges,
                    "actions": [
                        toggle_action,
                        {
                            "label": { "zh": "删除", "en": "Delete" },
                            "action": "learned_delete",
                            "params": { "id": it.id },
                            "tone": "danger",
                            "confirm": true,
                        },
                    ],
                })
            })
            .collect();

        let history_items: Vec<Value> = sessions
            .iter()
            .map(|s| {
                let total_bytes = s.tx_bytes.saturating_add(s.rx_bytes);
                let mut badges = Vec::new();
                push_label_and_app_badges(&mut badges, &s.label, &s.app_name);
                if s.label.trim().is_empty()
                    && s.app_name.trim().is_empty()
                    && !s.dst_subnet.is_empty()
                {
                    badges.push(json!({ "text": s.dst_subnet, "tone": "muted" }));
                }
                if let Some(gb) = geo_badge(&s.geo_cc, &s.geo) {
                    badges.push(gb);
                }
                if s.ef_tagged {
                    badges.push(json!({ "text": "EF", "tone": "ok" }));
                }
                json!({
                    "title": format!("{} → {}:{}", s.src_ip, s.dst_ip, s.dport),
                    "meta": format!(
                        "{} · {:.0}/{:.0} pps · {}",
                        fmt_duration(s.duration_s),
                        s.peak_tx_pps,
                        s.peak_rx_pps,
                        fmt_mb(total_bytes)
                    ),
                    "app_name": s.app_name,
                    "geo_cc": s.geo_cc,
                    "geo": s.geo,
                    "badges": badges,
                    "inspect_ip": s.src_ip,
                })
            })
            .collect();

        json!({
            "ok": true,
            "schema_version": 1,
            "module_id": MODULE_ID,
            "title": { "zh": "游戏加速", "en": "Game Boost" },
            "badge": "L2 · Game Boost",
            "description": {
                "zh": "通过 4 维实时 UDP 特征精准识别直连游戏对局五元组，写入 90 秒动态表打 DSCP EF (46) 标记；需配合下游 QoSmate 或 SQM CAKE (diffserv) 消费队列生效（非外网代理专线）。",
                "en": "Detects direct UDP game match 5-tuples via 4-dim behavioral fingerprints and tags DSCP EF (46) in a 90s dynamic nft set; requires a downstream QoSmate or SQM CAKE (diffserv) shaper to prioritize packets.",
            },
            "poll_sec": 3,
            "card": {
                "widget_id": "game_boost",
                "def_w": 4,
                "def_h": 2,
                "status_pill": status_pill,
                "blocks": blocks,
            },
            "config": {
                "read_action": "ui_schema",
                "write_action": "config_set",
                "submit_label": { "zh": "保存配置", "en": "Save Settings" },
                "fields": [
                    {
                        "key": "enabled",
                        "type": "bool",
                        "label": { "zh": "启用监测", "en": "Enable Monitor" },
                        "value": cfg.enabled,
                    },
                    {
                        "key": "auto_tag_ef",
                        "type": "bool",
                        "label": { "zh": "精准单流 EF 加标", "en": "Surgical EF DSCP Tagging" },
                        "help": {
                            "zh": "仅将识别出的直连游戏对局五元组写入 inet zora_game_boost (90s 自动过期) 标 DSCP EF (46)，由下游 QoSmate (1:11) 或 SQM CAKE (diffserv) 优先调度",
                            "en": "Tags only confirmed direct game 5-tuples with DSCP EF (46) in inet zora_game_boost (90s timeout) for downstream QoSmate (1:11) or SQM CAKE (diffserv)",
                        },
                        "value": cfg.auto_tag_ef,
                    },
                    {
                        "key": "target_ips",
                        "type": "list_ip",
                        "label": { "zh": "监听终端 IP", "en": "Target Client IPs" },
                        "placeholder": "192.168.1.103",
                        "help": {
                            "zh": "留空监测全部局域网设备，多个 IP 用逗号分隔",
                            "en": "Leave blank for all LAN devices; comma-separated IPv4s",
                        },
                        "value": cfg.target_ips,
                    },
                    {
                        "key": "wan_iface",
                        "type": "text",
                        "label": { "zh": "WAN 出口接口", "en": "WAN Egress Interface" },
                        "placeholder": format!("auto ({})", self.resolved_wan_iface),
                        "value": cfg.wan_iface,
                    },
                ],
                "sections": [
                    {
                        "type": "list",
                        "title": { "zh": "已学习对局特征", "en": "Learned Game Servers" },
                        "empty": {
                            "zh": "完成一局 30 秒以上的对局后自动沉淀",
                            "en": "Populated automatically after matches >= 30s",
                        },
                        "items": learned_items,
                    },
                    {
                        "type": "list",
                        "title": { "zh": "最近对局记录", "en": "Recent Matches" },
                        "header_action": {
                            "label": { "zh": "清空记录", "en": "Clear" },
                            "action": "sessions_clear",
                            "params": {},
                            "tone": "danger",
                            "confirm": true,
                        },
                        "empty": {
                            "zh": "暂无最近对局记录",
                            "en": "No recent match sessions",
                        },
                        "items": history_items,
                    },
                ],
            },
        })
    }
}

#[derive(serde::Deserialize)]
struct ItemsWrapper<T> {
    items: Vec<T>,
}

fn load_learned(confined: &ConfinedDir) -> Result<Vec<LearnedServer>, ModuleError> {
    let Some(val) = read_json_confined::<Value>(confined, LEARNED_FILE, MAX_DATA_BYTES)? else {
        return Ok(Vec::new());
    };
    let mut items: Vec<LearnedServer> = if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| ModuleError::einval(format!("invalid learned.json: {e}")))?
    } else {
        serde_json::from_value::<ItemsWrapper<LearnedServer>>(val)
            .map(|w| w.items)
            .map_err(|e| ModuleError::einval(format!("invalid learned.json: {e}")))?
    };
    if items.len() > MAX_LEARNED {
        items.truncate(MAX_LEARNED);
    }
    Ok(items)
}

fn load_sessions(confined: &ConfinedDir) -> Result<Vec<GameSession>, ModuleError> {
    let Some(val) = read_json_confined::<Value>(confined, SESSIONS_FILE, MAX_DATA_BYTES)? else {
        return Ok(Vec::new());
    };
    let mut items: Vec<GameSession> = if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| ModuleError::einval(format!("invalid sessions.json: {e}")))?
    } else {
        serde_json::from_value::<ItemsWrapper<GameSession>>(val)
            .map(|w| w.items)
            .map_err(|e| ModuleError::einval(format!("invalid sessions.json: {e}")))?
    };
    if items.len() > MAX_SESSIONS {
        items.truncate(MAX_SESSIONS);
    }
    Ok(items)
}

fn conntrack_path(fixture_dir: Option<&Path>) -> PathBuf {
    match fixture_dir {
        Some(dir) => dir.join("nf_conntrack"),
        None => PathBuf::from("/proc/net/nf_conntrack"),
    }
}

fn run_single_radar_tick(
    state: &Arc<Mutex<SharedState>>,
    nft: &Arc<Mutex<NftController>>,
    fixture_dir: Option<&Path>,
    epoch: Instant,
) {
    // Pure Rust file read — zero subprocess fork and no lock held during I/O.
    let ct_path = conntrack_path(fixture_dir);
    let ct_text = match fs::read_to_string(&ct_path) {
        Ok(text) => text,
        Err(_) => return,
    };
    let parsed = parse_conntrack_udp(&ct_text);
    let now_mono_ms = epoch.elapsed().as_millis() as u64;
    let now_unix = now_unix_secs();

    let (flows_to_tag, want_nft, wan_iface, has_active) = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = guard.config.clone();
        let outcome = guard
            .engine
            .process_snapshot(&parsed, &cfg, now_mono_ms, now_unix);
        if outcome.sessions_dirty {
            if let Err(e) = guard.persist_sessions() {
                eprintln!("zora.game.boost: persist sessions failed: {e}");
            }
        }
        if outcome.learned_dirty {
            if let Err(e) = guard.persist_learned() {
                eprintln!("zora.game.boost: persist learned failed: {e}");
            }
        }
        (
            outcome.flows_to_tag,
            cfg.enabled && cfg.auto_tag_ef,
            guard.resolved_wan_iface.clone(),
            guard.engine.active_count() > 0,
        )
    };

    if want_nft {
        let tagged = {
            let mut nft_guard = nft.lock().unwrap_or_else(|e| e.into_inner());
            if !nft_guard.is_tagging_enabled() {
                nft_guard.reconcile(true, true, &wan_iface);
            }
            let ok = if !flows_to_tag.is_empty() {
                nft_guard.upsert_flows(&flows_to_tag)
            } else {
                false
            };
            if has_active {
                nft_guard.refresh_counters(now_mono_ms, COUNTER_POLL_MS);
            }
            ok
        };
        if tagged && !flows_to_tag.is_empty() {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.engine.mark_flows_tagged(&flows_to_tag, now_mono_ms);
        }
    }
}

/// Live L2 module instance for `zora.game.boost`.
pub struct GameBoostModule {
    manifest: ModuleManifest,
    runtime_cfg: GameBoostConfig,
    epoch: Instant,
    started: bool,
    state: Option<Arc<Mutex<SharedState>>>,
    nft: Arc<Mutex<NftController>>,
    stop_flag: Arc<AtomicBool>,
    radar_thread: Option<JoinHandle<()>>,
}

impl GameBoostModule {
    pub fn new(runtime_cfg: GameBoostConfig) -> Self {
        let nft = Arc::new(Mutex::new(NftController::new(
            runtime_cfg.fixture_dir.clone(),
        )));
        Self {
            manifest: module_manifest(),
            runtime_cfg,
            epoch: Instant::now(),
            started: false,
            state: None,
            nft,
            stop_flag: Arc::new(AtomicBool::new(false)),
            radar_thread: None,
        }
    }

    pub fn storage_dir(&self) -> Option<PathBuf> {
        self.state.as_ref().map(|s| {
            let guard = s.lock().unwrap_or_else(|e| e.into_inner());
            guard.storage_dir.clone()
        })
    }

    fn ensure_initialized(&mut self) -> Result<Arc<Mutex<SharedState>>, ModuleError> {
        if let Some(state) = &self.state {
            return Ok(Arc::clone(state));
        }
        let storage_dir = resolve_storage_dir(&self.runtime_cfg.data_dir)?;
        let confined = ConfinedDir::open(&storage_dir)
            .map_err(|e| ModuleError::from_io("open confined storage dir", e))?;
        let mut config: RadarConfig =
            read_json_confined(&confined, CONFIG_FILE, MAX_CONFIG_BYTES)?.unwrap_or_default();
        config.wan_iface = validate_config_wan_iface(&config.wan_iface)?;
        let learned = load_learned(&confined)?;
        let sessions = load_sessions(&confined)?;
        let resolved_wan_iface =
            detect_wan_iface(&config.wan_iface, self.runtime_cfg.fixture_dir.as_deref());

        let enabled = config.enabled;
        let auto_tag_ef = config.auto_tag_ef;

        let geoip = build_geoip_manager(self.runtime_cfg.fixture_dir.as_deref());
        let appid = build_appid_matcher(self.runtime_cfg.fixture_dir.as_deref());
        let mut engine = RadarEngine::new(learned, sessions)
            .with_geoip(geoip)
            .with_appid(appid);
        let (learned_geo, sessions_geo) = engine.backfill_geo();
        let (learned_app, sessions_app) = engine.backfill_appid();
        let learned_backfilled = learned_geo || learned_app;
        let sessions_backfilled = sessions_geo || sessions_app;

        let shared_inner = SharedState {
            storage_dir,
            confined,
            config,
            resolved_wan_iface: resolved_wan_iface.clone(),
            engine,
            requests: 0,
        };
        if learned_backfilled {
            if let Err(e) = shared_inner.persist_learned() {
                eprintln!("zora.game.boost: persist backfilled learned failed: {e}");
            }
        }
        if sessions_backfilled {
            if let Err(e) = shared_inner.persist_sessions() {
                eprintln!("zora.game.boost: persist backfilled sessions failed: {e}");
            }
        }

        let shared = Arc::new(Mutex::new(shared_inner));
        let now_mono = self.now_mono_ms();
        {
            let mut nft_guard = self.nft.lock().unwrap_or_else(|e| e.into_inner());
            nft_guard.reconcile(enabled, auto_tag_ef, &resolved_wan_iface);
            nft_guard.refresh_qos_consumer(&resolved_wan_iface, now_mono, QOS_PROBE_MS);
        }
        self.state = Some(Arc::clone(&shared));
        Ok(shared)
    }

    fn spawn_radar_thread(&mut self, state: Arc<Mutex<SharedState>>) {
        if self.radar_thread.is_some() {
            return;
        }
        self.stop_flag.store(false, Ordering::SeqCst);
        let stop_flag = Arc::clone(&self.stop_flag);
        let nft = Arc::clone(&self.nft);
        let fixture_dir = self.runtime_cfg.fixture_dir.clone();
        let epoch = self.epoch;

        let handle = thread::spawn(move || {
            // Capture initial conntrack baseline immediately on startup.
            run_single_radar_tick(&state, &nft, fixture_dir.as_deref(), epoch);
            let slices = (RADAR_TICK_MS / RADAR_SLEEP_SLICE_MS).max(1);
            while !stop_flag.load(Ordering::Acquire) {
                for _ in 0..slices {
                    if stop_flag.load(Ordering::Acquire) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(RADAR_SLEEP_SLICE_MS));
                }
                if stop_flag.load(Ordering::Acquire) {
                    return;
                }
                run_single_radar_tick(&state, &nft, fixture_dir.as_deref(), epoch);
            }
        });
        self.radar_thread = Some(handle);
    }

    fn stop_radar_thread(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.radar_thread.take() {
            let _ = handle.join();
        }
    }

    fn now_mono_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn refresh_nft_and_qos(
        &self,
        wan_iface: &str,
        now_mono: u64,
    ) -> (&'static str, u64, u64, QosConsumerStatus) {
        let mut nft_guard = self.nft.lock().unwrap_or_else(|e| e.into_inner());
        let (pkts, bytes) = nft_guard.refresh_counters(now_mono, COUNTER_RPC_MIN_MS);
        let qos = nft_guard.refresh_qos_consumer(wan_iface, now_mono, QOS_PROBE_MS);
        (nft_guard.status().as_str(), pkts, bytes, qos)
    }

    fn read_action(&mut self, action: &str, _params: &Value) -> Result<Value, ModuleError> {
        let state_arc = self.ensure_initialized()?;
        let now_mono = self.now_mono_ms();

        match action {
            "status" => {
                let wan_iface = {
                    let guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                    guard.resolved_wan_iface.clone()
                };
                let (nft_status, ef_packets, ef_bytes, qos_consumer) =
                    self.refresh_nft_and_qos(&wan_iface, now_mono);
                let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.requests = guard.requests.saturating_add(1);
                Ok(json!({
                    "ok": true,
                    "module_id": MODULE_ID,
                    "version": MODULE_VERSION,
                    "enabled": guard.config.enabled,
                    "auto_tag_ef": guard.config.auto_tag_ef,
                    "wan_iface": guard.resolved_wan_iface,
                    "nft_status": nft_status,
                    "qos_consumer": qos_consumer,
                    "active_count": guard.engine.active_count(),
                    "learned_count": guard.engine.learned().len(),
                    "session_count": guard.engine.sessions().len(),
                    "ef_packets": ef_packets,
                    "ef_bytes": ef_bytes,
                }))
            }
            "live" => {
                let wan_iface = {
                    let guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                    guard.resolved_wan_iface.clone()
                };
                let (nft_status, ef_packets, ef_bytes, qos_consumer) =
                    self.refresh_nft_and_qos(&wan_iface, now_mono);
                let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.requests = guard.requests.saturating_add(1);
                guard.engine.backfill_geo();
                guard.engine.backfill_appid();
                let active_flows = guard.engine.active_flow_views(now_mono);
                let recent_sessions = guard.engine.recent_sessions(5);
                Ok(json!({
                    "ok": true,
                    "ts": now_unix_secs(),
                    "enabled": guard.config.enabled,
                    "auto_tag_ef": guard.config.auto_tag_ef,
                    "wan_iface": guard.resolved_wan_iface,
                    "nft_status": nft_status,
                    "qos_consumer": qos_consumer,
                    "ef_packets": ef_packets,
                    "ef_bytes": ef_bytes,
                    "active_flows": active_flows,
                    "recent_sessions": recent_sessions,
                }))
            }
            "config_get" => {
                let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.requests = guard.requests.saturating_add(1);
                Ok(json!({
                    "ok": true,
                    "config": guard.config_json(),
                }))
            }
            "learned_list" => {
                let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.requests = guard.requests.saturating_add(1);
                guard.engine.backfill_geo();
                guard.engine.backfill_appid();
                Ok(json!({
                    "ok": true,
                    "items": guard.engine.learned_sorted(),
                }))
            }
            "sessions_list" => {
                let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.requests = guard.requests.saturating_add(1);
                guard.engine.backfill_geo();
                guard.engine.backfill_appid();
                Ok(json!({
                    "ok": true,
                    "items": guard.engine.sessions(),
                }))
            }
            "ui_schema" => {
                let wan_iface = {
                    let guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                    guard.resolved_wan_iface.clone()
                };
                let (nft_status, ef_packets, ef_bytes, qos_consumer) =
                    self.refresh_nft_and_qos(&wan_iface, now_mono);
                let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.requests = guard.requests.saturating_add(1);
                guard.engine.backfill_geo();
                guard.engine.backfill_appid();
                Ok(guard.action_ui_schema(
                    now_mono,
                    nft_status,
                    ef_packets,
                    ef_bytes,
                    &qos_consumer,
                ))
            }
            _ => Err(ModuleError::eacces(format!(
                "unsupported read action '{action}'"
            ))),
        }
    }

    fn write_action(&mut self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        let state_arc = self.ensure_initialized()?;
        match action {
            "config_set" => self.write_config_set(&state_arc, params),
            "learned_label" => self.write_learned_label(&state_arc, params),
            "learned_exclude" => self.write_learned_exclude(&state_arc, params),
            "learned_delete" => self.write_learned_delete(&state_arc, params),
            "sessions_clear" => self.write_sessions_clear(&state_arc),
            _ => Err(ModuleError::eacces(format!(
                "unsupported write action '{action}'"
            ))),
        }
    }

    fn write_config_set(
        &mut self,
        state_arc: &Arc<Mutex<SharedState>>,
        params: &Value,
    ) -> Result<Value, ModuleError> {
        let obj = params
            .as_object()
            .ok_or_else(|| ModuleError::einval("config_set params must be an object"))?;

        let (enabled, auto_tag_ef, resolved_wan, active_tuples, cfg_json) = {
            let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
            guard.requests = guard.requests.saturating_add(1);
            let mut next = guard.config.clone();

            if let Some(v) = obj.get("enabled") {
                next.enabled = v
                    .as_bool()
                    .ok_or_else(|| ModuleError::einval("enabled must be boolean"))?;
            }
            if let Some(v) = obj.get("auto_tag_ef") {
                next.auto_tag_ef = v
                    .as_bool()
                    .ok_or_else(|| ModuleError::einval("auto_tag_ef must be boolean"))?;
            }
            if let Some(v) = obj.get("wan_iface") {
                let raw = v
                    .as_str()
                    .ok_or_else(|| ModuleError::einval("wan_iface must be a string"))?;
                next.wan_iface = validate_config_wan_iface(raw)?;
            }
            if let Some(v) = obj.get("target_ips") {
                let arr = v
                    .as_array()
                    .ok_or_else(|| ModuleError::einval("target_ips must be an array of IPv4"))?;
                if arr.len() > MAX_TARGET_IPS {
                    return Err(ModuleError::einval(format!(
                        "too many target_ips (max {MAX_TARGET_IPS})"
                    )));
                }
                let mut validated = Vec::with_capacity(arr.len());
                for item in arr {
                    let raw = item
                        .as_str()
                        .map(str::trim)
                        .ok_or_else(|| ModuleError::einval("target_ips entries must be strings"))?;
                    let ip: Ipv4Addr = raw.parse().map_err(|_| {
                        ModuleError::einval(format!("invalid IPv4 address '{raw}' in target_ips"))
                    })?;
                    let canonical = ip.to_string();
                    if !validated.contains(&canonical) {
                        validated.push(canonical);
                    }
                }
                next.target_ips = validated;
            }

            let resolved =
                detect_wan_iface(&next.wan_iface, self.runtime_cfg.fixture_dir.as_deref());
            guard.config = next;
            guard.resolved_wan_iface = resolved.clone();

            if !guard.config.enabled {
                guard.engine.clear_active_and_candidates();
            } else if !guard.config.auto_tag_ef {
                guard.engine.clear_ef_tagged();
            }

            guard.persist_config()?;
            let tuples = if guard.config.enabled && guard.config.auto_tag_ef {
                guard.engine.all_active_nft_tuples()
            } else {
                Vec::new()
            };
            (
                guard.config.enabled,
                guard.config.auto_tag_ef,
                resolved,
                tuples,
                guard.config_json(),
            )
        };

        let now_mono = self.now_mono_ms();
        let (nft_status, tagged, qos_consumer) = {
            let mut nft_guard = self.nft.lock().unwrap_or_else(|e| e.into_inner());
            let st = nft_guard.reconcile(enabled, auto_tag_ef, &resolved_wan);
            let tagged = if enabled && auto_tag_ef && !active_tuples.is_empty() {
                nft_guard.upsert_flows(&active_tuples)
            } else {
                false
            };
            let qos = nft_guard.refresh_qos_consumer(&resolved_wan, now_mono, QOS_PROBE_MS);
            (st.as_str(), tagged, qos)
        };

        if tagged && !active_tuples.is_empty() {
            let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
            guard.engine.mark_flows_tagged(&active_tuples, now_mono);
        }

        Ok(json!({
            "ok": true,
            "config": cfg_json,
            "nft_status": nft_status,
            "qos_consumer": qos_consumer,
        }))
    }

    fn write_learned_label(
        &mut self,
        state_arc: &Arc<Mutex<SharedState>>,
        params: &Value,
    ) -> Result<Value, ModuleError> {
        let obj = params
            .as_object()
            .ok_or_else(|| ModuleError::einval("learned_label params must be an object"))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModuleError::einval("learned_label requires 'id'"))?;
        let raw_label = obj
            .get("label")
            .and_then(Value::as_str)
            .ok_or_else(|| ModuleError::einval("learned_label requires string 'label'"))?;
        let label = raw_label.trim();
        if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
            return Err(ModuleError::einval(format!(
                "label must be <= {MAX_LABEL_CHARS} printable characters"
            )));
        }

        let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard.requests = guard.requests.saturating_add(1);
        let item = guard
            .engine
            .set_learned_label(id, label.to_string())
            .ok_or_else(|| ModuleError::enoent(format!("unknown learned entry '{id}'")))?;
        guard.persist_learned()?;
        Ok(json!({
            "ok": true,
            "item": item,
        }))
    }

    fn write_learned_exclude(
        &mut self,
        state_arc: &Arc<Mutex<SharedState>>,
        params: &Value,
    ) -> Result<Value, ModuleError> {
        let obj = params
            .as_object()
            .ok_or_else(|| ModuleError::einval("learned_exclude params must be an object"))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModuleError::einval("learned_exclude requires 'id'"))?;
        let excluded = obj
            .get("excluded")
            .and_then(Value::as_bool)
            .ok_or_else(|| ModuleError::einval("learned_exclude requires boolean 'excluded'"))?;

        let (item, removed_tuples) = {
            let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
            guard.requests = guard.requests.saturating_add(1);
            let res = guard
                .engine
                .set_learned_excluded(id, excluded)
                .ok_or_else(|| ModuleError::enoent(format!("unknown learned entry '{id}'")))?;
            guard.persist_learned()?;
            res
        };

        if !removed_tuples.is_empty() {
            let mut nft_guard = self.nft.lock().unwrap_or_else(|e| e.into_inner());
            nft_guard.delete_flows(&removed_tuples);
        }

        Ok(json!({
            "ok": true,
            "item": item,
            "removed_active": removed_tuples.len(),
        }))
    }

    fn write_learned_delete(
        &mut self,
        state_arc: &Arc<Mutex<SharedState>>,
        params: &Value,
    ) -> Result<Value, ModuleError> {
        let id = params
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModuleError::einval("learned_delete requires 'id'"))?;

        let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard.requests = guard.requests.saturating_add(1);
        if !guard.engine.delete_learned(id) {
            return Err(ModuleError::enoent(format!(
                "unknown learned entry '{id}'"
            )));
        }
        guard.persist_learned()?;
        Ok(json!({
            "ok": true,
            "id": id,
            "deleted": true,
        }))
    }

    fn write_sessions_clear(
        &mut self,
        state_arc: &Arc<Mutex<SharedState>>,
    ) -> Result<Value, ModuleError> {
        let mut guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard.requests = guard.requests.saturating_add(1);
        let cleared = guard.engine.clear_sessions();
        guard.persist_sessions()?;
        Ok(json!({
            "ok": true,
            "cleared": cleared,
        }))
    }

    fn wire_status_details(&mut self) -> Value {
        let init_err = self.ensure_initialized().err().map(|e| e.to_string());
        let now_mono = self.now_mono_ms();
        let wan_iface = self.state.as_ref().map(|s| {
            let guard = s.lock().unwrap_or_else(|e| e.into_inner());
            guard.resolved_wan_iface.clone()
        });
        let (nft_status, ef_packets, ef_bytes, qos_consumer) = match wan_iface.as_deref() {
            Some(wan) => self.refresh_nft_and_qos(wan, now_mono),
            None => {
                let mut nft_guard = self.nft.lock().unwrap_or_else(|e| e.into_inner());
                let (pkts, bytes) = nft_guard.refresh_counters(now_mono, COUNTER_RPC_MIN_MS);
                (
                    nft_guard.status().as_str(),
                    pkts,
                    bytes,
                    nft_guard.qos_consumer().clone(),
                )
            }
        };
        if let Some(state_arc) = &self.state {
            let guard = state_arc.lock().unwrap_or_else(|e| e.into_inner());
            let mut v = json!({
                "ok": init_err.is_none(),
                "id": MODULE_ID,
                "module_id": MODULE_ID,
                "version": MODULE_VERSION,
                "enabled": guard.config.enabled,
                "auto_tag_ef": guard.config.auto_tag_ef,
                "wan_iface": guard.resolved_wan_iface,
                "nft_status": nft_status,
                "qos_consumer": qos_consumer,
                "active_count": guard.engine.active_count(),
                "learned_count": guard.engine.learned().len(),
                "session_count": guard.engine.sessions().len(),
                "ef_packets": ef_packets,
                "ef_bytes": ef_bytes,
                "fixture_mode": self.runtime_cfg.fixture_dir.is_some(),
                "requests": guard.requests,
                "limits": self.manifest.limits,
            });
            if let Some(err) = init_err {
                v["error"] = json!(err);
            }
            v
        } else {
            json!({
                "ok": false,
                "id": MODULE_ID,
                "module_id": MODULE_ID,
                "version": MODULE_VERSION,
                "nft_status": nft_status,
                "qos_consumer": qos_consumer,
                "error": init_err,
            })
        }
    }
}

impl Drop for GameBoostModule {
    fn drop(&mut self) {
        self.stop_radar_thread();
    }
}

impl ZoraModule for GameBoostModule {
    fn id(&self) -> &str {
        MODULE_ID
    }

    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn start(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleError> {
        let state = self.ensure_initialized()?;
        self.started = true;
        self.spawn_radar_thread(state);
        Ok(())
    }

    fn tick(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleError> {
        let state = self.ensure_initialized()?;
        run_single_radar_tick(
            &state,
            &self.nft,
            self.runtime_cfg.fixture_dir.as_deref(),
            self.epoch,
        );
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
        self.started = false;
        self.stop_radar_thread();
        let mut nft_guard = self.nft.lock().unwrap_or_else(|e| e.into_inner());
        nft_guard.teardown();
        Ok(())
    }
}

/// Dispatch one L2 wire request while enforcing manifest read/write ACLs.
pub fn handle_request(module: &mut GameBoostModule, request: &WireRequest) -> WireResponse {
    let manifest = module.manifest().clone();
    match request {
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
            let details = module.wire_status_details();
            WireResponse::Status {
                status: if module.started { "running" } else { "ready" }.to_string(),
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
    module: &mut GameBoostModule,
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
    module: Arc<Mutex<GameBoostModule>>,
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;
    use zora_module::{validate_manifest, ModuleContext, ModuleKind, ModuleScope, ZoraModule};

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "zora-game-boost-unit-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp root");
            Self(path)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn manifest_validates_and_matches_spec() {
        let manifest = module_manifest();
        validate_manifest(&manifest).expect("manifest must validate");
        assert_eq!(manifest.id, "zora.game.boost");
        assert_eq!(manifest.version, "0.1.7");
        assert_eq!(manifest.kind, ModuleKind::L2);
        assert_eq!(manifest.scope, ModuleScope::Local);
        assert_eq!(manifest.min_zorad_version.as_deref(), Some("4.4.0"));
        assert_eq!(manifest.display_name.as_deref(), Some("Game Boost"));
        assert_eq!(
            manifest.read_actions,
            vec![
                "status",
                "live",
                "config_get",
                "learned_list",
                "sessions_list",
                "ui_schema"
            ]
        );
        assert_eq!(
            manifest.write_actions,
            vec![
                "config_set",
                "learned_label",
                "learned_exclude",
                "learned_delete",
                "sessions_clear"
            ]
        );
        assert_eq!(manifest.allowed_paths, vec!["data"]);
        assert_eq!(manifest.ui_entry.as_deref(), Some("ui/index.html"));
        assert_eq!(manifest.limits.mem_mb, 32);
        assert_eq!(manifest.limits.rpc_timeout_ms, 2000);
        assert_eq!(manifest.limits.job_timeout_ms, 10000);
    }

    #[test]
    fn data_dir_normalization_never_creates_nested_data_data() {
        let td = TempRoot::new("datadir");
        let root_arg = td.0.join("zora.game.boost");
        let data_arg = root_arg.join("data");

        let s1 = resolve_storage_dir(&root_arg).expect("resolve root");
        let s2 = resolve_storage_dir(&data_arg).expect("resolve data");
        assert_eq!(s1, s2);
        assert_eq!(s1.file_name(), Some(OsStr::new("data")));
        assert!(!s1.join("data").exists(), "must never create nested data/data/");
    }

    #[test]
    fn confined_persistence_and_all_rpc_actions_work() {
        let td = TempRoot::new("rpc");
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let data_dir = td.0.join("zora.game.boost/data");

        // Seed learned + sessions files via ConfinedDir before starting module.
        let storage = resolve_storage_dir(&data_dir).unwrap();
        let confined = ConfinedDir::open(&storage).unwrap();
        write_json_atomic(
            &confined,
            &storage,
            LEARNED_FILE,
            LEARNED_TMP,
            &json!({
                "items": [{
                    "id": "60-29-247-0_50508",
                    "subnet": "60.29.247.0/24",
                    "port_min": 50508,
                    "port_max": 50508,
                    "label": "",
                    "excluded": false,
                    "hits": 3,
                    "first_seen": 1700000000,
                    "last_seen": 1700000500,
                    "sample_tx_avg": 88.0,
                    "sample_rx_avg": 180.0
                }]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();
        write_json_atomic(
            &confined,
            &storage,
            SESSIONS_FILE,
            SESSIONS_TMP,
            &json!({
                "items": [{
                    "id": "sess_1700000000_1",
                    "src_ip": "192.168.1.105",
                    "dst_ip": "60.29.247.15",
                    "dst_subnet": "60.29.247.0/24",
                    "dport": 50508,
                    "label": "",
                    "started_at": 1700000000,
                    "ended_at": 1700000600,
                    "duration_s": 600,
                    "peak_tx_pps": 28.0,
                    "peak_rx_pps": 32.0,
                    "tx_avg": 88.0,
                    "rx_avg": 180.0,
                    "tx_packets": 12000,
                    "rx_packets": 14000,
                    "tx_bytes": 1056000,
                    "rx_bytes": 2520000,
                    "sibling_count": 1,
                    "ef_tagged": true
                }]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();

        let cfg = GameBoostConfig::new(&data_dir).with_fixture_dir(&fixture_dir);
        let mut module = GameBoostModule::new(cfg);
        let ctx = ModuleContext::new(&data_dir, MODULE_ID);
        module.start(&ctx).expect("start");

        // config_set persists 0600 config.json and validates target_ips
        let bad_ip = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "config_set".into(),
                params: json!({ "target_ips": ["not-an-ip"] }),
            },
        );
        assert_eq!(bad_ip.error_code(), Some(ErrorCode::Einval));

        let set_resp = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "config_set".into(),
                params: json!({
                    "enabled": true,
                    "auto_tag_ef": true,
                    "wan_iface": "auto",
                    "target_ips": ["192.168.1.105", "192.168.1.105"]
                }),
            },
        );
        match set_resp {
            WireResponse::Write { data } => {
                assert_eq!(data["ok"], json!(true));
                assert_eq!(data["nft_status"], json!("dry_run"));
                assert_eq!(data["config"]["resolved_wan_iface"], json!("pppoe-wan"));
                assert_eq!(data["config"]["target_ips"], json!(["192.168.1.105"]));
            }
            other => panic!("unexpected config_set response: {other:?}"),
        }
        let cfg_meta = fs::symlink_metadata(storage.join("config.json")).unwrap();
        assert_eq!(cfg_meta.permissions().mode() & 0o777, 0o600);

        // learned_label
        let lbl = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "learned_label".into(),
                params: json!({ "id": "60-29-247-0_50508", "label": "  Honor of Kings  " }),
            },
        );
        match lbl {
            WireResponse::Write { data } => {
                assert_eq!(data["item"]["label"], json!("Honor of Kings"));
            }
            other => panic!("unexpected learned_label response: {other:?}"),
        }

        // learned_exclude
        let excl = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "learned_exclude".into(),
                params: json!({ "id": "60-29-247-0_50508", "excluded": true }),
            },
        );
        match excl {
            WireResponse::Write { data } => {
                assert_eq!(data["item"]["excluded"], json!(true));
            }
            other => panic!("unexpected learned_exclude response: {other:?}"),
        }

        // learned_delete
        let del = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "learned_delete".into(),
                params: json!({ "id": "60-29-247-0_50508" }),
            },
        );
        match del {
            WireResponse::Write { data } => {
                assert_eq!(data["deleted"], json!(true));
            }
            other => panic!("unexpected learned_delete response: {other:?}"),
        }

        // sessions_clear
        let clr = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "sessions_clear".into(),
                params: json!({}),
            },
        );
        match clr {
            WireResponse::Write { data } => {
                assert_eq!(data["ok"], json!(true));
                assert_eq!(data["cleared"], json!(1));
            }
            other => panic!("unexpected sessions_clear response: {other:?}"),
        }

        // ACL enforcement: write action over Read must fail with EACCES
        let acl_err = handle_request(
            &mut module,
            &WireRequest::Read {
                action: "config_set".into(),
                params: json!({}),
            },
        );
        assert_eq!(acl_err.error_code(), Some(ErrorCode::Eacces));

        module.stop(&ctx).expect("stop");
    }

    #[test]
    fn ui_schema_v1_contract_covers_idle_active_and_config_sections() {
        let td = TempRoot::new("ui_schema");
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let data_dir = td.0.join("zora.game.boost/data");

        let storage = resolve_storage_dir(&data_dir).unwrap();
        let confined = ConfinedDir::open(&storage).unwrap();
        write_json_atomic(
            &confined,
            &storage,
            LEARNED_FILE,
            LEARNED_TMP,
            &json!({
                "items": [{
                    "id": "60-29-247-0_50508",
                    "subnet": "60.29.247.0/24",
                    "port_min": 50508,
                    "port_max": 50510,
                    "label": "Honor of Kings",
                    "excluded": false,
                    "hits": 4,
                    "first_seen": 1700000000,
                    "last_seen": 1700000500,
                    "sample_tx_avg": 88.0,
                    "sample_rx_avg": 180.0
                }]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();
        write_json_atomic(
            &confined,
            &storage,
            SESSIONS_FILE,
            SESSIONS_TMP,
            &json!({
                "items": [{
                    "id": "sess_1700000000_1",
                    "src_ip": "192.168.1.105",
                    "dst_ip": "60.29.247.15",
                    "dst_subnet": "60.29.247.0/24",
                    "dport": 50508,
                    "label": "Honor of Kings",
                    "started_at": 1700000000,
                    "ended_at": 1700000600,
                    "duration_s": 600,
                    "peak_tx_pps": 28.0,
                    "peak_rx_pps": 32.0,
                    "tx_avg": 88.0,
                    "rx_avg": 180.0,
                    "tx_packets": 12000,
                    "rx_packets": 14000,
                    "tx_bytes": 1056000,
                    "rx_bytes": 2520000,
                    "sibling_count": 1,
                    "ef_tagged": true
                }]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();

        let cfg = GameBoostConfig::new(&data_dir).with_fixture_dir(&fixture_dir);
        let mut module = GameBoostModule::new(cfg);
        let ctx = ModuleContext::new(&data_dir, MODULE_ID);
        module.start(&ctx).expect("start");

        // 1. Read ui_schema in default idle fixture state
        let resp = handle_request(
            &mut module,
            &WireRequest::Read {
                action: "ui_schema".into(),
                params: json!({}),
            },
        );
        let data = match resp {
            WireResponse::Read { data } => data,
            other => panic!("unexpected ui_schema response: {other:?}"),
        };

        assert_eq!(data["schema_version"], json!(1));
        assert_eq!(data["module_id"], json!("zora.game.boost"));
        assert_eq!(data["title"], json!({ "zh": "游戏加速", "en": "Game Boost" }));
        assert_eq!(data["badge"], json!("L2 · Game Boost"));
        assert_eq!(data["poll_sec"], json!(3));

        // Card structure & blocks
        let card = &data["card"];
        assert_eq!(card["widget_id"], json!("game_boost"));
        assert_eq!(card["def_w"], json!(4));
        assert_eq!(card["def_h"], json!(2));
        let blocks = card["blocks"].as_array().expect("card.blocks array");
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0]["type"], json!("kpi"));
        let kpis = blocks[0]["items"].as_array().expect("kpi items");
        assert_eq!(kpis.len(), 3);
        assert_eq!(kpis[0]["value"], json!("1420"));
        assert_eq!(kpis[0]["sub"], json!("180.3 KB"));
        assert_eq!(kpis[0]["tone"], json!("ok"));
        assert_eq!(kpis[1]["value"], json!("1"));
        assert_eq!(kpis[2]["value"], json!("1"));

        assert_eq!(blocks[1]["type"], json!("list"));
        assert_eq!(
            blocks[1]["title"],
            json!({ "zh": "最近对局", "en": "Recent Matches" })
        );
        assert_eq!(blocks[1]["collapsible"], json!(true));
        assert!(blocks[1]["empty"]["zh"]
            .as_str()
            .unwrap()
            .contains("pppoe-wan"));
        assert_eq!(blocks[1]["items"].as_array().unwrap().len(), 1);
        assert_eq!(blocks[1]["items"][0]["title"], json!("Honor of Kings"));
        assert_eq!(blocks[1]["items"][0]["inspect_ip"], json!("192.168.1.105"));
        let recent_badges = blocks[1]["items"][0]["badges"].as_array().unwrap();
        assert!(
            !recent_badges.iter().any(|b| b["text"] == json!("+1")),
            "Bento card recent matches must not emit +N sibling_count badge"
        );

        assert_eq!(blocks[2]["type"], json!("kv"));
        let kv_rows = blocks[2]["rows"].as_array().unwrap();
        assert_eq!(kv_rows.len(), 1);
        assert_eq!(
            kv_rows[0]["key"],
            json!({ "zh": "QoS 消费端", "en": "QoS Consumer" })
        );
        assert!(!kv_rows.iter().any(|r| {
            r["key"]["en"] == json!("Mechanism") || r["key"]["zh"] == json!("实现方式")
        }));
        assert!(data["description"]["zh"]
            .as_str()
            .unwrap()
            .contains("DSCP EF (46)"));
        assert!(data["description"]["en"]
            .as_str()
            .unwrap()
            .contains("DSCP EF (46)"));

        // Config fields & sections
        let config = &data["config"];
        assert_eq!(config["read_action"], json!("ui_schema"));
        assert_eq!(config["write_action"], json!("config_set"));
        let fields = config["fields"].as_array().expect("config.fields array");
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0]["key"], json!("enabled"));
        assert_eq!(fields[0]["type"], json!("bool"));
        assert_eq!(fields[0]["value"], json!(true));
        assert_eq!(fields[1]["key"], json!("auto_tag_ef"));
        assert_eq!(fields[1]["value"], json!(true));
        assert_eq!(fields[2]["key"], json!("target_ips"));
        assert_eq!(fields[2]["type"], json!("list_ip"));
        assert_eq!(fields[2]["value"], json!([]));
        assert_eq!(fields[3]["key"], json!("wan_iface"));
        assert_eq!(fields[3]["placeholder"], json!("auto (pppoe-wan)"));
        assert_eq!(fields[3]["value"], json!("auto"));

        let sections = config["sections"]
            .as_array()
            .expect("config.sections array");
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0]["type"], json!("list"));
        let learned_items = sections[0]["items"].as_array().unwrap();
        assert_eq!(learned_items.len(), 1);
        assert_eq!(learned_items[0]["title"], json!("60.29.247.0/24:50508–50510"));
        let actions = learned_items[0]["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0]["action"], json!("learned_exclude"));
        assert_eq!(actions[0]["params"]["excluded"], json!(true));
        assert_eq!(actions[1]["action"], json!("learned_delete"));
        assert_eq!(actions[1]["confirm"], json!(true));

        assert_eq!(sections[1]["type"], json!("list"));
        assert_eq!(
            sections[1]["header_action"]["action"],
            json!("sessions_clear")
        );
        assert_eq!(sections[1]["header_action"]["confirm"], json!(true));
        assert_eq!(sections[1]["items"].as_array().unwrap().len(), 1);
        let history_badges = sections[1]["items"][0]["badges"].as_array().unwrap();
        assert!(
            !history_badges.iter().any(|b| b["text"] == json!("+1")),
            "SDUI history list must not emit +N sibling_count badge"
        );

        // 2. Status pill transitions: monitor-only, disabled, active nft, missing QoS, and active flow
        {
            let state_arc = module.ensure_initialized().unwrap();
            let mut guard = state_arc.lock().unwrap();
            let qos_ok = QosConsumerStatus {
                kind: "qosmate".into(),
                active: true,
                detail: "QoSmate (HFSC+CAKE · EF → 1:11)".into(),
            };
            let qos_none = QosConsumerStatus::none();

            // Active nft_status when idle & enabled & auto_tag_ef & active QoS consumer
            let active_nft_ui = guard.action_ui_schema(0, "active", 0, 0, &qos_ok);
            assert_eq!(
                active_nft_ui["card"]["status_pill"],
                json!({
                    "text": { "zh": "守护中", "en": "Ready" },
                    "tone": "ok",
                })
            );

            // Unavailable nft_status -> warn pill ("未启用" / "Disabled")
            let unavail_ui = guard.action_ui_schema(0, "unavailable", 0, 0, &qos_ok);
            assert_eq!(
                unavail_ui["card"]["status_pill"],
                json!({
                    "text": { "zh": "未启用", "en": "Disabled" },
                    "tone": "warn",
                })
            );

            // Active nft_status without downstream QoS shaper -> amber warning pill
            let no_qos_ui = guard.action_ui_schema(0, "active", 0, 0, &qos_none);
            assert_eq!(
                no_qos_ui["card"]["status_pill"],
                json!({
                    "text": {
                        "zh": "仅打标",
                        "en": "Tagging Only",
                    },
                    "tone": "warn",
                })
            );

            // Monitor-only (!auto_tag_ef)
            guard.config.auto_tag_ef = false;
            let mon_ui = guard.action_ui_schema(0, "disabled", 0, 0, &qos_none);
            assert_eq!(
                mon_ui["card"]["status_pill"],
                json!({
                    "text": { "zh": "仅监测", "en": "Monitor Only" },
                    "tone": "muted",
                })
            );

            // Disabled (!enabled)
            guard.config.enabled = false;
            let off_ui = guard.action_ui_schema(0, "disabled", 0, 0, &qos_none);
            assert_eq!(
                off_ui["card"]["status_pill"],
                json!({
                    "text": { "zh": "已停用", "en": "Paused" },
                    "tone": "muted",
                })
            );

            // Active flow via learned fast-path promotes immediately on 2nd snapshot
            guard.config.enabled = true;
            guard.config.auto_tag_ef = true;
            let cfg_clone = guard.config.clone();
            let flow0 = parse_conntrack_udp(
                "ipv4 2 udp 17 179 src=192.168.1.105 dst=60.29.247.15 sport=54321 dport=50508 \
                 packets=100 bytes=8800 src=60.29.247.15 dst=112.64.10.20 sport=50508 dport=54321 \
                 packets=120 bytes=21600 [ASSURED] mark=0 use=2",
            );
            let flow1 = parse_conntrack_udp(
                "ipv4 2 udp 17 179 src=192.168.1.105 dst=60.29.247.15 sport=54321 dport=50508 \
                 packets=144 bytes=12672 src=60.29.247.15 dst=112.64.10.20 sport=50508 dport=54321 \
                 packets=172 bytes=30960 [ASSURED] mark=0 use=2",
            );
            guard.engine.process_snapshot(&flow0, &cfg_clone, 1000, 1700001000);
            let out = guard.engine.process_snapshot(&flow1, &cfg_clone, 3000, 1700001002);
            guard.engine.mark_flows_tagged(&out.flows_to_tag, 3000);

            let live_ui = guard.action_ui_schema(3000, "active", 200, 24000, &qos_ok);
            assert_eq!(
                live_ui["card"]["status_pill"],
                json!({
                    "text": { "zh": "对局中 · 1 流", "en": "In Match · 1" },
                    "tone": "ok",
                })
            );
            let live_blocks = live_ui["card"]["blocks"].as_array().unwrap();
            assert_eq!(live_blocks.len(), 4);
            assert_eq!(
                live_blocks[1]["title"],
                json!({ "zh": "活跃对局流", "en": "Active Match Flows" })
            );
            assert_eq!(live_blocks[1]["collapsible"], json!(false));
            assert_eq!(
                live_blocks[2]["title"],
                json!({ "zh": "最近对局", "en": "Recent Matches" })
            );
            assert_eq!(live_blocks[2]["collapsible"], json!(true));
            assert_eq!(live_blocks[3]["type"], json!("kv"));
            let f0 = &live_blocks[1]["items"][0];
            assert_eq!(f0["title"], json!("192.168.1.105 → 60.29.247.15:50508"));
            assert_eq!(f0["meta"], json!("22.0/26.0 pps · 88/180 B"));
            assert_eq!(f0["inspect_ip"], json!("192.168.1.105"));
            let badges = f0["badges"].as_array().unwrap();
            assert!(badges.iter().any(|b| b["text"] == json!("EF")));
            assert!(badges
                .iter()
                .any(|b| b["text"] == json!({ "zh": "秒命中", "en": "Fast" })));
            assert!(badges.iter().any(|b| b["text"] == json!("Honor of Kings")));
        }

        // 3. ACL enforcement: ui_schema over Write must fail with EACCES
        let write_ui = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "ui_schema".into(),
                params: json!({}),
            },
        );
        assert_eq!(write_ui.error_code(), Some(ErrorCode::Eacces));

        module.stop(&ctx).expect("stop");
    }

    #[test]
    fn ui_schema_and_rpcs_emit_geo_cc_geo_and_region_badges_without_xdb() {
        let td = TempRoot::new("geo_ui_schema");
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let data_dir = td.0.join("zora.game.boost/data");

        let storage = resolve_storage_dir(&data_dir).unwrap();
        let confined = ConfinedDir::open(&storage).unwrap();
        write_json_atomic(
            &confined,
            &storage,
            LEARNED_FILE,
            LEARNED_TMP,
            &json!({
                "items": [{
                    "id": "153-3-246-0_40410",
                    "subnet": "153.3.246.0/24",
                    "port_min": 40410,
                    "port_max": 40410,
                    "label": "Honor of Kings",
                    "geo_cc": "CN",
                    "geo": "江苏·南京 电信",
                    "excluded": false,
                    "hits": 3,
                    "first_seen": 1700000000,
                    "last_seen": 1700000500,
                    "sample_tx_avg": 95.0,
                    "sample_rx_avg": 230.0
                }]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();
        write_json_atomic(
            &confined,
            &storage,
            SESSIONS_FILE,
            SESSIONS_TMP,
            &json!({
                "items": [{
                    "id": "sess_geo_1",
                    "src_ip": "192.168.1.105",
                    "dst_ip": "153.3.246.150",
                    "dst_subnet": "153.3.246.0/24",
                    "dport": 40410,
                    "label": "Honor of Kings",
                    "geo_cc": "CN",
                    "geo": "江苏·南京 电信",
                    "started_at": 1700000000,
                    "ended_at": 1700000600,
                    "duration_s": 600,
                    "peak_tx_pps": 28.0,
                    "peak_rx_pps": 32.0,
                    "tx_avg": 95.0,
                    "rx_avg": 230.0,
                    "tx_packets": 12000,
                    "rx_packets": 14000,
                    "tx_bytes": 1140000,
                    "rx_bytes": 3220000,
                    "sibling_count": 0,
                    "ef_tagged": true
                }]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();

        let cfg = GameBoostConfig::new(&data_dir).with_fixture_dir(&fixture_dir);
        let mut module = GameBoostModule::new(cfg);
        let ctx = ModuleContext::new(&data_dir, MODULE_ID);
        module.start(&ctx).expect("start");

        // learned_list & sessions_list expose geo_cc and geo directly
        let learned_resp = match handle_request(
            &mut module,
            &WireRequest::Read {
                action: "learned_list".into(),
                params: json!({}),
            },
        ) {
            WireResponse::Read { data } => data,
            other => panic!("unexpected learned_list: {other:?}"),
        };
        assert_eq!(learned_resp["items"][0]["geo_cc"], json!("CN"));
        assert_eq!(learned_resp["items"][0]["geo"], json!("江苏·南京 电信"));

        let sessions_resp = match handle_request(
            &mut module,
            &WireRequest::Read {
                action: "sessions_list".into(),
                params: json!({}),
            },
        ) {
            WireResponse::Read { data } => data,
            other => panic!("unexpected sessions_list: {other:?}"),
        };
        assert_eq!(sessions_resp["items"][0]["geo_cc"], json!("CN"));
        assert_eq!(sessions_resp["items"][0]["geo"], json!("江苏·南京 电信"));

        // ui_schema exposes geo_cc, geo, and crisp region badge with geo_cc on card & config lists
        let ui = match handle_request(
            &mut module,
            &WireRequest::Read {
                action: "ui_schema".into(),
                params: json!({}),
            },
        ) {
            WireResponse::Read { data } => data,
            other => panic!("unexpected ui_schema: {other:?}"),
        };

        let expected_badge = json!({
            "text": "CN · 江苏·南京 电信",
            "tone": "muted",
            "geo_cc": "CN",
        });

        let recent_card = &ui["card"]["blocks"][1]["items"][0];
        assert_eq!(recent_card["geo_cc"], json!("CN"));
        assert_eq!(recent_card["geo"], json!("江苏·南京 电信"));
        assert!(recent_card["badges"]
            .as_array()
            .unwrap()
            .contains(&expected_badge));

        let learned_item = &ui["config"]["sections"][0]["items"][0];
        assert_eq!(learned_item["geo_cc"], json!("CN"));
        assert_eq!(learned_item["geo"], json!("江苏·南京 电信"));
        assert!(learned_item["badges"]
            .as_array()
            .unwrap()
            .contains(&expected_badge));

        let hist_item = &ui["config"]["sections"][1]["items"][0];
        assert_eq!(hist_item["geo_cc"], json!("CN"));
        assert_eq!(hist_item["geo"], json!("江苏·南京 电信"));
        assert!(hist_item["badges"]
            .as_array()
            .unwrap()
            .contains(&expected_badge));

        // Active flow without .xdb degrades silently to empty geo_cc/geo and omits empty badge
        {
            let state_arc = module.ensure_initialized().unwrap();
            let mut guard = state_arc.lock().unwrap();
            guard.engine.clear_active_and_candidates();
            let cfg_clone = guard.config.clone();
            let f0 = parse_conntrack_udp(
                "ipv4 2 udp 17 179 src=192.168.1.105 dst=153.3.246.150 sport=61200 dport=40410 \
                 packets=50 bytes=4750 src=153.3.246.150 dst=112.64.10.20 sport=40410 dport=61200 \
                 packets=60 bytes=13800 [ASSURED] mark=0 use=2",
            );
            let f1 = parse_conntrack_udp(
                "ipv4 2 udp 17 179 src=192.168.1.105 dst=153.3.246.150 sport=61200 dport=40410 \
                 packets=86 bytes=8170 src=153.3.246.150 dst=112.64.10.20 sport=40410 dport=61200 \
                 packets=108 bytes=24840 [ASSURED] mark=0 use=2",
            );
            guard.engine.process_snapshot(&f0, &cfg_clone, 1000, 1700001000);
            guard.engine.process_snapshot(&f1, &cfg_clone, 3000, 1700001002);
            let live_ui = guard.action_ui_schema(3000, "active", 0, 0, &QosConsumerStatus::none());
            let af = &live_ui["card"]["blocks"][1]["items"][0];
            assert_eq!(af["geo_cc"], json!(""));
            assert_eq!(af["geo"], json!(""));
            assert!(!af["badges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b.get("geo_cc").is_some()));
        }

        // geo_badge helper formats country-only, region-only, and full pairs cleanly
        assert_eq!(geo_badge("", ""), None);
        assert_eq!(
            geo_badge("JP", "日本 东京"),
            Some(json!({ "text": "JP · 日本 东京", "tone": "muted", "geo_cc": "JP" }))
        );
        assert_eq!(
            geo_badge("", "江苏 电信"),
            Some(json!({ "text": "江苏 电信", "tone": "muted", "geo_cc": "" }))
        );
        assert_eq!(
            geo_badge("HK", ""),
            Some(json!({ "text": "HK", "tone": "muted", "geo_cc": "HK" }))
        );

        module.stop(&ctx).expect("stop");
    }

    #[test]
    fn appid_auto_identification_label_priority_and_ui_schema_badges() {
        let td = TempRoot::new("appid_ui_schema");
        let fixture_dir = td.0.join("fixtures");
        fs::create_dir_all(&fixture_dir).unwrap();
        // Copy baseline route + nf_conntrack + nft_counters fixtures if present, or write minimal ones.
        fs::write(fixture_dir.join("nf_conntrack"), "").unwrap();
        fs::write(
            fixture_dir.join("route"),
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             pppoe-wan\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
        )
        .unwrap();
        fs::write(
            fixture_dir.join("apps.json"),
            r#"{
                "apps": [
                    { "name": "Steam", "sigs": [{ "ip": "153.3.246.0/24" }] }
                ]
            }"#,
        )
        .unwrap();
        fs::write(
            fixture_dir.join("app_ips.json"),
            r#"{
                "王者荣耀": ["60.29.247.15", "60.29.247.88"]
            }"#,
        )
        .unwrap();

        let data_dir = td.0.join("zora.game.boost/data");
        let storage = resolve_storage_dir(&data_dir).unwrap();
        let confined = ConfinedDir::open(&storage).unwrap();

        // Seed 2 learned servers & 2 sessions:
        // 1) 60.29.247.0/24 -> manual label "王者五排" + auto app_name "王者荣耀" (differ -> label accent + app_name kind:app)
        // 2) 153.3.246.0/24 -> empty label + auto app_name "Steam" (-> app_name kind:app without tone:accent)
        write_json_atomic(
            &confined,
            &storage,
            LEARNED_FILE,
            LEARNED_TMP,
            &json!({
                "items": [
                    {
                        "id": "60-29-247-0_50508",
                        "subnet": "60.29.247.0/24",
                        "port_min": 50508,
                        "port_max": 50508,
                        "label": "王者五排",
                        "excluded": false,
                        "hits": 5,
                        "first_seen": 1700000000,
                        "last_seen": 1700000600,
                        "sample_tx_avg": 88.0,
                        "sample_rx_avg": 180.0
                    },
                    {
                        "id": "153-3-246-0_40410",
                        "subnet": "153.3.246.0/24",
                        "port_min": 40410,
                        "port_max": 40410,
                        "label": "",
                        "excluded": false,
                        "hits": 2,
                        "first_seen": 1700000100,
                        "last_seen": 1700000500,
                        "sample_tx_avg": 95.0,
                        "sample_rx_avg": 230.0
                    }
                ]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();
        write_json_atomic(
            &confined,
            &storage,
            SESSIONS_FILE,
            SESSIONS_TMP,
            &json!({
                "items": [
                    {
                        "id": "sess_hok",
                        "src_ip": "192.168.1.105",
                        "dst_ip": "60.29.247.15",
                        "dst_subnet": "60.29.247.0/24",
                        "dport": 50508,
                        "label": "王者五排",
                        "started_at": 1700000000,
                        "ended_at": 1700000600,
                        "duration_s": 600,
                        "peak_tx_pps": 28.0,
                        "peak_rx_pps": 32.0,
                        "tx_avg": 88.0,
                        "rx_avg": 180.0,
                        "tx_packets": 12000,
                        "rx_packets": 14000,
                        "tx_bytes": 1056000,
                        "rx_bytes": 2520000,
                        "sibling_count": 0,
                        "ef_tagged": true
                    },
                    {
                        "id": "sess_steam",
                        "src_ip": "192.168.1.105",
                        "dst_ip": "153.3.246.150",
                        "dst_subnet": "153.3.246.0/24",
                        "dport": 40410,
                        "label": "",
                        "started_at": 1700000100,
                        "ended_at": 1700000500,
                        "duration_s": 400,
                        "peak_tx_pps": 20.0,
                        "peak_rx_pps": 25.0,
                        "tx_avg": 95.0,
                        "rx_avg": 230.0,
                        "tx_packets": 8000,
                        "rx_packets": 9000,
                        "tx_bytes": 760000,
                        "rx_bytes": 2070000,
                        "sibling_count": 0,
                        "ef_tagged": true
                    }
                ]
            }),
            MAX_DATA_BYTES,
        )
        .unwrap();

        let cfg = GameBoostConfig::new(&data_dir).with_fixture_dir(&fixture_dir);
        let mut module = GameBoostModule::new(cfg);
        let ctx = ModuleContext::new(&data_dir, MODULE_ID);
        module.start(&ctx).expect("start");

        // learned_list & sessions_list expose backfilled app_name and preserve manual label
        let learned_resp = match handle_request(
            &mut module,
            &WireRequest::Read {
                action: "learned_list".into(),
                params: json!({}),
            },
        ) {
            WireResponse::Read { data } => data,
            other => panic!("unexpected learned_list: {other:?}"),
        };
        assert_eq!(learned_resp["items"][0]["label"], json!("王者五排"));
        assert_eq!(learned_resp["items"][0]["app_name"], json!("王者荣耀"));
        assert_eq!(learned_resp["items"][1]["label"], json!(""));
        assert_eq!(learned_resp["items"][1]["app_name"], json!("Steam"));

        let sessions_resp = match handle_request(
            &mut module,
            &WireRequest::Read {
                action: "sessions_list".into(),
                params: json!({}),
            },
        ) {
            WireResponse::Read { data } => data,
            other => panic!("unexpected sessions_list: {other:?}"),
        };
        assert_eq!(sessions_resp["items"][0]["label"], json!("王者五排"));
        assert_eq!(sessions_resp["items"][0]["app_name"], json!("王者荣耀"));
        assert_eq!(sessions_resp["items"][1]["label"], json!(""));
        assert_eq!(sessions_resp["items"][1]["app_name"], json!("Steam"));

        // Promote both active flows and inspect live + ui_schema v1 badges across all 4 lists
        {
            let state_arc = module.ensure_initialized().unwrap();
            let mut guard = state_arc.lock().unwrap();
            guard.engine.clear_active_and_candidates();
            let cfg_clone = guard.config.clone();
            let ct0 = parse_conntrack_udp(
                "ipv4 2 udp 17 179 src=192.168.1.105 dst=60.29.247.15 sport=54321 dport=50508 \
                 packets=100 bytes=8800 src=60.29.247.15 dst=112.64.10.20 sport=50508 dport=54321 \
                 packets=120 bytes=21600 [ASSURED] mark=0 use=2\n\
                 ipv4 2 udp 17 179 src=192.168.1.105 dst=153.3.246.150 sport=61200 dport=40410 \
                 packets=50 bytes=4750 src=153.3.246.150 dst=112.64.10.20 sport=40410 dport=61200 \
                 packets=60 bytes=13800 [ASSURED] mark=0 use=2",
            );
            let ct1 = parse_conntrack_udp(
                "ipv4 2 udp 17 179 src=192.168.1.105 dst=60.29.247.15 sport=54321 dport=50508 \
                 packets=144 bytes=12672 src=60.29.247.15 dst=112.64.10.20 sport=50508 dport=54321 \
                 packets=172 bytes=30960 [ASSURED] mark=0 use=2\n\
                 ipv4 2 udp 17 179 src=192.168.1.105 dst=153.3.246.150 sport=61200 dport=40410 \
                 packets=86 bytes=8170 src=153.3.246.150 dst=112.64.10.20 sport=40410 dport=61200 \
                 packets=108 bytes=24840 [ASSURED] mark=0 use=2",
            );
            guard.engine.process_snapshot(&ct0, &cfg_clone, 1000, 1700001000);
            guard.engine.process_snapshot(&ct1, &cfg_clone, 3000, 1700001002);

            let views = guard.engine.active_flow_views(3000);
            assert_eq!(views.len(), 2);
            let steam_v = views.iter().find(|v| v.dst_ip == "153.3.246.150").unwrap();
            assert_eq!(steam_v.label, "");
            assert_eq!(steam_v.app_name, "Steam");
            let hok_v = views.iter().find(|v| v.dst_ip == "60.29.247.15").unwrap();
            assert_eq!(hok_v.label, "王者五排");
            assert_eq!(hok_v.app_name, "王者荣耀");

            let ui = guard.action_ui_schema(3000, "active", 100, 10000, &QosConsumerStatus::none());

            // 1. card.blocks[1] = Active Match Flows
            let steam_app_badge = json!({ "text": "Steam", "kind": "app", "app_class": "game" });
            let hok_app_badge = json!({ "text": "王者荣耀", "kind": "app", "app_class": "game" });
            let active_items = ui["card"]["blocks"][1]["items"].as_array().unwrap();
            let active_steam = active_items.iter().find(|i| i["app_name"] == json!("Steam")).unwrap();
            let active_steam_badges = active_steam["badges"].as_array().unwrap();
            assert!(active_steam_badges.contains(&steam_app_badge));
            assert!(!active_steam_badges
                .iter()
                .any(|b| b["text"] == json!("Steam") && b.get("tone").is_some()));
            let active_hok = active_items.iter().find(|i| i["app_name"] == json!("王者荣耀")).unwrap();
            let active_hok_badges = active_hok["badges"].as_array().unwrap();
            assert!(active_hok_badges.contains(&json!({ "text": "王者五排", "tone": "accent" })));
            assert!(active_hok_badges.contains(&hok_app_badge));
            assert!(!active_hok_badges
                .iter()
                .any(|b| b["text"] == json!("王者荣耀") && b.get("tone").is_some()));

            // 2. card.blocks[2] = Recent Matches
            let recent_items = ui["card"]["blocks"][2]["items"].as_array().unwrap();
            assert_eq!(recent_items[0]["title"], json!("王者五排"));
            assert_eq!(recent_items[0]["app_name"], json!("王者荣耀"));
            let recent0_badges = recent_items[0]["badges"].as_array().unwrap();
            assert!(recent0_badges.contains(&json!({ "text": "王者五排", "tone": "accent" })));
            assert!(recent0_badges.contains(&hok_app_badge));
            assert!(recent0_badges.contains(&json!({ "text": "EF", "tone": "ok" })));
            assert_eq!(recent_items[1]["app_name"], json!("Steam"));
            let recent1_badges = recent_items[1]["badges"].as_array().unwrap();
            assert!(recent1_badges.contains(&steam_app_badge));
            assert!(!recent1_badges
                .iter()
                .any(|b| b["text"] == json!("Steam") && b.get("tone").is_some()));

            // 3. config.sections[0] = Learned Game Servers
            let learned_ui = ui["config"]["sections"][0]["items"].as_array().unwrap();
            assert_eq!(learned_ui[0]["app_name"], json!("王者荣耀"));
            assert!(learned_ui[0]["badges"]
                .as_array()
                .unwrap()
                .contains(&json!({ "text": "王者五排", "tone": "accent" })));
            assert!(learned_ui[0]["badges"]
                .as_array()
                .unwrap()
                .contains(&hok_app_badge));
            assert_eq!(learned_ui[1]["app_name"], json!("Steam"));
            assert!(learned_ui[1]["badges"]
                .as_array()
                .unwrap()
                .contains(&steam_app_badge));

            // 4. config.sections[1] = Recent Matches
            let hist_ui = ui["config"]["sections"][1]["items"].as_array().unwrap();
            assert_eq!(hist_ui[0]["app_name"], json!("王者荣耀"));
            assert!(hist_ui[0]["badges"]
                .as_array()
                .unwrap()
                .contains(&json!({ "text": "王者五排", "tone": "accent" })));
            assert!(hist_ui[0]["badges"]
                .as_array()
                .unwrap()
                .contains(&hok_app_badge));
            assert_eq!(hist_ui[1]["app_name"], json!("Steam"));
            assert!(hist_ui[1]["badges"]
                .as_array()
                .unwrap()
                .contains(&steam_app_badge));
        }

        // Verify equal label == app_name emits only one kind:app badge (no duplicate, no tone:accent).
        let mut dedup_badges = Vec::new();
        push_label_and_app_badges(&mut dedup_badges, "王者荣耀", "王者荣耀");
        assert_eq!(
            dedup_badges,
            vec![json!({ "text": "王者荣耀", "kind": "app", "app_class": "game" })]
        );

        module.stop(&ctx).expect("stop");
    }

    #[test]
    fn qos_consumer_detection_all_modes_and_honest_ui_schema() {
        let cases = [
            (
                "qosmate",
                Some("qdisc hfsc 1: root default 13\nqdisc cake 8011: parent 1:12 besteffort\nqdisc fq_codel 10: parent 1:11\n"),
                Some("table inet dscptag {\n\tmap priomap {\n\t\telements = { ef : 1:11 }\n\t}\n}\n"),
                "qosmate",
                true,
                "QoSmate (HFSC+CAKE · EF → 1:11)",
            ),
            (
                "sqm_cake_diffserv",
                Some("qdisc cake 8001: root bandwidth 100Mbit diffserv4 dual-srchost nat\n"),
                None,
                "sqm_cake_diffserv",
                true,
                "SQM CAKE (diffserv · EF → Voice)",
            ),
            (
                "cake_besteffort",
                Some("qdisc cake 8001: root bandwidth 100Mbit besteffort nat\n"),
                None,
                "cake_besteffort",
                false,
                "CAKE besteffort (ignores DSCP EF)",
            ),
            (
                "none",
                None,
                None,
                "none",
                false,
                "No DSCP-aware QoS shaper detected",
            ),
        ];

        for (tag, tc_fixture, nft_fixture, expected_kind, expected_active, expected_detail) in cases
        {
            let td = TempRoot::new(&format!("qos_{tag}"));
            let fixture_dir = td.0.join("fixtures");
            fs::create_dir_all(&fixture_dir).unwrap();
            fs::write(fixture_dir.join("nf_conntrack"), "").unwrap();
            fs::write(
                fixture_dir.join("route"),
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                 pppoe-wan\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
            )
            .unwrap();
            if let Some(tc) = tc_fixture {
                fs::write(fixture_dir.join("tc_qdisc.txt"), tc).unwrap();
            }
            if let Some(nft) = nft_fixture {
                fs::write(fixture_dir.join("nft_dscptag.txt"), nft).unwrap();
            }

            let data_dir = td.0.join("zora.game.boost/data");
            let cfg = GameBoostConfig::new(&data_dir).with_fixture_dir(&fixture_dir);
            let mut module = GameBoostModule::new(cfg);
            let ctx = ModuleContext::new(&data_dir, MODULE_ID);
            module.start(&ctx).expect("start");

            // Verify `status` and `live` both surface qos_consumer accurately.
            for action in ["status", "live"] {
                let data = match handle_request(
                    &mut module,
                    &WireRequest::Read {
                        action: action.into(),
                        params: json!({}),
                    },
                ) {
                    WireResponse::Read { data } => data,
                    other => panic!("unexpected {action} for {tag}: {other:?}"),
                };
                assert_eq!(data["qos_consumer"]["kind"], json!(expected_kind), "{tag}/{action}");
                assert_eq!(data["qos_consumer"]["active"], json!(expected_active), "{tag}/{action}");
                assert_eq!(data["qos_consumer"]["detail"], json!(expected_detail), "{tag}/{action}");
            }

            // Verify `ui_schema` description, status_pill, and kv block reflect qos_consumer honestly.
            let ui = match handle_request(
                &mut module,
                &WireRequest::Read {
                    action: "ui_schema".into(),
                    params: json!({}),
                },
            ) {
                WireResponse::Read { data } => data,
                other => panic!("unexpected ui_schema for {tag}: {other:?}"),
            };
            assert!(ui["description"]["zh"]
                .as_str()
                .unwrap()
                .contains("DSCP EF (46)"));
            assert!(ui["description"]["en"]
                .as_str()
                .unwrap()
                .contains("QoSmate or SQM CAKE (diffserv)"));

            let kv_block = ui["card"]["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["type"] == json!("kv"))
                .expect("kv block present");
            let rows = kv_block["rows"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0]["key"],
                json!({ "zh": "QoS 消费端", "en": "QoS Consumer" })
            );
            assert_eq!(
                rows[0]["tone"],
                json!(if expected_active { "ok" } else { "warn" }),
                "{tag}"
            );
            if expected_active {
                assert_eq!(rows[0]["value"], json!(expected_detail));
            }
            assert!(!rows.iter().any(|r| {
                r["key"]["en"] == json!("Mechanism") || r["key"]["zh"] == json!("实现方式")
            }));

            if !expected_active {
                assert_eq!(
                    ui["card"]["status_pill"],
                    json!({
                        "text": {
                            "zh": "仅打标",
                            "en": "Tagging Only",
                        },
                        "tone": "warn",
                    }),
                    "inactive QoS must surface warn pill for {tag}"
                );
            } else {
                // With real active nft status, verify clean ok pill for both qosmate and sqm_cake_diffserv.
                let state_arc = module.ensure_initialized().unwrap();
                let guard = state_arc.lock().unwrap();
                let qos_st = QosConsumerStatus {
                    kind: expected_kind.to_string(),
                    active: true,
                    detail: expected_detail.to_string(),
                };
                let active_ui = guard.action_ui_schema(0, "active", 10, 1200, &qos_st);
                assert_eq!(
                    active_ui["card"]["status_pill"],
                    json!({
                        "text": { "zh": "守护中", "en": "Ready" },
                        "tone": "ok",
                    }),
                    "active QoS ({expected_kind}) must surface clean ok pill"
                );
            }

            module.stop(&ctx).expect("stop");
        }
    }
}
