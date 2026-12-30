//! Zora L2 hot-loadable access-point SSH telemetry module (`zora.ap.ssh`).
//!
//! Read actions: `ap_list`, `ap_health`, `ap_radios`, `ap_stations`.
//! Write actions: `ap_upsert`, `ap_remove` (local confined config), plus
//! fail-closed `sta_kick` / `led_set` (require explicit write opt-in AND driver
//! support; built-in drivers intentionally do not claim destructive support).
//!
//! Transport is the real `zora-module` L2 UDS wire protocol: 4-byte big-endian
//! length + UTF-8 JSON frames (`hello`, `status`, `read`, `write`, `stop`).
//! Config is persisted only in the confined `data/aps.json` file.

pub mod drivers;
pub mod ssh;

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zora_module::{
    authorize_read, authorize_write, read_frame_opt, write_frame, ConfinedDir, ErrorCode,
    ModuleContext, ModuleError, ModuleKind, ModuleManifest, WireRequest, WireResponse, ZoraModule,
    L2_PROTOCOL_VERSION,
};

use crate::drivers::{detect_driver, ApDriver, ApHealth, ApRadio, ApStation, DriverProbe};
use crate::ssh::{
    validate_host, validate_iface, validate_key_file_rel, validate_user, SshCommand, SshPolicy,
    SshRunner, SshTarget,
};

pub const MODULE_ID: &str = "zora.ap.ssh";
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MANIFEST_JSON: &str = include_str!("../manifest.json");

const APS_REL: &str = "data/aps.json";
const APS_TMP_REL: &str = "data/aps.json.tmp";
pub const MAX_APS: usize = 64;
pub const MAX_APS_JSON_BYTES: usize = 256 * 1024;

fn default_ap_port() -> u16 {
    22
}

fn validate_ap_id(raw: &str) -> Result<String, ModuleError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || s.contains("..") {
        return Err(ModuleError::einval("invalid AP id"));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ModuleError::einval("invalid AP id start"));
    }
    if s.ends_with(['.', '-', '_'])
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ModuleError::einval("invalid AP id characters"));
    }
    Ok(s.to_string())
}

fn normalize_driver_name(raw: &str) -> Result<Option<String>, ModuleError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "" => Ok(None),
        "qca" | "qca_wlanconfig" => Ok(Some("qca_wlanconfig".to_string())),
        "iw" | "iw_nl80211" => Ok(Some("iw_nl80211".to_string())),
        other => Err(ModuleError::einval(format!(
            "unsupported AP driver '{other}'"
        ))),
    }
}

/// Per-AP configuration stored inside confined `data/aps.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub host: String,
    #[serde(default = "default_ap_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub ifaces: Vec<String>,
    #[serde(default)]
    pub key_file: Option<String>,
    #[serde(default)]
    pub allow_legacy_ssh_rsa: bool,
    #[serde(default)]
    pub model: Option<String>,
}

impl ApConfig {
    fn validate(mut self) -> Result<Self, ModuleError> {
        self.id = validate_ap_id(&self.id)?;
        let name = self.name.trim();
        if name.len() > 128 || name.chars().any(char::is_control) {
            return Err(ModuleError::einval("invalid AP name"));
        }
        self.name = if name.is_empty() {
            self.id.clone()
        } else {
            name.to_string()
        };
        self.host = validate_host(&self.host)?;
        if self.port == 0 {
            return Err(ModuleError::einval("AP port must be 1..=65535"));
        }
        self.user = validate_user(&self.user)?;
        self.driver = match self.driver.as_deref() {
            Some(raw) => normalize_driver_name(raw)?,
            None => None,
        };
        if self.ifaces.len() > 16 {
            return Err(ModuleError::einval("too many AP interfaces (max 16)"));
        }
        let mut ifaces = Vec::with_capacity(self.ifaces.len());
        for iface in &self.ifaces {
            let validated = validate_iface(iface)?;
            if !ifaces.contains(&validated) {
                ifaces.push(validated);
            }
        }
        self.ifaces = ifaces;
        self.key_file = match self.key_file.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(validate_key_file_rel(raw)?),
            Some(_) => None,
            None => None,
        };
        self.model = match self.model.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                if trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
                    return Err(ModuleError::einval("invalid AP model"));
                }
                Some(trimmed.to_string())
            }
            _ => None,
        };
        Ok(self)
    }
}

/// Module runtime configuration supplied by CLI/tests.
#[derive(Debug, Clone)]
pub struct ApModuleConfig {
    /// Module root containing the confined `data/` directory.
    pub data_root: PathBuf,
    /// Offline/demo fixture directory (replaces SSH command execution).
    pub fixture_dir: Option<PathBuf>,
    /// Explicit opt-in for destructive write actions (`sta_kick`, `led_set`).
    pub allow_writes: bool,
    /// Global opt-in for legacy `ssh-rsa` algorithms (older Dropbear/RD08).
    pub allow_legacy_ssh_rsa: bool,
}

impl ApModuleConfig {
    pub fn new(data_root: impl Into<PathBuf>) -> Self {
        Self {
            data_root: data_root.into(),
            fixture_dir: None,
            allow_writes: false,
            allow_legacy_ssh_rsa: false,
        }
    }

    pub fn with_fixture_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.fixture_dir = Some(dir.into());
        self
    }

    pub fn with_allow_writes(mut self, allow: bool) -> Self {
        self.allow_writes = allow;
        self
    }

    pub fn with_allow_legacy_ssh_rsa(mut self, allow: bool) -> Self {
        self.allow_legacy_ssh_rsa = allow;
        self
    }
}

/// Parsed bundled manifest.
pub fn module_manifest() -> ModuleManifest {
    serde_json::from_str(MANIFEST_JSON).expect("bundled zora.ap.ssh manifest must be valid JSON")
}

/// Live L2 module state.
pub struct ApModule {
    manifest: ModuleManifest,
    config: ApModuleConfig,
    started: bool,
    requests: u64,
    data_root: Option<PathBuf>,
    data_confined: Option<ConfinedDir>,
    aps: Vec<ApConfig>,
}

impl ApModule {
    pub fn new(config: ApModuleConfig) -> Self {
        Self {
            manifest: module_manifest(),
            config,
            started: false,
            requests: 0,
            data_root: None,
            data_confined: None,
            aps: Vec::new(),
        }
    }

    pub fn configured_aps(&self) -> &[ApConfig] {
        &self.aps
    }

    pub fn requests(&self) -> u64 {
        self.requests
    }

    fn ensure_initialized(&mut self) -> Result<(), ModuleError> {
        if self.data_confined.is_some() {
            return Ok(());
        }
        let root = prepare_module_root(&self.config.data_root)?;
        let confined = ConfinedDir::open(&root)
            .map_err(|e| ModuleError::from_io("open confined module data root", e))?;
        let mut aps = load_aps_from_confined(&confined)?;
        if aps.is_empty() {
            if let Some(fixture_dir) = &self.config.fixture_dir {
                aps = load_fixture_aps(fixture_dir)?;
            }
        }
        self.data_root = Some(root);
        self.data_confined = Some(confined);
        self.aps = aps;
        Ok(())
    }

    fn persist_aps(&self) -> Result<(), ModuleError> {
        let root = self
            .data_root
            .as_ref()
            .ok_or_else(|| ModuleError::eio("module data root not initialized"))?;
        let confined = self
            .data_confined
            .as_ref()
            .ok_or_else(|| ModuleError::eio("module data dir not initialized"))?;
        let payload = serde_json::to_vec_pretty(&json!({ "aps": self.aps }))
            .map_err(|e| ModuleError::eio(format!("serialize aps.json: {e}")))?;
        if payload.len() > MAX_APS_JSON_BYTES {
            return Err(ModuleError::einval(format!(
                "data/aps.json exceeds {MAX_APS_JSON_BYTES} byte cap"
            )));
        }
        let aps_path = root.join(APS_REL);
        if let Ok(meta) = fs::symlink_metadata(&aps_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ModuleError::eacces(
                    "data/aps.json must be a regular file (symlinks rejected)",
                ));
            }
        }
        let tmp_path = root.join(APS_TMP_REL);
        let mut file = confined
            .open_write(APS_TMP_REL)
            .map_err(|e| ModuleError::from_io("open data/aps.json.tmp", e))?;
        file.write_all(&payload)
            .map_err(|e| ModuleError::from_io("write data/aps.json.tmp", e))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| ModuleError::from_io("chmod data/aps.json.tmp 0600", e))?;
        file.sync_all()
            .map_err(|e| ModuleError::from_io("sync data/aps.json.tmp", e))?;
        drop(file);
        fs::rename(&tmp_path, &aps_path)
            .map_err(|e| ModuleError::from_io("activate data/aps.json", e))?;
        Ok(())
    }

    fn prepare_read_snapshot(&mut self) -> Result<ApSnapshot, ModuleError> {
        self.ensure_initialized()?;
        self.requests = self.requests.saturating_add(1);
        let data_root = self
            .data_root
            .clone()
            .ok_or_else(|| ModuleError::eio("module data root not initialized"))?;
        Ok(ApSnapshot {
            config: self.config.clone(),
            data_root,
            rpc_timeout_ms: self.manifest.limits.rpc_timeout_ms,
            aps: self.aps.clone(),
        })
    }

    fn read_action(&mut self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        let snapshot = self.prepare_read_snapshot()?;
        snapshot.read_action(action, params)
    }

    fn write_action(&mut self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        self.ensure_initialized()?;
        self.requests = self.requests.saturating_add(1);
        match action {
            "ap_upsert" => self.upsert_ap(params),
            "ap_remove" => self.remove_ap(params),
            "sta_kick" | "led_set" => self.remote_write_action(action, params),
            _ => Err(ModuleError::eacces(format!(
                "unsupported write action '{action}'"
            ))),
        }
    }

    fn upsert_ap(&mut self, params: &Value) -> Result<Value, ModuleError> {
        let obj = params
            .as_object()
            .ok_or_else(|| ModuleError::einval("ap_upsert params must be an object"))?;
        let get_str = |key: &str| -> Result<String, ModuleError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| ModuleError::einval(format!("ap_upsert requires '{key}'")))
        };
        let id = get_str("id")?;
        let host = get_str("host")?;
        let user = get_str("user")?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let port = match obj.get("port") {
            None | Some(Value::Null) => 22u16,
            Some(v) => {
                let n = v
                    .as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                    .ok_or_else(|| ModuleError::einval("ap_upsert port must be 1..=65535"))?;
                u16::try_from(n)
                    .map_err(|_| ModuleError::einval("ap_upsert port must be 1..=65535"))?
            }
        };
        let driver = match obj.get("driver").and_then(Value::as_str) {
            Some(raw) => normalize_driver_name(raw)?,
            None => None,
        };
        let ifaces = match obj.get("ifaces") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    let raw = item
                        .as_str()
                        .ok_or_else(|| ModuleError::einval("ifaces entries must be strings"))?;
                    out.push(validate_iface(raw)?);
                }
                out
            }
            Some(_) => return Err(ModuleError::einval("ifaces must be an array of strings")),
        };
        let clear_key_file = match obj.get("clear_key_file") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(ModuleError::einval("clear_key_file must be boolean")),
        };
        let key_file = match obj.get("key_file") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => Some(validate_key_file_rel(raw)?),
            Some(_) => return Err(ModuleError::einval("key_file must be a string")),
        };
        let allow_legacy_ssh_rsa = match obj.get("allow_legacy_ssh_rsa") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(ModuleError::einval("allow_legacy_ssh_rsa must be boolean")),
        };
        let model = match obj.get("model") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) => Some(raw.clone()),
            Some(_) => return Err(ModuleError::einval("model must be a string")),
        };
        let mut cfg = ApConfig {
            id,
            name,
            host,
            port,
            user,
            driver,
            ifaces,
            key_file,
            allow_legacy_ssh_rsa,
            model,
        }
        .validate()?;
        if let Some(existing) = self.aps.iter_mut().find(|ap| ap.id == cfg.id) {
            if clear_key_file {
                cfg.key_file = None;
            } else if cfg.key_file.is_none() {
                cfg.key_file = existing.key_file.clone();
            }
            *existing = cfg.clone();
        } else {
            if clear_key_file {
                cfg.key_file = None;
            }
            if self.aps.len() >= MAX_APS {
                return Err(ModuleError::einval(format!(
                    "too many APs (max {MAX_APS})"
                )));
            }
            self.aps.push(cfg.clone());
        }
        self.persist_aps()?;
        Ok(json!({
            "success": true,
            "id": cfg.id,
            "ap": ap_summary_for(&self.config, &cfg),
        }))
    }

    fn remove_ap(&mut self, params: &Value) -> Result<Value, ModuleError> {
        let id = params
            .get("id")
            .or_else(|| params.get("ap_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModuleError::einval("ap_remove requires 'id'"))?;
        let id = validate_ap_id(id)?;
        let before = self.aps.len();
        self.aps.retain(|ap| ap.id != id);
        if self.aps.len() == before {
            return Err(ModuleError::enoent(format!("unknown AP '{id}'")));
        }
        self.persist_aps()?;
        Ok(json!({
            "success": true,
            "id": id,
            "removed": true,
        }))
    }

    fn remote_write_action(&self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        if !self.config.allow_writes {
            return Err(ModuleError::eacces(format!(
                "write action '{action}' is disabled; explicit allow_writes opt-in is required"
            )));
        }
        let id = params
            .get("ap_id")
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModuleError::einval(format!("{action} requires 'ap_id'")))?;
        let ap = self
            .aps
            .iter()
            .find(|ap| ap.id == id)
            .ok_or_else(|| ModuleError::enoent(format!("unknown AP '{id}'")))?;
        let driver = driver_for_ap_for(&self.config, ap)?;
        let root = self
            .data_root
            .as_ref()
            .ok_or_else(|| ModuleError::eio("module data root not initialized"))?;
        let runner = ssh_runner_for_ap_for(
            &self.config,
            root,
            self.manifest.limits.rpc_timeout_ms,
            ap,
        );
        if !driver.supports_write_action(action) {
            return Err(ModuleError::new(
                ErrorCode::Enosys,
                format!(
                    "ENOTSUP: driver '{}' does not support write action '{action}'",
                    driver.id()
                ),
            ));
        }
        let command = match action {
            "sta_kick" => {
                let iface = params
                    .get("iface")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ModuleError::einval("sta_kick requires 'iface'"))?;
                let mac = params
                    .get("mac")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ModuleError::einval("sta_kick requires 'mac'"))?;
                SshCommand::StaKick {
                    iface: iface.to_string(),
                    mac: mac.to_string(),
                }
            }
            "led_set" => {
                let state = params
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                SshCommand::LedSet { state }
            }
            other => {
                return Err(ModuleError::eacces(format!(
                    "unsupported write action '{other}'"
                )));
            }
        };
        let target = target_for_ap(ap);
        runner.run_write_command(&target, &command, true)?;
        Ok(json!({
            "success": true,
            "id": ap.id,
            "action": action,
        }))
    }

    fn status_details(&self) -> Value {
        json!({
            "id": MODULE_ID,
            "version": MODULE_VERSION,
            "fixture_mode": self.config.fixture_dir.is_some(),
            "writes_enabled": self.config.allow_writes,
            "configured_aps": self.aps.len(),
            "requests": self.requests,
            "read_only": !self.config.allow_writes,
            "limits": self.manifest.limits,
        })
    }
}

#[derive(Debug, Clone)]
struct ApSnapshot {
    config: ApModuleConfig,
    data_root: PathBuf,
    rpc_timeout_ms: u64,
    aps: Vec<ApConfig>,
}

fn ap_summary_for(config: &ApModuleConfig, ap: &ApConfig) -> Value {
    json!({
        "id": ap.id,
        "name": ap.name,
        "host": ap.host,
        "port": ap.port,
        "user": ap.user,
        "driver": ap.driver.as_deref().unwrap_or("auto"),
        "ifaces": ap.ifaces,
        "key_configured": ap.key_file.is_some(),
        "allow_legacy_ssh_rsa": ap.allow_legacy_ssh_rsa || config.allow_legacy_ssh_rsa,
        "model": ap.model,
    })
}

fn filter_aps_for<'a>(aps: &'a [ApConfig], params: &Value) -> Vec<&'a ApConfig> {
    let filter_id = params
        .get("ap_id")
        .or_else(|| params.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    aps.iter()
        .filter(|ap| filter_id.is_none_or(|id| ap.id == id))
        .collect()
}

fn driver_for_ap_for(
    config: &ApModuleConfig,
    ap: &ApConfig,
) -> Result<Box<dyn ApDriver>, ModuleError> {
    let explicit = ap.driver.as_deref();
    if explicit.is_some() {
        return detect_driver(explicit, &DriverProbe::default());
    }
    if let Some(fixture_dir) = &config.fixture_dir {
        let detected = detect_fixture_driver(fixture_dir);
        return detect_driver(detected, &DriverProbe::default());
    }
    detect_driver(
        None,
        &DriverProbe {
            has_wlanconfig: false,
            has_iw: true,
        },
    )
}

fn ssh_runner_for_ap_for(
    config: &ApModuleConfig,
    data_root: &Path,
    rpc_timeout_ms: u64,
    ap: &ApConfig,
) -> SshRunner {
    let policy = SshPolicy {
        allow_writes: config.allow_writes,
        allow_legacy_ssh_rsa: config.allow_legacy_ssh_rsa || ap.allow_legacy_ssh_rsa,
        timeout: Duration::from_millis(rpc_timeout_ms),
    };
    SshRunner::new(data_root.join("data"), policy)
}

fn target_for_ap(ap: &ApConfig) -> SshTarget {
    SshTarget {
        host: ap.host.clone(),
        port: ap.port,
        user: ap.user.clone(),
        key_file: ap.key_file.clone(),
    }
}

impl ApSnapshot {
    fn run_read_command(
        &self,
        ap: &ApConfig,
        command: &SshCommand,
    ) -> Result<String, ModuleError> {
        if self.config.fixture_dir.is_some() {
            return self.fixture_read(ap, command);
        }
        let runner = ssh_runner_for_ap_for(
            &self.config,
            &self.data_root,
            self.rpc_timeout_ms,
            ap,
        );
        let target = target_for_ap(ap);
        runner.run_read(&target, command)
    }

    fn fixture_read(&self, ap: &ApConfig, command: &SshCommand) -> Result<String, ModuleError> {
        let dir = self
            .config
            .fixture_dir
            .as_ref()
            .ok_or_else(|| ModuleError::eio("fixture mode is not enabled"))?;
        let candidates: Vec<String> = match command {
            SshCommand::SystemHealth => vec![
                format!("health_{}.txt", ap.id),
                "health.txt".to_string(),
                "rd08_health.txt".to_string(),
                "system_health.txt".to_string(),
            ],
            SshCommand::IwDev => vec![
                format!("iw_dev_{}.txt", ap.id),
                "iw_dev.txt".to_string(),
                "rd08_iw_dev.txt".to_string(),
            ],
            SshCommand::QcaListSta { iface } => vec![
                format!("stations_{iface}.txt"),
                format!("wlanconfig_{iface}.txt"),
                format!("qca_list_sta_{iface}.txt"),
                "rd08_wlanconfig_list_sta.txt".to_string(),
                "stations.txt".to_string(),
                "wlanconfig.txt".to_string(),
            ],
            SshCommand::IwStationDump { iface } => vec![
                format!("iw_stations_{iface}.txt"),
                format!("iw_station_dump_{iface}.txt"),
                "mtk_iw_station_dump.txt".to_string(),
                format!("stations_{iface}.txt"),
                "iw_stations.txt".to_string(),
                "stations.txt".to_string(),
            ],
            SshCommand::StaKick { .. } | SshCommand::LedSet { .. } => {
                return Err(ModuleError::eacces(
                    "fixture mode is read-only for destructive commands",
                ));
            }
        };
        for name in candidates {
            if !is_safe_fixture_name(&name) {
                continue;
            }
            let path = dir.join(&name);
            if path.is_file() {
                return fs::read_to_string(&path)
                    .map_err(|e| ModuleError::from_io("read fixture file", e));
            }
        }
        Err(ModuleError::enoent(format!(
            "fixture file not found for '{}'",
            command.action()
        )))
    }

    fn read_action(&self, action: &str, params: &Value) -> Result<Value, ModuleError> {
        match action {
            "ap_list" => Ok(self.read_ap_list()),
            "ap_health" => self.read_ap_health(params),
            "ap_radios" => self.read_ap_radios(params),
            "ap_stations" => self.read_ap_stations(params),
            _ => Err(ModuleError::eacces(format!(
                "unsupported read action '{action}'"
            ))),
        }
    }

    fn read_ap_list(&self) -> Value {
        let aps: Vec<Value> = self
            .aps
            .iter()
            .map(|ap| ap_summary_for(&self.config, ap))
            .collect();
        json!({
            "aps": aps,
            "count": self.aps.len(),
            "fixture_mode": self.config.fixture_dir.is_some(),
            "writes_enabled": self.config.allow_writes,
        })
    }

    fn read_ap_health(&self, params: &Value) -> Result<Value, ModuleError> {
        let aps = filter_aps_for(&self.aps, params);
        let mut health = Vec::with_capacity(aps.len());
        for ap in aps {
            let driver = match driver_for_ap_for(&self.config, ap) {
                Ok(d) => d,
                Err(err) => {
                    health.push(offline_health(ap, "auto", &err.to_string()));
                    continue;
                }
            };
            match self.run_read_command(ap, &SshCommand::SystemHealth) {
                Ok(output) => health.push(driver.parse_health(&ap.id, &output)),
                Err(err) => health.push(offline_health(ap, driver.id(), &err.to_string())),
            }
        }
        Ok(json!({
            "aps": health,
            "count": health.len(),
        }))
    }

    fn read_ap_radios(&self, params: &Value) -> Result<Value, ModuleError> {
        let aps = filter_aps_for(&self.aps, params);
        let iface_filter = params
            .get("iface")
            .and_then(Value::as_str)
            .map(validate_iface)
            .transpose()?;
        let mut radios: Vec<ApRadio> = Vec::new();
        let mut errors: Vec<Value> = Vec::new();
        for ap in aps {
            let driver = match driver_for_ap_for(&self.config, ap) {
                Ok(d) => d,
                Err(err) => {
                    errors.push(json!({"ap_id": ap.id, "error": err.to_string()}));
                    continue;
                }
            };
            let output = match self.run_read_command(ap, &SshCommand::IwDev) {
                Ok(output) => output,
                Err(err) => {
                    errors.push(json!({"ap_id": ap.id, "error": err.to_string()}));
                    continue;
                }
            };
            for radio in driver.parse_radios(&ap.id, &output) {
                if iface_filter
                    .as_deref()
                    .is_none_or(|iface| radio.iface == iface)
                {
                    radios.push(radio);
                }
            }
        }
        Ok(json!({
            "radios": radios,
            "count": radios.len(),
            "errors": errors,
        }))
    }

    fn read_ap_stations(&self, params: &Value) -> Result<Value, ModuleError> {
        let aps = filter_aps_for(&self.aps, params);
        let iface_filter = params
            .get("iface")
            .and_then(Value::as_str)
            .map(validate_iface)
            .transpose()?;
        let mut stations: Vec<ApStation> = Vec::new();
        let mut errors: Vec<Value> = Vec::new();
        for ap in aps {
            let driver = match driver_for_ap_for(&self.config, ap) {
                Ok(d) => d,
                Err(err) => {
                    errors.push(json!({"ap_id": ap.id, "error": err.to_string()}));
                    continue;
                }
            };
            let mut radio_bands: Vec<(String, Option<String>)> = Vec::new();
            let mut ifaces = ap.ifaces.clone();
            if ifaces.is_empty() {
                match self.run_read_command(ap, &SshCommand::IwDev) {
                    Ok(output) => {
                        for radio in driver.parse_radios(&ap.id, &output) {
                            radio_bands.push((radio.iface.clone(), radio.band.clone()));
                            if !ifaces.contains(&radio.iface) {
                                ifaces.push(radio.iface);
                            }
                        }
                    }
                    Err(_) if self.config.fixture_dir.is_some() => {
                        if let Some(dir) = &self.config.fixture_dir {
                            ifaces = fixture_station_ifaces(dir);
                        }
                    }
                    Err(err) => {
                        errors.push(json!({"ap_id": ap.id, "error": err.to_string()}));
                        continue;
                    }
                }
            }
            for iface in ifaces {
                if let Some(filter) = &iface_filter {
                    if &iface != filter {
                        continue;
                    }
                }
                let command = driver.station_command(&iface);
                let output = match self.run_read_command(ap, &command) {
                    Ok(output) => output,
                    Err(err) => {
                        errors.push(json!({
                            "ap_id": ap.id,
                            "iface": iface,
                            "error": err.to_string()
                        }));
                        continue;
                    }
                };
                let band_hint = radio_bands
                    .iter()
                    .find(|(name, _)| name == &iface)
                    .and_then(|(_, band)| band.as_deref());
                stations.extend(driver.parse_stations(&ap.id, &iface, &output, band_hint));
            }
        }
        Ok(json!({
            "stations": stations,
            "count": stations.len(),
            "errors": errors,
        }))
    }
}

impl ZoraModule for ApModule {
    fn id(&self) -> &str {
        MODULE_ID
    }

    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn start(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleError> {
        self.ensure_initialized()?;
        self.started = true;
        Ok(())
    }

    fn tick(&mut self, _ctx: &ModuleContext) -> Result<(), ModuleError> {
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
        Ok(())
    }
}

fn prepare_module_root(root: &Path) -> Result<PathBuf, ModuleError> {
    let mut created_root = false;
    let uid = unsafe { libc::getuid() };
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ModuleError::eacces(
                    "module data root must be a real directory",
                ));
            }
            if meta.uid() != uid {
                return Err(ModuleError::eacces(
                    "module data root must be owned by the current uid",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(root)
                .map_err(|e| ModuleError::from_io("create module data root", e))?;
            created_root = true;
        }
        Err(e) => return Err(ModuleError::from_io("stat module data root", e)),
    }
    let root_canon = fs::canonicalize(root)
        .map_err(|e| ModuleError::from_io("canonicalize module data root", e))?;
    if created_root {
        let _ = fs::set_permissions(&root_canon, fs::Permissions::from_mode(0o700));
    }
    let data_dir = root_canon.join("data");
    match fs::symlink_metadata(&data_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ModuleError::eacces("data/ must be a real directory"));
            }
            if meta.uid() != uid {
                return Err(ModuleError::eacces(
                    "data/ must be owned by the current uid",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
                .create(&data_dir)
                .map_err(|e| ModuleError::from_io("create data dir", e))?;
        }
        Err(e) => return Err(ModuleError::from_io("stat data dir", e)),
    }
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| ModuleError::from_io("chmod data dir 0700", e))?;
    Ok(root_canon)
}

fn parse_aps_bytes(bytes: &[u8]) -> Result<Vec<ApConfig>, ModuleError> {
    if bytes.len() > MAX_APS_JSON_BYTES {
        return Err(ModuleError::einval(format!(
            "data/aps.json exceeds {MAX_APS_JSON_BYTES} byte cap"
        )));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| ModuleError::einval(format!("invalid AP config JSON: {e}")))?;
    let items = match &value {
        Value::Array(items) => items.clone(),
        Value::Object(obj) => obj
            .get("aps")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| ModuleError::einval("AP config object requires 'aps' array"))?,
        _ => return Err(ModuleError::einval("AP config must be array or object")),
    };
    if items.len() > MAX_APS {
        return Err(ModuleError::einval(format!(
            "too many APs (max {MAX_APS})"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw: ApConfig = serde_json::from_value(item)
            .map_err(|e| ModuleError::einval(format!("invalid AP config entry: {e}")))?;
        let validated = raw.validate()?;
        if out.iter().any(|ap: &ApConfig| ap.id == validated.id) {
            return Err(ModuleError::einval(format!(
                "duplicate AP id '{}'",
                validated.id
            )));
        }
        out.push(validated);
    }
    Ok(out)
}

fn load_aps_from_confined(confined: &ConfinedDir) -> Result<Vec<ApConfig>, ModuleError> {
    match confined.open_read(APS_REL) {
        Ok(file) => {
            if let Ok(meta) = file.metadata() {
                if meta.len() > MAX_APS_JSON_BYTES as u64 {
                    return Err(ModuleError::einval(format!(
                        "data/aps.json exceeds {MAX_APS_JSON_BYTES} byte cap"
                    )));
                }
            }
            let mut limited = file.take((MAX_APS_JSON_BYTES + 1) as u64);
            let mut bytes = Vec::new();
            limited
                .read_to_end(&mut bytes)
                .map_err(|e| ModuleError::from_io("read data/aps.json", e))?;
            if bytes.len() > MAX_APS_JSON_BYTES {
                return Err(ModuleError::einval(format!(
                    "data/aps.json exceeds {MAX_APS_JSON_BYTES} byte cap"
                )));
            }
            parse_aps_bytes(&bytes)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(ModuleError::from_io("read data/aps.json", e)),
    }
}

fn load_fixture_aps(dir: &Path) -> Result<Vec<ApConfig>, ModuleError> {
    let path = dir.join("aps.json");
    if path.is_file() {
        let bytes = fs::read(&path).map_err(|e| ModuleError::from_io("read fixture aps.json", e))?;
        if bytes.len() > MAX_APS_JSON_BYTES {
            return Err(ModuleError::einval(format!(
                "fixture aps.json exceeds {MAX_APS_JSON_BYTES} byte cap"
            )));
        }
        return parse_aps_bytes(&bytes);
    }
    if fixture_dir_has_data(dir) {
        let driver = detect_fixture_driver(dir).map(str::to_string);
        let cfg = ApConfig {
            id: "fixture".to_string(),
            name: "Fixture AP".to_string(),
            host: "192.0.2.10".to_string(),
            port: 22,
            user: "zora-fixture".to_string(),
            driver,
            ifaces: Vec::new(),
            key_file: None,
            allow_legacy_ssh_rsa: false,
            model: Some("fixture".to_string()),
        }
        .validate()?;
        return Ok(vec![cfg]);
    }
    Ok(Vec::new())
}

fn fixture_dir_has_data(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().to_string();
        name.ends_with(".txt")
    })
}

fn detect_fixture_driver(dir: &Path) -> Option<&'static str> {
    let Ok(entries) = fs::read_dir(dir) else {
        return None;
    };
    let mut qca = false;
    let mut iw = false;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".txt") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if text.lines().any(|l| l.trim_start().starts_with("Station ")) {
            iw = true;
        }
        if text.contains("TXRATE")
            || text.contains("MINRSSI")
            || text
                .lines()
                .any(|l| l.contains("ADDR") && l.contains("CHAN"))
        {
            qca = true;
        }
    }
    if qca {
        Some("qca_wlanconfig")
    } else if iw {
        Some("iw_nl80211")
    } else {
        None
    }
}

fn fixture_station_ifaces(dir: &Path) -> Vec<String> {
    let mut ifaces = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return ifaces;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        for prefix in [
            "stations_",
            "wlanconfig_",
            "qca_list_sta_",
            "iw_stations_",
            "iw_station_dump_",
        ] {
            if let Some(rest) = name.strip_prefix(prefix) {
                if let Some(iface) = rest.strip_suffix(".txt") {
                    if let Ok(valid) = validate_iface(iface) {
                        if !ifaces.contains(&valid) {
                            ifaces.push(valid);
                        }
                    }
                }
            }
        }
    }
    ifaces.sort();
    ifaces
}

fn is_safe_fixture_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.chars().any(|c| c.is_control())
}

fn offline_health(ap: &ApConfig, driver: &str, error: &str) -> ApHealth {
    ApHealth {
        ap_id: ap.id.clone(),
        driver: driver.to_string(),
        status: "offline".to_string(),
        uptime_sec: None,
        loadavg: None,
        memory_total_mb: None,
        memory_used_mb: None,
        memory_available_mb: None,
        temperatures_c: Vec::new(),
        max_temp_c: None,
        error: Some(error.to_string()),
    }
}

fn map_error(err: ModuleError) -> WireResponse {
    if err.code == ErrorCode::Enosys && err.message.starts_with("ENOTSUP:") {
        WireResponse::Error {
            code: "ENOTSUP".to_string(),
            message: err.message,
        }
    } else {
        WireResponse::from_error(&err)
    }
}

/// Dispatch one L2 wire request, enforcing the broker read/write ACL.
pub fn handle_request(module: &mut ApModule, request: &WireRequest) -> WireResponse {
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
            let init_error = module.ensure_initialized().err().map(|e| e.to_string());
            let mut details = module.status_details();
            if let Some(err) = init_error {
                details["error"] = json!(err);
            }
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
                Err(err) => map_error(err),
            }
        }
        WireRequest::Write { action, params } => {
            if let Err(err) = authorize_write(&manifest, action) {
                return WireResponse::from_error(&err);
            }
            match module.write_action(action, params) {
                Ok(data) => WireResponse::Write { data },
                Err(err) => map_error(err),
            }
        }
        WireRequest::Stop => {
            let ctx = ModuleContext::new("/nonexistent-module-data", MODULE_ID);
            let _ = module.stop(&ctx);
            WireResponse::Stop { ok: true }
        }
    }
}

/// Serve one connected L2 client until `stop` or clean EOF/disconnect.
pub fn serve_connection(
    mut stream: UnixStream,
    module: &mut ApModule,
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

fn handle_request_shared(
    module: &Arc<Mutex<ApModule>>,
    request: &WireRequest,
) -> WireResponse {
    match request {
        WireRequest::Read { action, params } => {
            let manifest = module_manifest();
            if let Err(err) = authorize_read(&manifest, action) {
                return WireResponse::from_error(&err);
            }
            // Snapshot config/AP list under the mutex and drop the guard before
            // any blocking SSH/fixture I/O so one slow AP cannot stall other
            // connections (status, ap_list, other AP reads).
            let snapshot = {
                let mut guard = module.lock().unwrap_or_else(|e| e.into_inner());
                guard.prepare_read_snapshot()
            };
            match snapshot {
                Ok(snapshot) => match snapshot.read_action(action, params) {
                    Ok(data) => WireResponse::Read { data },
                    Err(err) => map_error(err),
                },
                Err(err) => map_error(err),
            }
        }
        _ => {
            let mut guard = module.lock().unwrap_or_else(|e| e.into_inner());
            handle_request(&mut guard, request)
        }
    }
}

/// Serve one connected L2 client sharing module state with other connections.
pub fn serve_connection_shared(
    mut stream: UnixStream,
    module: Arc<Mutex<ApModule>>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), ModuleError> {
    loop {
        let Some(request) = read_frame_opt::<_, WireRequest>(&mut stream)? else {
            return Ok(());
        };
        let is_stop = matches!(request, WireRequest::Stop);
        let response = handle_request_shared(&module, &request);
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
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use serde_json::json;
    use zora_module::uds::{exchange, WireRequest, WireResponse, L2_PROTOCOL_VERSION};
    use zora_module::{package_sha256, ModuleContext, ModuleManifest, ZoraModule};

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "zora-ap-ssh-unit-{}-{tag}-{n}",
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

    fn fixture_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }

    fn collect_payload(
        root: &Path,
        dir: &Path,
        out: &mut Vec<(String, Vec<u8>, u32)>,
    ) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read package dir")
            .map(|e| e.expect("read entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "target" || name == ".git" || name == "Cargo.lock" {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("stat entry");
            if meta.file_type().is_symlink() {
                panic!("package must not contain symlinks: {}", path.display());
            }
            if meta.is_dir() {
                collect_payload(root, &path, out);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("relative path")
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "manifest.json" {
                    continue;
                }
                out.push((
                    rel,
                    fs::read(&path).expect("read payload file"),
                    meta.permissions().mode() & 0o777,
                ));
            }
        }
    }

    #[test]
    fn manifest_json_is_valid_and_sha256_matches_package_payload() {
        let manifest: ModuleManifest =
            serde_json::from_str(MANIFEST_JSON).expect("bundled manifest JSON");
        manifest.validate().expect("manifest validates");
        assert_eq!(manifest.id, MODULE_ID);
        assert_eq!(manifest.version, MODULE_VERSION);
        assert_eq!(manifest.kind, ModuleKind::L2);
        assert_eq!(
            manifest.read_actions,
            vec!["ap_list", "ap_health", "ap_radios", "ap_stations"]
        );
        assert_eq!(
            manifest.write_actions,
            vec!["ap_upsert", "ap_remove", "sta_kick", "led_set"]
        );
        assert_eq!(manifest.allowed_paths, vec!["data"]);
        assert_eq!(manifest.ui_entry.as_deref(), Some("ui/index.html"));
        assert_eq!(manifest.limits.mem_mb, 32);
        assert_eq!(manifest.limits.rpc_timeout_ms, 5000);
        assert_eq!(manifest.limits.job_timeout_ms, 15000);

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut payload = Vec::new();
        collect_payload(root, root, &mut payload);
        let digest = package_sha256(&payload).expect("payload digest");
        assert_eq!(
            manifest.sha256, digest,
            "manifest.json sha256 must match package_sha256 over payload files"
        );
    }

    #[test]
    fn fixture_mode_reads_health_radios_and_stations_without_ssh() {
        let td = TempRoot::new("fixture");
        let cfg = ApModuleConfig::new(&td.0).with_fixture_dir(fixture_dir());
        let mut module = ApModule::new(cfg);
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start module");
        assert_eq!(module.configured_aps().len(), 1);

        let list = handle_request(&mut module, &WireRequest::Read {
            action: "ap_list".into(),
            params: json!({}),
        });
        match list {
            WireResponse::Read { data } => {
                assert_eq!(data["count"], json!(1));
                assert_eq!(data["aps"][0]["id"], json!("fixture-ap"));
                assert_eq!(data["aps"][0]["key_configured"], json!(false));
            }
            other => panic!("unexpected ap_list response: {other:?}"),
        }

        let health = handle_request(&mut module, &WireRequest::Read {
            action: "ap_health".into(),
            params: json!({}),
        });
        match health {
            WireResponse::Read { data } => {
                let ap = &data["aps"][0];
                assert_eq!(ap["status"], json!("online"));
                assert_eq!(ap["uptime_sec"], json!(183_840));
                assert_eq!(ap["memory_total_mb"], json!(2048));
                assert_eq!(ap["max_temp_c"], json!(52.3));
            }
            other => panic!("unexpected ap_health response: {other:?}"),
        }

        let radios = handle_request(&mut module, &WireRequest::Read {
            action: "ap_radios".into(),
            params: json!({}),
        });
        match radios {
            WireResponse::Read { data } => {
                assert_eq!(data["count"], json!(2));
                assert_eq!(data["radios"][0]["iface"], json!("wlan0"));
                assert_eq!(data["radios"][0]["band"], json!("6GHz"));
                assert_eq!(data["radios"][0]["width_mhz"], json!(320));
                assert_eq!(data["radios"][0]["mld_addr"], json!("02:00:00:00:10:01"));
                assert_eq!(data["radios"][0]["mimesh"], json!("enabled"));
            }
            other => panic!("unexpected ap_radios response: {other:?}"),
        }

        let stations = handle_request(&mut module, &WireRequest::Read {
            action: "ap_stations".into(),
            params: json!({}),
        });
        match stations {
            WireResponse::Read { data } => {
                assert_eq!(data["count"], json!(2));
                assert_eq!(data["stations"][0]["mac"], json!("02:00:00:00:00:01"));
                assert_eq!(data["stations"][0]["rssi"], json!(-42));
                assert_eq!(data["stations"][0]["snr"], json!(36.0));
                assert_eq!(data["stations"][0]["mlo"], json!("2 links"));
            }
            other => panic!("unexpected ap_stations response: {other:?}"),
        }
    }

    #[test]
    fn uds_framing_hello_status_read_write_acl_and_stop() {
        let td = TempRoot::new("uds");
        let cfg = ApModuleConfig::new(&td.0).with_fixture_dir(fixture_dir());
        let mut module = ApModule::new(cfg);
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start module");

        let (mut client, server) = UnixStream::pair().expect("socket pair");
        let handle = thread::spawn(move || {
            serve_connection(server, &mut module).expect("serve connection");
        });

        let hello = exchange(
            &mut client,
            &WireRequest::Hello {
                protocol: L2_PROTOCOL_VERSION,
            },
        )
        .expect("hello exchange");
        match hello {
            WireResponse::Hello {
                protocol,
                id,
                version,
                kind,
                read_actions,
                write_actions,
            } => {
                assert_eq!(protocol, L2_PROTOCOL_VERSION);
                assert_eq!(id, MODULE_ID);
                assert_eq!(version, MODULE_VERSION);
                assert_eq!(kind, ModuleKind::L2);
                assert_eq!(
                    read_actions,
                    vec!["ap_list", "ap_health", "ap_radios", "ap_stations"]
                );
                assert_eq!(
                    write_actions,
                    vec!["ap_upsert", "ap_remove", "sta_kick", "led_set"]
                );
            }
            other => panic!("unexpected hello: {other:?}"),
        }

        let status = exchange(&mut client, &WireRequest::Status).expect("status");
        match status {
            WireResponse::Status { status, details } => {
                assert_eq!(status, "running");
                assert_eq!(details["id"], json!(MODULE_ID));
                assert_eq!(details["fixture_mode"], json!(true));
                assert_eq!(details["writes_enabled"], json!(false));
            }
            other => panic!("unexpected status: {other:?}"),
        }

        for action in ["ap_health", "ap_radios", "ap_stations"] {
            let resp = exchange(
                &mut client,
                &WireRequest::Read {
                    action: action.into(),
                    params: json!({}),
                },
            )
            .expect("read exchange");
            assert!(matches!(resp, WireResponse::Read { .. }), "expected read data for {action}");
        }

        // Read path must reject declared write actions with EACCES.
        let resp = exchange(
            &mut client,
            &WireRequest::Read {
                action: "ap_upsert".into(),
                params: json!({}),
            },
        )
        .expect("read acl exchange");
        match resp {
            WireResponse::Error { code, .. } => assert_eq!(code, "EACCES"),
            other => panic!("unexpected read ACL response: {other:?}"),
        }

        // Write path must reject declared read actions with EACCES.
        let resp = exchange(
            &mut client,
            &WireRequest::Write {
                action: "ap_list".into(),
                params: json!({}),
            },
        )
        .expect("write acl exchange");
        match resp {
            WireResponse::Error { code, .. } => assert_eq!(code, "EACCES"),
            other => panic!("unexpected write ACL response: {other:?}"),
        }

        // Default read-only policy rejects destructive writes.
        for action in ["sta_kick", "led_set"] {
            let resp = exchange(
                &mut client,
                &WireRequest::Write {
                    action: action.into(),
                    params: json!({"ap_id": "fixture-ap"}),
                },
            )
            .expect("write fail-closed exchange");
            match resp {
                WireResponse::Error { code, .. } => assert_eq!(code, "EACCES"),
                other => panic!("unexpected write response: {other:?}"),
            }
        }

        let stop = exchange(&mut client, &WireRequest::Stop).expect("stop");
        assert_eq!(stop, WireResponse::Stop { ok: true });
        handle.join().expect("server join");
    }

    #[test]
    fn upsert_and_remove_persist_confined_aps_json() {
        let td = TempRoot::new("upsert");
        let cfg = ApModuleConfig::new(&td.0);
        let mut module = ApModule::new(cfg);
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start");

        let upsert = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "ap_upsert".into(),
                params: json!({
                    "id": "ap-lab",
                    "name": "Lab AP",
                    "host": "192.0.2.20",
                    "user": "zora-lab",
                    "driver": "qca_wlanconfig",
                    "ifaces": ["wlan0"],
                    "key_file": "data/id_ed25519",
                    "allow_legacy_ssh_rsa": true
                }),
            },
        );
        match upsert {
            WireResponse::Write { data } => {
                assert_eq!(data["success"], json!(true));
                assert_eq!(data["ap"]["key_configured"], json!(true));
            }
            other => panic!("unexpected upsert response: {other:?}"),
        }
        let aps_path = td.0.join("data/aps.json");
        assert!(aps_path.is_file());
        let saved: Value =
            serde_json::from_slice(&fs::read(&aps_path).expect("read aps.json")).expect("json");
        assert_eq!(saved["aps"][0]["id"], json!("ap-lab"));
        assert_eq!(saved["aps"][0]["key_file"], json!("id_ed25519"));
        let meta = fs::symlink_metadata(&aps_path).expect("stat aps.json");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let remove = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "ap_remove".into(),
                params: json!({"id": "ap-lab"}),
            },
        );
        assert!(matches!(remove, WireResponse::Write { .. }));
        let list = handle_request(
            &mut module,
            &WireRequest::Read {
                action: "ap_list".into(),
                params: json!({}),
            },
        );
        match list {
            WireResponse::Read { data } => assert_eq!(data["count"], json!(0)),
            other => panic!("unexpected list response: {other:?}"),
        }
    }

    #[test]
    fn upsert_preserves_key_file_unless_cleared() {
        let td = TempRoot::new("upsert-preserve-key");
        let mut module = ApModule::new(ApModuleConfig::new(&td.0));
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start");

        let _ = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "ap_upsert".into(),
                params: json!({
                    "id": "ap-edit",
                    "name": "Initial",
                    "host": "192.0.2.30",
                    "user": "zora-lab",
                    "key_file": "data/id_ed25519"
                }),
            },
        );
        assert_eq!(module.configured_aps()[0].key_file.as_deref(), Some("id_ed25519"));

        // Omitted, null, and empty string must all preserve the existing key_file.
        for patch in [
            json!({"id": "ap-edit", "name": "Omitted", "host": "192.0.2.30", "user": "zora-lab"}),
            json!({"id": "ap-edit", "name": "Null", "host": "192.0.2.30", "user": "zora-lab", "key_file": null}),
            json!({"id": "ap-edit", "name": "Empty", "host": "192.0.2.30", "user": "zora-lab", "key_file": "  "}),
        ] {
            let resp = handle_request(
                &mut module,
                &WireRequest::Write {
                    action: "ap_upsert".into(),
                    params: patch,
                },
            );
            match resp {
                WireResponse::Write { data } => assert_eq!(data["ap"]["key_configured"], json!(true)),
                other => panic!("unexpected preserve response: {other:?}"),
            }
            assert_eq!(module.configured_aps()[0].key_file.as_deref(), Some("id_ed25519"));
        }

        // clear_key_file: true explicitly removes the stored key_file.
        let cleared = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "ap_upsert".into(),
                params: json!({
                    "id": "ap-edit",
                    "name": "Cleared",
                    "host": "192.0.2.30",
                    "user": "zora-lab",
                    "clear_key_file": true
                }),
            },
        );
        match cleared {
            WireResponse::Write { data } => assert_eq!(data["ap"]["key_configured"], json!(false)),
            other => panic!("unexpected clear response: {other:?}"),
        }
        assert_eq!(module.configured_aps()[0].key_file, None);
    }

    #[test]
    fn enabled_writes_return_enotsup_when_driver_unsupported() {
        let td = TempRoot::new("enotsup");
        let cfg = ApModuleConfig::new(&td.0)
            .with_fixture_dir(fixture_dir())
            .with_allow_writes(true);
        let mut module = ApModule::new(cfg);
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start");
        for action in ["sta_kick", "led_set"] {
            let resp = handle_request(
                &mut module,
                &WireRequest::Write {
                    action: action.into(),
                    params: json!({"ap_id": "fixture-ap", "iface": "wlan0", "mac": "02:00:00:00:00:01"}),
                },
            );
            match resp {
                WireResponse::Error { code, message } => {
                    assert_eq!(code, "ENOTSUP");
                    assert!(message.starts_with("ENOTSUP:"));
                }
                other => panic!("unexpected response for {action}: {other:?}"),
            }
        }
    }

    fn ap_json(id: &str, host: &str, ifaces: &[&str]) -> Value {
        json!({
            "id": id,
            "name": id,
            "host": host,
            "port": 22,
            "user": "zora-test",
            "driver": "iw_nl80211",
            "ifaces": ifaces,
            "key_file": null,
            "allow_legacy_ssh_rsa": false,
            "model": "fixture"
        })
    }

    #[test]
    fn max_aps_and_aps_json_size_caps_are_enforced() {
        let mut items = Vec::new();
        for i in 0..=MAX_APS {
            items.push(ap_json(&format!("ap-{i}"), "192.0.2.10", &["wlan0"]));
        }
        let too_many = serde_json::to_vec(&json!({"aps": items})).expect("json");
        let err = parse_aps_bytes(&too_many).expect_err("65 APs must be rejected");
        assert_eq!(err.code, ErrorCode::Einval);

        let mut items64 = Vec::new();
        for i in 0..MAX_APS {
            items64.push(ap_json(&format!("ap-{i}"), "192.0.2.10", &["wlan0"]));
        }
        let exactly = serde_json::to_vec(&json!({"aps": items64})).expect("json");
        assert_eq!(
            parse_aps_bytes(&exactly).expect("64 APs allowed").len(),
            MAX_APS
        );

        let oversized = vec![b' '; MAX_APS_JSON_BYTES + 1];
        let err = parse_aps_bytes(&oversized).expect_err("oversized config rejected");
        assert_eq!(err.code, ErrorCode::Einval);

        // load_aps_from_confined and upsert_ap both enforce the limits.
        let td = TempRoot::new("max-aps");
        fs::create_dir_all(td.0.join("data")).expect("data dir");
        fs::write(td.0.join("data/aps.json"), &exactly).expect("seed 64 APs");
        let mut module = ApModule::new(ApModuleConfig::new(&td.0));
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start with 64 APs");
        let resp = handle_request(
            &mut module,
            &WireRequest::Write {
                action: "ap_upsert".into(),
                params: ap_json("ap-extra", "192.0.2.11", &["wlan0"]),
            },
        );
        match resp {
            WireResponse::Error { code, message } => {
                assert_eq!(code, "EINVAL");
                assert!(message.contains("max 64"));
            }
            other => panic!("unexpected 65th upsert response: {other:?}"),
        }

        let td_over = TempRoot::new("oversized-aps");
        fs::create_dir_all(td_over.0.join("data")).expect("data dir");
        fs::write(
            td_over.0.join("data/aps.json"),
            vec![b'x'; MAX_APS_JSON_BYTES + 1],
        )
        .expect("seed oversized");
        let mut over_module = ApModule::new(ApModuleConfig::new(&td_over.0));
        let over_ctx = ModuleContext::new(&td_over.0, MODULE_ID);
        let err = over_module
            .start(&over_ctx)
            .expect_err("oversized aps.json must fail");
        assert_eq!(err.code, ErrorCode::Einval);
    }

    #[test]
    fn per_ap_offline_errors_are_isolated_for_radios_and_stations() {
        let td = TempRoot::new("isolate");
        let fixture = td.0.join("fixture");
        fs::create_dir_all(&fixture).expect("fixture dir");
        let repo_fixture = fixture_dir();
        fs::copy(
            repo_fixture.join("iw_dev.txt"),
            fixture.join("iw_dev_good.txt"),
        )
        .expect("copy iw_dev");
        fs::copy(
            repo_fixture.join("mtk_iw_station_dump.txt"),
            fixture.join("iw_stations_wlan0.txt"),
        )
        .expect("copy stations");
        fs::create_dir_all(td.0.join("data")).expect("data dir");
        fs::write(
            td.0.join("data/aps.json"),
            serde_json::to_vec(&json!({
                "aps": [
                    ap_json("good", "192.0.2.10", &["wlan0"]),
                    ap_json("bad", "192.0.2.11", &["wlan9"])
                ]
            }))
            .expect("json"),
        )
        .expect("seed aps");
        let mut module = ApModule::new(
            ApModuleConfig::new(&td.0).with_fixture_dir(&fixture),
        );
        let ctx = ModuleContext::new(&td.0, MODULE_ID);
        module.start(&ctx).expect("start");

        let radios = handle_request(
            &mut module,
            &WireRequest::Read {
                action: "ap_radios".into(),
                params: json!({}),
            },
        );
        match radios {
            WireResponse::Read { data } => {
                assert_eq!(data["count"], json!(2), "good AP radios still returned");
                assert_eq!(data["errors"].as_array().map(Vec::len), Some(1));
                assert_eq!(data["errors"][0]["ap_id"], json!("bad"));
            }
            other => panic!("unexpected radios response: {other:?}"),
        }

        let stations = handle_request(
            &mut module,
            &WireRequest::Read {
                action: "ap_stations".into(),
                params: json!({}),
            },
        );
        match stations {
            WireResponse::Read { data } => {
                assert_eq!(data["count"], json!(1), "good AP stations still returned");
                assert_eq!(data["errors"].as_array().map(Vec::len), Some(1));
                assert_eq!(data["errors"][0]["ap_id"], json!("bad"));
                assert_eq!(data["errors"][0]["iface"], json!("wlan9"));
            }
            other => panic!("unexpected stations response: {other:?}"),
        }
    }

    #[test]
    fn ui_bridge_node_test_unwraps_broker_envelope_and_times_out() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ui_bridge.mjs");
        let output = std::process::Command::new("node")
            .arg(&script)
            .output()
            .expect("run node ui bridge test");
        assert!(
            output.status.success(),
            "node ui bridge test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn ui_assets_are_csp_safe_and_use_text_content_only() {
        let html = include_str!("../ui/index.html");
        assert!(!html.contains("<script>"), "no inline script tag");
        assert!(html.contains("src=\"./index.js\""));
        assert!(html.contains("href=\"./style.css\""));
        let js = include_str!("../ui/index.js");
        assert!(js.contains("ev.source === window.parent"));
        assert!(js.contains("postMessage"));
        assert!(js.contains("zora-module-request"));
        assert!(js.contains("zora-module-response"));
        assert!(js.contains("ap_list"));
        assert!(js.contains("ap_health"));
        assert!(js.contains("ap_radios"));
        assert!(js.contains("ap_stations"));
        assert!(js.contains("textContent"));
        assert!(js.contains("function payloadOf"));
        assert!(js.contains("payloadOf(results[0])"));
        assert!(js.contains("REQUEST_TIMEOUT_MS"));
        assert!(js.contains("setTimeout"));
        assert!(js.contains("clearTimeout"));
        assert!(js.contains("timed out"));
        assert!(!js.contains("innerHTML"), "UI must never use innerHTML");
        let css = include_str!("../ui/style.css");
        assert!(css.contains("prefers-color-scheme: dark"));
    }
}
