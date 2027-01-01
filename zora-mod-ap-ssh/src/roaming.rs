//! Multi-AP roaming telemetry, readiness probing, sticky-client tracking,
//! min-RSSI & 5G band-steering engine, and IEEE 802.11k neighbor report helpers.
//!
//! Works across both Qualcomm QCA (`qca_wlanconfig` + `/var/run/hostapd-wifi*`
//! + `wifitool` + `uci`) and standard OpenWrt (`iw_nl80211` + `/var/run/hostapd`
//! + `hostapd_cli` + `iw` + `uci`).
//!
//! Active steering is fail-closed (`active_steering_enabled: false`) by default
//! so the module remains strictly read-only until explicitly opted in.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zora_module::{ConfinedDir, ModuleError};

use crate::drivers::{normalize_band, normalize_mac_token, ApRadio, ApStation};
use crate::ssh::validate_mac;
use crate::ApConfig;

pub const ROAMING_CONFIG_REL: &str = "data/roaming.json";
pub const ROAMING_CONFIG_TMP_REL: &str = "data/roaming.json.tmp";
pub const ROAMING_EVENTS_REL: &str = "data/roaming_events.json";
pub const ROAMING_EVENTS_TMP_REL: &str = "data/roaming_events.json.tmp";
pub const MAX_ROAMING_EVENTS: usize = 200;
pub const MAX_WHITELIST_MACS: usize = 128;
pub const MAX_PER_AP_THRESHOLDS: usize = 64;
pub const MAX_ROAMING_JSON_BYTES: usize = 512 * 1024;

pub const RSSI_MIN: i32 = -95;
pub const RSSI_MAX: i32 = -45;
pub const BAND_STEER_RSSI_MIN: i32 = -85;
pub const BAND_STEER_RSSI_MAX: i32 = -35;
pub const BASE_BOUNCE_BACKOFF_SEC: u64 = 180;
pub const MAX_BOUNCE_BACKOFF_SEC: u64 = 1800;

/// Per-AP optional RSSI threshold overrides (dBm).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ApRssiOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rssi_5g: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rssi_24g: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rssi_6g: Option<i32>,
}

impl ApRssiOverride {
    fn clamp(&mut self) {
        self.min_rssi_5g = self.min_rssi_5g.map(|v| v.clamp(RSSI_MIN, RSSI_MAX));
        self.min_rssi_24g = self.min_rssi_24g.map(|v| v.clamp(RSSI_MIN, RSSI_MAX));
        self.min_rssi_6g = self.min_rssi_6g.map(|v| v.clamp(RSSI_MIN, RSSI_MAX));
    }

    fn is_empty(&self) -> bool {
        self.min_rssi_5g.is_none() && self.min_rssi_24g.is_none() && self.min_rssi_6g.is_none()
    }
}

/// Persistent roaming & steering policy stored atomically (`0600`) in `data/roaming.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RoamingConfig {
    pub preset: String,
    pub active_steering_enabled: bool,
    pub auto_steer_enabled: bool,
    pub min_rssi_5g: i32,
    pub min_rssi_24g: i32,
    pub min_rssi_6g: i32,
    pub per_ap_thresholds: BTreeMap<String, ApRssiOverride>,
    pub consecutive_samples: u32,
    pub cooldown_sec: u64,
    pub bounce_window_sec: u64,
    pub prefer_11v: bool,
    pub allow_kick_fallback: bool,
    pub band_steering_5g: bool,
    pub band_steer_24g_min_rssi: i32,
    pub single_ap_guard: bool,
    pub auto_sync_11k: bool,
    pub whitelist_macs: Vec<String>,
    pub poll_sec: u64,
}

impl Default for RoamingConfig {
    fn default() -> Self {
        Self {
            preset: "balanced".to_string(),
            active_steering_enabled: false,
            auto_steer_enabled: false,
            min_rssi_5g: -75,
            min_rssi_24g: -80,
            min_rssi_6g: -72,
            per_ap_thresholds: BTreeMap::new(),
            consecutive_samples: 3,
            cooldown_sec: 180,
            bounce_window_sec: 45,
            prefer_11v: true,
            allow_kick_fallback: true,
            band_steering_5g: false,
            band_steer_24g_min_rssi: -62,
            single_ap_guard: true,
            auto_sync_11k: false,
            whitelist_macs: Vec::new(),
            poll_sec: 15,
        }
    }
}

fn preset_thresholds(preset: &str) -> Option<(i32, i32, i32)> {
    match preset {
        "aggressive" => Some((-70, -76, -68)),
        "balanced" => Some((-75, -80, -72)),
        "conservative" => Some((-80, -85, -76)),
        _ => None,
    }
}

fn is_valid_preset(preset: &str) -> bool {
    matches!(preset, "aggressive" | "balanced" | "conservative" | "custom")
}

fn parse_i32_field(val: &Value, name: &str) -> Result<i32, String> {
    if let Some(n) = val.as_i64() {
        i32::try_from(n).map_err(|_| format!("'{name}' is out of range"))
    } else if let Some(s) = val.as_str() {
        s.trim()
            .parse::<i32>()
            .map_err(|_| format!("'{name}' must be an integer"))
    } else {
        Err(format!("'{name}' must be an integer"))
    }
}

fn parse_u64_field(val: &Value, name: &str) -> Result<u64, String> {
    if let Some(n) = val.as_u64() {
        Ok(n)
    } else if let Some(s) = val.as_str() {
        s.trim()
            .parse::<u64>()
            .map_err(|_| format!("'{name}' must be a non-negative integer"))
    } else {
        Err(format!("'{name}' must be a non-negative integer"))
    }
}

fn parse_bool_field(val: &Value, name: &str) -> Result<bool, String> {
    val.as_bool()
        .ok_or_else(|| format!("'{name}' must be a boolean"))
}

impl RoamingConfig {
    /// Clamp all numeric limits and normalize MACs/presets after deserialization.
    pub fn sanitize(&mut self) {
        if !is_valid_preset(&self.preset) {
            self.preset = "balanced".to_string();
        }
        self.min_rssi_5g = self.min_rssi_5g.clamp(RSSI_MIN, RSSI_MAX);
        self.min_rssi_24g = self.min_rssi_24g.clamp(RSSI_MIN, RSSI_MAX);
        self.min_rssi_6g = self.min_rssi_6g.clamp(RSSI_MIN, RSSI_MAX);
        self.consecutive_samples = self.consecutive_samples.clamp(1, 10);
        self.cooldown_sec = self.cooldown_sec.clamp(30, 3600);
        self.bounce_window_sec = self.bounce_window_sec.clamp(15, 300);
        self.band_steer_24g_min_rssi = self
            .band_steer_24g_min_rssi
            .clamp(BAND_STEER_RSSI_MIN, BAND_STEER_RSSI_MAX);
        self.poll_sec = self.poll_sec.clamp(5, 120);

        let mut cleaned_per_ap = BTreeMap::new();
        for (ap_id, mut ov) in std::mem::take(&mut self.per_ap_thresholds) {
            let key = ap_id.trim();
            if key.is_empty() || key.len() > 64 || key.chars().any(char::is_control) {
                continue;
            }
            ov.clamp();
            if !ov.is_empty() && cleaned_per_ap.len() < MAX_PER_AP_THRESHOLDS {
                cleaned_per_ap.insert(key.to_string(), ov);
            }
        }
        self.per_ap_thresholds = cleaned_per_ap;

        let mut macs = Vec::new();
        for raw in std::mem::take(&mut self.whitelist_macs) {
            if let Ok(mac) = validate_mac(&raw) {
                if !macs.contains(&mac) && macs.len() < MAX_WHITELIST_MACS {
                    macs.push(mac);
                }
            }
        }
        self.whitelist_macs = macs;
    }

    /// Resolve effective min-RSSI threshold (dBm) for a given AP and band.
    pub fn effective_threshold(&self, ap_id: &str, band: &str) -> i32 {
        let b = canonical_band(band);
        if let Some(ov) = self.per_ap_thresholds.get(ap_id) {
            let per_ap = match b {
                "6GHz" => ov.min_rssi_6g,
                "5GHz" => ov.min_rssi_5g,
                "2.4GHz" => ov.min_rssi_24g,
                _ => ov.min_rssi_5g,
            };
            if let Some(v) = per_ap {
                return v.clamp(RSSI_MIN, RSSI_MAX);
            }
        }
        match b {
            "6GHz" => self.min_rssi_6g,
            "5GHz" => self.min_rssi_5g,
            "2.4GHz" => self.min_rssi_24g,
            _ => self.min_rssi_5g,
        }
    }

    /// Validate and atomically apply a partial JSON update to this config.
    pub fn apply_patch(&mut self, patch: &Value) -> Result<(), String> {
        let obj = patch
            .as_object()
            .ok_or_else(|| "roaming config patch must be a JSON object".to_string())?;
        let mut next = self.clone();

        if let Some(v) = obj.get("preset") {
            let raw = v
                .as_str()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .ok_or_else(|| "'preset' must be a string".to_string())?;
            if !is_valid_preset(&raw) {
                return Err(format!(
                    "invalid preset '{raw}' (expected aggressive, balanced, conservative, or custom)"
                ));
            }
            if let Some((r5, r24, r6)) = preset_thresholds(&raw) {
                if !obj.contains_key("min_rssi_5g") {
                    next.min_rssi_5g = r5;
                }
                if !obj.contains_key("min_rssi_24g") {
                    next.min_rssi_24g = r24;
                }
                if !obj.contains_key("min_rssi_6g") {
                    next.min_rssi_6g = r6;
                }
            }
            next.preset = raw;
        }

        if let Some(v) = obj.get("active_steering_enabled") {
            next.active_steering_enabled = parse_bool_field(v, "active_steering_enabled")?;
        }
        if let Some(v) = obj.get("auto_steer_enabled") {
            next.auto_steer_enabled = parse_bool_field(v, "auto_steer_enabled")?;
        }
        if let Some(v) = obj.get("min_rssi_5g") {
            next.min_rssi_5g = parse_i32_field(v, "min_rssi_5g")?.clamp(RSSI_MIN, RSSI_MAX);
        }
        if let Some(v) = obj.get("min_rssi_24g") {
            next.min_rssi_24g = parse_i32_field(v, "min_rssi_24g")?.clamp(RSSI_MIN, RSSI_MAX);
        }
        if let Some(v) = obj.get("min_rssi_6g") {
            next.min_rssi_6g = parse_i32_field(v, "min_rssi_6g")?.clamp(RSSI_MIN, RSSI_MAX);
        }
        if let Some(v) = obj.get("consecutive_samples") {
            let n = parse_u64_field(v, "consecutive_samples")?;
            next.consecutive_samples = n.clamp(1, 10) as u32;
        }
        if let Some(v) = obj.get("cooldown_sec") {
            next.cooldown_sec = parse_u64_field(v, "cooldown_sec")?.clamp(30, 3600);
        }
        if let Some(v) = obj.get("bounce_window_sec") {
            next.bounce_window_sec = parse_u64_field(v, "bounce_window_sec")?.clamp(15, 300);
        }
        if let Some(v) = obj.get("prefer_11v") {
            next.prefer_11v = parse_bool_field(v, "prefer_11v")?;
        }
        if let Some(v) = obj.get("allow_kick_fallback") {
            next.allow_kick_fallback = parse_bool_field(v, "allow_kick_fallback")?;
        }
        if let Some(v) = obj.get("band_steering_5g") {
            next.band_steering_5g = parse_bool_field(v, "band_steering_5g")?;
        }
        if let Some(v) = obj.get("band_steer_24g_min_rssi") {
            next.band_steer_24g_min_rssi = parse_i32_field(v, "band_steer_24g_min_rssi")?
                .clamp(BAND_STEER_RSSI_MIN, BAND_STEER_RSSI_MAX);
        }
        if let Some(v) = obj.get("single_ap_guard") {
            next.single_ap_guard = parse_bool_field(v, "single_ap_guard")?;
        }
        if let Some(v) = obj.get("auto_sync_11k") {
            next.auto_sync_11k = parse_bool_field(v, "auto_sync_11k")?;
        }
        if let Some(v) = obj.get("poll_sec") {
            next.poll_sec = parse_u64_field(v, "poll_sec")?.clamp(5, 120);
        }
        if let Some(v) = obj.get("per_ap_thresholds") {
            let map = v
                .as_object()
                .ok_or_else(|| "'per_ap_thresholds' must be an object".to_string())?;
            if map.len() > MAX_PER_AP_THRESHOLDS {
                return Err(format!(
                    "'per_ap_thresholds' exceeds max {MAX_PER_AP_THRESHOLDS} entries"
                ));
            }
            let mut next_map = BTreeMap::new();
            for (ap_id, entry) in map {
                let id = ap_id.trim();
                if id.is_empty() || id.len() > 64 || id.chars().any(char::is_control) {
                    return Err(format!("invalid AP id '{ap_id}' in per_ap_thresholds"));
                }
                if entry.is_null() {
                    continue;
                }
                let eobj = entry.as_object().ok_or_else(|| {
                    format!("per_ap_thresholds['{id}'] must be an object or null")
                })?;
                let mut ov = ApRssiOverride::default();
                if let Some(rv) = eobj.get("min_rssi_5g").filter(|v| !v.is_null()) {
                    ov.min_rssi_5g = Some(parse_i32_field(rv, "min_rssi_5g")?);
                }
                if let Some(rv) = eobj.get("min_rssi_24g").filter(|v| !v.is_null()) {
                    ov.min_rssi_24g = Some(parse_i32_field(rv, "min_rssi_24g")?);
                }
                if let Some(rv) = eobj.get("min_rssi_6g").filter(|v| !v.is_null()) {
                    ov.min_rssi_6g = Some(parse_i32_field(rv, "min_rssi_6g")?);
                }
                ov.clamp();
                if !ov.is_empty() {
                    next_map.insert(id.to_string(), ov);
                }
            }
            next.per_ap_thresholds = next_map;
        }
        if let Some(v) = obj.get("whitelist_macs") {
            let items = v
                .as_array()
                .ok_or_else(|| "'whitelist_macs' must be an array of MAC strings".to_string())?;
            if items.len() > MAX_WHITELIST_MACS {
                return Err(format!(
                    "'whitelist_macs' exceeds max {MAX_WHITELIST_MACS} entries"
                ));
            }
            let mut macs = Vec::with_capacity(items.len());
            for item in items {
                let raw = item
                    .as_str()
                    .ok_or_else(|| "'whitelist_macs' entries must be strings".to_string())?;
                let mac = validate_mac(raw)
                    .map_err(|_| format!("invalid unicast MAC '{raw}' in whitelist_macs"))?;
                if !macs.contains(&mac) {
                    macs.push(mac);
                }
            }
            next.whitelist_macs = macs;
        }

        next.sanitize();
        *self = next;
        Ok(())
    }

    pub fn is_whitelisted(&self, mac: &str) -> bool {
        let lower = mac.to_ascii_lowercase();
        self.whitelist_macs.iter().any(|m| m == &lower)
    }
}

/// Recorded roaming / steering transition event (ring buffer max 200).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoamingEvent {
    pub id: u64,
    pub ts: u64,
    pub kind: String,
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_ap_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_ap_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_ap_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_ap_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_band: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_band: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_rssi: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_rssi: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub steered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Per-AP 802.11k/v/r readiness snapshot parsed from SSH probe output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApRoamingReadiness {
    pub ap_id: String,
    pub ap_name: String,
    pub k11: bool,
    pub v11: bool,
    pub r11: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mobility_domain: Option<String>,
    pub hostapd_cli: bool,
    pub wifitool: bool,
    pub rrm_sta_count: u32,
    pub btm_sta_count: u32,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub probed_ts: u64,
}

/// Aggregate multi-AP roaming readiness with cross-AP diagnostic warnings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoamingReadiness {
    pub k11: bool,
    pub v11: bool,
    pub r11: bool,
    #[serde(default)]
    pub per_ap: Vec<ApRoamingReadiness>,
    #[serde(default)]
    pub cross_ap_warnings: Vec<String>,
}

/// Client currently below threshold or eligible for 5G band-steering.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StickyClient {
    pub mac: String,
    pub ap_id: String,
    pub ap_name: String,
    pub iface: String,
    pub band: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    pub rssi: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snr: Option<f64>,
    pub threshold_dbm: i32,
    pub reason: String,
    pub streak: u32,
    pub required_streak: u32,
    pub whitelisted: bool,
    pub cooldown_remaining_sec: u64,
    pub bounce_backoff_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_ap_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_ap_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_bssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_iface: Option<String>,
}

/// Authorized auto-steer action emitted by [`RoamingTracker::ingest_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteerPlan {
    pub mac: String,
    pub from_ap_id: String,
    pub from_ap_name: String,
    pub from_iface: String,
    pub band: String,
    pub rssi: i32,
    pub reason: String,
    pub target_ap_id: Option<String>,
    pub target_ap_name: Option<String>,
    pub target_bssid: Option<String>,
    pub target_iface: Option<String>,
    pub target_band: Option<String>,
    pub target_channel: Option<u16>,
    pub target_width_mhz: Option<u16>,
}

/// Parse `__ZORA_TOOLS__`, `__ZORA_HOSTAPD__`, `__ZORA_UCI__`, and `__ZORA_WIFITOOL__`
/// output from `SshCommand::RoamingProbe` into [`ApRoamingReadiness`].
pub fn parse_roaming_probe_output(
    ap_id: &str,
    ap_name: &str,
    raw_output: &str,
    now_ts: u64,
) -> ApRoamingReadiness {
    let mut k11 = false;
    let mut v11 = false;
    let mut r11 = false;
    let mut mobility_domain: Option<String> = None;
    let mut hostapd_cli = false;
    let mut wifitool = false;
    let mut rrm_sta_count = 0u32;
    let mut btm_sta_count = 0u32;

    let mut section = "";
    for raw_line in raw_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        match line {
            "__ZORA_TOOLS__" => {
                section = "tools";
                continue;
            }
            "__ZORA_HOSTAPD__" => {
                section = "hostapd";
                continue;
            }
            "__ZORA_UCI__" => {
                section = "uci";
                continue;
            }
            "__ZORA_WIFITOOL__" => {
                section = "wifitool";
                continue;
            }
            _ => {}
        }

        match section {
            "tools" => {
                if let Some((k, v)) = line.split_once('=') {
                    let val = v.trim();
                    let present = val == "1" || val.eq_ignore_ascii_case("true") || val.starts_with('/');
                    match k.trim() {
                        "hostapd_cli" => hostapd_cli = present,
                        "wifitool" => wifitool = present,
                        _ => {}
                    }
                } else if line.ends_with("/hostapd_cli") || line == "hostapd_cli" {
                    hostapd_cli = true;
                } else if line.ends_with("/wifitool") || line == "wifitool" {
                    wifitool = true;
                }
            }
            "hostapd" => {
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = unquote(v.trim());
                    match key.as_str() {
                        "rrm_neighbor_report" | "rrm_beacon_report" => {
                            if is_truthy(val) {
                                k11 = true;
                            }
                        }
                        "bss_transition" => {
                            if is_truthy(val) {
                                v11 = true;
                            }
                        }
                        "ieee80211r" | "ft_over_ds" => {
                            if is_truthy(val) {
                                r11 = true;
                            }
                        }
                        "mobility_domain" => {
                            if !val.is_empty() && val != "0" {
                                mobility_domain = Some(val.to_ascii_lowercase());
                            }
                        }
                        _ => {}
                    }
                }
            }
            "uci" => {
                if let Some((lhs, rhs)) = line.split_once('=') {
                    let key = lhs
                        .rsplit('.')
                        .next()
                        .unwrap_or(lhs)
                        .trim()
                        .to_ascii_lowercase();
                    let val = unquote(rhs.trim());
                    match key.as_str() {
                        "ieee80211k" | "rrm" => {
                            if is_truthy(val) {
                                k11 = true;
                            }
                        }
                        "ieee80211v" | "wnm" | "bss_transition" => {
                            if is_truthy(val) {
                                v11 = true;
                            }
                        }
                        "ieee80211r" | "ft_over_ds" => {
                            if is_truthy(val) {
                                r11 = true;
                            }
                        }
                        "mobility_domain" => {
                            if !val.is_empty() && val != "0" && mobility_domain.is_none() {
                                mobility_domain = Some(val.to_ascii_lowercase());
                            }
                        }
                        _ => {}
                    }
                }
            }
            "wifitool" => {
                for token in line.split_whitespace() {
                    if let Some((k, v)) = token.split_once('=') {
                        let key = k.trim().to_ascii_uppercase();
                        if let Ok(n) = v.trim().parse::<u32>() {
                            match key.as_str() {
                                "RRM_STA" | "RRM_STA_COUNT" => {
                                    rrm_sta_count = rrm_sta_count.saturating_add(n);
                                }
                                "BTM_STA" | "BTM_STA_COUNT" => {
                                    btm_sta_count = btm_sta_count.saturating_add(n);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut warnings = Vec::new();
    if !hostapd_cli {
        warnings.push(
            "hostapd_cli not available; 802.11v BTM and 802.11k neighbor sync unavailable"
                .to_string(),
        );
    }
    if !k11 {
        warnings.push("802.11k (RRM) is not enabled on this AP".to_string());
    }
    if !v11 {
        warnings.push("802.11v (BSS Transition Management) is not enabled on this AP".to_string());
    }
    if r11 && mobility_domain.is_none() {
        warnings.push("802.11r is enabled without a mobility_domain".to_string());
    }

    ApRoamingReadiness {
        ap_id: ap_id.to_string(),
        ap_name: ap_name.to_string(),
        k11,
        v11,
        r11,
        mobility_domain,
        hostapd_cli,
        wifitool,
        rrm_sta_count,
        btm_sta_count,
        warnings,
        probed_ts: now_ts,
    }
}

/// Compute aggregate readiness and cross-AP warnings for APs sharing an SSID.
pub fn compute_roaming_readiness(
    per_ap: Vec<ApRoamingReadiness>,
    radios: &[ApRadio],
) -> RoamingReadiness {
    let k11 = !per_ap.is_empty() && per_ap.iter().all(|a| a.k11);
    let v11 = !per_ap.is_empty() && per_ap.iter().all(|a| a.v11);
    let r11 = !per_ap.is_empty() && per_ap.iter().all(|a| a.r11);

    let readiness_by_ap: HashMap<&str, &ApRoamingReadiness> =
        per_ap.iter().map(|a| (a.ap_id.as_str(), a)).collect();

    let mut radios_by_ssid: BTreeMap<&str, Vec<&ApRadio>> = BTreeMap::new();
    for radio in radios {
        if let Some(ssid) = radio.ssid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            radios_by_ssid.entry(ssid).or_default().push(radio);
        }
    }

    let mut cross_ap_warnings: Vec<String> = Vec::new();
    let mut push_unique = |msg: String| {
        if !cross_ap_warnings.contains(&msg) {
            cross_ap_warnings.push(msg);
        }
    };

    for (ssid, ssid_radios) in &radios_by_ssid {
        let distinct_aps: BTreeSet<&str> = ssid_radios.iter().map(|r| r.ap_id.as_str()).collect();
        if distinct_aps.len() < 2 {
            continue;
        }

        // 1. Check same-band channel overlap (2.4GHz / 5GHz) and TX power imbalance (>= 6 dBm).
        for i in 0..ssid_radios.len() {
            for j in (i + 1)..ssid_radios.len() {
                let a = ssid_radios[i];
                let b = ssid_radios[j];
                if a.ap_id == b.ap_id {
                    continue;
                }
                let band_a = radio_band(a);
                let band_b = radio_band(b);
                if band_a != band_b {
                    continue;
                }
                let (first, second) = if a.ap_id <= b.ap_id { (a, b) } else { (b, a) };

                if matches!(band_a, "2.4GHz" | "5GHz") {
                    if let (Some(ca), Some(cb)) = (first.channel, second.channel) {
                        if channels_overlap(band_a, first, second, ca, cb) {
                            push_unique(format!(
                                "SSID '{ssid}' ({band_a}): channel overlap between {} (ch {ca}) and {} (ch {cb})",
                                first.ap_id, second.ap_id
                            ));
                        }
                    }
                }

                if let (Some(ta), Some(tb)) = (first.txpower_dbm, second.txpower_dbm) {
                    if ta.is_finite() && tb.is_finite() && (ta - tb).abs() >= 6.0 {
                        push_unique(format!(
                            "SSID '{ssid}' ({band_a}): TX power imbalance >= 6 dBm between {} ({ta:.1} dBm) and {} ({tb:.1} dBm)",
                            first.ap_id, second.ap_id
                        ));
                    }
                }
            }
        }

        // 2. Check 802.11r mobility_domain consistency across APs sharing this SSID.
        let mut r11_aps: Vec<(&str, Option<&str>)> = Vec::new();
        let mut non_r11_aps: Vec<&str> = Vec::new();
        for ap_id in &distinct_aps {
            if let Some(ar) = readiness_by_ap.get(ap_id) {
                if ar.r11 {
                    r11_aps.push((ap_id, ar.mobility_domain.as_deref()));
                } else {
                    non_r11_aps.push(ap_id);
                }
            }
        }
        if !r11_aps.is_empty() && !non_r11_aps.is_empty() {
            push_unique(format!(
                "SSID '{ssid}': 802.11r is enabled on some APs but disabled on others ({})",
                non_r11_aps.join(", ")
            ));
        }
        if r11_aps.len() >= 2 {
            let domains: BTreeSet<Option<&str>> = r11_aps.iter().map(|(_, d)| *d).collect();
            if domains.len() > 1 {
                let summary: Vec<String> = r11_aps
                    .iter()
                    .map(|(id, d)| format!("{id}={}", d.unwrap_or("none")))
                    .collect();
                push_unique(format!(
                    "SSID '{ssid}': mismatched 802.11r mobility_domain ({})",
                    summary.join(", ")
                ));
            }
        }
    }

    RoamingReadiness {
        k11,
        v11,
        r11,
        per_ap,
        cross_ap_warnings,
    }
}

fn channels_overlap(band: &str, a: &ApRadio, b: &ApRadio, ch_a: u32, ch_b: u32) -> bool {
    if band == "2.4GHz" {
        return ch_a.abs_diff(ch_b) < 5;
    }
    if band == "5GHz" {
        if ch_a == ch_b {
            return true;
        }
        if let (Some(wa), Some(wb)) = (a.width_mhz, b.width_mhz) {
            let ca = a.center1_mhz.or(a.freq_mhz);
            let cb = b.center1_mhz.or(b.freq_mhz);
            if let (Some(ca), Some(cb)) = (ca, cb) {
                let half_sum = u64::from(wa + wb) / 2;
                return ca.abs_diff(cb) < half_sum;
            }
        }
    }
    false
}

/// Map band/channel to IEEE 802.11 `(operating_class, phy_type)`.
///
/// - 2.4 GHz: op_class `81`, phy `7`
/// - 5 GHz: op_class `115` (low, ch <= 48), `118` (52..=64), `121` (100..=144),
///   `124` (high, ch >= 149); phy `9`
/// - 6 GHz: op_class `131`, phy `14`
pub fn ieee_op_class_and_phy(
    band: &str,
    channel: u16,
    _width_mhz: Option<u16>,
) -> Option<(u8, u8)> {
    if channel == 0 || channel > 233 {
        return None;
    }
    match canonical_band(band) {
        "2.4GHz" => Some((81, 7)),
        "5GHz" => {
            let op_class = if channel <= 48 {
                115
            } else if channel <= 64 {
                118
            } else if channel <= 144 {
                121
            } else {
                124
            };
            Some((op_class, 9))
        }
        "6GHz" => Some((131, 14)),
        _ => None,
    }
}

/// Build a 26-hex-character IEEE 802.11k Neighbor Report element payload:
/// `<bssid12><bssid_info8:00000000><op_class2><chan2><phy2>`.
pub fn build_11k_neighbor_report_hex(
    bssid: &str,
    band: &str,
    channel: u16,
    width_mhz: Option<u16>,
) -> Option<String> {
    let mac = validate_mac(bssid).ok()?;
    let chan_u8 = u8::try_from(channel).ok()?;
    let (op_class, phy) = ieee_op_class_and_phy(band, channel, width_mhz)?;
    let bssid_hex: String = mac.chars().filter(|c| *c != ':').collect();
    if bssid_hex.len() != 12 {
        return None;
    }
    Some(format!(
        "{bssid_hex}00000000{op_class:02x}{chan_u8:02x}{phy:02x}"
    ))
}

/// Encode an SSID string as lowercase hexadecimal bytes for `hostapd_cli set_neighbor`.
pub fn ssid_to_hex(ssid: &str) -> String {
    let mut out = String::with_capacity(ssid.len() * 2);
    for b in ssid.as_bytes() {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute effective RSSI (dBm) for a station: prefers `rssi`, else `max_rssi`,
/// else approximates `snr - 95`. Never panics when all fields are missing.
pub fn effective_rssi(sta: &ApStation) -> Option<i32> {
    if let Some(rssi) = sta.rssi {
        return Some(rssi);
    }
    if let Some(max_rssi) = sta.max_rssi {
        return Some(max_rssi);
    }
    if let Some(snr) = sta.snr.filter(|v| v.is_finite()) {
        let approx = (snr.round() as i32) - 95;
        return Some(approx.clamp(-100, -10));
    }
    None
}

fn compute_bounce_backoff_sec(bounce_count: u32) -> u64 {
    if bounce_count == 0 {
        return 0;
    }
    let shift = bounce_count.saturating_sub(1).min(4);
    BASE_BOUNCE_BACKOFF_SEC
        .saturating_mul(1u64 << shift)
        .min(MAX_BOUNCE_BACKOFF_SEC)
}

#[derive(Debug, Clone)]
struct StaTrack {
    ap_id: String,
    ap_name: String,
    iface: String,
    band: String,
    rssi: Option<i32>,
    assoc_time_sec: Option<u64>,
    last_seen_ts: u64,
    seen_on_5g: bool,
    weak_streak: u32,
    band_mismatch_streak: u32,
    last_steered_ts: Option<u64>,
    last_steered_from_ap: Option<String>,
    last_steered_from_band: Option<String>,
    pending_bounce_ap: Option<String>,
    pending_bounce_ts: Option<u64>,
    bounce_count: u32,
    saved_bounce_count: u32,
    bounce_backoff_until_ts: u64,
}

/// Stateful tracker for multi-AP roaming events, readiness, sticky clients,
/// and min-RSSI / band-steering decisions.
pub struct RoamingTracker {
    pub config: RoamingConfig,
    events: VecDeque<RoamingEvent>,
    next_event_id: u64,
    stations: HashMap<String, StaTrack>,
    sticky_clients: Vec<StickyClient>,
    per_ap_readiness: BTreeMap<String, ApRoamingReadiness>,
    cached_radios: Vec<ApRadio>,
    online_ap_count: usize,
    last_poll_ts: Option<u64>,
}

impl RoamingTracker {
    pub fn new(mut config: RoamingConfig, events: Vec<RoamingEvent>) -> Self {
        config.sanitize();
        let mut ring: VecDeque<RoamingEvent> = events.into_iter().collect();
        while ring.len() > MAX_ROAMING_EVENTS {
            ring.pop_front();
        }
        let next_event_id = ring
            .iter()
            .map(|e| e.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        Self {
            config,
            events: ring,
            next_event_id,
            stations: HashMap::new(),
            sticky_clients: Vec::new(),
            per_ap_readiness: BTreeMap::new(),
            cached_radios: Vec::new(),
            online_ap_count: 0,
            last_poll_ts: None,
        }
    }

    pub fn events(&self) -> &VecDeque<RoamingEvent> {
        &self.events
    }

    pub fn sticky_clients(&self) -> &[StickyClient] {
        &self.sticky_clients
    }

    pub fn cached_radios(&self) -> &[ApRadio] {
        &self.cached_radios
    }

    pub fn last_poll_ts(&self) -> Option<u64> {
        self.last_poll_ts
    }

    pub fn online_ap_count(&self) -> usize {
        self.online_ap_count
    }

    pub fn update_radios(&mut self, radios: Vec<ApRadio>) {
        if !radios.is_empty() {
            self.cached_radios = radios;
        }
    }

    pub fn update_ap_readiness(&mut self, entry: ApRoamingReadiness) {
        self.per_ap_readiness.insert(entry.ap_id.clone(), entry);
    }

    pub fn prune_removed_ap(&mut self, ap_id: &str) {
        self.per_ap_readiness.remove(ap_id);
        self.cached_radios.retain(|r| r.ap_id != ap_id);
    }

    pub fn readiness(&self) -> RoamingReadiness {
        let per_ap: Vec<ApRoamingReadiness> = self.per_ap_readiness.values().cloned().collect();
        compute_roaming_readiness(per_ap, &self.cached_radios)
    }

    pub fn clear_events(&mut self) -> usize {
        let count = self.events.len();
        self.events.clear();
        count
    }

    /// Look up the last known `(ap_id, iface, band, rssi)` for a MAC.
    pub fn lookup_station(&self, mac: &str) -> Option<(String, String, String, Option<i32>)> {
        let lower = mac.to_ascii_lowercase();
        self.stations.get(&lower).map(|t| {
            (
                t.ap_id.clone(),
                t.iface.clone(),
                t.band.clone(),
                t.rssi,
            )
        })
    }

    fn push_event(&mut self, mut event: RoamingEvent) -> RoamingEvent {
        event.id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        if self.events.len() >= MAX_ROAMING_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event.clone());
        event
    }

    /// Ingest a freshly polled `(aps, radios, stations)` snapshot.
    ///
    /// Updates transition events, sticky client streaks, bounce-back detection,
    /// and returns eligible [`SteerPlan`] actions when both
    /// `active_steering_enabled` and `auto_steer_enabled` are true.
    pub fn ingest_snapshot(
        &mut self,
        now_ts: u64,
        aps: &[ApConfig],
        radios: &[ApRadio],
        stations: &[ApStation],
    ) -> Vec<SteerPlan> {
        self.last_poll_ts = Some(now_ts);
        if !radios.is_empty() {
            self.cached_radios = radios.to_vec();
        }
        let active_radios: Vec<ApRadio> = if !radios.is_empty() {
            radios.to_vec()
        } else {
            self.cached_radios.clone()
        };

        let ap_names: HashMap<&str, &str> = aps
            .iter()
            .map(|a| (a.id.as_str(), a.name.as_str()))
            .collect();

        // Count online APs from radios and stations present in this snapshot.
        let mut online_aps: BTreeSet<&str> = BTreeSet::new();
        for r in &active_radios {
            online_aps.insert(r.ap_id.as_str());
        }
        for s in stations {
            online_aps.insert(s.ap_id.as_str());
        }
        self.online_ap_count = online_aps.len();

        // Build lookup `(ap_id, iface) -> &ApRadio`.
        let radio_map: HashMap<(&str, &str), &ApRadio> = active_radios
            .iter()
            .map(|r| ((r.ap_id.as_str(), r.iface.as_str()), r))
            .collect();

        // Deduplicate stations by normalized MAC within this snapshot.
        // If a client briefly appears on two APs during a roam, prefer the newly
        // associated AP (smaller assoc_time_sec), else the stronger RSSI.
        let mut dedup: BTreeMap<String, &ApStation> = BTreeMap::new();
        for sta in stations {
            let Some(mac) = normalize_mac_token(&sta.mac).or_else(|| normalize_mac_token(&sta.addr))
            else {
                continue;
            };
            match dedup.get(&mac) {
                None => {
                    dedup.insert(mac, sta);
                }
                Some(existing) => {
                    let replace = match (sta.assoc_time_sec, existing.assoc_time_sec) {
                        (Some(a), Some(b)) if a != b => a < b,
                        _ => effective_rssi(sta).unwrap_or(-120)
                            > effective_rssi(existing).unwrap_or(-120),
                    };
                    if replace {
                        dedup.insert(mac, sta);
                    }
                }
            }
        }

        let mut sticky: Vec<StickyClient> = Vec::new();
        let mut plans: Vec<SteerPlan> = Vec::new();

        for (mac, sta) in dedup {
            let ap_id = sta.ap_id.clone();
            let ap_name = ap_names
                .get(ap_id.as_str())
                .copied()
                .unwrap_or(ap_id.as_str())
                .to_string();
            let radio_opt = radio_map.get(&(ap_id.as_str(), sta.iface.as_str())).copied();
            let band = station_band(sta, radio_opt);
            let ssid = radio_opt
                .and_then(|r| r.ssid.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let rssi_opt = effective_rssi(sta);
            let is_5g_or_6g = matches!(band.as_str(), "5GHz" | "6GHz");

            // Retrieve or initialize station track and process transition events.
            let mut track = if let Some(mut prev) = self.stations.remove(&mac) {
                // Expire stale pending bounce windows.
                if let Some(pts) = prev.pending_bounce_ts {
                    if now_ts.saturating_sub(pts) > self.config.bounce_window_sec {
                        prev.pending_bounce_ap = None;
                        prev.pending_bounce_ts = None;
                        prev.saved_bounce_count = 0;
                    }
                }

                if prev.ap_id != ap_id {
                    // Check if client returned to the AP it was recently steered away from.
                    let returned_to_source = prev.pending_bounce_ap.as_deref()
                        == Some(ap_id.as_str())
                        && prev.pending_bounce_ts.is_some_and(|pts| {
                            now_ts.saturating_sub(pts) <= self.config.bounce_window_sec
                        });

                    if returned_to_source {
                        let base_count = prev.bounce_count.max(prev.saved_bounce_count);
                        prev.bounce_count = base_count.saturating_add(1);
                        prev.saved_bounce_count = 0;
                        let backoff = compute_bounce_backoff_sec(prev.bounce_count);
                        prev.bounce_backoff_until_ts = now_ts.saturating_add(backoff);
                        prev.pending_bounce_ap = None;
                        prev.pending_bounce_ts = None;

                        self.push_event(RoamingEvent {
                            id: 0,
                            ts: now_ts,
                            kind: "bounce_back".to_string(),
                            mac: mac.clone(),
                            from_ap_id: Some(prev.ap_id.clone()),
                            from_ap_name: Some(prev.ap_name.clone()),
                            to_ap_id: Some(ap_id.clone()),
                            to_ap_name: Some(ap_name.clone()),
                            from_band: Some(prev.band.clone()),
                            to_band: Some(band.clone()),
                            from_rssi: prev.rssi,
                            to_rssi: rssi_opt,
                            method: None,
                            steered: true,
                            detail: Some(format!(
                                "returned to source AP within {}s; backoff {}s",
                                self.config.bounce_window_sec, backoff
                            )),
                        });
                    } else {
                        let recently_steered = prev.last_steered_ts.is_some_and(|ts| {
                            now_ts.saturating_sub(ts) <= self.config.bounce_window_sec.max(60)
                        }) && prev.last_steered_from_ap.as_deref()
                            == Some(prev.ap_id.as_str());

                        // Clear bounce streak when moving to another AP. If this roam
                        // was triggered by a steer, preserve bounce count only for the
                        // remaining bounce window in case the client immediately returns.
                        if recently_steered && prev.pending_bounce_ap.is_some() {
                            prev.saved_bounce_count = prev.bounce_count;
                        } else {
                            prev.saved_bounce_count = 0;
                            prev.pending_bounce_ap = None;
                            prev.pending_bounce_ts = None;
                        }
                        prev.bounce_count = 0;
                        prev.bounce_backoff_until_ts = 0;

                        self.push_event(RoamingEvent {
                            id: 0,
                            ts: now_ts,
                            kind: "ap_roam".to_string(),
                            mac: mac.clone(),
                            from_ap_id: Some(prev.ap_id.clone()),
                            from_ap_name: Some(prev.ap_name.clone()),
                            to_ap_id: Some(ap_id.clone()),
                            to_ap_name: Some(ap_name.clone()),
                            from_band: Some(prev.band.clone()),
                            to_band: Some(band.clone()),
                            from_rssi: prev.rssi,
                            to_rssi: rssi_opt,
                            method: None,
                            steered: recently_steered,
                            detail: None,
                        });
                    }
                    prev.weak_streak = 0;
                    prev.band_mismatch_streak = 0;
                } else if prev.band != band {
                    let recently_steered = prev.last_steered_ts.is_some_and(|ts| {
                        now_ts.saturating_sub(ts) <= self.config.bounce_window_sec.max(60)
                    }) && prev.last_steered_from_ap.as_deref()
                        == Some(ap_id.as_str())
                        && prev.last_steered_from_band.as_deref() == Some(prev.band.as_str());

                    if recently_steered {
                        prev.pending_bounce_ap = None;
                        prev.pending_bounce_ts = None;
                    }
                    self.push_event(RoamingEvent {
                        id: 0,
                        ts: now_ts,
                        kind: "band_switch".to_string(),
                        mac: mac.clone(),
                        from_ap_id: Some(prev.ap_id.clone()),
                        from_ap_name: Some(prev.ap_name.clone()),
                        to_ap_id: Some(ap_id.clone()),
                        to_ap_name: Some(ap_name.clone()),
                        from_band: Some(prev.band.clone()),
                        to_band: Some(band.clone()),
                        from_rssi: prev.rssi,
                        to_rssi: rssi_opt,
                        method: None,
                        steered: recently_steered,
                        detail: None,
                    });
                    prev.weak_streak = 0;
                    prev.band_mismatch_streak = 0;
                } else {
                    // Same AP and same band: detect bounce-back or reconnect on assoc_time reset.
                    let assoc_reset = match (prev.assoc_time_sec, sta.assoc_time_sec) {
                        (Some(pa), Some(ca)) => pa >= 30 && ca.saturating_add(15) < pa,
                        _ => false,
                    };
                    let pending_on_this_ap = prev.pending_bounce_ap.as_deref()
                        == Some(ap_id.as_str())
                        && prev.pending_bounce_ts.is_some_and(|pts| {
                            now_ts.saturating_sub(pts) <= self.config.bounce_window_sec
                        });
                    let steered_assoc_reset = if pending_on_this_ap {
                        let elapsed = prev
                            .pending_bounce_ts
                            .map(|pts| now_ts.saturating_sub(pts))
                            .unwrap_or(0);
                        assoc_reset
                            || match (prev.assoc_time_sec, sta.assoc_time_sec) {
                                (Some(pa), Some(ca)) => ca < pa || ca <= elapsed.saturating_add(5),
                                (None, Some(ca)) => ca <= elapsed.saturating_add(5),
                                _ => false,
                            }
                    } else {
                        false
                    };

                    if pending_on_this_ap && steered_assoc_reset {
                        prev.bounce_count = prev.bounce_count.saturating_add(1);
                        let backoff = compute_bounce_backoff_sec(prev.bounce_count);
                        prev.bounce_backoff_until_ts = now_ts.saturating_add(backoff);
                        prev.pending_bounce_ap = None;
                        prev.pending_bounce_ts = None;
                        prev.weak_streak = 0;
                        prev.band_mismatch_streak = 0;

                        self.push_event(RoamingEvent {
                            id: 0,
                            ts: now_ts,
                            kind: "bounce_back".to_string(),
                            mac: mac.clone(),
                            from_ap_id: Some(ap_id.clone()),
                            from_ap_name: Some(ap_name.clone()),
                            to_ap_id: Some(ap_id.clone()),
                            to_ap_name: Some(ap_name.clone()),
                            from_band: Some(band.clone()),
                            to_band: Some(band.clone()),
                            from_rssi: prev.rssi,
                            to_rssi: rssi_opt,
                            method: None,
                            steered: true,
                            detail: Some(format!(
                                "reconnected to source AP after steer; backoff {}s",
                                backoff
                            )),
                        });
                    } else if assoc_reset {
                        self.push_event(RoamingEvent {
                            id: 0,
                            ts: now_ts,
                            kind: "reconnect".to_string(),
                            mac: mac.clone(),
                            from_ap_id: Some(ap_id.clone()),
                            from_ap_name: Some(ap_name.clone()),
                            to_ap_id: Some(ap_id.clone()),
                            to_ap_name: Some(ap_name.clone()),
                            from_band: Some(band.clone()),
                            to_band: Some(band.clone()),
                            from_rssi: prev.rssi,
                            to_rssi: rssi_opt,
                            method: None,
                            steered: false,
                            detail: None,
                        });
                    }
                }

                prev.ap_id = ap_id.clone();
                prev.ap_name = ap_name.clone();
                prev.iface = sta.iface.clone();
                prev.band = band.clone();
                prev.rssi = rssi_opt;
                prev.assoc_time_sec = sta.assoc_time_sec;
                prev.last_seen_ts = now_ts;
                if is_5g_or_6g {
                    prev.seen_on_5g = true;
                }
                prev
            } else {
                StaTrack {
                    ap_id: ap_id.clone(),
                    ap_name: ap_name.clone(),
                    iface: sta.iface.clone(),
                    band: band.clone(),
                    rssi: rssi_opt,
                    assoc_time_sec: sta.assoc_time_sec,
                    last_seen_ts: now_ts,
                    seen_on_5g: is_5g_or_6g,
                    weak_streak: 0,
                    band_mismatch_streak: 0,
                    last_steered_ts: None,
                    last_steered_from_ap: None,
                    last_steered_from_band: None,
                    pending_bounce_ap: None,
                    pending_bounce_ts: None,
                    bounce_count: 0,
                    saved_bounce_count: 0,
                    bounce_backoff_until_ts: 0,
                }
            };

            // Evaluate weak-RSSI and 5G band-mismatch criteria.
            if let Some(rssi) = rssi_opt {
                let threshold = self.config.effective_threshold(&ap_id, &band);
                let whitelisted = self.config.is_whitelisted(&mac);
                let cooldown_remaining_sec = track
                    .last_steered_ts
                    .map(|t| t.saturating_add(self.config.cooldown_sec).saturating_sub(now_ts))
                    .unwrap_or(0);
                let bounce_backoff_sec = track.bounce_backoff_until_ts.saturating_sub(now_ts);

                let is_weak = rssi < threshold;
                if is_weak {
                    track.weak_streak = track.weak_streak.saturating_add(1);
                } else {
                    track.weak_streak = 0;
                }

                let capable_5g = track.seen_on_5g || is_5g_capable_mode(sta.mode.as_deref());
                let band_candidate = if band == "2.4GHz"
                    && rssi >= self.config.band_steer_24g_min_rssi
                    && capable_5g
                {
                    recommend_5g_band_candidate(&ap_id, ssid.as_deref(), &active_radios, &ap_names)
                } else {
                    None
                };

                let is_band_mismatch = band_candidate.is_some();
                if is_band_mismatch {
                    track.band_mismatch_streak = track.band_mismatch_streak.saturating_add(1);
                } else {
                    track.band_mismatch_streak = 0;
                }

                if is_weak {
                    let cand = recommend_roam_candidate(
                        &ap_id,
                        &band,
                        ssid.as_deref(),
                        &active_radios,
                        &ap_names,
                    );
                    let streak = track.weak_streak;
                    sticky.push(StickyClient {
                        mac: mac.clone(),
                        ap_id: ap_id.clone(),
                        ap_name: ap_name.clone(),
                        iface: sta.iface.clone(),
                        band: band.clone(),
                        ssid: ssid.clone(),
                        rssi,
                        snr: sta.snr,
                        threshold_dbm: threshold,
                        reason: "weak_rssi".to_string(),
                        streak,
                        required_streak: self.config.consecutive_samples,
                        whitelisted,
                        cooldown_remaining_sec,
                        bounce_backoff_sec,
                        recommended_ap_id: cand.as_ref().map(|c| c.ap_id.clone()),
                        recommended_ap_name: cand.as_ref().map(|c| c.ap_name.clone()),
                        recommended_bssid: cand.as_ref().and_then(|c| c.bssid.clone()),
                        recommended_iface: cand.as_ref().map(|c| c.iface.clone()),
                    });

                    if self.config.active_steering_enabled
                        && self.config.auto_steer_enabled
                        && !whitelisted
                        && cooldown_remaining_sec == 0
                        && bounce_backoff_sec == 0
                        && streak >= self.config.consecutive_samples
                        && (!self.config.single_ap_guard || self.online_ap_count >= 2)
                    {
                        plans.push(SteerPlan {
                            mac: mac.clone(),
                            from_ap_id: ap_id.clone(),
                            from_ap_name: ap_name.clone(),
                            from_iface: sta.iface.clone(),
                            band: band.clone(),
                            rssi,
                            reason: "weak_rssi".to_string(),
                            target_ap_id: cand.as_ref().map(|c| c.ap_id.clone()),
                            target_ap_name: cand.as_ref().map(|c| c.ap_name.clone()),
                            target_bssid: cand.as_ref().and_then(|c| c.bssid.clone()),
                            target_iface: cand.as_ref().map(|c| c.iface.clone()),
                            target_band: cand.as_ref().map(|c| c.band.clone()),
                            target_channel: cand.as_ref().and_then(|c| c.channel),
                            target_width_mhz: cand.as_ref().and_then(|c| c.width_mhz),
                        });
                    }
                } else if let Some(cand) = band_candidate {
                    let streak = track.band_mismatch_streak;
                    sticky.push(StickyClient {
                        mac: mac.clone(),
                        ap_id: ap_id.clone(),
                        ap_name: ap_name.clone(),
                        iface: sta.iface.clone(),
                        band: band.clone(),
                        ssid: ssid.clone(),
                        rssi,
                        snr: sta.snr,
                        threshold_dbm: self.config.band_steer_24g_min_rssi,
                        reason: "band_mismatch".to_string(),
                        streak,
                        required_streak: self.config.consecutive_samples,
                        whitelisted,
                        cooldown_remaining_sec,
                        bounce_backoff_sec,
                        recommended_ap_id: Some(cand.ap_id.clone()),
                        recommended_ap_name: Some(cand.ap_name.clone()),
                        recommended_bssid: cand.bssid.clone(),
                        recommended_iface: Some(cand.iface.clone()),
                    });

                    if self.config.active_steering_enabled
                        && self.config.auto_steer_enabled
                        && self.config.band_steering_5g
                        && !whitelisted
                        && cooldown_remaining_sec == 0
                        && bounce_backoff_sec == 0
                        && streak >= self.config.consecutive_samples
                    {
                        plans.push(SteerPlan {
                            mac: mac.clone(),
                            from_ap_id: ap_id.clone(),
                            from_ap_name: ap_name.clone(),
                            from_iface: sta.iface.clone(),
                            band: band.clone(),
                            rssi,
                            reason: "band_mismatch".to_string(),
                            target_ap_id: Some(cand.ap_id.clone()),
                            target_ap_name: Some(cand.ap_name.clone()),
                            target_bssid: cand.bssid.clone(),
                            target_iface: Some(cand.iface.clone()),
                            target_band: Some(cand.band.clone()),
                            target_channel: cand.channel,
                            target_width_mhz: cand.width_mhz,
                        });
                    }
                }
            }

            self.stations.insert(mac, track);
        }

        // Drop long-gone stations (> 24h stale) to keep memory bounded.
        let stale_cutoff = now_ts.saturating_sub(86_400);
        self.stations.retain(|_, t| t.last_seen_ts >= stale_cutoff);

        // Sort sticky clients: weakest RSSI first (weak_rssi before band_mismatch).
        sticky.sort_by(|a, b| {
            let ra = if a.reason == "weak_rssi" { 0 } else { 1 };
            let rb = if b.reason == "weak_rssi" { 0 } else { 1 };
            ra.cmp(&rb)
                .then_with(|| a.rssi.cmp(&b.rssi))
                .then_with(|| a.mac.cmp(&b.mac))
        });
        self.sticky_clients = sticky;
        plans
    }

    /// Record the outcome of an executed steer (manual or automatic), updating
    /// cooldown timers and pending bounce-back tracking.
    #[allow(clippy::too_many_arguments)]
    pub fn record_steer_result(
        &mut self,
        now_ts: u64,
        mac: &str,
        from_ap_id: &str,
        from_ap_name: &str,
        target_ap_id: Option<&str>,
        target_ap_name: Option<&str>,
        band: Option<&str>,
        rssi: Option<i32>,
        method: &str,
        detail: Option<&str>,
        ok: bool,
    ) -> RoamingEvent {
        let norm_mac = normalize_mac_token(mac).unwrap_or_else(|| mac.to_ascii_lowercase());
        let event = self.push_event(RoamingEvent {
            id: 0,
            ts: now_ts,
            kind: "steer_sent".to_string(),
            mac: norm_mac.clone(),
            from_ap_id: Some(from_ap_id.to_string()),
            from_ap_name: Some(from_ap_name.to_string()),
            to_ap_id: target_ap_id.map(str::to_string),
            to_ap_name: target_ap_name.map(str::to_string),
            from_band: band.map(str::to_string),
            to_band: None,
            from_rssi: rssi,
            to_rssi: None,
            method: Some(method.to_string()),
            steered: ok,
            detail: detail.map(str::to_string),
        });

        let entry = self
            .stations
            .entry(norm_mac)
            .or_insert_with(|| StaTrack {
                ap_id: from_ap_id.to_string(),
                ap_name: from_ap_name.to_string(),
                iface: String::new(),
                band: band.unwrap_or("unknown").to_string(),
                rssi,
                assoc_time_sec: None,
                last_seen_ts: now_ts,
                seen_on_5g: band.is_some_and(|b| matches!(canonical_band(b), "5GHz" | "6GHz")),
                weak_streak: 0,
                band_mismatch_streak: 0,
                last_steered_ts: None,
                last_steered_from_ap: None,
                last_steered_from_band: None,
                pending_bounce_ap: None,
                pending_bounce_ts: None,
                bounce_count: 0,
                saved_bounce_count: 0,
                bounce_backoff_until_ts: 0,
            });
        entry.last_steered_ts = Some(now_ts);
        entry.last_steered_from_ap = Some(from_ap_id.to_string());
        entry.last_steered_from_band = band.map(str::to_string);
        if ok {
            entry.pending_bounce_ap = Some(from_ap_id.to_string());
            entry.pending_bounce_ts = Some(now_ts);
            entry.weak_streak = 0;
            entry.band_mismatch_streak = 0;
        }
        event
    }

    /// Build the JSON payload for the `roaming_status` read action.
    pub fn status_json(&self, configured_ap_count: usize, fixture_mode: bool) -> Value {
        let mut ap_roams = 0usize;
        let mut band_switches = 0usize;
        let mut reconnects = 0usize;
        let mut steers_sent = 0usize;
        let mut bounce_backs = 0usize;
        for ev in &self.events {
            match ev.kind.as_str() {
                "ap_roam" => ap_roams += 1,
                "band_switch" => band_switches += 1,
                "reconnect" => reconnects += 1,
                "steer_sent" => steers_sent += 1,
                "bounce_back" => bounce_backs += 1,
                _ => {}
            }
        }
        let recent_events: Vec<&RoamingEvent> = self.events.iter().rev().take(20).collect();
        json!({
            "config": self.config,
            "readiness": self.readiness(),
            "sticky_clients": self.sticky_clients,
            "sticky_count": self.sticky_clients.len(),
            "events_count": self.events.len(),
            "recent_events": recent_events,
            "online_ap_count": self.online_ap_count,
            "configured_ap_count": configured_ap_count,
            "last_poll_ts": self.last_poll_ts,
            "stats": {
                "total_events": self.events.len(),
                "ap_roams": ap_roams,
                "band_switches": band_switches,
                "reconnects": reconnects,
                "steers_sent": steers_sent,
                "bounce_backs": bounce_backs,
            },
            "fixture_mode": fixture_mode,
        })
    }

    /// Filter events newest-first for the `roaming_events` read action.
    pub fn query_events(
        &self,
        limit: usize,
        mac_filter: Option<&str>,
        kind_filter: Option<&str>,
        ap_id_filter: Option<&str>,
    ) -> Vec<RoamingEvent> {
        let norm_mac = mac_filter.map(|m| {
            normalize_mac_token(m).unwrap_or_else(|| m.trim().to_ascii_lowercase())
        });
        let kind = kind_filter.map(|k| k.trim().to_ascii_lowercase());
        let ap_id = ap_id_filter.map(str::trim);

        self.events
            .iter()
            .rev()
            .filter(|ev| {
                if norm_mac.as_deref().is_some_and(|m| ev.mac != m) {
                    return false;
                }
                if kind.as_deref().is_some_and(|k| ev.kind != k) {
                    return false;
                }
                if let Some(id) = ap_id {
                    let matches_from = ev.from_ap_id.as_deref() == Some(id);
                    let matches_to = ev.to_ap_id.as_deref() == Some(id);
                    if !matches_from && !matches_to {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone)]
struct CandidateRadio {
    ap_id: String,
    ap_name: String,
    iface: String,
    bssid: Option<String>,
    band: String,
    channel: Option<u16>,
    width_mhz: Option<u16>,
}

fn recommend_roam_candidate(
    current_ap_id: &str,
    current_band: &str,
    current_ssid: Option<&str>,
    radios: &[ApRadio],
    ap_names: &HashMap<&str, &str>,
) -> Option<CandidateRadio> {
    let mut best: Option<(u8, CandidateRadio)> = None;
    for r in radios {
        if r.ap_id == current_ap_id {
            continue;
        }
        if let Some(ssid) = current_ssid {
            if r.ssid.as_deref().map(str::trim) != Some(ssid) {
                continue;
            }
        }
        let r_band = radio_band(r);
        let priority = if r_band == current_band {
            0
        } else if r_band == "5GHz" {
            1
        } else if r_band == "6GHz" {
            2
        } else {
            3
        };
        let cand = CandidateRadio {
            ap_id: r.ap_id.clone(),
            ap_name: ap_names
                .get(r.ap_id.as_str())
                .copied()
                .unwrap_or(r.ap_id.as_str())
                .to_string(),
            iface: r.iface.clone(),
            bssid: r.addr.clone(),
            band: r_band.to_string(),
            channel: r.channel.and_then(|c| u16::try_from(c).ok()),
            width_mhz: r.width_mhz.and_then(|w| u16::try_from(w).ok()),
        };
        let better = match &best {
            None => true,
            Some((best_prio, best_cand)) => {
                (priority, cand.ap_id.as_str(), cand.iface.as_str())
                    < (*best_prio, best_cand.ap_id.as_str(), best_cand.iface.as_str())
            }
        };
        if better {
            best = Some((priority, cand));
        }
    }
    best.map(|(_, c)| c)
}

fn recommend_5g_band_candidate(
    current_ap_id: &str,
    current_ssid: Option<&str>,
    radios: &[ApRadio],
    ap_names: &HashMap<&str, &str>,
) -> Option<CandidateRadio> {
    let ssid = current_ssid?;
    let mut best: Option<(u8, CandidateRadio)> = None;
    for r in radios {
        if r.ssid.as_deref().map(str::trim) != Some(ssid) {
            continue;
        }
        if radio_band(r) != "5GHz" {
            continue;
        }
        // Prefer same AP's 5GHz VAP over another AP's 5GHz VAP.
        let priority = if r.ap_id == current_ap_id { 0 } else { 1 };
        let cand = CandidateRadio {
            ap_id: r.ap_id.clone(),
            ap_name: ap_names
                .get(r.ap_id.as_str())
                .copied()
                .unwrap_or(r.ap_id.as_str())
                .to_string(),
            iface: r.iface.clone(),
            bssid: r.addr.clone(),
            band: "5GHz".to_string(),
            channel: r.channel.and_then(|c| u16::try_from(c).ok()),
            width_mhz: r.width_mhz.and_then(|w| u16::try_from(w).ok()),
        };
        let better = match &best {
            None => true,
            Some((best_prio, best_cand)) => {
                (priority, cand.ap_id.as_str(), cand.iface.as_str())
                    < (*best_prio, best_cand.ap_id.as_str(), best_cand.iface.as_str())
            }
        };
        if better {
            best = Some((priority, cand));
        }
    }
    best.map(|(_, c)| c)
}

fn is_5g_capable_mode(mode: Option<&str>) -> bool {
    let Some(m) = mode else {
        return false;
    };
    let lower = m.to_ascii_lowercase();
    lower.contains("11ac")
        || lower.contains("11ax")
        || lower.contains("11be")
        || lower.contains("vht")
        || lower.contains("he")
        || lower.contains("eht")
}

fn canonical_band(raw: &str) -> &'static str {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("6ghz") || lower.starts_with("6g") || lower == "6" {
        "6GHz"
    } else if lower.contains("5ghz") || lower.starts_with("5g") || lower == "5" {
        "5GHz"
    } else if lower.contains("2.4") || lower.starts_with("2g") || lower == "2" {
        "2.4GHz"
    } else {
        "unknown"
    }
}

fn radio_band(radio: &ApRadio) -> &'static str {
    if let Some(b) = radio.band.as_deref() {
        let cb = canonical_band(b);
        if cb != "unknown" {
            return cb;
        }
    }
    if let Some(freq) = radio.freq_mhz {
        if freq <= 3000 {
            return "2.4GHz";
        } else if freq <= 5925 {
            return "5GHz";
        } else {
            return "6GHz";
        }
    }
    if let Some(ch) = radio.channel {
        if (1..=14).contains(&ch) {
            return "2.4GHz";
        } else if (32..=177).contains(&ch) {
            return "5GHz";
        }
    }
    "unknown"
}

fn station_band(sta: &ApStation, radio: Option<&ApRadio>) -> String {
    if let Some(raw) = sta.band.as_deref() {
        if let Some(norm) = normalize_band(raw) {
            let cb = canonical_band(&norm);
            if cb != "unknown" {
                return cb.to_string();
            }
        }
    }
    if let Some(r) = radio {
        let rb = radio_band(r);
        if rb != "unknown" {
            return rb.to_string();
        }
    }
    if let Some(ch) = sta.chan {
        if (1..=14).contains(&ch) {
            return "2.4GHz".to_string();
        } else if (32..=177).contains(&ch) {
            return "5GHz".to_string();
        }
    }
    "unknown".to_string()
}

fn unquote(raw: &str) -> &str {
    raw.trim()
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| {
            raw.trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
        })
        .unwrap_or_else(|| raw.trim())
}

fn is_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on" | "enabled"
    )
}

fn read_confined_bytes(
    confined: &ConfinedDir,
    rel: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ModuleError> {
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
            Ok(Some(bytes))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ModuleError::from_io(&format!("read {rel}"), e)),
    }
}

fn write_confined_atomic(
    root: &Path,
    confined: &ConfinedDir,
    rel: &str,
    tmp_rel: &str,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), ModuleError> {
    if payload.len() > max_bytes {
        return Err(ModuleError::einval(format!(
            "{rel} exceeds {max_bytes} byte cap"
        )));
    }
    let dst_path = root.join(rel);
    if let Ok(meta) = fs::symlink_metadata(&dst_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ModuleError::eacces(format!(
                "{rel} must be a regular file (symlinks rejected)"
            )));
        }
    }
    let tmp_path = root.join(tmp_rel);
    let mut file = confined
        .open_write(tmp_rel)
        .map_err(|e| ModuleError::from_io(&format!("open {tmp_rel}"), e))?;
    file.write_all(payload)
        .map_err(|e| ModuleError::from_io(&format!("write {tmp_rel}"), e))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| ModuleError::from_io(&format!("chmod {tmp_rel} 0600"), e))?;
    file.sync_all()
        .map_err(|e| ModuleError::from_io(&format!("sync {tmp_rel}"), e))?;
    drop(file);
    fs::rename(&tmp_path, &dst_path)
        .map_err(|e| ModuleError::from_io(&format!("activate {rel}"), e))?;
    Ok(())
}

/// Load `data/roaming.json` from the module's confined directory, returning defaults if absent.
pub fn load_roaming_config(confined: &ConfinedDir) -> Result<RoamingConfig, ModuleError> {
    let Some(bytes) = read_confined_bytes(confined, ROAMING_CONFIG_REL, MAX_ROAMING_JSON_BYTES)?
    else {
        return Ok(RoamingConfig::default());
    };
    let mut cfg: RoamingConfig = serde_json::from_slice(&bytes)
        .map_err(|e| ModuleError::einval(format!("invalid roaming.json: {e}")))?;
    cfg.sanitize();
    Ok(cfg)
}

/// Persist `data/roaming.json` atomically with `0600` permissions.
pub fn save_roaming_config(
    root: &Path,
    confined: &ConfinedDir,
    config: &RoamingConfig,
) -> Result<(), ModuleError> {
    let payload = serde_json::to_vec_pretty(config)
        .map_err(|e| ModuleError::eio(format!("serialize roaming.json: {e}")))?;
    write_confined_atomic(
        root,
        confined,
        ROAMING_CONFIG_REL,
        ROAMING_CONFIG_TMP_REL,
        &payload,
        MAX_ROAMING_JSON_BYTES,
    )
}

/// Load `data/roaming_events.json` from the module's confined directory.
pub fn load_roaming_events(confined: &ConfinedDir) -> Result<Vec<RoamingEvent>, ModuleError> {
    let Some(bytes) = read_confined_bytes(confined, ROAMING_EVENTS_REL, MAX_ROAMING_JSON_BYTES)?
    else {
        return Ok(Vec::new());
    };
    let mut events: Vec<RoamingEvent> = serde_json::from_slice(&bytes)
        .map_err(|e| ModuleError::einval(format!("invalid roaming_events.json: {e}")))?;
    if events.len() > MAX_ROAMING_EVENTS {
        let drop_n = events.len() - MAX_ROAMING_EVENTS;
        events.drain(0..drop_n);
    }
    Ok(events)
}

/// Persist `data/roaming_events.json` atomically with `0600` permissions.
pub fn save_roaming_events(
    root: &Path,
    confined: &ConfinedDir,
    events: &VecDeque<RoamingEvent>,
) -> Result<(), ModuleError> {
    let slice: Vec<&RoamingEvent> = events.iter().collect();
    let payload = serde_json::to_vec_pretty(&slice)
        .map_err(|e| ModuleError::eio(format!("serialize roaming_events.json: {e}")))?;
    write_confined_atomic(
        root,
        confined,
        ROAMING_EVENTS_REL,
        ROAMING_EVENTS_TMP_REL,
        &payload,
        MAX_ROAMING_JSON_BYTES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ap(id: &str, name: &str) -> ApConfig {
        ApConfig {
            id: id.to_string(),
            name: name.to_string(),
            host: "192.0.2.10".to_string(),
            port: 22,
            user: "root".to_string(),
            driver: Some("qca_wlanconfig".to_string()),
            ifaces: vec!["wl0".to_string()],
            key_file: None,
            allow_legacy_ssh_rsa: false,
            model: None,
        }
    }

    fn mk_radio(
        ap_id: &str,
        iface: &str,
        ssid: &str,
        band: &str,
        channel: u32,
        bssid: &str,
        txpower_dbm: Option<f64>,
    ) -> ApRadio {
        ApRadio {
            ap_id: ap_id.to_string(),
            iface: iface.to_string(),
            phy: Some("phy0".to_string()),
            addr: Some(bssid.to_string()),
            ssid: Some(ssid.to_string()),
            iface_type: Some("AP".to_string()),
            band: Some(band.to_string()),
            channel: Some(channel),
            freq_mhz: match band {
                "2.4GHz" => Some(2407 + u64::from(channel) * 5),
                "5GHz" => Some(5000 + u64::from(channel) * 5),
                "6GHz" => Some(5950 + u64::from(channel) * 5),
                _ => None,
            },
            width_mhz: Some(80),
            center1_mhz: None,
            txpower_dbm,
            mld_addr: None,
            mimesh: None,
            mesh: None,
        }
    }

    fn mk_sta(
        ap_id: &str,
        iface: &str,
        mac: &str,
        band: &str,
        rssi: i32,
        assoc_sec: u64,
        mode: Option<&str>,
    ) -> ApStation {
        ApStation {
            ap_id: ap_id.to_string(),
            iface: iface.to_string(),
            addr: mac.to_string(),
            mac: mac.to_string(),
            chan: None,
            txrate: None,
            rxrate: None,
            txrate_mbps: None,
            rxrate_mbps: None,
            width_mhz: None,
            rssi: Some(rssi),
            min_rssi: None,
            max_rssi: None,
            assoc_time: None,
            assoc_time_sec: Some(assoc_sec),
            mode: mode.map(str::to_string),
            rx_nss: None,
            tx_nss: None,
            ps_mode: None,
            snr: None,
            band: Some(band.to_string()),
            mlo: None,
        }
    }

    #[test]
    fn config_presets_patching_and_per_ap_overrides() {
        let mut cfg = RoamingConfig::default();
        assert!(!cfg.active_steering_enabled);
        assert!(!cfg.auto_steer_enabled);
        assert_eq!(cfg.preset, "balanced");
        assert_eq!(cfg.effective_threshold("ap1", "5GHz"), -75);
        assert_eq!(cfg.effective_threshold("ap1", "2.4GHz"), -80);
        assert_eq!(cfg.effective_threshold("ap1", "6GHz"), -72);

        // Aggressive preset updates band defaults when min_rssi_* omitted.
        cfg.apply_patch(&json!({"preset": "aggressive"})).expect("aggressive");
        assert_eq!((cfg.min_rssi_5g, cfg.min_rssi_24g, cfg.min_rssi_6g), (-70, -76, -68));

        // Conservative preset respects explicit override in the same patch.
        cfg.apply_patch(&json!({"preset": "conservative", "min_rssi_5g": -78}))
            .expect("conservative with override");
        assert_eq!((cfg.min_rssi_5g, cfg.min_rssi_24g, cfg.min_rssi_6g), (-78, -85, -76));

        // Per-AP threshold override and clamping.
        cfg.apply_patch(&json!({
            "per_ap_thresholds": {
                "ap-study": { "min_rssi_5g": -68, "min_rssi_24g": -120 }
            },
            "whitelist_macs": ["02-AA-BB-CC-DD-01", "02:aa:bb:cc:dd:01"],
            "consecutive_samples": 99,
            "cooldown_sec": 5
        }))
        .expect("per-ap and clamps");
        assert_eq!(cfg.effective_threshold("ap-study", "5GHz"), -68);
        assert_eq!(cfg.effective_threshold("ap-study", "2.4GHz"), -95); // clamped
        assert_eq!(cfg.effective_threshold("ap-living", "5GHz"), -78);
        assert_eq!(cfg.whitelist_macs, vec!["02:aa:bb:cc:dd:01"]);
        assert_eq!(cfg.consecutive_samples, 10);
        assert_eq!(cfg.cooldown_sec, 30);

        // Reject invalid preset and invalid MAC atomically.
        assert!(cfg.apply_patch(&json!({"preset": "turbo"})).is_err());
        assert!(cfg.apply_patch(&json!({"whitelist_macs": ["ff:ff:ff:ff:ff:ff"]})).is_err());
    }

    #[test]
    fn tracker_detects_ap_roam_band_switch_and_reconnect() {
        let aps = vec![mk_ap("ap1", "Living Room"), mk_ap("ap2", "Bedroom")];
        let radios = vec![
            mk_radio("ap1", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:01:01", Some(20.0)),
            mk_radio("ap1", "wl1", "HomeWiFi", "2.4GHz", 1, "02:00:00:00:01:02", Some(20.0)),
            mk_radio("ap2", "wl0", "HomeWiFi", "5GHz", 149, "02:00:00:00:02:01", Some(20.0)),
        ];
        let mut tracker = RoamingTracker::new(RoamingConfig::default(), vec![]);
        let mac = "02:11:22:33:44:55";

        // Initial placement on ap1 5GHz.
        tracker.ingest_snapshot(100, &aps, &radios, &[mk_sta("ap1", "wl0", mac, "5GHz", -55, 120, Some("11ax"))]);
        assert!(tracker.events().is_empty());

        // Same AP, different band -> band_switch.
        tracker.ingest_snapshot(115, &aps, &radios, &[mk_sta("ap1", "wl1", mac, "2.4GHz", -60, 5, Some("11ax"))]);
        assert_eq!(tracker.events().back().expect("ev").kind, "band_switch");

        // Same AP, same band, assoc_time >= 30 then drops -> reconnect.
        tracker.ingest_snapshot(160, &aps, &radios, &[mk_sta("ap1", "wl1", mac, "2.4GHz", -62, 50, Some("11ax"))]);
        tracker.ingest_snapshot(175, &aps, &radios, &[mk_sta("ap1", "wl1", mac, "2.4GHz", -61, 10, Some("11ax"))]);
        assert_eq!(tracker.events().back().expect("ev").kind, "reconnect");

        // Different AP -> ap_roam.
        tracker.ingest_snapshot(190, &aps, &radios, &[mk_sta("ap2", "wl0", mac, "5GHz", -52, 3, Some("11ax"))]);
        let ev = tracker.events().back().expect("roam ev");
        assert_eq!(ev.kind, "ap_roam");
        assert_eq!(ev.from_ap_id.as_deref(), Some("ap1"));
        assert_eq!(ev.to_ap_id.as_deref(), Some("ap2"));
        assert!(!ev.steered);
    }

    #[test]
    fn min_rssi_streak_single_ap_guard_whitelist_and_cooldown() {
        let aps = vec![mk_ap("ap1", "AP1"), mk_ap("ap2", "AP2")];
        let single_radio = vec![mk_radio("ap1", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:01:01", Some(20.0))];
        let dual_radios = vec![
            mk_radio("ap1", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:01:01", Some(20.0)),
            mk_radio("ap2", "wl0", "HomeWiFi", "5GHz", 149, "02:00:00:00:02:01", Some(20.0)),
        ];
        let cfg = RoamingConfig {
            active_steering_enabled: true,
            auto_steer_enabled: true,
            consecutive_samples: 3,
            cooldown_sec: 180,
            whitelist_macs: vec!["02:aa:aa:aa:aa:aa".to_string()],
            ..RoamingConfig::default()
        };

        let mut tracker = RoamingTracker::new(cfg, vec![]);
        let mac = "02:11:22:33:44:55";
        let wl_mac = "02:aa:aa:aa:aa:aa";

        // Single online AP with single_ap_guard=true suppresses steering even at streak 3.
        for t in [10, 25, 40] {
            let plans = tracker.ingest_snapshot(
                t,
                &aps,
                &single_radio,
                &[mk_sta("ap1", "wl0", mac, "5GHz", -82, 100, Some("11ax"))],
            );
            assert!(plans.is_empty(), "single_ap_guard must block steering");
        }

        // Now bring ap2 online; reset tracker and verify 3-sample streak + whitelist.
        let mut tracker = RoamingTracker::new(tracker.config.clone(), vec![]);
        let p1 = tracker.ingest_snapshot(
            100,
            &aps,
            &dual_radios,
            &[
                mk_sta("ap1", "wl0", mac, "5GHz", -82, 100, Some("11ax")),
                mk_sta("ap1", "wl0", wl_mac, "5GHz", -88, 100, Some("11ax")),
            ],
        );
        assert!(p1.is_empty());
        let p2 = tracker.ingest_snapshot(
            115,
            &aps,
            &dual_radios,
            &[
                mk_sta("ap1", "wl0", mac, "5GHz", -81, 115, Some("11ax")),
                mk_sta("ap1", "wl0", wl_mac, "5GHz", -88, 115, Some("11ax")),
            ],
        );
        assert!(p2.is_empty());
        let p3 = tracker.ingest_snapshot(
            130,
            &aps,
            &dual_radios,
            &[
                mk_sta("ap1", "wl0", mac, "5GHz", -83, 130, Some("11ax")),
                mk_sta("ap1", "wl0", wl_mac, "5GHz", -88, 130, Some("11ax")),
            ],
        );
        assert_eq!(p3.len(), 1, "only non-whitelisted client should steer");
        assert_eq!(p3[0].mac, mac);
        assert_eq!(p3[0].target_ap_id.as_deref(), Some("ap2"));
        assert_eq!(p3[0].target_bssid.as_deref(), Some("02:00:00:00:02:01"));

        // Record steer -> cooldown suppresses subsequent plans until cooldown_sec passes.
        tracker.record_steer_result(
            130,
            mac,
            "ap1",
            "AP1",
            Some("ap2"),
            Some("AP2"),
            Some("5GHz"),
            Some(-83),
            "11v_btm",
            None,
            true,
        );
        for t in [145, 160, 175] {
            let plans = tracker.ingest_snapshot(
                t,
                &aps,
                &dual_radios,
                &[mk_sta("ap1", "wl0", mac, "5GHz", -84, 150, Some("11ax"))],
            );
            assert!(plans.is_empty(), "cooldown must suppress steering");
        }
    }

    #[test]
    fn bounce_back_detection_and_exponential_backoff() {
        let aps = vec![mk_ap("ap1", "AP1"), mk_ap("ap2", "AP2")];
        let radios = vec![
            mk_radio("ap1", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:01:01", Some(20.0)),
            mk_radio("ap2", "wl0", "HomeWiFi", "5GHz", 149, "02:00:00:00:02:01", Some(20.0)),
        ];
        let cfg = RoamingConfig {
            active_steering_enabled: true,
            auto_steer_enabled: true,
            consecutive_samples: 1,
            cooldown_sec: 30,
            bounce_window_sec: 45,
            ..RoamingConfig::default()
        };

        let mut tracker = RoamingTracker::new(cfg, vec![]);
        let mac = "02:11:22:33:44:55";

        // 1st steer at t=100, client reconnects to ap1 at t=120 -> 180s backoff.
        tracker.ingest_snapshot(100, &aps, &radios, &[mk_sta("ap1", "wl0", mac, "5GHz", -82, 200, Some("11ax"))]);
        tracker.record_steer_result(100, mac, "ap1", "AP1", Some("ap2"), Some("AP2"), Some("5GHz"), Some(-82), "11v_btm", None, true);
        tracker.ingest_snapshot(120, &aps, &radios, &[mk_sta("ap1", "wl0", mac, "5GHz", -81, 5, Some("11ax"))]);
        assert_eq!(tracker.events().back().expect("bounce 1").kind, "bounce_back");
        assert_eq!(tracker.sticky_clients()[0].bounce_backoff_sec, 180);

        // 2nd steer after backoff at t=310, brief roam to ap2 at t=320, returns to ap1 at t=335 -> 360s backoff.
        tracker.record_steer_result(310, mac, "ap1", "AP1", Some("ap2"), Some("AP2"), Some("5GHz"), Some(-82), "11v_btm", None, true);
        tracker.ingest_snapshot(320, &aps, &radios, &[mk_sta("ap2", "wl0", mac, "5GHz", -60, 2, Some("11ax"))]);
        assert_eq!(tracker.events().back().expect("steered roam").kind, "ap_roam");
        assert!(tracker.events().back().expect("steered roam").steered);
        tracker.ingest_snapshot(335, &aps, &radios, &[mk_sta("ap1", "wl0", mac, "5GHz", -82, 3, Some("11ax"))]);
        assert_eq!(tracker.events().back().expect("bounce 2").kind, "bounce_back");
        assert_eq!(tracker.sticky_clients()[0].bounce_backoff_sec, 360);

        // Verify exponential cap formula: 180 -> 360 -> 720 -> 1440 -> 1800.
        assert_eq!(compute_bounce_backoff_sec(1), 180);
        assert_eq!(compute_bounce_backoff_sec(2), 360);
        assert_eq!(compute_bounce_backoff_sec(3), 720);
        assert_eq!(compute_bounce_backoff_sec(4), 1440);
        assert_eq!(compute_bounce_backoff_sec(5), 1800);
        assert_eq!(compute_bounce_backoff_sec(10), 1800);
    }

    #[test]
    fn band_steering_5g_detection_and_plan_generation() {
        let aps = vec![mk_ap("ap1", "AP1")];
        let radios = vec![
            mk_radio("ap1", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:01:01", Some(20.0)),
            mk_radio("ap1", "wl1", "HomeWiFi", "2.4GHz", 6, "02:00:00:00:01:02", Some(20.0)),
        ];
        let cfg = RoamingConfig {
            active_steering_enabled: true,
            auto_steer_enabled: true,
            band_steering_5g: true,
            band_steer_24g_min_rssi: -62,
            consecutive_samples: 2,
            single_ap_guard: true, // band steering works even on a single dual-band AP!
            ..RoamingConfig::default()
        };

        let mut tracker = RoamingTracker::new(cfg, vec![]);
        let mac = "02:55:66:77:88:99";
        let p1 = tracker.ingest_snapshot(
            100,
            &aps,
            &radios,
            &[mk_sta("ap1", "wl1", mac, "2.4GHz", -54, 60, Some("11ax"))],
        );
        assert!(p1.is_empty());
        assert_eq!(tracker.sticky_clients().len(), 1);
        assert_eq!(tracker.sticky_clients()[0].reason, "band_mismatch");
        assert_eq!(
            tracker.sticky_clients()[0].recommended_iface.as_deref(),
            Some("wl0")
        );

        let p2 = tracker.ingest_snapshot(
            115,
            &aps,
            &radios,
            &[mk_sta("ap1", "wl1", mac, "2.4GHz", -55, 75, Some("11ax"))],
        );
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].reason, "band_mismatch");
        assert_eq!(p2[0].target_iface.as_deref(), Some("wl0"));
        assert_eq!(p2[0].target_bssid.as_deref(), Some("02:00:00:00:01:01"));
    }

    #[test]
    fn neighbor_report_hex_and_cross_ap_warnings() {
        assert_eq!(
            build_11k_neighbor_report_hex("02:11:22:33:44:55", "2.4GHz", 6, Some(20)).as_deref(),
            Some("02112233445500000000510607")
        );
        assert_eq!(
            build_11k_neighbor_report_hex("02:11:22:33:44:55", "5GHz", 36, Some(80)).as_deref(),
            Some("02112233445500000000732409")
        );
        assert_eq!(
            build_11k_neighbor_report_hex("02:11:22:33:44:55", "5GHz", 149, Some(80)).as_deref(),
            Some("021122334455000000007c9509")
        );
        assert_eq!(
            build_11k_neighbor_report_hex("02:11:22:33:44:55", "6GHz", 37, Some(160)).as_deref(),
            Some("0211223344550000000083250e")
        );
        assert!(build_11k_neighbor_report_hex("ff:ff:ff:ff:ff:ff", "5GHz", 36, None).is_none());
        assert!(build_11k_neighbor_report_hex("02:11:22:33:44:55", "5GHz", 0, None).is_none());
        assert_eq!(ssid_to_hex("Zora"), "5a6f7261");

        // Cross-AP warnings: channel overlap + TX power imbalance + mobility_domain mismatch.
        let per_ap = vec![
            ApRoamingReadiness {
                ap_id: "ap1".into(),
                ap_name: "AP1".into(),
                k11: true,
                v11: true,
                r11: true,
                mobility_domain: Some("4f57".into()),
                hostapd_cli: true,
                wifitool: true,
                rrm_sta_count: 2,
                btm_sta_count: 2,
                warnings: vec![],
                probed_ts: 100,
            },
            ApRoamingReadiness {
                ap_id: "ap2".into(),
                ap_name: "AP2".into(),
                k11: true,
                v11: true,
                r11: true,
                mobility_domain: Some("abcd".into()),
                hostapd_cli: true,
                wifitool: false,
                rrm_sta_count: 0,
                btm_sta_count: 0,
                warnings: vec![],
                probed_ts: 100,
            },
        ];
        let radios = vec![
            mk_radio("ap1", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:01:01", Some(24.0)),
            mk_radio("ap2", "wl0", "HomeWiFi", "5GHz", 36, "02:00:00:00:02:01", Some(17.0)),
            mk_radio("ap1", "wl1", "HomeWiFi", "2.4GHz", 1, "02:00:00:00:01:02", Some(20.0)),
            mk_radio("ap2", "wl1", "HomeWiFi", "2.4GHz", 3, "02:00:00:00:02:02", Some(20.0)),
        ];
        let readiness = compute_roaming_readiness(per_ap, &radios);
        assert!(readiness.k11 && readiness.v11 && readiness.r11);
        assert!(readiness
            .cross_ap_warnings
            .iter()
            .any(|w| w.contains("5GHz") && w.contains("channel overlap")));
        assert!(readiness
            .cross_ap_warnings
            .iter()
            .any(|w| w.contains("2.4GHz") && w.contains("channel overlap")));
        assert!(readiness
            .cross_ap_warnings
            .iter()
            .any(|w| w.contains("TX power imbalance")));
        assert!(readiness
            .cross_ap_warnings
            .iter()
            .any(|w| w.contains("mobility_domain")));
    }

    #[test]
    fn parse_roaming_probe_qca_rd08_and_openwrt_outputs() {
        let qca_rd08 = "\
__ZORA_TOOLS__
hostapd_cli=1
wifitool=1
uci=1
iw=1
__ZORA_HOSTAPD__
IFACE=wl0 CTRL_DIR=/var/run/hostapd-wifi0
bssid=02:00:00:00:10:01
ssid=ZoraMesh
rrm_neighbor_report=1
rrm_beacon_report=1
bss_transition=1
ieee80211r=0
__ZORA_UCI__
wireless.wl0.rrm='1'
wireless.wl0.wnm='1'
wireless.wl0.ieee80211r='0'
__ZORA_WIFITOOL__
IFACE=wl0 RRM_STA=4 BTM_STA=6
IFACE=wl1 RRM_STA=2 BTM_STA=3
";
        let qca = parse_roaming_probe_output("rd08", "BE6500 Pro", qca_rd08, 1_700_000_000);
        assert!(qca.hostapd_cli);
        assert!(qca.wifitool);
        assert!(qca.k11);
        assert!(qca.v11);
        assert!(!qca.r11);
        assert_eq!(qca.rrm_sta_count, 6);
        assert_eq!(qca.btm_sta_count, 9);
        assert!(qca.warnings.is_empty());

        let openwrt = "\
__ZORA_TOOLS__
hostapd_cli=1
wifitool=0
uci=1
iw=1
__ZORA_HOSTAPD__
IFACE=phy0-ap0 CTRL_DIR=/var/run/hostapd
bssid=02:00:00:00:20:01
ssid=ZoraMesh
rrm_neighbor_report=1
bss_transition=1
ieee80211r=1
mobility_domain=4f57
ft_over_ds=1
__ZORA_UCI__
wireless.default_radio0.ieee80211k='1'
wireless.default_radio0.ieee80211v='1'
wireless.default_radio0.ieee80211r='1'
wireless.default_radio0.mobility_domain='4f57'
__ZORA_WIFITOOL__
";
        let owrt = parse_roaming_probe_output("owrt-1", "OpenWrt AP", openwrt, 1_700_000_000);
        assert!(owrt.hostapd_cli);
        assert!(!owrt.wifitool);
        assert!(owrt.k11);
        assert!(owrt.v11);
        assert!(owrt.r11);
        assert_eq!(owrt.mobility_domain.as_deref(), Some("4f57"));
        assert_eq!(owrt.rrm_sta_count, 0);
        assert_eq!(owrt.btm_sta_count, 0);
        assert!(owrt.warnings.is_empty());
    }
}
