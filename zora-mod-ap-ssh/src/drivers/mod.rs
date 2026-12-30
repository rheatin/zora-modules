//! Pluggable access-point driver interface and normalized JSON records.
//!
//! Drivers only parse read-only command output into [`ApHealth`], [`ApRadio`]
//! and [`ApStation`]. They never hold credentials and never construct arbitrary
//! remote commands; command construction lives in [`crate::ssh`].
//!
//! ## Adding a new adapter
//!
//! 1. Implement [`ApDriver`] in a new module under `src/drivers/` (for example
//!    `asus_wl.rs` for Asuswrt/Merlin `wl` commands or `unifi.rs` / `ikuai.rs`
//!    for REST APIs).
//! 2. Reuse the normalized structs and parser helpers below so the UI and host
//!    broker see one stable schema. For a REST adapter, keep the same structs
//!    and add a transport-specific command executor in the module rather than
//!    pretending an HTTP call is an SSH command.
//! 3. Return `false` from [`ApDriver::supports_write_action`] unless the adapter
//!    has a reviewed, strictly validated implementation. Unsupported actions
//!    must fail closed with `ENOTSUP`, never fake success.
//! 4. Register the adapter in [`detect_driver`] and document its config name.
//!
//! `qca_wlanconfig` targets Xiaomi RD08 / BE6500 Pro (Qualcomm Wi-Fi 7,
//! Linux 5.4) where `iw station dump` can return success with no station data;
//! `iw_nl80211` targets standard OpenWrt / MediaTek `iw` output.

use serde::{Deserialize, Serialize};
use zora_module::ModuleError;

use crate::ssh::SshCommand;

pub mod iw_nl80211;
pub mod qca_wlanconfig;

pub use iw_nl80211::IwNl80211Driver;
pub use qca_wlanconfig::QcaWlanconfigDriver;

/// Normalized AP health snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApHealth {
    pub ap_id: String,
    pub driver: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_sec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loadavg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_used_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_available_mb: Option<u64>,
    #[serde(default)]
    pub temperatures_c: Vec<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_temp_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Normalized radio/interface snapshot parsed from `iw dev` output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApRadio {
    pub ap_id: String,
    pub iface: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iface_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width_mhz: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub center1_mhz: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txpower_dbm: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mld_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mimesh: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh: Option<String>,
}

/// Normalized station snapshot. `addr` and `mac` are both populated for UI
/// compatibility; all other fields are optional because drivers differ.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApStation {
    pub ap_id: String,
    pub iface: String,
    pub addr: String,
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chan: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txrate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rxrate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txrate_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rxrate_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width_mhz: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rssi: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rssi: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_rssi: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assoc_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assoc_time_sec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_nss: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_nss: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ps_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snr: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mlo: Option<String>,
}

/// Read-only access-point driver contract.
pub trait ApDriver: Send + Sync {
    fn id(&self) -> &'static str;
    fn label(&self) -> &'static str;

    /// Drivers must opt in explicitly before any destructive write is allowed.
    fn supports_write_action(&self, _action: &str) -> bool {
        false
    }

    /// Read command used to list stations on an interface.
    fn station_command(&self, iface: &str) -> SshCommand;

    fn parse_health(&self, ap_id: &str, output: &str) -> ApHealth {
        parse_health_output(ap_id, self.id(), output)
    }

    fn parse_radios(&self, ap_id: &str, iw_dev_output: &str) -> Vec<ApRadio> {
        parse_iw_dev(iw_dev_output, ap_id)
    }

    fn parse_stations(
        &self,
        ap_id: &str,
        iface: &str,
        output: &str,
        band_hint: Option<&str>,
    ) -> Vec<ApStation>;
}

/// Probe facts used by [`detect_driver`] when config leaves driver on `auto`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriverProbe {
    pub has_wlanconfig: bool,
    pub has_iw: bool,
}

/// Resolve a driver by explicit name or probe facts.
///
/// Explicit names: `qca_wlanconfig`, `iw_nl80211` (also accepts aliases
/// `qca` and `iw`). `None` / `auto` prefers `qca_wlanconfig` when a Qualcomm
/// `wlanconfig` probe succeeded, otherwise `iw_nl80211`.
pub fn detect_driver(
    preferred: Option<&str>,
    probe: &DriverProbe,
) -> Result<Box<dyn ApDriver>, ModuleError> {
    let name = preferred.map(|s| s.trim().to_ascii_lowercase());
    match name.as_deref() {
        Some("qca_wlanconfig") | Some("qca") => Ok(Box::new(QcaWlanconfigDriver)),
        Some("iw_nl80211") | Some("iw") => Ok(Box::new(IwNl80211Driver)),
        Some("") | Some("auto") | None => {
            if probe.has_wlanconfig {
                Ok(Box::new(QcaWlanconfigDriver))
            } else {
                Ok(Box::new(IwNl80211Driver))
            }
        }
        Some(other) => Err(ModuleError::einval(format!(
            "unsupported AP driver '{other}' (expected qca_wlanconfig, iw_nl80211 or auto)"
        ))),
    }
}

pub(crate) fn normalize_mac_token(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() != 17 {
        return None;
    }
    let sep = if s.contains(':') {
        ':'
    } else if s.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if idx > 0 {
            out.push(':');
        }
        out.push_str(&part.to_ascii_lowercase());
    }
    Some(out)
}

pub(crate) fn parse_u32_token(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let cleaned = s.trim_end_matches(|c: char| !c.is_ascii_digit());
    let digits: String = cleaned
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn scan_number_token(raw: &str, allow_dot: bool) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let mut token = String::new();
    if i > 0 && (bytes[i - 1] == b'-' || bytes[i - 1] == b'+') {
        token.push(bytes[i - 1] as char);
    }
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        token.push(bytes[i] as char);
        i += 1;
    }
    if allow_dot && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
        token.push('.');
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            token.push(bytes[i] as char);
            i += 1;
        }
    }
    Some(token)
}

pub(crate) fn parse_i32_token(raw: &str) -> Option<i32> {
    let token = scan_number_token(raw.trim(), false)?;
    token.parse::<i32>().ok()
}

pub(crate) fn parse_f64_token(raw: &str) -> Option<f64> {
    let token = scan_number_token(raw.trim(), true)?;
    let value = token.parse::<f64>().ok()?;
    value.is_finite().then_some(value)
}

pub(crate) fn parse_rate_mbps(raw: &str) -> Option<f64> {
    let s = raw.trim();
    let token = scan_number_token(s, true)?;
    let value = token.parse::<f64>().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    // Find the suffix immediately after the numeric token.
    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i < bytes.len() && !bytes[i].is_ascii_digit() {
        i += 1;
    }
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
        i += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mult = match bytes.get(i).map(|b| b.to_ascii_lowercase()) {
        Some(b'k') => 0.001,
        Some(b'g') => 1000.0,
        _ => 1.0,
    };
    Some(value * mult)
}

pub(crate) fn parse_assoc_time_sec(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains(':') {
        let parts: Vec<&str> = s.split(':').collect();
        let mut nums = Vec::with_capacity(parts.len());
        for part in parts {
            let digits: String = part.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            nums.push(digits.parse::<u64>().ok()?);
        }
        return match nums.as_slice() {
            [a, b] => Some(a.saturating_mul(60).saturating_add(*b)),
            [a, b, c] => Some(
                a.saturating_mul(3600)
                    .saturating_add(b.saturating_mul(60))
                    .saturating_add(*c),
            ),
            [a, b, c, d] => Some(
                a.saturating_mul(86400)
                    .saturating_add(b.saturating_mul(3600))
                    .saturating_add(c.saturating_mul(60))
                    .saturating_add(*d),
            ),
            _ => None,
        };
    }
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

pub(crate) fn format_assoc_time(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h}:{m:02}:{s:02}")
}

/// Parse an `iw` per-chain signal bracket such as `[-55, -42] dBm` (or a
/// 3-4 chain Wi-Fi 6/7 list) into normalized `(min, max)` values.
pub(crate) fn parse_bracket_range(raw: &str) -> (Option<i32>, Option<i32>) {
    let Some(start) = raw.find('[') else {
        return (None, None);
    };
    let Some(end_rel) = raw[start + 1..].find(']') else {
        return (None, None);
    };
    let inner = &raw[start + 1..start + 1 + end_rel];
    let values: Vec<i32> = inner
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .filter_map(parse_i32_token)
        .collect();
    if values.is_empty() {
        return (None, None);
    }
    let min = values.iter().copied().min();
    let max = values.iter().copied().max();
    (min, max)
}

pub(crate) fn parse_band_from_freq(freq_mhz: u64) -> Option<String> {
    match freq_mhz {
        0 => None,
        1..=3000 => Some("2.4GHz".to_string()),
        3001..=5925 => Some("5GHz".to_string()),
        _ => Some("6GHz".to_string()),
    }
}

pub(crate) fn normalize_band(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("6ghz") || lower.starts_with("6g") || lower.starts_with('6') {
        Some("6GHz".to_string())
    } else if lower.contains("5ghz") || lower.starts_with("5g") || lower.starts_with('5') {
        Some("5GHz".to_string())
    } else if lower.contains("2.4") || lower.starts_with("2g") {
        Some("2.4GHz".to_string())
    } else {
        Some(s.to_string())
    }
}

/// Parse `iw dev` output into normalized radios/interfaces.
pub fn parse_iw_dev(output: &str, ap_id: &str) -> Vec<ApRadio> {
    let mut radios: Vec<ApRadio> = Vec::new();
    let mut current_phy: Option<String> = None;
    let mut current: Option<ApRadio> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("phy#") {
            current_phy = Some(format!("phy{}", rest.trim()));
            continue;
        }
        if let Some(rest) = line.strip_prefix("Interface ") {
            if let Some(prev) = current.take() {
                radios.push(prev);
            }
            let iface = rest.split_whitespace().next().unwrap_or("");
            if iface.is_empty() {
                continue;
            }
            current = Some(ApRadio {
                ap_id: ap_id.to_string(),
                iface: iface.to_string(),
                phy: current_phy.clone(),
                addr: None,
                ssid: None,
                iface_type: None,
                band: None,
                channel: None,
                freq_mhz: None,
                width_mhz: None,
                center1_mhz: None,
                txpower_dbm: None,
                mld_addr: None,
                mimesh: None,
                mesh: None,
            });
            continue;
        }
        let Some(radio) = current.as_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("addr ") {
            if let Some(mac) = normalize_mac_token(rest.trim()) {
                radio.addr = Some(mac);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("ssid ") {
            let ssid = rest.trim();
            if !ssid.is_empty() {
                radio.ssid = Some(ssid.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("type ") {
            let t = rest.trim();
            if !t.is_empty() {
                radio.iface_type = Some(t.to_string());
                if t.to_ascii_lowercase().contains("mesh") {
                    radio.mesh = Some(t.to_string());
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("channel ") {
            parse_iw_channel_line(rest, radio);
            continue;
        }
        if let Some(rest) = line.strip_prefix("txpower ") {
            radio.txpower_dbm = parse_f64_token(rest);
            continue;
        }
        if let Some(rest) = line.strip_prefix("mld_addr ") {
            if let Some(mac) = normalize_mac_token(rest.trim()) {
                if mac != "00:00:00:00:00:00" {
                    radio.mld_addr = Some(mac);
                }
            } else {
                let v = rest.trim();
                if !v.is_empty() && v != "00:00:00:00:00:00" {
                    radio.mld_addr = Some(v.to_string());
                }
            }
            continue;
        }
        if line.to_ascii_lowercase().contains("mimesh") {
            let value = line
                .split_once(':')
                .or_else(|| line.split_once('='))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| line.trim());
            radio.mimesh = Some(value.to_string());
            if radio.mesh.is_none() {
                radio.mesh = Some(value.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("mesh ") {
            let v = rest.trim();
            if !v.is_empty() {
                radio.mesh = Some(v.to_string());
            }
        }
    }
    if let Some(last) = current.take() {
        radios.push(last);
    }
    filter_visible_radios(radios)
}

fn is_internal_radio_iface(iface: &str) -> bool {
    let lower = iface.trim().to_ascii_lowercase();
    lower.starts_with("wifi")
        || lower.starts_with("bh")
        || lower.starts_with("hostap")
        || lower.starts_with("mld-")
}

/// Filter internal non-SSID/helper interfaces when user-facing SSIDs exist.
pub fn filter_visible_radios(radios: Vec<ApRadio>) -> Vec<ApRadio> {
    let has_user_ssids = radios.iter().any(|r| {
        !is_internal_radio_iface(&r.iface)
            && r.ssid.as_deref().is_some_and(|s| !s.trim().is_empty())
    });
    if has_user_ssids {
        radios
            .into_iter()
            .filter(|r| !is_internal_radio_iface(&r.iface))
            .collect()
    } else {
        radios
    }
}

fn parse_iw_channel_line(rest: &str, radio: &mut ApRadio) {
    let mut tokens = rest.split_whitespace();
    radio.channel = tokens.next().and_then(parse_u32_token);
    if let Some(open) = rest.find('(') {
        if let Some(close_rel) = rest[open + 1..].find(')') {
            let inner = &rest[open + 1..open + 1 + close_rel];
            let freq_digits: String = inner.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(freq) = freq_digits.parse::<u64>() {
                radio.freq_mhz = Some(freq);
                radio.band = parse_band_from_freq(freq);
            }
        }
    }
    if let Some(pos) = rest.find("width:") {
        let tail = &rest[pos + "width:".len()..];
        let digits: String = tail
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(width) = digits.parse::<u32>() {
            radio.width_mhz = Some(width);
        }
    }
    if let Some(pos) = rest.find("center1:") {
        let tail = &rest[pos + "center1:".len()..];
        let digits: String = tail
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(center) = digits.parse::<u64>() {
            radio.center1_mhz = Some(center);
        }
    }
}

/// Parse combined health output (`__ZORA_UPTIME__` / `__ZORA_FREE__` /
/// `__ZORA_THERMAL__` markers, with a tolerant fallback when markers are absent).
pub fn parse_health_output(ap_id: &str, driver: &str, output: &str) -> ApHealth {
    let mut health = ApHealth {
        ap_id: ap_id.to_string(),
        driver: driver.to_string(),
        status: "online".to_string(),
        uptime_sec: None,
        loadavg: None,
        memory_total_mb: None,
        memory_used_mb: None,
        memory_available_mb: None,
        temperatures_c: Vec::new(),
        max_temp_c: None,
        error: None,
    };

    let mut section = "";
    let mut saw_marker = false;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        match line {
            "__ZORA_UPTIME__" => {
                section = "uptime";
                saw_marker = true;
                continue;
            }
            "__ZORA_FREE__" => {
                section = "free";
                saw_marker = true;
                continue;
            }
            "__ZORA_THERMAL__" => {
                section = "thermal";
                saw_marker = true;
                continue;
            }
            _ => {}
        }
        match section {
            "uptime" => parse_uptime_line(line, &mut health),
            "free" => {
                if !parse_meminfo_line(line, &mut health) {
                    parse_free_line(line, &mut health);
                }
            }
            "thermal" => parse_thermal_line(line, &mut health),
            _ => {
                // Tolerant fallback for raw concatenated command output.
                if line.contains(" up ") {
                    parse_uptime_line(line, &mut health);
                } else if line.starts_with("Mem:") {
                    parse_free_line(line, &mut health);
                } else if parse_meminfo_line(line, &mut health) {
                } else if !saw_marker {
                    parse_thermal_line(line, &mut health);
                }
            }
        }
    }

    if health.memory_used_mb.is_none() {
        if let (Some(total), Some(avail)) = (health.memory_total_mb, health.memory_available_mb) {
            health.memory_used_mb = Some(total.saturating_sub(avail));
        }
    }

    if let Some(max) = health
        .temperatures_c
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .reduce(f64::max)
    {
        health.max_temp_c = Some((max * 10.0).round() / 10.0);
        if max >= 85.0 {
            health.status = "degraded".to_string();
        }
    }
    health
}

fn parse_uptime_line(line: &str, health: &mut ApHealth) {
    if let Some(pos) = line.find("load average:") {
        let load = line[pos + "load average:".len()..].trim();
        if !load.is_empty() {
            health.loadavg = Some(load.to_string());
        }
    }
    let after = if let Some(up_pos) = line.find(" up ") {
        &line[up_pos + 4..]
    } else if let Some(rest) = line.strip_prefix("up ") {
        rest
    } else {
        return;
    };
    let time_part = if let Some(cut) = after.to_ascii_lowercase().find("load average") {
        &after[..cut]
    } else {
        after
    };
    let time_part = time_part.trim().trim_end_matches(',').trim();
    if time_part.is_empty() {
        return;
    }
    let mut rest = time_part;
    let mut days = 0u64;
    // BusyBox/OpenWrt uptime formats include "up 45 min", "up 2 days, 3:04",
    // "up 2 days, 15 min", and "up 3:04". Only consume a leading day count
    // when followed by the word day/days so "45 min" is never read as 45 days.
    let lower = rest.to_ascii_lowercase();
    if let Some(day_pos) = lower.find("day") {
        let before = rest[..day_pos].trim_end();
        if let Some(num) = before.split_whitespace().last().and_then(|v| v.parse::<u64>().ok()) {
            days = num;
            let mut skip = day_pos + 3;
            if lower.as_bytes().get(skip) == Some(&b's') {
                skip += 1;
            }
            rest = rest[skip..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        }
    }
    let rest = rest.trim().trim_end_matches(',').trim();
    let mut total = days.saturating_mul(86400);
    if rest.contains(':') {
        let parts: Vec<&str> = rest.split(':').collect();
        let mut nums = Vec::with_capacity(parts.len());
        for part in parts {
            let digits: String = part.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = digits.parse::<u64>() {
                nums.push(v);
            }
        }
        match nums.as_slice() {
            [h, m] => {
                total = total
                    .saturating_add(h.saturating_mul(3600))
                    .saturating_add(m.saturating_mul(60));
            }
            [h, m, s] => {
                total = total
                    .saturating_add(h.saturating_mul(3600))
                    .saturating_add(m.saturating_mul(60))
                    .saturating_add(*s);
            }
            _ => {}
        }
    } else if !rest.is_empty() {
        let mut tokens = rest.split_whitespace();
        if let Some(amount) = tokens.next().and_then(parse_u32_token) {
            let unit = tokens.next().unwrap_or("min").to_ascii_lowercase();
            let secs = if unit.starts_with("sec") {
                u64::from(amount)
            } else {
                u64::from(amount).saturating_mul(60)
            };
            total = total.saturating_add(secs);
        }
    }
    if total > 0 {
        health.uptime_sec = Some(total);
    }
}

fn parse_free_line(line: &str, health: &mut ApHealth) {
    if !line.starts_with("Mem:") {
        return;
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // Mem: total used free shared buff/cache available
    // BusyBox `free` on RD08 ignores `-m` and reports kB; detect once from total.
    let total_raw = tokens.get(1).and_then(|v| v.parse::<u64>().ok());
    let is_kb = total_raw.is_some_and(|t| t > 16_384);
    let to_mb = |v: u64| if is_kb { v / 1024 } else { v };
    if tokens.len() >= 3 {
        health.memory_total_mb = total_raw.map(to_mb);
        health.memory_used_mb = tokens[2].parse::<u64>().ok().map(to_mb);
    }
    if tokens.len() >= 7 {
        health.memory_available_mb = tokens[6].parse::<u64>().ok().map(to_mb);
    } else if tokens.len() >= 4 {
        health.memory_available_mb = tokens[3].parse::<u64>().ok().map(to_mb);
    }
}

fn parse_meminfo_line(line: &str, health: &mut ApHealth) -> bool {
    let (key, rest) = match line.split_once(':') {
        Some((k, r)) => (k.trim(), r.trim()),
        None => return false,
    };
    let mut parts = rest.split_whitespace();
    let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
        return false;
    };
    let unit = parts.next().unwrap_or("kB").to_ascii_lowercase();
    let mb = if unit == "kb" {
        val / 1024
    } else if unit == "b" {
        val / (1024 * 1024)
    } else {
        val
    };
    match key {
        "MemTotal" => {
            health.memory_total_mb = Some(mb);
            true
        }
        "MemAvailable" => {
            health.memory_available_mb = Some(mb);
            true
        }
        "MemFree" => {
            if health.memory_available_mb.is_none() {
                health.memory_available_mb = Some(mb);
            }
            true
        }
        _ => false,
    }
}

fn parse_thermal_line(line: &str, health: &mut ApHealth) {
    let token = line.split_whitespace().next().unwrap_or("");
    let Ok(raw) = token.parse::<f64>() else {
        return;
    };
    if !raw.is_finite() || raw < 0.0 {
        return;
    }
    let celsius = if raw > 200.0 { raw / 1000.0 } else { raw };
    if celsius > 0.0 && celsius < 150.0 {
        health.temperatures_c.push((celsius * 10.0).round() / 10.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_driver_explicit_and_probe() {
        let probe = DriverProbe {
            has_wlanconfig: true,
            has_iw: true,
        };
        assert_eq!(
            detect_driver(Some("qca_wlanconfig"), &probe)
                .expect("qca driver")
                .id(),
            "qca_wlanconfig"
        );
        assert_eq!(
            detect_driver(Some("iw_nl80211"), &probe)
                .expect("iw driver")
                .id(),
            "iw_nl80211"
        );
        assert_eq!(
            detect_driver(None, &probe).expect("auto qca").id(),
            "qca_wlanconfig"
        );
        let iw_only = DriverProbe {
            has_wlanconfig: false,
            has_iw: true,
        };
        assert_eq!(
            detect_driver(None, &iw_only).expect("auto iw").id(),
            "iw_nl80211"
        );
        assert!(detect_driver(Some("nope"), &probe).is_err());
    }

    #[test]
    fn helpers_parse_rates_time_and_band() {
        assert_eq!(parse_rate_mbps("2401M"), Some(2401.0));
        assert_eq!(parse_rate_mbps("2.4G"), Some(2400.0));
        assert_eq!(parse_rate_mbps("800K"), Some(0.8));
        assert_eq!(parse_rate_mbps("1200.5 MBit/s VHT"), Some(1200.5));
        assert_eq!(parse_i32_token("abc -42"), Some(-42));
        assert_eq!(parse_f64_token("abc -42.5"), Some(-42.5));
        assert_eq!(parse_bracket_range("-48 [-55, -45, -40] dBm"), (Some(-55), Some(-40)));
        assert_eq!(parse_assoc_time_sec("0:12:34"), Some(754));
        assert_eq!(parse_assoc_time_sec("1:02:03"), Some(3723));
        assert_eq!(format_assoc_time(312), "0:05:12");
        assert_eq!(parse_band_from_freq(6135).as_deref(), Some("6GHz"));
        assert_eq!(normalize_band("Operating band=5GHz").as_deref(), Some("5GHz"));
        assert_eq!(
            normalize_mac_token("02-00-00-00-00-01").as_deref(),
            Some("02:00:00:00:00:01")
        );
    }

    #[test]
    fn busybox_single_space_uptime_formats() {
        let h = parse_health_output(
            "ap",
            "qca_wlanconfig",
            " 12:34:56 up 45 min, load average: 0.10, 0.20, 0.30\n",
        );
        assert_eq!(h.uptime_sec, Some(45 * 60));
        assert_eq!(h.loadavg.as_deref(), Some("0.10, 0.20, 0.30"));

        let h = parse_health_output(
            "ap",
            "qca_wlanconfig",
            "__ZORA_UPTIME__\n 12:34:56 up 2 days, 3:04, load average: 0.1, 0.2, 0.3\n",
        );
        assert_eq!(h.uptime_sec, Some(2 * 86400 + 3 * 3600 + 4 * 60));

        let h = parse_health_output(
            "ap",
            "qca_wlanconfig",
            " 12:34:56 up 2 days, 15 min, load average: 0.1, 0.2, 0.3\n",
        );
        assert_eq!(h.uptime_sec, Some(2 * 86400 + 15 * 60));
    }

    #[test]
    fn health_converts_kb_free_and_meminfo_to_mb() {
        let h_free = parse_health_output(
            "rd08",
            "qca_wlanconfig",
            "__ZORA_FREE__\nMem: 524288 12288 131072 0 102400 262144\n",
        );
        assert_eq!(h_free.memory_total_mb, Some(512));
        // Unit is decided from total (524288 kB), so used (12288 kB) still converts cleanly.
        assert_eq!(h_free.memory_used_mb, Some(12));
        assert_eq!(h_free.memory_available_mb, Some(256));

        let h_meminfo = parse_health_output(
            "rd08",
            "qca_wlanconfig",
            "__ZORA_FREE__\nMemTotal: 1048576 kB\nMemFree: 262144 kB\nMemAvailable: 786432 kB\n",
        );
        assert_eq!(h_meminfo.memory_total_mb, Some(1024));
        assert_eq!(h_meminfo.memory_available_mb, Some(768));
        assert_eq!(h_meminfo.memory_used_mb, Some(256));
    }

    #[test]
    fn iw_dev_filters_internal_helpers_and_omits_zero_mld_addr() {
        let sample = "\
phy#0
\tInterface wifi0
\t\taddr 02:00:00:00:01:00
\t\ttype AP
\tInterface bh0
\t\taddr 02:00:00:00:01:01
\t\tssid MiMesh-BH
\t\ttype AP
\tInterface hostap0
\t\taddr 02:00:00:00:01:02
\t\ttype AP
\tInterface mld-0
\t\taddr 02:00:00:00:01:03
\t\ttype AP
\tInterface ath0
\t\taddr 02:00:00:00:01:10
\t\tssid Home-5G
\t\ttype AP
\t\tchannel 36 (5180 MHz), width: 160 MHz, center1: 5250 MHz
\t\tmld_addr 00:00:00:00:00:00
\tInterface ath1
\t\taddr 02:00:00:00:01:11
\t\tssid Home-24G
\t\ttype AP
\t\tchannel 6 (2437 MHz), width: 40 MHz, center1: 2447 MHz
\t\tmld_addr 02:00:00:00:01:ff
";
        let radios = parse_iw_dev(sample, "rd08");
        assert_eq!(radios.len(), 2);
        assert_eq!(radios[0].iface, "ath0");
        assert_eq!(radios[0].mld_addr, None);
        assert_eq!(radios[1].iface, "ath1");
        assert_eq!(radios[1].mld_addr.as_deref(), Some("02:00:00:00:01:ff"));

        // When no user-facing SSIDs exist, helper interfaces are retained.
        let helpers_only = "phy#0\n\tInterface wifi0\n\t\ttype AP\n\tInterface mld-0\n\t\ttype AP\n";
        let kept = parse_iw_dev(helpers_only, "rd08");
        assert_eq!(kept.len(), 2);
    }
}
