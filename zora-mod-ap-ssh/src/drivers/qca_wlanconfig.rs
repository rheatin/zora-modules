//! Qualcomm / Xiaomi RD08 BE6500 Pro driver.
//!
//! RD08 runs a Qualcomm Wi-Fi 7 stack where `iw station dump` can return exit
//! code 0 with no station data. The station table therefore comes from
//! `wlanconfig <iface> list sta`, while radios/channels/width/txpower/MiMesh/
//! `mld_addr` come from `iw dev` and health comes from `uptime`, `free -m` and
//! `/sys/class/thermal/thermal_zone*/temp`.

use std::collections::HashMap;

use super::{
    normalize_band, normalize_mac_token, parse_assoc_time_sec, parse_f64_token, parse_i32_token,
    parse_rate_mbps, parse_u32_token, ApDriver, ApStation,
};
use crate::ssh::SshCommand;

/// Qualcomm `wlanconfig` + `iw dev` driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct QcaWlanconfigDriver;

impl ApDriver for QcaWlanconfigDriver {
    fn id(&self) -> &'static str {
        "qca_wlanconfig"
    }

    fn label(&self) -> &'static str {
        "Qualcomm wlanconfig (RD08 / BE6500 Pro)"
    }

    fn station_command(&self, iface: &str) -> SshCommand {
        SshCommand::QcaListSta {
            iface: iface.to_string(),
        }
    }

    fn parse_stations(
        &self,
        ap_id: &str,
        iface: &str,
        output: &str,
        band_hint: Option<&str>,
    ) -> Vec<ApStation> {
        parse_wlanconfig_list_sta(output, ap_id, iface, band_hint)
    }
}

fn normalize_column(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn default_columns() -> HashMap<String, usize> {
    let names = [
        "ADDR",
        "AID",
        "CHAN",
        "TXRATE",
        "RXRATE",
        "RSSI",
        "MINRSSI",
        "MAXRSSI",
        "ASSOCTIME",
        "MODE",
        "RXNSS",
        "TXNSS",
        "PSMODE",
    ];
    names
        .iter()
        .enumerate()
        .map(|(idx, name)| ((*name).to_string(), idx))
        .collect()
}

fn parse_header(line: &str) -> Option<HashMap<String, usize>> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }
    let has_addr = tokens.iter().any(|t| normalize_column(t) == "ADDR");
    let has_chan = tokens.iter().any(|t| normalize_column(t) == "CHAN");
    if !(has_addr && has_chan) {
        return None;
    }
    let mut map = HashMap::new();
    for (idx, token) in tokens.iter().enumerate() {
        let key = normalize_column(token);
        if !key.is_empty() {
            map.insert(key, idx);
        }
    }
    Some(map)
}

fn new_station(ap_id: &str, iface: &str, mac: String, band_hint: Option<&str>) -> ApStation {
    ApStation {
        ap_id: ap_id.to_string(),
        iface: iface.to_string(),
        addr: mac.clone(),
        mac,
        chan: None,
        txrate: None,
        rxrate: None,
        txrate_mbps: None,
        rxrate_mbps: None,
        width_mhz: None,
        rssi: None,
        min_rssi: None,
        max_rssi: None,
        assoc_time: None,
        assoc_time_sec: None,
        mode: None,
        rx_nss: None,
        tx_nss: None,
        ps_mode: None,
        snr: None,
        band: band_hint.and_then(normalize_band),
        mlo: None,
    }
}

fn normalize_qca_mode(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("ieee80211_mode_") {
        if s.contains("11be") || s.contains("eht") {
            return Some("11be".to_string());
        }
        if s.contains("11ax") || s.contains("he") {
            return Some("11ax".to_string());
        }
        if s.contains("11ac") || s.contains("vht") {
            return Some("11ac".to_string());
        }
        if s.contains("11n") || s.contains("ht") {
            return Some("11n".to_string());
        }
        if s.contains("11g") {
            return Some("11g".to_string());
        }
        if s.contains("11b") {
            return Some("11b".to_string());
        }
        if s.contains("11a") {
            return Some("11a".to_string());
        }
        return Some(s);
    }
    match s.as_str() {
        "11be" | "eht" => Some("11be".to_string()),
        "11ax" | "he" => Some("11ax".to_string()),
        "11ac" | "vht" => Some("11ac".to_string()),
        "11n" | "11na" | "11ng" | "ht" => Some("11n".to_string()),
        "11g" => Some("11g".to_string()),
        "11b" => Some("11b".to_string()),
        "11a" => Some("11a".to_string()),
        _ => None,
    }
}

fn parse_nss(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = s.parse::<u32>().ok()?;
    (1..=8).contains(&val).then_some(val)
}

fn apply_column(station: &mut ApStation, column: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    match column {
        "ADDR" | "MAC" | "ADDRESS" => {
            if let Some(mac) = normalize_mac_token(value) {
                station.addr = mac.clone();
                station.mac = mac;
            }
        }
        "CHAN" | "CHANNEL" => {
            station.chan = parse_u32_token(value);
        }
        "TXRATE" => {
            station.txrate = Some(value.to_string());
            station.txrate_mbps = parse_rate_mbps(value);
        }
        "RXRATE" => {
            station.rxrate = Some(value.to_string());
            station.rxrate_mbps = parse_rate_mbps(value);
        }
        "RSSI" => {
            station.rssi = parse_i32_token(value);
        }
        "MINRSSI" => {
            station.min_rssi = parse_i32_token(value);
        }
        "MAXRSSI" => {
            station.max_rssi = parse_i32_token(value);
        }
        "ASSOCTIME" | "ASSOC" => {
            station.assoc_time = Some(value.to_string());
            station.assoc_time_sec = parse_assoc_time_sec(value);
        }
        "MODE" => {
            station.mode = normalize_qca_mode(value);
        }
        "RXNSS" => {
            station.rx_nss = parse_nss(value);
        }
        "TXNSS" => {
            station.tx_nss = parse_nss(value);
        }
        "PSMODE" | "PS" => {
            station.ps_mode = Some(value.to_string());
        }
        "SNR" => {
            station.snr = parse_f64_token(value);
        }
        "OPERATINGBAND" | "BAND" => {
            station.band = normalize_band(value);
        }
        "MLO" | "MLOLINKS" | "MLOSTATUS" => {
            station.mlo = Some(value.to_string());
        }
        "WIDTH" | "WIDTHMHZ" => {
            station.width_mhz = parse_u32_token(value);
        }
        other if other.starts_with("OPERATINGBAND") => {
            station.band = normalize_band(value);
        }
        other if other.starts_with("MLO") => {
            station.mlo = Some(value.to_string());
        }
        other if other.starts_with("SNR") => {
            station.snr = parse_f64_token(value);
        }
        _ => {}
    }
}

fn split_detail_line(line: &str) -> Option<(String, String)> {
    // Multi-word detail keys from RD08 detail blocks (e.g. "Operating band 6GHz").
    let lower = line.to_ascii_lowercase();
    for prefix in ["operating band", "operating_band", "operating-band"] {
        if lower.starts_with(prefix) {
            let rest = line[prefix.len()..]
                .trim_start_matches(|c: char| c == ':' || c == '=' || c.is_whitespace())
                .trim();
            if !rest.is_empty() {
                return Some(("OPERATINGBAND".to_string(), rest.to_string()));
            }
        }
    }
    let colon = line.find(':');
    let equals = line.find('=');
    let ws = line.find(char::is_whitespace);
    // Prefer an explicit ':'/'=' separator unless a whitespace separator comes
    // first (e.g. "ADDR 02:00:..." where the MAC itself contains colons).
    let sep_pos = match (colon, equals, ws) {
        (Some(c), Some(e), Some(w)) if w < c.min(e) => w,
        (Some(c), Some(e), _) => c.min(e),
        (Some(c), None, Some(w)) if w < c => w,
        (Some(c), None, _) => c,
        (None, Some(e), Some(w)) if w < e => w,
        (None, Some(e), _) => e,
        (None, None, Some(w)) => w,
        (None, None, None) => return None,
    };
    let key = normalize_column(&line[..sep_pos]);
    if key.is_empty() {
        return None;
    }
    let mut value = line[sep_pos..].trim_start();
    if value.starts_with(':') || value.starts_with('=') {
        value = value[1..].trim_start();
    }
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some((key, value.to_string()))
}

/// Parse `wlanconfig <iface> list sta` table rows plus detail blocks.
pub fn parse_wlanconfig_list_sta(
    output: &str,
    ap_id: &str,
    iface: &str,
    band_hint: Option<&str>,
) -> Vec<ApStation> {
    let mut stations: Vec<ApStation> = Vec::new();
    let mut header: Option<HashMap<String, usize>> = None;
    let mut current_idx: Option<usize> = None;
    let default_cols = default_columns();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(map) = parse_header(line) {
            header = Some(map);
            current_idx = None;
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if let Some(first) = tokens.first() {
            if let Some(mac) = normalize_mac_token(first) {
                // Table row: require at least a couple of columns so stray MAC-only
                // lines are treated as truncated noise instead of fabricated rows.
                if tokens.len() < 2 {
                    continue;
                }
                let mut station = new_station(ap_id, iface, mac, band_hint);
                let columns = header.as_ref().unwrap_or(&default_cols);
                // Real RD08 output prints multi-token `IEs` flags (e.g. `RSN WME`)
                // before `MODE`, shifting `MODE`/`RXNSS`/`TXNSS`/`PSMODE` right.
                // Re-anchor columns after `MODE` onto the real mode token.
                let mode_header_idx = columns.get("MODE").copied();
                let assoc_idx = columns
                    .get("ASSOCTIME")
                    .or_else(|| columns.get("ASSOC"))
                    .copied();
                let mode_shift: isize = if let Some(m_idx) = mode_header_idx {
                    if tokens.get(m_idx).and_then(|t| normalize_qca_mode(t)).is_some() {
                        0
                    } else {
                        let scan_start = assoc_idx
                            .map(|a| a.saturating_add(1).min(m_idx))
                            .unwrap_or(m_idx);
                        tokens
                            .iter()
                            .enumerate()
                            .skip(scan_start)
                            .find(|(_, t)| normalize_qca_mode(t).is_some())
                            .map(|(found, _)| found as isize - m_idx as isize)
                            .unwrap_or(0)
                    }
                } else {
                    0
                };
                for (column, idx) in columns {
                    let target_idx = match mode_header_idx {
                        Some(m_idx) if *idx >= m_idx && mode_shift != 0 => {
                            let shifted = *idx as isize + mode_shift;
                            if shifted >= 0 {
                                shifted as usize
                            } else {
                                continue;
                            }
                        }
                        _ => *idx,
                    };
                    if let Some(value) = tokens.get(target_idx) {
                        apply_column(&mut station, column, value);
                    }
                }
                if station.addr.is_empty() {
                    continue;
                }
                let existing = stations
                    .iter()
                    .position(|s| s.mac == station.mac && s.chan == station.chan);
                if let Some(idx) = existing {
                    stations[idx] = station;
                    current_idx = Some(idx);
                } else {
                    stations.push(station);
                    current_idx = Some(stations.len() - 1);
                }
                continue;
            }
        }
        let Some((key, value)) = split_detail_line(line) else {
            continue;
        };
        if matches!(key.as_str(), "ADDR" | "MAC" | "ADDRESS" | "STATION" | "STA") {
            if let Some(mac) = normalize_mac_token(&value) {
                if let Some(idx) = stations.iter().position(|s| s.mac == mac) {
                    current_idx = Some(idx);
                } else {
                    stations.push(new_station(ap_id, iface, mac, band_hint));
                    current_idx = Some(stations.len() - 1);
                }
            }
            continue;
        }
        if let Some(idx) = current_idx {
            if let Some(station) = stations.get_mut(idx) {
                apply_column(station, &key, &value);
            }
        }
    }
    stations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rd08_table_and_detail_without_panics_on_garbage() {
        let fixture = include_str!("../../tests/fixtures/stations_wlan0.txt");
        let stations = parse_wlanconfig_list_sta(fixture, "fixture-ap", "wlan0", Some("6GHz"));
        assert_eq!(stations.len(), 2);
        let first = &stations[0];
        assert_eq!(first.mac, "02:00:00:00:00:01");
        assert_eq!(first.chan, Some(36));
        assert_eq!(first.txrate.as_deref(), Some("2401M"));
        assert_eq!(first.txrate_mbps, Some(2401.0));
        assert_eq!(first.rssi, Some(-42));
        assert_eq!(first.min_rssi, Some(-55));
        assert_eq!(first.max_rssi, Some(-38));
        assert_eq!(first.assoc_time_sec, Some(754));
        assert_eq!(first.mode.as_deref(), Some("11be"));
        assert_eq!(first.rx_nss, Some(2));
        assert_eq!(first.tx_nss, Some(2));
        assert_eq!(first.ps_mode.as_deref(), Some("0"));
        assert_eq!(first.snr, Some(36.0));
        assert_eq!(first.band.as_deref(), Some("6GHz"));
        assert_eq!(first.mlo.as_deref(), Some("2 links"));
    }

    #[test]
    fn detail_blocks_match_whitespace_and_multiline_keys() {
        let output = "ADDR 02:00:00:00:00:01\nSNR 36\nOperating band 6GHz\nMLO 2 links\n";
        let stations = parse_wlanconfig_list_sta(output, "ap", "wlan0", None);
        assert_eq!(stations.len(), 1);
        assert_eq!(stations[0].mac, "02:00:00:00:00:01");
        assert_eq!(stations[0].snr, Some(36.0));
        assert_eq!(stations[0].band.as_deref(), Some("6GHz"));
        assert_eq!(stations[0].mlo.as_deref(), Some("2 links"));
    }

    #[test]
    fn malformed_and_truncated_output_never_panics() {
        for bad in [
            "",
            "ADDR AID CHAN\n",
            "not-a-mac 1 36 2401M -42\n",
            "02:00:00:00:00:99\n",
            "ADDR: broken\nSNR:\nMLO:\n",
            "ADDR AID CHAN TXRATE\n02:00:00:00:00:01\n",
            "ADDR AID CHAN TXRATE RSSI\n02:00:00:00:00:01 1 36 nope nope\n",
            "garbage\n\u{0000}\n\u{feff}\n",
        ] {
            let stations = parse_wlanconfig_list_sta(bad, "ap", "wlan0", None);
            assert!(stations.len() <= 2, "unexpected rows for malformed input");
        }
        let partial = parse_wlanconfig_list_sta(
            "ADDR AID CHAN TXRATE RSSI\n02:00:00:00:00:01 1 36 2401M -42\n",
            "ap",
            "wlan0",
            None,
        );
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].rssi, Some(-42));
        assert_eq!(partial[0].mode, None);
    }

    #[test]
    fn shifted_rd08_ies_row_never_emits_wme_or_80211_nss() {
        let output = "\
ADDR AID CHAN TXRATE RXRATE RSSI MINRSSI MAXRSSI IDLE TXSEQ RXSEQ CAPS XCAPS ACAPS ERP STATE MAXRATE(DOT11) HTCAPS VHTCAPS ASSOCTIME IEs MODE RXNSS TXNSS PSMODE
02:00:00:00:00:10 1 36 2401M 1201M -45 -52 -39 0 1 2 EPSs 0 0 0 0 0 AWPSM 0 0:08:15 RSN WME IEEE80211_MODE_11BEA_EHT160 2 2 0
ADDR=02:00:00:00:00:10
SNR=38
Operating band=5GHz
MLO=2 links
";
        let stations = parse_wlanconfig_list_sta(output, "rd08", "ath0", None);
        assert_eq!(stations.len(), 1);
        let s = &stations[0];
        assert_eq!(s.mac, "02:00:00:00:00:10");
        assert_eq!(s.chan, Some(36));
        assert_eq!(s.txrate.as_deref(), Some("2401M"));
        assert_eq!(s.rxrate.as_deref(), Some("1201M"));
        assert_eq!(s.rssi, Some(-45));
        assert_eq!(s.min_rssi, Some(-52));
        assert_eq!(s.max_rssi, Some(-39));
        assert_eq!(s.assoc_time.as_deref(), Some("0:08:15"));
        assert_eq!(s.assoc_time_sec, Some(495));
        assert_eq!(s.mode.as_deref(), Some("11be"));
        assert_eq!(s.rx_nss, Some(2));
        assert_eq!(s.tx_nss, Some(2));
        assert_eq!(s.ps_mode.as_deref(), Some("0"));
        assert_eq!(s.snr, Some(38.0));
        assert_eq!(s.band.as_deref(), Some("5GHz"));
        assert_eq!(s.mlo.as_deref(), Some("2 links"));

        // Direct column guards reject bogus values even when unshifted.
        let bogus = "ADDR AID CHAN TXRATE RXRATE RSSI MINRSSI MAXRSSI ASSOCTIME MODE RXNSS TXNSS PSMODE\n\
02:00:00:00:00:11 2 6 573M 286M -58 -64 -50 0:02:10 WME IEEE80211_MODE_11AXG_HE40 80211 9\n";
        let s2 = &parse_wlanconfig_list_sta(bogus, "rd08", "ath1", Some("2.4GHz"))[0];
        assert_eq!(s2.mode.as_deref(), Some("11ax"));
        assert_eq!(s2.rx_nss, None);
        assert_eq!(s2.tx_nss, None);
    }
}
