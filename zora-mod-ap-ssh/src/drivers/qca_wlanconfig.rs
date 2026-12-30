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
            station.mode = Some(value.to_ascii_lowercase());
        }
        "RXNSS" => {
            station.rx_nss = parse_u32_token(value);
        }
        "TXNSS" => {
            station.tx_nss = parse_u32_token(value);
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
                for (column, idx) in columns {
                    if let Some(value) = tokens.get(*idx) {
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
}
