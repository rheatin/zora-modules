//! Standard OpenWrt / MediaTek `iw dev <iface> station dump` driver.
//!
//! Note: on Xiaomi RD08 / Qualcomm firmware `iw station dump` may exit 0 with
//! no station rows. Use `qca_wlanconfig` for RD08 instead of trusting the exit
//! status alone.

use super::{
    format_assoc_time, normalize_band, normalize_mac_token, parse_assoc_time_sec,
    parse_bracket_range, parse_f64_token, parse_i32_token, parse_rate_mbps, parse_u32_token,
    ApDriver, ApStation,
};
use crate::ssh::SshCommand;

/// Standard `iw nl80211` driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct IwNl80211Driver;

impl ApDriver for IwNl80211Driver {
    fn id(&self) -> &'static str {
        "iw_nl80211"
    }

    fn label(&self) -> &'static str {
        "Standard OpenWrt / MTK iw nl80211"
    }

    fn station_command(&self, iface: &str) -> SshCommand {
        SshCommand::IwStationDump {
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
        parse_iw_station_dump(output, ap_id, iface, band_hint)
    }
}

fn new_station(
    ap_id: &str,
    iface: &str,
    mac: String,
    band_hint: Option<&str>,
) -> ApStation {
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

fn parse_mode_from_bitrate(value: &str) -> Option<String> {
    let upper = value.to_ascii_uppercase();
    if upper.contains("EHT") {
        Some("11be".to_string())
    } else if upper.contains("HE") {
        Some("11ax".to_string())
    } else if upper.contains("VHT") {
        Some("11ac".to_string())
    } else if upper.contains("HT") {
        Some("11n".to_string())
    } else {
        None
    }
}

fn parse_nss_from_bitrate(value: &str) -> Option<u32> {
    let upper = value.to_ascii_uppercase();
    let marker = "-NSS ";
    let pos = upper.find(marker)?;
    parse_u32_token(&value[pos + marker.len()..])
}

fn parse_width_from_bitrate(value: &str) -> Option<u32> {
    let upper = value.to_ascii_uppercase();
    let pos = upper.find("MHZ")?;
    let prefix = &value[..pos];
    let digits: String = prefix
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn parse_station_header(line: &str, default_iface: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("Station ")?;
    let mut tokens = rest.split_whitespace();
    let mac = normalize_mac_token(tokens.next()?)?;
    let iface = if let Some(open) = rest.find("(on ") {
        let after = &rest[open + 4..];
        after
            .split(')')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_iface)
            .to_string()
    } else {
        default_iface.to_string()
    };
    Some((mac, iface))
}

/// Parse `iw dev <iface> station dump` output.
pub fn parse_iw_station_dump(
    output: &str,
    ap_id: &str,
    default_iface: &str,
    band_hint: Option<&str>,
) -> Vec<ApStation> {
    let mut stations: Vec<ApStation> = Vec::new();
    let mut current: Option<usize> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((mac, iface)) = parse_station_header(line, default_iface) {
            stations.push(new_station(ap_id, &iface, mac, band_hint));
            current = Some(stations.len() - 1);
            continue;
        }
        let Some(idx) = current else {
            continue;
        };
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(station) = stations.get_mut(idx) else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "signal" => {
                // `iw` brackets contain per-chain RSSI readings (e.g.
                // `[-55, -42] dBm`), not temporal min/max samples. Normalize
                // across chains into min_rssi/max_rssi for the shared schema.
                station.rssi = parse_i32_token(value);
                let (min, max) = parse_bracket_range(value);
                station.min_rssi = min;
                station.max_rssi = max;
            }
            "signal avg" => {}
            "tx bitrate" => {
                station.txrate = Some(value.to_string());
                station.txrate_mbps = parse_rate_mbps(value);
                if let Some(nss) = parse_nss_from_bitrate(value) {
                    station.tx_nss = Some(nss);
                }
                if let Some(width) = parse_width_from_bitrate(value) {
                    station.width_mhz = Some(width);
                }
                if station.mode.is_none() {
                    station.mode = parse_mode_from_bitrate(value);
                }
            }
            "rx bitrate" => {
                station.rxrate = Some(value.to_string());
                station.rxrate_mbps = parse_rate_mbps(value);
                if let Some(nss) = parse_nss_from_bitrate(value) {
                    station.rx_nss = Some(nss);
                }
                if station.width_mhz.is_none() {
                    if let Some(width) = parse_width_from_bitrate(value) {
                        station.width_mhz = Some(width);
                    }
                }
                if station.mode.is_none() {
                    station.mode = parse_mode_from_bitrate(value);
                }
            }
            "connected time" => {
                let digits: String = value
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(secs) = digits.parse::<u64>() {
                    station.assoc_time_sec = Some(secs);
                    station.assoc_time = Some(format_assoc_time(secs));
                } else if let Some(secs) = parse_assoc_time_sec(value) {
                    station.assoc_time_sec = Some(secs);
                    station.assoc_time = Some(format_assoc_time(secs));
                }
            }
            "rx nss" => station.rx_nss = parse_u32_token(value),
            "tx nss" => station.tx_nss = parse_u32_token(value),
            "snr" => station.snr = parse_f64_token(value),
            "band" | "operating band" => station.band = normalize_band(value),
            "mlo" | "mlo links" | "mlo status" => station.mlo = Some(value.to_string()),
            "powersave" | "ps mode" | "ps" => station.ps_mode = Some(value.to_string()),
            "channel" => station.chan = parse_u32_token(value),
            _ => {}
        }
    }
    stations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mtk_iw_station_dump() {
        let fixture = include_str!("../../tests/fixtures/mtk_iw_station_dump.txt");
        let stations = parse_iw_station_dump(fixture, "ap-iw", "wlan0", Some("5GHz"));
        assert_eq!(stations.len(), 1);
        let s = &stations[0];
        assert_eq!(s.mac, "02:00:00:00:00:03");
        assert_eq!(s.iface, "wlan0");
        assert_eq!(s.rssi, Some(-48));
        assert_eq!(s.min_rssi, Some(-55));
        assert_eq!(s.max_rssi, Some(-42));
        assert_eq!(s.txrate_mbps, Some(2401.0));
        assert_eq!(s.rxrate_mbps, Some(1441.0));
        assert_eq!(s.tx_nss, Some(2));
        assert_eq!(s.rx_nss, Some(2));
        assert_eq!(s.mode.as_deref(), Some("11be"));
        assert_eq!(s.width_mhz, Some(320));
        assert_eq!(s.assoc_time_sec, Some(312));
        assert_eq!(s.assoc_time.as_deref(), Some("0:05:12"));
        assert_eq!(s.band.as_deref(), Some("5GHz"));
    }

    #[test]
    fn malformed_iw_output_never_panics() {
        for bad in [
            "",
            "Station\n",
            "Station not-a-mac (on wlan0)\n\tsignal: nope\n",
            "Station 02:00:00:00:00:03 (on wlan0)\n\tgarbage\n\ttx bitrate:\n",
            "\u{0000}\u{feff}",
        ] {
            let stations = parse_iw_station_dump(bad, "ap", "wlan0", None);
            assert!(stations.len() <= 1);
        }
        let truncated =
            parse_iw_station_dump("Station 02:00:00:00:00:03 (on wlan0)\n\tsignal: -48\n", "ap", "wlan0", None);
        assert_eq!(truncated.len(), 1);
        assert_eq!(truncated[0].rssi, Some(-48));
        assert_eq!(truncated[0].txrate, None);
    }
}
