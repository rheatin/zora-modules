//! Kernel-verified multi-class DSCP (`EF` + `CS1`) probe helpers (WAN detection, QoS consumer
//! inspection, 3-class qdisc packet snapshots, and RAII `nftables` DSCP tagging).
//!
//! Safety invariants:
//! - Only manages a standalone `table inet zora_bufferbloat` (never touches `fw4`,
//!   `zora_block`, `zora_tag`, or `dscptag`, and NEVER runs `fw4 reload`).
//! - `DscpTagGuard` deletes `table inet zora_bufferbloat` in `Drop`.
//! - Compiles and passes all pure-parser unit tests on both macOS and Linux musl.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

pub const NFT_TABLE_NAME: &str = "zora_bufferbloat";

/// Validate a Linux network interface name (`[A-Za-z0-9_.-]{1,32}`).
pub fn is_valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Pure parser for `/proc/net/route` default route (`Destination == "00000000"`, `Flags & 2 != 0`).
pub fn parse_wan_iface_from_proc_route(content: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags_hex = cols[3];
        if dest != "00000000" || !is_valid_iface(iface) {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & 2) == 0 {
            continue;
        }
        let metric = cols
            .get(6)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(u32::MAX);
        match &best {
            Some((best_metric, _)) if metric >= *best_metric => {}
            _ => best = Some((metric, iface.to_string())),
        }
    }
    best.map(|(_, iface)| iface)
}

/// Detect the active WAN interface from `/proc/net/route` (returns `None` on non-Linux hosts).
pub fn detect_wan_iface() -> Option<String> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    parse_wan_iface_from_proc_route(&content)
}

/// Pure parser extracting QoSmate `option UPRATE '<kbps>'` (in kbps) from OpenWrt UCI text,
/// returning `round1(kbps / 1000.0)` in Mbps when `> 0.0`.
pub fn parse_qosmate_uprate_mbps(uci_text: &str) -> Option<f64> {
    for raw_line in uci_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let kw = parts.next()?;
        if kw != "option" {
            continue;
        }
        let Some(key) = parts.next() else {
            continue;
        };
        if !key.eq_ignore_ascii_case("UPRATE") {
            continue;
        }
        let Some(val_raw) = parts.next() else {
            continue;
        };
        let cleaned = val_raw.trim_matches(['\'', '"']);
        let Ok(kbps) = cleaned.parse::<f64>() else {
            continue;
        };
        if !kbps.is_finite() || kbps <= 0.0 {
            continue;
        }
        let mbps = ((kbps / 1000.0) * 10.0).round() / 10.0;
        if mbps > 0.0 {
            return Some(mbps);
        }
    }
    None
}

/// Read `/etc/config/qosmate` read-only and extract configured `UPRATE` in Mbps.
/// Returns `None` cleanly on macOS or when QoSmate config is absent.
pub fn detect_qosmate_uprate_mbps() -> Option<f64> {
    let content = fs::read_to_string("/etc/config/qosmate").ok()?;
    parse_qosmate_uprate_mbps(&content)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QosConsumer {
    /// `"qosmate"` | `"sqm_cake_diffserv"` | `"cake_besteffort"` | `"none"`
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub wan_iface: String,
    #[serde(default)]
    pub detail: String,
}

/// Pure parser classifying the active WAN egress QoS consumer from `tc -s qdisc` output.
pub fn parse_qos_consumer(wan_iface: &str, tc_out: &str, has_dscptag_table: bool) -> QosConsumer {
    let iface = wan_iface.to_string();
    if tc_out.contains("qdisc hfsc 1:") && (has_dscptag_table || tc_out.contains("parent 1:11")) {
        return QosConsumer {
            kind: "qosmate".to_string(),
            active: true,
            wan_iface: iface,
            detail: "QoSmate (HFSC+CAKE · EF → 1:11)".to_string(),
        };
    }
    if tc_out.contains("qdisc cake") {
        if tc_out.contains("diffserv4")
            || tc_out.contains("diffserv3")
            || tc_out.contains("diffserv8")
        {
            return QosConsumer {
                kind: "sqm_cake_diffserv".to_string(),
                active: true,
                wan_iface: iface,
                detail: "SQM CAKE (diffserv)".to_string(),
            };
        }
        if tc_out.contains("besteffort") {
            return QosConsumer {
                kind: "cake_besteffort".to_string(),
                active: false,
                wan_iface: iface,
                detail: "CAKE (besteffort · 未分队列)".to_string(),
            };
        }
    }
    QosConsumer {
        kind: "none".to_string(),
        active: false,
        wan_iface: iface,
        detail: "未检测到 diffserv QoS 队列".to_string(),
    }
}

/// Inspect the WAN egress qdisc via `tc` (and `nft list table inet dscptag` when HFSC is present).
pub fn detect_qos_consumer(wan_iface: &str) -> QosConsumer {
    if !is_valid_iface(wan_iface) {
        return parse_qos_consumer(wan_iface, "", false);
    }
    let tc_out = Command::new("tc")
        .args(["-s", "qdisc", "show", "dev", wan_iface])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let has_dscptag = if tc_out.contains("qdisc hfsc 1:") {
        Command::new("nft")
            .args(["list", "table", "inet", "dscptag"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    } else {
        false
    };

    parse_qos_consumer(wan_iface, &tc_out, has_dscptag)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdiscSnapshot {
    #[serde(default)]
    pub voice_pkts: u64,
    #[serde(default)]
    pub default_pkts: u64,
    #[serde(default)]
    pub bulk_pkts: u64,
}

fn parse_sent_pkts_line(line: &str) -> Option<u64> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for w in tokens.windows(5) {
        if w[0] == "Sent" && w[2] == "bytes" && w[4].starts_with("pkt") {
            if let Ok(pkts) = w[3].parse::<u64>() {
                return Some(pkts);
            }
        }
    }
    None
}

/// Pure parser extracting priority/voice, default/best-effort, and bulk packet counters from
/// `tc -s class show dev <wan>` (QoSmate HFSC 1:11 / 1:13 / 1:15) or `tc -s qdisc show dev <wan>`
/// (SQM CAKE diffserv highest tin / Tin 1 / Tin 0).
pub fn parse_qdisc_voice_snapshot(tc_class_out: &str, tc_qdisc_out: &str) -> Option<QdiscSnapshot> {
    // 1. QoSmate HFSC class counters: 1:11 (realtime/EF), 1:13 (default/CS0), 1:15 (bulk/CS1).
    let mut current_class: Option<&str> = None;
    let mut hfsc_voice: Option<u64> = None;
    let mut hfsc_default: Option<u64> = None;
    let mut hfsc_bulk: Option<u64> = None;
    for line in tc_class_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("class ") {
            let mut parts = trimmed.split_whitespace();
            let _kw = parts.next();
            let kind = parts.next();
            let id = parts.next();
            current_class = if kind == Some("hfsc") { id } else { None };
            continue;
        }
        if let (Some(cls), Some(pkts)) = (current_class, parse_sent_pkts_line(trimmed)) {
            match cls {
                "1:11" => hfsc_voice = Some(pkts),
                "1:13" => hfsc_default = Some(pkts),
                "1:15" => hfsc_bulk = Some(pkts),
                _ => {}
            }
        }
    }
    if hfsc_voice.is_some() || hfsc_default.is_some() || hfsc_bulk.is_some() {
        return Some(QdiscSnapshot {
            voice_pkts: hfsc_voice.unwrap_or(0),
            default_pkts: hfsc_default.unwrap_or(0),
            bulk_pkts: hfsc_bulk.unwrap_or(0),
        });
    }

    // 2. Fallback: SQM CAKE diffserv tin table (highest tin -> voice, Tin 1 -> default, Tin 0 -> bulk).
    let mut in_cake_diffserv = false;
    for line in tc_qdisc_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("qdisc ") {
            in_cake_diffserv = trimmed.starts_with("qdisc cake ")
                && (trimmed.contains("diffserv4")
                    || trimmed.contains("diffserv3")
                    || trimmed.contains("diffserv8"));
            continue;
        }
        if (trimmed.contains("Tin 0") && trimmed.contains("Tin 1"))
            || (trimmed.contains("Best Effort") && trimmed.contains("Voice"))
        {
            in_cake_diffserv = true;
            continue;
        }
        if in_cake_diffserv {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            if tokens.first().copied() == Some("pkts") {
                let counts: Vec<u64> = tokens[1..]
                    .iter()
                    .filter_map(|t| t.parse::<u64>().ok())
                    .collect();
                if counts.len() >= 3 {
                    let bulk_pkts = counts[0];
                    let default_pkts = counts[1];
                    let voice_pkts = *counts.last().unwrap_or(&0);
                    return Some(QdiscSnapshot {
                        voice_pkts,
                        default_pkts,
                        bulk_pkts,
                    });
                }
            }
        }
    }

    None
}

/// Snapshot current voice/default/bulk qdisc counters on `wan_iface`.
pub fn read_qdisc_snapshot(wan_iface: &str) -> Option<QdiscSnapshot> {
    if !is_valid_iface(wan_iface) {
        return None;
    }
    let class_out = Command::new("tc")
        .args(["-s", "class", "show", "dev", wan_iface])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let qdisc_out = Command::new("tc")
        .args(["-s", "qdisc", "show", "dev", wan_iface])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    parse_qdisc_voice_snapshot(&class_out, &qdisc_out)
}

fn format_nft_dscp_rule(
    wan_iface: &str,
    peer: SocketAddr,
    local_port: u16,
    dscp_name: &str,
    comment: &str,
) -> String {
    let dport = peer.port();
    match peer.ip() {
        IpAddr::V4(ip) => format!(
            "oifname \"{wan_iface}\" ip daddr {ip} tcp sport {local_port} tcp dport {dport} counter ip dscp set {dscp_name} comment \"{comment}\""
        ),
        IpAddr::V6(ip) => format!(
            "oifname \"{wan_iface}\" ip6 daddr {ip} tcp sport {local_port} tcp dport {dport} counter ip6 dscp set {dscp_name} comment \"{comment}\""
        ),
    }
}

/// Build an atomic `nft -f -` script creating `table inet zora_bufferbloat` to mark
/// an `EF` probe TCP 5-tuple (comment `"bb:ef"`) and an optional `CS1` bulk probe
/// 5-tuple (comment `"bb:cs1"`) on WAN postrouting egress (`priority mangle - 5`).
pub fn build_nft_ef_cs1_script(
    wan_iface: &str,
    ef_peer: SocketAddr,
    ef_local_port: u16,
    cs1_probe: Option<(SocketAddr, u16)>,
) -> Result<String, String> {
    if !is_valid_iface(wan_iface) {
        return Err(format!("invalid WAN interface name '{wan_iface}'"));
    }
    if ef_local_port == 0 || ef_peer.port() == 0 {
        return Err("EF probe TCP ports must be non-zero".to_string());
    }
    let mut rules = Vec::with_capacity(2);
    rules.push(format_nft_dscp_rule(
        wan_iface,
        ef_peer,
        ef_local_port,
        "ef",
        "bb:ef",
    ));
    if let Some((cs1_peer, cs1_local_port)) = cs1_probe {
        if cs1_local_port == 0 || cs1_peer.port() == 0 {
            return Err("CS1 probe TCP ports must be non-zero".to_string());
        }
        rules.push(format_nft_dscp_rule(
            wan_iface,
            cs1_peer,
            cs1_local_port,
            "cs1",
            "bb:cs1",
        ));
    }
    let body = rules
        .into_iter()
        .map(|r| format!("        {r}"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(format!(
        "table inet {NFT_TABLE_NAME} {{\n    chain post {{\n        type filter hook postrouting priority mangle - 5; policy accept;\n{body}\n    }}\n}}\n"
    ))
}

fn parse_line_nft_packets(line: &str) -> Option<u64> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for w in tokens.windows(3) {
        if w[0] == "counter" && w[1] == "packets" {
            if let Ok(pkts) = w[2].parse::<u64>() {
                return Some(pkts);
            }
        }
    }
    None
}

/// Pure parser extracting `(ef_pkts, cs1_pkts)` from `nft list table inet zora_bufferbloat`
/// keyed by rule comment `"bb:ef"` and `"bb:cs1"`.
pub fn parse_nft_dscp_counters(nft_out: &str) -> (u64, u64) {
    let mut ef_pkts = 0u64;
    let mut cs1_pkts = 0u64;
    for line in nft_out.lines() {
        let Some(pkts) = parse_line_nft_packets(line) else {
            continue;
        };
        if line.contains("\"bb:ef\"") {
            ef_pkts = ef_pkts.saturating_add(pkts);
        } else if line.contains("\"bb:cs1\"") {
            cs1_pkts = cs1_pkts.saturating_add(pkts);
        }
    }
    (ef_pkts, cs1_pkts)
}

/// RAII guard owning the temporary standalone `table inet zora_bufferbloat`.
/// Guarantees cleanup on drop without ever touching `fw4` or running `fw4 reload`.
#[derive(Debug)]
pub struct DscpTagGuard {
    ef_peer: SocketAddr,
    ef_local_port: u16,
    cs1_probe: Option<(SocketAddr, u16)>,
    active: bool,
}

impl DscpTagGuard {
    pub fn attach_probes(
        wan_iface: &str,
        ef_peer: SocketAddr,
        ef_local_port: u16,
        cs1_probe: Option<(SocketAddr, u16)>,
    ) -> Result<Self, String> {
        let script = build_nft_ef_cs1_script(wan_iface, ef_peer, ef_local_port, cs1_probe)?;

        // Clean any stale table first (ignoring error if absent).
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE_NAME])
            .output();

        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn nft failed: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("write nft script failed: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait nft failed: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                format!("nft exited with {}", out.status)
            } else {
                format!("nft failed: {err}")
            });
        }

        Ok(Self {
            ef_peer,
            ef_local_port,
            cs1_probe,
            active: true,
        })
    }

    pub fn matches_probes(
        &self,
        ef_peer: SocketAddr,
        ef_local_port: u16,
        cs1_probe: Option<(SocketAddr, u16)>,
    ) -> bool {
        self.ef_peer == ef_peer
            && self.ef_local_port == ef_local_port
            && self.cs1_probe == cs1_probe
    }

    pub fn read_tagged_packets(&self) -> (u64, u64) {
        if !self.active {
            return (0, 0);
        }
        Command::new("nft")
            .args(["list", "table", "inet", NFT_TABLE_NAME])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_nft_dscp_counters(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or((0, 0))
    }
}

impl Drop for DscpTagGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", NFT_TABLE_NAME])
                .output();
            self.active = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use super::*;

    #[test]
    fn validates_interface_names_strictly() {
        assert!(is_valid_iface("pppoe-wan"));
        assert!(is_valid_iface("eth0.100"));
        assert!(is_valid_iface("wan_0"));
        assert!(!is_valid_iface(""));
        assert!(!is_valid_iface("eth0;rm -rf /"));
        assert!(!is_valid_iface("eth0\""));
        assert!(!is_valid_iface(&"a".repeat(33)));
    }

    #[test]
    fn parses_proc_net_route_default_gateway_and_metric() {
        let route_table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
eth1\t00000000\t0100A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0
pppoe-wan\t00000000\t0100000A\t0003\t0\t0\t10\t00000000\t0\t0\t0
wg0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";
        assert_eq!(
            parse_wan_iface_from_proc_route(route_table).as_deref(),
            Some("pppoe-wan")
        );

        let no_gw_flag = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000000
";
        assert_eq!(parse_wan_iface_from_proc_route(no_gw_flag), None);
    }

    #[test]
    fn parses_all_qos_consumer_variants() {
        let qosmate_tc = "\
qdisc hfsc 1: root refcnt 2 default 13
qdisc cake 11: parent 1:11 bandwidth 30Mbit besteffort
";
        let q = parse_qos_consumer("pppoe-wan", qosmate_tc, false);
        assert_eq!(q.kind, "qosmate");
        assert!(q.active);
        assert!(q.detail.contains("QoSmate"));

        let q_via_nft = parse_qos_consumer("pppoe-wan", "qdisc hfsc 1: root refcnt 2 default 13", true);
        assert_eq!(q_via_nft.kind, "qosmate");
        assert!(q_via_nft.active);

        let sqm_tc = "qdisc cake 8001: root refcnt 2 bandwidth 100Mbit diffserv4 dual-srchost nat";
        let s = parse_qos_consumer("eth1", sqm_tc, false);
        assert_eq!(s.kind, "sqm_cake_diffserv");
        assert!(s.active);

        let besteffort_tc = "qdisc cake 8001: root refcnt 2 bandwidth 100Mbit besteffort";
        let b = parse_qos_consumer("eth1", besteffort_tc, false);
        assert_eq!(b.kind, "cake_besteffort");
        assert!(!b.active);

        let fq_codel = "qdisc fq_codel 0: root refcnt 2 limit 10240p";
        let n = parse_qos_consumer("eth1", fq_codel, false);
        assert_eq!(n.kind, "none");
        assert!(!n.active);
    }

    #[test]
    fn parses_qdisc_voice_snapshots_for_qosmate_and_sqm_cake() {
        let hfsc_classes = "\
class hfsc 1: root
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
class hfsc 1:11 parent 1:1 leaf 11: rt m1 30Mbit d 2ms m2 15Mbit
 Sent 12800 bytes 142 pkt (dropped 0, overlimits 0 requeues 0)
class hfsc 1:13 parent 1:1 leaf 13: ls m1 0bit d 0us m2 40Mbit
 Sent 9876543 bytes 12055 pkt (dropped 3, overlimits 0 requeues 0)
class hfsc 1:15 parent 1:1 leaf 15: ls m1 0bit d 0us m2 10Mbit
 Sent 65432 bytes 309 pkt (dropped 1, overlimits 0 requeues 0)
";
        assert_eq!(
            parse_qdisc_voice_snapshot(hfsc_classes, ""),
            Some(QdiscSnapshot {
                voice_pkts: 142,
                default_pkts: 12055,
                bulk_pkts: 309,
            })
        );

        let cake_named = "\
qdisc cake 8001: root refcnt 2 bandwidth 50Mbit diffserv4 nat
 Sent 100000 bytes 500 pkt (dropped 0, overlimits 0 requeues 0)
                  Bulk  Best Effort        Video        Voice
  thresh      3125Kbit       50Mbit       25Mbit    12500Kbit
  pkts              12         4321          210           88
  bytes          10000      6000000       250000        11000
";
        assert_eq!(
            parse_qdisc_voice_snapshot("", cake_named),
            Some(QdiscSnapshot {
                voice_pkts: 88,
                default_pkts: 4321,
                bulk_pkts: 12,
            })
        );

        let cake_tins = "\
qdisc cake 8002: root refcnt 2 bandwidth 50Mbit diffserv4 nat
                   Tin 0        Tin 1        Tin 2        Tin 3
  pkts                5          999           44           77
";
        assert_eq!(
            parse_qdisc_voice_snapshot("", cake_tins),
            Some(QdiscSnapshot {
                voice_pkts: 77,
                default_pkts: 999,
                bulk_pkts: 5,
            })
        );

        assert_eq!(parse_qdisc_voice_snapshot("", "qdisc fq_codel 0: root"), None);
    }

    #[test]
    fn builds_ipv4_and_ipv6_nft_ef_cs1_scripts_and_parses_counters() {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(114, 114, 114, 114), 443));
        let s4_ef = build_nft_ef_cs1_script("pppoe-wan", v4, 54321, None).unwrap();
        assert!(s4_ef.contains("table inet zora_bufferbloat"));
        assert!(s4_ef.contains("priority mangle - 5; policy accept;"));
        assert!(s4_ef.contains("oifname \"pppoe-wan\" ip daddr 114.114.114.114 tcp sport 54321 tcp dport 443 counter ip dscp set ef comment \"bb:ef\""));
        assert!(!s4_ef.contains("bb:cs1"));

        let s4_dual = build_nft_ef_cs1_script("pppoe-wan", v4, 54321, Some((v4, 54322))).unwrap();
        assert!(s4_dual.contains("tcp sport 54321 tcp dport 443 counter ip dscp set ef comment \"bb:ef\""));
        assert!(s4_dual.contains("tcp sport 54322 tcp dport 443 counter ip dscp set cs1 comment \"bb:cs1\""));

        let v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1),
            443,
            0,
            0,
        ));
        let s6 = build_nft_ef_cs1_script("eth0.2", v6, 40000, Some((v6, 40001))).unwrap();
        assert!(s6.contains("oifname \"eth0.2\" ip6 daddr 2400:3200::1 tcp sport 40000 tcp dport 443 counter ip6 dscp set ef comment \"bb:ef\""));
        assert!(s6.contains("oifname \"eth0.2\" ip6 daddr 2400:3200::1 tcp sport 40001 tcp dport 443 counter ip6 dscp set cs1 comment \"bb:cs1\""));

        assert!(build_nft_ef_cs1_script("bad iface", v4, 54321, None).is_err());
        assert!(build_nft_ef_cs1_script("pppoe-wan", v4, 0, None).is_err());
        assert!(build_nft_ef_cs1_script("pppoe-wan", v4, 54321, Some((v4, 0))).is_err());

        let nft_list = "\
table inet zora_bufferbloat {
    chain post {
        type filter hook postrouting priority mangle - 5; policy accept;
        oifname \"pppoe-wan\" ip daddr 114.114.114.114 tcp sport 54321 tcp dport 443 counter packets 37 bytes 2960 ip dscp set ef comment \"bb:ef\"
        oifname \"pppoe-wan\" ip daddr 114.114.114.114 tcp sport 54322 tcp dport 443 counter packets 29 bytes 2320 ip dscp set cs1 comment \"bb:cs1\"
    }
}
";
        assert_eq!(parse_nft_dscp_counters(nft_list), (37, 29));
        assert_eq!(parse_nft_dscp_counters("table inet zora_bufferbloat {}"), (0, 0));
    }

    #[test]
    fn parses_qosmate_uprate_uci_in_kbps_to_mbps() {
        let uci = "\
config global 'global'
\toption ENABLED '1'
\toption WAN 'pppoe-wan'
\toption DOWNRATE '930000'
\toption UPRATE '93000'
\toption ROOT_QDISC 'hfsc'
";
        assert_eq!(parse_qosmate_uprate_mbps(uci), Some(93.0));
        assert_eq!(
            parse_qosmate_uprate_mbps("option UPRATE \"50550\" # comment\n"),
            Some(50.6)
        );
        assert_eq!(parse_qosmate_uprate_mbps("option UPRATE 120000\n"), Some(120.0));
        assert_eq!(parse_qosmate_uprate_mbps("# option UPRATE '93000'\n"), None);
        assert_eq!(parse_qosmate_uprate_mbps("option UPRATE '0'\n"), None);
        assert_eq!(parse_qosmate_uprate_mbps("option UPRATE '-100'\n"), None);
        assert_eq!(parse_qosmate_uprate_mbps("config global 'global'\n"), None);
    }
}
