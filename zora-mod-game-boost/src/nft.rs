//! Surgical nftables `table inet zora_game_boost` controller.
//!
//! Runs at `postrouting priority mangle - 5` (-155), after `zora_tag` (-160
//! untrusted DSCP wash) and before `qosmate` (-150 `ef -> 1:11` HFSC mapping).
//! Only active game flows `(src_ip, dst_ip, udp dport)` in `@active_flows`
//! receive `ip dscp set ef`, with a 90s kernel timeout as a safety net.

use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use zora_module::ModuleError;

pub const NFT_TABLE: &str = "zora_game_boost";
pub const NFT_SET: &str = "active_flows";
pub const NFT_CHAIN: &str = "post";
pub const NFT_COMMENT: &str = "zora-game-boost:ef";
pub const DEFAULT_WAN_IFACE: &str = "pppoe-wan";
pub const FLOW_TIMEOUT_SECS: u64 = 90;
pub const FLOW_REFRESH_MS: u64 = 30_000;
pub const COUNTER_POLL_MS: u64 = 4_000;
pub const COUNTER_RPC_MIN_MS: u64 = 1_000;
pub const QOS_PROBE_MS: u64 = 30_000;

/// Read-only downstream QoS consumer status probed from `tc qdisc` + `nft inet dscptag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QosConsumerStatus {
    pub kind: String,
    pub active: bool,
    pub detail: String,
}

impl QosConsumerStatus {
    pub fn none() -> Self {
        Self {
            kind: "none".to_string(),
            active: false,
            detail: "No DSCP-aware QoS shaper detected".to_string(),
        }
    }
}

/// Classify downstream QoS consumer from `tc qdisc show dev <wan>` and optional
/// `nft list table inet dscptag` outputs.
pub fn classify_qos_consumer(
    tc_qdisc_output: &str,
    nft_dscptag_output: Option<&str>,
) -> QosConsumerStatus {
    let tc_lower = tc_qdisc_output.to_ascii_lowercase();
    let has_dscptag = nft_dscptag_output
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("priomap") || lower.contains("dscptag")
        })
        .unwrap_or(false);

    let has_hfsc = tc_lower.contains("hfsc");
    let has_cake = tc_lower.contains("cake");
    let has_fq_codel = tc_lower.contains("fq_codel");
    let has_diffserv = tc_lower.contains("diffserv4")
        || tc_lower.contains("diffserv3")
        || tc_lower.contains("diffserv8");
    let has_besteffort = tc_lower.contains("besteffort");

    // QoSmate runs HFSC root + CAKE/fq_codel leaf qdiscs (whose CAKE leaves use
    // `besteffort` because `table inet dscptag` maps DSCP -> HFSC classid first),
    // so check QoSmate before standalone CAKE modes.
    if has_dscptag && has_hfsc && (has_cake || has_fq_codel) {
        QosConsumerStatus {
            kind: "qosmate".to_string(),
            active: true,
            detail: "QoSmate (HFSC+CAKE · EF → 1:11)".to_string(),
        }
    } else if has_cake && has_diffserv {
        QosConsumerStatus {
            kind: "sqm_cake_diffserv".to_string(),
            active: true,
            detail: "SQM CAKE (diffserv · EF → Voice)".to_string(),
        }
    } else if has_cake && has_besteffort {
        QosConsumerStatus {
            kind: "cake_besteffort".to_string(),
            active: false,
            detail: "CAKE besteffort (ignores DSCP EF)".to_string(),
        }
    } else {
        QosConsumerStatus::none()
    }
}

/// Probe downstream QoS consumer in read-only mode (or from `<fixture_dir>` files).
pub fn probe_qos_consumer(wan_iface: &str, fixture_dir: Option<&Path>) -> QosConsumerStatus {
    if let Some(dir) = fixture_dir {
        let tc_text = fs::read_to_string(dir.join("tc_qdisc.txt")).unwrap_or_default();
        let nft_text = fs::read_to_string(dir.join("nft_dscptag.txt"))
            .ok()
            .filter(|s| !s.trim().is_empty());
        return classify_qos_consumer(&tc_text, nft_text.as_deref());
    }

    let tc_text = match validate_wan_iface(wan_iface) {
        Ok(valid_iface) => Command::new("tc")
            .args(["qdisc", "show", "dev", &valid_iface])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };

    let nft_text = Command::new("nft")
        .args(["list", "table", "inet", "dscptag"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

    classify_qos_consumer(&tc_text, nft_text.as_deref())
}

/// Current nftables enforcement state reported by `status` / `live`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftStatus {
    Active,
    DryRun,
    Disabled,
    Unavailable,
}

impl NftStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::DryRun => "dry_run",
            Self::Disabled => "disabled",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Strictly validate a Linux network interface name (`[A-Za-z0-9_.-]{1,15}`).
pub fn validate_wan_iface(raw: &str) -> Result<String, ModuleError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 15 {
        return Err(ModuleError::einval(format!(
            "invalid wan_iface '{raw}': length must be 1..=15"
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ModuleError::einval(format!(
            "invalid wan_iface '{raw}': allowed characters are [A-Za-z0-9_.-]"
        )));
    }
    Ok(s.to_string())
}

/// Validate configured `wan_iface` value (`"auto"` / empty or strict iface name).
pub fn validate_config_wan_iface(raw: &str) -> Result<String, ModuleError> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("auto") {
        return Ok("auto".to_string());
    }
    validate_wan_iface(s)
}

/// Parse default IPv4 route interface from Linux `/proc/net/route` content.
pub fn parse_default_route_iface(route_text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in route_text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = cols[7];
        // RTF_UP (0x1) + default route 0.0.0.0/0
        if (flags & 0x1) == 0 || dest != "00000000" || mask != "00000000" {
            continue;
        }
        let Ok(valid) = validate_wan_iface(iface) else {
            continue;
        };
        match &best {
            Some((best_metric, _)) if metric >= *best_metric => {}
            _ => best = Some((metric, valid)),
        }
    }
    best.map(|(_, iface)| iface)
}

/// Resolve the effective WAN egress interface from config + `/proc/net/route`.
pub fn detect_wan_iface(configured: &str, fixture_dir: Option<&Path>) -> String {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
        if let Ok(valid) = validate_wan_iface(trimmed) {
            return valid;
        }
    }
    let route_path = match fixture_dir {
        Some(dir) => dir.join("route"),
        None => PathBuf::from("/proc/net/route"),
    };
    if let Ok(text) = fs::read_to_string(&route_path) {
        if let Some(iface) = parse_default_route_iface(&text) {
            return iface;
        }
    }
    DEFAULT_WAN_IFACE.to_string()
}

/// Render an atomic, idempotent `nft -f -` script for `table inet zora_game_boost`.
pub fn render_table_script(wan_iface: &str) -> Result<String, ModuleError> {
    let iface = validate_wan_iface(wan_iface)?;
    Ok(format!(
        "table inet {NFT_TABLE}\n\
         delete table inet {NFT_TABLE}\n\
         table inet {NFT_TABLE} {{\n\
         \tset {NFT_SET} {{\n\
         \t\ttype ipv4_addr . ipv4_addr . inet_service\n\
         \t\tflags timeout\n\
         \t\ttimeout {FLOW_TIMEOUT_SECS}s\n\
         \t}}\n\
         \tchain {NFT_CHAIN} {{\n\
         \t\ttype filter hook postrouting priority mangle - 5; policy accept;\n\
         \t\toifname != \"{iface}\" return\n\
         \t\tmeta l4proto udp ip saddr . ip daddr . udp dport @{NFT_SET} ip dscp set ef counter comment \"{NFT_COMMENT}\"\n\
         \t}}\n\
         }}\n"
    ))
}

/// Format nft set element expression `{ <src> . <dst> . <dport> timeout 90s, ... }`.
pub fn render_elements_expr(flows: &[(Ipv4Addr, Ipv4Addr, u16)], with_timeout: bool) -> String {
    let parts: Vec<String> = flows
        .iter()
        .map(|(src, dst, dport)| {
            if with_timeout {
                format!("{src} . {dst} . {dport} timeout {FLOW_TIMEOUT_SECS}s")
            } else {
                format!("{src} . {dst} . {dport}")
            }
        })
        .collect();
    format!("{{ {} }}", parts.join(", "))
}

/// Parse `packets <N> bytes <M>` from `nft list chain inet zora_game_boost post`.
pub fn parse_chain_counters(output: &str) -> Option<(u64, u64)> {
    let extract = |line: &str| -> Option<(u64, u64)> {
        let mut iter = line.split_whitespace();
        let mut packets = None;
        let mut bytes = None;
        while let Some(tok) = iter.next() {
            if tok == "packets" {
                packets = iter.next().and_then(|v| v.parse::<u64>().ok());
            } else if tok == "bytes" {
                bytes = iter.next().and_then(|v| v.parse::<u64>().ok());
            }
        }
        match (packets, bytes) {
            (Some(p), Some(b)) => Some((p, b)),
            _ => None,
        }
    };

    // Prefer the exact rule line carrying our comment.
    for line in output.lines() {
        if line.contains(NFT_COMMENT) {
            if let Some(pair) = extract(line) {
                return Some(pair);
            }
        }
    }
    // Fallback: any counter line inside the chain.
    for line in output.lines() {
        if let Some(pair) = extract(line) {
            return Some(pair);
        }
    }
    None
}

fn run_nft_stdin(args: &[&str], script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("write nft stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait nft: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("nft exited with {}", output.status)
        } else {
            stderr
        })
    }
}

/// Manages the lifecycle of `table inet zora_game_boost`.
#[derive(Debug)]
pub struct NftController {
    dry_run: bool,
    fixture_dir: Option<PathBuf>,
    status: NftStatus,
    applied_wan_iface: Option<String>,
    ef_packets: u64,
    ef_bytes: u64,
    last_counter_read_ms: Option<u64>,
    qos_consumer: QosConsumerStatus,
    last_qos_probe_ms: Option<u64>,
    last_qos_probe_iface: Option<String>,
}

impl NftController {
    pub fn new(fixture_dir: Option<PathBuf>) -> Self {
        let dry_run = fixture_dir.is_some();
        Self {
            dry_run,
            fixture_dir,
            status: if dry_run {
                NftStatus::DryRun
            } else {
                NftStatus::Disabled
            },
            applied_wan_iface: None,
            ef_packets: 0,
            ef_bytes: 0,
            last_counter_read_ms: None,
            qos_consumer: QosConsumerStatus::none(),
            last_qos_probe_ms: None,
            last_qos_probe_iface: None,
        }
    }

    pub fn status(&self) -> NftStatus {
        self.status
    }

    pub fn ef_packets(&self) -> u64 {
        self.ef_packets
    }

    pub fn ef_bytes(&self) -> u64 {
        self.ef_bytes
    }

    pub fn qos_consumer(&self) -> &QosConsumerStatus {
        &self.qos_consumer
    }

    /// Read-only probe of downstream QoS consumer (`tc qdisc` + `nft inet dscptag`),
    /// cached per WAN interface for `min_interval_ms` (~30s) to avoid fork churn.
    pub fn refresh_qos_consumer(
        &mut self,
        wan_iface: &str,
        now_mono_ms: u64,
        min_interval_ms: u64,
    ) -> QosConsumerStatus {
        if self.last_qos_probe_iface.as_deref() == Some(wan_iface) {
            if let Some(last) = self.last_qos_probe_ms {
                if now_mono_ms.saturating_sub(last) < min_interval_ms {
                    return self.qos_consumer.clone();
                }
            }
        }
        self.last_qos_probe_ms = Some(now_mono_ms);
        self.last_qos_probe_iface = Some(wan_iface.to_string());
        self.qos_consumer = probe_qos_consumer(wan_iface, self.fixture_dir.as_deref());
        self.qos_consumer.clone()
    }

    pub fn is_tagging_enabled(&self) -> bool {
        matches!(self.status, NftStatus::Active | NftStatus::DryRun)
    }

    /// Reconcile kernel table state against current config.
    pub fn reconcile(&mut self, enabled: bool, auto_tag_ef: bool, wan_iface: &str) -> NftStatus {
        if !enabled || !auto_tag_ef {
            self.teardown();
            return self.status;
        }
        if self.dry_run {
            self.applied_wan_iface = Some(wan_iface.to_string());
            self.status = NftStatus::DryRun;
            return self.status;
        }
        if self.status == NftStatus::Active && self.applied_wan_iface.as_deref() == Some(wan_iface)
        {
            return self.status;
        }
        let script = match render_table_script(wan_iface) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("zora.game.boost: invalid nft script: {e}");
                self.status = NftStatus::Unavailable;
                return self.status;
            }
        };
        // Dry-run check first (`nft -c -f -`), then apply atomically (`nft -f -`).
        if let Err(e) = run_nft_stdin(&["-c", "-f", "-"], &script) {
            eprintln!("zora.game.boost: nft dry-run failed ({e}); tagging unavailable");
            self.status = NftStatus::Unavailable;
            self.applied_wan_iface = None;
            return self.status;
        }
        if let Err(e) = run_nft_stdin(&["-f", "-"], &script) {
            eprintln!("zora.game.boost: nft apply failed ({e}); tagging unavailable");
            self.status = NftStatus::Unavailable;
            self.applied_wan_iface = None;
            return self.status;
        }
        self.applied_wan_iface = Some(wan_iface.to_string());
        self.status = NftStatus::Active;
        self.status
    }

    /// Upsert one or more active game flows into `@active_flows` with 90s timeout.
    pub fn upsert_flows(&mut self, flows: &[(Ipv4Addr, Ipv4Addr, u16)]) -> bool {
        if flows.is_empty() {
            return self.is_tagging_enabled();
        }
        if self.status == NftStatus::DryRun {
            return true;
        }
        if self.status != NftStatus::Active {
            return false;
        }
        let expr = render_elements_expr(flows, true);
        let output = Command::new("nft")
            .args(["add", "element", "inet", NFT_TABLE, NFT_SET, &expr])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match output {
            Ok(out) if out.status.success() => true,
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("No such file or directory") {
                    // Table was externally flushed/removed; force rebuild on next reconcile.
                    self.applied_wan_iface = None;
                    self.status = NftStatus::Unavailable;
                }
                eprintln!("zora.game.boost: nft add element failed: {}", stderr.trim());
                false
            }
            Err(e) => {
                eprintln!("zora.game.boost: spawn nft add element failed: {e}");
                self.status = NftStatus::Unavailable;
                false
            }
        }
    }

    /// Best-effort deletion of flows from `@active_flows` (e.g. on user exclusion).
    pub fn delete_flows(&mut self, flows: &[(Ipv4Addr, Ipv4Addr, u16)]) {
        if flows.is_empty() || self.dry_run || self.status != NftStatus::Active {
            return;
        }
        let expr = render_elements_expr(flows, false);
        let _ = Command::new("nft")
            .args(["delete", "element", "inet", NFT_TABLE, NFT_SET, &expr])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// Read EF DSCP packet/byte counters from kernel (throttled to avoid subprocess churn).
    pub fn refresh_counters(&mut self, now_mono_ms: u64, min_interval_ms: u64) -> (u64, u64) {
        if let Some(last) = self.last_counter_read_ms {
            if now_mono_ms.saturating_sub(last) < min_interval_ms {
                return (self.ef_packets, self.ef_bytes);
            }
        }
        self.last_counter_read_ms = Some(now_mono_ms);

        if self.dry_run {
            if let Some(dir) = &self.fixture_dir {
                let path = dir.join("nft_chain.txt");
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Some((pkts, bytes)) = parse_chain_counters(&text) {
                        self.ef_packets = pkts;
                        self.ef_bytes = bytes;
                    }
                }
            }
            return (self.ef_packets, self.ef_bytes);
        }

        if self.status != NftStatus::Active {
            return (self.ef_packets, self.ef_bytes);
        }

        let output = Command::new("nft")
            .args(["list", "chain", "inet", NFT_TABLE, NFT_CHAIN])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        if let Ok(out) = output {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Some((pkts, bytes)) = parse_chain_counters(&stdout) {
                    self.ef_packets = pkts;
                    self.ef_bytes = bytes;
                }
            }
        }
        (self.ef_packets, self.ef_bytes)
    }

    /// Delete `table inet zora_game_boost` cleanly when disabled or stopping.
    pub fn teardown(&mut self) {
        self.applied_wan_iface = None;
        if !self.dry_run {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", NFT_TABLE])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        self.status = NftStatus::Disabled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_wan_iface_strictly() {
        assert_eq!(validate_wan_iface("pppoe-wan").unwrap(), "pppoe-wan");
        assert_eq!(validate_wan_iface("eth0.100").unwrap(), "eth0.100");
        assert_eq!(validate_wan_iface("wg_home-0").unwrap(), "wg_home-0");
        assert_eq!(validate_config_wan_iface("auto").unwrap(), "auto");
        assert_eq!(validate_config_wan_iface("").unwrap(), "auto");

        for bad in [
            "",
            "this-interface-name-is-too-long",
            "eth0; rm -rf /",
            "eth0\" return",
            "br/lan",
            "eth 0",
        ] {
            assert!(
                validate_wan_iface(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn parses_proc_net_route_default_iface() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
wan-backup\t00000000\t0102A8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0
pppoe-wan\t00000000\t00000000\t0003\t0\t0\t5\t00000000\t0\t0\t0
";
        assert_eq!(
            parse_default_route_iface(route).as_deref(),
            Some("pppoe-wan")
        );
        assert_eq!(parse_default_route_iface("Iface\tDestination\n"), None);
    }

    #[test]
    fn renders_exact_nft_table_script() {
        let script = render_table_script("pppoe-wan").unwrap();
        assert!(script.contains("table inet zora_game_boost {"));
        assert!(script.contains("type ipv4_addr . ipv4_addr . inet_service"));
        assert!(script.contains("flags timeout"));
        assert!(script.contains("timeout 90s"));
        assert!(script.contains("type filter hook postrouting priority mangle - 5; policy accept;"));
        assert!(script.contains("oifname != \"pppoe-wan\" return"));
        assert!(script.contains(
            "meta l4proto udp ip saddr . ip daddr . udp dport @active_flows ip dscp set ef counter comment \"zora-game-boost:ef\""
        ));
    }

    #[test]
    fn renders_elements_expression() {
        let flows = vec![
            (Ipv4Addr::new(192, 168, 1, 105), Ipv4Addr::new(60, 29, 247, 15), 50508),
            (Ipv4Addr::new(192, 168, 1, 105), Ipv4Addr::new(60, 29, 247, 143), 50508),
        ];
        let with_t = render_elements_expr(&flows, true);
        assert_eq!(
            with_t,
            "{ 192.168.1.105 . 60.29.247.15 . 50508 timeout 90s, 192.168.1.105 . 60.29.247.143 . 50508 timeout 90s }"
        );
        let without_t = render_elements_expr(&flows, false);
        assert_eq!(
            without_t,
            "{ 192.168.1.105 . 60.29.247.15 . 50508, 192.168.1.105 . 60.29.247.143 . 50508 }"
        );
    }

    #[test]
    fn parses_nft_list_chain_counters() {
        let sample = "\
table inet zora_game_boost {
\tchain post {
\t\ttype filter hook postrouting priority mangle - 5; policy accept;
\t\toifname != \"pppoe-wan\" return
\t\tmeta l4proto udp ip saddr . ip daddr . udp dport @active_flows ip dscp set ef counter packets 14820 bytes 1842910 comment \"zora-game-boost:ef\"
\t}
}
";
        assert_eq!(parse_chain_counters(sample), Some((14820, 1842910)));
        assert_eq!(parse_chain_counters("table inet empty {}"), None);
    }

    #[test]
    fn classifies_qosmate_hfsc_cake_with_dscptag() {
        let tc = "\
qdisc hfsc 1: root refcnt 2 default 13
qdisc cake 8011: parent 1:12 bandwidth unlimited besteffort triple-isolate nat nowash
qdisc fq_codel 10: parent 1:11 limit 10240p flows 1024 quantum 3000 target 4ms interval 100ms
qdisc cake 8012: parent 1:13 bandwidth unlimited besteffort triple-isolate nat nowash
";
        let nft = "\
table inet dscptag {
\tmap priomap {
\t\ttype dscp : classid
\t\telements = { cs0 : 1:13, ef : 1:11 }
\t}
}
";
        let st = classify_qos_consumer(tc, Some(nft));
        assert_eq!(st.kind, "qosmate");
        assert!(st.active);
        assert_eq!(st.detail, "QoSmate (HFSC+CAKE · EF → 1:11)");

        // HFSC + fq_codel only + dscptag also qualifies as qosmate.
        let tc_fq = "qdisc hfsc 1: root refcnt 2 default 13\nqdisc fq_codel 10: parent 1:11\n";
        let st_fq = classify_qos_consumer(tc_fq, Some("table inet dscptag {}"));
        assert_eq!(st_fq.kind, "qosmate");
        assert!(st_fq.active);
    }

    #[test]
    fn classifies_sqm_cake_diffserv_variants() {
        for mode in ["diffserv3", "diffserv4", "diffserv8"] {
            let tc = format!(
                "qdisc cake 8001: root refcnt 2 bandwidth 50Mbit {mode} dual-srchost nat nowash\n"
            );
            let st = classify_qos_consumer(&tc, None);
            assert_eq!(st.kind, "sqm_cake_diffserv", "mode={mode}");
            assert!(st.active, "mode={mode}");
            assert_eq!(st.detail, "SQM CAKE (diffserv · EF → Voice)");
        }
    }

    #[test]
    fn classifies_cake_besteffort_without_qosmate_as_inactive() {
        let tc = "qdisc cake 8001: root refcnt 2 bandwidth 50Mbit besteffort triple-isolate nat\n";
        let st = classify_qos_consumer(tc, None);
        assert_eq!(st.kind, "cake_besteffort");
        assert!(!st.active);
        assert_eq!(st.detail, "CAKE besteffort (ignores DSCP EF)");
    }

    #[test]
    fn classifies_none_when_no_dscp_aware_shaper() {
        let st_empty = classify_qos_consumer("", None);
        assert_eq!(st_empty.kind, "none");
        assert!(!st_empty.active);
        assert_eq!(st_empty.detail, "No DSCP-aware QoS shaper detected");

        let st_plain = classify_qos_consumer("qdisc fq_codel 0: root refcnt 2\n", None);
        assert_eq!(st_plain.kind, "none");
        assert!(!st_plain.active);

        // dscptag without HFSC root qdisc must not false-positive as qosmate.
        let st_partial = classify_qos_consumer(
            "qdisc fq_codel 0: root refcnt 2\n",
            Some("table inet dscptag { map priomap {} }"),
        );
        assert_eq!(st_partial.kind, "none");
        assert!(!st_partial.active);
    }

    #[test]
    fn probes_fixture_dir_and_caches_for_30s() {
        let dir = std::env::temp_dir().join(format!(
            "zora-game-boost-qos-probe-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Missing fixture files -> none
        let mut ctrl = NftController::new(Some(dir.clone()));
        let q0 = ctrl.refresh_qos_consumer("pppoe-wan", 1_000, QOS_PROBE_MS);
        assert_eq!(q0.kind, "none");
        assert!(!q0.active);

        // Write SQM CAKE fixture; within 30s cache window same iface returns cached `none`.
        fs::write(
            dir.join("tc_qdisc.txt"),
            "qdisc cake 8001: root bandwidth 100Mbit diffserv4 nat\n",
        )
        .unwrap();
        let q_cached = ctrl.refresh_qos_consumer("pppoe-wan", 15_000, QOS_PROBE_MS);
        assert_eq!(q_cached.kind, "none");

        // After 30s window elapses, re-probe picks up SQM CAKE diffserv4.
        let q_fresh = ctrl.refresh_qos_consumer("pppoe-wan", 31_000, QOS_PROBE_MS);
        assert_eq!(q_fresh.kind, "sqm_cake_diffserv");
        assert!(q_fresh.active);

        // Switching WAN interface bypasses cache immediately and picks up QoSmate fixture.
        fs::write(
            dir.join("tc_qdisc.txt"),
            "qdisc hfsc 1: root default 13\nqdisc cake 8011: parent 1:12 besteffort\n",
        )
        .unwrap();
        fs::write(
            dir.join("nft_dscptag.txt"),
            "table inet dscptag { map priomap { elements = { ef : 1:11 } } }\n",
        )
        .unwrap();
        let q_switched = ctrl.refresh_qos_consumer("eth0.2", 32_000, QOS_PROBE_MS);
        assert_eq!(q_switched.kind, "qosmate");
        assert!(q_switched.active);
        assert_eq!(ctrl.qos_consumer().kind, "qosmate");

        let _ = fs::remove_dir_all(&dir);
    }
}
