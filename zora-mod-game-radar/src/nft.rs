//! Surgical nftables `table inet zora_game_radar` controller.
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

use zora_module::ModuleError;

pub const NFT_TABLE: &str = "zora_game_radar";
pub const NFT_SET: &str = "active_flows";
pub const NFT_CHAIN: &str = "post";
pub const NFT_COMMENT: &str = "zora-game-radar:ef";
pub const DEFAULT_WAN_IFACE: &str = "pppoe-wan";
pub const FLOW_TIMEOUT_SECS: u64 = 90;
pub const FLOW_REFRESH_MS: u64 = 30_000;
pub const COUNTER_POLL_MS: u64 = 4_000;
pub const COUNTER_RPC_MIN_MS: u64 = 1_000;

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

/// Render an atomic, idempotent `nft -f -` script for `table inet zora_game_radar`.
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

/// Parse `packets <N> bytes <M>` from `nft list chain inet zora_game_radar post`.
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

/// Manages the lifecycle of `table inet zora_game_radar`.
#[derive(Debug)]
pub struct NftController {
    dry_run: bool,
    fixture_dir: Option<PathBuf>,
    status: NftStatus,
    applied_wan_iface: Option<String>,
    ef_packets: u64,
    ef_bytes: u64,
    last_counter_read_ms: Option<u64>,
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
                eprintln!("zora.game.radar: invalid nft script: {e}");
                self.status = NftStatus::Unavailable;
                return self.status;
            }
        };
        // Dry-run check first (`nft -c -f -`), then apply atomically (`nft -f -`).
        if let Err(e) = run_nft_stdin(&["-c", "-f", "-"], &script) {
            eprintln!("zora.game.radar: nft dry-run failed ({e}); tagging unavailable");
            self.status = NftStatus::Unavailable;
            self.applied_wan_iface = None;
            return self.status;
        }
        if let Err(e) = run_nft_stdin(&["-f", "-"], &script) {
            eprintln!("zora.game.radar: nft apply failed ({e}); tagging unavailable");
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
                eprintln!("zora.game.radar: nft add element failed: {}", stderr.trim());
                false
            }
            Err(e) => {
                eprintln!("zora.game.radar: spawn nft add element failed: {e}");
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

    /// Delete `table inet zora_game_radar` cleanly when disabled or stopping.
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
        assert!(script.contains("table inet zora_game_radar {"));
        assert!(script.contains("type ipv4_addr . ipv4_addr . inet_service"));
        assert!(script.contains("flags timeout"));
        assert!(script.contains("timeout 90s"));
        assert!(script.contains("type filter hook postrouting priority mangle - 5; policy accept;"));
        assert!(script.contains("oifname != \"pppoe-wan\" return"));
        assert!(script.contains(
            "meta l4proto udp ip saddr . ip daddr . udp dport @active_flows ip dscp set ef counter comment \"zora-game-radar:ef\""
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
table inet zora_game_radar {
\tchain post {
\t\ttype filter hook postrouting priority mangle - 5; policy accept;
\t\toifname != \"pppoe-wan\" return
\t\tmeta l4proto udp ip saddr . ip daddr . udp dport @active_flows ip dscp set ef counter packets 14820 bytes 1842910 comment \"zora-game-radar:ef\"
\t}
}
";
        assert_eq!(parse_chain_counters(sample), Some((14820, 1842910)));
        assert_eq!(parse_chain_counters("table inet empty {}"), None);
    }
}
