//! Zero-dependency Ookla Speedtest nearby server discovery & live HTTP `/hello` RTT probing.
//!
//! Fetches candidate servers from `https://www.speedtest.net/api/js/servers`, validates hosts
//! against SSRF (rejecting loopback, RFC 1918 private, link-local, CGNAT, and non-public hosts),
//! derives verified OoklaServer v2 endpoints (`/hello`, `/download?size=50000000`, `/upload`),
//! and probes up to 10 candidates concurrently using `ProbeClient`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::http::{fetch_text_get, ParsedUrl, ProbeClient};

const SPEEDTEST_API_BASE: &str = "https://www.speedtest.net/api/js/servers?engine=js&limit=12";
const API_TIMEOUT_MS: u64 = 5000;
const API_MAX_BYTES: usize = 256 * 1024;
const PROBE_TIMEOUT_MS: u64 = 2000;
const MAX_PROBE_CANDIDATES: usize = 10;
const MAX_QUERY_CHARS: usize = 48;
const DEFAULT_LIMIT: usize = 8;
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpeedtestNode {
    pub id: String,
    pub name: String,
    pub sponsor: String,
    pub location: String,
    pub country: String,
    pub host: String,
    pub distance_km: u32,
    pub rtt_ms: Option<f64>,
    pub probe_url: String,
    pub download_url: String,
    pub upload_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OoklaUrls {
    pub host: String,
    pub probe_url: String,
    pub download_url: String,
    pub upload_url: String,
}

fn sanitize_query(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_QUERY_CHARS)
        .collect()
}

fn sanitize_label(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn sanitize_node_id(raw: &str, fallback_host: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if !clean.is_empty() {
        return clean;
    }
    let from_host: String = fallback_host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(28)
        .collect();
    let trimmed = from_host.trim_matches('_');
    if trimmed.is_empty() {
        "node".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Percent-encode a query parameter value per RFC 3986 after stripping control chars
/// and clamping to `MAX_QUERY_CHARS` (48) Unicode scalar values.
pub fn encode_query_component(raw: &str) -> String {
    let clean = sanitize_query(raw);
    let mut out = String::with_capacity(clean.len() * 2);
    for b in clean.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_zero_net = o[0] == 0;
    let is_reserved = o[0] >= 240;
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_cgnat
        || is_benchmark
        || is_zero_net
        || is_reserved)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let s = ip.segments();
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    let is_link_local = (s[0] & 0xffc0) == 0xfe80;
    let is_site_local = (s[0] & 0xffc0) == 0xfec0;
    let is_doc = s[0] == 0x2001 && s[1] == 0x0db8;
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ula
        || is_link_local
        || is_site_local
        || is_doc)
}

fn validate_public_host(raw_host: &str) -> Result<String, String> {
    let h = raw_host.trim().to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 {
        return Err("server host is empty or too long".to_string());
    }
    if h.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("server host contains whitespace or control chars".to_string());
    }
    if h == "localhost"
        || h == "ip6-localhost"
        || h == "ip6-loopback"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".lan")
        || h.ends_with(".home.arpa")
    {
        return Err(format!("rejected non-public host '{h}'"));
    }

    if let Ok(ip) = h.parse::<IpAddr>() {
        let ok = match ip {
            IpAddr::V4(v4) => is_public_ipv4(v4),
            IpAddr::V6(v6) => is_public_ipv6(v6),
        };
        if !ok {
            return Err(format!("rejected non-public IP '{ip}'"));
        }
        return Ok(h);
    }

    // Require a valid public FQDN with at least two DNS labels.
    if !h.contains('.') || h.starts_with('.') || h.ends_with('.') {
        return Err(format!("rejected non-FQDN host '{h}'"));
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("rejected single-label host '{h}'"));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("invalid DNS label in host '{h}'"));
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("invalid numeric TLD in host '{h}'"));
    }
    Ok(h)
}

/// Derive verified OoklaServer v2 HTTP endpoints (`/hello`, `/download?size=50000000`, `/upload`)
/// from either an Ookla `host` (`"speedtest1.online.sh.cn:8080"`) or legacy upload `url`
/// (`"http://speedtest1.online.sh.cn:8080/speedtest/upload.php"`).
///
/// Rejects malformed authorities, control characters, and loopback/private/link-local hosts.
pub fn ookla_urls_from_server(url: &str, host: &str) -> Result<OoklaUrls, String> {
    let host_trim = host.trim();
    let url_trim = url.trim();

    let mut parsed = if !host_trim.is_empty() {
        if host_trim.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || host_trim.contains('/')
            || host_trim.contains('@')
            || host_trim.contains('?')
            || host_trim.contains('#')
            || host_trim.contains('\\')
        {
            return Err("server host contains forbidden characters".to_string());
        }
        let mut p = ParsedUrl::parse(&format!("http://{host_trim}/"))?;
        // If `host` omitted a port but legacy `url` provides one for the same host, preserve it.
        let host_has_port = if host_trim.starts_with('[') {
            host_trim.contains("]:")
        } else {
            host_trim.contains(':')
        };
        if !host_has_port && !url_trim.is_empty() {
            if let Ok(u) = ParsedUrl::parse(url_trim) {
                if u.host.eq_ignore_ascii_case(&p.host) && u.port != 80 && u.port != 443 {
                    p.port = u.port;
                }
            }
        }
        p
    } else if !url_trim.is_empty() {
        ParsedUrl::parse(url_trim)?
    } else {
        return Err("missing both server host and url".to_string());
    };

    parsed.host = validate_public_host(&parsed.host)?;
    parsed.https = false;
    let host_port = parsed.host_header();

    let probe_url = format!("http://{host_port}/hello");
    let download_url = format!("http://{host_port}/download?size=50000000");
    let upload_url = format!("http://{host_port}/upload");

    // Confirm all derived URLs pass the strict HTTP client parser.
    ParsedUrl::parse(&probe_url)?;
    ParsedUrl::parse(&download_url)?;
    ParsedUrl::parse(&upload_url)?;

    Ok(OoklaUrls {
        host: host_port,
        probe_url,
        download_url,
        upload_url,
    })
}

fn parse_distance_km(v: Option<&Value>) -> u32 {
    let Some(val) = v else {
        return 0;
    };
    if let Some(n) = val.as_u64() {
        return n.min(u32::MAX as u64) as u32;
    }
    if let Some(f) = val.as_f64().filter(|f| f.is_finite() && *f >= 0.0) {
        return (f.round() as u64).min(u32::MAX as u64) as u32;
    }
    if let Some(f) = val
        .as_str()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|f| f.is_finite() && *f >= 0.0)
    {
        return (f.round() as u64).min(u32::MAX as u64) as u32;
    }
    0
}

fn parse_id_str(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(n) = val.as_u64() {
        return n.to_string();
    }
    if let Some(n) = val.as_i64().filter(|n| *n >= 0) {
        return n.to_string();
    }
    String::new()
}

/// Parse an Ookla `/api/js/servers` JSON array into deduplicated, SSRF-validated candidates.
pub fn parse_ookla_servers_json(raw: &str) -> Result<Vec<SpeedtestNode>, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("parse speedtest servers JSON: {e}"))?;
    let Some(arr) = val.as_array() else {
        return Err("speedtest servers response is not a JSON array".to_string());
    };

    let mut out = Vec::new();
    let mut seen_hosts = HashSet::new();

    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let url = obj.get("url").and_then(Value::as_str).unwrap_or("");
        let host = obj.get("host").and_then(Value::as_str).unwrap_or("");
        let Ok(urls) = ookla_urls_from_server(url, host) else {
            continue;
        };
        let host_key = urls.host.to_ascii_lowercase();
        if !seen_hosts.insert(host_key) {
            continue;
        }

        let raw_id = parse_id_str(obj.get("id"));
        let id = sanitize_node_id(&raw_id, &urls.host);
        let location = sanitize_label(
            obj.get("name").and_then(Value::as_str).unwrap_or(""),
            48,
        );
        let raw_sponsor = sanitize_label(
            obj.get("sponsor").and_then(Value::as_str).unwrap_or(""),
            64,
        );
        let sponsor = if raw_sponsor.is_empty() {
            urls.host.clone()
        } else {
            raw_sponsor
        };
        let country = sanitize_label(
            obj.get("country").and_then(Value::as_str).unwrap_or(""),
            48,
        );
        let name = if !location.is_empty() && !sponsor.eq_ignore_ascii_case(&location) {
            format!("{sponsor} ({location})")
        } else {
            sponsor.clone()
        };
        let distance_km = parse_distance_km(obj.get("distance"));

        out.push(SpeedtestNode {
            id,
            name,
            sponsor,
            location,
            country,
            host: urls.host,
            distance_km,
            rtt_ms: None,
            probe_url: urls.probe_url,
            download_url: urls.download_url,
            upload_url: urls.upload_url,
        });
    }

    Ok(out)
}

fn should_include_cn_fallback(query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return true;
    }
    let ql = q.to_ascii_lowercase();
    q.contains("上海")
        || q.contains("电信")
        || q.contains("中国")
        || ql.contains("cn")
        || ql.contains("china")
        || ql.contains("shanghai")
        || ql.contains("telecom")
}

fn cn_shanghai_telecom_fallback() -> SpeedtestNode {
    let urls = ookla_urls_from_server("", "speedtest1.online.sh.cn:8080")
        .expect("built-in Shanghai Telecom fallback host must be valid");
    SpeedtestNode {
        id: "3633".to_string(),
        name: "China Telecom (Shanghai)".to_string(),
        sponsor: "China Telecom".to_string(),
        location: "Shanghai".to_string(),
        country: "China".to_string(),
        host: urls.host,
        distance_km: 0,
        rtt_ms: None,
        probe_url: urls.probe_url,
        download_url: urls.download_url,
        upload_url: urls.upload_url,
    }
}

fn append_fallback_dedup(nodes: &mut Vec<SpeedtestNode>, fallback: SpeedtestNode) {
    let key = fallback.host.to_ascii_lowercase();
    if !nodes.iter().any(|n| n.host.eq_ignore_ascii_case(&key)) {
        nodes.push(fallback);
    }
}

/// Filter out unreachable nodes, sort ascending by measured RTT (tie-breaking by distance),
/// and clamp output count to `limit.clamp(1, 12)`.
pub fn sort_and_filter_nodes(nodes: Vec<SpeedtestNode>, limit: usize) -> Vec<SpeedtestNode> {
    let eff_limit = if limit == 0 {
        DEFAULT_LIMIT
    } else {
        limit.clamp(1, 12)
    };
    let mut reachable: Vec<SpeedtestNode> = nodes
        .into_iter()
        .filter(|n| n.rtt_ms.is_some_and(|r| r.is_finite() && r >= 0.0))
        .collect();
    reachable.sort_by(|a, b| {
        let ra = a.rtt_ms.unwrap_or(f64::MAX);
        let rb = b.rtt_ms.unwrap_or(f64::MAX);
        ra.total_cmp(&rb)
            .then_with(|| a.distance_km.cmp(&b.distance_km))
            .then_with(|| a.host.cmp(&b.host))
    });
    reachable.truncate(eff_limit);
    reachable
}

/// Discover nearby Ookla Speedtest servers and concurrently probe live HTTP `/hello` RTT.
pub fn discover_speedtest_nodes(query: &str, limit: usize) -> Value {
    let clean_query = sanitize_query(query);
    let eff_limit = if limit == 0 {
        DEFAULT_LIMIT
    } else {
        limit.clamp(1, 12)
    };

    let api_url = if clean_query.is_empty() {
        SPEEDTEST_API_BASE.to_string()
    } else {
        format!(
            "{SPEEDTEST_API_BASE}&search={}",
            encode_query_component(&clean_query)
        )
    };

    let mut warning: Option<String> = None;
    let mut candidates = match fetch_text_get(&api_url, API_TIMEOUT_MS, API_MAX_BYTES) {
        Ok(body) => match parse_ookla_servers_json(&body) {
            Ok(list) => list,
            Err(e) => {
                warning = Some(format!("speedtest.net 响应解析异常（{e}），已尝试备用节点"));
                Vec::new()
            }
        },
        Err(e) => {
            warning = Some(format!("speedtest.net API 请求失败（{e}），已尝试备用节点"));
            Vec::new()
        }
    };

    if should_include_cn_fallback(&clean_query) {
        append_fallback_dedup(&mut candidates, cn_shanghai_telecom_fallback());
    }

    candidates.truncate(MAX_PROBE_CANDIDATES);

    let probed: Vec<SpeedtestNode> = std::thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .into_iter()
            .map(|mut node| {
                scope.spawn(move || {
                    if let Ok(parsed) = ParsedUrl::parse(&node.probe_url) {
                        let mut client = ProbeClient::new(parsed);
                        if let Ok(rtt) =
                            client.measure_rtt_ms_2xx(Duration::from_millis(PROBE_TIMEOUT_MS))
                        {
                            node.rtt_ms = Some((rtt * 10.0).round() / 10.0);
                        }
                    }
                    node
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let nodes = sort_and_filter_nodes(probed, eff_limit);
    if nodes.is_empty() && warning.is_none() {
        warning = Some("未探测到可达的 Ookla Speedtest 双向节点，请检查网络或更换关键词".to_string());
    }

    let mut out = json!({
        "ok": true,
        "query": clean_query,
        "count": nodes.len(),
        "nodes": nodes,
    });
    if let (Some(w), Some(obj)) = (warning, out.as_object_mut()) {
        obj.insert("warning".to_string(), json!(w));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ookla_urls_parses_host_and_legacy_upload_url_and_rejects_ssrf() {
        let from_host = ookla_urls_from_server("", "speedtest1.online.sh.cn:8080").unwrap();
        assert_eq!(from_host.host, "speedtest1.online.sh.cn:8080");
        assert_eq!(
            from_host.probe_url,
            "http://speedtest1.online.sh.cn:8080/hello"
        );
        assert_eq!(
            from_host.download_url,
            "http://speedtest1.online.sh.cn:8080/download?size=50000000"
        );
        assert_eq!(
            from_host.upload_url,
            "http://speedtest1.online.sh.cn:8080/upload"
        );

        let from_url = ookla_urls_from_server(
            "http://speedtest.dukekunshan.edu.cn:8080/speedtest/upload.php",
            "",
        )
        .unwrap();
        assert_eq!(from_url.host, "speedtest.dukekunshan.edu.cn:8080");
        assert_eq!(
            from_url.probe_url,
            "http://speedtest.dukekunshan.edu.cn:8080/hello"
        );
        assert_eq!(
            from_url.download_url,
            "http://speedtest.dukekunshan.edu.cn:8080/download?size=50000000"
        );
        assert_eq!(
            from_url.upload_url,
            "http://speedtest.dukekunshan.edu.cn:8080/upload"
        );

        // Bare host without port picks up explicit port from legacy URL if host matches.
        let merged_port = ookla_urls_from_server(
            "http://speed.example.com:8080/speedtest/upload.php",
            "speed.example.com",
        )
        .unwrap();
        assert_eq!(merged_port.host, "speed.example.com:8080");

        // SSRF hygiene: reject loopback, RFC1918, link-local, CGNAT, local domains, single-label, and invalid chars.
        for bad in [
            "127.0.0.1:8080",
            "localhost:8080",
            "foo.localhost:8080",
            "router.lan:8080",
            "nas.local:8080",
            "10.0.0.1:8080",
            "172.16.1.2:8080",
            "192.168.1.5:8080",
            "169.254.169.254:80",
            "100.64.0.1:8080",
            "[::1]:8080",
            "[fe80::1]:8080",
            "[fc00::1]:8080",
            "[::ffff:127.0.0.1]:8080",
            "intranet:8080",
            "bad host.com:8080",
            "evil.com/path:8080",
            "user@evil.com:8080",
        ] {
            assert!(
                ookla_urls_from_server("", bad).is_err(),
                "expected host '{bad}' to be rejected"
            );
        }
        assert!(ookla_urls_from_server("http://192.168.1.1:8080/speedtest/upload.php", "").is_err());
        assert!(ookla_urls_from_server("ftp://speed.example.com/upload.php", "").is_err());
    }

    #[test]
    fn parses_real_ookla_json_dedups_and_sorts_by_rtt() {
        let payload = r#"[
            {
                "url": "http:\/\/speedtest.dukekunshan.edu.cn:8080\/speedtest\/upload.php",
                "distance": 28,
                "name": "Kunshan",
                "country": "China",
                "sponsor": "Duke Kunshan University",
                "id": "30852",
                "host": "speedtest.dukekunshan.edu.cn:8080"
            },
            {
                "url": "http:\/\/speedtest.dukekunshan.edu.cn:8080\/speedtest\/upload.php",
                "distance": 29,
                "name": "Kunshan Dup",
                "country": "China",
                "sponsor": "Dup",
                "id": "99999",
                "host": "SPEEDTEST.DUKEKUNSHAN.EDU.CN:8080"
            },
            {
                "url": "http:\/\/127.0.0.1:8080\/speedtest\/upload.php",
                "distance": 1,
                "name": "Local",
                "country": "CN",
                "sponsor": "Evil SSRF",
                "id": "1",
                "host": "127.0.0.1:8080"
            },
            {
                "url": "http:\/\/tyv3-1.speedtest.idv.tw:8080\/speedtest\/upload.php",
                "distance": 439,
                "name": "Taoyuan",
                "country": "Taiwan",
                "sponsor": "Chief Telecom",
                "id": 4938,
                "host": "tyv3-1.speedtest.idv.tw:8080"
            }
        ]"#;

        let mut parsed = parse_ookla_servers_json(payload).unwrap();
        assert_eq!(parsed.len(), 2, "must dedupe case-insensitively and drop SSRF entry");
        assert_eq!(parsed[0].id, "30852");
        assert_eq!(parsed[0].location, "Kunshan");
        assert_eq!(parsed[0].sponsor, "Duke Kunshan University");
        assert_eq!(parsed[1].id, "4938");

        append_fallback_dedup(&mut parsed, cn_shanghai_telecom_fallback());
        assert_eq!(parsed.len(), 3);
        append_fallback_dedup(&mut parsed, cn_shanghai_telecom_fallback());
        assert_eq!(parsed.len(), 3, "fallback dedupe must prevent duplicate host");

        // Simulate RTT results: node 0 unreachable, node 1 = 42.5ms, node 2 = 11.2ms.
        parsed[0].rtt_ms = None;
        parsed[1].rtt_ms = Some(42.5);
        parsed[2].rtt_ms = Some(11.2);

        let sorted = sort_and_filter_nodes(parsed, 2);
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].host, "speedtest1.online.sh.cn:8080");
        assert_eq!(sorted[0].rtt_ms, Some(11.2));
        assert_eq!(sorted[1].host, "tyv3-1.speedtest.idv.tw:8080");
        assert_eq!(sorted[1].rtt_ms, Some(42.5));
    }

    #[test]
    fn query_percent_encoding_and_cn_fallback_matching() {
        assert_eq!(encode_query_component("Shanghai"), "Shanghai");
        assert_eq!(encode_query_component("  China Telecom  "), "China%20Telecom");
        assert_eq!(
            encode_query_component("上海"),
            "%E4%B8%8A%E6%B5%B7"
        );
        assert_eq!(encode_query_component("a\r\nb&c=1"), "ab%26c%3D1");

        let long_q = "a".repeat(80);
        assert_eq!(encode_query_component(&long_q).len(), 48);

        assert!(should_include_cn_fallback(""));
        assert!(should_include_cn_fallback("上海"));
        assert!(should_include_cn_fallback("电信"));
        assert!(should_include_cn_fallback("China Telecom"));
        assert!(should_include_cn_fallback("cn"));
        assert!(!should_include_cn_fallback("Tokyo"));
    }
}
