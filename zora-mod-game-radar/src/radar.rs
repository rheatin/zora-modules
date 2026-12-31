//! 2-second conntrack radar, calibrated 4-dimensional mobile game UDP
//! classifier, dual-path sibling auto-promotion, server learning, and session
//! lifecycle management.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::BufReader;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use zora_geoip::{parse_fields as parse_geo_fields, GeoIpManager};

use crate::nft::FLOW_REFRESH_MS;

pub const DEFAULT_SILENCE_TIMEOUT_MS: u64 = 20_000;
pub const DEFAULT_MIN_SESSION_SECS: u64 = 30;
pub const MAX_SESSIONS: usize = 20;
pub const MAX_LEARNED: usize = 256;
pub const LEARNED_PORT_MERGE_WINDOW: u16 = 2000;
pub const APPID_RELOAD_CHECK_INTERVAL: Duration = Duration::from_secs(15);
const MAX_APPID_FILE_BYTES: u64 = 8 * 1024 * 1024;
const APPID_STREAM_BUF_BYTES: usize = 16 * 1024;

/// Calibrated primary classifier thresholds (validated on real Honor of Kings
/// matches vs UDP P2P patch downloads & `:5010` probes).
pub const COLD_MIN_PPS: f64 = 8.0;
pub const FAST_PATH_MIN_PPS: f64 = 4.0;
pub const TX_AVG_MIN: f64 = 32.0;
pub const TX_AVG_MAX: f64 = 350.0;
pub const RX_AVG_MIN: f64 = 32.0;
pub const RX_AVG_MAX: f64 = 550.0;
pub const RATIO_MIN: f64 = 0.35;
pub const RATIO_MAX: f64 = 4.0;
pub const COLD_PROMOTE_TICKS: u32 = 2;

/// Well-known non-game UDP destination ports excluded from classification.
pub const IGNORED_UDP_PORTS: &[u16] = &[53, 67, 68, 123, 443, 500, 1900, 4500, 5353];

/// 3-tuple `(src_ip, dst_ip, dport)` inserted into or removed from the nftables
/// `active_flows` set.
pub type NftFlowTuple = (Ipv4Addr, Ipv4Addr, u16);

pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

pub fn is_public_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if is_private_lan_ipv4(ip) {
        return false;
    }
    // Exclude 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10,
    // 224.0.0.0/4 (multicast), and 240.0.0.0/4 (reserved/broadcast).
    if o[0] == 0
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] >= 224
    {
        return false;
    }
    true
}

pub fn is_ignored_dport(dport: u16) -> bool {
    IGNORED_UDP_PORTS.contains(&dport)
}

pub fn subnet_24(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
}

/// Derive a representative host IPv4 address from a `/24` CIDR subnet for GeoIP
/// lookup (e.g. `"60.29.247.0/24"` -> `"60.29.247.1"`).
pub fn subnet_sample_ip(subnet: &str) -> Option<String> {
    let base = subnet.trim().split('/').next()?.trim();
    let ip: Ipv4Addr = base.parse().ok()?;
    let o = ip.octets();
    let host = if o[3] == 0 { 1 } else { o[3] };
    Some(Ipv4Addr::new(o[0], o[1], o[2], host).to_string())
}

fn strip_cn_admin_suffix(s: &str) -> &str {
    for suffix in [
        "特别行政区",
        "维吾尔自治区",
        "壮族自治区",
        "回族自治区",
        "自治区",
        "省",
        "市",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            if !stripped.is_empty() {
                return stripped;
            }
        }
    }
    s
}

fn extra_country_cc(country: &str) -> &'static str {
    match country {
        "中国" | "China" => "CN",
        "香港" | "Hong Kong" => "HK",
        "澳门" | "Macau" | "Macao" => "MO",
        "台湾" | "Taiwan" => "TW",
        "美国" | "United States" | "USA" => "US",
        "日本" | "Japan" => "JP",
        "新加坡" | "Singapore" => "SG",
        "韩国" | "South Korea" | "Korea" => "KR",
        "英国" | "United Kingdom" => "GB",
        "德国" | "Germany" => "DE",
        "法国" | "France" => "FR",
        "加拿大" | "Canada" => "CA",
        "澳大利亚" | "Australia" => "AU",
        "俄罗斯" | "Russia" => "RU",
        "荷兰" | "Netherlands" => "NL",
        "印度" | "India" => "IN",
        "泰国" | "Thailand" => "TH",
        "越南" | "Vietnam" => "VN",
        "马来西亚" | "Malaysia" => "MY",
        "菲律宾" | "Philippines" => "PH",
        "印度尼西亚" | "印尼" | "Indonesia" => "ID",
        "巴西" | "Brazil" => "BR",
        "土耳其" | "Turkey" => "TR",
        _ => "",
    }
}

fn eq_region(a: &str, b: &str) -> bool {
    !a.is_empty()
        && !b.is_empty()
        && strip_cn_admin_suffix(a).eq_ignore_ascii_case(strip_cn_admin_suffix(b))
}

/// Format a raw `zora-geoip` ip2region v2/v3 lookup result into `(cc, short_label)`.
///
/// Examples:
/// - `"中国|江苏省|南京市|电信|CN"` -> `("CN", "江苏·南京 电信")`
/// - `"中国|天津市|天津市|联通|CN"` -> `("CN", "天津 联通")`
/// - `"中国|0|江苏省|0|电信"` -> `("CN", "江苏 电信")`
/// - `"中国|香港|香港|0|HK"` -> `("HK", "香港")`
/// - `"日本|东京都|东京|0|JP"` -> `("JP", "日本 东京")`
/// - `"0|0|0|内网IP|0"` / `None` -> `("", "")`
pub fn format_geo_compact(geo_lookup: Option<&str>) -> (String, String) {
    let Some(raw) = geo_lookup.map(str::trim).filter(|s| !s.is_empty()) else {
        return (String::new(), String::new());
    };
    let Some(f) = parse_geo_fields(raw) else {
        return (String::new(), String::new());
    };

    let mut cc = f.cc.trim().to_ascii_uppercase();
    if cc.is_empty() && !f.country.is_empty() {
        cc = extra_country_cc(&f.country).to_string();
    }

    let prov_clean = strip_cn_admin_suffix(&f.province).trim();
    let city_clean = strip_cn_admin_suffix(&f.city).trim();
    let country_clean = f.country.trim();
    let isp_clean = f.isp.trim();

    // Promote HK/MO/TW from China province/city when ip2region v2 omits the ISO column.
    let is_cn_country = country_clean == "中国" || country_clean.eq_ignore_ascii_case("China");
    let sar_region: Option<(&'static str, &'static str)> = if cc == "HK"
        || country_clean == "香港"
        || (is_cn_country && (prov_clean == "香港" || city_clean == "香港"))
    {
        Some(("HK", "香港"))
    } else if cc == "MO"
        || country_clean == "澳门"
        || (is_cn_country && (prov_clean == "澳门" || city_clean == "澳门"))
    {
        Some(("MO", "澳门"))
    } else if cc == "TW"
        || country_clean == "台湾"
        || (is_cn_country && (prov_clean == "台湾" || city_clean == "台湾"))
    {
        Some(("TW", "台湾"))
    } else {
        None
    };

    if let Some((sar_cc, sar_name)) = sar_region {
        cc = sar_cc.to_string();
        let mut loc = sar_name.to_string();
        if !city_clean.is_empty() && !eq_region(city_clean, sar_name) {
            loc.push('·');
            loc.push_str(city_clean);
        }
        let label = if !isp_clean.is_empty() && !eq_region(isp_clean, sar_name) {
            format!("{loc} {isp_clean}")
        } else {
            loc
        };
        return (cc, label);
    }

    if is_cn_country || cc == "CN" {
        if cc.is_empty() {
            cc = "CN".to_string();
        }
        let loc = if !prov_clean.is_empty() && !city_clean.is_empty() {
            if eq_region(prov_clean, city_clean) {
                prov_clean.to_string()
            } else {
                format!("{prov_clean}·{city_clean}")
            }
        } else if !prov_clean.is_empty() {
            prov_clean.to_string()
        } else if !city_clean.is_empty() {
            city_clean.to_string()
        } else if !country_clean.is_empty() {
            country_clean.to_string()
        } else {
            String::new()
        };

        let label = if !loc.is_empty() && !isp_clean.is_empty() && !eq_region(&loc, isp_clean) {
            format!("{loc} {isp_clean}")
        } else if !loc.is_empty() {
            loc
        } else {
            isp_clean.to_string()
        };
        return (cc, label);
    }

    // Overseas: concise "<Country> <City|Province>" (or "<Country> <ISP>" when no city/province).
    let mut parts: Vec<&str> = Vec::new();
    if !country_clean.is_empty() {
        parts.push(country_clean);
    }
    let sub = if !city_clean.is_empty() && !eq_region(city_clean, country_clean) {
        city_clean
    } else if !prov_clean.is_empty() && !eq_region(prov_clean, country_clean) {
        prov_clean
    } else {
        ""
    };
    if !sub.is_empty() {
        parts.push(sub);
    } else if !isp_clean.is_empty() && !eq_region(isp_clean, country_clean) {
        parts.push(isp_clean);
    }

    (cc, parts.join(" "))
}

/// Parse an IPv4 address or IPv4/prefix CIDR (`1..=32`) into `(network, mask, prefix_len)`.
/// Rejects IPv6, `/0`, and malformed strings.
pub fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u32, u8)> {
    let s = raw.trim();
    if s.is_empty() || s.contains(':') {
        return None;
    }
    let (ip_part, prefix_len) = match s.split_once('/') {
        Some((ip_s, plen_s)) => {
            let p: u8 = plen_s.trim().parse().ok()?;
            if p == 0 || p > 32 {
                return None;
            }
            (ip_s.trim(), p)
        }
        None => (s, 32),
    };
    let v4: Ipv4Addr = ip_part.parse().ok()?;
    let mask = if prefix_len == 32 {
        u32::MAX
    } else {
        !0u32 << (32 - u32::from(prefix_len))
    };
    let network = u32::from(v4) & mask;
    Some((network, mask, prefix_len))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    ino: u64,
}

fn stat_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_APPID_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    let ino = meta.ino();
    #[cfg(not(unix))]
    let ino = 0;
    Some(FileStamp {
        mtime: meta.modified().ok(),
        len: meta.len(),
        ino,
    })
}

fn de_string_lenient<'de, D: Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("string or ignored")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(v.to_string())
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(v)
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(String::new())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(String::new())
        }
    }
    de.deserialize_any(V)
}

fn de_bool_lenient<'de, D: Deserializer<'de>>(de: D) -> Result<bool, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = bool;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bool or ignored")
        }
        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(v)
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(v != 0)
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(v != 0)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(false)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(false)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(false)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(false)
        }
    }
    de.deserialize_any(V)
}

struct MaybeObj<T>(Option<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for MaybeObj<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = MaybeObj<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object or ignored")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(|v| MaybeObj(Some(v)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(MaybeObj(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(MaybeObj(None))
            }
        }
        de.deserialize_any(V(std::marker::PhantomData))
    }
}

fn de_vec_lenient<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> Result<Vec<T>, D::Error> {
    struct V<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("array or ignored")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<T>()? {
                out.push(item);
            }
            Ok(out)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(Vec::new())
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
    }
    de.deserialize_any(V(std::marker::PhantomData))
}

#[derive(Default, Deserialize)]
struct AppSigSlim {
    #[serde(default, deserialize_with = "de_string_lenient")]
    ip: String,
    #[serde(default, deserialize_with = "de_string_lenient")]
    cidr: String,
    #[serde(default, deserialize_with = "de_bool_lenient")]
    manual: bool,
}

#[derive(Default, Deserialize)]
struct AppEntrySlim {
    #[serde(default, deserialize_with = "de_string_lenient")]
    name: String,
    #[serde(default, deserialize_with = "de_vec_lenient")]
    sigs: Vec<MaybeObj<AppSigSlim>>,
}

#[derive(Default, Deserialize)]
struct AppsFileSlim {
    #[serde(default, deserialize_with = "de_vec_lenient")]
    apps: Vec<MaybeObj<AppEntrySlim>>,
}

struct StrOrEmpty(String);

impl<'de> Deserialize<'de> for StrOrEmpty {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de_string_lenient(de).map(Self)
    }
}

struct LenientStrList(Vec<String>);

impl<'de> Deserialize<'de> for LenientStrList {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let items: Vec<StrOrEmpty> = de_vec_lenient(de)?;
        Ok(Self(
            items
                .into_iter()
                .map(|s| s.0)
                .filter(|s| !s.trim().is_empty())
                .collect(),
        ))
    }
}

struct AppIpsMapSlim(BTreeMap<String, Vec<String>>);

impl<'de> Deserialize<'de> for AppIpsMapSlim {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AppIpsMapSlim;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("app_ips.json object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, LenientStrList>()? {
                    let name = k.trim();
                    if !name.is_empty() && !v.0.is_empty() {
                        out.entry(name.to_string()).or_default().extend(v.0);
                    }
                }
                Ok(AppIpsMapSlim(out))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(AppIpsMapSlim(BTreeMap::new()))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(AppIpsMapSlim(BTreeMap::new()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(AppIpsMapSlim(BTreeMap::new()))
            }
        }
        de.deserialize_any(V)
    }
}

#[derive(Debug, Clone)]
struct CidrRule {
    net: u32,
    mask: u32,
    prefix_len: u8,
    manual: bool,
    app_name: String,
}

enum Slash24Vote {
    Single(String),
    Ambiguous,
}

/// Read-only Zora AppID IP/CIDR matcher backed by `/etc/zora/apps.json` and
/// `/etc/zora/app_ips.json` (or `<fixture_dir>/{apps,app_ips}.json`).
///
/// Reloads automatically when either file's `mtime`/size/inode changes,
/// throttled to at most once every 15 seconds.
#[derive(Debug, Clone)]
pub struct AppIdMatcher {
    apps_path: PathBuf,
    app_ips_path: PathBuf,
    apps_stamp: Option<FileStamp>,
    app_ips_stamp: Option<FileStamp>,
    last_check: Option<Instant>,
    check_interval: Duration,
    loaded: bool,
    exact_ips: HashMap<u32, String>,
    cidrs: Vec<CidrRule>,
    slash24_unambiguous: HashMap<u32, String>,
}

impl AppIdMatcher {
    pub fn new(apps_path: impl Into<PathBuf>, app_ips_path: impl Into<PathBuf>) -> Self {
        let mut matcher = Self {
            apps_path: apps_path.into(),
            app_ips_path: app_ips_path.into(),
            apps_stamp: None,
            app_ips_stamp: None,
            last_check: None,
            check_interval: APPID_RELOAD_CHECK_INTERVAL,
            loaded: false,
            exact_ips: HashMap::new(),
            cidrs: Vec::new(),
            slash24_unambiguous: HashMap::new(),
        };
        matcher.reload_now(Instant::now());
        matcher
    }

    pub fn with_defaults() -> Self {
        Self::new("/etc/zora/apps.json", "/etc/zora/app_ips.json")
    }

    pub fn for_fixture_dir(fixture_dir: Option<&Path>) -> Self {
        match fixture_dir {
            Some(dir) => Self::new(dir.join("apps.json"), dir.join("app_ips.json")),
            None => Self::with_defaults(),
        }
    }

    pub fn with_check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval;
        self
    }

    /// Check file `mtime` (throttled to `check_interval`, default >= 15s) and
    /// reload if either `apps.json` or `app_ips.json` changed on disk.
    pub fn maybe_reload(&mut self) -> bool {
        self.maybe_reload_at(Instant::now())
    }

    /// Deterministic clock entry point used by `maybe_reload()` and unit tests.
    pub fn maybe_reload_at(&mut self, now: Instant) -> bool {
        if self.loaded {
            if let Some(prev) = self.last_check {
                if now.saturating_duration_since(prev) < self.check_interval {
                    return false;
                }
            }
        }
        self.last_check = Some(now);
        let next_apps_stamp = stat_file_stamp(&self.apps_path);
        let next_ips_stamp = stat_file_stamp(&self.app_ips_path);
        if self.loaded
            && next_apps_stamp == self.apps_stamp
            && next_ips_stamp == self.app_ips_stamp
        {
            return false;
        }
        self.rebuild_from_disk(next_apps_stamp, next_ips_stamp);
        true
    }

    fn reload_now(&mut self, now: Instant) {
        self.last_check = Some(now);
        let next_apps_stamp = stat_file_stamp(&self.apps_path);
        let next_ips_stamp = stat_file_stamp(&self.app_ips_path);
        self.rebuild_from_disk(next_apps_stamp, next_ips_stamp);
    }

    fn rebuild_from_disk(
        &mut self,
        apps_stamp: Option<FileStamp>,
        app_ips_stamp: Option<FileStamp>,
    ) {
        let mut exact_ips: HashMap<u32, String> = HashMap::new();
        let mut exact_manual: HashSet<u32> = HashSet::new();
        let mut cidrs: Vec<CidrRule> = Vec::new();
        let mut slash24_votes: HashMap<u32, Slash24Vote> = HashMap::new();

        let record_slash24 = |votes: &mut HashMap<u32, Slash24Vote>, ip_u32: u32, app: &str| {
            let net24 = ip_u32 & 0xFFFF_FF00;
            match votes.get_mut(&net24) {
                Some(slot) => {
                    let conflict = matches!(slot, Slash24Vote::Single(existing) if existing != app);
                    if conflict {
                        *slot = Slash24Vote::Ambiguous;
                    }
                }
                None => {
                    votes.insert(net24, Slash24Vote::Single(app.to_string()));
                }
            }
        };

        let mut add_entry = |raw: &str, app_name: &str, manual: bool| {
            let Some((net, mask, prefix_len)) = parse_ipv4_cidr(raw) else {
                return;
            };
            if prefix_len == 32 {
                record_slash24(&mut slash24_votes, net, app_name);
                if manual {
                    if exact_manual.insert(net) {
                        exact_ips.insert(net, app_name.to_string());
                    }
                } else {
                    exact_ips.entry(net).or_insert_with(|| app_name.to_string());
                }
            } else {
                cidrs.push(CidrRule {
                    net,
                    mask,
                    prefix_len,
                    manual,
                    app_name: app_name.to_string(),
                });
            }
        };

        // 1. Stream-parse /etc/zora/apps.json (IP/CIDR signatures only; port-only ignored).
        if apps_stamp.is_some() {
            if let Ok(file) = File::open(&self.apps_path) {
                let reader = BufReader::with_capacity(APPID_STREAM_BUF_BYTES, file);
                if let Ok(parsed) = serde_json::from_reader::<_, AppsFileSlim>(reader) {
                    for app_maybe in parsed.apps {
                        let Some(app) = app_maybe.0 else { continue };
                        let name = app.name.trim();
                        if name.is_empty() {
                            continue;
                        }
                        for sig_maybe in app.sigs {
                            let Some(sig) = sig_maybe.0 else { continue };
                            if !sig.ip.trim().is_empty() {
                                add_entry(&sig.ip, name, sig.manual);
                            }
                            if !sig.cidr.trim().is_empty() {
                                add_entry(&sig.cidr, name, sig.manual);
                            }
                        }
                    }
                }
            }
        }

        // 2. Stream-parse /etc/zora/app_ips.json (learned exact IPs & CIDRs per app name).
        if app_ips_stamp.is_some() {
            if let Ok(file) = File::open(&self.app_ips_path) {
                let reader = BufReader::with_capacity(APPID_STREAM_BUF_BYTES, file);
                if let Ok(parsed) = serde_json::from_reader::<_, AppIpsMapSlim>(reader) {
                    for (app_name, ips) in parsed.0 {
                        for raw in ips {
                            add_entry(&raw, &app_name, false);
                        }
                    }
                }
            }
        }

        // Sort CIDRs by manual desc, longest prefix desc, then deterministic app name.
        cidrs.sort_by(|a, b| {
            b.manual
                .cmp(&a.manual)
                .then_with(|| b.prefix_len.cmp(&a.prefix_len))
                .then_with(|| a.app_name.cmp(&b.app_name))
        });

        let slash24_unambiguous: HashMap<u32, String> = slash24_votes
            .into_iter()
            .filter_map(|(net24, vote)| match vote {
                Slash24Vote::Single(app) => Some((net24, app)),
                Slash24Vote::Ambiguous => None,
            })
            .collect();

        self.apps_stamp = apps_stamp;
        self.app_ips_stamp = app_ips_stamp;
        self.loaded = true;
        self.exact_ips = exact_ips;
        self.cidrs = cidrs;
        self.slash24_unambiguous = slash24_unambiguous;
    }

    /// Match an IPv4 address: exact IP -> longest/manual CIDR -> unambiguous `/24` fallback.
    pub fn lookup_ip(&self, ip: Ipv4Addr) -> Option<&str> {
        let ip_u32 = u32::from(ip);
        if let Some(app) = self.exact_ips.get(&ip_u32) {
            return Some(app.as_str());
        }
        for rule in &self.cidrs {
            if (ip_u32 & rule.mask) == rule.net {
                return Some(rule.app_name.as_str());
            }
        }
        self.slash24_unambiguous
            .get(&(ip_u32 & 0xFFFF_FF00))
            .map(String::as_str)
    }

    pub fn lookup_ip_str(&self, ip: &str) -> Option<&str> {
        let v4: Ipv4Addr = ip.trim().parse().ok()?;
        self.lookup_ip(v4)
    }

    /// Match a CIDR subnet (typically `/24`, e.g. `"60.29.247.0/24"`):
    /// exact `/24` CIDR -> unambiguous `/24` learned IPs -> covering broader CIDR.
    pub fn lookup_subnet(&self, subnet: &str) -> Option<&str> {
        let (net, _mask, prefix_len) = parse_ipv4_cidr(subnet)?;
        if prefix_len == 32 {
            return self.lookup_ip(Ipv4Addr::from(net));
        }
        if prefix_len == 24 {
            // 1. Exact /24 CIDR rule (manual rules sort ahead of auto).
            for rule in &self.cidrs {
                if rule.prefix_len == 24 && rule.net == net {
                    return Some(rule.app_name.as_str());
                }
            }
            // 2. Unambiguous /24 derived from exact learned/configured IPs.
            if let Some(app) = self.slash24_unambiguous.get(&net) {
                return Some(app.as_str());
            }
            // 3. Broader covering CIDR (< /24), longest prefix / manual first.
            for rule in &self.cidrs {
                if rule.prefix_len < 24 && (net & rule.mask) == rule.net {
                    return Some(rule.app_name.as_str());
                }
            }
            return None;
        }
        for rule in &self.cidrs {
            if rule.prefix_len <= prefix_len && (net & rule.mask) == rule.net {
                return Some(rule.app_name.as_str());
            }
        }
        None
    }
}

/// Unique 4-tuple identifying an IPv4 UDP conntrack entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
}

/// Parsed IPv4 UDP flow from `/proc/net/nf_conntrack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConntrackUdpFlow {
    pub key: FlowKey,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub mark: Option<u32>,
}

/// Parse IPv4 UDP entries from `/proc/net/nf_conntrack` text without spawning
/// any subprocesses.
pub fn parse_conntrack_udp(text: &str) -> Vec<ConntrackUdpFlow> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(family) = tokens.next() else {
            continue;
        };
        if family != "ipv4" {
            continue;
        }
        let _l3_num = tokens.next();
        let Some(proto) = tokens.next() else {
            continue;
        };
        if proto != "udp" {
            continue;
        }

        // Scan two consecutive tuples (original = TX, reply = RX) plus optional mark.
        let mut src1: Option<Ipv4Addr> = None;
        let mut dst1: Option<Ipv4Addr> = None;
        let mut sport1: Option<u16> = None;
        let mut dport1: Option<u16> = None;
        let mut pkts1: Option<u64> = None;
        let mut bytes1: Option<u64> = None;

        let mut in_reply = false;
        let mut src2: Option<Ipv4Addr> = None;
        let mut dst2: Option<Ipv4Addr> = None;
        let mut sport2: Option<u16> = None;
        let mut dport2: Option<u16> = None;
        let mut pkts2: Option<u64> = None;
        let mut bytes2: Option<u64> = None;
        let mut mark: Option<u32> = None;

        for tok in tokens {
            if let Some(val) = tok.strip_prefix("src=") {
                if src1.is_none() {
                    src1 = val.parse().ok();
                } else {
                    in_reply = true;
                    src2 = val.parse().ok();
                }
            } else if let Some(val) = tok.strip_prefix("dst=") {
                if !in_reply {
                    dst1 = val.parse().ok();
                } else {
                    dst2 = val.parse().ok();
                }
            } else if let Some(val) = tok.strip_prefix("sport=") {
                if !in_reply {
                    sport1 = val.parse().ok();
                } else {
                    sport2 = val.parse().ok();
                }
            } else if let Some(val) = tok.strip_prefix("dport=") {
                if !in_reply {
                    dport1 = val.parse().ok();
                } else {
                    dport2 = val.parse().ok();
                }
            } else if let Some(val) = tok.strip_prefix("packets=") {
                if !in_reply {
                    pkts1 = val.parse().ok();
                } else {
                    pkts2 = val.parse().ok();
                }
            } else if let Some(val) = tok.strip_prefix("bytes=") {
                if !in_reply {
                    bytes1 = val.parse().ok();
                } else {
                    bytes2 = val.parse().ok();
                }
            } else if let Some(val) = tok.strip_prefix("mark=") {
                mark = if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    val.parse().ok()
                };
            }
        }

        if let (
            Some(src_ip),
            Some(dst_ip),
            Some(sport),
            Some(dport),
            Some(tx_packets),
            Some(tx_bytes),
            Some(_s2),
            Some(_d2),
            Some(_sp2),
            Some(_dp2),
            Some(rx_packets),
            Some(rx_bytes),
        ) = (
            src1, dst1, sport1, dport1, pkts1, bytes1, src2, dst2, sport2, dport2, pkts2, bytes2,
        ) {
            out.push(ConntrackUdpFlow {
                key: FlowKey {
                    src_ip,
                    dst_ip,
                    sport,
                    dport,
                },
                tx_packets,
                tx_bytes,
                rx_packets,
                rx_bytes,
                mark,
            });
        }
    }
    out
}

/// Persistent module config stored in `config.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RadarConfig {
    pub enabled: bool,
    pub auto_tag_ef: bool,
    pub wan_iface: String,
    pub target_ips: Vec<String>,
}

impl Default for RadarConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_tag_ef: true,
            wan_iface: "auto".to_string(),
            target_ips: Vec::new(),
        }
    }
}

/// Learned game server subnet/port entry stored in `learned.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LearnedServer {
    pub id: String,
    pub subnet: String,
    pub port_min: u16,
    pub port_max: u16,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub geo_cc: String,
    #[serde(default)]
    pub geo: String,
    #[serde(default)]
    pub excluded: bool,
    pub hits: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub sample_tx_avg: f64,
    pub sample_rx_avg: f64,
}

impl LearnedServer {
    pub fn matches(&self, subnet: &str, dport: u16) -> bool {
        self.subnet == subnet && self.port_min <= dport && dport <= self.port_max
    }
}

/// Completed match session stored in `sessions.json` (max 20, newest first).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GameSession {
    pub id: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_subnet: String,
    pub dport: u16,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub geo_cc: String,
    #[serde(default)]
    pub geo: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub duration_s: u64,
    pub peak_tx_pps: f64,
    pub peak_rx_pps: f64,
    pub tx_avg: f64,
    pub rx_avg: f64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub sibling_count: u32,
    pub ef_tagged: bool,
}

/// Live active game flow snapshot returned by `live`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActiveFlowView {
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_subnet: String,
    pub dport: u16,
    pub sport: u16,
    pub tx_pps: f64,
    pub rx_pps: f64,
    pub tx_avg: f64,
    pub rx_avg: f64,
    pub rx_tx_ratio: f64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub duration_s: u64,
    pub is_sibling: bool,
    pub fast_path: bool,
    pub label: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub geo_cc: String,
    #[serde(default)]
    pub geo: String,
    pub ef_tagged: bool,
}

#[derive(Debug, Clone, Copy)]
struct PrevSample {
    tx_packets: u64,
    tx_bytes: u64,
    rx_packets: u64,
    rx_bytes: u64,
    mono_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct FlowDelta {
    d_tx_pkts: u64,
    d_tx_bytes: u64,
    d_rx_pkts: u64,
    d_rx_bytes: u64,
    tx_pps: f64,
    rx_pps: f64,
    tx_avg: f64,
    rx_avg: f64,
    rx_tx_ratio: f64,
    prev_mono_ms: u64,
}

#[derive(Debug, Clone)]
struct CandidateState {
    consecutive_matches: u32,
    first_match_mono_ms: u64,
    first_match_unix: u64,
    acc_tx_packets: u64,
    acc_rx_packets: u64,
    acc_tx_bytes: u64,
    acc_rx_bytes: u64,
    peak_tx_pps: f64,
    peak_rx_pps: f64,
}

#[derive(Debug, Clone)]
struct ActiveFlowState {
    key: FlowKey,
    dst_subnet: String,
    app_name: String,
    geo_cc: String,
    geo: String,
    started_mono_ms: u64,
    started_unix: u64,
    last_active_mono_ms: u64,
    last_active_unix: u64,
    tx_pps: f64,
    rx_pps: f64,
    tx_avg: f64,
    rx_avg: f64,
    rx_tx_ratio: f64,
    peak_tx_pps: f64,
    peak_rx_pps: f64,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    is_sibling: bool,
    fast_path: bool,
    ef_tagged: bool,
    last_nft_push_ms: Option<u64>,
    siblings: HashSet<FlowKey>,
}

/// Output of one radar tick telling the module what needs nft upsert or disk persistence.
#[derive(Debug, Default)]
pub struct TickOutcome {
    pub flows_to_tag: Vec<(Ipv4Addr, Ipv4Addr, u16)>,
    pub sessions_dirty: bool,
    pub learned_dirty: bool,
}

/// Evaluate whether a flow delta meets the 4-dim game match shape at the given
/// minimum packet rate (`COLD_MIN_PPS` = 8.0 or `FAST_PATH_MIN_PPS` = 4.0).
pub fn matches_game_shape(
    tx_pps: f64,
    rx_pps: f64,
    tx_avg: f64,
    rx_avg: f64,
    rx_tx_ratio: f64,
    min_pps: f64,
) -> bool {
    tx_pps >= min_pps
        && rx_pps >= min_pps
        && (TX_AVG_MIN..=TX_AVG_MAX).contains(&tx_avg)
        && (RX_AVG_MIN..=RX_AVG_MAX).contains(&rx_avg)
        && (RATIO_MIN..=RATIO_MAX).contains(&rx_tx_ratio)
}

/// Stateful radar classifier, session tracker, and learned server table.
pub struct RadarEngine {
    learned: Vec<LearnedServer>,
    sessions: Vec<GameSession>,
    prev_samples: HashMap<FlowKey, PrevSample>,
    candidates: HashMap<FlowKey, CandidateState>,
    active: HashMap<FlowKey, ActiveFlowState>,
    geoip: Option<Arc<GeoIpManager>>,
    appid: Option<AppIdMatcher>,
    silence_timeout_ms: u64,
    min_session_duration_s: u64,
    session_seq: u64,
}

impl Default for RadarEngine {
    fn default() -> Self {
        Self::new(Vec::new(), Vec::new())
    }
}

impl RadarEngine {
    pub fn new(learned: Vec<LearnedServer>, sessions: Vec<GameSession>) -> Self {
        Self {
            learned,
            sessions,
            prev_samples: HashMap::new(),
            candidates: HashMap::new(),
            active: HashMap::new(),
            geoip: None,
            appid: None,
            silence_timeout_ms: DEFAULT_SILENCE_TIMEOUT_MS,
            min_session_duration_s: DEFAULT_MIN_SESSION_SECS,
            session_seq: 0,
        }
    }

    pub fn with_geoip(mut self, geoip: Arc<GeoIpManager>) -> Self {
        self.geoip = Some(geoip);
        self
    }

    pub fn set_geoip(&mut self, geoip: Option<Arc<GeoIpManager>>) {
        self.geoip = geoip;
    }

    pub fn with_appid(mut self, appid: AppIdMatcher) -> Self {
        self.appid = Some(appid);
        self
    }

    pub fn set_appid(&mut self, appid: Option<AppIdMatcher>) {
        self.appid = appid;
    }

    fn resolve_ip_geo(&self, ip: &str) -> (String, String) {
        match &self.geoip {
            Some(mgr) => format_geo_compact(mgr.lookup(ip).as_deref()),
            None => (String::new(), String::new()),
        }
    }

    fn resolve_subnet_geo(&self, subnet: &str) -> (String, String) {
        match subnet_sample_ip(subnet) {
            Some(ip) => self.resolve_ip_geo(&ip),
            None => (String::new(), String::new()),
        }
    }

    fn resolve_ip_app(&self, ip: Ipv4Addr) -> String {
        self.appid
            .as_ref()
            .and_then(|m| m.lookup_ip(ip))
            .map(str::to_string)
            .unwrap_or_default()
    }

    fn resolve_subnet_app(&self, subnet: &str) -> String {
        self.appid
            .as_ref()
            .and_then(|m| m.lookup_subnet(subnet))
            .map(str::to_string)
            .unwrap_or_default()
    }

    fn resolve_flow_app(&self, dst_ip: Ipv4Addr, subnet: &str, dport: u16) -> String {
        let matched = self.resolve_ip_app(dst_ip);
        if !matched.is_empty() {
            return matched;
        }
        self.lookup_learned_app_name(subnet, dport)
    }

    /// Check `apps.json` / `app_ips.json` mtime (throttled >= 15s) and backfill
    /// empty `app_name` fields on learned servers, sessions, and active flows.
    /// Returns `(learned_changed, sessions_changed)`.
    pub fn backfill_appid(&mut self) -> (bool, bool) {
        let Some(matcher) = self.appid.as_mut() else {
            return (false, false);
        };
        matcher.maybe_reload();

        let mut learned_changed = false;
        for entry in &mut self.learned {
            if entry.app_name.is_empty() {
                if let Some(app) = matcher.lookup_subnet(&entry.subnet) {
                    entry.app_name = app.to_string();
                    learned_changed = true;
                }
            }
        }

        let mut sessions_changed = false;
        for sess in &mut self.sessions {
            if sess.app_name.is_empty() {
                let matched = matcher
                    .lookup_ip_str(&sess.dst_ip)
                    .or_else(|| matcher.lookup_subnet(&sess.dst_subnet));
                if let Some(app) = matched {
                    sess.app_name = app.to_string();
                    sessions_changed = true;
                }
            }
        }

        for flow in self.active.values_mut() {
            if flow.app_name.is_empty() {
                if let Some(app) = matcher.lookup_ip(flow.key.dst_ip) {
                    flow.app_name = app.to_string();
                }
            }
        }

        (learned_changed, sessions_changed)
    }

    /// Backfill empty `geo` / `geo_cc` fields on learned servers, sessions, and
    /// active flows using the read-only `GeoIpManager`. Returns
    /// `(learned_changed, sessions_changed)`.
    pub fn backfill_geo(&mut self) -> (bool, bool) {
        let Some(mgr) = self.geoip.as_ref().map(Arc::clone) else {
            return (false, false);
        };
        let mut learned_changed = false;
        for entry in &mut self.learned {
            if entry.geo.is_empty() || entry.geo_cc.is_empty() {
                if let Some(ip) = subnet_sample_ip(&entry.subnet) {
                    let (cc, geo) = format_geo_compact(mgr.lookup(&ip).as_deref());
                    if entry.geo_cc.is_empty() && !cc.is_empty() {
                        entry.geo_cc = cc;
                        learned_changed = true;
                    }
                    if entry.geo.is_empty() && !geo.is_empty() {
                        entry.geo = geo;
                        learned_changed = true;
                    }
                }
            }
        }
        let mut sessions_changed = false;
        for sess in &mut self.sessions {
            if sess.geo.is_empty() || sess.geo_cc.is_empty() {
                let (cc, geo) = format_geo_compact(mgr.lookup(&sess.dst_ip).as_deref());
                if sess.geo_cc.is_empty() && !cc.is_empty() {
                    sess.geo_cc = cc;
                    sessions_changed = true;
                }
                if sess.geo.is_empty() && !geo.is_empty() {
                    sess.geo = geo;
                    sessions_changed = true;
                }
            }
        }
        for flow in self.active.values_mut() {
            if flow.geo.is_empty() || flow.geo_cc.is_empty() {
                let ip = flow.key.dst_ip.to_string();
                let (cc, geo) = format_geo_compact(mgr.lookup(&ip).as_deref());
                if flow.geo_cc.is_empty() && !cc.is_empty() {
                    flow.geo_cc = cc;
                }
                if flow.geo.is_empty() && !geo.is_empty() {
                    flow.geo = geo;
                }
            }
        }
        (learned_changed, sessions_changed)
    }

    pub fn set_min_session_duration_s(&mut self, secs: u64) {
        self.min_session_duration_s = secs;
    }

    pub fn set_silence_timeout_ms(&mut self, ms: u64) {
        self.silence_timeout_ms = ms;
    }

    pub fn learned(&self) -> &[LearnedServer] {
        &self.learned
    }

    pub fn sessions(&self) -> &[GameSession] {
        &self.sessions
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn clear_active_and_candidates(&mut self) {
        self.active.clear();
        self.candidates.clear();
        self.prev_samples.clear();
    }

    pub fn clear_ef_tagged(&mut self) {
        for flow in self.active.values_mut() {
            flow.ef_tagged = false;
            flow.last_nft_push_ms = None;
        }
    }

    /// Return all currently active `(src_ip, dst_ip, dport)` tuples (deduplicated).
    pub fn all_active_nft_tuples(&self) -> Vec<(Ipv4Addr, Ipv4Addr, u16)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for flow in self.active.values() {
            let tuple = (flow.key.src_ip, flow.key.dst_ip, flow.key.dport);
            if seen.insert(tuple) {
                out.push(tuple);
            }
        }
        out
    }

    /// Mark flows as EF-tagged after `nft add element` succeeded.
    pub fn mark_flows_tagged(&mut self, tagged: &[(Ipv4Addr, Ipv4Addr, u16)], now_mono_ms: u64) {
        let set: HashSet<(Ipv4Addr, Ipv4Addr, u16)> = tagged.iter().copied().collect();
        for flow in self.active.values_mut() {
            let tuple = (flow.key.src_ip, flow.key.dst_ip, flow.key.dport);
            if set.contains(&tuple) {
                flow.ef_tagged = true;
                flow.last_nft_push_ms = Some(now_mono_ms);
            }
        }
    }

    /// Build sorted live snapshot of active flows.
    pub fn active_flow_views(&self, now_mono_ms: u64) -> Vec<ActiveFlowView> {
        let mut views: Vec<ActiveFlowView> = self
            .active
            .values()
            .map(|f| {
                let duration_s = now_mono_ms.saturating_sub(f.started_mono_ms) / 1000;
                let dst_ip = f.key.dst_ip.to_string();
                let (geo_cc, geo) = if !f.geo.is_empty() || !f.geo_cc.is_empty() {
                    (f.geo_cc.clone(), f.geo.clone())
                } else {
                    self.resolve_ip_geo(&dst_ip)
                };
                let app_name = if !f.app_name.is_empty() {
                    f.app_name.clone()
                } else {
                    self.resolve_flow_app(f.key.dst_ip, &f.dst_subnet, f.key.dport)
                };
                ActiveFlowView {
                    src_ip: f.key.src_ip.to_string(),
                    dst_ip,
                    dst_subnet: f.dst_subnet.clone(),
                    dport: f.key.dport,
                    sport: f.key.sport,
                    tx_pps: round2(f.tx_pps),
                    rx_pps: round2(f.rx_pps),
                    tx_avg: round2(f.tx_avg),
                    rx_avg: round2(f.rx_avg),
                    rx_tx_ratio: round2(f.rx_tx_ratio),
                    tx_packets: f.tx_packets,
                    rx_packets: f.rx_packets,
                    tx_bytes: f.tx_bytes,
                    rx_bytes: f.rx_bytes,
                    duration_s,
                    is_sibling: f.is_sibling,
                    fast_path: f.fast_path,
                    label: self.lookup_label(&f.dst_subnet, f.key.dport),
                    app_name,
                    geo_cc,
                    geo,
                    ef_tagged: f.ef_tagged,
                }
            })
            .collect();
        // Primary flows first, then newest/highest traffic.
        views.sort_by(|a, b| {
            a.is_sibling
                .cmp(&b.is_sibling)
                .then_with(|| a.dst_subnet.cmp(&b.dst_subnet))
                .then_with(|| a.dport.cmp(&b.dport))
                .then_with(|| a.dst_ip.cmp(&b.dst_ip))
                .then_with(|| a.sport.cmp(&b.sport))
        });
        views
    }

    pub fn recent_sessions(&self, limit: usize) -> Vec<GameSession> {
        self.sessions.iter().take(limit).cloned().collect()
    }

    pub fn learned_sorted(&self) -> Vec<LearnedServer> {
        let mut items = self.learned.clone();
        items.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| b.hits.cmp(&a.hits))
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn set_learned_label(&mut self, id: &str, label: String) -> Option<LearnedServer> {
        let entry = self.learned.iter_mut().find(|e| e.id == id)?;
        entry.label = label;
        Some(entry.clone())
    }

    /// Toggle exclusion on a learned entry. When excluded, immediately removes
    /// any matching active flows and candidates, returning their nft tuples.
    pub fn set_learned_excluded(
        &mut self,
        id: &str,
        excluded: bool,
    ) -> Option<(LearnedServer, Vec<NftFlowTuple>)> {
        let entry = self.learned.iter_mut().find(|e| e.id == id)?;
        entry.excluded = excluded;
        let cloned = entry.clone();
        let mut removed_tuples = Vec::new();
        if excluded {
            let subnet = cloned.subnet.clone();
            let pmin = cloned.port_min;
            let pmax = cloned.port_max;
            let to_remove: Vec<FlowKey> = self
                .active
                .values()
                .filter(|f| f.dst_subnet == subnet && f.key.dport >= pmin && f.key.dport <= pmax)
                .map(|f| f.key)
                .collect();
            for key in to_remove {
                if let Some(flow) = self.active.remove(&key) {
                    removed_tuples.push((flow.key.src_ip, flow.key.dst_ip, flow.key.dport));
                }
            }
            self.candidates.retain(|k, _| {
                !(subnet_24(k.dst_ip) == subnet && k.dport >= pmin && k.dport <= pmax)
            });
        }
        Some((cloned, removed_tuples))
    }

    pub fn delete_learned(&mut self, id: &str) -> bool {
        let before = self.learned.len();
        self.learned.retain(|e| e.id != id);
        self.learned.len() != before
    }

    pub fn clear_sessions(&mut self) -> usize {
        let n = self.sessions.len();
        self.sessions.clear();
        n
    }

    fn is_excluded(&self, subnet: &str, dport: u16) -> bool {
        self.learned
            .iter()
            .any(|e| e.excluded && e.matches(subnet, dport))
    }

    fn is_learned_non_excluded(&self, subnet: &str, dport: u16) -> bool {
        self.learned
            .iter()
            .any(|e| !e.excluded && e.matches(subnet, dport))
    }

    fn lookup_label(&self, subnet: &str, dport: u16) -> String {
        self.learned
            .iter()
            .find(|e| e.matches(subnet, dport) && !e.label.is_empty())
            .map(|e| e.label.clone())
            .unwrap_or_default()
    }

    fn lookup_learned_app_name(&self, subnet: &str, dport: u16) -> String {
        self.learned
            .iter()
            .find(|e| e.matches(subnet, dport) && !e.app_name.is_empty())
            .map(|e| e.app_name.clone())
            .unwrap_or_default()
    }

    /// Process one conntrack snapshot at monotonic timestamp `now_mono_ms` and
    /// wall-clock Unix timestamp `now_unix`.
    pub fn process_snapshot(
        &mut self,
        flows: &[ConntrackUdpFlow],
        config: &RadarConfig,
        now_mono_ms: u64,
        now_unix: u64,
    ) -> TickOutcome {
        let mut outcome = TickOutcome::default();
        if !config.enabled {
            return outcome;
        }

        // Throttled (>= 15s) mtime check on apps.json / app_ips.json.
        let appid_reloaded = self
            .appid
            .as_mut()
            .is_some_and(AppIdMatcher::maybe_reload);
        if appid_reloaded {
            let (l_chg, s_chg) = self.backfill_appid();
            if l_chg {
                outcome.learned_dirty = true;
            }
            if s_chg {
                outcome.sessions_dirty = true;
            }
        }

        let target_set: HashSet<Ipv4Addr> = config
            .target_ips
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();

        // Filter & deduplicate current conntrack flows.
        let mut current: HashMap<FlowKey, ConntrackUdpFlow> = HashMap::new();
        for &flow in flows {
            if !is_private_lan_ipv4(flow.key.src_ip) {
                continue;
            }
            if !target_set.is_empty() && !target_set.contains(&flow.key.src_ip) {
                continue;
            }
            if !is_public_unicast_ipv4(flow.key.dst_ip) {
                continue;
            }
            if is_ignored_dport(flow.key.dport) {
                continue;
            }
            let sub = subnet_24(flow.key.dst_ip);
            if self.is_excluded(&sub, flow.key.dport) {
                continue;
            }
            current
                .entry(flow.key)
                .and_modify(|existing| {
                    if flow.tx_packets + flow.rx_packets > existing.tx_packets + existing.rx_packets
                    {
                        *existing = flow;
                    }
                })
                .or_insert(flow);
        }

        // Compute per-flow deltas against previous tick snapshot.
        let mut deltas: HashMap<FlowKey, FlowDelta> = HashMap::new();
        let mut newly_seen_with_traffic: HashSet<FlowKey> = HashSet::new();

        for (&key, &flow) in &current {
            if let Some(prev) = self.prev_samples.get(&key).copied() {
                if flow.tx_packets >= prev.tx_packets
                    && flow.rx_packets >= prev.rx_packets
                    && flow.tx_bytes >= prev.tx_bytes
                    && flow.rx_bytes >= prev.rx_bytes
                    && now_mono_ms > prev.mono_ms
                {
                    let dt_secs = (now_mono_ms - prev.mono_ms) as f64 / 1000.0;
                    let d_tx_pkts = flow.tx_packets - prev.tx_packets;
                    let d_tx_bytes = flow.tx_bytes - prev.tx_bytes;
                    let d_rx_pkts = flow.rx_packets - prev.rx_packets;
                    let d_rx_bytes = flow.rx_bytes - prev.rx_bytes;
                    let tx_pps = d_tx_pkts as f64 / dt_secs;
                    let rx_pps = d_rx_pkts as f64 / dt_secs;
                    let tx_avg = if d_tx_pkts > 0 {
                        d_tx_bytes as f64 / d_tx_pkts as f64
                    } else {
                        0.0
                    };
                    let rx_avg = if d_rx_pkts > 0 {
                        d_rx_bytes as f64 / d_rx_pkts as f64
                    } else {
                        0.0
                    };
                    let rx_tx_ratio = if d_tx_pkts > 0 {
                        d_rx_pkts as f64 / d_tx_pkts as f64
                    } else {
                        0.0
                    };
                    deltas.insert(
                        key,
                        FlowDelta {
                            d_tx_pkts,
                            d_tx_bytes,
                            d_rx_pkts,
                            d_rx_bytes,
                            tx_pps,
                            rx_pps,
                            tx_avg,
                            rx_avg,
                            rx_tx_ratio,
                            prev_mono_ms: prev.mono_ms,
                        },
                    );
                } else {
                    // Counter reset (reused 4-tuple) or non-advancing clock: reset candidate.
                    self.candidates.remove(&key);
                }
            } else if flow.tx_packets > 0 || flow.rx_packets > 0 {
                newly_seen_with_traffic.insert(key);
            }
        }

        // Update prev_samples to the current filtered conntrack snapshot.
        self.prev_samples.clear();
        for (&key, &flow) in &current {
            self.prev_samples.insert(
                key,
                PrevSample {
                    tx_packets: flow.tx_packets,
                    tx_bytes: flow.tx_bytes,
                    rx_packets: flow.rx_packets,
                    rx_bytes: flow.rx_bytes,
                    mono_ms: now_mono_ms,
                },
            );
        }

        // Remove stale candidates that vanished from conntrack.
        self.candidates.retain(|k, _| current.contains_key(k));

        // Pass 1: Update already-active flows.
        for (&key, active_flow) in &mut self.active {
            if let Some(delta) = deltas.get(&key) {
                if delta.d_tx_pkts > 0 || delta.d_rx_pkts > 0 {
                    active_flow.last_active_mono_ms = now_mono_ms;
                    active_flow.last_active_unix = now_unix;
                    active_flow.tx_pps = delta.tx_pps;
                    active_flow.rx_pps = delta.rx_pps;
                    active_flow.tx_avg = delta.tx_avg;
                    active_flow.rx_avg = delta.rx_avg;
                    active_flow.rx_tx_ratio = delta.rx_tx_ratio;
                    if delta.tx_pps > active_flow.peak_tx_pps {
                        active_flow.peak_tx_pps = delta.tx_pps;
                    }
                    if delta.rx_pps > active_flow.peak_rx_pps {
                        active_flow.peak_rx_pps = delta.rx_pps;
                    }
                    active_flow.tx_packets =
                        active_flow.tx_packets.saturating_add(delta.d_tx_pkts);
                    active_flow.rx_packets =
                        active_flow.rx_packets.saturating_add(delta.d_rx_pkts);
                    active_flow.tx_bytes = active_flow.tx_bytes.saturating_add(delta.d_tx_bytes);
                    active_flow.rx_bytes = active_flow.rx_bytes.saturating_add(delta.d_rx_bytes);
                } else {
                    active_flow.tx_pps = 0.0;
                    active_flow.rx_pps = 0.0;
                }
            }
        }

        // Pass 2: Expire active flows that vanished from conntrack or stayed silent >= 20s.
        let expired_keys: Vec<FlowKey> = self
            .active
            .iter()
            .filter(|(key, flow)| {
                !current.contains_key(key)
                    || now_mono_ms.saturating_sub(flow.last_active_mono_ms)
                        >= self.silence_timeout_ms
            })
            .map(|(k, _)| *k)
            .collect();

        for key in expired_keys {
            if let Some(flow) = self.active.remove(&key) {
                self.finalize_flow(flow, &mut outcome);
            }
        }

        // Pass 3: Classify non-active flows (learned fast-path 1 tick, cold primary 2 ticks).
        let candidate_keys: Vec<FlowKey> = deltas
            .keys()
            .copied()
            .filter(|k| !self.active.contains_key(k))
            .collect();

        for key in candidate_keys {
            let delta = deltas[&key];
            let sub = subnet_24(key.dst_ip);
            let learned_hit = self.is_learned_non_excluded(&sub, key.dport);

            if learned_hit
                && matches_game_shape(
                    delta.tx_pps,
                    delta.rx_pps,
                    delta.tx_avg,
                    delta.rx_avg,
                    delta.rx_tx_ratio,
                    FAST_PATH_MIN_PPS,
                )
            {
                let dt_secs = (now_mono_ms.saturating_sub(delta.prev_mono_ms)) / 1000;
                let started_unix = now_unix.saturating_sub(dt_secs);
                let (geo_cc, geo) = self.resolve_ip_geo(&key.dst_ip.to_string());
                let app_name = self.resolve_flow_app(key.dst_ip, &sub, key.dport);
                self.candidates.remove(&key);
                self.active.insert(
                    key,
                    ActiveFlowState {
                        key,
                        dst_subnet: sub,
                        app_name,
                        geo_cc,
                        geo,
                        started_mono_ms: delta.prev_mono_ms,
                        started_unix,
                        last_active_mono_ms: now_mono_ms,
                        last_active_unix: now_unix,
                        tx_pps: delta.tx_pps,
                        rx_pps: delta.rx_pps,
                        tx_avg: delta.tx_avg,
                        rx_avg: delta.rx_avg,
                        rx_tx_ratio: delta.rx_tx_ratio,
                        peak_tx_pps: delta.tx_pps,
                        peak_rx_pps: delta.rx_pps,
                        tx_packets: delta.d_tx_pkts,
                        rx_packets: delta.d_rx_pkts,
                        tx_bytes: delta.d_tx_bytes,
                        rx_bytes: delta.d_rx_bytes,
                        is_sibling: false,
                        fast_path: true,
                        ef_tagged: false,
                        last_nft_push_ms: None,
                        siblings: HashSet::new(),
                    },
                );
                continue;
            }

            if matches_game_shape(
                delta.tx_pps,
                delta.rx_pps,
                delta.tx_avg,
                delta.rx_avg,
                delta.rx_tx_ratio,
                COLD_MIN_PPS,
            ) {
                let dt_secs = (now_mono_ms.saturating_sub(delta.prev_mono_ms)) / 1000;
                let cand = self.candidates.entry(key).or_insert(CandidateState {
                    consecutive_matches: 0,
                    first_match_mono_ms: delta.prev_mono_ms,
                    first_match_unix: now_unix.saturating_sub(dt_secs),
                    acc_tx_packets: 0,
                    acc_rx_packets: 0,
                    acc_tx_bytes: 0,
                    acc_rx_bytes: 0,
                    peak_tx_pps: 0.0,
                    peak_rx_pps: 0.0,
                });
                cand.consecutive_matches = cand.consecutive_matches.saturating_add(1);
                cand.acc_tx_packets = cand.acc_tx_packets.saturating_add(delta.d_tx_pkts);
                cand.acc_rx_packets = cand.acc_rx_packets.saturating_add(delta.d_rx_pkts);
                cand.acc_tx_bytes = cand.acc_tx_bytes.saturating_add(delta.d_tx_bytes);
                cand.acc_rx_bytes = cand.acc_rx_bytes.saturating_add(delta.d_rx_bytes);
                if delta.tx_pps > cand.peak_tx_pps {
                    cand.peak_tx_pps = delta.tx_pps;
                }
                if delta.rx_pps > cand.peak_rx_pps {
                    cand.peak_rx_pps = delta.rx_pps;
                }

                if cand.consecutive_matches >= COLD_PROMOTE_TICKS {
                    let promoted = self.candidates.remove(&key).expect("candidate exists");
                    let (geo_cc, geo) = self.resolve_ip_geo(&key.dst_ip.to_string());
                    let app_name = self.resolve_flow_app(key.dst_ip, &sub, key.dport);
                    self.active.insert(
                        key,
                        ActiveFlowState {
                            key,
                            dst_subnet: sub,
                            app_name,
                            geo_cc,
                            geo,
                            started_mono_ms: promoted.first_match_mono_ms,
                            started_unix: promoted.first_match_unix,
                            last_active_mono_ms: now_mono_ms,
                            last_active_unix: now_unix,
                            tx_pps: delta.tx_pps,
                            rx_pps: delta.rx_pps,
                            tx_avg: delta.tx_avg,
                            rx_avg: delta.rx_avg,
                            rx_tx_ratio: delta.rx_tx_ratio,
                            peak_tx_pps: promoted.peak_tx_pps,
                            peak_rx_pps: promoted.peak_rx_pps,
                            tx_packets: promoted.acc_tx_packets,
                            rx_packets: promoted.acc_rx_packets,
                            tx_bytes: promoted.acc_tx_bytes,
                            rx_bytes: promoted.acc_rx_bytes,
                            is_sibling: false,
                            fast_path: false,
                            ef_tagged: false,
                            last_nft_push_ms: None,
                            siblings: HashSet::new(),
                        },
                    );
                }
            } else {
                self.candidates.remove(&key);
            }
        }

        // Pass 4: Sibling dual-path auto-promotion.
        // Any active UDP flow from the same src_ip to the same /24 subnet & dport
        // as an active primary flow is automatically promoted as a sibling.
        let primary_groups: Vec<(Ipv4Addr, String, u16, FlowKey)> = self
            .active
            .values()
            .filter(|f| !f.is_sibling)
            .map(|f| (f.key.src_ip, f.dst_subnet.clone(), f.key.dport, f.key))
            .collect();

        if !primary_groups.is_empty() {
            let mut to_promote_siblings: Vec<(FlowKey, String, FlowKey)> = Vec::new();
            for &key in current.keys() {
                if self.active.contains_key(&key) {
                    continue;
                }
                let has_activity = deltas
                    .get(&key)
                    .is_some_and(|d| d.d_tx_pkts > 0 || d.d_rx_pkts > 0)
                    || newly_seen_with_traffic.contains(&key);
                if !has_activity {
                    continue;
                }
                let sub = subnet_24(key.dst_ip);
                if let Some((_, _, _, primary_key)) = primary_groups
                    .iter()
                    .find(|(src, psub, dp, _)| *src == key.src_ip && *psub == sub && *dp == key.dport)
                {
                    to_promote_siblings.push((key, sub, *primary_key));
                }
            }

            for (sib_key, sub, primary_key) in to_promote_siblings {
                self.candidates.remove(&sib_key);
                if let Some(primary) = self.active.get_mut(&primary_key) {
                    primary.siblings.insert(sib_key);
                }
                let (tx_pps, rx_pps, tx_avg, rx_avg, rx_tx_ratio, tx_pkts, rx_pkts, tx_bytes, rx_bytes) =
                    if let Some(d) = deltas.get(&sib_key) {
                        (
                            d.tx_pps,
                            d.rx_pps,
                            d.tx_avg,
                            d.rx_avg,
                            d.rx_tx_ratio,
                            d.d_tx_pkts,
                            d.d_rx_pkts,
                            d.d_tx_bytes,
                            d.d_rx_bytes,
                        )
                    } else if let Some(raw) = current.get(&sib_key) {
                        let tx_avg = if raw.tx_packets > 0 {
                            raw.tx_bytes as f64 / raw.tx_packets as f64
                        } else {
                            0.0
                        };
                        let rx_avg = if raw.rx_packets > 0 {
                            raw.rx_bytes as f64 / raw.rx_packets as f64
                        } else {
                            0.0
                        };
                        let ratio = if raw.tx_packets > 0 {
                            raw.rx_packets as f64 / raw.tx_packets as f64
                        } else {
                            0.0
                        };
                        (
                            0.0,
                            0.0,
                            tx_avg,
                            rx_avg,
                            ratio,
                            raw.tx_packets,
                            raw.rx_packets,
                            raw.tx_bytes,
                            raw.rx_bytes,
                        )
                    } else {
                        (0.0, 0.0, 0.0, 0.0, 0.0, 0, 0, 0, 0)
                    };

                let (geo_cc, geo) = self.resolve_ip_geo(&sib_key.dst_ip.to_string());
                let app_name = self.resolve_flow_app(sib_key.dst_ip, &sub, sib_key.dport);
                self.active.insert(
                    sib_key,
                    ActiveFlowState {
                        key: sib_key,
                        dst_subnet: sub,
                        app_name,
                        geo_cc,
                        geo,
                        started_mono_ms: now_mono_ms,
                        started_unix: now_unix,
                        last_active_mono_ms: now_mono_ms,
                        last_active_unix: now_unix,
                        tx_pps,
                        rx_pps,
                        tx_avg,
                        rx_avg,
                        rx_tx_ratio,
                        peak_tx_pps: tx_pps,
                        peak_rx_pps: rx_pps,
                        tx_packets: tx_pkts,
                        rx_packets: rx_pkts,
                        tx_bytes,
                        rx_bytes,
                        is_sibling: true,
                        fast_path: false,
                        ef_tagged: false,
                        last_nft_push_ms: None,
                        siblings: HashSet::new(),
                    },
                );
            }
        }

        // Pass 5: Collect active flows that need nft upsert (new or >= 30s since last refresh).
        if config.auto_tag_ef {
            let mut seen = HashSet::new();
            for flow in self.active.values() {
                let needs_push = match flow.last_nft_push_ms {
                    None => true,
                    Some(last) => now_mono_ms.saturating_sub(last) >= FLOW_REFRESH_MS,
                };
                if needs_push {
                    let tuple = (flow.key.src_ip, flow.key.dst_ip, flow.key.dport);
                    if seen.insert(tuple) {
                        outcome.flows_to_tag.push(tuple);
                    }
                }
            }
        }

        outcome
    }

    fn finalize_flow(&mut self, flow: ActiveFlowState, outcome: &mut TickOutcome) {
        if flow.is_sibling {
            return;
        }
        let duration_s = flow
            .last_active_mono_ms
            .saturating_sub(flow.started_mono_ms)
            / 1000;
        if duration_s < self.min_session_duration_s {
            return;
        }

        let tx_avg = if flow.tx_packets > 0 {
            round2(flow.tx_bytes as f64 / flow.tx_packets as f64)
        } else {
            round2(flow.tx_avg)
        };
        let rx_avg = if flow.rx_packets > 0 {
            round2(flow.rx_bytes as f64 / flow.rx_packets as f64)
        } else {
            round2(flow.rx_avg)
        };
        let ended_at = flow
            .last_active_unix
            .max(flow.started_unix.saturating_add(duration_s));
        let label = self.lookup_label(&flow.dst_subnet, flow.key.dport);
        let app_name = if !flow.app_name.is_empty() {
            flow.app_name.clone()
        } else {
            self.resolve_flow_app(flow.key.dst_ip, &flow.dst_subnet, flow.key.dport)
        };
        let dst_ip_str = flow.key.dst_ip.to_string();
        let (geo_cc, geo) = if !flow.geo.is_empty() || !flow.geo_cc.is_empty() {
            (flow.geo_cc.clone(), flow.geo.clone())
        } else {
            self.resolve_ip_geo(&dst_ip_str)
        };

        self.session_seq = self.session_seq.saturating_add(1);
        let session = GameSession {
            id: format!("sess_{}_{}", flow.started_unix, self.session_seq),
            src_ip: flow.key.src_ip.to_string(),
            dst_ip: dst_ip_str,
            dst_subnet: flow.dst_subnet.clone(),
            dport: flow.key.dport,
            label,
            app_name: app_name.clone(),
            geo_cc: geo_cc.clone(),
            geo: geo.clone(),
            started_at: flow.started_unix,
            ended_at,
            duration_s,
            peak_tx_pps: round2(flow.peak_tx_pps),
            peak_rx_pps: round2(flow.peak_rx_pps),
            tx_avg,
            rx_avg,
            tx_packets: flow.tx_packets,
            rx_packets: flow.rx_packets,
            tx_bytes: flow.tx_bytes,
            rx_bytes: flow.rx_bytes,
            sibling_count: flow.siblings.len() as u32,
            ef_tagged: flow.ef_tagged,
        };

        self.sessions.insert(0, session);
        if self.sessions.len() > MAX_SESSIONS {
            self.sessions.truncate(MAX_SESSIONS);
        }
        outcome.sessions_dirty = true;

        self.upsert_learned(
            &flow.dst_subnet,
            flow.key.dport,
            ended_at,
            tx_avg,
            rx_avg,
            &geo_cc,
            &geo,
            &app_name,
        );
        outcome.learned_dirty = true;
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_learned(
        &mut self,
        subnet: &str,
        dport: u16,
        now_unix: u64,
        sample_tx_avg: f64,
        sample_rx_avg: f64,
        fallback_cc: &str,
        fallback_geo: &str,
        fallback_app: &str,
    ) {
        let (resolved_cc, resolved_geo) = {
            let (sub_cc, sub_geo) = self.resolve_subnet_geo(subnet);
            (
                if !sub_cc.is_empty() {
                    sub_cc
                } else {
                    fallback_cc.to_string()
                },
                if !sub_geo.is_empty() {
                    sub_geo
                } else {
                    fallback_geo.to_string()
                },
            )
        };
        let resolved_app = {
            let sub_app = self.resolve_subnet_app(subnet);
            if !sub_app.is_empty() {
                sub_app
            } else {
                fallback_app.to_string()
            }
        };

        // Find the closest non-excluded entry on the same /24 within 2000 ports.
        let mut best_idx: Option<(usize, u16)> = None;
        for (idx, entry) in self.learned.iter().enumerate() {
            if entry.excluded || entry.subnet != subnet {
                continue;
            }
            let dist = if dport < entry.port_min {
                entry.port_min - dport
            } else {
                dport.saturating_sub(entry.port_max)
            };
            if dist <= LEARNED_PORT_MERGE_WINDOW {
                match best_idx {
                    Some((_, best_dist)) if dist >= best_dist => {}
                    _ => best_idx = Some((idx, dist)),
                }
            }
        }

        if let Some((idx, _)) = best_idx {
            let entry = &mut self.learned[idx];
            let prev_hits = entry.hits;
            entry.hits = entry.hits.saturating_add(1);
            entry.last_seen = now_unix.max(entry.last_seen);
            if dport < entry.port_min {
                entry.port_min = dport;
            }
            if dport > entry.port_max {
                entry.port_max = dport;
            }
            if entry.app_name.is_empty() && !resolved_app.is_empty() {
                entry.app_name = resolved_app;
            }
            if entry.geo_cc.is_empty() && !resolved_cc.is_empty() {
                entry.geo_cc = resolved_cc;
            }
            if entry.geo.is_empty() && !resolved_geo.is_empty() {
                entry.geo = resolved_geo;
            }
            let total = entry.hits as f64;
            entry.sample_tx_avg =
                round2((entry.sample_tx_avg * prev_hits as f64 + sample_tx_avg) / total);
            entry.sample_rx_avg =
                round2((entry.sample_rx_avg * prev_hits as f64 + sample_rx_avg) / total);
            return;
        }

        // Evict oldest entry if at capacity (preferring unlabeled, non-excluded).
        if self.learned.len() >= MAX_LEARNED {
            let evict_idx = self
                .learned
                .iter()
                .enumerate()
                .filter(|(_, e)| e.label.is_empty() && !e.excluded)
                .min_by_key(|(_, e)| (e.last_seen, e.hits))
                .or_else(|| {
                    self.learned
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| (e.last_seen, e.hits))
                })
                .map(|(i, _)| i);
            if let Some(i) = evict_idx {
                self.learned.remove(i);
            }
        }

        let id = self.make_learned_id(subnet, dport);
        self.learned.push(LearnedServer {
            id,
            subnet: subnet.to_string(),
            port_min: dport,
            port_max: dport,
            label: String::new(),
            app_name: resolved_app,
            geo_cc: resolved_cc,
            geo: resolved_geo,
            excluded: false,
            hits: 1,
            first_seen: now_unix,
            last_seen: now_unix,
            sample_tx_avg: round2(sample_tx_avg),
            sample_rx_avg: round2(sample_rx_avg),
        });
    }

    fn make_learned_id(&self, subnet: &str, dport: u16) -> String {
        let base_sub = subnet
            .strip_suffix("/24")
            .unwrap_or(subnet)
            .replace('.', "-");
        let base = format!("{base_sub}_{dport}");
        if !self.learned.iter().any(|e| e.id == base) {
            return base;
        }
        let mut suffix = 2u32;
        loop {
            let candidate = format!("{base}_{suffix}");
            if !self.learned.iter().any(|e| e.id == candidate) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ct_line(
        src: &str,
        dst: &str,
        ports: (u16, u16),
        tx: (u64, u64),
        rx: (u64, u64),
    ) -> String {
        let (sport, dport) = ports;
        let (tx_pkts, tx_bytes) = tx;
        let (rx_pkts, rx_bytes) = rx;
        format!(
            "ipv4     2 udp      17 179 src={src} dst={dst} sport={sport} dport={dport} \
             packets={tx_pkts} bytes={tx_bytes} src={dst} dst=112.64.10.20 sport={dport} \
             dport={sport} packets={rx_pkts} bytes={rx_bytes} [ASSURED] mark=0 zone=0 use=2"
        )
    }

    #[test]
    fn parses_nf_conntrack_udp_lines_and_ignores_non_udp() {
        let sample = format!(
            "{}\n\
             ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.105 dst=1.1.1.1 sport=40000 dport=443 packets=100 bytes=50000 src=1.1.1.1 dst=112.64.10.20 sport=443 dport=40000 packets=200 bytes=200000 [ASSURED] mark=0 use=2\n\
             ipv6    10 udp      17 30 src=fe80::1 dst=ff02::1 sport=5353 dport=5353 packets=5 bytes=500 src=ff02::1 dst=fe80::1 sport=5353 dport=5353 packets=5 bytes=500 mark=0 use=2\n\
             ipv4     2 udp      17 29 src=192.168.1.105 dst=60.29.247.143 sport=54322 dport=50508 packets=12 bytes=1056 [UNREPLIED] src=60.29.247.143 dst=112.64.10.20 sport=50508 dport=54322 packets=10 bytes=1400 mark=0x10 use=2\n",
            mk_ct_line("192.168.1.105", "60.29.247.15", (54321, 50508), (440, 38720), (520, 93600))
        );
        let flows = parse_conntrack_udp(&sample);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].key.src_ip, Ipv4Addr::new(192, 168, 1, 105));
        assert_eq!(flows[0].key.dst_ip, Ipv4Addr::new(60, 29, 247, 15));
        assert_eq!(flows[0].key.sport, 54321);
        assert_eq!(flows[0].key.dport, 50508);
        assert_eq!(flows[0].tx_packets, 440);
        assert_eq!(flows[0].rx_bytes, 93600);
        assert_eq!(flows[0].mark, Some(0));
        assert_eq!(flows[1].mark, Some(0x10));
    }

    #[test]
    fn ip_and_port_filters_work() {
        assert!(is_private_lan_ipv4(Ipv4Addr::new(192, 168, 1, 105)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(172, 16, 0, 2)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(172, 32, 0, 2)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(60, 29, 247, 15)));

        assert!(is_public_unicast_ipv4(Ipv4Addr::new(60, 29, 247, 15)));
        assert!(is_public_unicast_ipv4(Ipv4Addr::new(153, 3, 246, 150)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(224, 0, 0, 251)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(!is_public_unicast_ipv4(Ipv4Addr::new(0, 0, 0, 0)));

        for &p in &[53, 67, 68, 123, 443, 500, 1900, 4500, 5353] {
            assert!(is_ignored_dport(p));
        }
        assert!(!is_ignored_dport(50508));
        assert!(!is_ignored_dport(40410));
    }

    #[test]
    fn replays_hok_match1_match2_siblings_and_rejects_p2p_and_5010_probes() {
        let mut engine = RadarEngine::default();
        let cfg = RadarConfig::default();

        // Build multi-tick replay with:
        // - HoK Match #1 primary: 60.29.247.15:50508 (22 tx pps @ 88B, 26 rx pps @ 180B)
        // - HoK Match #1 sibling: 60.29.247.143:50508 (3 tx pps @ 72B, 3 rx pps @ 120B)
        // - HoK Match #2 primary: 153.3.246.150:40410 (18 tx pps @ 95B, 24 rx pps @ 230B)
        // - HoK Match #2 2nd sport sibling: 153.3.246.150:40410 sport=61201
        // - P2P download #1: 58.241.116.213:44332 (15 tx pps @ 64B, 120 rx pps @ 1320B) -> REJECT
        // - P2P download #2: 117.189.12.8:13455 (30 tx pps @ 1280B, 25 rx pps @ 1180B) -> REJECT
        // - :5010 probe: 58.144.206.182:5010 (2 tx pps @ 60B, 2 rx pps @ 64B) -> REJECT
        // - QUIC noise: 1.1.1.1:443 (20 pps @ 100B) -> IGNORED PORT
        let build_tick = |t: u64| -> Vec<ConntrackUdpFlow> {
            let lines = [
                mk_ct_line("192.168.1.105", "60.29.247.15", (54321, 50508), (100 + t * 44, 8800 + t * 3872), (120 + t * 52, 21600 + t * 9360)),
                mk_ct_line("192.168.1.105", "60.29.247.143", (54322, 50508), (10 + t * 6, 720 + t * 432), (10 + t * 6, 1200 + t * 720)),
                mk_ct_line("192.168.1.105", "153.3.246.150", (61200, 40410), (50 + t * 36, 4750 + t * 3420), (60 + t * 48, 13800 + t * 11040)),
                mk_ct_line("192.168.1.105", "153.3.246.150", (61201, 40410), (4 + t * 4, 280 + t * 280), (4 + t * 4, 400 + t * 400)),
                mk_ct_line("192.168.1.105", "58.241.116.213", (51000, 44332), (20 + t * 30, 1280 + t * 1920), (100 + t * 240, 132000 + t * 316800)),
                mk_ct_line("192.168.1.105", "117.189.12.8", (51001, 13455), (20 + t * 60, 25600 + t * 76800), (20 + t * 50, 23600 + t * 59000)),
                mk_ct_line("192.168.1.105", "58.144.206.182", (51002, 5010), (10 + t * 4, 600 + t * 240), (10 + t * 4, 640 + t * 256)),
                mk_ct_line("192.168.1.105", "1.1.1.1", (51003, 443), (10 + t * 40, 1000 + t * 4000), (10 + t * 40, 1000 + t * 4000)),
            ]
            .join("\n");
            parse_conntrack_udp(&lines)
        };

        let base_unix = 1_700_000_000u64;

        // Tick 0 (t=0s): baseline only
        let out0 = engine.process_snapshot(&build_tick(0), &cfg, 0, base_unix);
        assert_eq!(engine.active_count(), 0);
        assert!(out0.flows_to_tag.is_empty());

        // Tick 1 (t=2s): 1st consecutive cold match -> not yet promoted
        let out1 = engine.process_snapshot(&build_tick(1), &cfg, 2_000, base_unix + 2);
        assert_eq!(engine.active_count(), 0);
        assert!(out1.flows_to_tag.is_empty());

        // Tick 2 (t=4s): 2nd consecutive cold match -> BOTH primaries AND BOTH siblings promoted!
        let out2 = engine.process_snapshot(&build_tick(2), &cfg, 4_000, base_unix + 4);
        assert_eq!(engine.active_count(), 4);
        let views = engine.active_flow_views(4_000);
        assert_eq!(views.len(), 4);

        // Verify primaries
        let m1_primary = views.iter().find(|v| v.dst_ip == "60.29.247.15" && v.dport == 50508).unwrap();
        assert!(!m1_primary.is_sibling);
        assert!(!m1_primary.fast_path);
        assert_eq!(m1_primary.tx_pps, 22.0);
        assert_eq!(m1_primary.rx_pps, 26.0);

        let m2_primary = views.iter().find(|v| v.dst_ip == "153.3.246.150" && v.sport == 61200).unwrap();
        assert!(!m2_primary.is_sibling);
        assert_eq!(m2_primary.dport, 40410);

        // Verify siblings
        let m1_sib = views.iter().find(|v| v.dst_ip == "60.29.247.143" && v.dport == 50508).unwrap();
        assert!(m1_sib.is_sibling);
        let m2_sib = views.iter().find(|v| v.dst_ip == "153.3.246.150" && v.sport == 61201).unwrap();
        assert!(m2_sib.is_sibling);

        // Verify P2P downloads, :5010 probe, and QUIC :443 were strictly rejected!
        for rejected_ip in ["58.241.116.213", "117.189.12.8", "58.144.206.182", "1.1.1.1"] {
            assert!(
                !views.iter().any(|v| v.dst_ip == rejected_ip),
                "unexpected promotion of {rejected_ip}"
            );
        }

        // Verify nft tagging request emitted for all 3 unique (src, dst, dport) tuples
        assert_eq!(out2.flows_to_tag.len(), 3);
        engine.mark_flows_tagged(&out2.flows_to_tag, 4_000);

        // Run ticks 3..=18 (up to t=36s) so duration >= 30s
        for step in 3..=18u64 {
            let out = engine.process_snapshot(
                &build_tick(step),
                &cfg,
                step * 2_000,
                base_unix + step * 2,
            );
            // Should NOT re-push nft before 30s refresh (t=34s is step 17)
            if step < 17 {
                assert!(out.flows_to_tag.is_empty(), "step {step} pushed nft too early");
            } else if step == 17 {
                assert_eq!(out.flows_to_tag.len(), 3, "step 17 should refresh nft after 30s");
                engine.mark_flows_tagged(&out.flows_to_tag, step * 2_000);
            }
        }

        // Now flows vanish from conntrack at t=38s -> sessions finalized & servers learned!
        let end_out = engine.process_snapshot(&[], &cfg, 38_000, base_unix + 38);
        assert_eq!(engine.active_count(), 0);
        assert!(end_out.sessions_dirty);
        assert!(end_out.learned_dirty);
        assert_eq!(engine.sessions().len(), 2);
        assert_eq!(engine.learned().len(), 2);

        let m1_sess = engine
            .sessions()
            .iter()
            .find(|s| s.dst_subnet == "60.29.247.0/24")
            .unwrap();
        assert_eq!(m1_sess.sibling_count, 1);
        assert!(m1_sess.ef_tagged);
        assert!(m1_sess.duration_s >= 30);

        let m2_sess = engine
            .sessions()
            .iter()
            .find(|s| s.dst_subnet == "153.3.246.0/24")
            .unwrap();
        assert_eq!(m2_sess.sibling_count, 1);
        assert!(m2_sess.ef_tagged);

        // Learned fast-path test: new match to 60.29.247.99:50508 at lighter rate (5 pps)
        // must promote on TICK #1 (~2s) instead of waiting for 2 ticks!
        let fast_t0 = parse_conntrack_udp(&mk_ct_line(
            "192.168.1.105", "60.29.247.99", (59000, 50508), (10, 800), (10, 1600),
        ));
        let fast_t1 = parse_conntrack_udp(&mk_ct_line(
            "192.168.1.105", "60.29.247.99", (59000, 50508), (20, 1600), (22, 3520),
        ));
        engine.process_snapshot(&fast_t0, &cfg, 100_000, base_unix + 100);
        assert_eq!(engine.active_count(), 0);
        engine.process_snapshot(&fast_t1, &cfg, 102_000, base_unix + 102);
        assert_eq!(engine.active_count(), 1);
        let fast_view = &engine.active_flow_views(102_000)[0];
        assert!(fast_view.fast_path);
        assert_eq!(fast_view.dst_ip, "60.29.247.99");

        // User exclusion removes the active flow immediately and blocks re-detection
        let learned_id = engine
            .learned()
            .iter()
            .find(|l| l.subnet == "60.29.247.0/24")
            .unwrap()
            .id
            .clone();
        let (excl_item, removed) = engine.set_learned_excluded(&learned_id, true).unwrap();
        assert!(excl_item.excluded);
        assert_eq!(removed.len(), 1);
        assert_eq!(engine.active_count(), 0);

        // Further traffic to excluded subnet/port must NOT be promoted
        let fast_t2 = parse_conntrack_udp(&mk_ct_line(
            "192.168.1.105", "60.29.247.99", (59000, 50508), (70, 5600), (80, 12800),
        ));
        engine.process_snapshot(&fast_t2, &cfg, 104_000, base_unix + 104);
        assert_eq!(engine.active_count(), 0);
    }

    #[test]
    fn silence_timeout_finalizes_session_and_expands_learned_port_range() {
        let mut engine = RadarEngine::default();
        engine.set_min_session_duration_s(6);
        let cfg = RadarConfig::default();
        let base_unix = 1_700_001_000u64;

        // First match on 60.29.247.15:50508 (t=0..10s, then silent until t=30s)
        for step in 0..=5u64 {
            let ct = parse_conntrack_udp(&mk_ct_line(
                "192.168.1.105",
                "60.29.247.15",
                (55000, 50508),
                (step * 40, step * 3200),
                (step * 44, step * 7040),
            ));
            engine.process_snapshot(&ct, &cfg, step * 2_000, base_unix + step * 2);
        }
        assert_eq!(engine.active_count(), 1);

        // Stay present in conntrack with 0 delta for 18s (t=28s) -> still active
        let frozen = parse_conntrack_udp(&mk_ct_line(
            "192.168.1.105",
            "60.29.247.15",
            (55000, 50508),
            (200, 16000),
            (220, 35200),
        ));
        engine.process_snapshot(&frozen, &cfg, 28_000, base_unix + 28);
        assert_eq!(engine.active_count(), 1);

        // At t=30s (20s silent since t=10s) -> finalized!
        let out = engine.process_snapshot(&frozen, &cfg, 30_000, base_unix + 30);
        assert_eq!(engine.active_count(), 0);
        assert!(out.sessions_dirty);
        assert!(out.learned_dirty);
        assert_eq!(engine.learned().len(), 1);
        assert_eq!(engine.learned()[0].port_min, 50508);
        assert_eq!(engine.learned()[0].port_max, 50508);

        // Second match on same /24 at port 51200 (within 2000 ports) merges range
        for step in 0..=4u64 {
            let ct = parse_conntrack_udp(&mk_ct_line(
                "192.168.1.105",
                "60.29.247.88",
                (55001, 51200),
                (step * 40, step * 3200),
                (step * 44, step * 7040),
            ));
            engine.process_snapshot(&ct, &cfg, 40_000 + step * 2_000, base_unix + 40 + step * 2);
        }
        engine.process_snapshot(&[], &cfg, 50_000, base_unix + 50);
        assert_eq!(engine.learned().len(), 1);
        assert_eq!(engine.learned()[0].hits, 2);
        assert_eq!(engine.learned()[0].port_min, 50508);
        assert_eq!(engine.learned()[0].port_max, 51200);
    }

    #[test]
    fn target_ips_filter_restricts_watched_lan_clients() {
        let mut engine = RadarEngine::default();
        let cfg = RadarConfig {
            target_ips: vec!["192.168.1.200".to_string()],
            ..RadarConfig::default()
        };
        let base_unix = 1_700_002_000u64;
        for step in 0..=3u64 {
            let lines = format!(
                "{}\n{}",
                mk_ct_line("192.168.1.105", "60.29.247.15", (55000, 50508), (step * 40, step * 3200), (step * 44, step * 7040)),
                mk_ct_line("192.168.1.200", "153.3.246.150", (55001, 40410), (step * 40, step * 3200), (step * 44, step * 7040)),
            );
            let flows = parse_conntrack_udp(&lines);
            engine.process_snapshot(&flows, &cfg, step * 2_000, base_unix + step * 2);
        }
        let views = engine.active_flow_views(6_000);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].src_ip, "192.168.1.200");
    }

    #[test]
    fn format_geo_compact_handles_cn_sar_overseas_and_noise() {
        // China mainland v3 & v2
        assert_eq!(
            format_geo_compact(Some("中国|江苏省|南京市|电信|CN")),
            ("CN".to_string(), "江苏·南京 电信".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("中国|0|江苏省|0|电信")),
            ("CN".to_string(), "江苏 电信".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("中国|天津市|天津市|联通|CN")),
            ("CN".to_string(), "天津 联通".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("中国|广西壮族自治区|南宁市|移动|CN")),
            ("CN".to_string(), "广西·南宁 移动".to_string())
        );

        // HK / MO / TW (both v3 ISO and v2 without ISO)
        assert_eq!(
            format_geo_compact(Some("中国|香港|香港|0|HK")),
            ("HK".to_string(), "香港".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("中国|0|香港|香港|0")),
            ("HK".to_string(), "香港".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("中国|香港|香港|Cloudflare|HK")),
            ("HK".to_string(), "香港 Cloudflare".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("中国|台湾省|台北市|中华电信|TW")),
            ("TW".to_string(), "台湾·台北 中华电信".to_string())
        );

        // Overseas
        assert_eq!(
            format_geo_compact(Some("日本|东京都|东京|0|JP")),
            ("JP".to_string(), "日本 东京".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("美国|0|0|Cloudflare|US")),
            ("US".to_string(), "美国 Cloudflare".to_string())
        );
        assert_eq!(
            format_geo_compact(Some("新加坡|0|0|0|SG")),
            ("SG".to_string(), "新加坡".to_string())
        );

        // Noise / private / empty
        assert_eq!(format_geo_compact(None), (String::new(), String::new()));
        assert_eq!(format_geo_compact(Some("")), (String::new(), String::new()));
        assert_eq!(
            format_geo_compact(Some("0|0|0|内网IP|0")),
            (String::new(), String::new())
        );
        assert_eq!(
            format_geo_compact(Some("内网IP|0|0|内网IP|0")),
            (String::new(), String::new())
        );
    }

    #[test]
    fn subnet_sample_ip_and_geo_serde_defaults_work() {
        assert_eq!(
            subnet_sample_ip("60.29.247.0/24").as_deref(),
            Some("60.29.247.1")
        );
        assert_eq!(
            subnet_sample_ip("153.3.246.150/32").as_deref(),
            Some("153.3.246.150")
        );
        assert_eq!(subnet_sample_ip("not-a-subnet"), None);

        // Legacy learned.json without geo_cc/geo deserializes cleanly via #[serde(default)]
        let legacy_learned: LearnedServer = serde_json::from_str(
            r#"{
                "id": "60-29-247-0_50508",
                "subnet": "60.29.247.0/24",
                "port_min": 50508,
                "port_max": 50508,
                "hits": 2,
                "first_seen": 1700000000,
                "last_seen": 1700000500,
                "sample_tx_avg": 88.0,
                "sample_rx_avg": 180.0
            }"#,
        )
        .expect("legacy learned deserializes");
        assert_eq!(legacy_learned.app_name, "");
        assert_eq!(legacy_learned.geo_cc, "");
        assert_eq!(legacy_learned.geo, "");

        let legacy_sess: GameSession = serde_json::from_str(
            r#"{
                "id": "sess_1",
                "src_ip": "192.168.1.105",
                "dst_ip": "60.29.247.15",
                "dst_subnet": "60.29.247.0/24",
                "dport": 50508,
                "started_at": 1700000000,
                "ended_at": 1700000600,
                "duration_s": 600,
                "peak_tx_pps": 25.0,
                "peak_rx_pps": 30.0,
                "tx_avg": 88.0,
                "rx_avg": 180.0,
                "tx_packets": 1000,
                "rx_packets": 1200,
                "tx_bytes": 88000,
                "rx_bytes": 216000,
                "sibling_count": 0,
                "ef_tagged": true
            }"#,
        )
        .expect("legacy session deserializes");
        assert_eq!(legacy_sess.app_name, "");
        assert_eq!(legacy_sess.geo_cc, "");
        assert_eq!(legacy_sess.geo, "");
    }

    /// Build a synthetic ip2region v3 IPv4 `.xdb` fixture for deterministic offline tests.
    fn build_test_xdb_v4(path: &std::path::Path, rows: &[([u8; 4], [u8; 4], &str)]) {
        use std::io::Write;
        use zora_geoip::{xdb, HEADER_LEN};

        let mut hdr = vec![0u8; HEADER_LEN];
        hdr[0..2].copy_from_slice(&3u16.to_le_bytes());
        hdr[4..8].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        hdr[16..18].copy_from_slice(&4u16.to_le_bytes());

        let vec_len = 65536 * xdb::VEC_ENTRY_SIZE;
        let data_base = HEADER_LEN + vec_len;

        let mut data_blob: Vec<u8> = Vec::new();
        let mut buckets: HashMap<usize, Vec<(u32, u32, u16, u32)>> = HashMap::new();
        for (s, e, region) in rows {
            let d_ptr = (data_base + data_blob.len()) as u32;
            let reg_bytes = region.as_bytes();
            data_blob.extend_from_slice(reg_bytes);
            let bk = (s[0] as usize) * 256 + (s[1] as usize);
            buckets.entry(bk).or_default().push((
                u32::from_be_bytes(*s),
                u32::from_be_bytes(*e),
                reg_bytes.len() as u16,
                d_ptr,
            ));
        }

        let mut vec_buf = vec![0u8; vec_len];
        let mut seg_blob: Vec<u8> = Vec::new();
        let seg_base = data_base + data_blob.len();
        for (bk, mut list) in buckets {
            list.sort_by_key(|it| it.0);
            let s_ptr = (seg_base + seg_blob.len()) as u32;
            for (s_u32, e_u32, d_len, d_ptr) in list {
                seg_blob.extend_from_slice(&s_u32.to_le_bytes());
                seg_blob.extend_from_slice(&e_u32.to_le_bytes());
                seg_blob.extend_from_slice(&d_len.to_le_bytes());
                seg_blob.extend_from_slice(&d_ptr.to_le_bytes());
            }
            let e_ptr = (seg_base + seg_blob.len() - xdb::SEG_SIZE_V4) as u32;
            let off = bk * xdb::VEC_ENTRY_SIZE;
            vec_buf[off..off + 4].copy_from_slice(&s_ptr.to_le_bytes());
            vec_buf[off + 4..off + 8].copy_from_slice(&e_ptr.to_le_bytes());
        }

        let mut fh = std::fs::File::create(path).unwrap();
        fh.write_all(&hdr).unwrap();
        fh.write_all(&vec_buf).unwrap();
        fh.write_all(&data_blob).unwrap();
        fh.write_all(&seg_blob).unwrap();
    }

    #[test]
    fn geoip_resolves_active_sessions_learned_and_backfills_legacy_entries() {
        let dir = std::env::temp_dir().join(format!(
            "zora-game-radar-geo-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let xdb_path = dir.join("ip2region_v4.xdb");
        build_test_xdb_v4(
            &xdb_path,
            &[
                ([60, 29, 247, 0], [60, 29, 247, 255], "中国|天津市|天津市|联通|CN"),
                ([153, 3, 246, 0], [153, 3, 246, 255], "中国|江苏省|南京市|电信|CN"),
            ],
        );

        let mgr = Arc::new(GeoIpManager::new(zora_geoip::GeoIpConfig {
            cfg_file: dir.join("geoip.json"),
            managed_dir: dir.join("ipdb"),
            dl_status_file: dir.join("dl.json"),
            v4_candidates: vec![xdb_path],
            v6_candidates: vec![],
            overlay_path: dir.clone(),
        }));

        // Seed legacy learned + session with empty geo_cc/geo -> backfill_geo populates both!
        let legacy_learned = vec![LearnedServer {
            id: "60-29-247-0_50508".into(),
            subnet: "60.29.247.0/24".into(),
            port_min: 50508,
            port_max: 50508,
            label: "HoK".into(),
            app_name: String::new(),
            geo_cc: String::new(),
            geo: String::new(),
            excluded: false,
            hits: 1,
            first_seen: 1_700_000_000,
            last_seen: 1_700_000_100,
            sample_tx_avg: 88.0,
            sample_rx_avg: 180.0,
        }];
        let legacy_sessions = vec![GameSession {
            id: "sess_legacy".into(),
            src_ip: "192.168.1.105".into(),
            dst_ip: "60.29.247.15".into(),
            dst_subnet: "60.29.247.0/24".into(),
            dport: 50508,
            label: "HoK".into(),
            app_name: String::new(),
            geo_cc: String::new(),
            geo: String::new(),
            started_at: 1_700_000_000,
            ended_at: 1_700_000_100,
            duration_s: 100,
            peak_tx_pps: 22.0,
            peak_rx_pps: 26.0,
            tx_avg: 88.0,
            rx_avg: 180.0,
            tx_packets: 1000,
            rx_packets: 1200,
            tx_bytes: 88000,
            rx_bytes: 216000,
            sibling_count: 0,
            ef_tagged: true,
        }];

        let mut engine = RadarEngine::new(legacy_learned, legacy_sessions).with_geoip(mgr);
        engine.set_min_session_duration_s(6);
        let (l_chg, s_chg) = engine.backfill_geo();
        assert!(l_chg);
        assert!(s_chg);
        assert_eq!(engine.learned()[0].geo_cc, "CN");
        assert_eq!(engine.learned()[0].geo, "天津 联通");
        assert_eq!(engine.sessions()[0].geo_cc, "CN");
        assert_eq!(engine.sessions()[0].geo, "天津 联通");

        // Live match to 153.3.246.150 resolves geo on ActiveFlowView, GameSession, and LearnedServer
        let cfg = RadarConfig::default();
        let base_unix = 1_700_005_000u64;
        for step in 0..=5u64 {
            let ct = parse_conntrack_udp(&mk_ct_line(
                "192.168.1.105",
                "153.3.246.150",
                (61200, 40410),
                (step * 40, step * 3600),
                (step * 48, step * 9600),
            ));
            engine.process_snapshot(&ct, &cfg, step * 2_000, base_unix + step * 2);
        }
        let views = engine.active_flow_views(10_000);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].geo_cc, "CN");
        assert_eq!(views[0].geo, "江苏·南京 电信");

        engine.process_snapshot(&[], &cfg, 12_000, base_unix + 12);
        let new_sess = &engine.sessions()[0];
        assert_eq!(new_sess.dst_ip, "153.3.246.150");
        assert_eq!(new_sess.geo_cc, "CN");
        assert_eq!(new_sess.geo, "江苏·南京 电信");

        let new_learned = engine
            .learned()
            .iter()
            .find(|l| l.subnet == "153.3.246.0/24")
            .unwrap();
        assert_eq!(new_learned.geo_cc, "CN");
        assert_eq!(new_learned.geo, "江苏·南京 电信");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn appid_matcher_parses_apps_and_app_ips_exact_cidr_unambiguous_and_ambiguous_slash24() {
        let dir = std::env::temp_dir().join(format!(
            "zora-game-radar-appid-parse-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Missing files degrade silently to empty matcher.
        let empty = AppIdMatcher::new(dir.join("missing-apps.json"), dir.join("missing-ips.json"));
        assert_eq!(empty.lookup_ip(Ipv4Addr::new(60, 29, 247, 15)), None);
        assert_eq!(empty.lookup_subnet("60.29.247.0/24"), None);

        let apps_path = dir.join("apps.json");
        let app_ips_path = dir.join("app_ips.json");
        std::fs::write(
            &apps_path,
            r#"{
                "apps": [
                    {
                        "id": 1,
                        "name": "Steam",
                        "class": "game",
                        "sigs": [
                            { "host": "steampowered.com" },
                            { "ip": "162.254.0.0/16" },
                            { "ip": "162.254.192.0/24", "manual": false },
                            { "proto": "udp", "dport": "27015" },
                            { "ip": "2001:db8::1" },
                            { "ip": "0.0.0.0/0" }
                        ]
                    },
                    {
                        "id": 2,
                        "name": "Steam CN",
                        "class": "game",
                        "sigs": [
                            { "ip": "162.254.192.0/24", "manual": true },
                            { "ip": "155.133.248.34", "manual": true }
                        ]
                    },
                    {
                        "id": 3,
                        "name": "原神",
                        "class": "game",
                        "sigs": [
                            { "cidr": "47.100.200.0/24" }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();
        std::fs::write(
            &app_ips_path,
            r#"{
                "王者荣耀": ["60.29.247.15", "60.29.247.88", "203.0.113.10"],
                "和平精英": ["203.0.113.20", "153.3.246.0/24"],
                "Noise": ["not-an-ip", "fe80::1", "0.0.0.0/0"]
            }"#,
        )
        .unwrap();

        let matcher = AppIdMatcher::new(&apps_path, &app_ips_path);

        // Exact IP hits
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(60, 29, 247, 15)), Some("王者荣耀"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(155, 133, 248, 34)), Some("Steam CN"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(203, 0, 113, 10)), Some("王者荣耀"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(203, 0, 113, 20)), Some("和平精英"));

        // CIDR hits: manual /24 beats non-manual /24 and broader /16
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(162, 254, 192, 9)), Some("Steam CN"));
        assert_eq!(matcher.lookup_subnet("162.254.192.0/24"), Some("Steam CN"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(162, 254, 10, 5)), Some("Steam"));
        assert_eq!(matcher.lookup_subnet("162.254.10.0/24"), Some("Steam"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(153, 3, 246, 150)), Some("和平精英"));
        assert_eq!(matcher.lookup_subnet("153.3.246.0/24"), Some("和平精英"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(47, 100, 200, 77)), Some("原神"));

        // Unambiguous /24 fallback from exact learned IPs (60.29.247.15 & .88 both -> 王者荣耀)
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(60, 29, 247, 200)), Some("王者荣耀"));
        assert_eq!(matcher.lookup_subnet("60.29.247.0/24"), Some("王者荣耀"));

        // Ambiguous /24 rejection: 203.0.113.10 (王者荣耀) and 203.0.113.20 (和平精英) share /24
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(203, 0, 113, 99)), None);
        assert_eq!(matcher.lookup_subnet("203.0.113.0/24"), None);

        // Unmatched IP
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(198, 51, 100, 5)), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn appid_matcher_reloads_on_file_change_with_15s_throttle() {
        let dir = std::env::temp_dir().join(format!(
            "zora-game-radar-appid-reload-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let apps_path = dir.join("apps.json");
        let app_ips_path = dir.join("app_ips.json");
        std::fs::write(&apps_path, r#"{"apps":[]}"#).unwrap();
        std::fs::write(&app_ips_path, r#"{"王者荣耀":["60.29.247.15"]}"#).unwrap();

        let mut matcher = AppIdMatcher::new(&apps_path, &app_ips_path);
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(60, 29, 247, 15)), Some("王者荣耀"));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(153, 3, 246, 150)), None);

        // Update app_ips.json on disk (different size & mtime).
        let t0 = Instant::now();
        std::fs::write(
            &app_ips_path,
            r#"{"王者荣耀":["60.29.247.15"],"和平精英":["153.3.246.150","153.3.246.151"]}"#,
        )
        .unwrap();

        // Within 15s throttle window -> must NOT reload.
        assert!(!matcher.maybe_reload_at(t0 + Duration::from_secs(5)));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(153, 3, 246, 150)), None);

        // Once >= 15s elapses -> reloads and picks up 和平精英.
        assert!(matcher.maybe_reload_at(t0 + Duration::from_secs(16)));
        assert_eq!(matcher.lookup_ip(Ipv4Addr::new(153, 3, 246, 150)), Some("和平精英"));
        assert_eq!(matcher.lookup_subnet("153.3.246.0/24"), Some("和平精英"));

        // Further check >= 15s later without disk change -> no reload.
        assert!(!matcher.maybe_reload_at(t0 + Duration::from_secs(35)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn radar_engine_auto_identifies_app_name_backfills_and_preserves_manual_label() {
        let dir = std::env::temp_dir().join(format!(
            "zora-game-radar-appid-engine-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let apps_path = dir.join("apps.json");
        let app_ips_path = dir.join("app_ips.json");
        std::fs::write(
            &apps_path,
            r#"{"apps":[{"name":"Steam","sigs":[{"ip":"153.3.246.0/24"}]}]}"#,
        )
        .unwrap();
        std::fs::write(
            &app_ips_path,
            r#"{"王者荣耀":["60.29.247.15","60.29.247.88"]}"#,
        )
        .unwrap();

        let matcher = AppIdMatcher::new(&apps_path, &app_ips_path);

        // Legacy learned server with manual label & empty app_name -> backfill fills app_name
        // without clobbering manual label.
        let legacy_learned = vec![LearnedServer {
            id: "60-29-247-0_50508".into(),
            subnet: "60.29.247.0/24".into(),
            port_min: 50508,
            port_max: 50508,
            label: "我的王者房间".into(),
            app_name: String::new(),
            geo_cc: String::new(),
            geo: String::new(),
            excluded: false,
            hits: 2,
            first_seen: 1_700_000_000,
            last_seen: 1_700_000_100,
            sample_tx_avg: 88.0,
            sample_rx_avg: 180.0,
        }];
        let legacy_sessions = vec![GameSession {
            id: "sess_old".into(),
            src_ip: "192.168.1.105".into(),
            dst_ip: "60.29.247.15".into(),
            dst_subnet: "60.29.247.0/24".into(),
            dport: 50508,
            label: "我的王者房间".into(),
            app_name: String::new(),
            geo_cc: String::new(),
            geo: String::new(),
            started_at: 1_700_000_000,
            ended_at: 1_700_000_100,
            duration_s: 100,
            peak_tx_pps: 22.0,
            peak_rx_pps: 26.0,
            tx_avg: 88.0,
            rx_avg: 180.0,
            tx_packets: 1000,
            rx_packets: 1200,
            tx_bytes: 88000,
            rx_bytes: 216000,
            sibling_count: 0,
            ef_tagged: true,
        }];

        let mut engine = RadarEngine::new(legacy_learned, legacy_sessions).with_appid(matcher);
        engine.set_min_session_duration_s(6);

        let (l_chg, s_chg) = engine.backfill_appid();
        assert!(l_chg);
        assert!(s_chg);
        assert_eq!(engine.learned()[0].label, "我的王者房间");
        assert_eq!(engine.learned()[0].app_name, "王者荣耀");
        assert_eq!(engine.sessions()[0].label, "我的王者房间");
        assert_eq!(engine.sessions()[0].app_name, "王者荣耀");

        // Live match to 153.3.246.150 (Steam CIDR, no manual label) -> auto-tagged on active flow,
        // finalized session, and newly learned server.
        let cfg = RadarConfig::default();
        let base_unix = 1_700_006_000u64;
        for step in 0..=5u64 {
            let ct = parse_conntrack_udp(&mk_ct_line(
                "192.168.1.105",
                "153.3.246.150",
                (61200, 40410),
                (step * 40, step * 3600),
                (step * 48, step * 9600),
            ));
            engine.process_snapshot(&ct, &cfg, step * 2_000, base_unix + step * 2);
        }
        let views = engine.active_flow_views(10_000);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].label, "");
        assert_eq!(views[0].app_name, "Steam");

        engine.process_snapshot(&[], &cfg, 12_000, base_unix + 12);
        assert_eq!(engine.sessions()[0].dst_ip, "153.3.246.150");
        assert_eq!(engine.sessions()[0].label, "");
        assert_eq!(engine.sessions()[0].app_name, "Steam");

        let steam_learned = engine
            .learned()
            .iter()
            .find(|l| l.subnet == "153.3.246.0/24")
            .unwrap();
        assert_eq!(steam_learned.label, "");
        assert_eq!(steam_learned.app_name, "Steam");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
