//! Bufferbloat test state machine, presets, Waveform A+~F grading, Apple RPM,
//! saturation guard, and read-only QoSmate/SQM tuning recommendations.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::dscp::{
    detect_qos_consumer, detect_qosmate_uprate_mbps, detect_wan_iface, read_qdisc_snapshot,
    DscpTagGuard, QosConsumer,
};
use crate::http::{
    resolve_probe_addrs, run_download_worker, run_upload_worker, ParsedUrl, ProbeClient,
};

pub const MAX_HISTORY: usize = 90;
pub const MAX_CUSTOM_SOURCES: usize = 16;
pub const MAX_NOTE_CHARS: usize = 96;
pub const DEFAULT_CONCURRENCY: u8 = 4;
pub const DEFAULT_DL_MAX_MB: u64 = 1024;
pub const DEFAULT_UL_MAX_MB: u64 = 256;
pub const DEFAULT_WARMUP_MS: u64 = 2000;
pub const MAX_WARMUP_MS: u64 = 5000;
pub const MODE_STANDARD: &str = "standard";
pub const MODE_RRUL: &str = "rrul";

/// Normalize any mode string to one of the two authoritative pro modes (`"standard"` or `"rrul"`).
/// Legacy or unknown values always fall back to `"standard"`.
pub fn normalize_test_mode(mode: &str) -> &'static str {
    if mode.trim().eq_ignore_ascii_case(MODE_RRUL) {
        MODE_RRUL
    } else {
        MODE_STANDARD
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetSource {
    pub id: String,
    pub name: String,
    pub download_url: String,
    pub upload_url: String,
    pub probe_url: String,
    pub note: String,
    #[serde(default)]
    pub proxy_warning: Option<String>,
}

/// Map removed legacy builtin preset IDs (`ustc_cn`, `tuna_cn`, `aliyun_cn`) cleanly to `"apple_cn"`.
pub fn normalize_preset_id(id: &str) -> &str {
    match id.trim() {
        "ustc_cn" | "tuna_cn" | "aliyun_cn" => "apple_cn",
        other => other,
    }
}

pub fn builtin_presets() -> Vec<PresetSource> {
    vec![
        PresetSource {
            id: "apple_cn".to_string(),
            name: "Apple CN 双向 (推荐)".to_string(),
            download_url: "https://mensura.cdn-apple.com/api/v1/gm/large".to_string(),
            upload_url: "https://mensura.cdn-apple.com/api/v1/gm/slurp".to_string(),
            probe_url: "https://connectivitycheck.platform.hicloud.com/generate_204".to_string(),
            note: "Apple 官方 mensura 国内 CDN 双向测速（可打满国内 100M–1000M 下行与常规 50–100M+ 家宽 /slurp 上行）+ HiCloud 204 低延迟探针；若运营商对 /slurp 上行限速，请改用 cn_dual 或附近满速 Speedtest 节点".to_string(),
            proxy_warning: None,
        },
        PresetSource {
            id: "cn_dual".to_string(),
            name: "国内下载 + Cloudflare 上传".to_string(),
            download_url: "https://mensura.cdn-apple.com/api/v1/gm/large".to_string(),
            upload_url: "https://speed.cloudflare.com/__up".to_string(),
            probe_url: "https://connectivitycheck.platform.hicloud.com/generate_204".to_string(),
            note: "Apple CDN 国内直连千兆下行 + Cloudflare /__up 上行 + HiCloud 204 探针；适合 /slurp 上行受限时作为备选满载上传节点".to_string(),
            proxy_warning: Some(
                "上传使用 Cloudflare 节点；若命中代理分流，测得上行含代理链路".to_string(),
            ),
        },
        PresetSource {
            id: "cloudflare".to_string(),
            name: "Cloudflare 全球双向".to_string(),
            download_url: "https://speed.cloudflare.com/__down?bytes=50000000".to_string(),
            upload_url: "https://speed.cloudflare.com/__up".to_string(),
            probe_url: "https://speed.cloudflare.com/__down?bytes=0".to_string(),
            note: "Cloudflare 全球边缘节点全速双向测速（/__down + /__up）与低延迟探针，适合海外或跨境链路上下行满载基准评估".to_string(),
            proxy_warning: Some("Cloudflare 节点在国内可能命中代理或跨境路由".to_string()),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomSource {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub upload_url: String,
    pub probe_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BufferbloatConfig {
    #[serde(default = "default_preset_id")]
    pub preset_id: String,
    #[serde(default = "default_test_mode")]
    pub test_mode: String,
    #[serde(default)]
    pub custom_sources: Vec<CustomSource>,
    #[serde(default)]
    pub reference_dl_mbps: Option<f64>,
    #[serde(default)]
    pub reference_ul_mbps: Option<f64>,
    #[serde(default = "default_concurrency")]
    pub concurrency: u8,
    #[serde(default = "default_dl_max_mb")]
    pub dl_max_mb: u64,
    #[serde(default = "default_ul_max_mb")]
    pub ul_max_mb: u64,
    #[serde(default)]
    pub schedule_enabled: bool,
    #[serde(default = "default_schedule_hour")]
    pub schedule_hour: u8,
    #[serde(default = "default_cooldown_min")]
    pub cooldown_min: u32,
    #[serde(default = "default_dscp_probe_enabled")]
    pub dscp_probe_enabled: bool,
    #[serde(default = "default_warmup_ms")]
    pub warmup_ms: u64,
    #[serde(default)]
    pub download_url_override: String,
    #[serde(default)]
    pub upload_url_override: String,
    #[serde(default)]
    pub probe_url_override: String,
}

fn default_preset_id() -> String {
    "apple_cn".to_string()
}

fn default_test_mode() -> String {
    MODE_STANDARD.to_string()
}

fn default_concurrency() -> u8 {
    DEFAULT_CONCURRENCY
}

fn default_dl_max_mb() -> u64 {
    DEFAULT_DL_MAX_MB
}

fn default_ul_max_mb() -> u64 {
    DEFAULT_UL_MAX_MB
}

fn default_schedule_hour() -> u8 {
    4
}

fn default_cooldown_min() -> u32 {
    360
}

fn default_dscp_probe_enabled() -> bool {
    true
}

fn default_warmup_ms() -> u64 {
    DEFAULT_WARMUP_MS
}

impl Default for BufferbloatConfig {
    fn default() -> Self {
        Self {
            preset_id: default_preset_id(),
            test_mode: default_test_mode(),
            custom_sources: Vec::new(),
            reference_dl_mbps: None,
            reference_ul_mbps: None,
            concurrency: default_concurrency(),
            dl_max_mb: default_dl_max_mb(),
            ul_max_mb: default_ul_max_mb(),
            schedule_enabled: false,
            schedule_hour: default_schedule_hour(),
            cooldown_min: default_cooldown_min(),
            dscp_probe_enabled: default_dscp_probe_enabled(),
            warmup_ms: default_warmup_ms(),
            download_url_override: String::new(),
            upload_url_override: String::new(),
            probe_url_override: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedSource {
    pub id: String,
    pub name: String,
    pub download_url: String,
    pub upload_url: String,
    pub probe_url: String,
    pub proxy_warning: Option<String>,
}

impl BufferbloatConfig {
    pub fn normalized_mode(&self) -> &'static str {
        normalize_test_mode(&self.test_mode)
    }

    pub fn resolve_source(&self, override_id: Option<&str>) -> Result<ResolvedSource, String> {
        let raw_wanted = override_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.preset_id.as_str());
        let wanted = if self.custom_sources.iter().any(|s| s.id == raw_wanted) {
            raw_wanted
        } else {
            normalize_preset_id(raw_wanted)
        };
        let mut resolved = if let Some(cs) = self.custom_sources.iter().find(|s| s.id == wanted) {
            ResolvedSource {
                id: cs.id.clone(),
                name: cs.name.clone(),
                download_url: cs.download_url.clone(),
                upload_url: cs.upload_url.clone(),
                probe_url: cs.probe_url.clone(),
                proxy_warning: None,
            }
        } else if let Some(p) = builtin_presets().into_iter().find(|p| p.id == wanted) {
            ResolvedSource {
                id: p.id,
                name: p.name,
                download_url: p.download_url,
                upload_url: p.upload_url,
                probe_url: p.probe_url,
                proxy_warning: p.proxy_warning,
            }
        } else {
            return Err(format!("unknown speedtest source '{wanted}'"));
        };

        let dl_ov = self.download_url_override.trim();
        if !dl_ov.is_empty() {
            resolved.download_url = dl_ov.to_string();
        }
        let ul_ov = self.upload_url_override.trim();
        if !ul_ov.is_empty() {
            resolved.upload_url = ul_ov.to_string();
        }
        let pr_ov = self.probe_url_override.trim();
        if !pr_ov.is_empty() {
            resolved.probe_url = pr_ov.to_string();
        }
        Ok(resolved)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunTiming {
    pub idle_ms: u64,
    pub dl_ms: u64,
    pub ul_ms: u64,
    pub bidir_ms: u64,
    pub probe_interval_ms: u64,
    pub concurrency: u8,
}

/// Authoritative pro-mode durations (`standard`: 5s+15s+15s, `rrul`: 5s+12s+12s+10s).
/// Any legacy/unknown mode falls back to `"standard"`.
pub fn timing_for_mode(mode: &str, concurrency: u8) -> RunTiming {
    let conc = concurrency.clamp(1, 8);
    match normalize_test_mode(mode) {
        MODE_RRUL => RunTiming {
            idle_ms: 5_000,
            dl_ms: 12_000,
            ul_ms: 12_000,
            bidir_ms: 10_000,
            probe_interval_ms: 200,
            concurrency: conc,
        },
        _ => RunTiming {
            idle_ms: 5_000,
            dl_ms: 15_000,
            ul_ms: 15_000,
            bidir_ms: 0,
            probe_interval_ms: 200,
            concurrency: conc,
        },
    }
}

impl Default for RunTiming {
    fn default() -> Self {
        timing_for_mode(MODE_STANDARD, DEFAULT_CONCURRENCY)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: u32,
    #[serde(default)]
    pub attempted: u32,
    #[serde(default)]
    pub lost: u32,
    #[serde(default)]
    pub loss_pct: f64,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseMetrics {
    /// `"ok"` | `"skipped"` | `"unsatisfied"` | `"error"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub bytes: u64,
    pub duration_ms: u64,
    pub mbps_avg: f64,
    pub mbps_peak: f64,
    pub latency: LatencyStats,
    pub delta_ms: f64,
    pub rpm: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturated: Option<bool>,
}

impl PhaseMetrics {
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            status: "skipped".to_string(),
            reason: Some(reason.into()),
            bytes: 0,
            duration_ms: 0,
            mbps_avg: 0.0,
            mbps_peak: 0.0,
            latency: LatencyStats::default(),
            delta_ms: 0.0,
            rpm: 0,
            saturated: None,
        }
    }

    pub fn unsatisfied(reason: impl Into<String>, duration_ms: u64, latency: LatencyStats) -> Self {
        Self {
            status: "unsatisfied".to_string(),
            reason: Some(reason.into()),
            bytes: 0,
            duration_ms,
            mbps_avg: 0.0,
            mbps_peak: 0.0,
            latency,
            delta_ms: 0.0,
            rpm: 0,
            saturated: Some(false),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BidirMetrics {
    /// `"ok"` | `"skipped"` | `"unsatisfied"` | `"error"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub dl_mbps_avg: f64,
    #[serde(default)]
    pub dl_mbps_peak: f64,
    #[serde(default)]
    pub ul_mbps_avg: f64,
    #[serde(default)]
    pub ul_mbps_peak: f64,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub latency: LatencyStats,
    #[serde(default)]
    pub delta_ms: f64,
    #[serde(default)]
    pub rpm: u32,
}

impl BidirMetrics {
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            status: "skipped".to_string(),
            reason: Some(reason.into()),
            dl_mbps_avg: 0.0,
            dl_mbps_peak: 0.0,
            ul_mbps_avg: 0.0,
            ul_mbps_peak: 0.0,
            duration_ms: 0,
            latency: LatencyStats::default(),
            delta_ms: 0.0,
            rpm: 0,
        }
    }

    pub fn unsatisfied(reason: impl Into<String>, duration_ms: u64, latency: LatencyStats) -> Self {
        Self {
            status: "unsatisfied".to_string(),
            reason: Some(reason.into()),
            dl_mbps_avg: 0.0,
            dl_mbps_peak: 0.0,
            ul_mbps_avg: 0.0,
            ul_mbps_peak: 0.0,
            duration_ms,
            latency,
            delta_ms: 0.0,
            rpm: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub t_ms: u64,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ef_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cs1_rtt_ms: Option<f64>,
    /// Phase instantaneous throughput in Mbps (in `"bidirectional"`, holds DL Mbps while `ul_mbps` holds UL Mbps).
    pub mbps: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ul_mbps: Option<f64>,
    #[serde(default)]
    pub warmup: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DscpVerification {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub qos_consumer: QosConsumer,
    #[serde(default)]
    pub nft_applied: bool,
    #[serde(default)]
    pub nft_tagged_packets: u64,
    #[serde(default)]
    pub cs1_nft_tagged_packets: u64,
    #[serde(default)]
    pub voice_qdisc_delta_pkts: u64,
    #[serde(default)]
    pub default_qdisc_delta_pkts: u64,
    #[serde(default)]
    pub bulk_qdisc_delta_pkts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_resolved_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cs0_idle_p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ef_idle_p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cs1_idle_p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_spread_ms: Option<f64>,
    #[serde(default)]
    pub idle_baseline_noisy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_noise_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ul_mbps_avg: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ul_mbps_peak: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_ul_mbps: Option<f64>,
    #[serde(default)]
    pub egress_saturated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default)]
    pub cs0_loaded_p50_ms: f64,
    #[serde(default)]
    pub ef_loaded_p50_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cs1_loaded_p50_ms: Option<f64>,
    #[serde(default)]
    pub cs0_delta_ms: f64,
    #[serde(default)]
    pub ef_delta_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cs1_delta_ms: Option<f64>,
    #[serde(default)]
    pub benefit_ms: f64,
    /// `"disabled"` | `"unavailable"` | `"bypassed_wan"` | `"tagged_no_qos"` | `"verified"`
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScenarioGrade {
    #[serde(default)]
    pub pass: bool,
    /// `"ok"` | `"warn"` | `"fail"`
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScenarioScores {
    #[serde(default)]
    pub gaming: ScenarioGrade,
    #[serde(default)]
    pub video_call: ScenarioGrade,
    #[serde(default)]
    pub voice_call: ScenarioGrade,
    #[serde(default)]
    pub streaming_4k: ScenarioGrade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BufferbloatRunRecord {
    pub id: String,
    pub ts: u64,
    #[serde(default = "default_test_mode")]
    pub test_mode: String,
    pub source_id: String,
    pub source_name: String,
    pub grade: String,
    pub worst_delta_ms: f64,
    pub idle: LatencyStats,
    pub rpm_idle: u32,
    pub rpm_loaded: u32,
    pub download: PhaseMetrics,
    pub upload: PhaseMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bidirectional: Option<BidirMetrics>,
    #[serde(default)]
    pub upload_skipped: bool,
    #[serde(default)]
    pub saturation_warning: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub advice: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub triggered_by: String,
    #[serde(default)]
    pub samples: Vec<TimelinePoint>,
    #[serde(default)]
    pub dscp: DscpVerification,
    #[serde(default)]
    pub scenarios: ScenarioScores,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRunState {
    pub running: bool,
    pub job_id: Option<String>,
    #[serde(default = "default_test_mode")]
    pub test_mode: String,
    /// `"idle_ready"` | `"idle"` | `"download"` | `"upload"` | `"bidirectional"` | `"done"` | `"cancelled"` | `"error"`
    pub phase: String,
    pub progress_pct: u8,
    pub source_id: String,
    pub source_name: String,
    pub started_ts: u64,
    pub elapsed_ms: u64,
    pub current_rtt_ms: Option<f64>,
    #[serde(default)]
    pub current_ef_rtt_ms: Option<f64>,
    #[serde(default)]
    pub current_cs1_rtt_ms: Option<f64>,
    pub current_mbps: f64,
    pub idle: Option<LatencyStats>,
    pub download: Option<PhaseMetrics>,
    pub upload: Option<PhaseMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bidirectional: Option<BidirMetrics>,
    pub samples: Vec<TimelinePoint>,
    pub error: Option<String>,
    pub last_result: Option<BufferbloatRunRecord>,
    #[serde(default)]
    pub dscp: Option<DscpVerification>,
    #[serde(default)]
    pub scenarios: ScenarioScores,
}

impl Default for LiveRunState {
    fn default() -> Self {
        Self {
            running: false,
            job_id: None,
            test_mode: default_test_mode(),
            phase: "idle_ready".to_string(),
            progress_pct: 0,
            source_id: default_preset_id(),
            source_name: String::new(),
            started_ts: 0,
            elapsed_ms: 0,
            current_rtt_ms: None,
            current_ef_rtt_ms: None,
            current_cs1_rtt_ms: None,
            current_mbps: 0.0,
            idle: None,
            download: None,
            upload: None,
            bidirectional: None,
            samples: Vec::new(),
            error: None,
            last_result: None,
            dscp: None,
            scenarios: ScenarioScores::default(),
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn round1(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 10.0).round() / 10.0
}

pub fn compute_rpm(avg_rtt_ms: f64) -> u32 {
    if !avg_rtt_ms.is_finite() || avg_rtt_ms <= 0.05 {
        return 0;
    }
    ((60_000.0 / avg_rtt_ms).round() as u64).min(u32::MAX as u64) as u32
}

/// Waveform grade scale strictly matching the specification:
/// A+ <5ms / A 5–30ms / B 30–60ms / C 60–200ms / D 200–400ms / F >=400ms.
pub fn waveform_grade(delta_ms: f64) -> &'static str {
    let d = if delta_ms.is_finite() {
        delta_ms.max(0.0)
    } else {
        9999.0
    };
    if d < 5.0 {
        "A+"
    } else if d < 30.0 {
        "A"
    } else if d < 60.0 {
        "B"
    } else if d < 200.0 {
        "C"
    } else if d < 400.0 {
        "D"
    } else {
        "F"
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn compute_latency_stats(samples: &[f64]) -> LatencyStats {
    compute_latency_stats_with_loss(samples, samples.len() as u32, 0)
}

pub fn compute_latency_stats_with_loss(
    samples: &[f64],
    attempted: u32,
    lost: u32,
) -> LatencyStats {
    let loss_pct = if attempted > 0 {
        round1((lost as f64 / attempted as f64) * 100.0)
    } else {
        0.0
    };
    let mut sorted: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if sorted.is_empty() {
        return LatencyStats {
            attempted,
            lost,
            loss_pct,
            ..LatencyStats::default()
        };
    }
    sorted.sort_by(|a, b| a.total_cmp(b));
    let sum: f64 = sorted.iter().sum();
    let avg = sum / sorted.len() as f64;
    let jitter = if samples.len() >= 2 {
        let mut diffs = 0.0;
        let mut cnt = 0usize;
        for w in samples.windows(2) {
            if w[0].is_finite() && w[1].is_finite() {
                diffs += (w[1] - w[0]).abs();
                cnt += 1;
            }
        }
        if cnt > 0 {
            diffs / cnt as f64
        } else {
            0.0
        }
    } else {
        0.0
    };
    LatencyStats {
        samples: sorted.len() as u32,
        attempted: attempted.max(sorted.len() as u32),
        lost,
        loss_pct,
        min_ms: round1(sorted[0]),
        p50_ms: round1(percentile_sorted(&sorted, 0.50)),
        p95_ms: round1(percentile_sorted(&sorted, 0.95)),
        p99_ms: round1(percentile_sorted(&sorted, 0.99)),
        avg_ms: round1(avg),
        max_ms: round1(*sorted.last().unwrap_or(&0.0)),
        jitter_ms: round1(jitter),
    }
}

/// Detect cross-track idle baseline spread (> 2.0 ms) or single-track idle spike noise
/// (max - p50 >= 25.0 ms on one track while another track stays <= 8.0 ms) across CS0/EF/CS1.
pub fn detect_idle_baseline_noise(
    cs0_rtts: &[f64],
    ef_rtts: &[f64],
    cs1_rtts: &[f64],
) -> (Option<f64>, bool, Option<String>) {
    let mut tracks: Vec<(&'static str, f64, f64, usize)> = Vec::with_capacity(3);
    for (name, samples) in [("CS0", cs0_rtts), ("EF", ef_rtts), ("CS1", cs1_rtts)] {
        let mut sorted: Vec<f64> = samples
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();
        if sorted.is_empty() {
            continue;
        }
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile_sorted(&sorted, 0.50);
        let max = *sorted.last().unwrap_or(&p50);
        tracks.push((name, p50, max, sorted.len()));
    }
    if tracks.len() < 2 {
        return (None, false, None);
    }

    let min_p50 = tracks
        .iter()
        .map(|(_, p50, _, _)| *p50)
        .fold(f64::INFINITY, f64::min);
    let max_p50 = tracks
        .iter()
        .map(|(_, p50, _, _)| *p50)
        .fold(f64::NEG_INFINITY, f64::max);
    let spread_ms = round1((max_p50 - min_p50).max(0.0));

    let tracks_ge3: Vec<(&'static str, f64)> = tracks
        .iter()
        .filter(|(_, _, _, cnt)| *cnt >= 3)
        .map(|(name, p50, max, _)| (*name, (max - p50).max(0.0)))
        .collect();
    let (spike, spike_track, max_excess) = if tracks_ge3.len() >= 2 {
        let mut best_name = "";
        let mut max_ex = f64::NEG_INFINITY;
        let mut min_ex = f64::INFINITY;
        for (name, ex) in &tracks_ge3 {
            if *ex > max_ex {
                max_ex = *ex;
                best_name = name;
            }
            if *ex < min_ex {
                min_ex = *ex;
            }
        }
        (max_ex >= 25.0 && min_ex <= 8.0, best_name, round1(max_ex))
    } else {
        (false, "", 0.0)
    };

    if spread_ms > 2.0 || spike {
        let note = if spread_ms > 2.0 && spike {
            format!(
                "空载基线存在 {spread_ms:.1} ms 轨间差且 {spike_track} 轨出现 +{max_excess:.1} ms 单轨尖峰（已按各轨独立空载基线扣减）"
            )
        } else if spread_ms > 2.0 {
            format!(
                "空载基线轨间差 {spread_ms:.1} ms（已按各轨独立空载 p50 扣减，避免多轨基线偏移误判）"
            )
        } else {
            format!(
                "空载期间 {spike_track} 轨出现 +{max_excess:.1} ms 单轨尖峰抖动（路径噪声，非 QoS 队列差异）"
            )
        };
        (Some(spread_ms), true, Some(note))
    } else {
        (Some(spread_ms), false, None)
    }
}

#[derive(Debug, Clone)]
pub struct DscpInputs {
    pub enabled: bool,
    pub qos_consumer: QosConsumer,
    pub nft_applied: bool,
    pub nft_tagged_packets: u64,
    pub cs1_nft_tagged_packets: u64,
    pub voice_qdisc_delta_pkts: u64,
    pub default_qdisc_delta_pkts: u64,
    pub bulk_qdisc_delta_pkts: u64,
    pub probe_resolved_ip: Option<String>,
    pub cs0_idle_p50_ms: f64,
    pub ef_idle_p50_ms: f64,
    pub cs1_idle_p50_ms: Option<f64>,
    pub idle_spread_ms: Option<f64>,
    pub idle_baseline_noisy: bool,
    pub idle_noise_note: Option<String>,
    /// Strictly `"bidirectional"` | `"upload"` | `"none"` (never `"download"`).
    pub egress_phase: String,
    pub egress_ul_mbps_avg: f64,
    pub egress_ul_mbps_peak: f64,
    pub reference_ul_mbps: Option<f64>,
    pub cs0_loaded_p50_ms: f64,
    pub ef_loaded_p50_ms: f64,
    pub cs1_loaded_p50_ms: Option<f64>,
}

fn delta_cmp_op(a: f64, b: f64) -> &'static str {
    if (a - b).abs() < 0.05 {
        "≈"
    } else if a < b {
        "<"
    } else {
        ">"
    }
}

pub fn compute_dscp_verification(input: DscpInputs) -> DscpVerification {
    let cs0_delta_ms = if input.cs0_loaded_p50_ms > 0.0 {
        round1((input.cs0_loaded_p50_ms - input.cs0_idle_p50_ms).max(0.0))
    } else {
        0.0
    };
    let ef_delta_ms = if input.ef_loaded_p50_ms > 0.0 {
        round1((input.ef_loaded_p50_ms - input.ef_idle_p50_ms).max(0.0))
    } else {
        0.0
    };
    let cs1_loaded_p50_ms = input
        .cs1_loaded_p50_ms
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(round1);
    let cs1_delta_ms = cs1_loaded_p50_ms.map(|loaded| {
        let base = input.cs1_idle_p50_ms.unwrap_or(input.cs0_idle_p50_ms);
        round1((loaded - base).max(0.0))
    });
    let benefit_ms = if input.ef_loaded_p50_ms > 0.0 && input.cs0_loaded_p50_ms > 0.0 {
        round1(cs0_delta_ms - ef_delta_ms)
    } else {
        0.0
    };

    let ref_ul = input
        .reference_ul_mbps
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(round1);
    let egress_phase_str = {
        let p = input.egress_phase.trim();
        if p.is_empty() {
            "none".to_string()
        } else {
            p.to_string()
        }
    };
    let egress_ul_avg = round1(input.egress_ul_mbps_avg.max(0.0));
    let egress_ul_peak = round1(input.egress_ul_mbps_peak.max(0.0));

    let egress_saturated = if egress_phase_str == "none" || input.cs0_loaded_p50_ms <= 0.0 {
        false
    } else if let Some(r) = ref_ul {
        // Require sustained average upload; a brief TCP send-buffer burst peak (e.g. 0.6 / 85.9 Mbps)
        // does not keep the egress queue backlogged long enough for DSCP scheduling proof.
        input.egress_ul_mbps_avg >= (r * 0.45).max(5.0)
    } else {
        input.egress_ul_mbps_avg >= 10.0
    };

    let (status, verdict, summary) = if !input.enabled {
        (
            "disabled".to_string(),
            None,
            "DSCP EF 优先队列探针已关闭".to_string(),
        )
    } else if !input.nft_applied {
        let msg = if input.qos_consumer.wan_iface.is_empty() {
            "未检测到 WAN 默认路由接口或缺少 nft 权限，无法执行内核 DSCP EF 验证".to_string()
        } else {
            format!(
                "未能在 {} 上挂载 nft DSCP EF 探针规则（需要 nftables 权限）",
                input.qos_consumer.wan_iface
            )
        };
        ("unavailable".to_string(), None, msg)
    } else if input.nft_tagged_packets == 0 && input.cs1_nft_tagged_packets == 0 {
        (
            "bypassed_wan".to_string(),
            None,
            format!(
                "EF 探针未经过 {}（nft 命中 0 包，可能走了代理出口）",
                input.qos_consumer.wan_iface
            ),
        )
    } else if !input.qos_consumer.active {
        let msg = if input.cs1_nft_tagged_packets > 0 {
            format!(
                "已打标（EF {} / CS1 {} 包）但未检测到活跃 diffserv 队列（{}）",
                input.nft_tagged_packets, input.cs1_nft_tagged_packets, input.qos_consumer.detail
            )
        } else {
            format!(
                "已打 EF 标（{} 包）但未检测到活跃 diffserv 队列（{}）",
                input.nft_tagged_packets, input.qos_consumer.detail
            )
        };
        ("tagged_no_qos".to_string(), None, msg)
    } else if !egress_saturated {
        if egress_phase_str == "none" {
            (
                "verified".to_string(),
                Some("no_egress_phase".to_string()),
                "DSCP 队列已命中，但未完成上行压测（出向 DSCP 仅作用于上行/双向队列，下行方向不受本地出向 DSCP 影响）".to_string(),
            )
        } else {
            let ref_part = ref_ul
                .map(|r| format!(" / 参考 {r:.0} Mbps"))
                .unwrap_or_default();
            (
                "verified".to_string(),
                Some("upload_unsaturated".to_string()),
                format!(
                    "DSCP 队列已命中，但上行未打满（{egress_ul_avg:.1} Mbps{ref_part}），DSCP 队列优势未充分触发 · 下行不受本地出向 DSCP 影响"
                ),
            )
        }
    } else {
        let v = if (cs0_delta_ms - ef_delta_ms) >= 2.0
            || cs1_delta_ms.is_some_and(|c| c - ef_delta_ms >= 3.0)
        {
            "ef_advantage"
        } else if (ef_delta_ms - cs0_delta_ms) >= 2.0
            || cs1_delta_ms.is_some_and(|c| ef_delta_ms - c >= 3.0)
        {
            "ef_worse"
        } else {
            "ties_uncongested"
        };
        let phase_zh = if egress_phase_str == "bidirectional" {
            "出向双向"
        } else {
            "出向上行"
        };
        let summary_txt = if let Some(cs1_d) = cs1_delta_ms {
            let op1 = delta_cmp_op(ef_delta_ms, cs0_delta_ms);
            let op2 = delta_cmp_op(cs0_delta_ms, cs1_d);
            let target = if input.qos_consumer.kind == "qosmate" {
                "QoSmate 1:11/1:13/1:15"
            } else {
                input.qos_consumer.detail.as_str()
            };
            format!(
                "DSCP 三轨实证（{phase_zh}）· EF +{ef_delta_ms:.1}ms {op1} CS0 +{cs0_delta_ms:.1}ms {op2} CS1 +{cs1_d:.1}ms · 命中 {target} · 下行不受本地出向 DSCP 影响"
            )
        } else {
            let target = if input.qos_consumer.kind == "qosmate" {
                "QoSmate 1:11"
            } else {
                input.qos_consumer.detail.as_str()
            };
            format!(
                "DSCP EF 已命中 {target} 优先队列（{phase_zh} · EF +{ef_delta_ms:.1}ms vs CS0 +{cs0_delta_ms:.1}ms · 下行不受本地出向 DSCP 影响）"
            )
        };
        ("verified".to_string(), Some(v.to_string()), summary_txt)
    };

    DscpVerification {
        enabled: input.enabled,
        qos_consumer: input.qos_consumer,
        nft_applied: input.nft_applied,
        nft_tagged_packets: input.nft_tagged_packets,
        cs1_nft_tagged_packets: input.cs1_nft_tagged_packets,
        voice_qdisc_delta_pkts: input.voice_qdisc_delta_pkts,
        default_qdisc_delta_pkts: input.default_qdisc_delta_pkts,
        bulk_qdisc_delta_pkts: input.bulk_qdisc_delta_pkts,
        probe_resolved_ip: input.probe_resolved_ip,
        cs0_idle_p50_ms: (input.cs0_idle_p50_ms.is_finite() && input.cs0_idle_p50_ms > 0.0)
            .then_some(round1(input.cs0_idle_p50_ms)),
        ef_idle_p50_ms: (input.ef_idle_p50_ms.is_finite() && input.ef_idle_p50_ms > 0.0)
            .then_some(round1(input.ef_idle_p50_ms)),
        cs1_idle_p50_ms: input
            .cs1_idle_p50_ms
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(round1),
        idle_spread_ms: input.idle_spread_ms.filter(|v| v.is_finite()).map(round1),
        idle_baseline_noisy: input.idle_baseline_noisy,
        idle_noise_note: input.idle_noise_note,
        egress_phase: Some(egress_phase_str),
        egress_ul_mbps_avg: Some(egress_ul_avg),
        egress_ul_mbps_peak: Some(egress_ul_peak),
        reference_ul_mbps: ref_ul,
        egress_saturated,
        verdict,
        cs0_loaded_p50_ms: round1(input.cs0_loaded_p50_ms),
        ef_loaded_p50_ms: round1(input.ef_loaded_p50_ms),
        cs1_loaded_p50_ms,
        cs0_delta_ms,
        ef_delta_ms,
        cs1_delta_ms,
        benefit_ms,
        status,
        summary,
    }
}

pub fn compute_scenario_scores(
    idle: &LatencyStats,
    dl: &PhaseMetrics,
    ul: &PhaseMetrics,
    bidir: Option<&BidirMetrics>,
    worst_delta: f64,
) -> ScenarioScores {
    let dl_ok = dl.status == "ok";
    let ul_ok = ul.status == "ok";
    let bidir_ok = bidir.is_some_and(|b| b.status == "ok");
    let ul_skipped = !ul_ok;

    if !dl_ok && !ul_ok && !bidir_ok {
        let mk_fail = |label: &str| ScenarioGrade {
            pass: false,
            level: "fail".to_string(),
            label: label.to_string(),
            reason: "未完成有效压测".to_string(),
        };
        return ScenarioScores {
            gaming: mk_fail("低延迟联机游戏"),
            video_call: mk_fail("视频会议"),
            voice_call: mk_fail("语音通话 / VoIP"),
            streaming_4k: mk_fail("4K 流媒体"),
        };
    }

    let mut worst_jitter = 0.0f64;
    let mut worst_loss = idle.loss_pct;
    if dl_ok {
        worst_jitter = worst_jitter.max(dl.latency.jitter_ms);
        worst_loss = worst_loss.max(dl.latency.loss_pct);
    }
    if ul_ok {
        worst_jitter = worst_jitter.max(ul.latency.jitter_ms);
        worst_loss = worst_loss.max(ul.latency.loss_pct);
    }
    if let Some(b) = bidir.filter(|b| b.status == "ok") {
        worst_jitter = worst_jitter.max(b.latency.jitter_ms);
        worst_loss = worst_loss.max(b.latency.loss_pct);
    }
    let idle_p50 = idle.p50_ms;
    let dl_mbps = if dl_ok { dl.mbps_avg } else { 0.0 };
    let ul_mbps = if ul_ok { ul.mbps_avg } else { 0.0 };

    let gaming = {
        let level = if worst_delta < 20.0
            && worst_jitter < 8.0
            && worst_loss < 0.5
            && idle_p50 < 60.0
        {
            "ok"
        } else if worst_delta < 60.0 && worst_loss < 2.0 {
            "warn"
        } else {
            "fail"
        };
        ScenarioGrade {
            pass: level == "ok",
            level: level.to_string(),
            label: "低延迟联机游戏".to_string(),
            reason: format!(
                "Δ +{:.1} ms · 抖动 {:.1} ms · 丢包 {:.1}% · 空闲 {:.1} ms",
                worst_delta, worst_jitter, worst_loss, idle_p50
            ),
        }
    };

    let video_call = {
        let level = if worst_delta < 35.0
            && worst_jitter < 15.0
            && worst_loss < 1.0
            && (ul_skipped || ul_mbps >= 10.0)
        {
            "ok"
        } else if worst_delta < 100.0 && worst_loss < 3.0 {
            "warn"
        } else {
            "fail"
        };
        let mut reason = format!(
            "Δ +{:.1} ms · 抖动 {:.1} ms · 丢包 {:.1}%",
            worst_delta, worst_jitter, worst_loss
        );
        if ul_skipped {
            reason.push_str("（未测上行）");
        } else {
            reason.push_str(&format!(" · 上行 {:.1} Mbps", ul_mbps));
        }
        ScenarioGrade {
            pass: level == "ok",
            level: level.to_string(),
            label: "视频会议".to_string(),
            reason,
        }
    };

    let voice_call = {
        let level = if worst_delta < 50.0 && worst_jitter < 20.0 && worst_loss < 1.0 {
            "ok"
        } else if worst_delta < 150.0 {
            "warn"
        } else {
            "fail"
        };
        ScenarioGrade {
            pass: level == "ok",
            level: level.to_string(),
            label: "语音通话 / VoIP".to_string(),
            reason: format!(
                "Δ +{:.1} ms · 抖动 {:.1} ms · 丢包 {:.1}%",
                worst_delta, worst_jitter, worst_loss
            ),
        }
    };

    let streaming_4k = {
        let level = if dl_mbps >= 25.0 && worst_loss < 2.0 {
            "ok"
        } else if dl_mbps >= 10.0 {
            "warn"
        } else {
            "fail"
        };
        ScenarioGrade {
            pass: level == "ok",
            level: level.to_string(),
            label: "4K 流媒体".to_string(),
            reason: format!("下行稳态 {:.1} Mbps · 丢包 {:.1}%", dl_mbps, worst_loss),
        }
    };

    ScenarioScores {
        gaming,
        video_call,
        voice_call,
        streaming_4k,
    }
}

pub fn build_advice(
    dl: &PhaseMetrics,
    ul: &PhaseMetrics,
    bidir: Option<&BidirMetrics>,
    saturation_warning: bool,
    ref_dl: Option<f64>,
    ref_ul: Option<f64>,
    dscp: &DscpVerification,
) -> Vec<String> {
    let mut advice = Vec::new();
    let bidir_ok = bidir.is_some_and(|b| b.status == "ok");
    if dl.status != "ok" && ul.status != "ok" && !bidir_ok {
        advice.push("下载与上传阶段均未完成有效压测，请检查网络连通性或更换测速源后重试。".to_string());
        return advice;
    }
    if saturation_warning {
        advice.push(
            "测速峰值低于目标带宽 75%，可能未打满 WAN 队列（例如选用了限速镜像或经由代理转发），当前评级仅供参考。".to_string(),
        );
    }
    if ul.status == "ok" && ul.delta_ms > 30.0 {
        let hint = if let Some(r) = ref_ul.filter(|v| *v > 0.0) {
            format!("（参考值 {:.0} Mbps → 建议试调至 {:.0}–{:.0} Mbps）", r, r * 0.90, r * 0.95)
        } else {
            String::new()
        };
        advice.push(format!(
            "上行负载延迟偏高 (+{:.1} ms)：建议在 QoSmate / SQM CAKE 中将上行整形速率下调 5–10%{}，并开启 diffserv4 + nat。",
            ul.delta_ms, hint
        ));
    }
    if dl.status == "ok" && dl.delta_ms > 30.0 {
        let hint = if let Some(r) = ref_dl.filter(|v| *v > 0.0) {
            format!("（参考值 {:.0} Mbps → 建议试调至 {:.0}–{:.0} Mbps）", r, r * 0.90, r * 0.95)
        } else {
            String::new()
        };
        advice.push(format!(
            "下行负载延迟偏高 (+{:.1} ms)：建议在 QoSmate / SQM CAKE 中将下行整形速率下调 5–10%{}，并确认开启 ingress 模式。",
            dl.delta_ms, hint
        ));
    }
    if let Some(b) = bidir.filter(|b| b.status == "ok" && b.delta_ms > 30.0) {
        advice.push(format!(
            "RRUL 双向并发满载延迟偏高 (+{:.1} ms)：并发上下行时 ACK 争抢上行队列，建议确认 CAKE ack-filter 或适度下调上行整形 5%。",
            b.delta_ms
        ));
    }
    let bidir_clean = bidir.is_none_or(|b| b.status != "ok" || b.delta_ms <= 15.0);
    if dl.status == "ok" && dl.delta_ms <= 15.0 && ul.status == "ok" && ul.delta_ms <= 15.0 && bidir_clean {
        advice.push("双向队列控制良好（Δ ≤ 15 ms），当前 QoSmate / SQM 整形参数无需下调。".to_string());
    } else if dl.status == "ok" && dl.delta_ms <= 15.0 && ul.status != "ok" {
        advice.push(
            "下行队列控制良好（Δ ≤ 15 ms）；建议切换「国内下载 + Cloudflare 上传」预设或在高级设置中填写上传 URL，排查非对称 PPPoE 上行 Bufferbloat。".to_string(),
        );
    } else if ul.status != "ok" {
        advice.push(
            "上行阶段未完成压测：建议切换「国内下载 + Cloudflare 上传」预设或在高级设置中填写自定义上传 URL，检查非对称 PPPoE 上行 Bufferbloat。".to_string(),
        );
    }

    match dscp.status.as_str() {
        "bypassed_wan" => {
            advice.push(
                "DSCP EF 探针未经过 WAN 出口（可能经由代理转发），建议改用国内直连测速源以测出真实宽带队列。".to_string(),
            );
        }
        "tagged_no_qos" => {
            advice.push(
                "内核已为探针打标 DSCP，但 WAN 侧未检测到活跃 diffserv 队列：建议启用 QoSmate 或 SQM CAKE (diffserv4) 以保护实时语音与游戏流量。".to_string(),
            );
        }
        "verified" if dscp.egress_saturated => {
            if let Some(cs1_d) = dscp.cs1_delta_ms {
                if cs1_d > dscp.ef_delta_ms + 5.0 {
                    advice.push(format!(
                        "DSCP 三轨隔离生效：出向满载时 EF (+{:.1} ms) 与 CS0 (+{:.1} ms) 明显优于 CS1 Bulk (+{:.1} ms)，多级队列优先级有效。",
                        dscp.ef_delta_ms, dscp.cs0_delta_ms, cs1_d
                    ));
                }
            } else if dscp.benefit_ms >= 5.0 {
                advice.push(format!(
                    "DSCP EF 优先队列生效：出向满载时 EF 仅膨胀 +{:.1} ms（比 CS0 低 {:.1} ms），实时业务已获隔离保护。",
                    dscp.ef_delta_ms, dscp.benefit_ms
                ));
            }
        }
        _ => {}
    }

    advice
}

#[derive(Debug, Clone, Copy, Default)]
struct ProbeSample {
    cs0: Option<f64>,
    ef: Option<f64>,
    cs1: Option<f64>,
}

struct LoadPhaseTracker {
    all_rtts: Vec<f64>,
    all_ef_rtts: Vec<f64>,
    all_cs1_rtts: Vec<f64>,
    all_attempted: u32,
    all_lost: u32,
    steady_rtts: Vec<f64>,
    steady_ef_rtts: Vec<f64>,
    steady_cs1_rtts: Vec<f64>,
    steady_attempted: u32,
    steady_lost: u32,
    steady_base_bytes: Option<u64>,
    steady_base_bytes_b: Option<u64>,
    steady_base_ts: Option<Instant>,
}

impl LoadPhaseTracker {
    fn new() -> Self {
        Self {
            all_rtts: Vec::new(),
            all_ef_rtts: Vec::new(),
            all_cs1_rtts: Vec::new(),
            all_attempted: 0,
            all_lost: 0,
            steady_rtts: Vec::new(),
            steady_ef_rtts: Vec::new(),
            steady_cs1_rtts: Vec::new(),
            steady_attempted: 0,
            steady_lost: 0,
            steady_base_bytes: None,
            steady_base_bytes_b: None,
            steady_base_ts: None,
        }
    }

    fn record_tick(
        &mut self,
        is_warmup: bool,
        prev_bytes: u64,
        prev_bytes_b: u64,
        prev_ts: Instant,
        sample: ProbeSample,
    ) {
        if !is_warmup && self.steady_base_ts.is_none() {
            self.steady_base_bytes = Some(prev_bytes);
            self.steady_base_bytes_b = Some(prev_bytes_b);
            self.steady_base_ts = Some(prev_ts);
        }
        self.all_attempted += 1;
        match sample.cs0 {
            Some(ms) => self.all_rtts.push(ms),
            None => self.all_lost += 1,
        }
        if let Some(ms) = sample.ef {
            self.all_ef_rtts.push(ms);
        }
        if let Some(ms) = sample.cs1 {
            self.all_cs1_rtts.push(ms);
        }
        if !is_warmup {
            self.steady_attempted += 1;
            match sample.cs0 {
                Some(ms) => self.steady_rtts.push(ms),
                None => self.steady_lost += 1,
            }
            if let Some(ms) = sample.ef {
                self.steady_ef_rtts.push(ms);
            }
            if let Some(ms) = sample.cs1 {
                self.steady_cs1_rtts.push(ms);
            }
        }
    }

    fn finalize_track_p50(steady: &[f64], all: &[f64]) -> Option<f64> {
        if steady.len() >= 3 {
            Some(compute_latency_stats(steady).p50_ms)
        } else if !all.is_empty() {
            Some(compute_latency_stats(all).p50_ms)
        } else {
            None
        }
    }

    fn finalize_latency(&self) -> (LatencyStats, Option<f64>, Option<f64>, bool) {
        let use_steady = self.steady_rtts.len() >= 3;
        let lat = if use_steady {
            compute_latency_stats_with_loss(
                &self.steady_rtts,
                self.steady_attempted,
                self.steady_lost,
            )
        } else {
            compute_latency_stats_with_loss(&self.all_rtts, self.all_attempted, self.all_lost)
        };
        let ef_p50 = Self::finalize_track_p50(&self.steady_ef_rtts, &self.all_ef_rtts);
        let cs1_p50 = Self::finalize_track_p50(&self.steady_cs1_rtts, &self.all_cs1_rtts);
        (lat, ef_p50, cs1_p50, use_steady)
    }

    fn finalize_avg_mbps_from(
        base_bytes: Option<u64>,
        base_ts: Option<Instant>,
        use_steady: bool,
        total_b: u64,
        dur_ms: u64,
        phase_end: Instant,
    ) -> f64 {
        let overall = (total_b as f64 * 8.0) / ((dur_ms as f64 / 1000.0) * 1_000_000.0);
        if let (true, Some(base_b), Some(bts)) = (use_steady, base_bytes, base_ts) {
            let steady_b = total_b.saturating_sub(base_b);
            let steady_s = phase_end.saturating_duration_since(bts).as_secs_f64();
            if steady_b > 0 && steady_s > 0.05 {
                return (steady_b as f64 * 8.0) / (steady_s * 1_000_000.0);
            }
        }
        overall
    }

    fn finalize_avg_mbps(
        &self,
        use_steady: bool,
        total_b: u64,
        dur_ms: u64,
        phase_end: Instant,
    ) -> f64 {
        Self::finalize_avg_mbps_from(
            self.steady_base_bytes,
            self.steady_base_ts,
            use_steady,
            total_b,
            dur_ms,
            phase_end,
        )
    }

    fn finalize_avg_mbps_b(
        &self,
        use_steady: bool,
        total_b: u64,
        dur_ms: u64,
        phase_end: Instant,
    ) -> f64 {
        Self::finalize_avg_mbps_from(
            self.steady_base_bytes_b,
            self.steady_base_ts,
            use_steady,
            total_b,
            dur_ms,
            phase_end,
        )
    }
}

fn ensure_probes_connected(
    probe: &mut ProbeClient,
    probe_ef: &mut Option<ProbeClient>,
    probe_cs1: &mut Option<ProbeClient>,
    timeout: Duration,
) {
    let need_cs0 = probe.local_addr().is_none();
    let need_ef = probe_ef.as_ref().is_some_and(|c| c.local_addr().is_none());
    let need_cs1 = probe_cs1.as_ref().is_some_and(|c| c.local_addr().is_none());
    if !need_cs0 && !need_ef && !need_cs1 {
        return;
    }
    thread::scope(|s| {
        let ef_h = if need_ef {
            probe_ef.as_mut().map(|c| {
                s.spawn(move || {
                    let _ = c.connect(timeout);
                })
            })
        } else {
            None
        };
        let cs1_h = if need_cs1 {
            probe_cs1.as_mut().map(|c| {
                s.spawn(move || {
                    let _ = c.connect(timeout);
                })
            })
        } else {
            None
        };
        if need_cs0 {
            let _ = probe.connect(timeout);
        }
        if let Some(h) = ef_h {
            let _ = h.join();
        }
        if let Some(h) = cs1_h {
            let _ = h.join();
        }
    });
}

fn measure_probes(
    probe: &mut ProbeClient,
    probe_ef: &mut Option<ProbeClient>,
    probe_cs1: &mut Option<ProbeClient>,
    timeout: Duration,
) -> ProbeSample {
    if probe_ef.is_none() && probe_cs1.is_none() {
        return ProbeSample {
            cs0: probe.measure_rtt_ms(timeout).ok(),
            ef: None,
            cs1: None,
        };
    }
    thread::scope(|s| {
        let ef_handle = probe_ef
            .as_mut()
            .map(|c| s.spawn(|| c.measure_rtt_ms(timeout).ok()));
        let cs1_handle = probe_cs1
            .as_mut()
            .map(|c| s.spawn(|| c.measure_rtt_ms(timeout).ok()));
        let cs0 = probe.measure_rtt_ms(timeout).ok();
        let ef = ef_handle.and_then(|h| h.join().unwrap_or(None));
        let cs1 = cs1_handle.and_then(|h| h.join().unwrap_or(None));
        ProbeSample { cs0, ef, cs1 }
    })
}

fn measure_and_sync_probes(
    probe: &mut ProbeClient,
    probe_ef: &mut Option<ProbeClient>,
    probe_cs1: &mut Option<ProbeClient>,
    dscp_session: &mut DscpSession,
    timeout: Duration,
) -> ProbeSample {
    // Reconnect any closed probe sockets and sync nftables DSCP rules BEFORE probing,
    // then sync again AFTER probing in case a silent keep-alive reconnect changed local_addr().
    ensure_probes_connected(probe, probe_ef, probe_cs1, timeout);
    dscp_session.sync(probe_ef, probe_cs1);
    let sample = measure_probes(probe, probe_ef, probe_cs1, timeout);
    dscp_session.sync(probe_ef, probe_cs1);
    sample
}

struct DscpSession {
    wan_iface: Option<String>,
    guard: Option<DscpTagGuard>,
    nft_applied: bool,
    nft_attach_attempted: bool,
    ef_tagged_acc: u64,
    cs1_tagged_acc: u64,
}

impl DscpSession {
    fn new(wan_iface: Option<String>) -> Self {
        Self {
            wan_iface,
            guard: None,
            nft_applied: false,
            nft_attach_attempted: false,
            ef_tagged_acc: 0,
            cs1_tagged_acc: 0,
        }
    }

    fn sync(&mut self, probe_ef: &Option<ProbeClient>, probe_cs1: &Option<ProbeClient>) {
        let (Some(ef_client), Some(wan)) = (probe_ef.as_ref(), self.wan_iface.as_deref()) else {
            return;
        };
        let (Some(ef_local), Some(ef_peer)) = (ef_client.local_addr(), ef_client.peer_addr())
        else {
            return;
        };
        let cs1_tuple = probe_cs1
            .as_ref()
            .and_then(|c| Some((c.peer_addr()?, c.local_addr()?.port())));

        if !self.nft_attach_attempted {
            self.nft_attach_attempted = true;
            if let Ok(guard) = DscpTagGuard::attach_probes(wan, ef_peer, ef_local.port(), cs1_tuple)
            {
                self.guard = Some(guard);
                self.nft_applied = true;
            }
            return;
        }
        if !self.nft_applied {
            return;
        }
        let matches = self
            .guard
            .as_ref()
            .is_some_and(|g| g.matches_probes(ef_peer, ef_local.port(), cs1_tuple));
        if !matches {
            if let Some(old) = self.guard.take() {
                let (ef_p, cs1_p) = old.read_tagged_packets();
                self.ef_tagged_acc = self.ef_tagged_acc.saturating_add(ef_p);
                self.cs1_tagged_acc = self.cs1_tagged_acc.saturating_add(cs1_p);
                drop(old);
            }
            if let Ok(guard) = DscpTagGuard::attach_probes(wan, ef_peer, ef_local.port(), cs1_tuple)
            {
                self.guard = Some(guard);
            }
        }
    }

    fn finish(mut self) -> (bool, u64, u64) {
        if let Some(guard) = self.guard.take() {
            let (ef_p, cs1_p) = guard.read_tagged_packets();
            self.ef_tagged_acc = self.ef_tagged_acc.saturating_add(ef_p);
            self.cs1_tagged_acc = self.cs1_tagged_acc.saturating_add(cs1_p);
            drop(guard);
        }
        (self.nft_applied, self.ef_tagged_acc, self.cs1_tagged_acc)
    }
}

#[derive(Default)]
struct LivePatch {
    rtt: Option<f64>,
    ef_rtt: Option<f64>,
    cs1_rtt: Option<f64>,
    mbps: f64,
    idle: Option<LatencyStats>,
    download: Option<PhaseMetrics>,
    upload: Option<PhaseMetrics>,
    bidirectional: Option<BidirMetrics>,
    point: Option<TimelinePoint>,
}

/// Execute the full asynchronous bufferbloat benchmark (`standard`: 3 phases, `rrul`: 4 phases)
/// on the calling thread, streaming live updates into `live` and aborting promptly on `cancel`.
#[allow(clippy::too_many_arguments)]
pub fn execute_benchmark(
    job_id: String,
    source: ResolvedSource,
    cfg: BufferbloatConfig,
    timing: RunTiming,
    triggered_by: String,
    live: Arc<Mutex<LiveRunState>>,
    cancel: Arc<AtomicBool>,
) -> Result<BufferbloatRunRecord, String> {
    let probe_url = ParsedUrl::parse(&source.probe_url)
        .map_err(|e| format!("invalid probe_url '{}': {e}", source.probe_url))?;
    let dl_url = if source.download_url.trim().is_empty() {
        None
    } else {
        Some(
            ParsedUrl::parse(&source.download_url)
                .map_err(|e| format!("invalid download_url '{}': {e}", source.download_url))?,
        )
    };
    let ul_url = if source.upload_url.trim().is_empty() {
        None
    } else {
        Some(
            ParsedUrl::parse(&source.upload_url)
                .map_err(|e| format!("invalid upload_url '{}': {e}", source.upload_url))?,
        )
    };

    let effective_mode = cfg.normalized_mode();
    let is_rrul = effective_mode == MODE_RRUL;
    let run_bidir = is_rrul && timing.bidir_ms > 0 && dl_url.is_some() && ul_url.is_some();

    let run_start = Instant::now();
    let total_plan_ms = timing
        .idle_ms
        .saturating_add(if dl_url.is_some() { timing.dl_ms } else { 0 })
        .saturating_add(if ul_url.is_some() { timing.ul_ms } else { 0 })
        .saturating_add(if run_bidir { timing.bidir_ms } else { 0 })
        .max(1);
    let interval = Duration::from_millis(timing.probe_interval_ms.clamp(25, 1000));
    let workers = timing.concurrency.clamp(1, 8) as usize;
    let probe_timeout = Duration::from_millis(1500);
    let warmup_ms = cfg.warmup_ms.min(MAX_WARMUP_MS);

    let mut probe = ProbeClient::new_pinned(probe_url.clone(), probe_timeout, None);
    let mut probe_ef = if cfg.dscp_probe_enabled {
        Some(ProbeClient::new_pinned(probe_url.clone(), probe_timeout, None))
    } else {
        None
    };
    let mut probe_cs1 = if cfg.dscp_probe_enabled && is_rrul {
        Some(ProbeClient::new_pinned(probe_url.clone(), probe_timeout, None))
    } else {
        None
    };

    // Pin all 3 DSCP probe tracks to the exact same resolved edge IP before idle probing
    // so DNS round-robin / multi-CDN drift never skews CS0 vs EF vs CS1 RTTs.
    let _ = probe.ensure_connected();
    let pinned_addr = probe.peer_addr().or_else(|| {
        resolve_probe_addrs(&probe_url)
            .ok()
            .and_then(|v| v.into_iter().next())
    });
    if let Some(addr) = pinned_addr {
        probe.set_pinned_addr(Some(addr));
        if let Some(ref mut ef) = probe_ef {
            ef.set_pinned_addr(Some(addr));
        }
        if let Some(ref mut cs1) = probe_cs1 {
            cs1.set_pinned_addr(Some(addr));
        }
    }
    let probe_resolved_ip = pinned_addr.map(|a| a.ip().to_string());

    // Prepare kernel-verified DSCP probes (`EF`, and `CS1` in RRUL mode) when WAN is detectable.
    let wan_iface = if cfg.dscp_probe_enabled {
        detect_wan_iface()
    } else {
        None
    };
    let qos_consumer = match wan_iface.as_deref() {
        Some(wan) => detect_qos_consumer(wan),
        None => QosConsumer {
            kind: "none".to_string(),
            active: false,
            wan_iface: String::new(),
            detail: "未检测到 diffserv QoS 队列".to_string(),
        },
    };
    let mut dscp_session = DscpSession::new(wan_iface.clone());

    ensure_probes_connected(&mut probe, &mut probe_ef, &mut probe_cs1, probe_timeout);
    dscp_session.sync(&probe_ef, &probe_cs1);

    let mut timeline: Vec<TimelinePoint> = Vec::with_capacity(256);

    let update_live = |phase: &str, patch: LivePatch| {
        let elapsed = run_start.elapsed().as_millis() as u64;
        let pct = ((elapsed.saturating_mul(100)) / total_plan_ms).min(99) as u8;
        let mut g = live.lock().unwrap_or_else(|e| e.into_inner());
        g.phase = phase.to_string();
        g.progress_pct = pct;
        g.elapsed_ms = elapsed;
        g.current_rtt_ms = patch.rtt.map(round1);
        g.current_ef_rtt_ms = patch.ef_rtt.map(round1);
        g.current_cs1_rtt_ms = patch.cs1_rtt.map(round1);
        g.current_mbps = round1(patch.mbps);
        if let Some(i) = patch.idle {
            g.idle = Some(i);
        }
        if let Some(d) = patch.download {
            g.download = Some(d);
        }
        if let Some(u) = patch.upload {
            g.upload = Some(u);
        }
        if let Some(b) = patch.bidirectional {
            g.bidirectional = Some(b);
        }
        if let Some(p) = patch.point {
            g.samples.push(p);
        }
    };

    // -------------------------------------------------------------------------
    // Phase 1: Idle baseline (5s, 200ms probe cadence)
    // -------------------------------------------------------------------------
    update_live("idle", LivePatch::default());
    let mut idle_rtts: Vec<f64> = Vec::new();
    let mut idle_ef_rtts: Vec<f64> = Vec::new();
    let mut idle_cs1_rtts: Vec<f64> = Vec::new();
    let mut idle_attempted = 0u32;
    let mut idle_lost = 0u32;
    let idle_deadline = Instant::now() + Duration::from_millis(timing.idle_ms);
    while !cancel.load(Ordering::Acquire) && Instant::now() < idle_deadline {
        let tick_start = Instant::now();
        let sample = measure_and_sync_probes(
            &mut probe,
            &mut probe_ef,
            &mut probe_cs1,
            &mut dscp_session,
            probe_timeout,
        );
        idle_attempted += 1;
        match sample.cs0 {
            Some(ms) => idle_rtts.push(ms),
            None => idle_lost += 1,
        }
        if let Some(ms) = sample.ef {
            idle_ef_rtts.push(ms);
        }
        if let Some(ms) = sample.cs1 {
            idle_cs1_rtts.push(ms);
        }
        let pt = TimelinePoint {
            t_ms: run_start.elapsed().as_millis() as u64,
            phase: "idle".to_string(),
            rtt_ms: sample.cs0.map(round1),
            ef_rtt_ms: sample.ef.map(round1),
            cs1_rtt_ms: sample.cs1.map(round1),
            mbps: 0.0,
            ul_mbps: None,
            warmup: false,
        };
        timeline.push(pt.clone());
        update_live(
            "idle",
            LivePatch {
                rtt: sample.cs0,
                ef_rtt: sample.ef,
                cs1_rtt: sample.cs1,
                point: Some(pt),
                ..LivePatch::default()
            },
        );
        if let Some(rem) = interval.checked_sub(tick_start.elapsed()) {
            sleep_interruptible(rem, &cancel, idle_deadline);
        }
    }
    if cancel.load(Ordering::Acquire) {
        return Err("cancelled".to_string());
    }
    if idle_rtts.is_empty() {
        return Err("idle probe received 0 valid RTT responses".to_string());
    }
    let idle_stats = compute_latency_stats_with_loss(&idle_rtts, idle_attempted, idle_lost);
    let ef_idle_p50 = if idle_ef_rtts.is_empty() {
        idle_stats.p50_ms
    } else {
        compute_latency_stats(&idle_ef_rtts).p50_ms
    };
    let cs1_idle_p50 = if idle_cs1_rtts.is_empty() {
        None
    } else {
        Some(compute_latency_stats(&idle_cs1_rtts).p50_ms)
    };
    let (idle_spread_ms, idle_baseline_noisy, idle_noise_note) =
        detect_idle_baseline_noise(&idle_rtts, &idle_ef_rtts, &idle_cs1_rtts);
    let rpm_idle = compute_rpm(idle_stats.avg_ms);
    update_live(
        "idle",
        LivePatch {
            rtt: Some(idle_stats.p50_ms),
            ef_rtt: (!idle_ef_rtts.is_empty()).then_some(ef_idle_p50),
            cs1_rtt: cs1_idle_p50,
            idle: Some(idle_stats.clone()),
            ..LivePatch::default()
        },
    );

    // Snapshot WAN qdisc counters immediately before load phases begin.
    let qdisc_before = wan_iface.as_deref().and_then(read_qdisc_snapshot);

    // -------------------------------------------------------------------------
    // Phase 2: Download load (15s standard / 12s rrul)
    // -------------------------------------------------------------------------
    let (dl_metrics, _dl_ef_p50, _dl_cs1_p50) = if let Some(ref url) = dl_url {
        let phase_start = Instant::now();
        let phase_deadline = phase_start + Duration::from_millis(timing.dl_ms);
        let byte_cap = cfg.dl_max_mb.clamp(16, 4096) * 1024 * 1024;
        let bytes_counter = Arc::new(AtomicU64::new(0));
        let phase_cancel = Arc::new(AtomicBool::new(false));
        let worker_errs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let u = url.clone();
            let bc = Arc::clone(&bytes_counter);
            let pc = Arc::clone(&phase_cancel);
            let gc = Arc::clone(&cancel);
            let errs = Arc::clone(&worker_errs);
            handles.push(thread::spawn(move || {
                let res = run_download_worker(&u, phase_deadline, byte_cap, &bc, &gc);
                if let (Err(e), false, false) = (
                    res,
                    pc.load(Ordering::Acquire),
                    gc.load(Ordering::Acquire),
                ) {
                    errs.lock().unwrap_or_else(|x| x.into_inner()).push(e);
                }
            }));
        }

        let mut tracker = LoadPhaseTracker::new();
        let mut prev_bytes = 0u64;
        let mut prev_ts = phase_start;
        let mut peak_mbps = 0.0f64;

        while !cancel.load(Ordering::Acquire) && Instant::now() < phase_deadline {
            let tick_start = Instant::now();
            let is_warmup = warmup_ms > 0 && (phase_start.elapsed().as_millis() as u64) < warmup_ms;
            let sample = measure_and_sync_probes(
                &mut probe,
                &mut probe_ef,
                &mut probe_cs1,
                &mut dscp_session,
                probe_timeout,
            );
            tracker.record_tick(is_warmup, prev_bytes, 0, prev_ts, sample);

            let now_ts = Instant::now();
            let cur_bytes = bytes_counter.load(Ordering::Relaxed);
            let dt = now_ts.saturating_duration_since(prev_ts).as_secs_f64();
            let inst_mbps = if dt > 0.005 {
                ((cur_bytes.saturating_sub(prev_bytes)) as f64 * 8.0) / (dt * 1_000_000.0)
            } else {
                0.0
            };
            if inst_mbps > peak_mbps {
                peak_mbps = inst_mbps;
            }
            prev_bytes = cur_bytes;
            prev_ts = now_ts;

            let pt = TimelinePoint {
                t_ms: run_start.elapsed().as_millis() as u64,
                phase: "download".to_string(),
                rtt_ms: sample.cs0.map(round1),
                ef_rtt_ms: sample.ef.map(round1),
                cs1_rtt_ms: sample.cs1.map(round1),
                mbps: round1(inst_mbps),
                ul_mbps: None,
                warmup: is_warmup,
            };
            timeline.push(pt.clone());
            update_live(
                "download",
                LivePatch {
                    rtt: sample.cs0,
                    ef_rtt: sample.ef,
                    cs1_rtt: sample.cs1,
                    mbps: inst_mbps,
                    point: Some(pt),
                    ..LivePatch::default()
                },
            );

            if let Some(rem) = interval.checked_sub(tick_start.elapsed()) {
                sleep_interruptible(rem, &cancel, phase_deadline);
            }
        }
        phase_cancel.store(true, Ordering::Release);
        for h in handles {
            let _ = h.join();
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled".to_string());
        }

        let phase_end = Instant::now();
        let dur_ms = phase_end.saturating_duration_since(phase_start).as_millis().max(1) as u64;
        let total_b = bytes_counter.load(Ordering::Relaxed);
        let (lat, ef_p50, cs1_p50, use_steady) = tracker.finalize_latency();
        let metrics = if total_b == 0 || lat.samples == 0 {
            let err_msg = worker_errs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .first()
                .cloned()
                .unwrap_or_else(|| "no download bytes received".to_string());
            PhaseMetrics::unsatisfied(err_msg, dur_ms, lat)
        } else {
            let avg_mbps = tracker.finalize_avg_mbps(use_steady, total_b, dur_ms, phase_end);
            let peak = peak_mbps.max(avg_mbps);
            let delta = (lat.p50_ms - idle_stats.p50_ms).max(0.0);
            let sat = cfg
                .reference_dl_mbps
                .filter(|v| *v > 0.0)
                .map(|r| peak >= r * 0.75);
            PhaseMetrics {
                status: "ok".to_string(),
                reason: None,
                bytes: total_b,
                duration_ms: dur_ms,
                mbps_avg: round1(avg_mbps),
                mbps_peak: round1(peak),
                rpm: compute_rpm(lat.avg_ms),
                latency: lat,
                delta_ms: round1(delta),
                saturated: sat,
            }
        };
        (metrics, ef_p50, cs1_p50)
    } else {
        (PhaseMetrics::skipped("no_download_url"), None, None)
    };
    update_live(
        "download",
        LivePatch {
            download: Some(dl_metrics.clone()),
            ..LivePatch::default()
        },
    );

    // -------------------------------------------------------------------------
    // Phase 3: Upload load (15s standard / 12s rrul)
    // -------------------------------------------------------------------------
    let (ul_metrics, ul_ef_p50, ul_cs1_p50) = if let Some(ref url) = ul_url {
        let phase_start = Instant::now();
        let phase_deadline = phase_start + Duration::from_millis(timing.ul_ms);
        let byte_cap = cfg.ul_max_mb.clamp(8, 2048) * 1024 * 1024;
        let bytes_counter = Arc::new(AtomicU64::new(0));
        let phase_cancel = Arc::new(AtomicBool::new(false));
        let worker_errs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let u = url.clone();
            let bc = Arc::clone(&bytes_counter);
            let pc = Arc::clone(&phase_cancel);
            let gc = Arc::clone(&cancel);
            let errs = Arc::clone(&worker_errs);
            handles.push(thread::spawn(move || {
                let res = run_upload_worker(&u, phase_deadline, byte_cap, &bc, &gc);
                if let (Err(e), false, false) = (
                    res,
                    pc.load(Ordering::Acquire),
                    gc.load(Ordering::Acquire),
                ) {
                    errs.lock().unwrap_or_else(|x| x.into_inner()).push(e);
                }
            }));
        }

        let mut tracker = LoadPhaseTracker::new();
        let mut prev_bytes = 0u64;
        let mut prev_ts = phase_start;
        let mut peak_mbps = 0.0f64;

        while !cancel.load(Ordering::Acquire) && Instant::now() < phase_deadline {
            let tick_start = Instant::now();
            let is_warmup = warmup_ms > 0 && (phase_start.elapsed().as_millis() as u64) < warmup_ms;
            let sample = measure_and_sync_probes(
                &mut probe,
                &mut probe_ef,
                &mut probe_cs1,
                &mut dscp_session,
                probe_timeout,
            );
            tracker.record_tick(is_warmup, prev_bytes, 0, prev_ts, sample);

            let now_ts = Instant::now();
            let cur_bytes = bytes_counter.load(Ordering::Relaxed);
            let dt = now_ts.saturating_duration_since(prev_ts).as_secs_f64();
            let inst_mbps = if dt > 0.005 {
                ((cur_bytes.saturating_sub(prev_bytes)) as f64 * 8.0) / (dt * 1_000_000.0)
            } else {
                0.0
            };
            if inst_mbps > peak_mbps {
                peak_mbps = inst_mbps;
            }
            prev_bytes = cur_bytes;
            prev_ts = now_ts;

            let pt = TimelinePoint {
                t_ms: run_start.elapsed().as_millis() as u64,
                phase: "upload".to_string(),
                rtt_ms: sample.cs0.map(round1),
                ef_rtt_ms: sample.ef.map(round1),
                cs1_rtt_ms: sample.cs1.map(round1),
                mbps: round1(inst_mbps),
                ul_mbps: None,
                warmup: is_warmup,
            };
            timeline.push(pt.clone());
            update_live(
                "upload",
                LivePatch {
                    rtt: sample.cs0,
                    ef_rtt: sample.ef,
                    cs1_rtt: sample.cs1,
                    mbps: inst_mbps,
                    point: Some(pt),
                    ..LivePatch::default()
                },
            );

            if let Some(rem) = interval.checked_sub(tick_start.elapsed()) {
                sleep_interruptible(rem, &cancel, phase_deadline);
            }
        }
        phase_cancel.store(true, Ordering::Release);
        for h in handles {
            let _ = h.join();
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled".to_string());
        }

        let phase_end = Instant::now();
        let dur_ms = phase_end.saturating_duration_since(phase_start).as_millis().max(1) as u64;
        let total_b = bytes_counter.load(Ordering::Relaxed);
        let (lat, ef_p50, cs1_p50, use_steady) = tracker.finalize_latency();
        let errs = worker_errs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let metrics = if total_b == 0 || lat.samples == 0 {
            let reason = errs
                .first()
                .cloned()
                .unwrap_or_else(|| "upload rejected or returned 0 bytes".to_string());
            PhaseMetrics::unsatisfied(reason, dur_ms, lat)
        } else {
            let avg_mbps = tracker.finalize_avg_mbps(use_steady, total_b, dur_ms, phase_end);
            let peak = peak_mbps.max(avg_mbps);
            let delta = (lat.p50_ms - idle_stats.p50_ms).max(0.0);
            let sat = cfg
                .reference_ul_mbps
                .filter(|v| *v > 0.0)
                .map(|r| peak >= r * 0.75);
            PhaseMetrics {
                status: "ok".to_string(),
                reason: errs.first().cloned(),
                bytes: total_b,
                duration_ms: dur_ms,
                mbps_avg: round1(avg_mbps),
                mbps_peak: round1(peak),
                rpm: compute_rpm(lat.avg_ms),
                latency: lat,
                delta_ms: round1(delta),
                saturated: sat,
            }
        };
        (metrics, ef_p50, cs1_p50)
    } else {
        (
            PhaseMetrics::skipped("未配置上传源（可在高级设置添加自定义上传 URL）"),
            None,
            None,
        )
    };
    update_live(
        "upload",
        LivePatch {
            upload: Some(ul_metrics.clone()),
            ..LivePatch::default()
        },
    );

    // -------------------------------------------------------------------------
    // Phase 4 (RRUL mode): Simultaneous DL + UL Bidirectional saturation (10s)
    // -------------------------------------------------------------------------
    let (bidir_metrics, bidir_ef_p50, bidir_cs1_p50) = if is_rrul {
        match (&dl_url, &ul_url) {
            (Some(d_url), Some(u_url)) if timing.bidir_ms > 0 => {
                let phase_start = Instant::now();
                let phase_deadline = phase_start + Duration::from_millis(timing.bidir_ms);
                let dl_cap = cfg.dl_max_mb.clamp(16, 4096) * 1024 * 1024;
                let ul_cap = cfg.ul_max_mb.clamp(8, 2048) * 1024 * 1024;
                let dl_bytes = Arc::new(AtomicU64::new(0));
                let ul_bytes = Arc::new(AtomicU64::new(0));
                let phase_cancel = Arc::new(AtomicBool::new(false));
                let worker_errs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

                let half_workers = (workers / 2).max(2);
                let mut handles = Vec::with_capacity(half_workers * 2);
                for _ in 0..half_workers {
                    let u = d_url.clone();
                    let bc = Arc::clone(&dl_bytes);
                    let pc = Arc::clone(&phase_cancel);
                    let gc = Arc::clone(&cancel);
                    let errs = Arc::clone(&worker_errs);
                    handles.push(thread::spawn(move || {
                        let res = run_download_worker(&u, phase_deadline, dl_cap, &bc, &gc);
                        if let Err(e) = res {
                            if !pc.load(Ordering::Acquire) && !gc.load(Ordering::Acquire) {
                                errs.lock().unwrap_or_else(|x| x.into_inner()).push(e);
                            }
                        }
                    }));
                }
                for _ in 0..half_workers {
                    let u = u_url.clone();
                    let bc = Arc::clone(&ul_bytes);
                    let pc = Arc::clone(&phase_cancel);
                    let gc = Arc::clone(&cancel);
                    let errs = Arc::clone(&worker_errs);
                    handles.push(thread::spawn(move || {
                        let res = run_upload_worker(&u, phase_deadline, ul_cap, &bc, &gc);
                        if let Err(e) = res {
                            if !pc.load(Ordering::Acquire) && !gc.load(Ordering::Acquire) {
                                errs.lock().unwrap_or_else(|x| x.into_inner()).push(e);
                            }
                        }
                    }));
                }

                let mut tracker = LoadPhaseTracker::new();
                let mut prev_dl_b = 0u64;
                let mut prev_ul_b = 0u64;
                let mut prev_ts = phase_start;
                let mut dl_peak = 0.0f64;
                let mut ul_peak = 0.0f64;

                while !cancel.load(Ordering::Acquire) && Instant::now() < phase_deadline {
                    let tick_start = Instant::now();
                    let is_warmup =
                        warmup_ms > 0 && (phase_start.elapsed().as_millis() as u64) < warmup_ms;
                    let sample = measure_and_sync_probes(
                        &mut probe,
                        &mut probe_ef,
                        &mut probe_cs1,
                        &mut dscp_session,
                        probe_timeout,
                    );
                    tracker.record_tick(is_warmup, prev_dl_b, prev_ul_b, prev_ts, sample);

                    let now_ts = Instant::now();
                    let cur_dl = dl_bytes.load(Ordering::Relaxed);
                    let cur_ul = ul_bytes.load(Ordering::Relaxed);
                    let dt = now_ts.saturating_duration_since(prev_ts).as_secs_f64();
                    let (inst_dl, inst_ul) = if dt > 0.005 {
                        (
                            ((cur_dl.saturating_sub(prev_dl_b)) as f64 * 8.0) / (dt * 1_000_000.0),
                            ((cur_ul.saturating_sub(prev_ul_b)) as f64 * 8.0) / (dt * 1_000_000.0),
                        )
                    } else {
                        (0.0, 0.0)
                    };
                    if inst_dl > dl_peak {
                        dl_peak = inst_dl;
                    }
                    if inst_ul > ul_peak {
                        ul_peak = inst_ul;
                    }
                    prev_dl_b = cur_dl;
                    prev_ul_b = cur_ul;
                    prev_ts = now_ts;

                    let pt = TimelinePoint {
                        t_ms: run_start.elapsed().as_millis() as u64,
                        phase: "bidirectional".to_string(),
                        rtt_ms: sample.cs0.map(round1),
                        ef_rtt_ms: sample.ef.map(round1),
                        cs1_rtt_ms: sample.cs1.map(round1),
                        mbps: round1(inst_dl),
                        ul_mbps: Some(round1(inst_ul)),
                        warmup: is_warmup,
                    };
                    timeline.push(pt.clone());
                    update_live(
                        "bidirectional",
                        LivePatch {
                            rtt: sample.cs0,
                            ef_rtt: sample.ef,
                            cs1_rtt: sample.cs1,
                            mbps: inst_dl + inst_ul,
                            point: Some(pt),
                            ..LivePatch::default()
                        },
                    );

                    if let Some(rem) = interval.checked_sub(tick_start.elapsed()) {
                        sleep_interruptible(rem, &cancel, phase_deadline);
                    }
                }
                phase_cancel.store(true, Ordering::Release);
                for h in handles {
                    let _ = h.join();
                }
                if cancel.load(Ordering::Acquire) {
                    return Err("cancelled".to_string());
                }

                let phase_end = Instant::now();
                let dur_ms = phase_end
                    .saturating_duration_since(phase_start)
                    .as_millis()
                    .max(1) as u64;
                let total_dl = dl_bytes.load(Ordering::Relaxed);
                let total_ul = ul_bytes.load(Ordering::Relaxed);
                let (lat, ef_p50, cs1_p50, use_steady) = tracker.finalize_latency();
                let errs = worker_errs.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let metrics = if (total_dl == 0 && total_ul == 0) || lat.samples == 0 {
                    let reason = errs
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "bidirectional phase transferred 0 bytes".to_string());
                    BidirMetrics::unsatisfied(reason, dur_ms, lat)
                } else {
                    let dl_avg = tracker.finalize_avg_mbps(use_steady, total_dl, dur_ms, phase_end);
                    let ul_avg =
                        tracker.finalize_avg_mbps_b(use_steady, total_ul, dur_ms, phase_end);
                    let delta = (lat.p50_ms - idle_stats.p50_ms).max(0.0);
                    BidirMetrics {
                        status: "ok".to_string(),
                        reason: errs.first().cloned(),
                        dl_mbps_avg: round1(dl_avg),
                        dl_mbps_peak: round1(dl_peak.max(dl_avg)),
                        ul_mbps_avg: round1(ul_avg),
                        ul_mbps_peak: round1(ul_peak.max(ul_avg)),
                        duration_ms: dur_ms,
                        rpm: compute_rpm(lat.avg_ms),
                        latency: lat,
                        delta_ms: round1(delta),
                    }
                };
                update_live(
                    "bidirectional",
                    LivePatch {
                        bidirectional: Some(metrics.clone()),
                        ..LivePatch::default()
                    },
                );
                (Some(metrics), ef_p50, cs1_p50)
            }
            (_, None) => {
                let m = BidirMetrics::skipped("未配置上传源，无法执行 RRUL 双向满载");
                update_live(
                    "bidirectional",
                    LivePatch {
                        bidirectional: Some(m.clone()),
                        ..LivePatch::default()
                    },
                );
                (Some(m), None, None)
            }
            (None, _) => {
                let m = BidirMetrics::skipped("未配置下载源，无法执行 RRUL 双向满载");
                update_live(
                    "bidirectional",
                    LivePatch {
                        bidirectional: Some(m.clone()),
                        ..LivePatch::default()
                    },
                );
                (Some(m), None, None)
            }
            _ => (None, None, None),
        }
    } else {
        (None, None, None)
    };

    // Snapshot WAN qdisc counters after all load phases, read nft packet counts, and drop guard immediately.
    let qdisc_after = wan_iface.as_deref().and_then(read_qdisc_snapshot);
    let (voice_qdisc_delta_pkts, default_qdisc_delta_pkts, bulk_qdisc_delta_pkts) =
        match (qdisc_before, qdisc_after) {
            (Some(b), Some(a)) => (
                a.voice_pkts.saturating_sub(b.voice_pkts),
                a.default_pkts.saturating_sub(b.default_pkts),
                a.bulk_pkts.saturating_sub(b.bulk_pkts),
            ),
            _ => (0, 0, 0),
        };
    let (nft_applied, nft_tagged_packets, cs1_nft_tagged_packets) = dscp_session.finish();

    // -------------------------------------------------------------------------
    // Final Grading, 3-Track DSCP Verification, 4-Scenario Matrix & Advice
    // -------------------------------------------------------------------------
    let dl_ok = dl_metrics.status == "ok";
    let ul_ok = ul_metrics.status == "ok";
    let bidir_ok = bidir_metrics.as_ref().is_some_and(|b| b.status == "ok");
    let upload_skipped = !ul_ok;

    let (grade, worst_delta_ms, rpm_loaded) = if !dl_ok && !ul_ok && !bidir_ok {
        ("N/A".to_string(), 0.0, 0)
    } else {
        let mut worst = 0.0f64;
        let mut loaded_rpm = u32::MAX;
        if dl_ok {
            worst = worst.max(dl_metrics.delta_ms);
            if dl_metrics.rpm > 0 {
                loaded_rpm = loaded_rpm.min(dl_metrics.rpm);
            }
        }
        if ul_ok {
            worst = worst.max(ul_metrics.delta_ms);
            if ul_metrics.rpm > 0 {
                loaded_rpm = loaded_rpm.min(ul_metrics.rpm);
            }
        }
        if let Some(b) = bidir_metrics.as_ref().filter(|b| b.status == "ok") {
            worst = worst.max(b.delta_ms);
            if b.rpm > 0 {
                loaded_rpm = loaded_rpm.min(b.rpm);
            }
        }
        if loaded_rpm == u32::MAX {
            loaded_rpm = rpm_idle;
        }
        (waveform_grade(worst).to_string(), round1(worst), loaded_rpm)
    };

    // Strict egress-only DSCP phase selection: outbound DSCP only shapes local WAN egress
    // (upload / bidirectional), never download; never mix tracks across phases.
    let effective_ref_ul_mbps = cfg
        .reference_ul_mbps
        .filter(|v| v.is_finite() && *v > 0.0)
        .or_else(detect_qosmate_uprate_mbps);

    let (
        cs0_loaded_p50_ms,
        ef_loaded_p50_ms,
        cs1_loaded_p50_ms,
        egress_phase,
        egress_ul_mbps_avg,
        egress_ul_mbps_peak,
    ) = match (bidir_metrics.as_ref().filter(|b| b.status == "ok"), ul_ok) {
        (Some(b), true) => {
            let use_bidir = b.ul_mbps_avg >= (ul_metrics.mbps_avg * 0.6).max(5.0)
                || b.ul_mbps_avg >= ul_metrics.mbps_avg;
            if use_bidir {
                (
                    b.latency.p50_ms,
                    bidir_ef_p50.unwrap_or(0.0),
                    bidir_cs1_p50,
                    "bidirectional".to_string(),
                    b.ul_mbps_avg,
                    b.ul_mbps_peak,
                )
            } else {
                (
                    ul_metrics.latency.p50_ms,
                    ul_ef_p50.unwrap_or(0.0),
                    ul_cs1_p50,
                    "upload".to_string(),
                    ul_metrics.mbps_avg,
                    ul_metrics.mbps_peak,
                )
            }
        }
        (Some(b), false) => (
            b.latency.p50_ms,
            bidir_ef_p50.unwrap_or(0.0),
            bidir_cs1_p50,
            "bidirectional".to_string(),
            b.ul_mbps_avg,
            b.ul_mbps_peak,
        ),
        (None, true) => (
            ul_metrics.latency.p50_ms,
            ul_ef_p50.unwrap_or(0.0),
            ul_cs1_p50,
            "upload".to_string(),
            ul_metrics.mbps_avg,
            ul_metrics.mbps_peak,
        ),
        (None, false) => (0.0, 0.0, None, "none".to_string(), 0.0, 0.0),
    };

    let dscp = compute_dscp_verification(DscpInputs {
        enabled: cfg.dscp_probe_enabled,
        qos_consumer,
        nft_applied,
        nft_tagged_packets,
        cs1_nft_tagged_packets,
        voice_qdisc_delta_pkts,
        default_qdisc_delta_pkts,
        bulk_qdisc_delta_pkts,
        probe_resolved_ip,
        cs0_idle_p50_ms: idle_stats.p50_ms,
        ef_idle_p50_ms: ef_idle_p50,
        cs1_idle_p50_ms: cs1_idle_p50,
        idle_spread_ms,
        idle_baseline_noisy,
        idle_noise_note,
        egress_phase,
        egress_ul_mbps_avg,
        egress_ul_mbps_peak,
        reference_ul_mbps: effective_ref_ul_mbps,
        cs0_loaded_p50_ms,
        ef_loaded_p50_ms,
        cs1_loaded_p50_ms,
    });

    let scenarios = compute_scenario_scores(
        &idle_stats,
        &dl_metrics,
        &ul_metrics,
        bidir_metrics.as_ref(),
        worst_delta_ms,
    );

    let mut warnings = Vec::new();
    if let Some(pw) = source.proxy_warning.clone() {
        warnings.push(pw);
    }
    if upload_skipped {
        let reason = ul_metrics
            .reason
            .as_deref()
            .unwrap_or("upload skipped");
        warnings.push(format!("上传阶段未完成（{}）：当前评级仅反映下行负载，不代表上行队列表现。", reason));
    }
    let dl_under = dl_metrics.saturated == Some(false);
    let ul_under = ul_metrics.saturated == Some(false);
    let saturation_warning = dl_under || ul_under;
    if let (true, Some(r)) = (dl_under, cfg.reference_dl_mbps) {
        warnings.push(format!(
            "下行峰值 {:.1} Mbps 未达目标参考带宽 {:.0} Mbps 的 75%，未打满 WAN 队列，评级可能虚高。",
            dl_metrics.mbps_peak, r
        ));
    }
    if let (true, Some(r)) = (ul_under, cfg.reference_ul_mbps) {
        warnings.push(format!(
            "上行峰值 {:.1} Mbps 未达目标参考带宽 {:.0} Mbps 的 75%，未打满 WAN 队列，评级可能虚高。",
            ul_metrics.mbps_peak, r
        ));
    }

    let advice = build_advice(
        &dl_metrics,
        &ul_metrics,
        bidir_metrics.as_ref(),
        saturation_warning,
        cfg.reference_dl_mbps,
        cfg.reference_ul_mbps,
        &dscp,
    );

    Ok(BufferbloatRunRecord {
        id: job_id,
        ts: now_unix_secs(),
        test_mode: effective_mode.to_string(),
        source_id: source.id,
        source_name: source.name,
        grade,
        worst_delta_ms,
        idle: idle_stats,
        rpm_idle,
        rpm_loaded,
        download: dl_metrics,
        upload: ul_metrics,
        bidirectional: bidir_metrics,
        upload_skipped,
        saturation_warning,
        warnings,
        advice,
        note: String::new(),
        triggered_by,
        samples: timeline,
        dscp,
        scenarios,
    })
}

fn sleep_interruptible(dur: Duration, cancel: &AtomicBool, deadline: Instant) {
    let target = (Instant::now() + dur).min(deadline);
    while Instant::now() < target && !cancel.load(Ordering::Acquire) {
        let step = target
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(25));
        if step.is_zero() {
            break;
        }
        thread::sleep(step);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_stats_computes_p99_and_loss() {
        let samples: Vec<f64> = (1..=100).map(|v| v as f64).collect();
        let st = compute_latency_stats_with_loss(&samples, 105, 5);
        assert_eq!(st.samples, 100);
        assert_eq!(st.attempted, 105);
        assert_eq!(st.lost, 5);
        assert_eq!(st.loss_pct, 4.8);
        assert_eq!(st.min_ms, 1.0);
        assert_eq!(st.p50_ms, 51.0);
        assert_eq!(st.p95_ms, 95.0);
        assert_eq!(st.p99_ms, 99.0);
        assert_eq!(st.max_ms, 100.0);

        let all_lost = compute_latency_stats_with_loss(&[], 10, 10);
        assert_eq!(all_lost.samples, 0);
        assert_eq!(all_lost.attempted, 10);
        assert_eq!(all_lost.lost, 10);
        assert_eq!(all_lost.loss_pct, 100.0);
    }

    #[test]
    fn timing_for_pro_modes_and_invalid_mode_fallback() {
        let std_t = timing_for_mode("standard", 4);
        assert_eq!(std_t.idle_ms, 5_000);
        assert_eq!(std_t.dl_ms, 15_000);
        assert_eq!(std_t.ul_ms, 15_000);
        assert_eq!(std_t.bidir_ms, 0);
        assert_eq!(std_t.probe_interval_ms, 200);
        assert_eq!(std_t.concurrency, 4);

        let rrul_t = timing_for_mode("rrul", 6);
        assert_eq!(rrul_t.idle_ms, 5_000);
        assert_eq!(rrul_t.dl_ms, 12_000);
        assert_eq!(rrul_t.ul_ms, 12_000);
        assert_eq!(rrul_t.bidir_ms, 10_000);
        assert_eq!(rrul_t.probe_interval_ms, 200);
        assert_eq!(rrul_t.concurrency, 6);

        // Legacy or invalid modes strictly fall back to "standard".
        assert_eq!(normalize_test_mode("quick"), "standard");
        assert_eq!(normalize_test_mode("deep"), "standard");
        assert_eq!(normalize_test_mode(""), "standard");
        assert_eq!(normalize_test_mode("RRUL"), "rrul");
        assert_eq!(timing_for_mode("quick", 4), std_t);
        assert_eq!(timing_for_mode("invalid", 99).concurrency, 8);
    }

    #[test]
    fn steady_state_warmup_discard_and_fallback() {
        let t0 = Instant::now();
        let mut tracker = LoadPhaseTracker::new();
        // Two warmup spikes followed by 4 steady-state samples -> warmup discarded!
        tracker.record_tick(
            true,
            0,
            0,
            t0,
            ProbeSample {
                cs0: Some(200.0),
                ef: Some(180.0),
                cs1: Some(260.0),
            },
        );
        tracker.record_tick(
            true,
            1000,
            500,
            t0,
            ProbeSample {
                cs0: Some(150.0),
                ef: Some(140.0),
                cs1: Some(220.0),
            },
        );
        tracker.record_tick(
            false,
            2000,
            1000,
            t0,
            ProbeSample {
                cs0: Some(12.0),
                ef: Some(8.0),
                cs1: Some(45.0),
            },
        );
        tracker.record_tick(
            false,
            3000,
            1500,
            t0,
            ProbeSample {
                cs0: Some(14.0),
                ef: Some(9.0),
                cs1: Some(50.0),
            },
        );
        tracker.record_tick(
            false,
            4000,
            2000,
            t0,
            ProbeSample {
                cs0: Some(13.0),
                ef: Some(8.5),
                cs1: Some(48.0),
            },
        );
        tracker.record_tick(false, 5000, 2500, t0, ProbeSample::default());

        let (lat, ef_p50, cs1_p50, used_steady) = tracker.finalize_latency();
        assert!(used_steady);
        assert_eq!(lat.samples, 3);
        assert_eq!(lat.attempted, 4);
        assert_eq!(lat.lost, 1);
        assert_eq!(lat.loss_pct, 25.0);
        assert_eq!(lat.p50_ms, 13.0);
        assert_eq!(ef_p50, Some(8.5));
        assert_eq!(cs1_p50, Some(48.0));

        // Fallback when fewer than 3 steady-state samples exist.
        let mut short = LoadPhaseTracker::new();
        short.record_tick(
            true,
            0,
            0,
            t0,
            ProbeSample {
                cs0: Some(20.0),
                ef: Some(10.0),
                cs1: None,
            },
        );
        short.record_tick(
            true,
            100,
            0,
            t0,
            ProbeSample {
                cs0: Some(22.0),
                ef: Some(11.0),
                cs1: None,
            },
        );
        short.record_tick(
            false,
            200,
            0,
            t0,
            ProbeSample {
                cs0: Some(24.0),
                ef: Some(12.0),
                cs1: None,
            },
        );
        let (lat2, ef2, cs1_2, used_steady2) = short.finalize_latency();
        assert!(!used_steady2);
        assert_eq!(lat2.samples, 3);
        assert_eq!(lat2.p50_ms, 22.0);
        assert_eq!(ef2, Some(11.0));
        assert_eq!(cs1_2, None);
    }

    #[test]
    fn dscp_verification_covers_all_five_statuses_and_three_track_summary() {
        let qos_active = QosConsumer {
            kind: "qosmate".to_string(),
            active: true,
            wan_iface: "pppoe-wan".to_string(),
            detail: "QoSmate (HFSC+CAKE · EF → 1:11)".to_string(),
        };
        let qos_cake = QosConsumer {
            kind: "sqm_cake_diffserv".to_string(),
            active: true,
            wan_iface: "eth1".to_string(),
            detail: "SQM CAKE (diffserv)".to_string(),
        };
        let qos_none = QosConsumer {
            kind: "none".to_string(),
            active: false,
            wan_iface: "pppoe-wan".to_string(),
            detail: "未检测到 diffserv QoS 队列".to_string(),
        };

        let base = DscpInputs {
            enabled: true,
            qos_consumer: qos_active.clone(),
            nft_applied: true,
            nft_tagged_packets: 42,
            cs1_nft_tagged_packets: 0,
            voice_qdisc_delta_pkts: 42,
            default_qdisc_delta_pkts: 5000,
            bulk_qdisc_delta_pkts: 0,
            probe_resolved_ip: Some("114.114.114.114".to_string()),
            cs0_idle_p50_ms: 10.0,
            ef_idle_p50_ms: 10.0,
            cs1_idle_p50_ms: None,
            idle_spread_ms: Some(0.0),
            idle_baseline_noisy: false,
            idle_noise_note: None,
            egress_phase: "upload".to_string(),
            egress_ul_mbps_avg: 85.0,
            egress_ul_mbps_peak: 92.0,
            reference_ul_mbps: Some(93.0),
            cs0_loaded_p50_ms: 42.1,
            ef_loaded_p50_ms: 13.3,
            cs1_loaded_p50_ms: None,
        };

        let d_off = compute_dscp_verification(DscpInputs {
            enabled: false,
            nft_applied: false,
            nft_tagged_packets: 0,
            ..base.clone()
        });
        assert_eq!(d_off.status, "disabled");
        assert_eq!(d_off.verdict, None);

        let d_unavail = compute_dscp_verification(DscpInputs {
            nft_applied: false,
            nft_tagged_packets: 0,
            ..base.clone()
        });
        assert_eq!(d_unavail.status, "unavailable");
        assert_eq!(d_unavail.verdict, None);

        let d_bypass = compute_dscp_verification(DscpInputs {
            nft_tagged_packets: 0,
            ..base.clone()
        });
        assert_eq!(d_bypass.status, "bypassed_wan");
        assert!(d_bypass.summary.contains("pppoe-wan"));
        assert_eq!(d_bypass.verdict, None);

        let d_noqos = compute_dscp_verification(DscpInputs {
            qos_consumer: qos_none,
            cs1_nft_tagged_packets: 35,
            voice_qdisc_delta_pkts: 0,
            ..base.clone()
        });
        assert_eq!(d_noqos.status, "tagged_no_qos");
        assert!(d_noqos.summary.contains("CS1 35"));
        assert_eq!(d_noqos.verdict, None);

        // Standard 2-track saturated egress verification.
        let d_ok = compute_dscp_verification(base.clone());
        assert_eq!(d_ok.status, "verified");
        assert!(d_ok.egress_saturated);
        assert_eq!(d_ok.verdict.as_deref(), Some("ef_advantage"));
        assert_eq!(d_ok.probe_resolved_ip.as_deref(), Some("114.114.114.114"));
        assert_eq!(d_ok.cs0_delta_ms, 32.1);
        assert_eq!(d_ok.ef_delta_ms, 3.3);
        assert_eq!(d_ok.benefit_ms, 28.8);
        assert_eq!(d_ok.cs1_delta_ms, None);
        assert!(d_ok.summary.contains("QoSmate 1:11"));
        assert!(d_ok.summary.contains("出向上行"));

        // RRUL 3-track QoSmate verification (bidirectional egress).
        let d_3track = compute_dscp_verification(DscpInputs {
            cs1_nft_tagged_packets: 40,
            bulk_qdisc_delta_pkts: 38,
            egress_phase: "bidirectional".to_string(),
            cs0_loaded_p50_ms: 34.8,
            ef_loaded_p50_ms: 13.2,
            cs1_idle_p50_ms: Some(10.0),
            cs1_loaded_p50_ms: Some(96.5),
            ..base.clone()
        });
        assert_eq!(d_3track.status, "verified");
        assert!(d_3track.egress_saturated);
        assert_eq!(d_3track.verdict.as_deref(), Some("ef_advantage"));
        assert_eq!(d_3track.cs1_nft_tagged_packets, 40);
        assert_eq!(d_3track.bulk_qdisc_delta_pkts, 38);
        assert_eq!(d_3track.cs1_loaded_p50_ms, Some(96.5));
        assert_eq!(d_3track.cs1_delta_ms, Some(86.5));
        assert!(d_3track.summary.contains("DSCP 三轨实证（出向双向）"));
        assert!(d_3track
            .summary
            .contains("EF +3.2ms < CS0 +24.8ms < CS1 +86.5ms"));
        assert!(d_3track.summary.contains("QoSmate 1:11/1:13/1:15"));

        // RRUL 3-track SQM CAKE verification.
        let d_cake = compute_dscp_verification(DscpInputs {
            qos_consumer: qos_cake,
            cs1_nft_tagged_packets: 28,
            bulk_qdisc_delta_pkts: 28,
            cs0_loaded_p50_ms: 25.0,
            ef_loaded_p50_ms: 12.0,
            cs1_idle_p50_ms: Some(10.0),
            cs1_loaded_p50_ms: Some(70.0),
            ..base.clone()
        });
        assert_eq!(d_cake.status, "verified");
        assert!(d_cake.egress_saturated);
        assert_eq!(d_cake.verdict.as_deref(), Some("ef_advantage"));
        assert!(d_cake.summary.contains("DSCP 三轨实证"));
        assert!(d_cake.summary.contains("SQM CAKE (diffserv)"));

        // Saturated flat tie & EF-worse verdicts.
        let d_tie = compute_dscp_verification(DscpInputs {
            cs0_loaded_p50_ms: 11.2,
            ef_loaded_p50_ms: 11.0,
            cs1_idle_p50_ms: Some(10.0),
            cs1_loaded_p50_ms: Some(11.8),
            ..base.clone()
        });
        assert_eq!(d_tie.verdict.as_deref(), Some("ties_uncongested"));

        let d_worse = compute_dscp_verification(DscpInputs {
            cs0_loaded_p50_ms: 12.0,
            ef_loaded_p50_ms: 18.0,
            ..base
        });
        assert_eq!(d_worse.verdict.as_deref(), Some("ef_worse"));
    }

    #[test]
    fn dscp_upload_unsaturated_and_no_egress_phase_skip_win_loss_verdict() {
        let qos_active = QosConsumer {
            kind: "qosmate".to_string(),
            active: true,
            wan_iface: "pppoe-wan".to_string(),
            detail: "QoSmate (HFSC+CAKE · EF → 1:11)".to_string(),
        };
        let mk = |phase: &str, ul_avg: f64, ul_peak: f64, ref_ul: Option<f64>| DscpInputs {
            enabled: true,
            qos_consumer: qos_active.clone(),
            nft_applied: true,
            nft_tagged_packets: 50,
            cs1_nft_tagged_packets: 45,
            voice_qdisc_delta_pkts: 50,
            default_qdisc_delta_pkts: 1200,
            bulk_qdisc_delta_pkts: 45,
            probe_resolved_ip: Some("183.192.1.1".to_string()),
            cs0_idle_p50_ms: 12.0,
            ef_idle_p50_ms: 12.0,
            cs1_idle_p50_ms: Some(12.0),
            idle_spread_ms: Some(0.4),
            idle_baseline_noisy: false,
            idle_noise_note: None,
            egress_phase: phase.to_string(),
            egress_ul_mbps_avg: ul_avg,
            egress_ul_mbps_peak: ul_peak,
            reference_ul_mbps: ref_ul,
            cs0_loaded_p50_ms: if phase == "none" { 0.0 } else { 28.0 },
            ef_loaded_p50_ms: if phase == "none" { 0.0 } else { 14.0 },
            cs1_loaded_p50_ms: if phase == "none" { None } else { Some(40.0) },
        };

        // Case 1: 26.2 Mbps against QoSmate/reference 93.0 Mbps -> < 45% avg -> unsaturated!
        let unsat_ref = compute_dscp_verification(mk("upload", 26.2, 31.0, Some(93.0)));
        assert_eq!(unsat_ref.status, "verified");
        assert!(!unsat_ref.egress_saturated);
        assert_eq!(unsat_ref.verdict.as_deref(), Some("upload_unsaturated"));
        assert!(unsat_ref.summary.contains("上行未打满"));
        assert!(unsat_ref.summary.contains("26.2 Mbps"));
        assert!(unsat_ref.summary.contains("93 Mbps"));
        assert!(!unsat_ref.summary.contains('<') && !unsat_ref.summary.contains('>'));

        // Case 2: 2.1 Mbps with no reference_ul_mbps (< 10 Mbps avg) -> unsaturated!
        let unsat_noref = compute_dscp_verification(mk("bidirectional", 2.1, 4.5, None));
        assert_eq!(unsat_noref.status, "verified");
        assert!(!unsat_noref.egress_saturated);
        assert_eq!(unsat_noref.verdict.as_deref(), Some("upload_unsaturated"));
        assert!(unsat_noref.summary.contains("上行未打满"));
        assert!(!unsat_noref.summary.contains('<') && !unsat_noref.summary.contains('>'));

        // Case 3: egress_phase == "none" (no upload/bidir completed) -> no_egress_phase!
        let no_egress = compute_dscp_verification(mk("none", 0.0, 0.0, Some(93.0)));
        assert_eq!(no_egress.status, "verified");
        assert!(!no_egress.egress_saturated);
        assert_eq!(no_egress.verdict.as_deref(), Some("no_egress_phase"));
        assert!(no_egress.summary.contains("未完成上行压测"));
        assert!(!no_egress.summary.contains('<') && !no_egress.summary.contains('>'));

        // Case 4: Burst-only stalled upload (0.6 Mbps avg / 85.9 Mbps peak) must never count as
        // saturated under either explicit reference_ul_mbps or fallback threshold.
        for ref_ul in [Some(93.0), None] {
            let burst_only = compute_dscp_verification(mk("upload", 0.6, 85.9, ref_ul));
            assert_eq!(burst_only.status, "verified");
            assert!(!burst_only.egress_saturated);
            assert_eq!(burst_only.verdict.as_deref(), Some("upload_unsaturated"));
            assert!(!burst_only.summary.contains('>') && !burst_only.summary.contains('<'));
        }

        // build_advice() must NOT emit DSCP latency comparison claims when !egress_saturated.
        let dl_ok = PhaseMetrics {
            status: "ok".to_string(),
            reason: None,
            bytes: 100_000_000,
            duration_ms: 10_000,
            mbps_avg: 800.0,
            mbps_peak: 860.0,
            latency: LatencyStats::default(),
            delta_ms: 6.0,
            rpm: 3000,
            saturated: Some(true),
        };
        let ul_unsat = PhaseMetrics {
            mbps_avg: 26.2,
            mbps_peak: 31.0,
            ..dl_ok.clone()
        };
        let adv = build_advice(
            &dl_ok,
            &ul_unsat,
            None,
            false,
            Some(930.0),
            Some(93.0),
            &unsat_ref,
        );
        assert!(
            !adv.iter().any(|line| line.contains("DSCP")),
            "unsaturated DSCP must not emit DSCP comparison advice, got {adv:?}"
        );
    }

    #[test]
    fn dscp_per_track_idle_baseline_delta_and_noise_detection() {
        // Differing per-track idle baselines (CS0=17.2, EF=15.1, CS1=13.8) -> spread = 3.4ms > 2.0ms.
        let (spread, noisy, note) = detect_idle_baseline_noise(
            &[17.0, 17.2, 17.4],
            &[14.9, 15.1, 15.3],
            &[13.6, 13.8, 14.0],
        );
        assert_eq!(spread, Some(3.4));
        assert!(noisy);
        assert!(note.as_deref().unwrap_or("").contains("3.4 ms"));

        // Verify compute_dscp_verification subtracts EACH track's own idle baseline.
        let qos_active = QosConsumer {
            kind: "qosmate".to_string(),
            active: true,
            wan_iface: "pppoe-wan".to_string(),
            detail: "QoSmate".to_string(),
        };
        let d = compute_dscp_verification(DscpInputs {
            enabled: true,
            qos_consumer: qos_active,
            nft_applied: true,
            nft_tagged_packets: 30,
            cs1_nft_tagged_packets: 30,
            voice_qdisc_delta_pkts: 30,
            default_qdisc_delta_pkts: 1000,
            bulk_qdisc_delta_pkts: 30,
            probe_resolved_ip: Some("114.114.114.114".to_string()),
            cs0_idle_p50_ms: 17.2,
            ef_idle_p50_ms: 15.1,
            cs1_idle_p50_ms: Some(13.8),
            idle_spread_ms: spread,
            idle_baseline_noisy: noisy,
            idle_noise_note: note,
            egress_phase: "upload".to_string(),
            egress_ul_mbps_avg: 88.0,
            egress_ul_mbps_peak: 92.0,
            reference_ul_mbps: Some(93.0),
            cs0_loaded_p50_ms: 27.2, // delta = 10.0
            ef_loaded_p50_ms: 18.1,  // delta = 3.0
            cs1_loaded_p50_ms: Some(43.8), // delta = 30.0
        });
        assert_eq!(d.cs0_idle_p50_ms, Some(17.2));
        assert_eq!(d.ef_idle_p50_ms, Some(15.1));
        assert_eq!(d.cs1_idle_p50_ms, Some(13.8));
        assert_eq!(d.cs0_delta_ms, 10.0);
        assert_eq!(d.ef_delta_ms, 3.0);
        assert_eq!(d.cs1_delta_ms, Some(30.0));
        assert_eq!(d.benefit_ms, 7.0);
        assert!(d.idle_baseline_noisy);
        assert_eq!(d.idle_spread_ms, Some(3.4));

        // Single-track idle spike: EF spikes to 180ms while CS1 stays flat around 50ms (same p50=50ms -> spread=0, spike=true).
        let (sp_spike, noisy_spike, note_spike) = detect_idle_baseline_noise(
            &[49.8, 50.0, 50.0, 50.5],
            &[49.9, 50.0, 50.0, 180.0],
            &[49.7, 50.0, 50.0, 50.2],
        );
        assert_eq!(sp_spike, Some(0.0));
        assert!(noisy_spike);
        assert!(note_spike.as_deref().unwrap_or("").contains("EF"));

        // Clean quiet baselines within <= 2.0ms and no spikes.
        let (sp_clean, noisy_clean, note_clean) = detect_idle_baseline_noise(
            &[14.8, 15.0, 15.2, 16.0],
            &[15.8, 16.0, 16.3, 17.5],
            &[16.6, 17.0, 17.2, 18.0],
        );
        assert_eq!(sp_clean, Some(2.0));
        assert!(!noisy_clean);
        assert_eq!(note_clean, None);

        // Fewer than 2 populated tracks -> None, false, None.
        assert_eq!(
            detect_idle_baseline_noise(&[10.0, 11.0, 12.0], &[], &[]),
            (None, false, None)
        );
    }

    #[test]
    fn scenario_scores_thresholds_and_ul_skipped_note() {
        let idle = LatencyStats {
            samples: 10,
            attempted: 10,
            lost: 0,
            loss_pct: 0.0,
            min_ms: 8.0,
            p50_ms: 10.0,
            p95_ms: 12.0,
            p99_ms: 13.0,
            avg_ms: 10.0,
            max_ms: 13.0,
            jitter_ms: 1.5,
        };
        let dl_good = PhaseMetrics {
            status: "ok".to_string(),
            reason: None,
            bytes: 100_000_000,
            duration_ms: 15000,
            mbps_avg: 500.0,
            mbps_peak: 600.0,
            latency: LatencyStats {
                samples: 65,
                attempted: 65,
                lost: 0,
                loss_pct: 0.0,
                min_ms: 12.0,
                p50_ms: 18.0,
                p95_ms: 25.0,
                p99_ms: 28.0,
                avg_ms: 18.0,
                max_ms: 28.0,
                jitter_ms: 3.0,
            },
            delta_ms: 8.0,
            rpm: 3333,
            saturated: Some(true),
        };
        let ul_skip = PhaseMetrics::skipped("no_upload_url");
        let sc = compute_scenario_scores(&idle, &dl_good, &ul_skip, None, 8.0);
        assert_eq!(sc.gaming.level, "ok");
        assert!(sc.gaming.pass);
        assert_eq!(sc.video_call.level, "ok");
        assert!(sc.video_call.reason.contains("未测上行"));
        assert_eq!(sc.voice_call.level, "ok");
        assert_eq!(sc.streaming_4k.level, "ok");

        // High bloat + low DL speed -> degraded scenarios.
        let mut dl_bad = dl_good.clone();
        dl_bad.delta_ms = 120.0;
        dl_bad.mbps_avg = 12.0;
        dl_bad.latency.jitter_ms = 35.0;
        dl_bad.latency.loss_pct = 2.5;
        let sc_bad = compute_scenario_scores(&idle, &dl_bad, &ul_skip, None, 120.0);
        assert_eq!(sc_bad.gaming.level, "fail");
        assert!(!sc_bad.gaming.pass);
        assert_eq!(sc_bad.video_call.level, "fail");
        assert_eq!(sc_bad.voice_call.level, "warn");
        assert_eq!(sc_bad.streaming_4k.level, "warn");
    }

    #[test]
    fn legacy_json_deserializes_cleanly_and_overrides_work() {
        // Legacy v0.1.0 / v0.1.2 config.json without test_mode or v0.2 fields must deserialize cleanly.
        let legacy_cfg = r#"{"preset_id":"apple_cn","concurrency":4}"#;
        let mut cfg: BufferbloatConfig = serde_json::from_str(legacy_cfg).expect("legacy config");
        assert_eq!(cfg.test_mode, "standard");
        assert_eq!(cfg.normalized_mode(), "standard");
        assert!(cfg.dscp_probe_enabled);
        assert_eq!(cfg.warmup_ms, DEFAULT_WARMUP_MS);
        assert_eq!(cfg.warmup_ms, 2000);
        assert!(cfg.download_url_override.is_empty());

        // Legacy config with obsolete test_mode normalizes cleanly to "standard".
        let legacy_mode_cfg: BufferbloatConfig =
            serde_json::from_str(r#"{"preset_id":"apple_cn","test_mode":"quick"}"#)
                .expect("legacy mode config");
        assert_eq!(legacy_mode_cfg.normalized_mode(), "standard");

        // URL overrides take precedence over preset URLs.
        cfg.upload_url_override = "https://example.com/ul".to_string();
        let resolved = cfg.resolve_source(Some("apple_cn")).unwrap();
        assert_eq!(resolved.upload_url, "https://example.com/ul");
        assert!(resolved.download_url.contains("mensura.cdn-apple.com"));

        // cn_dual preset resolves cleanly out of the box.
        let dual = BufferbloatConfig::default().resolve_source(Some("cn_dual")).unwrap();
        assert!(!dual.download_url.is_empty());
        assert!(!dual.upload_url.is_empty());
        assert!(dual.proxy_warning.is_some());

        // Legacy v0.1.0 history record without test_mode/bidirectional/dscp/scenarios/p99/cs1 fields.
        let legacy_v010 = r#"{
            "id": "bb_1",
            "ts": 1700000000,
            "source_id": "apple_cn",
            "source_name": "Apple CDN",
            "grade": "A",
            "worst_delta_ms": 10.0,
            "idle": {"samples": 10, "min_ms": 5.0, "p50_ms": 8.0, "p95_ms": 10.0, "avg_ms": 8.0, "max_ms": 11.0, "jitter_ms": 1.0},
            "rpm_idle": 7500,
            "rpm_loaded": 3333,
            "download": {"status": "ok", "bytes": 1000, "duration_ms": 1000, "mbps_avg": 100.0, "mbps_peak": 120.0, "latency": {"samples": 10, "min_ms": 10.0, "p50_ms": 18.0, "p95_ms": 22.0, "avg_ms": 18.0, "max_ms": 25.0, "jitter_ms": 2.0}, "delta_ms": 10.0, "rpm": 3333},
            "upload": {"status": "skipped", "bytes": 0, "duration_ms": 0, "mbps_avg": 0.0, "mbps_peak": 0.0, "latency": {"samples": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "avg_ms": 0.0, "max_ms": 0.0, "jitter_ms": 0.0}, "delta_ms": 0.0, "rpm": 0},
            "samples": [{"t_ms": 100, "phase": "idle", "rtt_ms": 8.0, "mbps": 0.0}]
        }"#;
        let rec: BufferbloatRunRecord =
            serde_json::from_str(legacy_v010).expect("legacy v0.1.0 history record");
        assert_eq!(rec.grade, "A");
        assert_eq!(rec.test_mode, "standard");
        assert!(rec.bidirectional.is_none());
        assert!(!rec.samples[0].warmup);
        assert_eq!(rec.samples[0].ef_rtt_ms, None);
        assert_eq!(rec.samples[0].cs1_rtt_ms, None);
        assert_eq!(rec.samples[0].ul_mbps, None);
        assert_eq!(rec.dscp.status, "");
        assert_eq!(rec.dscp.cs1_nft_tagged_packets, 0);
        assert_eq!(rec.dscp.bulk_qdisc_delta_pkts, 0);
        assert_eq!(rec.dscp.cs1_delta_ms, None);
        assert!(!rec.scenarios.gaming.pass);

        // Legacy v0.1.2 history record with v0.1.2 dscp & scenarios (no test_mode/bidirectional/cs1).
        let legacy_v012 = r#"{
            "id": "bb_2",
            "ts": 1700000100,
            "source_id": "cn_dual",
            "source_name": "Dual",
            "grade": "A+",
            "worst_delta_ms": 3.5,
            "idle": {"samples": 15, "attempted": 15, "lost": 0, "loss_pct": 0.0, "min_ms": 5.0, "p50_ms": 8.0, "p95_ms": 10.0, "p99_ms": 11.0, "avg_ms": 8.0, "max_ms": 11.0, "jitter_ms": 1.0},
            "rpm_idle": 7500,
            "rpm_loaded": 5217,
            "download": {"status": "ok", "bytes": 1000, "duration_ms": 8000, "mbps_avg": 500.0, "mbps_peak": 600.0, "latency": {"samples": 30, "min_ms": 9.0, "p50_ms": 11.5, "p95_ms": 14.0, "avg_ms": 11.5, "max_ms": 15.0, "jitter_ms": 1.2}, "delta_ms": 3.5, "rpm": 5217},
            "upload": {"status": "ok", "bytes": 500, "duration_ms": 8000, "mbps_avg": 50.0, "mbps_peak": 60.0, "latency": {"samples": 30, "min_ms": 9.0, "p50_ms": 11.0, "p95_ms": 13.0, "avg_ms": 11.0, "max_ms": 14.0, "jitter_ms": 1.0}, "delta_ms": 3.0, "rpm": 5455},
            "dscp": {"enabled": true, "nft_applied": true, "nft_tagged_packets": 40, "voice_qdisc_delta_pkts": 40, "default_qdisc_delta_pkts": 2000, "cs0_loaded_p50_ms": 11.5, "ef_loaded_p50_ms": 9.0, "cs0_delta_ms": 3.5, "ef_delta_ms": 1.0, "benefit_ms": 2.5, "status": "verified", "summary": "ok"}
        }"#;
        let rec2: BufferbloatRunRecord =
            serde_json::from_str(legacy_v012).expect("legacy v0.1.2 history record");
        assert_eq!(rec2.test_mode, "standard");
        assert!(rec2.bidirectional.is_none());
        assert_eq!(rec2.dscp.status, "verified");
        assert_eq!(rec2.dscp.cs1_loaded_p50_ms, None);
        assert_eq!(rec2.dscp.cs1_delta_ms, None);
    }

    #[test]
    fn curated_three_bidirectional_presets_and_legacy_preset_migration() {
        let presets = builtin_presets();
        assert_eq!(presets.len(), 3);
        let ids: Vec<&str> = presets.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["apple_cn", "cn_dual", "cloudflare"]);

        let bidir_count = presets.iter().filter(|p| !p.upload_url.is_empty()).count();
        let dl_only_count = presets.iter().filter(|p| p.upload_url.is_empty()).count();
        assert_eq!(bidir_count, 3);
        assert_eq!(dl_only_count, 0);

        let apple = &presets[0];
        assert_eq!(apple.id, "apple_cn");
        assert_eq!(
            apple.download_url,
            "https://mensura.cdn-apple.com/api/v1/gm/large"
        );
        assert_eq!(
            apple.upload_url,
            "https://mensura.cdn-apple.com/api/v1/gm/slurp"
        );
        assert!(apple.proxy_warning.is_none());
        assert!(apple.note.contains("/slurp"));

        assert!(presets[1].proxy_warning.is_some());
        assert!(presets[2].proxy_warning.is_some());

        // Legacy removed presets ustc_cn / tuna_cn / aliyun_cn migrate seamlessly to apple_cn.
        for legacy in ["ustc_cn", "tuna_cn", "aliyun_cn"] {
            let cfg = BufferbloatConfig {
                preset_id: legacy.to_string(),
                ..BufferbloatConfig::default()
            };
            let resolved = cfg.resolve_source(None).expect("legacy preset must migrate");
            assert_eq!(resolved.id, "apple_cn");
            assert_eq!(
                resolved.upload_url,
                "https://mensura.cdn-apple.com/api/v1/gm/slurp"
            );
            let via_ov = cfg
                .resolve_source(Some(legacy))
                .expect("legacy override must migrate");
            assert_eq!(via_ov.id, "apple_cn");
        }
        assert!(BufferbloatConfig::default()
            .resolve_source(Some("nonexistent_preset"))
            .is_err());
    }
}
