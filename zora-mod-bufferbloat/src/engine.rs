//! Bufferbloat test state machine, presets, Waveform A+~F grading, Apple RPM,
//! saturation guard, and read-only QoSmate/SQM tuning recommendations.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::dscp::{
    detect_qos_consumer, detect_wan_iface, read_qdisc_snapshot, DscpTagGuard, QosConsumer,
};
use crate::http::{run_download_worker, run_upload_worker, ParsedUrl, ProbeClient};

pub const MAX_HISTORY: usize = 90;
pub const MAX_CUSTOM_SOURCES: usize = 16;
pub const MAX_NOTE_CHARS: usize = 96;
pub const DEFAULT_CONCURRENCY: u8 = 4;
pub const DEFAULT_DL_MAX_MB: u64 = 1024;
pub const DEFAULT_UL_MAX_MB: u64 = 256;
pub const DEFAULT_WARMUP_MS: u64 = 1500;
pub const MAX_WARMUP_MS: u64 = 4000;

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

pub fn builtin_presets() -> Vec<PresetSource> {
    vec![
        PresetSource {
            id: "apple_cn".to_string(),
            name: "Apple CDN + HiCloud 204 (推荐直连千兆)".to_string(),
            download_url: "https://mensura.cdn-apple.com/api/v1/gm/large".to_string(),
            upload_url: String::new(),
            probe_url: "https://connectivitycheck.platform.hicloud.com/generate_204".to_string(),
            note: "Apple CDN 国内直连可打满千兆下行 + HiCloud 204 低延迟探针；未配置默认上传源（上传阶段将如实标记为 skipped，可在高级配置添加自定义上传源）".to_string(),
            proxy_warning: None,
        },
        PresetSource {
            id: "cn_dual".to_string(),
            name: "国内下载 + Cloudflare 上传".to_string(),
            download_url: "https://mensura.cdn-apple.com/api/v1/gm/large".to_string(),
            upload_url: "https://speed.cloudflare.com/__up".to_string(),
            probe_url: "https://connectivitycheck.platform.hicloud.com/generate_204".to_string(),
            note: "Apple CDN 国内直连千兆下行 + Cloudflare 双向上传 + HiCloud 204 探针，开箱一键测完上下行".to_string(),
            proxy_warning: Some(
                "提示：上传目标为 Cloudflare (__up)，若路由器启用了代理分流，上行流量可能经由代理出口而非直连 WAN；可在高级设置中覆盖上传 URL".to_string(),
            ),
        },
        PresetSource {
            id: "aliyun_cn".to_string(),
            name: "阿里云镜像 + HiCloud 204".to_string(),
            download_url: "https://mirrors.aliyun.com/debian/ls-lR.gz".to_string(),
            upload_url: String::new(),
            probe_url: "https://connectivitycheck.platform.hicloud.com/generate_204".to_string(),
            note: "阿里云开源镜像备选下载源（单线程约 300 Mbps+）；上传需自定义".to_string(),
            proxy_warning: None,
        },
        PresetSource {
            id: "ustc_cn".to_string(),
            name: "中科大镜像 + Apple Captive".to_string(),
            download_url: "https://mirrors.ustc.edu.cn/debian/dists/stable/main/binary-amd64/Packages.xz".to_string(),
            upload_url: String::new(),
            probe_url: "https://captive.apple.com/hotspot-detect.html".to_string(),
            note: "中科大开源镜像备选下载源 + Apple Captive 探针；上传需自定义".to_string(),
            proxy_warning: None,
        },
        PresetSource {
            id: "tuna_cn".to_string(),
            name: "清华 TUNA 镜像 + Apple Captive".to_string(),
            download_url: "https://mirrors.tuna.tsinghua.edu.cn/debian/dists/stable/main/binary-amd64/Packages.xz".to_string(),
            upload_url: String::new(),
            probe_url: "https://captive.apple.com/hotspot-detect.html".to_string(),
            note: "清华大学 TUNA 开源镜像备选下载源 + Apple Captive 探针；上传需自定义".to_string(),
            proxy_warning: None,
        },
        PresetSource {
            id: "cloudflare".to_string(),
            name: "Cloudflare Speedtest (含上传)".to_string(),
            download_url: "https://speed.cloudflare.com/__down?bytes=50000000".to_string(),
            upload_url: "https://speed.cloudflare.com/__up".to_string(),
            probe_url: "https://speed.cloudflare.com/__down?bytes=0".to_string(),
            note: "支持下载与上传双向测试（Cloudflare 全球边缘节点）".to_string(),
            proxy_warning: Some(
                "警告：国内直连 Cloudflare 可能跑不满带宽或命中代理分流（测到的是代理节点而非真实宽带），且高并发 __up 可能触发 403/限流".to_string(),
            ),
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
    pub fn resolve_source(&self, override_id: Option<&str>) -> Result<ResolvedSource, String> {
        let wanted = override_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.preset_id.as_str());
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

#[derive(Debug, Clone, Copy)]
pub struct RunTiming {
    pub idle_ms: u64,
    pub dl_ms: u64,
    pub ul_ms: u64,
    pub probe_interval_ms: u64,
    pub concurrency: u8,
}

impl Default for RunTiming {
    fn default() -> Self {
        Self {
            idle_ms: 3_000,
            dl_ms: 8_000,
            ul_ms: 8_000,
            probe_interval_ms: 200,
            concurrency: DEFAULT_CONCURRENCY,
        }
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
pub struct TimelinePoint {
    pub t_ms: u64,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ef_rtt_ms: Option<f64>,
    pub mbps: f64,
    #[serde(default)]
    pub warmup: bool,
}

pub type TimeSample = TimelinePoint;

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
    pub voice_qdisc_delta_pkts: u64,
    #[serde(default)]
    pub default_qdisc_delta_pkts: u64,
    #[serde(default)]
    pub cs0_loaded_p50_ms: f64,
    #[serde(default)]
    pub ef_loaded_p50_ms: f64,
    #[serde(default)]
    pub cs0_delta_ms: f64,
    #[serde(default)]
    pub ef_delta_ms: f64,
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
    pub source_id: String,
    pub source_name: String,
    pub grade: String,
    pub worst_delta_ms: f64,
    pub idle: LatencyStats,
    pub rpm_idle: u32,
    pub rpm_loaded: u32,
    pub download: PhaseMetrics,
    pub upload: PhaseMetrics,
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
    /// `"idle_ready"` | `"idle"` | `"download"` | `"upload"` | `"done"` | `"cancelled"` | `"error"`
    pub phase: String,
    pub progress_pct: u8,
    pub source_id: String,
    pub source_name: String,
    pub started_ts: u64,
    pub elapsed_ms: u64,
    pub current_rtt_ms: Option<f64>,
    #[serde(default)]
    pub current_ef_rtt_ms: Option<f64>,
    pub current_mbps: f64,
    pub idle: Option<LatencyStats>,
    pub download: Option<PhaseMetrics>,
    pub upload: Option<PhaseMetrics>,
    pub samples: Vec<TimelinePoint>,
    pub error: Option<String>,
    pub last_result: Option<BufferbloatRunRecord>,
    #[serde(default)]
    pub dscp: Option<DscpVerification>,
    #[serde(default)]
    pub scenarios: ScenarioScores,
}

pub type LiveSnapshot = LiveRunState;

impl Default for LiveRunState {
    fn default() -> Self {
        Self {
            running: false,
            job_id: None,
            phase: "idle_ready".to_string(),
            progress_pct: 0,
            source_id: default_preset_id(),
            source_name: String::new(),
            started_ts: 0,
            elapsed_ms: 0,
            current_rtt_ms: None,
            current_ef_rtt_ms: None,
            current_mbps: 0.0,
            idle: None,
            download: None,
            upload: None,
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

#[allow(clippy::too_many_arguments)]
pub fn compute_dscp_verification(
    enabled: bool,
    qos_consumer: QosConsumer,
    nft_applied: bool,
    nft_tagged_packets: u64,
    voice_qdisc_delta_pkts: u64,
    default_qdisc_delta_pkts: u64,
    cs0_idle_p50_ms: f64,
    ef_idle_p50_ms: f64,
    cs0_loaded_p50_ms: f64,
    ef_loaded_p50_ms: f64,
) -> DscpVerification {
    let cs0_delta_ms = round1((cs0_loaded_p50_ms - cs0_idle_p50_ms).max(0.0));
    let ef_delta_ms = if ef_loaded_p50_ms > 0.0 {
        round1((ef_loaded_p50_ms - ef_idle_p50_ms).max(0.0))
    } else {
        0.0
    };
    let benefit_ms = if ef_loaded_p50_ms > 0.0 && cs0_loaded_p50_ms > 0.0 {
        round1(cs0_delta_ms - ef_delta_ms)
    } else {
        0.0
    };

    let (status, summary) = if !enabled {
        (
            "disabled".to_string(),
            "DSCP EF 优先队列探针已关闭".to_string(),
        )
    } else if !nft_applied {
        let msg = if qos_consumer.wan_iface.is_empty() {
            "未检测到 WAN 默认路由接口或缺少 nft 权限，无法执行内核 DSCP EF 验证".to_string()
        } else {
            format!(
                "未能在 {} 上挂载 nft DSCP EF 探针规则（需要 nftables 权限）",
                qos_consumer.wan_iface
            )
        };
        ("unavailable".to_string(), msg)
    } else if nft_tagged_packets == 0 {
        (
            "bypassed_wan".to_string(),
            format!(
                "EF 探针未经过 {}（nft 命中 0 包，可能走了代理出口）",
                qos_consumer.wan_iface
            ),
        )
    } else if !qos_consumer.active {
        (
            "tagged_no_qos".to_string(),
            format!(
                "已打 EF 标（{} 包）但未检测到活跃 diffserv 队列（{}）",
                nft_tagged_packets, qos_consumer.detail
            ),
        )
    } else if qos_consumer.kind == "qosmate" {
        (
            "verified".to_string(),
            format!(
                "DSCP EF 已命中 QoSmate 1:11 优先队列（EF +{:.1}ms vs CS0 +{:.1}ms）",
                ef_delta_ms, cs0_delta_ms
            ),
        )
    } else {
        (
            "verified".to_string(),
            format!(
                "DSCP EF 已命中 {} 优先队列（EF +{:.1}ms vs CS0 +{:.1}ms）",
                qos_consumer.detail, ef_delta_ms, cs0_delta_ms
            ),
        )
    };

    DscpVerification {
        enabled,
        qos_consumer,
        nft_applied,
        nft_tagged_packets,
        voice_qdisc_delta_pkts,
        default_qdisc_delta_pkts,
        cs0_loaded_p50_ms: round1(cs0_loaded_p50_ms),
        ef_loaded_p50_ms: round1(ef_loaded_p50_ms),
        cs0_delta_ms,
        ef_delta_ms,
        benefit_ms,
        status,
        summary,
    }
}

pub fn compute_scenario_scores(
    idle: &LatencyStats,
    dl: &PhaseMetrics,
    ul: &PhaseMetrics,
    worst_delta: f64,
) -> ScenarioScores {
    let dl_ok = dl.status == "ok";
    let ul_ok = ul.status == "ok";
    let ul_skipped = !ul_ok;

    if !dl_ok && !ul_ok {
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
    saturation_warning: bool,
    ref_dl: Option<f64>,
    ref_ul: Option<f64>,
    dscp: &DscpVerification,
) -> Vec<String> {
    let mut advice = Vec::new();
    if dl.status != "ok" && ul.status != "ok" {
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
    if dl.status == "ok" && dl.delta_ms <= 15.0 && ul.status == "ok" && ul.delta_ms <= 15.0 {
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
                "内核已为探针打标 DSCP EF，但 WAN 侧未检测到活跃 diffserv 队列：建议启用 QoSmate 或 SQM CAKE (diffserv4) 以保护实时语音与游戏流量。".to_string(),
            );
        }
        "verified" if dscp.benefit_ms >= 5.0 => {
            advice.push(format!(
                "DSCP EF 优先队列生效：满载时 EF 仅膨胀 +{:.1} ms（比 CS0 低 {:.1} ms），实时业务已获隔离保护。",
                dscp.ef_delta_ms, dscp.benefit_ms
            ));
        }
        _ => {}
    }

    advice
}

struct LoadPhaseTracker {
    all_rtts: Vec<f64>,
    all_ef_rtts: Vec<f64>,
    all_attempted: u32,
    all_lost: u32,
    steady_rtts: Vec<f64>,
    steady_ef_rtts: Vec<f64>,
    steady_attempted: u32,
    steady_lost: u32,
    steady_base_bytes: Option<u64>,
    steady_base_ts: Option<Instant>,
}

impl LoadPhaseTracker {
    fn new() -> Self {
        Self {
            all_rtts: Vec::new(),
            all_ef_rtts: Vec::new(),
            all_attempted: 0,
            all_lost: 0,
            steady_rtts: Vec::new(),
            steady_ef_rtts: Vec::new(),
            steady_attempted: 0,
            steady_lost: 0,
            steady_base_bytes: None,
            steady_base_ts: None,
        }
    }

    fn record_tick(
        &mut self,
        is_warmup: bool,
        prev_bytes: u64,
        prev_ts: Instant,
        rtt: Option<f64>,
        ef_rtt: Option<f64>,
    ) {
        if !is_warmup && self.steady_base_ts.is_none() {
            self.steady_base_bytes = Some(prev_bytes);
            self.steady_base_ts = Some(prev_ts);
        }
        self.all_attempted += 1;
        match rtt {
            Some(ms) => self.all_rtts.push(ms),
            None => self.all_lost += 1,
        }
        if let Some(ms) = ef_rtt {
            self.all_ef_rtts.push(ms);
        }
        if !is_warmup {
            self.steady_attempted += 1;
            match rtt {
                Some(ms) => self.steady_rtts.push(ms),
                None => self.steady_lost += 1,
            }
            if let Some(ms) = ef_rtt {
                self.steady_ef_rtts.push(ms);
            }
        }
    }

    fn finalize_latency(&self) -> (LatencyStats, Option<f64>, bool) {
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
        let ef_p50 = if self.steady_ef_rtts.len() >= 3 {
            Some(compute_latency_stats(&self.steady_ef_rtts).p50_ms)
        } else if !self.all_ef_rtts.is_empty() {
            Some(compute_latency_stats(&self.all_ef_rtts).p50_ms)
        } else {
            None
        };
        (lat, ef_p50, use_steady)
    }

    fn finalize_avg_mbps(
        &self,
        use_steady: bool,
        total_b: u64,
        dur_ms: u64,
        phase_end: Instant,
    ) -> f64 {
        let overall = (total_b as f64 * 8.0) / ((dur_ms as f64 / 1000.0) * 1_000_000.0);
        if use_steady {
            if let (Some(base_b), Some(base_ts)) = (self.steady_base_bytes, self.steady_base_ts) {
                let steady_b = total_b.saturating_sub(base_b);
                let steady_s = phase_end.saturating_duration_since(base_ts).as_secs_f64();
                if steady_b > 0 && steady_s > 0.05 {
                    return (steady_b as f64 * 8.0) / (steady_s * 1_000_000.0);
                }
            }
        }
        overall
    }
}

fn measure_dual_probe(
    probe: &mut ProbeClient,
    probe_ef: &mut Option<ProbeClient>,
    timeout: Duration,
) -> (Option<f64>, Option<f64>) {
    if let Some(ef_client) = probe_ef.as_mut() {
        thread::scope(|s| {
            let ef_handle = s.spawn(|| ef_client.measure_rtt_ms(timeout).ok());
            let cs0 = probe.measure_rtt_ms(timeout).ok();
            let ef = ef_handle.join().unwrap_or(None);
            (cs0, ef)
        })
    } else {
        (probe.measure_rtt_ms(timeout).ok(), None)
    }
}

fn sync_dscp_guard(
    probe_ef: &Option<ProbeClient>,
    wan_iface: &Option<String>,
    dscp_guard: &mut Option<DscpTagGuard>,
    nft_applied: &mut bool,
    nft_attach_attempted: &mut bool,
    nft_tagged_acc: &mut u64,
) {
    let (Some(ef_client), Some(wan)) = (probe_ef.as_ref(), wan_iface.as_deref()) else {
        return;
    };
    let (Some(local), Some(peer)) = (ef_client.local_addr(), ef_client.peer_addr()) else {
        return;
    };
    if !*nft_attach_attempted {
        *nft_attach_attempted = true;
        if let Ok(guard) = DscpTagGuard::attach_ef_probe(wan, peer, local.port()) {
            *dscp_guard = Some(guard);
            *nft_applied = true;
        }
        return;
    }
    if !*nft_applied {
        return;
    }
    let matches_current = dscp_guard
        .as_ref()
        .map(|g| g.peer() == peer && g.local_port() == local.port())
        .unwrap_or(false);
    if !matches_current {
        if let Some(old) = dscp_guard.take() {
            *nft_tagged_acc = nft_tagged_acc.saturating_add(old.read_tagged_packets());
            drop(old);
        }
        if let Ok(guard) = DscpTagGuard::attach_ef_probe(wan, peer, local.port()) {
            *dscp_guard = Some(guard);
        }
    }
}

/// Execute the full 3-phase asynchronous bufferbloat benchmark on the calling thread,
/// streaming live updates into `live` and aborting promptly whenever `cancel` is set.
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

    let run_start = Instant::now();
    let total_plan_ms = timing
        .idle_ms
        .saturating_add(timing.dl_ms)
        .saturating_add(if ul_url.is_some() { timing.ul_ms } else { 0 })
        .max(1);
    let interval = Duration::from_millis(timing.probe_interval_ms.clamp(25, 1000));
    let workers = timing.concurrency.clamp(1, 8) as usize;
    let probe_timeout = Duration::from_millis(1500);
    let warmup_ms = cfg.warmup_ms.min(MAX_WARMUP_MS);

    let mut probe = ProbeClient::new(probe_url.clone());
    let mut probe_ef = if cfg.dscp_probe_enabled {
        Some(ProbeClient::new(probe_url))
    } else {
        None
    };

    // Prepare kernel-verified DSCP EF probe if enabled and WAN interface is detectable.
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
    let mut dscp_guard: Option<DscpTagGuard> = None;
    let mut nft_applied = false;
    let mut nft_attach_attempted = false;
    let mut nft_tagged_acc = 0u64;

    if let Some(ref mut ef_client) = probe_ef {
        let _ = ef_client.connect(probe_timeout);
    }
    sync_dscp_guard(
        &probe_ef,
        &wan_iface,
        &mut dscp_guard,
        &mut nft_applied,
        &mut nft_attach_attempted,
        &mut nft_tagged_acc,
    );

    let mut timeline: Vec<TimelinePoint> = Vec::with_capacity(128);

    // Helper closure to update live snapshot safely.
    let update_live = |phase: &str,
                       rtt: Option<f64>,
                       ef_rtt: Option<f64>,
                       mbps: f64,
                       idle_s: Option<LatencyStats>,
                       dl_s: Option<PhaseMetrics>,
                       ul_s: Option<PhaseMetrics>,
                       pt: Option<TimelinePoint>| {
        let elapsed = run_start.elapsed().as_millis() as u64;
        let pct = ((elapsed.saturating_mul(100)) / total_plan_ms).min(99) as u8;
        let mut g = live.lock().unwrap_or_else(|e| e.into_inner());
        g.phase = phase.to_string();
        g.progress_pct = pct;
        g.elapsed_ms = elapsed;
        g.current_rtt_ms = rtt.map(round1);
        g.current_ef_rtt_ms = ef_rtt.map(round1);
        g.current_mbps = round1(mbps);
        if let Some(i) = idle_s {
            g.idle = Some(i);
        }
        if let Some(d) = dl_s {
            g.download = Some(d);
        }
        if let Some(u) = ul_s {
            g.upload = Some(u);
        }
        if let Some(p) = pt {
            g.samples.push(p);
        }
    };

    // -------------------------------------------------------------------------
    // Phase 1: Idle baseline (default 3s, 200ms probe cadence)
    // -------------------------------------------------------------------------
    update_live("idle", None, None, 0.0, None, None, None, None);
    let mut idle_rtts: Vec<f64> = Vec::new();
    let mut idle_ef_rtts: Vec<f64> = Vec::new();
    let mut idle_attempted = 0u32;
    let mut idle_lost = 0u32;
    let idle_deadline = Instant::now() + Duration::from_millis(timing.idle_ms);
    while !cancel.load(Ordering::Acquire) && Instant::now() < idle_deadline {
        let tick_start = Instant::now();
        let (rtt, ef_rtt) = measure_dual_probe(&mut probe, &mut probe_ef, probe_timeout);
        sync_dscp_guard(
            &probe_ef,
            &wan_iface,
            &mut dscp_guard,
            &mut nft_applied,
            &mut nft_attach_attempted,
            &mut nft_tagged_acc,
        );
        idle_attempted += 1;
        match rtt {
            Some(ms) => idle_rtts.push(ms),
            None => idle_lost += 1,
        }
        if let Some(ms) = ef_rtt {
            idle_ef_rtts.push(ms);
        }
        let pt = TimelinePoint {
            t_ms: run_start.elapsed().as_millis() as u64,
            phase: "idle".to_string(),
            rtt_ms: rtt.map(round1),
            ef_rtt_ms: ef_rtt.map(round1),
            mbps: 0.0,
            warmup: false,
        };
        timeline.push(pt.clone());
        update_live("idle", rtt, ef_rtt, 0.0, None, None, None, Some(pt));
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
    let rpm_idle = compute_rpm(idle_stats.avg_ms);
    update_live(
        "idle",
        Some(idle_stats.p50_ms),
        if idle_ef_rtts.is_empty() {
            None
        } else {
            Some(ef_idle_p50)
        },
        0.0,
        Some(idle_stats.clone()),
        None,
        None,
        None,
    );

    // Snapshot WAN qdisc counters immediately before load phases begin.
    let qdisc_before = wan_iface.as_deref().and_then(read_qdisc_snapshot);

    // -------------------------------------------------------------------------
    // Phase 2: Download load (default 8s, 4 concurrent GET workers + 200ms probe)
    // -------------------------------------------------------------------------
    let (dl_metrics, dl_ef_p50) = if let Some(url) = dl_url {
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
                // Combined cancel flag bridge: stop if either global cancel or phase deadline fires.
                let res = run_download_worker(&u, phase_deadline, byte_cap, &bc, &gc);
                if let Err(e) = res {
                    if !pc.load(Ordering::Acquire) && !gc.load(Ordering::Acquire) {
                        errs.lock().unwrap_or_else(|x| x.into_inner()).push(e);
                    }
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
            let (rtt, ef_rtt) = measure_dual_probe(&mut probe, &mut probe_ef, probe_timeout);
            sync_dscp_guard(
                &probe_ef,
                &wan_iface,
                &mut dscp_guard,
                &mut nft_applied,
                &mut nft_attach_attempted,
                &mut nft_tagged_acc,
            );
            tracker.record_tick(is_warmup, prev_bytes, prev_ts, rtt, ef_rtt);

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
                rtt_ms: rtt.map(round1),
                ef_rtt_ms: ef_rtt.map(round1),
                mbps: round1(inst_mbps),
                warmup: is_warmup,
            };
            timeline.push(pt.clone());
            update_live("download", rtt, ef_rtt, inst_mbps, None, None, None, Some(pt));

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
        let (lat, ef_p50, use_steady) = tracker.finalize_latency();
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
        (metrics, ef_p50)
    } else {
        (PhaseMetrics::skipped("no_download_url"), None)
    };
    update_live(
        "download",
        None,
        None,
        0.0,
        None,
        Some(dl_metrics.clone()),
        None,
        None,
    );

    // -------------------------------------------------------------------------
    // Phase 3: Upload load (default 8s, 4 concurrent POST static 64 KiB buffer)
    // -------------------------------------------------------------------------
    let (ul_metrics, ul_ef_p50) = if let Some(url) = ul_url {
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
                if let Err(e) = res {
                    if !pc.load(Ordering::Acquire) && !gc.load(Ordering::Acquire) {
                        errs.lock().unwrap_or_else(|x| x.into_inner()).push(e);
                    }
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
            let (rtt, ef_rtt) = measure_dual_probe(&mut probe, &mut probe_ef, probe_timeout);
            sync_dscp_guard(
                &probe_ef,
                &wan_iface,
                &mut dscp_guard,
                &mut nft_applied,
                &mut nft_attach_attempted,
                &mut nft_tagged_acc,
            );
            tracker.record_tick(is_warmup, prev_bytes, prev_ts, rtt, ef_rtt);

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
                rtt_ms: rtt.map(round1),
                ef_rtt_ms: ef_rtt.map(round1),
                mbps: round1(inst_mbps),
                warmup: is_warmup,
            };
            timeline.push(pt.clone());
            update_live("upload", rtt, ef_rtt, inst_mbps, None, None, None, Some(pt));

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
        let (lat, ef_p50, use_steady) = tracker.finalize_latency();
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
        (metrics, ef_p50)
    } else {
        (
            PhaseMetrics::skipped("未配置上传源（可在高级设置添加自定义上传 URL）"),
            None,
        )
    };

    // Snapshot WAN qdisc counters after load phases, read nft packet count, and drop guard immediately.
    let qdisc_after = wan_iface.as_deref().and_then(read_qdisc_snapshot);
    let (voice_qdisc_delta_pkts, default_qdisc_delta_pkts) = match (qdisc_before, qdisc_after) {
        (Some(b), Some(a)) => (
            a.voice_pkts.saturating_sub(b.voice_pkts),
            a.default_pkts.saturating_sub(b.default_pkts),
        ),
        _ => (0, 0),
    };
    let nft_tagged_packets = if let Some(guard) = dscp_guard.take() {
        let pkts = nft_tagged_acc.saturating_add(guard.read_tagged_packets());
        drop(guard);
        pkts
    } else {
        nft_tagged_acc
    };

    // -------------------------------------------------------------------------
    // Final Grading, DSCP Verification, 4-Scenario Matrix & Recommendations
    // -------------------------------------------------------------------------
    let dl_ok = dl_metrics.status == "ok";
    let ul_ok = ul_metrics.status == "ok";
    let upload_skipped = !ul_ok;

    let (grade, worst_delta_ms, rpm_loaded) = if !dl_ok && !ul_ok {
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
        if loaded_rpm == u32::MAX {
            loaded_rpm = rpm_idle;
        }
        (waveform_grade(worst).to_string(), round1(worst), loaded_rpm)
    };

    // Compare CS0 vs EF on the loaded phase with the largest CS0 bloat.
    let (cs0_loaded_p50_ms, ef_loaded_p50_ms) = match (dl_ok, ul_ok) {
        (true, true) => {
            if ul_metrics.delta_ms >= dl_metrics.delta_ms {
                (
                    ul_metrics.latency.p50_ms,
                    ul_ef_p50.or(dl_ef_p50).unwrap_or(0.0),
                )
            } else {
                (
                    dl_metrics.latency.p50_ms,
                    dl_ef_p50.or(ul_ef_p50).unwrap_or(0.0),
                )
            }
        }
        (true, false) => (dl_metrics.latency.p50_ms, dl_ef_p50.unwrap_or(0.0)),
        (false, true) => (ul_metrics.latency.p50_ms, ul_ef_p50.unwrap_or(0.0)),
        (false, false) => (0.0, 0.0),
    };

    let dscp = compute_dscp_verification(
        cfg.dscp_probe_enabled,
        qos_consumer,
        nft_applied,
        nft_tagged_packets,
        voice_qdisc_delta_pkts,
        default_qdisc_delta_pkts,
        idle_stats.p50_ms,
        ef_idle_p50,
        cs0_loaded_p50_ms,
        ef_loaded_p50_ms,
    );

    let scenarios = compute_scenario_scores(&idle_stats, &dl_metrics, &ul_metrics, worst_delta_ms);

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
    if dl_under {
        if let Some(r) = cfg.reference_dl_mbps {
            warnings.push(format!(
                "下行峰值 {:.1} Mbps 未达目标参考带宽 {:.0} Mbps 的 75%，未打满 WAN 队列，评级可能虚高。",
                dl_metrics.mbps_peak, r
            ));
        }
    }
    if ul_under {
        if let Some(r) = cfg.reference_ul_mbps {
            warnings.push(format!(
                "上行峰值 {:.1} Mbps 未达目标参考带宽 {:.0} Mbps 的 75%，未打满 WAN 队列，评级可能虚高。",
                ul_metrics.mbps_peak, r
            ));
        }
    }

    let advice = build_advice(
        &dl_metrics,
        &ul_metrics,
        saturation_warning,
        cfg.reference_dl_mbps,
        cfg.reference_ul_mbps,
        &dscp,
    );

    Ok(BufferbloatRunRecord {
        id: job_id,
        ts: now_unix_secs(),
        source_id: source.id,
        source_name: source.name,
        grade,
        worst_delta_ms,
        idle: idle_stats,
        rpm_idle,
        rpm_loaded,
        download: dl_metrics,
        upload: ul_metrics,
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
    fn steady_state_warmup_discard_and_fallback() {
        let t0 = Instant::now();
        let mut tracker = LoadPhaseTracker::new();
        // Two warmup spikes followed by 4 steady-state samples -> warmup discarded!
        tracker.record_tick(true, 0, t0, Some(200.0), Some(180.0));
        tracker.record_tick(true, 1000, t0, Some(150.0), Some(140.0));
        tracker.record_tick(false, 2000, t0, Some(12.0), Some(8.0));
        tracker.record_tick(false, 3000, t0, Some(14.0), Some(9.0));
        tracker.record_tick(false, 4000, t0, Some(13.0), Some(8.5));
        tracker.record_tick(false, 5000, t0, None, None);

        let (lat, ef_p50, used_steady) = tracker.finalize_latency();
        assert!(used_steady);
        assert_eq!(lat.samples, 3);
        assert_eq!(lat.attempted, 4);
        assert_eq!(lat.lost, 1);
        assert_eq!(lat.loss_pct, 25.0);
        assert_eq!(lat.p50_ms, 13.0);
        assert_eq!(ef_p50, Some(8.5));

        // Fallback when fewer than 3 steady-state samples exist.
        let mut short = LoadPhaseTracker::new();
        short.record_tick(true, 0, t0, Some(20.0), Some(10.0));
        short.record_tick(true, 100, t0, Some(22.0), Some(11.0));
        short.record_tick(false, 200, t0, Some(24.0), Some(12.0));
        let (lat2, ef2, used_steady2) = short.finalize_latency();
        assert!(!used_steady2);
        assert_eq!(lat2.samples, 3);
        assert_eq!(lat2.p50_ms, 22.0);
        assert_eq!(ef2, Some(11.0));
    }

    #[test]
    fn dscp_verification_covers_all_five_statuses() {
        let qos_active = QosConsumer {
            kind: "qosmate".to_string(),
            active: true,
            wan_iface: "pppoe-wan".to_string(),
            detail: "QoSmate (HFSC+CAKE · EF → 1:11)".to_string(),
        };
        let qos_none = QosConsumer {
            kind: "none".to_string(),
            active: false,
            wan_iface: "pppoe-wan".to_string(),
            detail: "未检测到 diffserv QoS 队列".to_string(),
        };

        let d_off = compute_dscp_verification(false, qos_active.clone(), false, 0, 0, 0, 10.0, 10.0, 40.0, 12.0);
        assert_eq!(d_off.status, "disabled");

        let d_unavail = compute_dscp_verification(true, qos_active.clone(), false, 0, 0, 0, 10.0, 10.0, 40.0, 12.0);
        assert_eq!(d_unavail.status, "unavailable");

        let d_bypass = compute_dscp_verification(true, qos_active.clone(), true, 0, 0, 0, 10.0, 10.0, 40.0, 12.0);
        assert_eq!(d_bypass.status, "bypassed_wan");
        assert!(d_bypass.summary.contains("pppoe-wan"));

        let d_noqos = compute_dscp_verification(true, qos_none, true, 42, 0, 100, 10.0, 10.0, 42.1, 41.0);
        assert_eq!(d_noqos.status, "tagged_no_qos");

        let d_ok = compute_dscp_verification(true, qos_active, true, 42, 42, 5000, 10.0, 10.0, 42.1, 13.3);
        assert_eq!(d_ok.status, "verified");
        assert_eq!(d_ok.cs0_delta_ms, 32.1);
        assert_eq!(d_ok.ef_delta_ms, 3.3);
        assert_eq!(d_ok.benefit_ms, 28.8);
        assert!(d_ok.summary.contains("QoSmate 1:11"));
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
            duration_ms: 8000,
            mbps_avg: 500.0,
            mbps_peak: 600.0,
            latency: LatencyStats {
                samples: 30,
                attempted: 30,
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
        let sc = compute_scenario_scores(&idle, &dl_good, &ul_skip, 8.0);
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
        let sc_bad = compute_scenario_scores(&idle, &dl_bad, &ul_skip, 120.0);
        assert_eq!(sc_bad.gaming.level, "fail");
        assert!(!sc_bad.gaming.pass);
        assert_eq!(sc_bad.video_call.level, "fail");
        assert_eq!(sc_bad.voice_call.level, "warn");
        assert_eq!(sc_bad.streaming_4k.level, "warn");
    }

    #[test]
    fn legacy_json_deserializes_cleanly_and_overrides_work() {
        // Legacy config.json without new fields must deserialize with defaults.
        let legacy_cfg = r#"{"preset_id":"apple_cn","concurrency":4}"#;
        let mut cfg: BufferbloatConfig = serde_json::from_str(legacy_cfg).expect("legacy config");
        assert!(cfg.dscp_probe_enabled);
        assert_eq!(cfg.warmup_ms, DEFAULT_WARMUP_MS);
        assert!(cfg.download_url_override.is_empty());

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

        // Legacy history record without dscp/scenarios/p99/attempted/lost/ef_rtt_ms/warmup.
        let legacy_rec = r#"{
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
            serde_json::from_str(legacy_rec).expect("legacy history record");
        assert_eq!(rec.grade, "A");
        assert_eq!(rec.samples[0].warmup, false);
        assert_eq!(rec.samples[0].ef_rtt_ms, None);
        assert_eq!(rec.dscp.status, "");
        assert_eq!(rec.scenarios.gaming.pass, false);
    }
}
