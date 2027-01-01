//! Bufferbloat test state machine, presets, Waveform A+~F grading, Apple RPM,
//! saturation guard, and read-only QoSmate/SQM tuning recommendations.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::http::{run_download_worker, run_upload_worker, ParsedUrl, ProbeClient};

pub const MAX_HISTORY: usize = 90;
pub const MAX_CUSTOM_SOURCES: usize = 16;
pub const MAX_NOTE_CHARS: usize = 96;
pub const DEFAULT_CONCURRENCY: u8 = 4;
pub const DEFAULT_DL_MAX_MB: u64 = 1024;
pub const DEFAULT_UL_MAX_MB: u64 = 256;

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
        if let Some(cs) = self.custom_sources.iter().find(|s| s.id == wanted) {
            return Ok(ResolvedSource {
                id: cs.id.clone(),
                name: cs.name.clone(),
                download_url: cs.download_url.clone(),
                upload_url: cs.upload_url.clone(),
                probe_url: cs.probe_url.clone(),
                proxy_warning: None,
            });
        }
        if let Some(p) = builtin_presets().into_iter().find(|p| p.id == wanted) {
            return Ok(ResolvedSource {
                id: p.id,
                name: p.name,
                download_url: p.download_url,
                upload_url: p.upload_url,
                probe_url: p.probe_url,
                proxy_warning: p.proxy_warning,
            });
        }
        Err(format!("unknown speedtest source '{wanted}'"))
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
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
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
    pub mbps: f64,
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
    pub current_mbps: f64,
    pub idle: Option<LatencyStats>,
    pub download: Option<PhaseMetrics>,
    pub upload: Option<PhaseMetrics>,
    pub samples: Vec<TimelinePoint>,
    pub error: Option<String>,
    pub last_result: Option<BufferbloatRunRecord>,
}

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
            current_mbps: 0.0,
            idle: None,
            download: None,
            upload: None,
            samples: Vec::new(),
            error: None,
            last_result: None,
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
    if samples.is_empty() {
        return LatencyStats::default();
    }
    let mut sorted: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if sorted.is_empty() {
        return LatencyStats::default();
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
        min_ms: round1(sorted[0]),
        p50_ms: round1(percentile_sorted(&sorted, 0.50)),
        p95_ms: round1(percentile_sorted(&sorted, 0.95)),
        avg_ms: round1(avg),
        max_ms: round1(*sorted.last().unwrap_or(&0.0)),
        jitter_ms: round1(jitter),
    }
}

pub fn build_advice(
    dl: &PhaseMetrics,
    ul: &PhaseMetrics,
    saturation_warning: bool,
    ref_dl: Option<f64>,
    ref_ul: Option<f64>,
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
    if dl.status == "ok" && dl.delta_ms <= 15.0 && (ul.status != "ok" || ul.delta_ms <= 15.0) {
        if ul.status == "ok" {
            advice.push("双向队列控制良好（Δ ≤ 15 ms），当前 QoSmate / SQM 整形参数无需下调。".to_string());
        } else {
            advice.push("下行队列控制良好（Δ ≤ 15 ms）；建议配置可用上传源以同时验证上行 Bufferbloat。".to_string());
        }
    }
    advice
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

    let mut probe = ProbeClient::new(probe_url);
    let mut timeline: Vec<TimelinePoint> = Vec::with_capacity(128);

    // Helper closure to update live snapshot safely.
    let update_live = |phase: &str,
                       rtt: Option<f64>,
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
    update_live("idle", None, 0.0, None, None, None, None);
    let mut idle_rtts: Vec<f64> = Vec::new();
    let idle_deadline = Instant::now() + Duration::from_millis(timing.idle_ms);
    while !cancel.load(Ordering::Acquire) && Instant::now() < idle_deadline {
        let tick_start = Instant::now();
        let rtt = probe.measure_rtt_ms(probe_timeout).ok();
        if let Some(ms) = rtt {
            idle_rtts.push(ms);
        }
        let pt = TimelinePoint {
            t_ms: run_start.elapsed().as_millis() as u64,
            phase: "idle".to_string(),
            rtt_ms: rtt.map(round1),
            mbps: 0.0,
        };
        timeline.push(pt.clone());
        update_live("idle", rtt, 0.0, None, None, None, Some(pt));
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
    let idle_stats = compute_latency_stats(&idle_rtts);
    let rpm_idle = compute_rpm(idle_stats.avg_ms);
    update_live("idle", Some(idle_stats.p50_ms), 0.0, Some(idle_stats.clone()), None, None, None);

    // -------------------------------------------------------------------------
    // Phase 2: Download load (default 8s, 4 concurrent GET workers + 200ms probe)
    // -------------------------------------------------------------------------
    let dl_metrics = if let Some(url) = dl_url {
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

        let mut dl_rtts: Vec<f64> = Vec::new();
        let mut prev_bytes = 0u64;
        let mut prev_ts = phase_start;
        let mut peak_mbps = 0.0f64;

        while !cancel.load(Ordering::Acquire) && Instant::now() < phase_deadline {
            let tick_start = Instant::now();
            let rtt = probe.measure_rtt_ms(probe_timeout).ok();
            if let Some(ms) = rtt {
                dl_rtts.push(ms);
            }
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
                mbps: round1(inst_mbps),
            };
            timeline.push(pt.clone());
            update_live("download", rtt, inst_mbps, None, None, None, Some(pt));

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

        let dur_ms = phase_start.elapsed().as_millis().max(1) as u64;
        let total_b = bytes_counter.load(Ordering::Relaxed);
        let lat = compute_latency_stats(&dl_rtts);
        if total_b == 0 || dl_rtts.is_empty() {
            let err_msg = worker_errs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .first()
                .cloned()
                .unwrap_or_else(|| "no download bytes received".to_string());
            PhaseMetrics::unsatisfied(err_msg, dur_ms, lat)
        } else {
            let avg_mbps = (total_b as f64 * 8.0) / ((dur_ms as f64 / 1000.0) * 1_000_000.0);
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
        }
    } else {
        PhaseMetrics::skipped("no_download_url")
    };
    update_live("download", None, 0.0, None, Some(dl_metrics.clone()), None, None);

    // -------------------------------------------------------------------------
    // Phase 3: Upload load (default 8s, 4 concurrent POST static 64 KiB buffer)
    // -------------------------------------------------------------------------
    let ul_metrics = if let Some(url) = ul_url {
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

        let mut ul_rtts: Vec<f64> = Vec::new();
        let mut prev_bytes = 0u64;
        let mut prev_ts = phase_start;
        let mut peak_mbps = 0.0f64;

        while !cancel.load(Ordering::Acquire) && Instant::now() < phase_deadline {
            let tick_start = Instant::now();
            let rtt = probe.measure_rtt_ms(probe_timeout).ok();
            if let Some(ms) = rtt {
                ul_rtts.push(ms);
            }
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
                mbps: round1(inst_mbps),
            };
            timeline.push(pt.clone());
            update_live("upload", rtt, inst_mbps, None, None, None, Some(pt));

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

        let dur_ms = phase_start.elapsed().as_millis().max(1) as u64;
        let total_b = bytes_counter.load(Ordering::Relaxed);
        let lat = compute_latency_stats(&ul_rtts);
        let errs = worker_errs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if total_b == 0 || ul_rtts.is_empty() {
            let reason = errs
                .first()
                .cloned()
                .unwrap_or_else(|| "upload rejected or returned 0 bytes".to_string());
            PhaseMetrics::unsatisfied(reason, dur_ms, lat)
        } else {
            let avg_mbps = (total_b as f64 * 8.0) / ((dur_ms as f64 / 1000.0) * 1_000_000.0);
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
        }
    } else {
        PhaseMetrics::skipped("未配置上传源（可在高级设置添加自定义上传 URL）")
    };

    // -------------------------------------------------------------------------
    // Final Grading, Warnings & Recommendations (NEVER fake A+ on failure!)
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
