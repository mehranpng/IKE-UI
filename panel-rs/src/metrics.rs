use chrono::{Local, NaiveDateTime};
use regex::Regex;
use serde::Serialize;
use std::ffi::CString;
use std::fs;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default, Serialize)]
pub struct SystemMetrics {
    pub cpu_percent: f64,
    pub cpu_cores: usize,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub ram_percent: f64,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub disk_percent: f64,
    pub net_rx: String,
    pub net_tx: String,
}

struct MetricsState {
    prev_cpu: Option<(f64, f64)>,
    prev_net: Option<(u64, u64)>,
    prev_net_time: Option<f64>,
    cached: Option<SystemMetrics>,
    cached_time: f64,
}

pub struct MetricsCollector {
    state: Mutex<MetricsState>,
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsCollector {
    pub fn new() -> Self {
        let c = Self {
            state: Mutex::new(MetricsState {
                prev_cpu: None,
                prev_net: None,
                prev_net_time: None,
                cached: None,
                cached_time: 0.0,
            }),
        };
        let _ = c.get_metrics(0.0);
        c
    }

    pub fn get_metrics(&self, ttl_secs: f64) -> SystemMetrics {
        let now = now_f64();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref c) = st.cached {
            if ttl_secs > 0.0 && (now - st.cached_time) < ttl_secs {
                return c.clone();
            }
        }

        let (disk_pct, disk_used_gb, disk_total_gb) = read_disk_usage("/");
        let (ram_pct, ram_used_gb, ram_total_gb) = read_meminfo();

        let (curr_idle, curr_total) = read_cpu_raw();
        let mut cpu_pct = 0.0;
        if let Some((p_idle, p_total)) = st.prev_cpu {
            let d_idle = curr_idle - p_idle;
            let d_total = curr_total - p_total;
            if d_total > 0.0 {
                let raw = (1.0 - (d_idle / d_total)) * 100.0;
                cpu_pct = round1(raw.clamp(0.0, 100.0));
            }
        }
        st.prev_cpu = Some((curr_idle, curr_total));

        let (curr_rx, curr_tx) = read_net_raw();
        let mut rx_spd = "0 B/s".to_string();
        let mut tx_spd = "0 B/s".to_string();
        if let (Some((p_rx, p_tx)), Some(p_time)) = (st.prev_net, st.prev_net_time) {
            let dt = now - p_time;
            if dt > 0.0 {
                rx_spd = format_speed(curr_rx.saturating_sub(p_rx) as f64 / dt);
                tx_spd = format_speed(curr_tx.saturating_sub(p_tx) as f64 / dt);
            }
        }
        st.prev_net = Some((curr_rx, curr_tx));
        st.prev_net_time = Some(now);

        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        let metrics = SystemMetrics {
            cpu_percent: cpu_pct,
            cpu_cores,
            ram_used_gb,
            ram_total_gb,
            ram_percent: ram_pct,
            disk_used_gb,
            disk_total_gb,
            disk_percent: disk_pct,
            net_rx: rx_spd,
            net_tx: tx_spd,
        };
        st.cached = Some(metrics.clone());
        st.cached_time = now;
        metrics
    }
}

pub fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_str() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn read_cpu_raw() -> (f64, f64) {
    let content = match fs::read_to_string("/proc/stat") {
        Ok(c) => c,
        Err(_) => return (0.0, 0.0),
    };
    let line = match content.lines().next() {
        Some(l) => l,
        None => return (0.0, 0.0),
    };
    let vals: Vec<f64> = line
        .split_whitespace()
        .skip(1)
        .take(7)
        .filter_map(|s| s.parse().ok())
        .collect();
    if vals.len() < 5 {
        return (0.0, 0.0);
    }
    let idle = vals[3] + vals[4];
    let total: f64 = vals.iter().sum();
    (idle, total)
}

fn read_net_raw() -> (u64, u64) {
    let content = match fs::read_to_string("/proc/net/dev") {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in content.lines() {
        if let Some((iface, data)) = line.split_once(':') {
            if iface.trim() != "lo" {
                let fields: Vec<&str> = data.split_whitespace().collect();
                if fields.len() >= 9 {
                    rx = rx.saturating_add(fields[0].parse::<u64>().unwrap_or(0));
                    tx = tx.saturating_add(fields[8].parse::<u64>().unwrap_or(0));
                }
            }
        }
    }
    (rx, tx)
}

fn read_meminfo() -> (f64, f64, f64) {
    let content = match fs::read_to_string("/proc/meminfo") {
        Ok(c) => c,
        Err(_) => return (0.0, 0.0, 0.0),
    };
    let mut mem_total: u64 = 1;
    let mut mem_avail: Option<u64> = None;
    let mut mem_free: u64 = 0;
    for line in content.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            let val = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            match k.trim() {
                "MemTotal" => mem_total = val.max(1),
                "MemAvailable" => mem_avail = Some(val),
                "MemFree" => mem_free = val,
                _ => {}
            }
        }
    }
    let avail = mem_avail.unwrap_or(mem_free);
    let used = mem_total.saturating_sub(avail);
    let pct = round1((used as f64 / mem_total as f64) * 100.0);
    let used_gb = round2(used as f64 / 1024.0 / 1024.0);
    let total_gb = round2(mem_total as f64 / 1024.0 / 1024.0);
    (pct, used_gb, total_gb)
}

fn read_disk_usage(path: &str) -> (f64, f64, f64) {
    let c_path = match CString::new(path) {
        Ok(p) => p,
        Err(_) => return (0.0, 0.0, 0.0),
    };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut st) != 0 {
            return (0.0, 0.0, 0.0);
        }
        let frsize = st.f_frsize as f64;
        let total = st.f_blocks as f64 * frsize;
        if total <= 0.0 {
            return (0.0, 0.0, 0.0);
        }
        let free = st.f_bfree as f64 * frsize;
        let used = (total - free).max(0.0);
        let pct = round1((used / total) * 100.0);
        let gb = 1024.0_f64.powi(3);
        (pct, round1(used / gb), round1(total / gb))
    }
}

pub fn format_speed(bps: f64) -> String {
    if bps < 1024.0 {
        format!("{bps:.0} B/s")
    } else if bps < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", bps / 1024.0)
    } else {
        format!("{:.2} MB/s", bps / (1024.0 * 1024.0))
    }
}

pub fn format_bytes_val(bytes_val: i64) -> String {
    let mut b = bytes_val.max(0) as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if b < 1024.0 || unit == "TB" {
            return format!("{b:.2} {unit}");
        }
        b /= 1024.0;
    }
    format!("{b:.2} GB")
}

pub fn traffic_percent(used_bytes: i64, max_gb: f64) -> f64 {
    if max_gb <= 0.0 || used_bytes <= 0 {
        return 0.0;
    }
    let max_bytes = max_gb * 1024.0 * 1024.0 * 1024.0;
    let pct = (used_bytes as f64 / max_bytes) * 100.0;
    round1(pct).min(100.0)
}

pub fn format_duration_minutes(minutes: i64) -> String {
    if minutes <= 0 {
        return "0 mins".to_string();
    }
    if minutes < 60 {
        return if minutes == 1 {
            "1 min".to_string()
        } else {
            format!("{minutes} mins")
        };
    }
    if minutes % 1440 == 0 {
        let days = minutes / 1440;
        return if days == 1 {
            "1 day".to_string()
        } else {
            format!("{days} days")
        };
    }
    if minutes < 1440 && minutes % 60 == 0 {
        let hours = minutes / 60;
        return if hours == 1 {
            "1 hour".to_string()
        } else {
            format!("{hours} hours")
        };
    }
    let days = minutes / 1440;
    let rem = minutes % 1440;
    let hours = rem / 60;
    let m = rem % 60;
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if m > 0 {
        parts.push(format!("{m}m"));
    }
    parts.join(" ")
}

pub fn format_established_time(raw_est: &str) -> String {
    let s = raw_est.trim();
    if s.is_empty() {
        return String::new();
    }

    let total_seconds: Option<i64> = if s.chars().all(|c| c.is_ascii_digit()) {
        s.parse().ok()
    } else {
        static AGO_RE: OnceLock<Regex> = OnceLock::new();
        static UNIT_RE: OnceLock<Regex> = OnceLock::new();
        let ago_re = AGO_RE.get_or_init(|| Regex::new(r"(?i)\s+ago$").unwrap());
        let unit_re = UNIT_RE.get_or_init(|| {
            Regex::new(r"(?i)(\d+)\s*(weeks?|w|days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)(?:\s|$)").unwrap()
        });
        let body = ago_re.replace(s, "").trim().to_string();
        let mut total = 0i64;
        let mut found = false;
        for cap in unit_re.captures_iter(&body) {
            found = true;
            let val: i64 = cap[1].parse().unwrap_or(0);
            let unit = cap[2].to_ascii_lowercase();
            if unit.starts_with('w') {
                total += val * 604_800;
            } else if unit.starts_with('d') {
                total += val * 86_400;
            } else if unit.starts_with('h') {
                total += val * 3_600;
            } else if unit.starts_with('m') {
                total += val * 60;
            } else {
                total += val;
            }
        }
        let remainder = unit_re.replace_all(&body, "").trim().to_string();
        if found && remainder.is_empty() {
            Some(total)
        } else {
            None
        }
    };

    let secs_total = match total_seconds {
        Some(v) => v,
        None => return s.to_string(),
    };

    if secs_total < 60 {
        return format!("{secs_total}s ago");
    }
    let days = secs_total / 86_400;
    let rem = secs_total % 86_400;
    let hours = rem / 3_600;
    let rem = rem % 3_600;
    let mins = rem / 60;
    let secs = rem % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
        if hours > 0 {
            parts.push(format!("{hours}h"));
        }
    } else if hours > 0 {
        parts.push(format!("{hours}h"));
        if mins > 0 {
            parts.push(format!("{mins}m"));
        }
    } else {
        parts.push(format!("{mins}m"));
        if secs > 0 && mins < 10 {
            parts.push(format!("{secs}s"));
        }
    }
    format!("{} ago", parts.join(" "))
}

pub fn format_last_online_str(last_seen_str: Option<&str>) -> Option<String> {
    let raw = last_seen_str?.trim();
    if raw.is_empty() {
        return None;
    }
    let dt = match NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        Ok(d) => d,
        Err(_) => return Some(raw.chars().take(16).collect()),
    };
    let now = Local::now().naive_local();
    let diff = (now - dt).num_seconds() as f64;
    if diff < 60.0 {
        Some("Just now".to_string())
    } else if diff < 3600.0 {
        Some(format!("{}m ago", (diff / 60.0) as i64))
    } else if diff < 86400.0 {
        Some(format!("{}h ago", (diff / 3600.0) as i64))
    } else {
        Some(format!("{}d ago", (diff / 86400.0) as i64))
    }
}

pub fn calc_remaining_days(expire_date_str: Option<&str>) -> Option<i64> {
    let raw = expire_date_str?.trim();
    if raw.is_empty() {
        return None;
    }
    let exp_dt = NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S").ok()?;
    let diff = exp_dt - Local::now().naive_local();
    let secs = diff.num_seconds();
    if secs <= 0 {
        return Some(0);
    }
    let days = secs / 86_400;
    let rem = secs % 86_400;
    Some((days + if rem > 0 { 1 } else { 0 }).max(0))
}

pub fn time_remaining(expire_date_str: Option<&str>) -> String {
    let raw = match expire_date_str {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => return "Unlimited".to_string(),
    };
    let exp_dt = match NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        Ok(d) => d,
        Err(_) => return "Unlimited".to_string(),
    };
    let now = Local::now().naive_local();
    if now >= exp_dt {
        return "Expired".to_string();
    }
    let secs = (exp_dt - now).num_seconds();
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    if days > 0 {
        format!("{days}d {hours}h left")
    } else {
        format!("{hours}h left")
    }
}

pub fn format_commas(n: i64) -> String {
    let neg = n < 0;
    let s = n.unsigned_abs().to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3 + 1);
    if neg {
        out.push('-');
    }
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

pub fn parse_semver(ver: &str) -> (u32, u32, u32) {
    let clean = ver.trim().trim_start_matches('v');
    static DIGITS_RE: OnceLock<Regex> = OnceLock::new();
    let re = DIGITS_RE.get_or_init(|| Regex::new(r"\d+").unwrap());
    let nums: Vec<u32> = re
        .find_iter(clean)
        .filter_map(|m| m.as_str().parse().ok())
        .collect();
    (
        nums.first().copied().unwrap_or(0),
        nums.get(1).copied().unwrap_or(0),
        nums.get(2).copied().unwrap_or(0),
    )
}

pub fn is_newer_version(cur_ver: &str, target_ver: &str) -> bool {
    parse_semver(target_ver) > parse_semver(cur_ver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_formatters() {
        assert_eq!(format_bytes_val(0), "0.00 B");
        assert_eq!(format_bytes_val(1536), "1.50 KB");
        assert_eq!(format_bytes_val(1024 * 1024), "1.00 MB");
        assert_eq!(format_commas(0), "0");
        assert_eq!(format_commas(1234567), "1,234,567");
        assert_eq!(format_commas(-42000), "-42,000");
        assert_eq!(format_established_time("90"), "1m 30s ago");
        assert_eq!(format_established_time("7260 seconds ago"), "2h 1m ago");
        assert_eq!(format_duration_minutes(4320), "3 days");
        assert_eq!(parse_semver("v2.0.0"), (2, 0, 0));
        assert!(is_newer_version("1.12.4", "2.0.0"));
    }
}
