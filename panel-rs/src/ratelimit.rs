use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Bucket {
    count: u32,
    window_start: Instant,
}

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if allowed, `false` if rate limited.
    pub fn check(&self, key: &str, max_hits: u32, window: Duration) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        // Opportunistic pruning so memory never grows unbounded.
        if map.len() > 2048 {
            let max_retain = Duration::from_secs(120);
            map.retain(|_, b| now.duration_since(b.window_start) < max_retain);
        }

        let entry = map.entry(key.to_string()).or_insert(Bucket {
            count: 0,
            window_start: now,
        });

        if now.duration_since(entry.window_start) >= window {
            entry.count = 1;
            entry.window_start = now;
            return true;
        }

        if entry.count >= max_hits {
            return false;
        }
        entry.count += 1;
        true
    }
}

pub fn get_client_ip(headers: &axum::http::HeaderMap, peer_ip: &str) -> String {
    if let Some(real) = headers.get("X-Real-IP").and_then(|v| v.to_str().ok()) {
        if let Some(first) = real.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    peer_ip.to_string()
}

pub fn sub_session_key(sub_logged_in: bool, sub_user_id: Option<i64>, ip: &str) -> String {
    if sub_logged_in {
        if let Some(uid) = sub_user_id {
            return format!("sub_user:{uid}");
        }
    }
    format!("sub_ip:{ip}")
}

pub fn sub_login_key(ip: &str, username: &str) -> String {
    let clean = username.trim().to_ascii_lowercase();
    let clean: String = clean.chars().take(64).collect();
    if clean.is_empty() {
        format!("sub_login:{ip}:anon")
    } else {
        format!("sub_login:{ip}:{clean}")
    }
}

pub fn admin_login_key(ip: &str, username: &str) -> String {
    let clean = username.trim().to_ascii_lowercase();
    let clean: String = clean.chars().take(64).collect();
    if clean.is_empty() {
        format!("admin_login:{ip}:anon")
    } else {
        format!("admin_login:{ip}:{clean}")
    }
}
