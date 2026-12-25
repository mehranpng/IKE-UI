use crate::config::{get_local_commit, Config, APP_VERSION};
use crate::db::{Db, ProxyInfo, UserRow};
use crate::firewall::{normalize_dns_shield, FirewallManager};
use crate::metrics::{
    calc_remaining_days, format_bytes_val, format_duration_minutes, format_last_online_str,
    time_remaining, traffic_percent, MetricsCollector,
};
use crate::proxy::ProxyManager;
use crate::ratelimit::RateLimiter;
use crate::vici::{OnlineUser, ViciManager};
use minijinja::{context, Environment, Value as MjValue};
use serde_json::{json, Value};
use std::collections::HashMap;

pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub vici: ViciManager,
    pub proxy: ProxyManager,
    pub firewall: FirewallManager,
    pub metrics: MetricsCollector,
    pub limiter: RateLimiter,
    pub templates: Environment<'static>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let db = Db::new(cfg.clone());
        let vici = ViciManager::new(cfg.clone());
        let proxy = ProxyManager::new(cfg.clone());
        let firewall = FirewallManager::new();
        let metrics = MetricsCollector::new();
        let limiter = RateLimiter::new();
        let templates = crate::templates::build_env();
        Self {
            cfg,
            db,
            vici,
            proxy,
            firewall,
            metrics,
            limiter,
            templates,
        }
    }

    pub fn inject_globals(
        &self,
        csrf_token: &str,
        current_admin: &str,
        base_path: &str,
        flashes: Vec<(String, String)>,
    ) -> MjValue {
        let session_timeout = self.db.get_admin_session_timeout_mins();
        let mut cached_avail = self.db.get_system_config("update_available", "0") == "1";
        let latest_ver = self
            .db
            .get_system_config("latest_available_version", APP_VERSION);
        let cached_is_newer_commit = self.db.get_system_config("is_newer_commit", "0") == "1";

        if cached_avail {
            if !cached_is_newer_commit
                && crate::metrics::parse_semver(APP_VERSION)
                    >= crate::metrics::parse_semver(&latest_ver)
            {
                cached_avail = false;
                self.db.set_system_config("update_available", "0");
            } else if cached_is_newer_commit {
                let current_commit = get_local_commit(&self.cfg.install_dir);
                let cached_commit = self.db.get_system_config("latest_available_commit", "");
                if !current_commit.is_empty()
                    && !cached_commit.is_empty()
                    && current_commit == cached_commit
                    && crate::metrics::parse_semver(APP_VERSION)
                        >= crate::metrics::parse_semver(&latest_ver)
                {
                    cached_avail = false;
                    self.db.set_system_config("update_available", "0");
                    self.db.set_system_config("is_newer_commit", "0");
                }
            }
        }

        let flash_pairs: Vec<Vec<String>> = flashes
            .into_iter()
            .map(|(cat, msg)| vec![cat, msg])
            .collect();

        context! {
            csrf_token => csrf_token,
            app_version => APP_VERSION,
            current_admin => current_admin,
            vpn_enabled => self.db.get_system_config("vpn_enabled", "1") == "1",
            update_available => cached_avail,
            latest_version => latest_ver,
            base_path => base_path,
            request => context! { script_root => base_path },
            panel_path => self.db.get_system_config("panel_path", ""),
            sub_path => self.db.get_sub_path(),
            session_timeout => session_timeout,
            session_timeout_formatted => format_duration_minutes(session_timeout),
            _flashes => flash_pairs,
        }
    }

    pub fn format_user_payload(
        &self,
        u: &UserRow,
        online: &HashMap<String, OnlineUser>,
        proxies_map: &HashMap<i64, ProxyInfo>,
        headers: Option<&axum::http::HeaderMap>,
    ) -> Value {
        let is_act = if u.is_active == 0 { 0 } else { 1 };
        let max_dev = u.max_devices.clamp(1, 10);
        let online_info = if is_act == 1 {
            online.get(&u.username)
        } else {
            None
        };
        let is_on = online_info.is_some();
        let dev_cnt = if let Some(info) = online_info {
            info.device_count.max(1).min(max_dev as usize)
        } else {
            0
        };

        let mut last_ip_val = u.last_ip.clone().unwrap_or_default();
        if let Some(info) = online_info {
            if !info.client_ip.is_empty() {
                last_ip_val = info.client_ip.clone();
            }
        }

        let live_net = online_info.map(|info| {
            let (down_spd, up_spd, down_rate, up_rate) = match self.vici.get_user_speed(&u.username) {
                Some(s) => (s.speed_down, s.speed_up, s.down_rate, s.up_rate),
                None => ("0 B/s".to_string(), "0 B/s".to_string(), 0.0, 0.0),
            };
            let devices: Vec<Value> = info
                .sas
                .iter()
                .map(|(sa_id, sa_item)| {
                    let (d_down, d_up) = match self.vici.get_sa_speed(sa_id) {
                        Some(s) => (s.speed_down, s.speed_up),
                        None => ("0 B/s".to_string(), "0 B/s".to_string()),
                    };
                    json!({
                        "sa_id": sa_id,
                        "client_ip": if !sa_item.client_ip.is_empty() { &sa_item.client_ip } else { &info.client_ip },
                        "vip": sa_item.vip.as_deref().unwrap_or(""),
                        "established": if !sa_item.established.is_empty() { &sa_item.established } else { "Active" },
                        "speed_down": d_down,
                        "speed_up": d_up,
                        "bytes_down": format_bytes_val(sa_item.bytes_out),
                        "bytes_up": format_bytes_val(sa_item.bytes_in),
                        "bytes_total": format_bytes_val(sa_item.bytes_in + sa_item.bytes_out),
                    })
                })
                .collect();

            json!({
                "speed_down": down_spd,
                "speed_up": up_spd,
                "rate_down": down_rate,
                "rate_up": up_rate,
                "speed_bps": down_rate + up_rate,
                "net_rx": down_spd,
                "net_tx": up_spd,
                "bytes_down": format_bytes_val(info.bytes_out),
                "bytes_up": format_bytes_val(info.bytes_in),
                "bytes_in": format_bytes_val(info.bytes_in),
                "bytes_out": format_bytes_val(info.bytes_out),
                "bytes_total": format_bytes_val(info.bytes_in + info.bytes_out),
                "vip": info.vips.first().map(|s| s.as_str()).unwrap_or(""),
                "client_ip": info.client_ip,
                "established": info.established,
                "devices": devices,
            })
        });

        let proxy_info = u.proxy_id.and_then(|pid| proxies_map.get(&pid));
        let has_proxy = proxy_info.is_some();
        let proxy_enabled = proxy_info.map(|p| p.is_active == 1).unwrap_or(false);
        let proxy_country = proxy_info
            .map(|p| p.last_check_country.trim().to_ascii_uppercase())
            .unwrap_or_default();

        let rem_days_val = match calc_remaining_days(u.expire_date.as_deref()) {
            Some(d) => json!(d),
            None => json!(""),
        };

        let portal_url = format!(
            "{}/{}?u={}",
            self.db.get_public_base_url(headers),
            self.db.get_sub_path(),
            urlencoding::encode(&u.username)
        );

        json!({
            "id": u.id,
            "username": u.username,
            "password": u.password,
            "is_online": is_on,
            "device_count": dev_cnt,
            "last_online_at": u.last_online_at.as_deref().unwrap_or(""),
            "last_seen_formatted": format_last_online_str(u.last_online_at.as_deref()).unwrap_or_default(),
            "last_ip": last_ip_val,
            "created_at": u.created_at,
            "used_traffic_bytes": u.used_traffic_bytes,
            "used_traffic_formatted": format_bytes_val(u.used_traffic_bytes),
            "max_traffic_gb": u.max_traffic_gb,
            "traffic_percent": traffic_percent(u.used_traffic_bytes, u.max_traffic_gb),
            "expire_date": u.expire_date.as_deref().unwrap_or(""),
            "remaining_days": rem_days_val,
            "time_remaining": time_remaining(u.expire_date.as_deref()),
            "is_active": is_act,
            "max_devices": max_dev,
            "note": u.note,
            "dns_shield": normalize_dns_shield(&u.dns_shield),
            "dns_shield_suspended": has_proxy && proxy_enabled,
            "has_proxy": has_proxy,
            "proxy_enabled": proxy_enabled,
            "proxy_country": proxy_country,
            "portal_url": portal_url,
            "live_net": live_net,
        })
    }

    pub fn get_dashboard_snapshot_json(&self, ttl_secs: f64) -> String {
        if let Some(cached) = self.db.get_cached_sse_snapshot(ttl_secs) {
            return cached;
        }
        let online = self.vici.get_online_users(&self.db, 1.5);
        let mut users = Vec::new();
        let mut proxies_map = HashMap::new();
        let mut all_time_bytes = 0i64;

        if let Ok(conn) = self.db.open_conn() {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users ORDER BY id DESC",
            ) {
                if let Ok(rows) = stmt.query_map([], UserRow::from_row) {
                    users = rows.flatten().collect();
                }
            }
            proxies_map = self.db.get_proxies_map(Some(&conn));
            all_time_bytes = self.db.get_all_time_traffic_bytes(Some(&conn));
        }

        let total_users = users.len();
        let active_users = users.iter().filter(|u| u.is_active == 1).count();
        let total_traffic_bytes: i64 = users.iter().map(|u| u.used_traffic_bytes).sum();
        let online_count = users
            .iter()
            .filter(|u| u.is_active == 1 && online.contains_key(&u.username))
            .count();

        let mut users_live = serde_json::Map::new();
        for u in &users {
            users_live.insert(
                u.id.to_string(),
                self.format_user_payload(u, &online, &proxies_map, None),
            );
        }

        let sys_metrics = self.metrics.get_metrics(1.5);
        let payload = json!({
            "stats": {
                "total_users": total_users,
                "active_users": active_users,
                "online_count": online_count,
                "total_traffic": format_bytes_val(total_traffic_bytes),
                "all_time_traffic": format_bytes_val(all_time_bytes),
            },
            "sys": sys_metrics,
            "vpn_enabled": self.db.get_system_config("vpn_enabled", "1") == "1",
            "update_available": self.db.get_system_config("update_available", "0") == "1",
            "latest_version": self.db.get_system_config("latest_available_version", APP_VERSION),
            "users_live": users_live,
        });
        let serialized = payload.to_string();
        self.db.set_cached_sse_snapshot(serialized.clone());
        serialized
    }
}
