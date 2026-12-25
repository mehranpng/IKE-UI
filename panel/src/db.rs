use crate::auth::{constant_time_eq_str, generate_password_hash, generate_random_lower, generate_random_pwd, sha256_hex};
use crate::config::Config;
use crate::metrics::{now_f64, now_i64, now_str};
use chrono::{Datelike, Duration, Local};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Mutex, OnceLock};

const SYSTEM_CONFIG_CACHE_TTL: f64 = 5.0;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub password: String,
    pub max_traffic_gb: f64,
    pub used_traffic_bytes: i64,
    pub created_at: String,
    pub expire_date: Option<String>,
    pub is_active: i64,
    pub note: String,
    pub last_online_at: Option<String>,
    pub last_ip: Option<String>,
    pub max_devices: i64,
    pub proxy_id: Option<i64>,
    pub inactive_since: Option<String>,
    pub dns_shield: String,
}

impl UserRow {
    pub fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get("id")?,
            username: row.get("username")?,
            password: row.get("password")?,
            max_traffic_gb: row.get::<_, Option<f64>>("max_traffic_gb")?.unwrap_or(0.0),
            used_traffic_bytes: row.get::<_, Option<i64>>("used_traffic_bytes")?.unwrap_or(0),
            created_at: row.get::<_, Option<String>>("created_at")?.unwrap_or_default(),
            expire_date: row.get("expire_date").ok().flatten(),
            is_active: row.get::<_, Option<i64>>("is_active")?.unwrap_or(1),
            note: row.get::<_, Option<String>>("note")?.unwrap_or_default(),
            last_online_at: row.get("last_online_at").ok().flatten(),
            last_ip: row.get("last_ip").ok().flatten(),
            max_devices: row.get::<_, Option<i64>>("max_devices").ok().flatten().unwrap_or(10),
            proxy_id: row.get("proxy_id").ok().flatten(),
            inactive_since: row.get("inactive_since").ok().flatten(),
            dns_shield: row
                .get::<_, Option<String>>("dns_shield")
                .ok()
                .flatten()
                .unwrap_or_else(|| "off".to_string()),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminRow {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub created_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub id: i64,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub is_active: i64,
    pub last_check_country: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyFull {
    pub id: i64,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub username: String,
    pub password: String,
    pub is_active: i64,
    pub last_check_country: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApiRequestStats {
    pub past_1_hour: i64,
    pub today: i64,
    pub past_7_days: i64,
    pub current_month: i64,
}

struct ConfigCache {
    values: HashMap<String, String>,
    loaded_at: f64,
}

struct SseSnapshot {
    json: Option<String>,
    cached_at: f64,
}

pub struct Db {
    cfg: Config,
    wal_init_key: Mutex<Option<(String, u64)>>,
    config_cache: Mutex<ConfigCache>,
    sse_snapshot: Mutex<SseSnapshot>,
    last_api_prune: Mutex<f64>,
}

impl Db {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            wal_init_key: Mutex::new(None),
            config_cache: Mutex::new(ConfigCache {
                values: HashMap::new(),
                loaded_at: 0.0,
            }),
            sse_snapshot: Mutex::new(SseSnapshot {
                json: None,
                cached_at: 0.0,
            }),
            last_api_prune: Mutex::new(0.0),
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn invalidate_sse_snapshot(&self) {
        let mut s = self.sse_snapshot.lock().unwrap_or_else(|e| e.into_inner());
        s.json = None;
        s.cached_at = 0.0;
    }

    pub fn get_cached_sse_snapshot(&self, ttl_secs: f64) -> Option<String> {
        let s = self.sse_snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref j) = s.json {
            if (now_f64() - s.cached_at) < ttl_secs {
                return Some(j.clone());
            }
        }
        None
    }

    pub fn set_cached_sse_snapshot(&self, json: String) {
        let mut s = self.sse_snapshot.lock().unwrap_or_else(|e| e.into_inner());
        s.json = Some(json);
        s.cached_at = now_f64();
    }

    pub fn invalidate_config_cache(&self) {
        let mut c = self.config_cache.lock().unwrap_or_else(|e| e.into_inner());
        c.values.clear();
        c.loaded_at = 0.0;
    }

    pub fn open_conn(&self) -> rusqlite::Result<Connection> {
        let db_path = &self.cfg.db_path;
        let path_str = db_path.to_string_lossy().to_string();

        let cur_ino = fs::metadata(db_path).ok().map(|m| m.ino());
        let needs_init = {
            let guard = self.wal_init_key.lock().unwrap_or_else(|e| e.into_inner());
            match (guard.as_ref(), cur_ino) {
                (Some((p, ino)), Some(ci)) => p != &path_str || *ino != ci,
                _ => true,
            }
        };

        if needs_init {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let conn = Connection::open(db_path)?;
        let _ = conn.busy_timeout(std::time::Duration::from_secs(30));
        let _ = conn.execute_batch("PRAGMA synchronous=NORMAL;");

        if needs_init {
            let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
            if db_path.exists() {
                let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
                if let Ok(meta) = fs::metadata(db_path) {
                    let mut guard = self.wal_init_key.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some((path_str, meta.ino()));
                }
            }
        }
        Ok(conn)
    }

    pub fn init_db(&self) -> rusqlite::Result<()> {
        let conn = self.open_conn()?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS admin (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                max_traffic_gb REAL DEFAULT 0,
                used_traffic_bytes INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                expire_date TEXT,
                is_active INTEGER DEFAULT 1,
                note TEXT DEFAULT '',
                last_online_at TEXT,
                max_devices INTEGER DEFAULT 10,
                inactive_since TEXT DEFAULT NULL,
                dns_shield TEXT DEFAULT 'off'
            );
            CREATE TABLE IF NOT EXISTS proxies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'socks5',
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT DEFAULT '',
                password TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                last_check_status TEXT DEFAULT '',
                last_check_ip TEXT DEFAULT '',
                last_check_country TEXT DEFAULT '',
                last_check_latency_ms INTEGER DEFAULT 0,
                last_check_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS traffic_accounting (
                username TEXT NOT NULL,
                child_key TEXT NOT NULL,
                bytes_total INTEGER NOT NULL DEFAULT 0,
                last_seen REAL NOT NULL,
                PRIMARY KEY (username, child_key)
            );
            CREATE TABLE IF NOT EXISTS api_request_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_api_request_logs_timestamp ON api_request_logs (timestamp);
            ",
        )?;

        for alter in [
            "ALTER TABLE admin ADD COLUMN created_at TEXT",
            "ALTER TABLE users ADD COLUMN last_online_at TEXT",
            "ALTER TABLE users ADD COLUMN max_devices INTEGER DEFAULT 10",
            "ALTER TABLE users ADD COLUMN last_ip TEXT",
            "ALTER TABLE users ADD COLUMN proxy_id INTEGER DEFAULT NULL",
            "ALTER TABLE users ADD COLUMN inactive_since TEXT DEFAULT NULL",
            "ALTER TABLE users ADD COLUMN dns_shield TEXT DEFAULT 'off'",
            "ALTER TABLE proxies ADD COLUMN last_check_country TEXT DEFAULT ''",
        ] {
            let _ = conn.execute(alter, []);
        }

        let backfill_now = now_str();
        let _ = conn.execute(
            "UPDATE users SET inactive_since = ?1 WHERE is_active = 0 AND (inactive_since IS NULL OR inactive_since = '')",
            params![backfill_now],
        );
        let _ = conn.execute(
            "UPDATE users SET max_devices = 10 WHERE max_devices IS NULL OR max_devices <= 0 OR max_devices > 10",
            [],
        );

        let admin_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM admin", [], |r| r.get(0))
            .unwrap_or(0);
        if admin_cnt == 0 {
            let rand_user = generate_random_lower(8);
            let rand_pass = generate_random_pwd(12);
            let hash = generate_password_hash(&rand_pass);
            let _ = conn.execute(
                "INSERT INTO admin (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
                params![rand_user, hash, backfill_now],
            );
        }

        let port_val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_config WHERE key = 'panel_port'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if port_val.as_deref().unwrap_or("").is_empty() {
            let extracted = read_nginx_port().unwrap_or_else(|| "443".to_string());
            let _ = conn.execute(
                "INSERT INTO system_config (key, value) VALUES ('panel_port', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![extracted],
            );
        }

        let at_val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_config WHERE key = 'all_time_traffic_bytes'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if at_val.as_deref().unwrap_or("").is_empty() {
            let cur_sum: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(used_traffic_bytes), 0) FROM users",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let _ = conn.execute(
                "INSERT INTO system_config (key, value) VALUES ('all_time_traffic_bytes', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![cur_sum.to_string()],
            );
        }

        self.invalidate_config_cache();
        Ok(())
    }

    fn load_config_cache(&self) {
        let now = now_f64();
        {
            let guard = self.config_cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.loaded_at > 0.0 && (now - guard.loaded_at) < SYSTEM_CONFIG_CACHE_TTL {
                return;
            }
        }
        if let Ok(conn) = self.open_conn() {
            if let Ok(mut stmt) = conn.prepare("SELECT key, value FROM system_config") {
                let mut fresh = HashMap::new();
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                }) {
                    for row in rows.flatten() {
                        if let Some(v) = row.1 {
                            fresh.insert(row.0, v);
                        }
                    }
                }
                let mut guard = self.config_cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.values = fresh;
                guard.loaded_at = now;
            }
        }
    }

    pub fn get_system_config(&self, key: &str, default: &str) -> String {
        self.load_config_cache();
        let guard = self.config_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values
            .get(key)
            .cloned()
            .unwrap_or_else(|| default.to_string())
    }

    pub fn set_system_config(&self, key: &str, value: &str) {
        if let Ok(conn) = self.open_conn() {
            if let Err(e) = conn.execute(
                "INSERT INTO system_config (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            ) {
                eprintln!("[!] Error setting config {key}: {e}");
                return;
            }
            let mut guard = self.config_cache.lock().unwrap_or_else(|e| e.into_inner());
            guard.values.insert(key.to_string(), value.to_string());
            if guard.loaded_at == 0.0 {
                guard.loaded_at = now_f64();
            }
            drop(guard);
            self.invalidate_sse_snapshot();
        }
    }

    pub fn get_all_time_traffic_bytes(&self, existing: Option<&Connection>) -> i64 {
        let owned;
        let conn = match existing {
            Some(c) => c,
            None => match self.open_conn() {
                Ok(c) => {
                    owned = c;
                    &owned
                }
                Err(_) => return 0,
            },
        };
        let mut all_time: i64 = conn
            .query_row(
                "SELECT value FROM system_config WHERE key = 'all_time_traffic_bytes'",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let current_sum: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(used_traffic_bytes), 0) FROM users",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        if current_sum > all_time {
            all_time = current_sum;
            let _ = conn.execute(
                "INSERT INTO system_config (key, value) VALUES ('all_time_traffic_bytes', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![all_time.to_string()],
            );
        }
        all_time
    }

    pub fn get_server_domain(&self) -> String {
        let domain = self.get_system_config("server_domain", "").trim().to_string();
        if !domain.is_empty() && domain != "vpn.example.com" {
            return domain;
        }
        if let Some(d) = read_nginx_domain() {
            return d;
        }
        if !domain.is_empty() {
            domain
        } else {
            self.cfg.server_domain.clone()
        }
    }

    pub fn get_panel_port(&self, headers: Option<&axum::http::HeaderMap>) -> String {
        if let Some(hdrs) = headers {
            if let Some(xfp) = hdrs.get("X-Forwarded-Port").and_then(|v| v.to_str().ok()) {
                let p = xfp.trim();
                if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                    return p.to_string();
                }
            }
            if let Some(host) = hdrs
                .get("X-Forwarded-Host")
                .or_else(|| hdrs.get(axum::http::header::HOST))
                .and_then(|v| v.to_str().ok())
            {
                if let Some((_, p)) = host.rsplit_once(':') {
                    let p = p.trim();
                    if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                        return p.to_string();
                    }
                }
            }
        }

        let db_port = self.get_system_config("panel_port", "").trim().to_string();
        if !db_port.is_empty() && db_port.chars().all(|c| c.is_ascii_digit()) && db_port != "443" {
            return db_port;
        }
        if let Some(p) = read_nginx_port() {
            return p;
        }
        if !db_port.is_empty() && db_port.chars().all(|c| c.is_ascii_digit()) {
            db_port
        } else {
            "443".to_string()
        }
    }

    pub fn get_public_base_url(&self, headers: Option<&axum::http::HeaderMap>) -> String {
        let domain = self.get_server_domain();
        let port = self.get_panel_port(headers);
        let suffix = if matches!(port.as_str(), "" | "443" | "80") {
            String::new()
        } else {
            format!(":{port}")
        };
        format!("https://{domain}{suffix}")
    }

    pub fn get_sub_path(&self) -> String {
        let raw = self.get_system_config("sub_path", "sub");
        let trimmed = raw.trim().trim_matches('/');
        let clean: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if clean.is_empty() {
            "sub".to_string()
        } else {
            clean
        }
    }

    pub fn get_panel_base_url(&self, headers: Option<&axum::http::HeaderMap>) -> String {
        let pp = self.get_system_config("panel_path", "");
        let clean = pp.trim_matches('/');
        let suffix = if clean.is_empty() {
            String::new()
        } else {
            format!("/{clean}")
        };
        format!("{}{}", self.get_public_base_url(headers), suffix)
    }

    pub fn get_api_base_url(&self, headers: Option<&axum::http::HeaderMap>) -> String {
        format!("{}/api/v1", self.get_panel_base_url(headers))
    }

    pub fn get_admin_session_timeout_mins(&self) -> i64 {
        self.get_system_config("admin_session_timeout", "4320")
            .parse::<i64>()
            .unwrap_or(4320)
            .clamp(1, 43200)
    }

    pub fn api_key_is_valid(&self, candidate: &str) -> bool {
        let stored_hash = self.get_system_config("api_key_hash", "");
        if candidate.is_empty() || stored_hash.is_empty() {
            return false;
        }
        let cand_hash = sha256_hex(candidate);
        constant_time_eq_str(&cand_hash, &stored_hash)
    }

    pub fn get_db_usernames(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        if let Ok(conn) = self.open_conn() {
            if let Ok(mut stmt) = conn.prepare("SELECT username FROM users") {
                if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    for u in rows.flatten() {
                        set.insert(u);
                    }
                }
            }
        }
        set
    }

    pub fn get_proxies_map(&self, existing: Option<&Connection>) -> HashMap<i64, ProxyInfo> {
        let mut map = HashMap::new();
        let owned;
        let conn = match existing {
            Some(c) => c,
            None => match self.open_conn() {
                Ok(c) => {
                    owned = c;
                    &owned
                }
                Err(_) => return map,
            },
        };
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, name, protocol, host, port, is_active, last_check_country FROM proxies ORDER BY id DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(ProxyInfo {
                    id: r.get("id")?,
                    name: r.get::<_, Option<String>>("name")?.unwrap_or_default(),
                    protocol: r
                        .get::<_, Option<String>>("protocol")?
                        .unwrap_or_else(|| "socks5".into()),
                    host: r.get::<_, Option<String>>("host")?.unwrap_or_default(),
                    port: r.get::<_, Option<i64>>("port")?.unwrap_or(0),
                    is_active: r.get::<_, Option<i64>>("is_active")?.unwrap_or(1),
                    last_check_country: r
                        .get::<_, Option<String>>("last_check_country")
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                })
            }) {
                for p in rows.flatten() {
                    map.insert(p.id, p);
                }
            }
        }
        map
    }

    pub fn get_admin_by_id_or_name(&self, admin_id: Option<i64>, username: &str) -> Option<AdminRow> {
        let conn = self.open_conn().ok()?;
        let res = if let Some(id) = admin_id {
            conn.query_row(
                "SELECT id, username, password_hash, created_at FROM admin WHERE id = ?1",
                params![id],
                |r| {
                    Ok(AdminRow {
                        id: r.get("id")?,
                        username: r.get("username")?,
                        password_hash: r.get("password_hash")?,
                        created_at: r.get("created_at").ok().flatten(),
                    })
                },
            )
        } else {
            conn.query_row(
                "SELECT id, username, password_hash, created_at FROM admin WHERE username = ?1",
                params![username],
                |r| {
                    Ok(AdminRow {
                        id: r.get("id")?,
                        username: r.get("username")?,
                        password_hash: r.get("password_hash")?,
                        created_at: r.get("created_at").ok().flatten(),
                    })
                },
            )
        };
        res.optional().ok().flatten()
    }

    pub fn prune_api_request_logs(&self) {
        let now_dt = Local::now().naive_local();
        let month_start = now_dt
            .date()
            .with_day(1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .and_then(|dt| dt.and_local_timezone(Local).single())
            .map(|dt| dt.timestamp() as f64)
            .unwrap_or(0.0);
        let seven_days = (now_dt - Duration::days(7))
            .and_local_timezone(Local)
            .single()
            .map(|dt| dt.timestamp() as f64)
            .unwrap_or(0.0);
        let cutoff = month_start.min(seven_days);

        if let Ok(conn) = self.open_conn() {
            let _ = conn.execute(
                "DELETE FROM api_request_logs WHERE timestamp < ?1",
                params![cutoff],
            );
            *self.last_api_prune.lock().unwrap_or_else(|e| e.into_inner()) = now_f64();
        }
    }

    pub fn record_api_request(&self) {
        let ts = now_f64();
        if let Ok(conn) = self.open_conn() {
            let _ = conn.execute(
                "INSERT INTO api_request_logs (timestamp) VALUES (?1)",
                params![ts],
            );
        }
        let last = *self.last_api_prune.lock().unwrap_or_else(|e| e.into_inner());
        if ts - last > 600.0 {
            self.prune_api_request_logs();
        }
    }

    pub fn get_api_request_stats(&self) -> ApiRequestStats {
        self.prune_api_request_logs();
        let now_dt = Local::now().naive_local();
        let one_hour = (now_dt - Duration::hours(1))
            .and_local_timezone(Local)
            .single()
            .map(|d| d.timestamp() as f64)
            .unwrap_or(now_i64() as f64 - 3600.0);
        let today = now_dt
            .date()
            .and_hms_opt(0, 0, 0)
            .and_then(|d| d.and_local_timezone(Local).single())
            .map(|d| d.timestamp() as f64)
            .unwrap_or(now_i64() as f64);
        let seven_days = (now_dt - Duration::days(7))
            .and_local_timezone(Local)
            .single()
            .map(|d| d.timestamp() as f64)
            .unwrap_or(now_i64() as f64 - 7.0 * 86400.0);
        let month_start = now_dt
            .date()
            .with_day(1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .and_then(|d| d.and_local_timezone(Local).single())
            .map(|d| d.timestamp() as f64)
            .unwrap_or(now_i64() as f64);

        if let Ok(conn) = self.open_conn() {
            if let Ok(stats) = conn.query_row(
                "SELECT
                    COUNT(CASE WHEN timestamp >= ?1 THEN 1 END),
                    COUNT(CASE WHEN timestamp >= ?2 THEN 1 END),
                    COUNT(CASE WHEN timestamp >= ?3 THEN 1 END),
                    COUNT(CASE WHEN timestamp >= ?4 THEN 1 END)
                 FROM api_request_logs",
                params![one_hour, today, seven_days, month_start],
                |r| {
                    Ok(ApiRequestStats {
                        past_1_hour: r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                        today: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                        past_7_days: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                        current_month: r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                    })
                },
            ) {
                return stats;
            }
        }
        ApiRequestStats::default()
    }

    pub fn ensure_exclusive_user_proxy(&self, conn: &Connection, user_id: i64) -> Option<i64> {
        let pid: Option<i64> = conn
            .query_row(
                "SELECT proxy_id FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten();
        let pid = pid?;

        let cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM users WHERE proxy_id = ?1",
                params![pid],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if cnt > 1 {
            let p_row = conn
                .query_row(
                    "SELECT protocol, host, port, username, password, is_active,
                            last_check_status, last_check_ip, last_check_country,
                            last_check_latency_ms, last_check_at
                     FROM proxies WHERE id = ?1",
                    params![pid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                            r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                            r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                            r.get::<_, Option<i64>>(9)?.unwrap_or(0),
                            r.get::<_, Option<String>>(10)?,
                        ))
                    },
                )
                .optional()
                .ok()
                .flatten()?;
            let uname: String = conn
                .query_row(
                    "SELECT username FROM users WHERE id = ?1",
                    params![user_id],
                    |r| r.get(0),
                )
                .unwrap_or_else(|_| user_id.to_string());
            let now = now_str();
            let _ = conn.execute(
                "INSERT INTO proxies (
                    name, protocol, host, port, username, password, is_active,
                    last_check_status, last_check_ip, last_check_country,
                    last_check_latency_ms, last_check_at, created_at
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    format!("user:{uname}"),
                    p_row.0,
                    p_row.1,
                    p_row.2,
                    p_row.3,
                    p_row.4,
                    p_row.5,
                    p_row.6,
                    p_row.7,
                    p_row.8,
                    p_row.9,
                    p_row.10,
                    now
                ],
            );
            let new_pid = conn.last_insert_rowid();
            let _ = conn.execute(
                "UPDATE users SET proxy_id = ?1 WHERE id = ?2",
                params![new_pid, user_id],
            );
            return Some(new_pid);
        }
        Some(pid)
    }

    pub fn save_user_proxy(
        &self,
        conn: &Connection,
        user_id: i64,
        username: &str,
        raw_proxy: &str,
        proxy_country: &str,
    ) -> Result<(), String> {
        let parsed = crate::proxy::parse_proxy_input(raw_proxy, "socks5")?;
        let cc: String = proxy_country.trim().to_ascii_uppercase().chars().take(2).collect();
        let existing_pid = self.ensure_exclusive_user_proxy(conn, user_id);
        let now = now_str();
        let pname = format!("user:{username}");

        if let Some(pid) = existing_pid {
            let exists: Option<i64> = conn
                .query_row("SELECT id FROM proxies WHERE id = ?1", params![pid], |r| r.get(0))
                .optional()
                .ok()
                .flatten();
            if exists.is_some() {
                conn.execute(
                    "UPDATE proxies
                     SET name = ?1, protocol = ?2, host = ?3, port = ?4, username = ?5, password = ?6,
                         is_active = 1, last_check_status = '', last_check_ip = '',
                         last_check_country = ?7, last_check_latency_ms = 0, last_check_at = NULL
                     WHERE id = ?8",
                    params![
                        pname,
                        parsed.protocol,
                        parsed.host,
                        parsed.port,
                        parsed.username,
                        parsed.password,
                        cc,
                        pid
                    ],
                )
                .map_err(|e| e.to_string())?;
                return Ok(());
            }
        }

        conn.execute(
            "INSERT INTO proxies (name, protocol, host, port, username, password, is_active, last_check_country, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
            params![
                pname,
                parsed.protocol,
                parsed.host,
                parsed.port,
                parsed.username,
                parsed.password,
                cc,
                now
            ],
        )
        .map_err(|e| e.to_string())?;
        let new_pid = conn.last_insert_rowid();
        conn.execute(
            "UPDATE users SET proxy_id = ?1 WHERE id = ?2",
            params![new_pid, user_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn clear_user_proxy(&self, conn: &Connection, user_id: i64) {
        let old_pid: Option<i64> = conn
            .query_row(
                "SELECT proxy_id FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten();
        let _ = conn.execute("UPDATE users SET proxy_id = NULL WHERE id = ?1", params![user_id]);
        if let Some(pid) = old_pid {
            let cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM users WHERE proxy_id = ?1",
                    params![pid],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if cnt == 0 {
                let _ = conn.execute("DELETE FROM proxies WHERE id = ?1", params![pid]);
            }
        }
    }
}

fn read_nginx_domain() -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"server_name\s+([^;]+);").unwrap());
    for p in [
        "/etc/nginx/sites-available/ike-ui",
        "/etc/nginx/sites-enabled/ike-ui",
    ] {
        if let Ok(content) = fs::read_to_string(p) {
            if let Some(cap) = re.captures(&content) {
                let d = cap[1].trim();
                if !d.is_empty() {
                    return Some(d.to_string());
                }
            }
        }
    }
    None
}

fn read_nginx_port() -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"listen\s+([0-9]+)\s+ssl").unwrap());
    for p in [
        "/etc/nginx/sites-available/ike-ui",
        "/etc/nginx/sites-enabled/ike-ui",
    ] {
        if let Ok(content) = fs::read_to_string(p) {
            if let Some(cap) = re.captures(&content) {
                let port = cap[1].trim();
                if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                    return Some(port.to_string());
                }
            }
        }
    }
    None
}
