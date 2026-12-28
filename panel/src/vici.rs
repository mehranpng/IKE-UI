use crate::config::Config;
use crate::db::Db;
use crate::metrics::{format_established_time, format_speed, now_f64};
use chrono::{Local, NaiveDateTime};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const VICI_SOCK_PATHS: &[&str] = &["/run/charon.vici", "/var/run/charon.vici"];
const VICI_CMD_REQUEST: u8 = 0;
const VICI_CMD_RESPONSE: u8 = 1;
const VICI_EVENT_REGISTER: u8 = 3;
const VICI_EVENT_CONFIRM: u8 = 5;
const VICI_EVENT: u8 = 7;
const VICI_SECTION_START: u8 = 1;
const VICI_SECTION_END: u8 = 2;
const VICI_KEY_VALUE: u8 = 3;
const VICI_LIST_START: u8 = 4;
const VICI_LIST_ITEM: u8 = 5;
const VICI_LIST_END: u8 = 6;
const VICI_MAX_PACKET_LEN: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChildSaInfo {
    pub child_key: String,
    pub child_id: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub bytes_total: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SaInfo {
    pub sa_id: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub bytes_total: i64,
    pub vip: Option<String>,
    pub client_ip: String,
    pub established: String,
    pub child_sas: BTreeMap<String, ChildSaInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnlineUser {
    pub username: String,
    pub sa_ids: Vec<String>,
    pub vips: Vec<String>,
    pub client_ip: String,
    pub established: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub bytes_total: i64,
    pub device_count: usize,
    pub sas: BTreeMap<String, SaInfo>,
}

#[derive(Clone, Debug)]
pub struct SpeedEntry {
    pub speed_down: String,
    pub speed_up: String,
    pub down_rate: f64,
    pub up_rate: f64,
    pub last_in: i64,
    pub last_out: i64,
    pub last_time: f64,
}

#[derive(Clone, Debug)]
pub enum ViciVal {
    Str(String),
    List(Vec<String>),
    Section(HashMap<String, ViciVal>),
    SectionList(Vec<HashMap<String, ViciVal>>),
}

impl ViciVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            ViciVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct OnlineCache {
    users: HashMap<String, OnlineUser>,
    cached_at: f64,
}

pub struct ViciManager {
    cfg: Config,
    sync_lock: Mutex<()>,
    user_speeds: Mutex<HashMap<String, SpeedEntry>>,
    sa_speeds: Mutex<HashMap<String, SpeedEntry>>,
    online_cache: Mutex<OnlineCache>,
}

impl ViciManager {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            sync_lock: Mutex::new(()),
            user_speeds: Mutex::new(HashMap::new()),
            sa_speeds: Mutex::new(HashMap::new()),
            online_cache: Mutex::new(OnlineCache {
                users: HashMap::new(),
                cached_at: 0.0,
            }),
        }
    }

    pub fn set_online_cache(&self, online: HashMap<String, OnlineUser>) {
        let mut c = self.online_cache.lock().unwrap_or_else(|e| e.into_inner());
        c.users = online;
        c.cached_at = now_f64();
    }

    pub fn invalidate_online_cache(&self, db: &Db) {
        let mut c = self.online_cache.lock().unwrap_or_else(|e| e.into_inner());
        c.users.clear();
        c.cached_at = 0.0;
        drop(c);
        db.invalidate_sse_snapshot();
    }

    pub fn get_online_users(&self, db: &Db, ttl_secs: f64) -> HashMap<String, OnlineUser> {
        let now = now_f64();
        {
            let c = self.online_cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.cached_at > 0.0 && (now - c.cached_at) < ttl_secs {
                return c.users.clone();
            }
        }
        let fresh = self.fetch_online_users_raw(db, None);
        self.set_online_cache(fresh.clone());
        fresh
    }

    pub fn get_user_speed(&self, username: &str) -> Option<SpeedEntry> {
        self.user_speeds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(username)
            .cloned()
    }

    pub fn get_sa_speed(&self, sa_id: &str) -> Option<SpeedEntry> {
        self.sa_speeds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sa_id)
            .cloned()
    }

    fn update_speed(map: &Mutex<HashMap<String, SpeedEntry>>, key: &str, total_in: i64, total_out: i64) {
        let now_t = now_f64();
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.get(key) {
            let dt = now_t - prev.last_time;
            if dt < 0.8 {
                return;
            }
            let d_in = (total_in - prev.last_in).max(0) as f64;
            let d_out = (total_out - prev.last_out).max(0) as f64;
            let up_rate = d_in / dt;
            let down_rate = d_out / dt;
            guard.insert(
                key.to_string(),
                SpeedEntry {
                    speed_down: format_speed(down_rate),
                    speed_up: format_speed(up_rate),
                    down_rate,
                    up_rate,
                    last_in: total_in,
                    last_out: total_out,
                    last_time: now_t,
                },
            );
        } else {
            guard.insert(
                key.to_string(),
                SpeedEntry {
                    speed_down: "0 B/s".to_string(),
                    speed_up: "0 B/s".to_string(),
                    down_rate: 0.0,
                    up_rate: 0.0,
                    last_in: total_in,
                    last_out: total_out,
                    last_time: now_t,
                },
            );
        }
    }

    pub fn prune_live_speeds(
        &self,
        active_users: &HashSet<String>,
        active_sas: &HashSet<String>,
        grace_secs: f64,
    ) {
        let now_t = now_f64();
        {
            let mut u = self.user_speeds.lock().unwrap_or_else(|e| e.into_inner());
            u.retain(|k, v| active_users.contains(k) || (now_t - v.last_time) <= grace_secs);
        }
        {
            let mut s = self.sa_speeds.lock().unwrap_or_else(|e| e.into_inner());
            s.retain(|k, v| active_sas.contains(k) || (now_t - v.last_time) <= grace_secs);
        }
    }

    pub fn fetch_online_users_raw(
        &self,
        db: &Db,
        db_users: Option<&HashSet<String>>,
    ) -> HashMap<String, OnlineUser> {
        let owned;
        let users_set = match db_users {
            Some(s) => s,
            None => {
                owned = db.get_db_usernames();
                &owned
            }
        };
        if users_set.is_empty() {
            return HashMap::new();
        }
        let lower_map: HashMap<String, String> = users_set
            .iter()
            .map(|u| (u.to_ascii_lowercase(), u.clone()))
            .collect();

        let online = if self.cfg.get_vpn_backend() == "swanctl" {
            self.fetch_online_swanctl(users_set, &lower_map)
        } else {
            fetch_online_ipsec_statusall(users_set, &lower_map)
        };

        for (uname, udata) in &online {
            Self::update_speed(&self.user_speeds, uname, udata.bytes_in, udata.bytes_out);
            for (sa_id, s_info) in &udata.sas {
                Self::update_speed(&self.sa_speeds, sa_id, s_info.bytes_in, s_info.bytes_out);
            }
        }

        online
    }

    fn fetch_online_swanctl(
        &self,
        users_set: &HashSet<String>,
        lower_map: &HashMap<String, String>,
    ) -> HashMap<String, OnlineUser> {
        let sa_entries = vici_list_sas(VICI_SOCK_PATHS, Duration::from_secs(2)).or_else(|| {
            let out = Command::new("swanctl")
                .args(["--list-sas", "--raw"])
                .output()
                .ok()?;
            let text = String::from_utf8_lossy(&out.stdout);
            if text.trim().is_empty() {
                return Some(Vec::new());
            }
            Some(parse_vici_raw(&text))
        });

        let entries = match sa_entries {
            Some(e) => e,
            None => return HashMap::new(),
        };

        static IP4_RE: OnceLock<Regex> = OnceLock::new();
        static VIP_TS_RE: OnceLock<Regex> = OnceLock::new();
        let ip4_re = IP4_RE.get_or_init(|| Regex::new(r"^(?:\d{1,3}\.){3}\d{1,3}$").unwrap());
        let vip_ts_re = VIP_TS_RE.get_or_init(|| Regex::new(r"\b(10\.\d+\.\d+\.\d+)\b").unwrap());

        let mut online: HashMap<String, OnlineUser> = HashMap::new();

        for (_conn_name, sa) in entries {
            let state = sa
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_uppercase();
            if state != "ESTABLISHED" {
                continue;
            }
            let sa_id = sa
                .get("uniqueid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if sa_id.is_empty() {
                continue;
            }

            let mut candidates = Vec::new();
            for field in ["remote-eap-id", "remote-id"] {
                if let Some(val) = sa.get(field).and_then(|v| v.as_str()) {
                    let clean = val.trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace());
                    if !clean.is_empty() {
                        candidates.push(clean.to_string());
                    }
                }
            }
            let matched_user = match match_db_user(&candidates, users_set, lower_map) {
                Some(u) => u,
                None => continue,
            };

            let raw_ip = sa
                .get("remote-host")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let client_ip = if !raw_ip.is_empty() && !raw_ip.starts_with('%') && raw_ip != "0.0.0.0" {
                raw_ip.to_string()
            } else {
                String::new()
            };

            let est_raw = sa
                .get("established")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let established_str = format_established_time(est_raw);

            let mut vip: Option<String> = None;
            if let Some(rv) = sa.get("remote-vips") {
                match rv {
                    ViciVal::List(items) => {
                        for item in items {
                            let s = item.trim();
                            if ip4_re.is_match(s) && s != "0.0.0.0" {
                                vip = Some(s.to_string());
                                break;
                            }
                        }
                    }
                    ViciVal::Section(map) => {
                        for val in map.values() {
                            if let Some(s) = val.as_str() {
                                let s = s.trim();
                                if ip4_re.is_match(s) && s != "0.0.0.0" {
                                    vip = Some(s.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    ViciVal::Str(s) => {
                        let s = s.trim();
                        if ip4_re.is_match(s) && s != "0.0.0.0" {
                            vip = Some(s.to_string());
                        }
                    }
                    _ => {}
                }
            }

            let mut child_list: Vec<&HashMap<String, ViciVal>> = Vec::new();
            if let Some(ViciVal::Section(children)) = sa.get("child-sas") {
                for ch_val in children.values() {
                    match ch_val {
                        ViciVal::Section(m) => child_list.push(m),
                        ViciVal::SectionList(list) => {
                            for item in list {
                                child_list.push(item);
                            }
                        }
                        _ => {}
                    }
                }
            }

            let mut child_sas = BTreeMap::new();
            let mut bytes_in = 0i64;
            let mut bytes_out = 0i64;

            if !child_list.is_empty() {
                for (i, ch) in child_list.iter().enumerate() {
                    let idx = i + 1;
                    let c_in: i64 = ch
                        .get("bytes-in")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let c_out: i64 = ch
                        .get("bytes-out")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);

                    if vip.is_none() {
                        if let Some(rts) = ch.get("remote-ts") {
                            let items: Vec<&str> = match rts {
                                ViciVal::List(v) => v.iter().map(|s| s.as_str()).collect(),
                                ViciVal::Str(s) => vec![s.as_str()],
                                _ => Vec::new(),
                            };
                            for ts in items {
                                if let Some(cap) = vip_ts_re.captures(ts) {
                                    vip = Some(cap[1].to_string());
                                    break;
                                }
                            }
                        }
                    }

                    let spi_in = ch
                        .get("spi-in")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let spi_out = ch
                        .get("spi-out")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let c_key = if !spi_in.is_empty() && !spi_out.is_empty() {
                        format!("spi_{spi_in}_i--{spi_out}_o")
                    } else if !spi_in.is_empty() {
                        format!("spi_{spi_in}_i")
                    } else {
                        format!("sa_{sa_id}_ch_{idx}")
                    };
                    let child_id = ch
                        .get("uniqueid")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| idx.to_string());

                    child_sas.insert(
                        c_key.clone(),
                        ChildSaInfo {
                            child_key: c_key,
                            child_id,
                            bytes_in: c_in,
                            bytes_out: c_out,
                            bytes_total: c_in + c_out,
                        },
                    );
                    bytes_in += c_in;
                    bytes_out += c_out;
                }
            } else {
                let c_key = format!("sa_{sa_id}_raw");
                child_sas.insert(
                    c_key.clone(),
                    ChildSaInfo {
                        child_key: c_key,
                        child_id: "0".to_string(),
                        bytes_in: 0,
                        bytes_out: 0,
                        bytes_total: 0,
                    },
                );
            }

            let sa_info = SaInfo {
                sa_id: sa_id.clone(),
                bytes_in,
                bytes_out,
                bytes_total: bytes_in + bytes_out,
                vip: vip.clone(),
                client_ip: client_ip.clone(),
                established: established_str.clone(),
                child_sas,
            };

            merge_online_sa(&mut online, matched_user, sa_info);
        }

        online
    }

    pub fn terminate_all_sas(&self) {
        if self.cfg.get_vpn_backend() == "swanctl" {
            let _ = Command::new("swanctl")
                .args(["--terminate", "--ike", "ikev2-vpn"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        } else {
            let _ = Command::new("ipsec")
                .args(["down", "ikev2-vpn"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    pub fn terminate_sa(&self, sa_id: &str) {
        if sa_id.is_empty() {
            return;
        }
        if self.cfg.get_vpn_backend() == "swanctl" {
            let _ = Command::new("swanctl")
                .args(["--terminate", "--ike-id", sa_id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        } else {
            let _ = Command::new("ipsec")
                .args(["down", &format!("ikev2-vpn[{sa_id}]")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("ipsec")
                .args(["down", sa_id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    pub fn disconnect_all_sas(&self, db: &Db) {
        self.terminate_all_sas();
        let online = self.fetch_online_users_raw(db, None);
        for data in online.values() {
            for sa_id in &data.sa_ids {
                self.terminate_sa(sa_id);
            }
        }
        self.invalidate_online_cache(db);
    }

    pub fn disconnect_user_sas(&self, db: &Db, username: &str, online_dict: Option<&HashMap<String, OnlineUser>>) {
        if username.is_empty() {
            return;
        }
        let owned;
        let map = match online_dict {
            Some(m) => m,
            None => {
                owned = self.fetch_online_users_raw(db, None);
                &owned
            }
        };
        if let Some(info) = map.get(username) {
            for sa_id in &info.sa_ids {
                self.terminate_sa(sa_id);
            }
            self.invalidate_online_cache(db);
        }
    }

    pub fn disconnect_excess_sas(
        &self,
        db: &Db,
        username: &str,
        max_devices: i64,
        online_dict: Option<&HashMap<String, OnlineUser>>,
    ) {
        if username.is_empty() {
            return;
        }
        let max_dev = max_devices.clamp(1, 10) as usize;
        let owned;
        let map = match online_dict {
            Some(m) => m,
            None => {
                owned = self.fetch_online_users_raw(db, None);
                &owned
            }
        };
        if let Some(info) = map.get(username) {
            if info.sa_ids.len() > max_dev {
                let mut sorted = info.sa_ids.clone();
                sorted.sort_by(|a, b| match (a.parse::<i64>(), b.parse::<i64>()) {
                    (Ok(x), Ok(y)) => x.cmp(&y),
                    _ => a.cmp(b),
                });
                let excess = sorted.len() - max_dev;
                for sa_id in sorted.into_iter().take(excess) {
                    self.terminate_sa(&sa_id);
                }
                self.invalidate_online_cache(db);
            }
        }
    }

    pub fn sync_ipsec_secrets(&self, db: &Db) {
        let _guard = self.sync_lock.lock().unwrap_or_else(|e| e.into_inner());
        let backend = self.cfg.get_vpn_backend();
        let vpn_enabled = db.get_system_config("vpn_enabled", "1") == "1";

        if !vpn_enabled {
            if backend == "swanctl" {
                if let Some(parent) = self.cfg.swanctl_secrets_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_secrets_file(&self.cfg.swanctl_secrets_path, "secrets {\n}\n");
                let _ = Command::new("swanctl")
                    .args(["--load-creds", "--clear", "--noprompt"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            } else {
                let _ = write_secrets_file(&self.cfg.secrets_path, ": RSA privkey.pem\n");
                let _ = Command::new("ipsec")
                    .arg("rereadsecrets")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            return;
        }

        let conn = match db.open_conn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[!] Error opening DB for sync_ipsec_secrets: {e}");
                return;
            }
        };
        let mut active_users: Vec<(String, String)> = Vec::new();
        let now = Local::now().naive_local();

        if let Ok(mut stmt) = conn.prepare(
            "SELECT username, password, max_traffic_gb, used_traffic_bytes, expire_date, is_active FROM users",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<f64>>(2)?.unwrap_or(0.0),
                    r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?.unwrap_or(1),
                ))
            }) {
                for (uname, pwd, max_gb, used_bytes, exp_opt, mut is_active) in rows.flatten() {
                    if let Some(ref exp) = exp_opt {
                        if let Ok(exp_dt) = NaiveDateTime::parse_from_str(exp, "%Y-%m-%d %H:%M:%S") {
                            if now > exp_dt {
                                is_active = 0;
                            }
                        }
                    }
                    if max_gb > 0.0 {
                        let max_bytes = max_gb * 1024.0 * 1024.0 * 1024.0;
                        if (used_bytes as f64) >= max_bytes {
                            is_active = 0;
                        }
                    }
                    if is_active == 1 {
                        active_users.push((sanitize_secret(&uname), sanitize_secret(&pwd)));
                    }
                }
            }
        }

        if backend == "swanctl" {
            if let Some(parent) = self.cfg.swanctl_secrets_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let content = render_swanctl_secrets(&active_users);
            let _ = write_secrets_file(&self.cfg.swanctl_secrets_path, &content);
            let _ = Command::new("swanctl")
                .args(["--load-creds", "--clear", "--noprompt"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        } else {
            let content = render_ipsec_secrets(&active_users);
            let _ = write_secrets_file(&self.cfg.secrets_path, &content);
            let _ = Command::new("ipsec")
                .arg("rereadsecrets")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn sanitize_secret(val: &str) -> String {
    val.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn escape_secret(val: &str) -> String {
    sanitize_secret(val)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn render_swanctl_secrets(active_users: &[(String, String)]) -> String {
    if active_users.is_empty() {
        return "secrets {\n}\n".to_string();
    }
    let mut lines = vec!["secrets {".to_string()];
    for (idx, (u, p)) in active_users.iter().enumerate() {
        let id = escape_secret(u);
        let secret_hex = hex::encode(sanitize_secret(p).as_bytes());
        lines.push(format!("    eap-{idx} {{"));
        lines.push(format!("        id = \"{id}\""));
        lines.push(format!("        secret = 0x{secret_hex}"));
        lines.push("    }".to_string());
    }
    lines.push("}".to_string());
    lines.join("\n") + "\n"
}

fn render_ipsec_secrets(active_users: &[(String, String)]) -> String {
    let mut lines = vec![": RSA privkey.pem".to_string()];
    for (u, p) in active_users {
        let id = escape_secret(u);
        let raw_p = sanitize_secret(p);
        let needs_hex = raw_p.chars().any(|c| {
            c == '#' || c == '"' || c == '\\' || c == ';' || c.is_whitespace() || !c.is_ascii()
        }) || raw_p.starts_with("0x")
            || raw_p.starts_with("0s");
        if needs_hex {
            lines.push(format!("\"{id}\" : EAP 0x{}", hex::encode(raw_p.as_bytes())));
        } else {
            lines.push(format!("\"{id}\" : EAP \"{raw_p}\""));
        }
    }
    lines.join("\n") + "\n"
}

fn write_secrets_file(path: &Path, content: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("conf.tmp");
    if let Ok(mut f) = fs::File::create(&tmp) {
        if f.write_all(content.as_bytes()).is_ok() && f.sync_all().is_ok() {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            if fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
    }

    let mut f = fs::File::create(path)?;
    f.write_all(content.as_bytes())?;
    let _ = f.sync_all();
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn merge_online_sa(online: &mut HashMap<String, OnlineUser>, matched_user: String, sa: SaInfo) {
    if let Some(existing) = online.get_mut(&matched_user) {
        if !existing.sa_ids.contains(&sa.sa_id) {
            existing.sa_ids.push(sa.sa_id.clone());
        }
        if let Some(ref v) = sa.vip {
            if !existing.vips.contains(v) {
                existing.vips.push(v.clone());
            }
        }
        if !sa.client_ip.is_empty() && existing.client_ip.is_empty() {
            existing.client_ip = sa.client_ip.clone();
        }
        existing.bytes_in += sa.bytes_in;
        existing.bytes_out += sa.bytes_out;
        existing.bytes_total += sa.bytes_total;
        existing.sas.insert(sa.sa_id.clone(), sa);
        existing.device_count = existing.sa_ids.len();
    } else {
        let mut sas = BTreeMap::new();
        let sa_id = sa.sa_id.clone();
        let vips = sa.vip.clone().into_iter().collect();
        let client_ip = sa.client_ip.clone();
        let established = sa.established.clone();
        let bytes_in = sa.bytes_in;
        let bytes_out = sa.bytes_out;
        let bytes_total = sa.bytes_total;
        sas.insert(sa_id.clone(), sa);
        online.insert(
            matched_user.clone(),
            OnlineUser {
                username: matched_user,
                sa_ids: vec![sa_id],
                vips,
                client_ip,
                established,
                bytes_in,
                bytes_out,
                bytes_total,
                device_count: 1,
                sas,
            },
        );
    }
}

fn match_db_user(
    candidates: &[String],
    users_set: &HashSet<String>,
    lower_map: &HashMap<String, String>,
) -> Option<String> {
    for cand in candidates {
        if cand.is_empty() {
            continue;
        }
        let mut clean = cand.as_str();
        if let Some((_, right)) = clean.rsplit_once('\\') {
            clean = right;
        }
        if let Some((_, right)) = clean.rsplit_once('/') {
            clean = right;
        }
        if clean.contains('@') && !users_set.contains(clean) {
            if let Some((left, _)) = clean.split_once('@') {
                clean = left;
            }
        }
        if users_set.contains(cand) {
            return Some(cand.clone());
        }
        if users_set.contains(clean) {
            return Some(clean.to_string());
        }
        if let Some(m) = lower_map.get(&cand.to_ascii_lowercase()) {
            return Some(m.clone());
        }
        if let Some(m) = lower_map.get(&clean.to_ascii_lowercase()) {
            return Some(m.clone());
        }
    }
    None
}

// --- Binary VICI Unix socket client ---

fn vici_send_packet(stream: &mut UnixStream, pkt_type: u8, name: &str, body: &[u8]) -> std::io::Result<()> {
    let mut payload = Vec::with_capacity(2 + name.len() + body.len());
    payload.push(pkt_type);
    if matches!(pkt_type, VICI_CMD_REQUEST | VICI_EVENT_REGISTER | VICI_EVENT) {
        let nb = name.as_bytes();
        payload.push(nb.len() as u8);
        payload.extend_from_slice(nb);
    }
    payload.extend_from_slice(body);
    let len_bytes = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes)?;
    stream.write_all(&payload)?;
    Ok(())
}

fn vici_recv_packet(stream: &mut UnixStream) -> std::io::Result<(u8, String, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let pkt_len = u32::from_be_bytes(len_buf) as usize;
    if pkt_len < 1 || pkt_len > VICI_MAX_PACKET_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid VICI packet length",
        ));
    }
    let mut payload = vec![0u8; pkt_len];
    stream.read_exact(&mut payload)?;
    let pkt_type = payload[0];
    let mut pos = 1;
    let mut name = String::new();
    if matches!(pkt_type, VICI_CMD_REQUEST | VICI_EVENT_REGISTER | VICI_EVENT) {
        if pos >= pkt_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Truncated VICI packet name length",
            ));
        }
        let name_len = payload[pos] as usize;
        pos += 1;
        if pos + name_len > pkt_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Truncated VICI packet name",
            ));
        }
        name = String::from_utf8_lossy(&payload[pos..pos + name_len]).into_owned();
        pos += name_len;
    }
    Ok((pkt_type, name, payload[pos..].to_vec()))
}

fn vici_decode_message_with_keys(data: &[u8]) -> Result<HashMap<String, ViciVal>, String> {
    let mut stack: Vec<(Option<String>, HashMap<String, ViciVal>)> = vec![(None, HashMap::new())];
    let mut current_list: Option<(String, Vec<String>)> = None;
    let mut pos = 0usize;
    let n = data.len();

    while pos < n {
        let elem = data[pos];
        pos += 1;
        match elem {
            VICI_SECTION_START => {
                if pos >= n {
                    return Err("Truncated VICI section start".into());
                }
                let klen = data[pos] as usize;
                pos += 1;
                if pos + klen > n {
                    return Err("Truncated VICI section name".into());
                }
                let key = String::from_utf8_lossy(&data[pos..pos + klen]).into_owned();
                pos += klen;
                stack.push((Some(key), HashMap::new()));
            }
            VICI_SECTION_END => {
                if stack.len() > 1 {
                    let (key_opt, sec) = stack.pop().unwrap();
                    if let Some(key) = key_opt {
                        let parent = &mut stack.last_mut().unwrap().1;
                        insert_section(parent, key, sec);
                    }
                }
            }
            VICI_KEY_VALUE => {
                if pos >= n {
                    return Err("Truncated VICI key length".into());
                }
                let klen = data[pos] as usize;
                pos += 1;
                if pos + klen + 2 > n {
                    return Err("Truncated VICI key/value header".into());
                }
                let key = String::from_utf8_lossy(&data[pos..pos + klen]).into_owned();
                pos += klen;
                let vlen = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                pos += 2;
                if pos + vlen > n {
                    return Err("Truncated VICI value".into());
                }
                let val = String::from_utf8_lossy(&data[pos..pos + vlen]).into_owned();
                pos += vlen;
                stack.last_mut().unwrap().1.insert(key, ViciVal::Str(val));
            }
            VICI_LIST_START => {
                if pos >= n {
                    return Err("Truncated VICI list length".into());
                }
                let klen = data[pos] as usize;
                pos += 1;
                if pos + klen > n {
                    return Err("Truncated VICI list name".into());
                }
                let key = String::from_utf8_lossy(&data[pos..pos + klen]).into_owned();
                pos += klen;
                current_list = Some((key, Vec::new()));
            }
            VICI_LIST_ITEM => {
                if pos + 2 > n {
                    return Err("Truncated VICI list item length".into());
                }
                let vlen = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                pos += 2;
                if pos + vlen > n {
                    return Err("Truncated VICI list item value".into());
                }
                let val = String::from_utf8_lossy(&data[pos..pos + vlen]).into_owned();
                pos += vlen;
                if let Some((_, ref mut list)) = current_list {
                    list.push(val);
                }
            }
            VICI_LIST_END => {
                if let Some((key, list)) = current_list.take() {
                    stack
                        .last_mut()
                        .unwrap()
                        .1
                        .insert(key, ViciVal::List(list));
                }
            }
            other => return Err(format!("Unknown VICI element type: {other}")),
        }
    }

    while stack.len() > 1 {
        let (key_opt, sec) = stack.pop().unwrap();
        if let Some(key) = key_opt {
            insert_section(&mut stack.last_mut().unwrap().1, key, sec);
        }
    }
    Ok(stack.pop().map(|(_, m)| m).unwrap_or_default())
}

fn insert_section(parent: &mut HashMap<String, ViciVal>, key: String, sec: HashMap<String, ViciVal>) {
    match parent.remove(&key) {
        None => {
            parent.insert(key, ViciVal::Section(sec));
        }
        Some(ViciVal::Section(prev)) => {
            parent.insert(key, ViciVal::SectionList(vec![prev, sec]));
        }
        Some(ViciVal::SectionList(mut list)) => {
            list.push(sec);
            parent.insert(key, ViciVal::SectionList(list));
        }
        Some(_) => {
            parent.insert(key, ViciVal::Section(sec));
        }
    }
}

pub fn vici_list_sas(
    sock_paths: &[&str],
    timeout: Duration,
) -> Option<Vec<(String, HashMap<String, ViciVal>)>> {
    let sock_path = sock_paths.iter().copied().find(|p| Path::new(p).exists())?;
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    vici_send_packet(&mut stream, VICI_EVENT_REGISTER, "list-sa", &[]).ok()?;
    let (pkt_type, _, _) = vici_recv_packet(&mut stream).ok()?;
    if pkt_type != VICI_EVENT_CONFIRM {
        return None;
    }

    vici_send_packet(&mut stream, VICI_CMD_REQUEST, "list-sas", &[]).ok()?;
    let mut results = Vec::new();
    loop {
        let (pkt_type, name, body) = vici_recv_packet(&mut stream).ok()?;
        if pkt_type == VICI_EVENT && name == "list-sa" {
            let msg = vici_decode_message_with_keys(&body).ok()?;
            for (conn_name, val) in msg {
                match val {
                    ViciVal::Section(sa) => results.push((conn_name, sa)),
                    ViciVal::SectionList(list) => {
                        for sa in list {
                            results.push((conn_name.clone(), sa));
                        }
                    }
                    _ => {}
                }
            }
        } else if pkt_type == VICI_CMD_RESPONSE {
            break;
        } else {
            return None;
        }
    }
    Some(results)
}

// --- Fallback text parser for `swanctl --list-sas --raw` ---

fn parse_vici_raw(text: &str) -> Vec<(String, HashMap<String, ViciVal>)> {
    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }
    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }
        fn read_token(&mut self, stop: &[u8]) -> String {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return String::new();
            }
            let ch = self.bytes[self.pos];
            if ch == b'\'' || ch == b'"' {
                let q = ch;
                self.pos += 1;
                let mut out = Vec::new();
                while self.pos < self.bytes.len() && self.bytes[self.pos] != q {
                    if self.bytes[self.pos] == b'\\' && self.pos + 1 < self.bytes.len() {
                        self.pos += 1;
                    }
                    out.push(self.bytes[self.pos]);
                    self.pos += 1;
                }
                if self.pos < self.bytes.len() {
                    self.pos += 1;
                }
                return String::from_utf8_lossy(&out).into_owned();
            }
            let start = self.pos;
            while self.pos < self.bytes.len() && !stop.contains(&self.bytes[self.pos]) {
                self.pos += 1;
            }
            String::from_utf8_lossy(&self.bytes[start..self.pos])
                .trim()
                .to_string()
        }
        fn parse_list(&mut self) -> Vec<String> {
            self.pos += 1; // '['
            let mut items = Vec::new();
            while self.pos < self.bytes.len() {
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    break;
                }
                if self.bytes[self.pos] == b']' {
                    self.pos += 1;
                    break;
                }
                let val = self.read_token(b" \t\r\n]");
                if !val.is_empty() {
                    items.push(val);
                }
            }
            items
        }
        fn parse_section(&mut self) -> HashMap<String, ViciVal> {
            self.pos += 1; // '{'
            let mut map = HashMap::new();
            while self.pos < self.bytes.len() {
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    break;
                }
                if self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                    break;
                }
                let key = self.read_token(b"={}[\r\n");
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    break;
                }
                match self.bytes[self.pos] {
                    b'{' => {
                        let sec = self.parse_section();
                        insert_section(&mut map, key, sec);
                    }
                    b'=' => {
                        self.pos += 1;
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'[' {
                            let list = self.parse_list();
                            map.insert(key, ViciVal::List(list));
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b'{' {
                            let sec = self.parse_section();
                            map.insert(key, ViciVal::Section(sec));
                        } else {
                            let val = self.read_token(b" \t\r\n{}[]");
                            map.insert(key, ViciVal::Str(val));
                        }
                    }
                    b'}' => {
                        self.pos += 1;
                        break;
                    }
                    _ => {
                        self.pos += 1;
                    }
                }
            }
            map
        }
    }

    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let mut results = Vec::new();
    while p.pos < p.bytes.len() {
        p.skip_ws();
        if p.pos >= p.bytes.len() {
            break;
        }
        let _header = p.read_token(b"{\r\n");
        p.skip_ws();
        if p.pos < p.bytes.len() && p.bytes[p.pos] == b'{' {
            p.pos += 1;
            while p.pos < p.bytes.len() {
                p.skip_ws();
                if p.pos >= p.bytes.len() {
                    break;
                }
                if p.bytes[p.pos] == b'}' {
                    p.pos += 1;
                    break;
                }
                let conn_name = p.read_token(b"={}[\r\n");
                p.skip_ws();
                if p.pos < p.bytes.len() && p.bytes[p.pos] == b'{' {
                    let sa = p.parse_section();
                    if !conn_name.is_empty() {
                        results.push((conn_name, sa));
                    }
                } else if p.pos < p.bytes.len() && p.bytes[p.pos] == b'}' {
                    p.pos += 1;
                    break;
                } else {
                    p.pos += 1;
                }
            }
        } else {
            p.pos += 1;
        }
    }
    results
}

// --- Legacy `ipsec statusall` parser ---

fn fetch_online_ipsec_statusall(
    users_set: &HashSet<String>,
    lower_map: &HashMap<String, String>,
) -> HashMap<String, OnlineUser> {
    let out = match Command::new("ipsec").arg("statusall").output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return HashMap::new(),
    };

    static IKE_RE: OnceLock<Regex> = OnceLock::new();
    static CHILD_RE: OnceLock<Regex> = OnceLock::new();
    static EAP_RE: OnceLock<Regex> = OnceLock::new();
    static REM_RE: OnceLock<Regex> = OnceLock::new();
    static EST_RE: OnceLock<Regex> = OnceLock::new();
    static EST_REM_RE: OnceLock<Regex> = OnceLock::new();
    static IP_RE: OnceLock<Regex> = OnceLock::new();
    static BYTES_RE: OnceLock<Regex> = OnceLock::new();
    static SPI_RE: OnceLock<Regex> = OnceLock::new();
    static SPI_GEN_RE: OnceLock<Regex> = OnceLock::new();
    static VIP_RE: OnceLock<Regex> = OnceLock::new();
    static VIP_FB_RE: OnceLock<Regex> = OnceLock::new();
    static INSTALLED_RE: OnceLock<Regex> = OnceLock::new();

    let ike_re = IKE_RE.get_or_init(|| Regex::new(r"(?:^|\s)[\w.-]*\[(\d+)\]:\s*(.*)$").unwrap());
    let child_re = CHILD_RE.get_or_init(|| Regex::new(r"(?:^|\s)[\w.-]*\{(\d+)\}:\s*(.*)$").unwrap());
    let eap_re = EAP_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:Remote\s+)?EAP\s+identity(?:\s*'%any'\s*->)?\s*[:\s]\s*['\x22]?([^'\s\n\r,\]]+)").unwrap()
    });
    let rem_re = REM_RE.get_or_init(|| {
        Regex::new(r"(?i)Remote\s+identity\s*[:\s]\s*['\x22]?([^'\s\n\r,\]]+)").unwrap()
    });
    let est_re = EST_RE.get_or_init(|| Regex::new(r"(?i)ESTABLISHED\s+([^,]+)").unwrap());
    let est_rem_re = EST_REM_RE.get_or_init(|| Regex::new(r"\.\.\.[^\[\n\r]*\[([^\]]+)\]").unwrap());
    let ip_re = IP_RE.get_or_init(|| Regex::new(r"\.\.\.([0-9a-fA-F:.]+?)(?::\d+)?(?:\s*\[|\s*$)").unwrap());
    let bytes_re = BYTES_RE.get_or_init(|| Regex::new(r"(\d+)\s+bytes_i.*?(\d+)\s+bytes_o").unwrap());
    let spi_re = SPI_RE.get_or_init(|| Regex::new(r"\b([0-9a-fA-F]{4,16}_[io])\b").unwrap());
    let spi_gen_re = SPI_GEN_RE.get_or_init(|| Regex::new(r"SPIs:\s*([0-9a-fA-F_]+)\s+([0-9a-fA-F_]+)").unwrap());
    let vip_re = VIP_RE.get_or_init(|| Regex::new(r"===\s*(10\.\d+\.\d+\.\d+|(?:\d{1,3}\.){3}\d{1,3})").unwrap());
    let vip_fb_re = VIP_FB_RE.get_or_init(|| Regex::new(r"\b(10\.10\.10\.\d{1,3})\b").unwrap());
    let installed_re = INSTALLED_RE.get_or_init(|| Regex::new(r"(?i)\bINSTALLED\b|\bSPIs?:").unwrap());

    let mut sa_blocks: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut current_sa_id: Option<String> = None;

    for line in out.lines() {
        if let Some(cap) = ike_re.captures(line) {
            let sid = cap[1].to_string();
            sa_blocks.entry(sid.clone()).or_default().push(line);
            current_sa_id = Some(sid);
            continue;
        }
        if child_re.is_match(line) {
            if let Some(ref sid) = current_sa_id {
                sa_blocks.entry(sid.clone()).or_default().push(line);
            }
            continue;
        }
        if current_sa_id.is_some() && (line.starts_with(' ') || line.starts_with('\t')) {
            if let Some(ref sid) = current_sa_id {
                sa_blocks.entry(sid.clone()).or_default().push(line);
            }
        } else if !line.trim().is_empty() && !line.starts_with(' ') {
            current_sa_id = None;
        }
    }

    let mut online = HashMap::new();
    for (sa_id, block_lines) in sa_blocks {
        let block_text = block_lines.join("\n");
        if !block_text.to_ascii_uppercase().contains("ESTABLISHED") {
            continue;
        }
        let mut candidates = Vec::new();
        for cap in eap_re.captures_iter(&block_text) {
            candidates.push(cap[1].trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace()).to_string());
        }
        for cap in rem_re.captures_iter(&block_text) {
            candidates.push(cap[1].trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace()).to_string());
        }

        let mut client_ip = String::new();
        let mut established_str = String::new();
        for bline in &block_lines {
            if bline.contains("ESTABLISHED") {
                if let Some(cap) = est_re.captures(bline) {
                    established_str = format_established_time(cap[1].trim());
                }
                if let Some(cap) = est_rem_re.captures(bline) {
                    let raw_id = cap[1].trim();
                    if raw_id.contains(':') && !raw_id.starts_with("::") {
                        if let Some((left, _)) = raw_id.split_once(':') {
                            candidates.push(left.trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace()).to_string());
                        }
                    }
                    candidates.push(raw_id.trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace()).to_string());
                }
                if let Some(cap) = ip_re.captures(bline) {
                    let raw_ip = cap[1].trim();
                    if !raw_ip.starts_with('%') && raw_ip != "0.0.0.0" {
                        client_ip = raw_ip.to_string();
                    }
                }
            }
        }

        let matched_user = match match_db_user(&candidates, users_set, lower_map) {
            Some(u) => u,
            None => continue,
        };

        let mut child_blocks: Vec<Vec<&str>> = Vec::new();
        let mut curr: Vec<&str> = Vec::new();
        for bline in &block_lines {
            if child_re.is_match(bline) {
                if installed_re.is_match(bline) {
                    if !curr.is_empty() {
                        child_blocks.push(curr);
                    }
                    curr = vec![*bline];
                } else if !curr.is_empty() {
                    curr.push(*bline);
                }
            } else if !curr.is_empty() && (bline.starts_with(' ') || bline.starts_with('\t')) {
                curr.push(*bline);
            }
        }
        if !curr.is_empty() {
            child_blocks.push(curr);
        }

        let mut child_sas = BTreeMap::new();
        let mut bytes_in = 0i64;
        let mut bytes_out = 0i64;

        if !child_blocks.is_empty() {
            for (i, ch_lines) in child_blocks.iter().enumerate() {
                let idx = i + 1;
                let ch_text = ch_lines.join("\n");
                let mut c_in = 0i64;
                let mut c_out = 0i64;
                for cl in ch_lines {
                    if let Some(cap) = bytes_re.captures(cl) {
                        c_in += cap[1].parse::<i64>().unwrap_or(0);
                        c_out += cap[2].parse::<i64>().unwrap_or(0);
                    }
                }
                let spis: Vec<String> = spi_re.captures_iter(&ch_text).map(|c| c[1].to_string()).collect();
                let c_key = if spis.len() >= 2 {
                    format!("spi_{}--{}", spis[0], spis[1])
                } else if spis.len() == 1 {
                    format!("spi_{}", spis[0])
                } else if let Some(cap) = spi_gen_re.captures(&ch_text) {
                    format!("spi_{}--{}", &cap[1], &cap[2])
                } else {
                    format!("sa_{sa_id}_ch_{idx}")
                };
                child_sas.insert(
                    c_key.clone(),
                    ChildSaInfo {
                        child_key: c_key,
                        child_id: idx.to_string(),
                        bytes_in: c_in,
                        bytes_out: c_out,
                        bytes_total: c_in + c_out,
                    },
                );
                bytes_in += c_in;
                bytes_out += c_out;
            }
        } else {
            for bline in &block_lines {
                if let Some(cap) = bytes_re.captures(bline) {
                    bytes_in += cap[1].parse::<i64>().unwrap_or(0);
                    bytes_out += cap[2].parse::<i64>().unwrap_or(0);
                }
            }
            let c_key = format!("sa_{sa_id}_raw");
            child_sas.insert(
                c_key.clone(),
                ChildSaInfo {
                    child_key: c_key,
                    child_id: "0".to_string(),
                    bytes_in,
                    bytes_out,
                    bytes_total: bytes_in + bytes_out,
                },
            );
        }

        let mut vip = None;
        for bline in &block_lines {
            if let Some(cap) = vip_re.captures(bline) {
                vip = Some(cap[1].to_string());
                break;
            }
        }
        if vip.is_none() {
            for bline in &block_lines {
                if let Some(cap) = vip_fb_re.captures(bline) {
                    vip = Some(cap[1].to_string());
                    break;
                }
            }
        }

        merge_online_sa(
            &mut online,
            matched_user,
            SaInfo {
                sa_id,
                bytes_in,
                bytes_out,
                bytes_total: bytes_in + bytes_out,
                vip,
                client_ip,
                established: established_str,
                child_sas,
            },
        );
    }

    online
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn kv(k: &str, v: &str) -> Vec<u8> {
        let mut out = vec![VICI_KEY_VALUE, k.len() as u8];
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
        out.extend_from_slice(v.as_bytes());
        out
    }

    fn list(k: &str, items: &[&str]) -> Vec<u8> {
        let mut out = vec![VICI_LIST_START, k.len() as u8];
        out.extend_from_slice(k.as_bytes());
        for it in items {
            out.push(VICI_LIST_ITEM);
            out.extend_from_slice(&(it.len() as u16).to_be_bytes());
            out.extend_from_slice(it.as_bytes());
        }
        out.push(VICI_LIST_END);
        out
    }

    fn sec(k: &str, body: &[u8]) -> Vec<u8> {
        let mut out = vec![VICI_SECTION_START, k.len() as u8];
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(body);
        out.push(VICI_SECTION_END);
        out
    }

    #[test]
    fn test_vici_socket_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ikeui_vici_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let sock_path = dir.join("charon.vici");
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let sock_str = sock_path.to_string_lossy().to_string();

        let h = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let (pt, name, _) = vici_recv_packet(&mut conn).unwrap();
            assert_eq!((pt, name.as_str()), (VICI_EVENT_REGISTER, "list-sa"));
            vici_send_packet(&mut conn, VICI_EVENT_CONFIRM, "", &[]).unwrap();

            let (pt, name, _) = vici_recv_packet(&mut conn).unwrap();
            assert_eq!((pt, name.as_str()), (VICI_CMD_REQUEST, "list-sas"));

            let mut child = kv("uniqueid", "11");
            child.extend(kv("spi-in", "aaa111"));
            child.extend(kv("spi-out", "bbb222"));
            child.extend(kv("bytes-in", "1234"));
            child.extend(kv("bytes-out", "5678"));
            let mut sa = kv("state", "ESTABLISHED");
            sa.extend(kv("uniqueid", "42"));
            sa.extend(kv("remote-eap-id", "alice"));
            sa.extend(kv("remote-host", "1.2.3.4"));
            sa.extend(kv("established", "90"));
            sa.extend(list("remote-vips", &["10.10.10.5"]));
            sa.extend(sec("child-sas", &sec("ikev2-child", &child)));
            let body = sec("ikev2-vpn", &sa);
            vici_send_packet(&mut conn, VICI_EVENT, "list-sa", &body).unwrap();
            vici_send_packet(&mut conn, VICI_CMD_RESPONSE, "", &[]).unwrap();
        });

        let entries = vici_list_sas(&[sock_str.as_str()], Duration::from_secs(2)).unwrap();
        h.join().unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "ikev2-vpn");
        assert_eq!(entries[0].1.get("uniqueid").and_then(|v| v.as_str()), Some("42"));
        assert_eq!(
            entries[0].1.get("remote-eap-id").and_then(|v| v.as_str()),
            Some("alice")
        );
    }

    #[test]
    fn test_secret_rendering_special_chars() {
        let users = vec![
            ("Seytan".to_string(), "Abc###123".to_string()),
            ("tricky".to_string(), "p\"w\\d; #x\r\n".to_string()),
            ("plain".to_string(), "SimplePass1".to_string()),
        ];

        let swanctl = render_swanctl_secrets(&users);
        assert!(swanctl.contains(&format!("secret = 0x{}", hex::encode("Abc###123"))));
        assert!(swanctl.contains(&format!("secret = 0x{}", hex::encode("p\"w\\d; #x"))));
        assert!(swanctl.contains(&format!("secret = 0x{}", hex::encode("SimplePass1"))));
        assert!(!swanctl.contains("###"));

        let legacy = render_ipsec_secrets(&users);
        assert!(legacy.contains(&format!("\"Seytan\" : EAP 0x{}", hex::encode("Abc###123"))));
        assert!(legacy.contains(&format!("\"tricky\" : EAP 0x{}", hex::encode("p\"w\\d; #x"))));
        assert!(legacy.contains("\"plain\" : EAP \"SimplePass1\""));
    }
}
