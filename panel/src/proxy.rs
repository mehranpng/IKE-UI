use crate::config::{is_executable, Config, PROXY_ROUTE_TABLE, PROXY_RULE_PREF, PROXY_TUN_IFACE, SING_BOX_VERSION};
use crate::db::{ProxyFull, UserRow};
use crate::vici::OnlineUser;
use flate2::read::GzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tar::Archive;
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParsedProxy {
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProxyEngineStatus {
    pub installed: bool,
    pub bin_path: String,
    pub version: String,
    pub running: bool,
    pub routed_vips: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RoutingState {
    proxies_sig: Vec<(i64, String, String, i64, String, String)>,
    vips_sig: Vec<(String, i64)>,
}

struct EngineInner {
    proc: Option<Child>,
    last_state: Option<RoutingState>,
    missing_warned: bool,
    stderr_buf: Arc<Mutex<VecDeque<String>>>,
}

pub struct ProxyManager {
    cfg: Config,
    inner: Mutex<EngineInner>,
}

impl ProxyManager {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            inner: Mutex::new(EngineInner {
                proc: None,
                last_state: None,
                missing_warned: false,
                stderr_buf: Arc::new(Mutex::new(VecDeque::with_capacity(40))),
            }),
        }
    }

    pub fn get_status(&self) -> ProxyEngineStatus {
        let installed = is_executable(&self.cfg.sing_box_bin);
        let running = Command::new("ip")
            .args(["link", "show", PROXY_TUN_IFACE])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let routed_vips = list_proxy_ip_rules().len();
        ProxyEngineStatus {
            installed,
            bin_path: self.cfg.sing_box_bin.to_string_lossy().into_owned(),
            version: SING_BOX_VERSION.to_string(),
            running,
            routed_vips,
        }
    }

    pub async fn install_sing_box_binary(&self) -> Result<String, String> {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => return Err(format!("Unsupported CPU architecture: {other}")),
        };
        let url = format!(
            "https://github.com/SagerNet/sing-box/releases/download/v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-linux-{arch}.tar.gz"
        );
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent(format!("IKE-UI/{}", crate::config::APP_VERSION))
            .build()
            .map_err(|e| format!("Failed to initialize HTTP client: {e}"))?;

        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("Failed to download sing-box: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Failed to download sing-box: HTTP {}", resp.status()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed to read sing-box archive: {e}"))?;

        let dest = self.cfg.sing_box_bin.clone();
        tokio::task::spawn_blocking(move || extract_sing_box_tar_gz(&bytes, &dest))
            .await
            .map_err(|e| format!("Extraction task failed: {e}"))??;

        Ok(format!("sing-box v{SING_BOX_VERSION} installed."))
    }

    pub fn reconcile_proxy_routing(
        &self,
        online: &HashMap<String, OnlineUser>,
        users: &[UserRow],
        proxies_by_id: &HashMap<i64, ProxyFull>,
    ) {
        let mut vip_proxy_map: BTreeMap<String, i64> = BTreeMap::new();
        let mut relevant_proxies: BTreeMap<i64, &ProxyFull> = BTreeMap::new();

        for u in users {
            if u.is_active != 1 {
                continue;
            }
            let pid = match u.proxy_id {
                Some(p) if p > 0 => p,
                _ => continue,
            };
            let proxy = match proxies_by_id.get(&pid) {
                Some(p) if p.is_active == 1 => p,
                _ => continue,
            };
            let u_online = match online.get(&u.username) {
                Some(o) => o,
                None => continue,
            };
            for raw_vip in &u_online.vips {
                let s = raw_vip.trim();
                if let Ok(ip) = s.parse::<Ipv4Addr>() {
                    if is_vpn_vip(&ip) {
                        let vip_str = ip.to_string();
                        vip_proxy_map.insert(vip_str, pid);
                        relevant_proxies.insert(pid, proxy);
                    }
                }
            }
        }

        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let proc_alive = st
            .proc
            .as_mut()
            .map(|p| matches!(p.try_wait(), Ok(None)))
            .unwrap_or(false);

        if vip_proxy_map.is_empty() {
            if st.last_state.is_some() || proc_alive {
                clear_all_proxy_ip_rules();
                stop_proc_inner(&mut st);
                st.last_state = None;
            }
            return;
        }

        if !is_executable(&self.cfg.sing_box_bin) {
            if !st.missing_warned {
                eprintln!(
                    "[!] Proxy routing skipped: sing-box binary not found at {}",
                    self.cfg.sing_box_bin.display()
                );
                st.missing_warned = true;
            }
            return;
        }
        st.missing_warned = false;

        let proxies_sig: Vec<_> = relevant_proxies
            .iter()
            .map(|(pid, p)| {
                (
                    *pid,
                    p.protocol.clone(),
                    p.host.clone(),
                    p.port,
                    p.username.clone(),
                    p.password.clone(),
                )
            })
            .collect();
        let vips_sig: Vec<_> = vip_proxy_map
            .iter()
            .map(|(v, pid)| (v.clone(), *pid))
            .collect();
        let new_state = RoutingState {
            proxies_sig: proxies_sig.clone(),
            vips_sig: vips_sig.clone(),
        };

        if st.last_state.as_ref() == Some(&new_state) && proc_alive {
            return;
        }

        let (prev_proxies, prev_vips) = match st.last_state.as_ref() {
            Some(prev) => (Some(&prev.proxies_sig), &prev.vips_sig[..]),
            None => (None, &[][..]),
        };
        let prev_vips_set: HashSet<&(String, i64)> = prev_vips.iter().collect();
        let only_vips_removed = proc_alive
            && prev_proxies == Some(&proxies_sig)
            && vips_sig.iter().all(|item| prev_vips_set.contains(item));

        if !only_vips_removed && (prev_proxies != Some(&proxies_sig) || !proc_alive || prev_vips != vips_sig.as_slice()) {
            let cfg_val = build_sing_box_config(&relevant_proxies, &vip_proxy_map);
            if let Some(parent) = self.cfg.proxy_engine_config_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = self.cfg.proxy_engine_config_path.with_extension("json.tmp");
            if let Ok(json_bytes) = serde_json::to_vec_pretty(&cfg_val) {
                if fs::write(&tmp, json_bytes).is_ok() {
                    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
                    let _ = fs::rename(&tmp, &self.cfg.proxy_engine_config_path);
                }
            }

            stop_proc_inner(&mut st);
            st.stderr_buf.lock().unwrap_or_else(|e| e.into_inner()).clear();

            let mut child = match Command::new(&self.cfg.sing_box_bin)
                .args(["run", "-c"])
                .arg(&self.cfg.proxy_engine_config_path)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[!] Failed to spawn sing-box: {e}");
                    st.last_state = None;
                    return;
                }
            };

            if let Some(stderr) = child.stderr.take() {
                let buf = Arc::clone(&st.stderr_buf);
                std::thread::spawn(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines().map_while(Result::ok) {
                        let t = line.trim();
                        if !t.is_empty() {
                            let mut g = buf.lock().unwrap_or_else(|e| e.into_inner());
                            if g.len() >= 40 {
                                g.pop_front();
                            }
                            g.push_back(t.chars().take(256).collect());
                        }
                    }
                });
            }
            st.proc = Some(child);

            let mut tun_ready = false;
            for _ in 0..30 {
                let alive = st
                    .proc
                    .as_mut()
                    .map(|p| matches!(p.try_wait(), Ok(None)))
                    .unwrap_or(false);
                if !alive {
                    break;
                }
                let ok = Command::new("ip")
                    .args(["link", "show", PROXY_TUN_IFACE])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    let still_alive = st
                        .proc
                        .as_mut()
                        .map(|p| matches!(p.try_wait(), Ok(None)))
                        .unwrap_or(false);
                    if still_alive {
                        tun_ready = true;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }

            if !tun_ready {
                let err_txt = st
                    .stderr_buf
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | ");
                let snippet: String = err_txt.chars().take(300).collect();
                eprintln!("[!] sing-box failed to bring up {PROXY_TUN_IFACE}: {snippet}");
                clear_all_proxy_ip_rules();
                stop_proc_inner(&mut st);
                st.last_state = None;
                return;
            }

            let _ = Command::new("ip")
                .args([
                    "route",
                    "replace",
                    "default",
                    "dev",
                    PROXY_TUN_IFACE,
                    "table",
                    PROXY_ROUTE_TABLE,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        let desired_vips: HashSet<String> = vip_proxy_map.keys().cloned().collect();
        let existing_vips = list_proxy_ip_rules();
        for stale in existing_vips.difference(&desired_vips) {
            let _ = Command::new("ip")
                .args([
                    "-4",
                    "rule",
                    "del",
                    "from",
                    &format!("{stale}/32"),
                    "table",
                    PROXY_ROUTE_TABLE,
                    "pref",
                    PROXY_RULE_PREF,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        for missing in desired_vips.difference(&existing_vips) {
            let _ = Command::new("ip")
                .args([
                    "-4",
                    "rule",
                    "add",
                    "from",
                    &format!("{missing}/32"),
                    "table",
                    PROXY_ROUTE_TABLE,
                    "pref",
                    PROXY_RULE_PREF,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        st.last_state = Some(new_state);
    }

    pub fn cleanup_proxy_routing(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        clear_all_proxy_ip_rules();
        stop_proc_inner(&mut st);
        st.last_state = None;
    }
}

fn stop_proc_inner(st: &mut EngineInner) {
    if let Some(mut child) = st.proc.take() {
        if matches!(child.try_wait(), Ok(None)) {
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            for _ in 0..30 {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    stop_orphan_sing_box_procs();
}

fn stop_orphan_sing_box_procs() {
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_str.parse::<i32>() else {
            continue;
        };
        let cmdline_path = entry.path().join("cmdline");
        let Ok(bytes) = fs::read(cmdline_path) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&bytes);
        if cmdline.contains("sing-box") && cmdline.contains("proxy-engine.json") {
            pids.push(pid);
        }
    }
    for &pid in &pids {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    if !pids.is_empty() {
        std::thread::sleep(Duration::from_millis(300));
        for &pid in &pids {
            if Path::new(&format!("/proc/{pid}")).exists() {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }
}

pub fn is_vpn_vip(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 && o[1] == 10 && o[2] == 10 && o[3] > 0 && o[3] < 255
}

fn list_proxy_ip_rules() -> HashSet<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"from\s+(\d+\.\d+\.\d+\.\d+)\b").unwrap());
    let mut vips = HashSet::new();
    if let Ok(out) = Command::new("ip").args(["-4", "rule", "show"]).output() {
        if out.status.success() {
            let needle = format!("lookup {PROXY_ROUTE_TABLE}");
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.contains(&needle) {
                    if let Some(cap) = re.captures(line) {
                        vips.insert(cap[1].to_string());
                    }
                }
            }
        }
    }
    vips
}

fn clear_all_proxy_ip_rules() {
    for vip in list_proxy_ip_rules() {
        let _ = Command::new("ip")
            .args([
                "-4",
                "rule",
                "del",
                "from",
                &format!("{vip}/32"),
                "table",
                PROXY_ROUTE_TABLE,
                "pref",
                PROXY_RULE_PREF,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn extract_sing_box_tar_gz(bytes: &[u8], dest: &std::path::Path) -> Result<(), String> {
    let gz = GzDecoder::new(bytes);
    let mut archive = Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read archive entries: {e}"))?;

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create bin dir: {e}"))?;
    }

    for entry in entries {
        let mut entry = entry.map_err(|e| format!("Invalid archive entry: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("Invalid entry path: {e}"))?;
        if entry.header().entry_type().is_file()
            && path.file_name().and_then(|n| n.to_str()) == Some("sing-box")
        {
            let tmp = dest.with_extension("tmp");
            let mut out = fs::File::create(&tmp)
                .map_err(|e| format!("Failed to create temp binary: {e}"))?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|e| format!("Failed to extract binary: {e}"))?;
            out.sync_all()
                .map_err(|e| format!("Failed to sync binary: {e}"))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed to chmod binary: {e}"))?;
            fs::rename(&tmp, dest)
                .map_err(|e| format!("Failed to move binary into place: {e}"))?;
            return Ok(());
        }
    }
    Err("sing-box binary not found inside archive.".to_string())
}

pub fn build_sing_box_config(
    active_proxies: &BTreeMap<i64, &ProxyFull>,
    vip_proxy_map: &BTreeMap<String, i64>,
) -> Value {
    let mut vips_by_proxy: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for (vip, &pid) in vip_proxy_map {
        vips_by_proxy.entry(pid).or_default().push(vip.clone());
    }

    let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut dns_servers = vec![json!({
        "tag": "dns_direct",
        "address": "1.1.1.1",
        "detour": "direct"
    })];
    let mut dns_rules = vec![json!({ "outbound": "any", "server": "dns_direct" })];
    let mut rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "port": [53], "action": "hijack-dns" }),
        json!({ "protocol": "quic", "action": "reject" }),
    ];

    for (pid, mut vips) in vips_by_proxy {
        let Some(p) = active_proxies.get(&pid) else {
            continue;
        };
        vips.sort();
        let proto = p.protocol.to_ascii_lowercase();
        let mut ob = if proto == "socks5" {
            json!({
                "type": "socks",
                "tag": format!("proxy_{pid}"),
                "server": p.host,
                "server_port": p.port,
                "version": "5"
            })
        } else {
            json!({
                "type": "http",
                "tag": format!("proxy_{pid}"),
                "server": p.host,
                "server_port": p.port
            })
        };
        if !p.username.is_empty() {
            ob["username"] = json!(p.username);
        }
        if !p.password.is_empty() {
            ob["password"] = json!(p.password);
        }
        outbounds.push(ob);

        let vip_cidrs: Vec<String> = vips.iter().map(|v| format!("{v}/32")).collect();
        dns_servers.push(json!({
            "tag": format!("dns_proxy_{pid}"),
            "address": "https://cloudflare-dns.com/dns-query",
            "address_resolver": "dns_direct",
            "detour": format!("proxy_{pid}")
        }));
        dns_rules.push(json!({
            "source_ip_cidr": vip_cidrs,
            "server": format!("dns_proxy_{pid}")
        }));
        rules.push(json!({
            "source_ip_cidr": vip_cidrs,
            "outbound": format!("proxy_{pid}")
        }));
    }

    json!({
        "log": { "level": "warn", "timestamp": true },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "dns_direct",
            "strategy": "ipv4_only"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "ike-tun-in",
                "interface_name": PROXY_TUN_IFACE,
                "address": ["10.99.0.1/30"],
                "mtu": 1360,
                "auto_route": false,
                "stack": "gvisor"
            }
        ],
        "outbounds": outbounds,
        "route": {
            "final": "direct",
            "rules": rules
        }
    })
}

pub fn parse_proxy_input(raw_str: &str, default_protocol: &str) -> Result<ParsedProxy, String> {
    let raw = raw_str.trim();
    if raw.is_empty() {
        return Err("Proxy string cannot be empty.".into());
    }
    if raw.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("Proxy string contains invalid control characters.".into());
    }

    let mut protocol = match default_protocol.trim().to_ascii_lowercase().as_str() {
        "http" => "http".to_string(),
        _ => "socks5".to_string(),
    };
    let host: String;
    let port: u16;
    let mut username = String::new();
    let mut password = String::new();

    if raw.contains("://") {
        let parsed = Url::parse(raw).map_err(|_| "Invalid proxy URL format.".to_string())?;
        protocol = match parsed.scheme().to_ascii_lowercase().as_str() {
            "socks" | "socks5" | "socks5h" => "socks5".to_string(),
            "http" | "https" => "http".to_string(),
            other => {
                return Err(format!(
                    "Unsupported proxy protocol '{other}'. Use socks5 or http."
                ))
            }
        };
        host = parsed
            .host_str()
            .unwrap_or("")
            .trim_matches(|c| c == '[' || c == ']')
            .trim()
            .to_string();
        port = parsed
            .port()
            .ok_or_else(|| "Invalid port number in proxy URL.".to_string())?;
        username = urlencoding::decode(parsed.username())
            .map(|s| s.into_owned())
            .unwrap_or_default();
        password = urlencoding::decode(parsed.password().unwrap_or(""))
            .map(|s| s.into_owned())
            .unwrap_or_default();
    } else if let Some((auth_part, addr_part)) = raw.rsplit_once('@') {
        let (h, p_str) = addr_part
            .rsplit_once(':')
            .ok_or_else(|| "Missing port in host:port.".to_string())?;
        host = h.trim().trim_matches(|c| c == '[' || c == ']').to_string();
        port = p_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "Invalid port number.".to_string())?;
        let (u_raw, p_raw) = match auth_part.split_once(':') {
            Some(pair) => pair,
            None => (auth_part, ""),
        };
        username = urlencoding::decode(u_raw)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| u_raw.to_string());
        password = urlencoding::decode(p_raw)
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| p_raw.to_string());
    } else {
        let parts: Vec<&str> = raw.split(':').collect();
        match parts.len() {
            2 => {
                host = parts[0].trim().to_string();
                port = parts[1]
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "Invalid port number.".to_string())?;
            }
            4 => {
                host = parts[0].trim().to_string();
                port = parts[1]
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "Invalid port number.".to_string())?;
                username = parts[2].to_string();
                password = parts[3].to_string();
            }
            _ => {
                return Err("Invalid proxy format. Use socks5://user:pass@host:port, user:pass@host:port, host:port:user:pass, or host:port.".into());
            }
        }
    }

    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    let host_re = HOST_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9._:-]+$").unwrap());
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(char::is_whitespace)
        || !host_re.is_match(&host)
    {
        return Err("Invalid proxy host.".into());
    }
    if port == 0 {
        return Err("Proxy port must be between 1 and 65535.".into());
    }

    username = username
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .take(512)
        .collect();
    password = password
        .chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .take(512)
        .collect();

    Ok(ParsedProxy {
        protocol,
        host,
        port,
        username,
        password,
    })
}

fn curl_escape(val: &str) -> String {
    val.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

pub fn test_proxy_connection(
    protocol: &str,
    host: &str,
    port: i64,
    username: &str,
    password: &str,
    timeout_secs: u64,
) -> Value {
    let proto = protocol.trim().to_ascii_lowercase();
    if proto != "socks5" && proto != "http" {
        return json!({ "success": false, "error": format!("Unsupported protocol: {proto}") });
    }
    let host_clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if host_clean.is_empty() || !(1..=65535).contains(&port) {
        return json!({ "success": false, "error": "Invalid host or port." });
    }

    let scheme = if proto == "socks5" { "socks5h" } else { "http" };
    let mut cfg_lines = vec![format!(
        "proxy = \"{scheme}://{}:{port}\"",
        curl_escape(host_clean)
    )];
    if !username.is_empty() || !password.is_empty() {
        cfg_lines.push(format!(
            "proxy-user = \"{}:{}\"",
            curl_escape(username),
            curl_escape(password)
        ));
    }
    let cfg_payload = cfg_lines.join("\n") + "\n";

    let mut child = match Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            &timeout_secs.to_string(),
            "-K",
            "-",
            "-w",
            "\nHTTP_CODE:%{http_code}\nTIME_TOTAL:%{time_total}\n",
            "https://ipinfo.io/json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return json!({ "success": false, "error": format!("Test failed: {e}") }),
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_payload.as_bytes());
    }

    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return json!({ "success": false, "error": format!("Test failed: {e}") }),
    };

    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr).trim().to_string();

    static CODE_RE: OnceLock<Regex> = OnceLock::new();
    static TIME_RE: OnceLock<Regex> = OnceLock::new();
    static TAIL_RE: OnceLock<Regex> = OnceLock::new();
    let code_re = CODE_RE.get_or_init(|| Regex::new(r"HTTP_CODE:(\d+)").unwrap());
    let time_re = TIME_RE.get_or_init(|| Regex::new(r"TIME_TOTAL:([0-9.]+)").unwrap());
    let tail_re =
        TAIL_RE.get_or_init(|| Regex::new(r"\nHTTP_CODE:\d+\nTIME_TOTAL:[0-9.]+\s*$").unwrap());

    let http_code: i64 = code_re
        .captures(&out)
        .and_then(|c| c[1].parse().ok())
        .unwrap_or(0);
    let time_total: f64 = time_re
        .captures(&out)
        .and_then(|c| c[1].parse().ok())
        .unwrap_or(0.0);
    let latency_ms = if time_total > 0.0 {
        ((time_total * 1000.0).round() as i64).max(1)
    } else {
        0
    };
    let body = tail_re.replace(&out, "").trim().to_string();

    if output.status.success() && http_code == 200 {
        let info: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
        let exit_ip = info
            .get("ip")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if exit_ip.is_empty() {
            return json!({ "success": false, "error": "Proxy returned HTTP 200 but no IP info." });
        }
        return json!({
            "success": true,
            "ip": exit_ip,
            "city": info.get("city").and_then(|v| v.as_str()).unwrap_or(""),
            "region": info.get("region").and_then(|v| v.as_str()).unwrap_or(""),
            "country": info.get("country").and_then(|v| v.as_str()).unwrap_or(""),
            "org": info.get("org").and_then(|v| v.as_str()).unwrap_or(""),
            "latency_ms": latency_ms
        });
    }

    let err_msg = if !err.is_empty() {
        err.lines().last().unwrap_or(&err).to_string()
    } else {
        format!("HTTP {http_code}")
    };
    let clipped: String = err_msg.chars().take(220).collect();
    json!({ "success": false, "error": clipped })
}

pub fn _read_unused_guard(r: &mut impl Read) -> std::io::Result<usize> {
    let mut b = [0u8; 1];
    r.read(&mut b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proxy_formats() {
        let p = parse_proxy_input("socks5://alice:p%40ss@1.2.3.4:1080", "socks5").unwrap();
        assert_eq!(p.protocol, "socks5");
        assert_eq!(p.host, "1.2.3.4");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username, "alice");
        assert_eq!(p.password, "p@ss");

        let p2 = parse_proxy_input("5.6.7.8:8080:u:pw", "http").unwrap();
        assert_eq!(p2.protocol, "http");
        assert_eq!(p2.username, "u");
        assert_eq!(p2.password, "pw");

        let p3 = parse_proxy_input("user:pass@example.com:3128", "http").unwrap();
        assert_eq!(p3.host, "example.com");
        assert_eq!(p3.port, 3128);

        assert!(parse_proxy_input("bad://1.2.3.4:1080", "socks5").is_err());
        assert!(parse_proxy_input("1.2.3.4:0", "socks5").is_err());
    }
}
