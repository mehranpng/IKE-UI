use rand::RngCore;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const APP_VERSION: &str = "2.0.0";
pub const BUILD_COMMIT: &str = match option_env!("IKE_UI_BUILD_COMMIT") {
    Some(s) => s,
    None => "",
};
pub const GITHUB_REPO: &str = "mehranpng/IKE-UI";
pub const UPDATE_CACHE_TTL: i64 = 6 * 3600;
pub const SING_BOX_VERSION: &str = "1.11.4";
pub const PROXY_TUN_IFACE: &str = "ike-proxy0";
pub const PROXY_ROUTE_TABLE: &str = "100";
pub const PROXY_RULE_PREF: &str = "1000";
pub const SUB_SESSION_LIFETIME: i64 = 3 * 24 * 3600;
pub const MAX_UPLOAD_SIZE: usize = 50 * 1024 * 1024;

pub const RESERVED_SYSTEM_PATHS: &[&str] = &[
    "login",
    "logout",
    "settings",
    "user",
    "users",
    "admin",
    "api",
    "api-docs",
    "proxies",
    "proxy",
    "backup",
    "restore",
    "static",
    "subscription",
    "health",
];

pub fn is_reserved_system_path(p: &str) -> bool {
    let low = p.to_ascii_lowercase();
    RESERVED_SYSTEM_PATHS.contains(&low.as_str())
}

pub fn is_reserved_panel_path(p: &str) -> bool {
    let low = p.to_ascii_lowercase();
    low == "sub" || RESERVED_SYSTEM_PATHS.contains(&low.as_str())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub install_dir: PathBuf,
    pub db_path: PathBuf,
    pub config_dir: PathBuf,
    pub secrets_path: PathBuf,
    pub swanctl_secrets_path: PathBuf,
    pub swanctl_conf_path: PathBuf,
    pub server_domain: String,
    pub bind_addr: String,
    pub sing_box_bin: PathBuf,
    pub proxy_engine_config_path: PathBuf,
    pub update_lock_file: PathBuf,
    pub update_status_file: PathBuf,
    pub update_script_file: PathBuf,
    pub update_log_file: PathBuf,
    pub secret_key: Vec<u8>,
}

impl Config {
    pub fn from_env() -> Self {
        let install_dir = std::env::var("INSTALL_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(parent) = exe.parent() {
                        if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
                            if let Some(root) = parent.parent() {
                                if root.join("install.sh").exists() {
                                    return root.to_path_buf();
                                }
                            }
                        }
                    }
                }
                PathBuf::from("/opt/ike-ui")
            });

        let db_path = PathBuf::from(
            std::env::var("DB_PATH").unwrap_or_else(|_| "/etc/strongswan-panel/panel.db".into()),
        );
        let config_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/etc/strongswan-panel"));

        let secrets_path = PathBuf::from(
            std::env::var("SECRETS_PATH").unwrap_or_else(|_| "/etc/ipsec.secrets".into()),
        );
        let swanctl_secrets_path = PathBuf::from(
            std::env::var("SWANCTL_SECRETS_PATH")
                .unwrap_or_else(|_| "/etc/swanctl/conf.d/secrets.conf".into()),
        );
        let swanctl_conf_path = PathBuf::from(
            std::env::var("SWANCTL_CONF_PATH")
                .unwrap_or_else(|_| "/etc/swanctl/conf.d/ikev2-vpn.conf".into()),
        );
        let secret_key_path = PathBuf::from(
            std::env::var("SECRET_KEY_PATH")
                .unwrap_or_else(|_| "/etc/strongswan-panel/secret.key".into()),
        );
        let server_domain =
            std::env::var("SERVER_DOMAIN").unwrap_or_else(|_| "vpn.example.com".into());

        let bind_port: u16 = std::env::var("PANEL_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8000);
        let bind_addr = std::env::var("BIND_ADDR")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("127.0.0.1:{bind_port}"));

        let sing_box_bin = std::env::var("IKE_SING_BOX_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| install_dir.join("bin").join("sing-box"));

        let proxy_engine_config_path = config_dir.join("proxy-engine.json");
        let update_lock_file = config_dir.join("ike_ui_update.lock");
        let update_status_file = config_dir.join("ike_ui_update_status.json");
        let update_script_file = config_dir.join("ike_ui_updater.sh");
        let update_log_file = install_dir.join("update.log");

        let fallback_key_path = install_dir.join("panel").join("secret.key");
        let secret_key = get_persistent_secret_key(&[secret_key_path.clone(), fallback_key_path]);

        Self {
            install_dir,
            db_path,
            config_dir,
            secrets_path,
            swanctl_secrets_path,
            swanctl_conf_path,
            server_domain,
            bind_addr,
            sing_box_bin,
            proxy_engine_config_path,
            update_lock_file,
            update_status_file,
            update_script_file,
            update_log_file,
            secret_key,
        }
    }

    pub fn get_vpn_backend(&self) -> &'static str {
        let has_swanctl = which("swanctl").is_some();
        if has_swanctl && self.swanctl_conf_path.exists() {
            return "swanctl";
        }
        if which("ipsec").is_some() && Path::new("/etc/ipsec.conf").exists() {
            return "ipsec";
        }
        if has_swanctl {
            return "swanctl";
        }
        "ipsec"
    }
}

pub fn which(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') {
        let p = PathBuf::from(bin);
        if is_executable(&p) {
            return Some(p);
        }
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

pub fn get_persistent_secret_key(candidates: &[PathBuf]) -> Vec<u8> {
    for path in candidates {
        if path.exists() {
            if let Ok(bytes) = fs::read(path) {
                let trimmed = trim_ascii_ws(&bytes);
                if !trimmed.is_empty() {
                    return trimmed.to_vec();
                }
            }
        }
    }

    let mut new_key = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut new_key);

    for path in candidates {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if fs::write(path, &new_key).is_ok() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            return new_key;
        }
    }

    new_key
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

pub fn local_commit_short(install_dir: &Path) -> String {
    let full = get_local_commit(install_dir);
    full.chars().take(7).collect()
}

pub fn get_local_commit(install_dir: &Path) -> String {
    if !BUILD_COMMIT.is_empty() {
        return BUILD_COMMIT.to_string();
    }
    let dir_str = install_dir.to_string_lossy();
    let out = std::process::Command::new("git")
        .args([
            "-c",
            &format!("safe.directory={dir_str}"),
            "rev-parse",
            "HEAD",
        ])
        .current_dir(install_dir)
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            return String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
    }
    String::new()
}
