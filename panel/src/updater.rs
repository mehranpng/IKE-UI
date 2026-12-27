use crate::config::{get_local_commit, APP_VERSION, GITHUB_REPO, UPDATE_CACHE_TTL};
use crate::db::Db;
use crate::metrics::{is_newer_version, now_i64, parse_semver};
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Clone, Debug, Serialize)]
pub struct UpdateCheckResult {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub current_version: String,
    pub latest_version: String,
    pub current_commit: String,
    pub latest_commit: String,
    pub update_available: bool,
    pub is_newer_commit: bool,
    pub release_name: String,
    pub release_notes: String,
    pub html_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    pub last_checked: i64,
}

pub async fn check_for_updates(db: &Db, force: bool) -> UpdateCheckResult {
    let install_dir = &db.config().install_dir;
    let current_commit = get_local_commit(install_dir);
    let current_short: String = current_commit.chars().take(7).collect();
    let now = now_i64();

    let last_check: i64 = db
        .get_system_config("last_update_check", "0")
        .parse()
        .unwrap_or(0);
    let mut cached_avail = db.get_system_config("update_available", "0") == "1";
    let cached_ver = db.get_system_config("latest_available_version", APP_VERSION);
    let cached_notes = db.get_system_config("update_release_notes", "");
    let cached_url = db.get_system_config("update_release_url", "");
    let cached_name = db.get_system_config("update_release_name", "");
    let cached_commit = db.get_system_config("latest_available_commit", "");
    let mut cached_is_newer_commit = db.get_system_config("is_newer_commit", "0") == "1";

    if cached_avail {
        if cached_is_newer_commit {
            if !current_commit.is_empty()
                && !cached_commit.is_empty()
                && current_commit == cached_commit
                && parse_semver(APP_VERSION) >= parse_semver(&cached_ver)
            {
                cached_avail = false;
                cached_is_newer_commit = false;
                db.set_system_config("update_available", "0");
                db.set_system_config("is_newer_commit", "0");
            }
        } else if parse_semver(APP_VERSION) >= parse_semver(&cached_ver) {
            cached_avail = false;
            db.set_system_config("update_available", "0");
        }
    }

    if !force && last_check > 0 && (now - last_check) < UPDATE_CACHE_TTL {
        return UpdateCheckResult {
            success: true,
            cached: Some(true),
            error: None,
            current_version: APP_VERSION.to_string(),
            latest_version: cached_ver,
            current_commit: current_short,
            latest_commit: cached_commit.chars().take(7).collect(),
            update_available: cached_avail,
            is_newer_commit: cached_is_newer_commit,
            release_name: cached_name,
            release_notes: cached_notes,
            html_url: cached_url,
            published_at: None,
            last_checked: last_check,
        };
    }

    let mut latest_tag: Option<String> = None;
    let mut latest_commit = String::new();
    let mut release_name = String::new();
    let mut release_notes = String::new();
    let mut release_url = String::new();
    let mut published_at = String::new();

    if let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent(format!("IKE-UI-Panel/{APP_VERSION}"))
        .build()
    {
        let url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
        if let Ok(resp) = client
            .get(&url)
            .header("Accept", "application/vnd.github.v3+json")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(data) = resp.json::<Value>().await {
                    let tag_raw = data
                        .get("tag_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if !tag_raw.is_empty() {
                        latest_tag = Some(tag_raw.trim_start_matches('v').to_string());
                        release_name = data
                            .get("name")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| format!("Release {tag_raw}"));
                        release_notes = data
                            .get("body")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        release_url = data
                            .get("html_url")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| {
                                format!("https://github.com/{GITHUB_REPO}/releases/tag/{tag_raw}")
                            });
                        published_at = data
                            .get("published_at")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();

                        let commit_url =
                            format!("https://api.github.com/repos/{GITHUB_REPO}/commits/{tag_raw}");
                        if let Ok(c_resp) = client
                            .get(&commit_url)
                            .header("Accept", "application/vnd.github.v3+json")
                            .timeout(Duration::from_secs(5))
                            .send()
                            .await
                        {
                            if c_resp.status().is_success() {
                                if let Ok(c_data) = c_resp.json::<Value>().await {
                                    latest_commit = c_data
                                        .get("sha")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback: git ls-remote --tags
    if latest_tag.is_none() || latest_commit.is_empty() {
        let repo_url = format!("https://github.com/{GITHUB_REPO}.git");
        if let Ok(out) = tokio::task::spawn_blocking(move || {
            Command::new("git")
                .args(["ls-remote", "--tags", &repo_url])
                .output()
        })
        .await
        {
            if let Ok(o) = out {
                if o.status.success() {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let re = regex::Regex::new(
                        r"([0-9a-f]{40})\s+refs/tags/(v?[0-9]+\.[0-9]+(?:\.[0-9]+)?)(\^\{\})?",
                    )
                    .unwrap();
                    let mut tag_commits: std::collections::HashMap<String, String> =
                        std::collections::HashMap::new();
                    for line in stdout.lines() {
                        if let Some(cap) = re.captures(line) {
                            let sha = cap[1].to_string();
                            let t_name = cap[2].trim_start_matches('v').to_string();
                            let peeled = cap.get(3).is_some();
                            if peeled || !tag_commits.contains_key(&t_name) {
                                tag_commits.insert(t_name, sha);
                            }
                        }
                    }
                    let mut sorted: Vec<String> = tag_commits.keys().cloned().collect();
                    sorted.sort_by(|a, b| parse_semver(b).cmp(&parse_semver(a)));
                    if latest_tag.is_none() {
                        if let Some(top) = sorted.first() {
                            latest_tag = Some(top.clone());
                            release_name = format!("Release v{top}");
                            release_url =
                                format!("https://github.com/{GITHUB_REPO}/releases/tag/v{top}");
                        }
                    }
                    if let Some(ref t) = latest_tag {
                        if latest_commit.is_empty() {
                            if let Some(sha) = tag_commits.get(t) {
                                latest_commit = sha.clone();
                            }
                        }
                    }
                }
            }
        }
    }

    let Some(latest_ver) = latest_tag else {
        return UpdateCheckResult {
            success: false,
            cached: None,
            error: Some("Could not connect to GitHub to check for updates.".into()),
            current_version: APP_VERSION.to_string(),
            latest_version: if cached_ver.is_empty() {
                APP_VERSION.to_string()
            } else {
                cached_ver
            },
            current_commit: current_short,
            latest_commit: cached_commit.chars().take(7).collect(),
            update_available: cached_avail,
            is_newer_commit: cached_is_newer_commit,
            release_name: cached_name,
            release_notes: cached_notes,
            html_url: cached_url,
            published_at: None,
            last_checked: last_check,
        };
    };

    let is_newer_ver = is_newer_version(APP_VERSION, &latest_ver);
    let same_ver = parse_semver(APP_VERSION) == parse_semver(&latest_ver);
    let is_newer_commit = same_ver
        && !current_commit.is_empty()
        && !latest_commit.is_empty()
        && current_commit != latest_commit;
    let has_update = is_newer_ver || is_newer_commit;

    db.set_system_config("last_update_check", &now.to_string());
    db.set_system_config("update_available", if has_update { "1" } else { "0" });
    db.set_system_config("latest_available_version", &latest_ver);
    db.set_system_config("latest_available_commit", &latest_commit);
    db.set_system_config("is_newer_commit", if is_newer_commit { "1" } else { "0" });
    db.set_system_config("update_release_notes", &release_notes);
    db.set_system_config("update_release_url", &release_url);
    db.set_system_config("update_release_name", &release_name);

    UpdateCheckResult {
        success: true,
        cached: Some(false),
        error: None,
        current_version: APP_VERSION.to_string(),
        latest_version: latest_ver,
        current_commit: current_short,
        latest_commit: latest_commit.chars().take(7).collect(),
        update_available: has_update,
        is_newer_commit,
        release_name,
        release_notes,
        html_url: release_url,
        published_at: Some(published_at),
        last_checked: now,
    }
}

pub fn get_update_status(db: &Db) -> Value {
    let status_file = &db.config().update_status_file;
    let mut data: Value = if status_file.exists() {
        fs::read_to_string(status_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| {
                serde_json::json!({
                    "status": "unknown",
                    "progress": 0,
                    "step": "unknown",
                    "message": "Reading status...",
                    "error": Value::Null,
                    "timestamp": now_i64()
                })
            })
    } else {
        serde_json::json!({
            "status": "idle",
            "progress": 0,
            "step": "idle",
            "message": "No update in progress",
            "error": Value::Null,
            "timestamp": now_i64()
        })
    };

    let log_path = if db.config().update_log_file.exists() {
        db.config().update_log_file.clone()
    } else {
        db.config().config_dir.join("update.log")
    };
    let log_content = if log_path.exists() {
        fs::read_to_string(&log_path)
            .map(|s| {
                let lines: Vec<&str> = s.lines().collect();
                let start = lines.len().saturating_sub(25);
                lines[start..].join("\n")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    if let Some(obj) = data.as_object_mut() {
        obj.insert("log".to_string(), Value::String(log_content));
    }
    data
}

pub fn run_panel_update(db: &Db) -> Result<String, String> {
    let cfg = db.config();
    if cfg.update_lock_file.exists() {
        if let Ok(pid_str) = fs::read_to_string(&cfg.update_lock_file) {
            if let Ok(pid) = pid_str.trim().parse::<libc::pid_t>() {
                let alive = unsafe { libc::kill(pid, 0) == 0 };
                if alive {
                    return Err("An update process is already in progress.".into());
                }
            }
        }
        let _ = fs::remove_file(&cfg.update_lock_file);
    }

    let install_dir = cfg.install_dir.to_string_lossy();
    let status_file = cfg.update_status_file.to_string_lossy();
    let lock_file = cfg.update_lock_file.to_string_lossy();
    let log_file = cfg.update_log_file.to_string_lossy();
    let fallback_log = cfg.config_dir.join("update.log");
    let fallback_log = fallback_log.to_string_lossy();

    let script = format!(
        r#"#!/usr/bin/env bash
set -e

STATUS_FILE="{status_file}"
LOCK_FILE="{lock_file}"
INSTALL_DIR="{install_dir}"
BIN_DIR="${{INSTALL_DIR}}/bin"
BIN_PATH="${{BIN_DIR}}/ike-ui"
LOG_FILE="{log_file}"
REPO="{GITHUB_REPO}"

mkdir -p "$(dirname "$LOG_FILE")" "$BIN_DIR" 2>/dev/null || true
touch "$LOG_FILE" 2>/dev/null || LOG_FILE="{fallback_log}"

exec >> "$LOG_FILE" 2>&1

echo "=========================================="
echo "IKE-UI Rust Release Update started at $(date)"
echo "Install directory: $INSTALL_DIR"
echo "=========================================="

update_status() {{
    local status="$1"
    local step="$2"
    local progress="$3"
    local msg="$4"
    local err="${{5:-}}"
    cat > "$STATUS_FILE" << EOF
{{
    "status": "$status",
    "step": "$step",
    "progress": $progress,
    "message": "$msg",
    "error": "$err",
    "timestamp": $(date +%s)
}}
EOF
}}

on_error() {{
    local exit_code=$?
    local line=$1
    echo "[!] Update error on line $line (code: $exit_code)"
    update_status "failed" "error" 0 "Update failed at line $line" "Check $LOG_FILE for details."
    rm -f "$LOCK_FILE"
    exit 1
}}

trap 'on_error $LINENO' ERR

echo "$$" > "$LOCK_FILE"

update_status "running" "fetching" 15 "Checking latest GitHub release..."
ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64) BIN_ARCH="amd64" ;;
    aarch64|arm64) BIN_ARCH="arm64" ;;
    *)
        echo "[!] Unsupported architecture: $ARCH"
        update_status "failed" "arch" 0 "Unsupported architecture: $ARCH" "Unsupported CPU architecture."
        rm -f "$LOCK_FILE"
        exit 1
        ;;
esac

ASSET_NAME="ike-ui-linux-${{BIN_ARCH}}"
REL_JSON=$(curl -fsSL --max-time 15 -H "Accept: application/vnd.github.v3+json" "https://api.github.com/repos/${{REPO}}/releases/latest")
LATEST_TAG=$(echo "$REL_JSON" | grep -oE '"tag_name"\s*:\s*"[^"]+"' | head -n1 | sed -E 's/.*"([^"]+)"$/\1/')
if [ -z "$LATEST_TAG" ]; then
    echo "[!] Could not resolve latest release tag"
    update_status "failed" "tag_not_found" 0 "Could not resolve latest release tag" "Release API returned no tag."
    rm -f "$LOCK_FILE"
    exit 1
fi

echo "[+] Latest release: $LATEST_TAG ($ASSET_NAME)"
update_status "running" "downloading" 40 "Downloading $ASSET_NAME ($LATEST_TAG)..."
TMP_DIR=$(mktemp -d "${{INSTALL_DIR}}/.update.XXXXXX")
trap 'rm -rf "$TMP_DIR"; on_error $LINENO' ERR

BASE_DL="https://github.com/${{REPO}}/releases/download/${{LATEST_TAG}}"
curl -fsSL --max-time 120 -o "${{TMP_DIR}}/${{ASSET_NAME}}" "${{BASE_DL}}/${{ASSET_NAME}}"

if curl -fsSL --max-time 20 -o "${{TMP_DIR}}/checksums.txt" "${{BASE_DL}}/checksums.txt" 2>/dev/null; then
    EXPECTED=$(grep -E "[[:space:]]${{ASSET_NAME}}$" "${{TMP_DIR}}/checksums.txt" | awk '{{print $1}}' | head -n1 || true)
    if [ -n "$EXPECTED" ] && command -v sha256sum >/dev/null 2>&1; then
        ACTUAL=$(sha256sum "${{TMP_DIR}}/${{ASSET_NAME}}" | awk '{{print $1}}')
        if [ "$EXPECTED" != "$ACTUAL" ]; then
            echo "[!] SHA256 mismatch! expected=$EXPECTED actual=$ACTUAL"
            update_status "failed" "checksum" 0 "Checksum verification failed" "SHA256 mismatch."
            rm -rf "$TMP_DIR" "$LOCK_FILE"
            exit 1
        fi
        echo "[+] SHA256 checksum verified."
    fi
fi

chmod 755 "${{TMP_DIR}}/${{ASSET_NAME}}"
"${{TMP_DIR}}/${{ASSET_NAME}}" --version

update_status "running" "installing" 70 "Installing binary and running migrations..."
mv -f "${{TMP_DIR}}/${{ASSET_NAME}}" "$BIN_PATH"

if curl -fsSL --max-time 20 -o "${{TMP_DIR}}/install.sh" "${{BASE_DL}}/install.sh" 2>/dev/null; then
    chmod 755 "${{TMP_DIR}}/install.sh"
    mv -f "${{TMP_DIR}}/install.sh" "${{INSTALL_DIR}}/install.sh" 2>/dev/null || true
fi
rm -rf "$TMP_DIR"

"$BIN_PATH" --init-db
"$BIN_PATH" --set-config update_available 0
"$BIN_PATH" --set-config is_newer_commit 0
"$BIN_PATH" --set-config last_update_check 0

if [ -x "${{INSTALL_DIR}}/install.sh" ]; then
    update_status "running" "vpn" 80 "Verifying StrongSwan IPsec engine..."
    "${{INSTALL_DIR}}/install.sh" --configure-strongswan || true
fi

update_status "running" "nginx" 85 "Verifying web server configuration..."
if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || true
fi

if [ -f /etc/systemd/system/ike-ui.service ] && [ -w /etc/systemd/system/ike-ui.service ] && [ -w /etc/systemd/system ]; then
    sed -i "s|^ExecStart=.*|ExecStart=${{BIN_PATH}}|g" /etc/systemd/system/ike-ui.service 2>/dev/null || true
    sed -i "s|^WorkingDirectory=.*|WorkingDirectory=${{INSTALL_DIR}}|g" /etc/systemd/system/ike-ui.service 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
fi

update_status "restarting" "service" 95 "Restarting IKE-UI panel service..."
rm -f "$LOCK_FILE"

cat > "$STATUS_FILE" << EOF
{{
    "status": "completed",
    "step": "done",
    "progress": 100,
    "message": "Successfully updated to $LATEST_TAG!",
    "error": null,
    "timestamp": $(date +%s)
}}
EOF

echo "[+] Update to $LATEST_TAG completed successfully. Restarting service..."
if command -v systemctl >/dev/null 2>&1; then
    systemctl restart --no-block ike-ui.service 2>/dev/null || systemctl restart --no-block ikev2-panel.service 2>/dev/null || true
fi
"#
    );

    let _ = fs::create_dir_all(&cfg.config_dir);
    fs::write(&cfg.update_script_file, script).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&cfg.update_script_file, fs::Permissions::from_mode(0o700));

    let init_status = serde_json::json!({
        "status": "running",
        "step": "starting",
        "progress": 5,
        "message": "Initializing update worker...",
        "error": Value::Null,
        "timestamp": now_i64()
    });
    let _ = fs::write(&cfg.update_status_file, init_status.to_string());
    let _ = fs::set_permissions(&cfg.update_status_file, fs::Permissions::from_mode(0o600));

    let mut launched = false;
    if Path::new("/run/systemd/system").exists() {
        if let Ok(status) = Command::new("systemd-run")
            .args([
                "--unit=ike-ui-updater",
                "--remain-after-exit=no",
                "/bin/bash",
            ])
            .arg(&cfg.update_script_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            launched = status.success();
        }
    }

    if !launched {
        let _ = Command::new("/bin/bash")
            .arg(&cfg.update_script_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    Ok("Update initiated successfully".into())
}
