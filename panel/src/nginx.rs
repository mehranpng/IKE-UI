use crate::config::{is_reserved_panel_path, is_reserved_system_path};
use crate::db::Db;
use regex::Regex;
use std::fs;
use std::path::Path;
use std::process::Command;

fn nginx_supports_http2_directive() -> bool {
    if let Ok(out) = Command::new("nginx").arg("-v").output() {
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        if let Ok(re) = Regex::new(r"nginx/(\d+)\.(\d+)\.(\d+)") {
            if let Some(cap) = re.captures(&combined) {
                let maj: u32 = cap[1].parse().unwrap_or(0);
                let min: u32 = cap[2].parse().unwrap_or(0);
                let pat: u32 = cap[3].parse().unwrap_or(0);
                return (maj, min, pat) >= (1, 25, 1);
            }
        }
    }
    false
}

pub fn write_nginx_config(
    db: &Db,
    clean_panel_path: &str,
    clean_sub_path: &str,
    headers: Option<&axum::http::HeaderMap>,
) -> Result<(), String> {
    let mut conf_path = Path::new("/etc/nginx/sites-available/ike-ui");
    if !conf_path.parent().map(|p| p.exists()).unwrap_or(false)
        && Path::new("/etc/nginx/sites-enabled").exists()
    {
        conf_path = Path::new("/etc/nginx/sites-enabled/ike-ui");
    }

    let domain = db.get_server_domain();
    let port = db.get_panel_port(headers);
    let sub = if clean_sub_path.is_empty() {
        "sub"
    } else {
        clean_sub_path
    };

    let redirect_port = if port != "443" {
        format!(":{port}")
    } else {
        String::new()
    };
    let listen_ssl_block = if nginx_supports_http2_directive() {
        format!("    listen {port} ssl;\n    http2 on;")
    } else {
        format!("    listen {port} ssl http2;")
    };

    let mut conf = format!(
        "server {{
    listen 80;
    server_name {domain};
    return 301 https://$host{redirect_port}$request_uri;
}}

server {{
{listen_ssl_block}
    server_name {domain};

    client_max_body_size 50M;

    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
"
    );

    if !clean_panel_path.is_empty() {
        conf.push_str(&format!(
            "
    location = /{clean_panel_path} {{
        return 301 /{clean_panel_path}/;
    }}

    location ^~ /{clean_panel_path}/{sub} {{
        return 444;
    }}

    location /{clean_panel_path}/ {{
        proxy_pass http://127.0.0.1:8000/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix /{clean_panel_path};
        proxy_set_header CF-Connecting-IP \"\";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }}

    location /{sub} {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix \"\";
        proxy_set_header CF-Connecting-IP \"\";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }}

    location /static {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix \"\";
        proxy_set_header CF-Connecting-IP \"\";
    }}

    location / {{
        return 444;
    }}
}}
"
        ));
    } else {
        conf.push_str(
            "
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix \"\";
        proxy_set_header CF-Connecting-IP \"\";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }
}
",
        );
    }

    if conf_path.parent().map(|p| p.exists()).unwrap_or(false) {
        let backup_path = conf_path.with_extension("bak");
        if conf_path.exists() {
            let _ = fs::copy(conf_path, &backup_path);
        }
        if let Err(e) = fs::write(conf_path, conf) {
            if backup_path.exists() {
                let _ = fs::copy(&backup_path, conf_path);
            }
            return Err(e.to_string());
        }
        let test_out = if std::path::Path::new("/usr/bin/systemd-run").exists()
            || std::path::Path::new("/bin/systemd-run").exists()
        {
            let nginx_bin = if std::path::Path::new("/usr/sbin/nginx").exists() {
                "/usr/sbin/nginx"
            } else {
                "nginx"
            };
            Command::new("systemd-run")
                .args(["-q", "--wait", "--pipe", "--collect", nginx_bin, "-t"])
                .output()
        } else {
            Command::new("nginx").args(["-t", "-e", "/dev/stderr"]).output()
        };
        match test_out {
            Ok(out) if !out.status.success() => {
                if backup_path.exists() {
                    let _ = fs::copy(&backup_path, conf_path);
                }
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(format!("Nginx test failed: {err}"));
            }
            Err(e) => {
                if backup_path.exists() {
                    let _ = fs::copy(&backup_path, conf_path);
                }
                return Err(e.to_string());
            }
            _ => {
                let _ = Command::new("systemctl").args(["reload", "nginx"]).status();
            }
        }
    }
    Ok(())
}

pub fn update_nginx_panel_path(
    db: &Db,
    new_path: &str,
    headers: Option<&axum::http::HeaderMap>,
) -> Result<String, String> {
    let trimmed = new_path.trim().trim_matches('/');
    let clean_path = if trimmed.eq_ignore_ascii_case("/") || trimmed.eq_ignore_ascii_case("root") {
        String::new()
    } else {
        trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect()
    };

    let cur_sub = db.get_sub_path();
    if !clean_path.is_empty() && is_reserved_panel_path(&clean_path) {
        return Err(format!(
            "Path '/{clean_path}' is a reserved system path and cannot be used."
        ));
    }
    if !clean_path.is_empty() && clean_path.eq_ignore_ascii_case(&cur_sub) {
        return Err(format!(
            "Path '/{clean_path}' is currently used by the User Account Portal."
        ));
    }

    write_nginx_config(db, &clean_path, &cur_sub, headers)?;
    db.set_system_config("panel_path", &clean_path);
    Ok(clean_path)
}

pub fn update_nginx_sub_path(
    db: &Db,
    new_sub_path: &str,
    headers: Option<&axum::http::HeaderMap>,
) -> Result<String, String> {
    let raw = new_sub_path.trim().trim_matches('/');
    let clean_sub: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if clean_sub.is_empty() || clean_sub != raw || clean_sub.len() > 64 {
        return Err(
            "Portal path cannot be empty and must be 1-64 alphanumeric, '-' or '_' characters."
                .into(),
        );
    }
    if is_reserved_system_path(&clean_sub) {
        return Err(format!(
            "Path '/{clean_sub}' is a reserved system path and cannot be used."
        ));
    }
    let cur_panel_path = db.get_system_config("panel_path", "");
    if !cur_panel_path.is_empty() && clean_sub.eq_ignore_ascii_case(&cur_panel_path) {
        return Err("Portal path cannot be the same as the Panel Secret Path.".into());
    }

    write_nginx_config(db, &cur_panel_path, &clean_sub, headers)?;
    db.set_system_config("sub_path", &clean_sub);
    Ok(clean_sub)
}
