use crate::metrics::{
    calc_remaining_days, format_bytes_val, format_commas, format_last_online_str, time_remaining,
    traffic_percent,
};
use include_dir::{include_dir, Dir};
use minijinja::value::{Kwargs, Rest, Value as MjValue};
use minijinja::{AutoEscape, Environment, Error, ErrorKind, State, Value};

pub static TEMPLATES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../panel/templates");
pub static STATIC_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../panel/static");
pub static API_DOCS_MD: &str = include_str!("../../panel/api_documentation.md");

pub fn build_env() -> Environment<'static> {
    let mut env = Environment::new();
    env.set_auto_escape_callback(|name| {
        if name.ends_with(".html") || name.ends_with(".htm") {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });

    // Match Jinja2/MarkupSafe HTML escaping: escape & < > " ' but NEVER `/`,
    // so JS string literals like `const BASE_PATH = "{{ request.script_root }}"` stay intact.
    env.set_formatter(|out, state, value| {
        if matches!(state.auto_escape(), AutoEscape::Html) && !value.is_safe() {
            if let Some(s) = value.as_str() {
                for ch in s.chars() {
                    match ch {
                        '&' => out.write_str("&amp;")?,
                        '<' => out.write_str("&lt;")?,
                        '>' => out.write_str("&gt;")?,
                        '"' => out.write_str("&quot;")?,
                        '\'' => out.write_str("&#39;")?,
                        _ => out.write_str(ch.encode_utf8(&mut [0u8; 4]))?,
                    }
                }
                return Ok(());
            }
        }
        minijinja::escape_formatter(out, state, value)
    });

    // Support Python's `"{:,}".format(n)` used in settings.html plus full pycompat methods (e.g. `.get()`).
    env.set_unknown_method_callback(|state, value, method, args| {
        if method == "format" {
            if let Some(fmt) = value.as_str() {
                if fmt == "{:,}" {
                    if let Some(first) = args.first() {
                        let n = first.as_i64().unwrap_or(0);
                        return Ok(MjValue::from(format_commas(n)));
                    }
                }
            }
        }
        minijinja_contrib::pycompat::unknown_method_callback(state, value, method, args)
    });

    // Register all embedded templates and icon SVGs.
    load_dir_templates(&mut env, &TEMPLATES_DIR, "");

    // Custom filters matching panel/app.py
    env.add_filter("format_bytes", |v: MjValue| -> String {
        let bytes = v.as_i64().or_else(|| f64_from_val(&v).map(|f| f as i64)).unwrap_or(0);
        format_bytes_val(bytes)
    });

    env.add_filter("traffic_percent", |used: MjValue, max_gb: MjValue| -> f64 {
        let u = used.as_i64().or_else(|| f64_from_val(&used).map(|f| f as i64)).unwrap_or(0);
        let m = f64_from_val(&max_gb).unwrap_or(0.0);
        traffic_percent(u, m)
    });

    env.add_filter("time_remaining", |v: MjValue| -> String {
        let s = if v.is_none() || v.is_undefined() {
            None
        } else {
            v.as_str().map(|x| x.to_string())
        };
        time_remaining(s.as_deref())
    });

    env.add_filter("format_last_seen", |v: MjValue| -> MjValue {
        let s = if v.is_none() || v.is_undefined() {
            None
        } else {
            v.as_str().map(|x| x.to_string())
        };
        match format_last_online_str(s.as_deref()) {
            Some(out) => MjValue::from(out),
            None => MjValue::from(()),
        }
    });

    env.add_filter("get_remaining_days", |v: MjValue| -> MjValue {
        let s = if v.is_none() || v.is_undefined() {
            None
        } else {
            v.as_str().map(|x| x.to_string())
        };
        match calc_remaining_days(s.as_deref()) {
            Some(d) => MjValue::from(d),
            None => MjValue::from(""),
        }
    });

    // `url_for(endpoint, ...)` reading `base_path` and `sub_path` from template context.
    env.add_function("url_for", |state: &State, endpoint: String, kwargs: Kwargs| -> Result<String, Error> {
        let base_path = state
            .lookup("base_path")
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let sub_path = state
            .lookup("sub_path")
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "sub".to_string());
        let portal_slug: String = kwargs
            .get::<Option<String>>("portal_slug")
            .ok()
            .flatten()
            .unwrap_or(sub_path);
        let filename: String = kwargs
            .get::<Option<String>>("filename")
            .ok()
            .flatten()
            .unwrap_or_default();

        let prefix = base_path.trim_end_matches('/');
        let url = match endpoint.as_str() {
            "static" => format!("/static/{}", filename.trim_start_matches('/')),
            "dashboard" => if prefix.is_empty() { "/".to_string() } else { format!("{prefix}/") },
            "login" => format!("{prefix}/login"),
            "logout" => format!("{prefix}/logout"),
            "settings" => format!("{prefix}/settings"),
            "api_docs" => format!("{prefix}/api/v1/docs"),
            "api_docs_markdown" => format!("{prefix}/api/v1/docs.md"),
            "backup_users" => format!("{prefix}/backup/users"),
            "backup_full" => format!("{prefix}/backup/full"),
            "sub_portal" => format!("/{portal_slug}"),
            "sub_login" => format!("/{portal_slug}/login"),
            "sub_logout" => format!("/{portal_slug}/logout"),
            "sub_change_password" => format!("/{portal_slug}/change-password"),
            "sub_dns_shield" => format!("/{portal_slug}/dns-shield"),
            "sub_toggle_proxy" => format!("/{portal_slug}/proxy/toggle"),
            other => {
                return Err(Error::new(
                    ErrorKind::InvalidOperation,
                    format!("Unknown url_for endpoint: {other}"),
                ));
            }
        };
        Ok(url)
    });

    // `get_flashed_messages(with_categories=true)` reads `_flashes` from template context.
    env.add_function(
        "get_flashed_messages",
        |state: &State, _args: Rest<MjValue>, kwargs: Kwargs| -> MjValue {
            let with_categories: bool = kwargs.get("with_categories").unwrap_or(false);
            let flashes = state
                .lookup("_flashes")
                .unwrap_or_else(|| MjValue::from(Vec::<MjValue>::new()));
            if with_categories {
                flashes
            } else {
                let mut only_msgs = Vec::new();
                if let Ok(iter) = flashes.try_iter() {
                    for item in iter {
                        if let Ok(msg) = item.get_item_by_index(1) {
                            only_msgs.push(msg);
                        }
                    }
                }
                MjValue::from(only_msgs)
            }
        },
    );

    env
}

fn load_dir_templates(env: &mut Environment<'static>, dir: &'static Dir<'static>, prefix: &str) {
    for file in dir.files() {
        let name = if prefix.is_empty() {
            file.path()
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string()
        } else {
            format!(
                "{prefix}/{}",
                file.path().file_name().and_then(|n| n.to_str()).unwrap_or("")
            )
        };
        if let Some(src) = file.contents_utf8() {
            let _ = env.add_template_owned(name, src.to_string());
        }
    }
    for sub in dir.dirs() {
        let sub_name = sub.path().file_name().and_then(|n| n.to_str()).unwrap_or("");
        let next_prefix = if prefix.is_empty() {
            sub_name.to_string()
        } else {
            format!("{prefix}/{sub_name}")
        };
        load_dir_templates(env, sub, &next_prefix);
    }
}

fn f64_from_val(v: &MjValue) -> Option<f64> {
    if let Some(i) = v.as_i64() {
        return Some(i as f64);
    }
    if let Some(s) = v.as_str() {
        return s.parse::<f64>().ok();
    }
    serde_json::to_value(v).ok().and_then(|jv| jv.as_f64())
}

pub fn merge_context(globals: Value, locals: Value) -> Value {
    minijinja::context! { ..locals, ..globals }
}

pub fn render_template(
    env: &Environment<'static>,
    name: &str,
    globals: Value,
    locals: Value,
) -> Result<String, String> {
    let tmpl = env
        .get_template(name)
        .map_err(|e| format!("Template '{name}' not found: {e}"))?;
    let ctx = merge_context(globals, locals);
    tmpl.render(ctx)
        .map_err(|e| format!("Template render error ({name}): {e}"))
}

pub fn static_mime_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".ico") {
        "image/vnd.microsoft.icon"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minijinja::context;

    #[test]
    fn test_all_templates_compile_and_render_smoke() {
        let env = build_env();
        let globals = context! {
            csrf_token => "tok123",
            app_version => "2.0.0",
            current_admin => "admin",
            vpn_enabled => true,
            update_available => false,
            latest_version => "2.0.0",
            base_path => "/panel",
            request => context! { script_root => "/panel" },
            panel_path => "panel",
            sub_path => "sub",
            session_timeout => 4320,
            session_timeout_formatted => "3 days",
            _flashes => vec![vec!["info", "hello"]],
        };

        let login_html = render_template(&env, "login.html", globals.clone(), context! {}).unwrap();
        assert!(
            login_html.contains("/panel/login"),
            "login_html missing /panel/login; snippet={}",
            login_html.lines().find(|l| l.contains("loginForm") || l.contains("action=")).unwrap_or("")
        );

        let api_html = render_template(
            &env,
            "api_docs.html",
            globals.clone(),
            context! {
                api_base_url => "https://vpn.example.com/panel/api/v1",
                portal_base_url => "https://vpn.example.com",
            },
        )
        .unwrap();
        assert!(api_html.contains("api/v1"));

        let settings_html = render_template(
            &env,
            "settings.html",
            globals.clone(),
            context! {
                vpn_enabled => true,
                abuse_protection_enabled => true,
                sub_portal_enabled => true,
                sub_portal_url => "https://vpn.example.com/sub",
                sub_path => "sub",
                server_domain => "vpn.example.com",
                panel_path => "panel",
                api_key_created => true,
                api_key_mask => "sk-test••••1234",
                api_base_url => "https://vpn.example.com/panel/api/v1",
                api_stats => context! {
                    past_1_hour => 12,
                    today => 345,
                    past_7_days => 1234,
                    current_month => 1234567,
                },
                session_timeout => 4320,
                session_timeout_formatted => "3 days",
                auto_delete_inactive_enabled => false,
                auto_delete_inactive_days => 7,
                update_available => false,
                latest_version => "2.0.0",
                is_newer_commit => false,
                latest_commit => "",
                current_commit => "abcdef1",
                last_update_check => 0,
                update_release_notes => "",
                update_release_name => "",
                update_release_url => "",
                proxy_engine => context! {
                    installed => true,
                    bin_path => "/opt/ike-ui/bin/sing-box",
                    version => "1.11.4",
                    running => false,
                    routed_vips => 0,
                },
            },
        )
        .unwrap();
        assert!(settings_html.contains("1,234,567"));

        let sub_html = render_template(
            &env,
            "sub.html",
            globals.clone(),
            context! {
                is_logged_in => false,
                prefilled_username => "alice",
                server_domain => "vpn.example.com",
            },
        )
        .unwrap();
        assert!(sub_html.contains("alice"));

        let dash_html = render_template(
            &env,
            "dashboard.html",
            globals,
            context! {
                users => vec![context! {
                    id => 1,
                    username => "alice",
                    password => "secret",
                    max_traffic_gb => 10.0,
                    used_traffic_bytes => 1048576,
                    expire_date => "",
                    is_active => 1,
                    note => "VIP",
                    last_online_at => "",
                    last_ip => "",
                    max_devices => 2,
                }],
                users_formatted => vec![context! {
                    id => 1,
                    username => "alice",
                    password => "secret",
                    is_online => true,
                    device_count => 1,
                    has_proxy => true,
                    proxy_enabled => true,
                    proxy_country => "US",
                    portal_url => "https://vpn.example.com/sub?u=alice",
                    live_net => context! {
                        speed_down => "10 KB/s",
                        speed_up => "5 KB/s",
                        vip => "10.10.10.2",
                        client_ip => "1.2.3.4",
                        established => "1m ago",
                        devices => Vec::<MjValue>::new(),
                    },
                }],
                users_json => "[]",
                online => serde_json::json!({
                    "alice": { "device_count": 1, "client_ip": "1.2.3.4", "vips": ["10.10.10.2"], "established": "1m ago" }
                }),
                total_users => 1,
                active_users => 1,
                online_count => 1,
                total_traffic_bytes => 1048576,
                all_time_traffic_bytes => 2097152,
                sys => context! {
                    cpu_percent => 12.5,
                    cpu_cores => 2,
                    ram_used_gb => 0.25,
                    ram_total_gb => 1.0,
                    ram_percent => 25.0,
                    disk_used_gb => 5.0,
                    disk_total_gb => 20.0,
                    disk_percent => 25.0,
                    net_rx => "1 KB/s",
                    net_tx => "2 KB/s",
                },
                server_domain => "vpn.example.com",
                portal_base_url => "https://vpn.example.com",
                proxy_engine_installed => true,
            },
        )
        .unwrap();
        assert!(dash_html.contains("alice"));
        assert!(dash_html.contains("1.00 MB"));
    }
}
