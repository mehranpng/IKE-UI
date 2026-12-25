use crate::auth::verify_password_hash;
use crate::db::UserRow;
use crate::metrics::{
    calc_remaining_days, format_bytes_val, now_i64, now_str, time_remaining,
};
use crate::proxy::{parse_proxy_input, test_proxy_connection};
use crate::ratelimit::{admin_login_key, get_client_ip};
use crate::routes::{
    html_resp, is_ajax, json_resp, json_resp_with_session, load_session, parse_body_input,
    peer_ip_from_ext, prefix_url, rate_limit_resp, redirect_resp, require_admin, script_root,
};
use crate::state::AppState;
use crate::templates::render_template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Extensions, HeaderMap, Method, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use chrono::{Duration as ChronoDuration, Local};
use futures_util::stream::Stream;
use minijinja::context;
use regex::Regex;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

fn username_valid(u: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_@.-]+$").unwrap());
    re.is_match(u)
}

fn has_bad_pwd_chars(p: &str) -> bool {
    p.chars().any(|c| {
        matches!(
            c,
            '\r' | '\n' | '\0' | '<' | '>' | '"' | '\'' | '`' | '$' | '\\'
        )
    })
}

fn clean_note(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '<' && c != '>')
        .collect::<String>()
        .chars()
        .take(250)
        .collect::<String>()
        .trim()
        .to_string()
}

pub async fn login_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    let mut session = load_session(&state, &headers);
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));
    if !state
        .limiter
        .check(&format!("admin_login_ip:{ip}"), 60, Duration::from_secs(60))
    {
        return rate_limit_resp(&state, &headers, &mut session, false, "");
    }

    if session.logged_in == Some(true) {
        if let (Some(u), Some(h)) = (session.admin_user.clone(), session.auth_hash.clone()) {
            let timeout = state.db.get_admin_session_timeout_mins();
            let lt = session.login_time.unwrap_or(0);
            if lt > 0 && (now_i64() - lt) < timeout * 60 {
                if let Some(admin) = state.db.get_admin_by_id_or_name(session.admin_id, &u) {
                    if admin.username == u && admin.password_hash == h {
                        return redirect_resp(&state, &headers, &prefix_url(&headers, "/"), &session);
                    }
                }
            }
        }
        session.clear_admin();
    }

    let flashes = session.take_flashes();
    let globals = state.inject_globals(
        &session.ensure_csrf_token(),
        "",
        &script_root(&headers),
        flashes,
    );
    let html = render_template(&state.templates, "login.html", globals, context! {})
        .unwrap_or_else(|e| e);
    html_resp(&state, &headers, StatusCode::OK, html, &session)
}

pub async fn login_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let username = input.get_str("username").trim().to_string();
    let password = input.get_str("password").trim().to_string();
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));

    if !state
        .limiter
        .check(&format!("admin_login_ip:{ip}"), 60, Duration::from_secs(60))
        || !state.limiter.check(
            &admin_login_key(&ip, &username),
            10,
            Duration::from_secs(60),
        )
    {
        return rate_limit_resp(&state, &headers, &mut session, false, "");
    }

    let ajax = is_ajax(&headers) || input.is_json();
    let admin = state.db.get_admin_by_id_or_name(None, &username);
    if let Some(a) = admin {
        let hash = a.password_hash.clone();
        let pw = password.clone();
        let ok = tokio::task::spawn_blocking(move || verify_password_hash(&hash, &pw))
            .await
            .unwrap_or(false);
        if ok {
            session.logged_in = Some(true);
            session.admin_id = Some(a.id);
            session.admin_user = Some(a.username);
            session.auth_hash = Some(a.password_hash);
            session.login_time = Some(now_i64());
            let dash = prefix_url(&headers, "/");
            if ajax {
                return json_resp_with_session(
                    &state,
                    &headers,
                    StatusCode::OK,
                    json!({ "success": true, "redirect": dash }),
                    &session,
                );
            }
            return redirect_resp(&state, &headers, &dash, &session);
        }
    }

    if ajax {
        return json_resp(
            StatusCode::UNAUTHORIZED,
            json!({ "success": false, "error": "Invalid username or password!" }),
        );
    }
    session.push_flash("danger", "Invalid username or password!");
    let flashes = session.take_flashes();
    let globals = state.inject_globals(
        &session.ensure_csrf_token(),
        "",
        &script_root(&headers),
        flashes,
    );
    let html = render_template(&state.templates, "login.html", globals, context! {})
        .unwrap_or_else(|e| e);
    html_resp(&state, &headers, StatusCode::OK, html, &session)
}

pub async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    session.clear_admin();
    redirect_resp(
        &state,
        &headers,
        &prefix_url(&headers, "/login"),
        &session,
    )
}

pub async fn dashboard(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    let admin = match require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let mut total_users = 0i64;
    let mut active_users = 0i64;
    let mut total_traffic_bytes = 0i64;
    let mut all_time_traffic_bytes = 0i64;
    let mut initial_users: Vec<UserRow> = Vec::new();
    let mut proxies_map = HashMap::new();

    if let Ok(conn) = state.db.open_conn() {
        total_users = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap_or(0);
        active_users = conn
            .query_row("SELECT COUNT(*) FROM users WHERE is_active = 1", [], |r| r.get(0))
            .unwrap_or(0);
        total_traffic_bytes = conn
            .query_row(
                "SELECT COALESCE(SUM(used_traffic_bytes), 0) FROM users",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        all_time_traffic_bytes = state.db.get_all_time_traffic_bytes(Some(&conn));
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users ORDER BY id DESC LIMIT 10",
        ) {
            if let Ok(rows) = stmt.query_map([], UserRow::from_row) {
                initial_users = rows.flatten().collect();
            }
        }
        proxies_map = state.db.get_proxies_map(Some(&conn));
    }

    let online = state.vici.get_online_users(&state.db, 1.5);
    let mut online_count = 0i64;
    if !online.is_empty() {
        if let Ok(conn) = state.db.open_conn() {
            let names: Vec<String> = online.keys().cloned().collect();
            let placeholders = vec!["?"; names.len()].join(",");
            let sql = format!(
                "SELECT COUNT(*) FROM users WHERE is_active = 1 AND username IN ({placeholders})"
            );
            let params_iter = rusqlite::params_from_iter(names.iter());
            online_count = conn
                .query_row(&sql, params_iter, |r| r.get(0))
                .unwrap_or(online.len() as i64);
        }
    }

    let sys_metrics = state.metrics.get_metrics(1.5);
    let users_formatted: Vec<Value> = initial_users
        .iter()
        .map(|u| state.format_user_payload(u, &online, &proxies_map, Some(&headers)))
        .collect();
    let safe_users_json = serde_json::to_string(&users_formatted)
        .unwrap_or_else(|_| "[]".into())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");

    let flashes = session.take_flashes();
    let globals = state.inject_globals(
        &session.ensure_csrf_token(),
        &admin.username,
        &script_root(&headers),
        flashes,
    );
    let locals = context! {
        users => initial_users,
        users_formatted => users_formatted,
        users_json => safe_users_json,
        online => online,
        total_users => total_users,
        active_users => active_users,
        online_count => online_count,
        total_traffic_bytes => total_traffic_bytes,
        all_time_traffic_bytes => all_time_traffic_bytes,
        sys => sys_metrics,
        server_domain => state.db.get_server_domain(),
        portal_base_url => state.db.get_public_base_url(Some(&headers)),
        proxy_engine_installed => state.proxy.get_status().installed,
    };

    match render_template(&state.templates, "dashboard.html", globals, locals) {
        Ok(html) => html_resp(&state, &headers, StatusCode::OK, html, &session),
        Err(e) => {
            eprintln!("[!] {e}");
            html_resp(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Render error: {e}"),
                &session,
            )
        }
    }
}

pub async fn get_user_info_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "error": "Database error" }),
        );
    };
    let row = conn
        .query_row(
            "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE id = ?1",
            params![user_id],
            UserRow::from_row,
        )
        .optional()
        .ok()
        .flatten();
    let Some(u) = row else {
        return json_resp(
            StatusCode::NOT_FOUND,
            json!({ "success": false, "error": "User not found" }),
        );
    };
    let proxies_map = state.db.get_proxies_map(Some(&conn));
    let online = state.vici.get_online_users(&state.db, 1.5);
    let user_data = state.format_user_payload(&u, &online, &proxies_map, Some(&headers));
    json_resp(StatusCode::OK, json!({ "success": true, "user": user_data }))
}

pub async fn get_users_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(qparams): Query<HashMap<String, String>>,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }

    let mut page: i64 = qparams
        .get("page")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    if page < 1 {
        page = 1;
    }
    let mut per_page: i64 = qparams
        .get("per_page")
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    if !matches!(per_page, 10 | 30 | 50 | 100) {
        per_page = per_page.clamp(1, 100);
    }

    let sort_col = qparams
        .get("sort")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut sort_dir = qparams
        .get("dir")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if sort_dir != "asc" && sort_dir != "desc" {
        sort_dir = if matches!(sort_col.as_str(), "traffic" | "account_status" | "live_status") {
            "desc".to_string()
        } else {
            "asc".to_string()
        };
    }
    let q = qparams.get("q").map(|s| s.trim()).unwrap_or("");

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "error": "Database error" }),
        );
    };

    let mut where_sql = String::new();
    let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();
    if !q.is_empty() {
        where_sql = "WHERE (LOWER(username) LIKE ? OR LOWER(COALESCE(note, '')) LIKE ?)".to_string();
        let like = format!("%{}%", q.to_ascii_lowercase());
        params_vec.push(rusqlite::types::Value::Text(like.clone()));
        params_vec.push(rusqlite::types::Value::Text(like));
    }

    let count_sql = format!("SELECT COUNT(*) FROM users {where_sql}");
    let total_items: i64 = conn
        .query_row(
            &count_sql,
            rusqlite::params_from_iter(params_vec.iter()),
            |r| r.get(0),
        )
        .unwrap_or(0);
    let total_pages = if total_items > 0 {
        ((total_items + per_page - 1) / per_page).max(1)
    } else {
        1
    };
    if page > total_pages {
        page = total_pages;
    }

    let online = state.vici.get_online_users(&state.db, 1.5);
    let dir_upper = sort_dir.to_ascii_uppercase();
    let mut sort_params: Vec<rusqlite::types::Value> = Vec::new();

    let order_sql = match sort_col.as_str() {
        "username" => format!("LOWER(username) {dir_upper}"),
        "traffic" => format!("used_traffic_bytes {dir_upper}, id DESC"),
        "expiration" => {
            if sort_dir == "asc" {
                "CASE WHEN expire_date IS NULL OR expire_date = '' THEN 1 ELSE 0 END ASC, expire_date ASC, id DESC".to_string()
            } else {
                "CASE WHEN expire_date IS NULL OR expire_date = '' THEN 1 ELSE 0 END DESC, expire_date DESC, id DESC".to_string()
            }
        }
        "account_status" => format!("is_active {dir_upper}, id DESC"),
        "live_status" => {
            let names: Vec<String> = online.keys().cloned().collect();
            if !names.is_empty() {
                let ph = vec!["?"; names.len()].join(",");
                for n in &names {
                    sort_params.push(rusqlite::types::Value::Text(n.clone()));
                }
                if sort_dir == "asc" {
                    format!("CASE WHEN is_active = 1 AND username IN ({ph}) THEN 1 ELSE 0 END ASC, CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at ASC, id DESC")
                } else {
                    format!("CASE WHEN is_active = 1 AND username IN ({ph}) THEN 1 ELSE 0 END DESC, CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at DESC, id DESC")
                }
            } else if sort_dir == "asc" {
                "CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at ASC, id DESC".to_string()
            } else {
                "CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at DESC, id DESC".to_string()
            }
        }
        _ => "id DESC".to_string(),
    };

    let offset = (page - 1) * per_page;
    let query_sql = format!(
        "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
    );
    let mut full_params = params_vec;
    full_params.extend(sort_params);
    full_params.push(rusqlite::types::Value::Integer(per_page));
    full_params.push(rusqlite::types::Value::Integer(offset));

    let rows: Vec<UserRow> = conn
        .prepare(&query_sql)
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(
                rusqlite::params_from_iter(full_params.iter()),
                UserRow::from_row,
            )
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let proxies_map = state.db.get_proxies_map(Some(&conn));
    let users_formatted: Vec<Value> = rows
        .iter()
        .map(|u| state.format_user_payload(u, &online, &proxies_map, Some(&headers)))
        .collect();
    let start_index = if total_items > 0 {
        (page - 1) * per_page
    } else {
        0
    };
    let end_index = (start_index + per_page).min(total_items);

    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "users": users_formatted,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total_items,
                "total_pages": total_pages,
                "start_index": start_index,
                "end_index": end_index
            }
        }),
    )
}

pub async fn get_top_network_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }

    let online = state.vici.get_online_users(&state.db, 1.5);
    let Ok(conn) = state.db.open_conn() else {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "error": "Database error" }),
        );
    };
    let rows: Vec<UserRow> = conn
        .prepare("SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE is_active = 1")
        .ok()
        .and_then(|mut s| s.query_map([], UserRow::from_row).ok().map(|it| it.flatten().collect()))
        .unwrap_or_default();
    let proxies_map = state.db.get_proxies_map(Some(&conn));
    let mut users: Vec<Value> = rows
        .iter()
        .filter(|r| online.contains_key(&r.username))
        .map(|r| state.format_user_payload(r, &online, &proxies_map, Some(&headers)))
        .collect();
    users.sort_by(|a, b| {
        let sa = a
            .get("live_net")
            .and_then(|l| l.get("speed_bps"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let sb = b
            .get("live_net")
            .and_then(|l| l.get("speed_bps"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
    });
    users.truncate(10);
    json_resp(StatusCode::OK, json!({ "success": true, "users": users }))
}

pub async fn sse_stream(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }
    let stream_admin_id = session.admin_id;
    let stream_admin_user = session.admin_user.clone().unwrap_or_default();
    let stream_auth_hash = session.auth_hash.clone().unwrap_or_default();
    let stream_login_time = session.login_time.unwrap_or(0);
    let stream_timeout_mins = state.db.get_admin_session_timeout_mins();

    let s: Box<dyn Stream<Item = Result<Event, Infallible>> + Send> = Box::new(
        futures_util::stream::unfold(0u32, move |ticks| {
            let state = Arc::clone(&state);
            let admin_user = stream_admin_user.clone();
            let auth_hash = stream_auth_hash.clone();
            async move {
                if ticks >= 15 {
                    return None;
                }
                if ticks > 0 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                if stream_login_time == 0 || (now_i64() - stream_login_time) >= stream_timeout_mins * 60
                {
                    return None;
                }
                let valid = state
                    .db
                    .get_admin_by_id_or_name(stream_admin_id, &admin_user)
                    .map(|a| a.username == admin_user && a.password_hash == auth_hash)
                    .unwrap_or(false);
                if !valid {
                    return None;
                }
                let st_clone = Arc::clone(&state);
                let data = tokio::task::spawn_blocking(move || st_clone.get_dashboard_snapshot_json(1.5))
                    .await
                    .unwrap_or_else(|_| "{}".into());
                Some((Ok(Event::default().data(data)), ticks + 1))
            }
        }),
    );

    let mut resp = Sse::new(Box::into_pin(s))
        .keep_alive(KeepAlive::default())
        .into_response();
    let h = resp.headers_mut();
    h.insert("Cache-Control", "no-cache".parse().unwrap());
    h.insert("X-Accel-Buffering", "no".parse().unwrap());
    resp
}

pub async fn add_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }

    let ajax = is_ajax(&headers) || input.is_json();
    let dash = prefix_url(&headers, "/");

    let username = input.get_str("username").trim().to_string();
    let password = input.get_str("password").trim().to_string();
    let max_traffic_gb: f64 = input
        .get_str("max_traffic_gb")
        .trim()
        .parse()
        .unwrap_or(0.0);
    let duration_days: i64 = input
        .get_str("duration_days")
        .trim()
        .parse()
        .unwrap_or(0);
    let max_devices: i64 = input
        .get_str("max_devices")
        .trim()
        .parse()
        .unwrap_or(10)
        .clamp(1, 10);
    let note = clean_note(&input.get_str("note"));
    let raw_proxy = input.get_str("raw_proxy").trim().to_string();
    let proxy_country: String = input
        .get_str("proxy_country")
        .trim()
        .to_ascii_uppercase()
        .chars()
        .take(2)
        .collect();

    if username.is_empty() || password.is_empty() {
        let msg = "Username and password are required!";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &dash, &session);
    }

    if username.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) || has_bad_pwd_chars(&password) {
        let msg = "Username and password contain invalid characters!";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &dash, &session);
    }

    if !username_valid(&username) {
        let msg = "Username can only contain alphanumeric characters, _, -, ., and @.";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &dash, &session);
    }

    if !raw_proxy.is_empty() {
        if !state.proxy.get_status().installed {
            let msg = "Proxy engine is not installed. Please install it from Settings first.";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &dash, &session);
        }
        if let Err(err) = parse_proxy_input(&raw_proxy, "socks5") {
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": err }));
            }
            session.push_flash("danger", err);
            return redirect_resp(&state, &headers, &dash, &session);
        }
    }

    let expire_date = if duration_days > 0 {
        Some(
            (Local::now().naive_local() + ChronoDuration::days(duration_days))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
        )
    } else {
        None
    };
    let created_at = now_str();

    let mut conn = match state.db.open_conn() {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("Error adding user: {e}");
            if ajax {
                return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &dash, &session);
        }
    };

    let exists: Option<i64> = conn
        .query_row(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?1)",
            params![username],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if exists.is_some() {
        let msg = format!("User '{username}' already exists!");
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &dash, &session);
    }

    let tx = match conn.transaction() {
        Ok(t) => t,
        Err(e) => {
            let msg = format!("Error adding user: {e}");
            if ajax {
                return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &dash, &session);
        }
    };

    if let Err(e) = tx.execute(
        "INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, max_devices, proxy_id)
         VALUES (?1, ?2, ?3, 0, ?4, ?5, 1, ?6, NULL, ?7, NULL)",
        params![
            username,
            password,
            max_traffic_gb,
            created_at,
            expire_date,
            note,
            max_devices
        ],
    ) {
        let msg = format!("Error adding user: {e}");
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &dash, &session);
    }

    let user_id = tx.last_insert_rowid();
    let mut has_proxy = false;
    if !raw_proxy.is_empty() {
        if let Err(err) = state
            .db
            .save_user_proxy(&tx, user_id, &username, &raw_proxy, &proxy_country)
        {
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": err }));
            }
            session.push_flash("danger", err);
            return redirect_resp(&state, &headers, &dash, &session);
        }
        has_proxy = true;
    }

    if let Err(e) = tx.commit() {
        let msg = format!("Error adding user: {e}");
        if ajax {
            return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &dash, &session);
    }

    state.vici.sync_ipsec_secrets(&state.db);
    state.db.invalidate_sse_snapshot();

    if ajax {
        let traffic_display = if max_traffic_gb > 0.0 {
            format!("{max_traffic_gb} GB")
        } else {
            "Unlimited".to_string()
        };
        let expire_display = if duration_days > 0 {
            format!("{duration_days} Days")
        } else {
            "∞ Lifetime".to_string()
        };
        let rem_days = if duration_days > 0 {
            json!(duration_days)
        } else {
            json!("")
        };
        return json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "user_id": user_id,
                "username": username,
                "password": password,
                "server": state.db.get_server_domain(),
                "portal_url": format!("{}/{}?u={}", state.db.get_public_base_url(Some(&headers)), state.db.get_sub_path(), urlencoding::encode(&username)),
                "max_traffic": traffic_display,
                "max_traffic_gb": max_traffic_gb,
                "expire": expire_display,
                "expire_date": expire_date.unwrap_or_default(),
                "remaining_days": rem_days,
                "max_devices": max_devices,
                "note": note,
                "has_proxy": has_proxy,
                "proxy_enabled": has_proxy,
                "proxy_country": if has_proxy { proxy_country } else { String::new() },
            }),
        );
    }

    session.push_flash("success", format!("User '{username}' added successfully!"));
    redirect_resp(&state, &headers, &dash, &session)
}

pub async fn edit_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }
    let ajax = is_ajax(&headers) || input.is_json();
    let dash = prefix_url(&headers, "/");

    let conn = match state.db.open_conn() {
        Ok(c) => c,
        Err(e) => {
            return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": e.to_string() }));
        }
    };
    let user = conn
        .query_row(
            "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE id = ?1",
            params![user_id],
            UserRow::from_row,
        )
        .optional()
        .ok()
        .flatten();
    let Some(user) = user else {
        if ajax {
            return json_resp(StatusCode::NOT_FOUND, json!({ "success": false, "error": "User not found!" }));
        }
        session.push_flash("danger", "User not found!");
        return redirect_resp(&state, &headers, &dash, &session);
    };

    let change_pwd = input.get_str("change_password") == "yes";
    let raw_pwd = input.get_str("password").trim().to_string();
    let (new_password, pwd_changed) = if change_pwd && !raw_pwd.is_empty() {
        if has_bad_pwd_chars(&raw_pwd) {
            let msg = "Password contains invalid characters!";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &dash, &session);
        }
        (raw_pwd, true)
    } else {
        (user.password.clone(), false)
    };

    let raw_traffic = input.get_str("max_traffic_gb");
    let raw_traffic = raw_traffic.trim();
    let (max_traffic_gb, traffic_display) = if raw_traffic.is_empty() {
        (0.0, "Unlimited".to_string())
    } else {
        match raw_traffic.parse::<f64>() {
            Ok(v) if v == 0.0 => (0.0001, "0 GB (Disabled)".to_string()),
            Ok(v) => (v, format!("{v} GB")),
            Err(_) => {
                let disp = if user.max_traffic_gb > 0.0 {
                    format!("{} GB", user.max_traffic_gb)
                } else {
                    "Unlimited".to_string()
                };
                (user.max_traffic_gb, disp)
            }
        }
    };

    let raw_days = input.get_str("duration_days");
    let raw_days = raw_days.trim();
    let (new_expire, expire_display, time_rem, rem_days_val): (Option<String>, String, String, Value) =
        if raw_days.is_empty() {
            (None, "∞ Lifetime".to_string(), "Unlimited".to_string(), json!(""))
        } else {
            match raw_days.parse::<i64>() {
                Ok(0) => {
                    let exp = (Local::now().naive_local() - ChronoDuration::days(1))
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string();
                    (Some(exp), "Expired".to_string(), "Expired".to_string(), json!(0))
                }
                Ok(days_val) => {
                    let exp = (Local::now().naive_local() + ChronoDuration::days(days_val))
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string();
                    (
                        Some(exp),
                        format!("{days_val} Days"),
                        format!("{days_val}d left"),
                        json!(days_val),
                    )
                }
                Err(_) => {
                    let rem = calc_remaining_days(user.expire_date.as_deref());
                    let rem_str = rem.map(|d| d.to_string()).unwrap_or_default();
                    let rem_json = rem.map(|d| json!(d)).unwrap_or_else(|| json!(""));
                    (
                        user.expire_date.clone(),
                        rem_str,
                        time_remaining(user.expire_date.as_deref()),
                        rem_json,
                    )
                }
            }
        };

    let raw_dev = input.get_str("max_devices");
    let raw_dev = raw_dev.trim();
    let max_devices = if raw_dev.is_empty() {
        user.max_devices.clamp(1, 10)
    } else {
        raw_dev.parse::<i64>().unwrap_or(user.max_devices).clamp(1, 10)
    };
    let note = clean_note(&input.get_str("note"));

    let proxy_action = input.get_str("proxy_action").trim().to_ascii_lowercase();
    let raw_proxy = input.get_str("raw_proxy").trim().to_string();
    if proxy_action == "remove" {
        state.db.clear_user_proxy(&conn, user_id);
    } else if proxy_action == "set" && !raw_proxy.is_empty() {
        if !state.proxy.get_status().installed {
            let msg = "Proxy engine is not installed. Please install it from Settings first.";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &dash, &session);
        }
        let cc = input.get_str("proxy_country");
        if let Err(err) = state
            .db
            .save_user_proxy(&conn, user_id, &user.username, &raw_proxy, &cc)
        {
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": err }));
            }
            session.push_flash("danger", err);
            return redirect_resp(&state, &headers, &dash, &session);
        }
    }

    let _ = conn.execute(
        "UPDATE users SET password = ?1, max_traffic_gb = ?2, expire_date = ?3, note = ?4, max_devices = ?5 WHERE id = ?6",
        params![new_password, max_traffic_gb, new_expire, note, max_devices, user_id],
    );
    let p_row: Option<(Option<i64>, Option<i64>, Option<String>)> = conn
        .query_row(
            "SELECT u.proxy_id, p.is_active, p.last_check_country FROM users u LEFT JOIN proxies p ON u.proxy_id = p.id WHERE u.id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten();
    drop(conn);

    let (has_proxy, proxy_enabled, proxy_country) = match p_row {
        Some((Some(_), Some(act), cc)) => (
            true,
            act == 1,
            cc.unwrap_or_default().trim().to_ascii_uppercase(),
        ),
        _ => (false, false, String::new()),
    };

    state.vici.sync_ipsec_secrets(&state.db);
    if proxy_action == "set" || proxy_action == "remove" {
        crate::daemon::sync_network_policies_now(&state);
    }
    if pwd_changed {
        state.vici.disconnect_user_sas(&state.db, &user.username, None);
    } else {
        state
            .vici
            .disconnect_excess_sas(&state.db, &user.username, max_devices, None);
    }
    state.db.invalidate_sse_snapshot();

    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "user_id": user_id,
                "password_changed": pwd_changed,
                "username": user.username,
                "password": new_password,
                "server": state.db.get_server_domain(),
                "portal_url": format!("{}/{}?u={}", state.db.get_public_base_url(Some(&headers)), state.db.get_sub_path(), urlencoding::encode(&user.username)),
                "max_traffic": traffic_display,
                "max_traffic_gb": max_traffic_gb,
                "expire": expire_display,
                "time_remaining": time_rem,
                "expire_date": new_expire.unwrap_or_default(),
                "remaining_days": rem_days_val,
                "max_devices": max_devices,
                "note": note,
                "has_proxy": has_proxy,
                "proxy_enabled": proxy_enabled,
                "proxy_country": proxy_country,
            }),
        );
    }
    session.push_flash(
        "success",
        format!("User '{}' updated successfully!", user.username),
    );
    redirect_resp(&state, &headers, &dash, &session)
}

pub async fn test_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };
    let row = conn
        .query_row(
            "SELECT p.id, p.protocol, p.host, p.port, p.username, p.password FROM users u JOIN proxies p ON u.proxy_id = p.id WHERE u.id = ?1",
            params![user_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    let Some((pid, proto, host, port, uname, pwd)) = row else {
        return json_resp(
            StatusCode::NOT_FOUND,
            json!({ "success": false, "error": "No proxy assigned to this user." }),
        );
    };
    let target_pid = state.db.ensure_exclusive_user_proxy(&conn, user_id).unwrap_or(pid);
    drop(conn);

    let result = tokio::task::spawn_blocking(move || {
        test_proxy_connection(&proto, &host, port, &uname, &pwd, 12)
    })
    .await
    .unwrap_or_else(|e| json!({ "success": false, "error": format!("Test failed: {e}") }));

    let now = now_str();
    if let Ok(conn) = state.db.open_conn() {
        if result.get("success").and_then(|v| v.as_bool()) == Some(true) {
            let cc: String = result
                .get("country")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase()
                .chars()
                .take(2)
                .collect();
            let ip = result.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            let lat = result.get("latency_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let _ = conn.execute(
                "UPDATE proxies SET last_check_status = 'ok', last_check_ip = ?1, last_check_country = ?2, last_check_latency_ms = ?3, last_check_at = ?4 WHERE id = ?5",
                params![ip, cc, lat, now, target_pid],
            );
        } else {
            let err: String = format!(
                "err: {}",
                result
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Failed")
            )
            .chars()
            .take(180)
            .collect();
            let _ = conn.execute(
                "UPDATE proxies SET last_check_status = ?1, last_check_ip = '', last_check_latency_ms = 0, last_check_at = ?2 WHERE id = ?3",
                params![err, now, target_pid],
            );
        }
    }
    state.db.invalidate_sse_snapshot();
    json_resp(StatusCode::OK, result)
}

pub async fn toggle_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };
    let row = conn
        .query_row(
            "SELECT u.proxy_id, p.is_active FROM users u JOIN proxies p ON u.proxy_id = p.id WHERE u.id = ?1",
            params![user_id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        )
        .optional()
        .ok()
        .flatten();
    let Some((pid, active)) = row else {
        return json_resp(
            StatusCode::NOT_FOUND,
            json!({ "success": false, "error": "No proxy assigned to this user." }),
        );
    };
    let new_state = if active == 1 { 0 } else { 1 };
    if new_state == 1 && !state.proxy.get_status().installed {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Proxy engine is not installed. Please install it from Settings first." }),
        );
    }
    let target_pid = state.db.ensure_exclusive_user_proxy(&conn, user_id).unwrap_or(pid);
    let _ = conn.execute(
        "UPDATE proxies SET is_active = ?1 WHERE id = ?2",
        params![new_state, target_pid],
    );
    drop(conn);
    crate::daemon::sync_network_policies_now(&state);
    state.db.invalidate_sse_snapshot();
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "user_id": user_id,
            "has_proxy": true,
            "proxy_enabled": new_state == 1
        }),
    )
}

pub async fn remove_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };
    let exists: Option<i64> = conn
        .query_row("SELECT id FROM users WHERE id = ?1", params![user_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    if exists.is_none() {
        return json_resp(StatusCode::NOT_FOUND, json!({ "success": false, "error": "User not found." }));
    }
    state.db.clear_user_proxy(&conn, user_id);
    drop(conn);
    crate::daemon::sync_network_policies_now(&state);
    state.db.invalidate_sse_snapshot();
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "user_id": user_id, "has_proxy": false, "proxy_enabled": false }),
    )
}

pub async fn toggle_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }
    let ajax = is_ajax(&headers) || input.is_json();
    let dash = prefix_url(&headers, "/");

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };
    let user: Option<(String, i64)> = conn
        .query_row(
            "SELECT username, COALESCE(is_active, 0) FROM users WHERE id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((username, is_act)) = user else {
        if ajax {
            return json_resp(StatusCode::NOT_FOUND, json!({ "success": false, "error": "User not found!" }));
        }
        session.push_flash("danger", "User not found!");
        return redirect_resp(&state, &headers, &dash, &session);
    };
    let new_state = if is_act == 1 { 0 } else { 1 };
    let inact: Option<String> = if new_state == 0 { Some(now_str()) } else { None };
    let _ = conn.execute(
        "UPDATE users SET is_active = ?1, inactive_since = ?2 WHERE id = ?3",
        params![new_state, inact, user_id],
    );
    drop(conn);

    state.vici.sync_ipsec_secrets(&state.db);
    if new_state == 0 {
        state.vici.disconnect_user_sas(&state.db, &username, None);
    }
    state.vici.invalidate_online_cache(&state.db);

    let status_str = if new_state == 1 { "Enabled" } else { "Disabled" };
    let msg = format!("User '{username}' is now {status_str}.");
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "user_id": user_id,
                "is_active": new_state,
                "username": username,
                "message": msg
            }),
        );
    }
    session.push_flash("info", msg);
    redirect_resp(&state, &headers, &dash, &session)
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }
    let ajax = is_ajax(&headers) || input.is_json();
    let dash = prefix_url(&headers, "/");

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };
    let username: Option<String> = conn
        .query_row("SELECT username FROM users WHERE id = ?1", params![user_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    let Some(username) = username else {
        if ajax {
            return json_resp(StatusCode::NOT_FOUND, json!({ "success": false, "error": "User not found!" }));
        }
        session.push_flash("danger", "User not found!");
        return redirect_resp(&state, &headers, &dash, &session);
    };
    state.db.clear_user_proxy(&conn, user_id);
    let _ = conn.execute("DELETE FROM users WHERE id = ?1", params![user_id]);
    drop(conn);

    state.vici.sync_ipsec_secrets(&state.db);
    state.vici.disconnect_user_sas(&state.db, &username, None);
    state.db.invalidate_sse_snapshot();

    let msg = format!("User '{username}' deleted successfully!");
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({ "success": true, "user_id": user_id, "username": username, "message": msg }),
        );
    }
    session.push_flash("warning", msg);
    redirect_resp(&state, &headers, &dash, &session)
}

pub async fn reset_user_traffic(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }
    let ajax = is_ajax(&headers) || input.is_json();
    let dash = prefix_url(&headers, "/");

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };
    let username: Option<String> = conn
        .query_row("SELECT username FROM users WHERE id = ?1", params![user_id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    let Some(username) = username else {
        if ajax {
            return json_resp(StatusCode::NOT_FOUND, json!({ "success": false, "error": "User not found!" }));
        }
        session.push_flash("danger", "User not found!");
        return redirect_resp(&state, &headers, &dash, &session);
    };
    let _ = conn.execute("UPDATE users SET used_traffic_bytes = 0 WHERE id = ?1", params![user_id]);
    drop(conn);
    state.vici.invalidate_online_cache(&state.db);

    let msg = format!("Traffic usage for user '{username}' has been reset to 0.");
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({ "success": true, "user_id": user_id, "username": username, "message": msg }),
        );
    }
    session.push_flash("success", msg);
    redirect_resp(&state, &headers, &dash, &session)
}

pub async fn api_test_raw_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }
    let raw_proxy = input.get_str("raw_proxy");
    let parsed = match parse_proxy_input(&raw_proxy, "socks5") {
        Ok(p) => p,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": e })),
    };
    let res = tokio::task::spawn_blocking(move || {
        test_proxy_connection(
            &parsed.protocol,
            &parsed.host,
            parsed.port as i64,
            &parsed.username,
            &parsed.password,
            12,
        )
    })
    .await
    .unwrap_or_else(|e| json!({ "success": false, "error": format!("Test failed: {e}") }));
    json_resp(StatusCode::OK, res)
}

pub fn _unused_format_bytes_guard() {
    let _ = format_bytes_val(0);
}
