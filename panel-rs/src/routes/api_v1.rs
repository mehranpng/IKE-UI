use crate::backup::{
    build_users_backup, execute_users_restore, has_valid_sqlite_ext, validate_uploaded_sqlite_db,
};
use crate::config::{APP_VERSION, MAX_UPLOAD_SIZE};
use crate::db::UserRow;
use crate::metrics::{format_bytes_val, now_i64, now_str};
use crate::proxy::{parse_proxy_input, test_proxy_connection};
use crate::routes::{
    api_error, json_resp, peer_ip_from_ext, read_multipart_file_and_fields, require_api_key,
};
use crate::state::AppState;
use crate::updater::{check_for_updates, run_panel_update};
use axum::body::{Body, Bytes};
use axum::extract::{Multipart, Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{Duration as ChronoDuration, Local};
use regex::Regex;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

fn api_user_by_id(state: &AppState, user_id: i64) -> Option<UserRow> {
    let conn = state.db.open_conn().ok()?;
    conn.query_row(
        "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE id = ?1",
        params![user_id],
        UserRow::from_row,
    )
    .optional()
    .ok()
    .flatten()
}

fn api_user_payload(
    state: &AppState,
    user: &UserRow,
    include_password: bool,
    headers: &HeaderMap,
) -> Value {
    let online = state.vici.get_online_users(&state.db, 1.5);
    let pmap = state.db.get_proxies_map(None);
    let mut payload = state.format_user_payload(user, &online, &pmap, Some(headers));
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "portal_url".to_string(),
            Value::String(format!(
                "{}/{}?u={}",
                state.db.get_public_base_url(Some(headers)),
                state.db.get_sub_path(),
                urlencoding::encode(&user.username)
            )),
        );
        if include_password {
            obj.insert("password".to_string(), Value::String(user.password.clone()));
        } else {
            obj.remove("password");
        }
    }
    payload
}

fn parse_json_obj(body: &Bytes) -> Value {
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}))
}

fn parse_user_values(
    data: &Value,
    existing: Option<&UserRow>,
) -> Result<(String, String, f64, Option<String>, String, i64), String> {
    let get_s = |k: &str| -> Option<String> {
        data.get(k).and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Null => None,
            other => Some(other.to_string()),
        })
    };

    let username = get_s("username")
        .unwrap_or_else(|| existing.map(|u| u.username.clone()).unwrap_or_default())
        .trim()
        .to_string();
    let password = get_s("password")
        .unwrap_or_else(|| existing.map(|u| u.password.clone()).unwrap_or_default())
        .trim()
        .to_string();
    let note_raw = get_s("note")
        .unwrap_or_else(|| existing.map(|u| u.note.clone()).unwrap_or_default())
        .trim()
        .to_string();

    let traffic: f64 = match data.get("max_traffic_gb") {
        Some(v) if !v.is_null() => {
            let n = match v {
                Value::Number(num) => num.as_f64(),
                Value::String(s) => {
                    if s.trim().is_empty() {
                        Some(0.0)
                    } else {
                        s.trim().parse().ok()
                    }
                }
                _ => None,
            };
            match n {
                Some(x) if x >= 0.0 => x,
                _ => return Err("max_traffic_gb must be a non-negative number.".into()),
            }
        }
        _ => existing.map(|u| u.max_traffic_gb).unwrap_or(0.0),
    };

    let max_devices: i64 = match data.get("max_devices") {
        Some(v) if !v.is_null() => {
            let n = match v {
                Value::Number(num) => num.as_i64(),
                Value::String(s) => s.trim().parse().ok(),
                _ => None,
            };
            match n {
                Some(x) => x.clamp(1, 10),
                None => return Err("max_devices must be an integer between 1 and 10.".into()),
            }
        }
        _ => existing.map(|u| u.max_devices.clamp(1, 10)).unwrap_or(10),
    };

    let expire_date: Option<String> = if data.get("duration_days").is_none() && existing.is_some() {
        existing.unwrap().expire_date.clone()
    } else if matches!(data.get("duration_days"), Some(Value::Null)) && existing.is_some() {
        existing.unwrap().expire_date.clone()
    } else {
        let dur: i64 = match data.get("duration_days") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| "duration_days must be a non-negative integer.".to_string())?,
            Some(Value::String(s)) if s.trim().is_empty() => 0,
            Some(Value::String(s)) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| "duration_days must be a non-negative integer.".to_string())?,
            _ => return Err("duration_days must be a non-negative integer.".into()),
        };
        if dur < 0 {
            return Err("duration_days must be a non-negative integer.".into());
        }
        if dur == 0 {
            None
        } else {
            Some(
                (Local::now().naive_local() + ChronoDuration::days(dur))
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string(),
            )
        }
    };

    if username.is_empty() || (existing.is_none() && password.is_empty()) {
        return Err("username and password are required.".into());
    }
    if existing.is_some() && data.get("password").is_some() && password.is_empty() {
        return Err("password cannot be empty.".into());
    }
    if username.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        || password.chars().any(|c| {
            matches!(
                c,
                '\r' | '\n' | '\0' | '<' | '>' | '"' | '\'' | '`' | '$' | '\\'
            )
        })
    {
        return Err("username and password contain invalid characters.".into());
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_@.-]+$").unwrap());
    if !re.is_match(&username) {
        return Err("username can only contain alphanumeric characters, _, -, ., and @.".into());
    }
    if username.len() > 128 || password.len() > 256 {
        return Err("username or password is too long.".into());
    }
    let note: String = note_raw
        .chars()
        .filter(|&c| c != '<' && c != '>')
        .take(250)
        .collect::<String>()
        .trim()
        .to_string();

    Ok((username, password, traffic, expire_date, note, max_devices))
}

pub async fn ping(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Err(r) = require_api_key(&state, &headers, &peer_ip_from_ext(&ext), "/api/v1/ping") {
        return r;
    }
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "message": "pong",
            "timestamp": now_i64(),
            "server_time": now_str()
        }),
    )
}

pub async fn stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Err(r) = require_api_key(&state, &headers, &peer_ip_from_ext(&ext), "/api/v1/stats") {
        return r;
    }
    let Ok(conn) = state.db.open_conn() else {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
    };
    let (total_accounts, active_users, total_bytes): (i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0), COALESCE(SUM(used_traffic_bytes), 0) FROM users",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap_or((0, 0, 0));
    let active_names: HashSet<String> = conn
        .prepare("SELECT username FROM users WHERE is_active = 1")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(0))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let all_time_bytes = state.db.get_all_time_traffic_bytes(Some(&conn));
    let online = state.vici.get_online_users(&state.db, 1.5);
    let online_users = online.keys().filter(|u| active_names.contains(*u)).count();

    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "version": APP_VERSION,
            "stats": {
                "total_accounts": total_accounts,
                "active_users": active_users,
                "online_users": online_users,
                "total_consumption_bytes": total_bytes,
                "total_consumption": format_bytes_val(total_bytes),
                "all_time_consumption_bytes": all_time_bytes,
                "all_time_consumption": format_bytes_val(all_time_bytes),
            },
            "system": state.metrics.get_metrics(1.5),
        }),
    )
}

pub async fn list_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Query(qparams): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = require_api_key(&state, &headers, &peer_ip_from_ext(&ext), "/api/v1/users") {
        return r;
    }
    let page = match qparams.get("page") {
        None => 1i64,
        Some(s) => match s.parse::<i64>() {
            Ok(p) => p.max(1),
            Err(_) => return api_error("page and per_page must be integers.", StatusCode::BAD_REQUEST),
        },
    };
    let per_page = match qparams.get("per_page") {
        None => 25i64,
        Some(s) => match s.parse::<i64>() {
            Ok(p) => p.clamp(1, 100),
            Err(_) => return api_error("page and per_page must be integers.", StatusCode::BAD_REQUEST),
        },
    };
    let q = qparams.get("q").map(|s| s.trim()).unwrap_or("");
    let Ok(conn) = state.db.open_conn() else {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
    };

    let (total, users): (i64, Vec<UserRow>) = if !q.is_empty() {
        let like = format!("%{}%", q.to_ascii_lowercase());
        let tot = conn
            .query_row(
                "SELECT COUNT(*) FROM users WHERE LOWER(username) LIKE ?1 OR LOWER(COALESCE(note, '')) LIKE ?2",
                params![like, like],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let list = conn
            .prepare("SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE LOWER(username) LIKE ?1 OR LOWER(COALESCE(note, '')) LIKE ?2 ORDER BY id DESC LIMIT ?3 OFFSET ?4")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![like, like, per_page, (page - 1) * per_page], UserRow::from_row)
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        (tot, list)
    } else {
        let tot = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap_or(0);
        let list = conn
            .prepare("SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users ORDER BY id DESC LIMIT ?1 OFFSET ?2")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![per_page, (page - 1) * per_page], UserRow::from_row)
                    .ok()
                    .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        (tot, list)
    };

    let payloads: Vec<Value> = users
        .iter()
        .map(|u| api_user_payload(&state, u, false, &headers))
        .collect();
    let total_pages = ((total + per_page - 1) / per_page).max(1);
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "users": payloads,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total,
                "total_pages": total_pages
            }
        }),
    )
}

pub async fn get_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "user": api_user_payload(&state, &user, false, &headers) }),
    )
}

pub async fn add_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(&state, &headers, &peer_ip_from_ext(&ext), "/api/v1/users") {
        return r;
    }
    let data = parse_json_obj(&body);
    let (username, password, traffic, expire_date, note, max_devices) =
        match parse_user_values(&data, None) {
            Ok(v) => v,
            Err(e) => return api_error(&e, StatusCode::BAD_REQUEST),
        };
    let raw_proxy = data
        .get("raw_proxy")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let proxy_country: String = data
        .get("proxy_country")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase()
        .chars()
        .take(2)
        .collect();

    if !raw_proxy.is_empty() {
        if !state.proxy.get_status().installed {
            return api_error(
                "Proxy engine is not installed. Install it first via Settings or POST /api/v1/proxy/engine/install.",
                StatusCode::BAD_REQUEST,
            );
        }
        if let Err(err) = parse_proxy_input(&raw_proxy, "socks5") {
            return api_error(&err, StatusCode::BAD_REQUEST);
        }
    }

    let mut conn = match state.db.open_conn() {
        Ok(c) => c,
        Err(_) => return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR),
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
        return api_error(&format!("User '{username}' already exists."), StatusCode::CONFLICT);
    }

    let tx = match conn.transaction() {
        Ok(t) => t,
        Err(_) => return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR),
    };
    if tx
        .execute(
            "INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, max_devices, proxy_id)
             VALUES (?1,?2,?3,0,?4,?5,1,?6,NULL,?7,NULL)",
            params![username, password, traffic, now_str(), expire_date, note, max_devices],
        )
        .is_err()
    {
        return api_error(&format!("User '{username}' already exists."), StatusCode::CONFLICT);
    }
    let user_id = tx.last_insert_rowid();
    if !raw_proxy.is_empty() {
        if let Err(err) = state
            .db
            .save_user_proxy(&tx, user_id, &username, &raw_proxy, &proxy_country)
        {
            return api_error(&err, StatusCode::BAD_REQUEST);
        }
    }
    if tx.commit().is_err() {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
    }
    drop(conn);

    state.vici.sync_ipsec_secrets(&state.db);
    state.db.invalidate_sse_snapshot();
    let user = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::CREATED,
        json!({ "success": true, "user": api_user_payload(&state, &user, true, &headers) }),
    )
}

pub async fn edit_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    let data = parse_json_obj(&body);
    let (username, password, traffic, expire_date, note, max_devices) =
        match parse_user_values(&data, Some(&user)) {
            Ok(v) => v,
            Err(e) => return api_error(&e, StatusCode::BAD_REQUEST),
        };
    if !username.eq_ignore_ascii_case(&user.username) {
        return api_error(
            "Username cannot be changed; create a new user instead.",
            StatusCode::BAD_REQUEST,
        );
    }

    let mut is_active = user.is_active;
    let mut inactive_since = user.inactive_since.clone();
    if let Some(act_val) = data.get("is_active") {
        let on = match act_val {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
            Value::String(s) => !matches!(s.trim().to_ascii_lowercase().as_str(), "" | "0" | "false"),
            _ => false,
        };
        is_active = if on { 1 } else { 0 };
        if is_active == 0 {
            if inactive_since.as_deref().unwrap_or("").trim().is_empty() {
                inactive_since = Some(now_str());
            }
        } else {
            inactive_since = None;
        }
    }

    let Ok(conn) = state.db.open_conn() else {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut proxy_changed = false;
    let remove_proxy = data.get("remove_proxy").and_then(|v| v.as_bool()) == Some(true);
    let raw_proxy = data
        .get("raw_proxy")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    if remove_proxy {
        state.db.clear_user_proxy(&conn, user_id);
        proxy_changed = true;
    } else if !raw_proxy.is_empty() {
        if !state.proxy.get_status().installed {
            return api_error(
                "Proxy engine is not installed. Install it first via Settings or POST /api/v1/proxy/engine/install.",
                StatusCode::BAD_REQUEST,
            );
        }
        let cc = data
            .get("proxy_country")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Err(err) = state
            .db
            .save_user_proxy(&conn, user_id, &user.username, &raw_proxy, cc)
        {
            return api_error(&err, StatusCode::BAD_REQUEST);
        }
        proxy_changed = true;
    }

    if let Some(pe_val) = data.get("proxy_enabled") {
        if !remove_proxy {
            let want = pe_val.as_bool().unwrap_or(false);
            let pid: Option<i64> = conn
                .query_row("SELECT proxy_id FROM users WHERE id = ?1", params![user_id], |r| r.get(0))
                .optional()
                .ok()
                .flatten()
                .flatten();
            let Some(pid) = pid else {
                return api_error("No proxy assigned to this user.", StatusCode::BAD_REQUEST);
            };
            if want && !state.proxy.get_status().installed {
                return api_error(
                    "Proxy engine is not installed. Install it first via Settings or POST /api/v1/proxy/engine/install.",
                    StatusCode::BAD_REQUEST,
                );
            }
            let target_pid = state.db.ensure_exclusive_user_proxy(&conn, user_id).unwrap_or(pid);
            let _ = conn.execute(
                "UPDATE proxies SET is_active = ?1 WHERE id = ?2",
                params![if want { 1 } else { 0 }, target_pid],
            );
            proxy_changed = true;
        }
    }

    let _ = conn.execute(
        "UPDATE users SET password = ?1, max_traffic_gb = ?2, expire_date = ?3, note = ?4, max_devices = ?5, is_active = ?6, inactive_since = ?7 WHERE id = ?8",
        params![
            password,
            traffic,
            expire_date,
            note,
            max_devices,
            is_active,
            inactive_since,
            user_id
        ],
    );
    drop(conn);

    state.vici.sync_ipsec_secrets(&state.db);
    if proxy_changed {
        crate::daemon::sync_network_policies_now(&state);
    }
    let pwd_changed = password != user.password;
    if pwd_changed || is_active == 0 {
        state.vici.disconnect_user_sas(&state.db, &user.username, None);
    } else {
        state
            .vici
            .disconnect_excess_sas(&state.db, &user.username, max_devices, None);
    }
    state.db.invalidate_sse_snapshot();
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "user": api_user_payload(&state, &updated, pwd_changed, &headers) }),
    )
}

pub async fn change_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/password"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    let data = parse_json_obj(&body);
    let password = data
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if password.is_empty() {
        return api_error("password is required.", StatusCode::BAD_REQUEST);
    }
    if password.len() > 256 {
        return api_error("password is too long.", StatusCode::BAD_REQUEST);
    }
    if password.chars().any(|c| {
        matches!(
            c,
            '\r' | '\n' | '\0' | '<' | '>' | '"' | '\'' | '`' | '$' | '\\'
        )
    }) {
        return api_error("password contains invalid characters.", StatusCode::BAD_REQUEST);
    }
    if let Ok(conn) = state.db.open_conn() {
        let _ = conn.execute(
            "UPDATE users SET password = ?1 WHERE id = ?2",
            params![password, user_id],
        );
    }
    state.vici.sync_ipsec_secrets(&state.db);
    state.vici.disconnect_user_sas(&state.db, &user.username, None);
    state.db.invalidate_sse_snapshot();
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "user": api_user_payload(&state, &updated, true, &headers) }),
    )
}

pub async fn change_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/status"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    let data = parse_json_obj(&body);
    let Some(act_val) = data.get("is_active") else {
        return api_error("is_active is required.", StatusCode::BAD_REQUEST);
    };
    let is_active = match act_val {
        Value::Bool(b) => if *b { 1 } else { 0 },
        Value::Number(n) => if n.as_i64().unwrap_or(0) != 0 { 1 } else { 0 },
        Value::String(s) => if matches!(s.trim().to_ascii_lowercase().as_str(), "" | "0" | "false") { 0 } else { 1 },
        _ => 0,
    };
    if let Ok(conn) = state.db.open_conn() {
        if is_active == 0 {
            let _ = conn.execute(
                "UPDATE users SET is_active = 0, inactive_since = COALESCE(NULLIF(inactive_since, ''), ?1) WHERE id = ?2",
                params![now_str(), user_id],
            );
        } else {
            let _ = conn.execute(
                "UPDATE users SET is_active = 1, inactive_since = NULL WHERE id = ?1",
                params![user_id],
            );
        }
    }
    state.vici.sync_ipsec_secrets(&state.db);
    if is_active == 0 {
        state.vici.disconnect_user_sas(&state.db, &user.username, None);
    }
    state.vici.invalidate_online_cache(&state.db);
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "user": api_user_payload(&state, &updated, false, &headers) }),
    )
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    if let Ok(conn) = state.db.open_conn() {
        state.db.clear_user_proxy(&conn, user_id);
        let _ = conn.execute("DELETE FROM users WHERE id = ?1", params![user_id]);
    }
    state.vici.sync_ipsec_secrets(&state.db);
    state.vici.disconnect_user_sas(&state.db, &user.username, None);
    state.db.invalidate_sse_snapshot();
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "message": format!("User '{}' deleted.", user.username) }),
    )
}

pub async fn reset_traffic(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/reset-traffic"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    if let Ok(conn) = state.db.open_conn() {
        let _ = conn.execute("UPDATE users SET used_traffic_bytes = 0 WHERE id = ?1", params![user_id]);
    }
    state.vici.invalidate_online_cache(&state.db);
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "message": format!("Traffic usage for user '{}' has been reset to 0.", user.username),
            "user": api_user_payload(&state, &updated, false, &headers)
        }),
    )
}

pub async fn proxy_engine(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/proxy/engine",
    ) {
        return r;
    }
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "engine": state.proxy.get_status() }),
    )
}

pub async fn proxy_engine_install(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/proxy/engine/install",
    ) {
        return r;
    }
    match state.proxy.install_sing_box_binary().await {
        Ok(msg) => json_resp(
            StatusCode::OK,
            json!({ "success": true, "message": msg, "engine": state.proxy.get_status() }),
        ),
        Err(msg) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "message": msg, "engine": state.proxy.get_status() }),
        ),
    }
}

pub async fn test_raw_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/proxy/test",
    ) {
        return r;
    }
    let data = parse_json_obj(&body);
    let raw = data.get("raw_proxy").and_then(|v| v.as_str()).unwrap_or("");
    let parsed = match parse_proxy_input(raw, "socks5") {
        Ok(p) => p,
        Err(e) => return api_error(&e, StatusCode::BAD_REQUEST),
    };
    let result = tokio::task::spawn_blocking(move || {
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
    let code = if result.get("success").and_then(|v| v.as_bool()) == Some(true) {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    json_resp(code, result)
}

pub async fn set_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/proxy"),
    ) {
        return r;
    }
    let Some(user) = api_user_by_id(&state, user_id) else {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    };
    if !state.proxy.get_status().installed {
        return api_error(
            "Proxy engine is not installed. Install it first via POST /api/v1/proxy/engine/install.",
            StatusCode::BAD_REQUEST,
        );
    }
    let data = parse_json_obj(&body);
    let raw = data
        .get("raw_proxy")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if raw.is_empty() {
        return api_error("raw_proxy is required.", StatusCode::BAD_REQUEST);
    }
    let cc = data
        .get("proxy_country")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Ok(conn) = state.db.open_conn() else {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
    };
    if let Err(e) = state
        .db
        .save_user_proxy(&conn, user_id, &user.username, raw, cc)
    {
        return api_error(&e, StatusCode::BAD_REQUEST);
    }
    drop(conn);
    crate::daemon::sync_network_policies_now(&state);
    state.db.invalidate_sse_snapshot();
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "user": api_user_payload(&state, &updated, false, &headers) }),
    )
}

pub async fn test_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/proxy/test"),
    ) {
        return r;
    }
    if api_user_by_id(&state, user_id).is_none() {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    }
    let Ok(conn) = state.db.open_conn() else {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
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
        return api_error("No proxy assigned to this user.", StatusCode::NOT_FOUND);
    };
    let target_pid = state.db.ensure_exclusive_user_proxy(&conn, user_id).unwrap_or(pid);
    drop(conn);

    let result = tokio::task::spawn_blocking(move || {
        test_proxy_connection(&proto, &host, port, &uname, &pwd, 12)
    })
    .await
    .unwrap_or_else(|e| json!({ "success": false, "error": format!("Test failed: {e}") }));

    let ok = result.get("success").and_then(|v| v.as_bool()) == Some(true);
    let now = now_str();
    if let Ok(conn) = state.db.open_conn() {
        if ok {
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
                result.get("error").and_then(|v| v.as_str()).unwrap_or("Failed")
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
    json_resp(if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST }, result)
}

pub async fn toggle_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/proxy/toggle"),
    ) {
        return r;
    }
    if api_user_by_id(&state, user_id).is_none() {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    }
    let data = parse_json_obj(&body);
    let Ok(conn) = state.db.open_conn() else {
        return api_error("Database error.", StatusCode::INTERNAL_SERVER_ERROR);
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
    let Some((pid, cur_active)) = row else {
        return api_error("No proxy assigned to this user.", StatusCode::NOT_FOUND);
    };
    let new_state = match data.get("enabled").and_then(|v| v.as_bool()) {
        Some(b) => if b { 1 } else { 0 },
        None => if cur_active == 1 { 0 } else { 1 },
    };
    if new_state == 1 && !state.proxy.get_status().installed {
        return api_error(
            "Proxy engine is not installed. Install it first via POST /api/v1/proxy/engine/install.",
            StatusCode::BAD_REQUEST,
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
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "user_id": user_id,
            "has_proxy": true,
            "proxy_enabled": new_state == 1,
            "user": api_user_payload(&state, &updated, false, &headers)
        }),
    )
}

pub async fn remove_user_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(user_id): Path<i64>,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        &format!("/api/v1/users/{user_id}/proxy"),
    ) {
        return r;
    }
    if api_user_by_id(&state, user_id).is_none() {
        return api_error("User not found.", StatusCode::NOT_FOUND);
    }
    if let Ok(conn) = state.db.open_conn() {
        state.db.clear_user_proxy(&conn, user_id);
    }
    crate::daemon::sync_network_policies_now(&state);
    state.db.invalidate_sse_snapshot();
    let updated = api_user_by_id(&state, user_id).unwrap();
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "user_id": user_id,
            "has_proxy": false,
            "proxy_enabled": false,
            "user": api_user_payload(&state, &updated, false, &headers)
        }),
    )
}

pub async fn system_update_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/system/update/check",
    ) {
        return r;
    }
    let force = q
        .get("force")
        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let res = check_for_updates(&state.db, force).await;
    json_resp(
        StatusCode::OK,
        serde_json::to_value(res).unwrap_or_else(|_| json!({ "success": false })),
    )
}

pub async fn system_update_trigger(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    body: Bytes,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/system/update",
    ) {
        return r;
    }
    let data = parse_json_obj(&body);
    let force = data.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let info = check_for_updates(&state.db, false).await;
    if !info.update_available && !force {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": format!("You are already running the latest version (v{APP_VERSION}).") }),
        );
    }
    match run_panel_update(&state.db) {
        Ok(_) => json_resp(
            StatusCode::ACCEPTED,
            json!({
                "success": true,
                "message": "Stable update process initiated in background.",
                "current_version": APP_VERSION,
                "target_version": info.latest_version,
                "target_commit": info.latest_commit,
            }),
        ),
        Err(msg) => json_resp(StatusCode::CONFLICT, json!({ "success": false, "error": msg })),
    }
}

pub async fn backup_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/backup/users",
    ) {
        return r;
    }
    match build_users_backup(&state.db) {
        Ok((data, fname)) => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/x-sqlite3")
            .header(
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{fname}\""),
            )
            .body(Body::from(data))
            .unwrap(),
        Err(_) => api_error("Could not create users backup.", StatusCode::INTERNAL_SERVER_ERROR),
    }
}

pub async fn restore_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    mp: Multipart,
) -> Response {
    if let Err(r) = require_api_key(
        &state,
        &headers,
        &peer_ip_from_ext(&ext),
        "/api/v1/restore/users",
    ) {
        return r;
    }
    let (file_opt, _) = read_multipart_file_and_fields(mp).await;
    let Some((fname, bytes)) = file_opt else {
        return api_error(
            "No backup file uploaded. Please provide a valid database file in 'backup_file' or 'file'.",
            StatusCode::BAD_REQUEST,
        );
    };
    if !has_valid_sqlite_ext(&fname) {
        return api_error(
            "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed.",
            StatusCode::BAD_REQUEST,
        );
    }
    if bytes.len() > MAX_UPLOAD_SIZE {
        return api_error(
            "Database file exceeds maximum size of 50MB.",
            StatusCode::BAD_REQUEST,
        );
    }
    let users = match validate_uploaded_sqlite_db(&bytes, Some(&fname)) {
        Ok(u) => u,
        Err(e) => return api_error(&e, StatusCode::BAD_REQUEST),
    };
    let count = users.len();
    match execute_users_restore(&state.db, &state.vici, &users) {
        Ok(_) => json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "message": format!("Successfully restored {count} users!"),
                "restored_count": count
            }),
        ),
        Err(e) => api_error(&format!("Database restore failed: {e}"), StatusCode::INTERNAL_SERVER_ERROR),
    }
}
