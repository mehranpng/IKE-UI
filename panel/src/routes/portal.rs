use crate::auth::{constant_time_eq_str, sha256_hex, verify_admin_csrf, SessionData};
use crate::config::SUB_SESSION_LIFETIME;
use crate::db::UserRow;
use crate::firewall::{dns_shield_ip, normalize_dns_shield};
use crate::metrics::now_i64;
use crate::ratelimit::{get_client_ip, sub_login_key, sub_session_key};
use crate::routes::{
    html_resp, is_ajax, json_resp, json_resp_with_session, load_session, parse_body_input,
    peer_ip_from_ext, rate_limit_resp, redirect_resp, request_host, script_root,
};
use crate::state::AppState;
use crate::templates::render_template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Extensions, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use minijinja::context;
use rusqlite::{params, OptionalExtension};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

fn check_portal_allowed(state: &AppState, headers: &HeaderMap, portal_slug: &str) -> bool {
    if !script_root(headers).is_empty() {
        return false;
    }
    if portal_slug != state.db.get_sub_path() {
        return false;
    }
    state.db.get_system_config("sub_portal_enabled", "1") == "1"
}

fn verify_sub_session(
    state: &AppState,
    headers: &HeaderMap,
    session: &mut SessionData,
    portal_slug: &str,
) -> Result<UserRow, Response> {
    let ajax = is_ajax(headers);
    let sub_url = format!("/{portal_slug}");
    let (sub_id, sub_user, sub_hash) = match (
        session.sub_logged_in,
        session.sub_user_id,
        session.sub_username.clone(),
        session.sub_auth_hash.clone(),
    ) {
        (Some(true), Some(id), Some(u), Some(h)) if !u.is_empty() && !h.is_empty() => (id, u, h),
        _ => {
            session.clear_sub();
            if ajax {
                return Err(json_resp_with_session(
                    state,
                    headers,
                    StatusCode::UNAUTHORIZED,
                    json!({ "success": false, "error": "Unauthorized or session expired", "redirect": sub_url }),
                    session,
                ));
            }
            return Err(redirect_resp(state, headers, &sub_url, session));
        }
    };

    let now = now_i64();
    let lt = session.sub_login_time.unwrap_or(0);
    if lt > 0 && (now - lt) > SUB_SESSION_LIFETIME {
        session.clear_sub();
        let target = format!("/{portal_slug}?u={}", urlencoding::encode(&sub_user));
        let msg = "Your session has expired (3-day limit). Please sign in again.";
        if ajax {
            return Err(json_resp_with_session(
                state,
                headers,
                StatusCode::UNAUTHORIZED,
                json!({ "success": false, "error": msg, "redirect": target }),
                session,
            ));
        }
        session.push_flash("warning", msg);
        return Err(redirect_resp(state, headers, &target, session));
    }

    let user_opt = state.db.open_conn().ok().and_then(|conn| {
        conn.query_row(
            "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE id = ?1",
            params![sub_id],
            UserRow::from_row,
        )
        .optional()
        .ok()
        .flatten()
    });

    if let Some(u) = user_opt {
        let expected = sha256_hex(&u.password);
        if u.username == sub_user && constant_time_eq_str(&expected, &sub_hash) {
            return Ok(u);
        }
    }

    session.clear_sub();
    let target = format!("/{portal_slug}?u={}", urlencoding::encode(&sub_user));
    let msg = "Account credentials were changed. Please sign in again.";
    if ajax {
        return Err(json_resp_with_session(
            state,
            headers,
            StatusCode::UNAUTHORIZED,
            json!({ "success": false, "error": msg, "redirect": target }),
            session,
        ));
    }
    session.push_flash("warning", msg);
    Err(redirect_resp(state, headers, &target, session))
}

pub async fn sub_portal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(portal_slug): Path<String>,
    Query(qparams): Query<HashMap<String, String>>,
) -> Response {
    if !check_portal_allowed(&state, &headers, &portal_slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut session = load_session(&state, &headers);
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));
    let skey = sub_session_key(
        session.sub_logged_in == Some(true),
        session.sub_user_id,
        &ip,
    );
    let prefilled = qparams
        .get("u")
        .or_else(|| qparams.get("username"))
        .or_else(|| qparams.get("user"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    if !state.limiter.check(&skey, 60, Duration::from_secs(60))
        || !state
            .limiter
            .check(&format!("sub_portal_ip:{ip}"), 180, Duration::from_secs(60))
    {
        return rate_limit_resp(&state, &headers, &mut session, true, &prefilled);
    }

    let mut is_valid = false;
    let mut user_data = None;
    if session.sub_logged_in == Some(true) {
        if let (Some(sub_id), Some(sub_user), Some(sub_hash)) = (
            session.sub_user_id,
            session.sub_username.clone(),
            session.sub_auth_hash.clone(),
        ) {
            let lt = session.sub_login_time.unwrap_or(0);
            if lt > 0 && (now_i64() - lt) <= SUB_SESSION_LIFETIME {
                if let Ok(conn) = state.db.open_conn() {
                    let row = conn
                        .query_row(
                            "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE id = ?1",
                            params![sub_id],
                            UserRow::from_row,
                        )
                        .optional()
                        .ok()
                        .flatten();
                    if let Some(u) = row {
                        if u.username == sub_user
                            && constant_time_eq_str(&sha256_hex(&u.password), &sub_hash)
                        {
                            let pmap = state.db.get_proxies_map(Some(&conn));
                            let online = state.vici.get_online_users(&state.db, 1.5);
                            user_data = Some(state.format_user_payload(
                                &u,
                                &online,
                                &pmap,
                                Some(&headers),
                            ));
                            is_valid = true;
                        }
                    }
                }
            }
        }
    }

    if !is_valid {
        session.clear_sub();
        let flashes = session.take_flashes();
        let globals = state.inject_globals(&session.ensure_csrf_token(), "", "", flashes);
        let html = render_template(
            &state.templates,
            "sub.html",
            globals,
            context! {
                is_logged_in => false,
                prefilled_username => prefilled,
                server_domain => state.db.get_server_domain(),
            },
        )
        .unwrap_or_else(|e| e);
        return html_resp(&state, &headers, StatusCode::OK, html, &session);
    }

    let flashes = session.take_flashes();
    let globals = state.inject_globals(&session.ensure_csrf_token(), "", "", flashes);
    let html = render_template(
        &state.templates,
        "sub.html",
        globals,
        context! {
            is_logged_in => true,
            user => user_data.unwrap(),
            server_domain => state.db.get_server_domain(),
        },
    )
    .unwrap_or_else(|e| e);
    html_resp(&state, &headers, StatusCode::OK, html, &session)
}

pub async fn sub_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(portal_slug): Path<String>,
    body: Bytes,
) -> Response {
    if !check_portal_allowed(&state, &headers, &portal_slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let username = input.get_str("username").trim().to_string();
    let password = input.get_str("password").trim().to_string();
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));

    if !state
        .limiter
        .check(&sub_login_key(&ip, &username), 10, Duration::from_secs(60))
        || !state
            .limiter
            .check(&format!("sub_login_ip:{ip}"), 120, Duration::from_secs(60))
    {
        return rate_limit_resp(&state, &headers, &mut session, true, &username);
    }

    let ajax = is_ajax(&headers) || input.is_json();
    if username.is_empty() || password.is_empty() {
        let msg = "Username and password are required!";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(
            &state,
            &headers,
            &format!("/{portal_slug}?u={}", urlencoding::encode(&username)),
            &session,
        );
    }

    let row = state.db.open_conn().ok().and_then(|conn| {
        conn.query_row(
            "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users WHERE LOWER(username) = LOWER(?1)",
            params![username],
            UserRow::from_row,
        )
        .optional()
        .ok()
        .flatten()
    });

    if let Some(u) = row {
        if u.password == password {
            session.sub_logged_in = Some(true);
            session.sub_user_id = Some(u.id);
            session.sub_username = Some(u.username);
            session.sub_auth_hash = Some(sha256_hex(&u.password));
            session.sub_password = None;
            session.sub_login_time = Some(now_i64());
            let target = format!("/{portal_slug}");
            if ajax {
                return json_resp_with_session(
                    &state,
                    &headers,
                    StatusCode::OK,
                    json!({ "success": true, "redirect": target }),
                    &session,
                );
            }
            return redirect_resp(&state, &headers, &target, &session);
        }
    }

    let msg = "Invalid username or password!";
    if ajax {
        return json_resp(StatusCode::UNAUTHORIZED, json!({ "success": false, "error": msg }));
    }
    session.push_flash("danger", msg);
    redirect_resp(
        &state,
        &headers,
        &format!("/{portal_slug}?u={}", urlencoding::encode(&username)),
        &session,
    )
}

pub async fn sub_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(portal_slug): Path<String>,
) -> Response {
    if !check_portal_allowed(&state, &headers, &portal_slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut session = load_session(&state, &headers);
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));
    let skey = sub_session_key(
        session.sub_logged_in == Some(true),
        session.sub_user_id,
        &ip,
    );
    if !state.limiter.check(&skey, 30, Duration::from_secs(60)) {
        return rate_limit_resp(&state, &headers, &mut session, true, "");
    }
    let uname = session.sub_username.clone().unwrap_or_default();
    session.clear_sub();
    let target = if !uname.is_empty() {
        format!("/{portal_slug}?u={}", urlencoding::encode(&uname))
    } else {
        format!("/{portal_slug}")
    };
    redirect_resp(&state, &headers, &target, &session)
}

pub async fn sub_change_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(portal_slug): Path<String>,
    body: Bytes,
) -> Response {
    if !check_portal_allowed(&state, &headers, &portal_slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut session = load_session(&state, &headers);
    let user = match verify_sub_session(&state, &headers, &mut session, &portal_slug) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));
    let skey = sub_session_key(true, Some(user.id), &ip);
    if !state.limiter.check(&skey, 10, Duration::from_secs(60)) {
        return rate_limit_resp(&state, &headers, &mut session, true, &user.username);
    }

    let input = parse_body_input(&headers, body).await;
    let ajax = is_ajax(&headers) || input.is_json();
    let (fc, jc) = input.get_csrf();
    let host = request_host(&headers);
    if !verify_admin_csrf(&Method::POST, &headers, fc, jc, &session, &host) {
        let msg = "Invalid or missing CSRF token. Please refresh the page and try again.";
        if ajax {
            return json_resp(StatusCode::FORBIDDEN, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &format!("/{portal_slug}"), &session);
    }

    let new_pass = input.get_str("new_password").trim().to_string();
    let confirm_pass = input.get_str("confirm_password").trim().to_string();
    let err = if new_pass.is_empty() || confirm_pass.is_empty() {
        Some("New password and confirmation are required!")
    } else if new_pass != confirm_pass {
        Some("New passwords do not match!")
    } else if new_pass.len() < 6 {
        Some("Password must be at least 6 characters!")
    } else if new_pass.len() > 24 {
        Some("Password length cannot exceed 24 characters!")
    } else if new_pass
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\0' | '<' | '>' | '"' | '\'' | '`' | '$' | '\\'))
    {
        Some("Password contains invalid characters!")
    } else {
        None
    };

    if let Some(msg) = err {
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &format!("/{portal_slug}"), &session);
    }

    if let Ok(conn) = state.db.open_conn() {
        let _ = conn.execute(
            "UPDATE users SET password = ?1 WHERE id = ?2",
            params![new_pass, user.id],
        );
    }
    state.vici.sync_ipsec_secrets(&state.db);
    state.vici.disconnect_user_sas(&state.db, &user.username, None);
    session.clear_sub();

    let msg = "Password changed successfully! Please sign in with your new password.";
    let target = format!("/{portal_slug}?u={}", urlencoding::encode(&user.username));
    if ajax {
        return json_resp_with_session(
            &state,
            &headers,
            StatusCode::OK,
            json!({ "success": true, "message": msg, "redirect": target }),
            &session,
        );
    }
    session.push_flash("success", msg);
    redirect_resp(&state, &headers, &target, &session)
}

pub async fn sub_dns_shield(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(portal_slug): Path<String>,
    body: Bytes,
) -> Response {
    if !check_portal_allowed(&state, &headers, &portal_slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut session = load_session(&state, &headers);
    let user = match verify_sub_session(&state, &headers, &mut session, &portal_slug) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));
    let skey = sub_session_key(true, Some(user.id), &ip);
    if !state.limiter.check(&skey, 10, Duration::from_secs(60))
        || !state
            .limiter
            .check(&format!("sub_portal_ip:{ip}"), 60, Duration::from_secs(60))
    {
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "success": false, "error": "Too many requests. Please slow down and try again later." }),
        );
    }

    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if !verify_admin_csrf(&Method::POST, &headers, fc, jc, &session, &request_host(&headers)) {
        return json_resp(
            StatusCode::FORBIDDEN,
            json!({ "success": false, "error": "Invalid or missing CSRF token. Please refresh the page and try again." }),
        );
    }

    let mode = input.get_str("mode").trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "off" | "ads_scam" | "family") {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Invalid DNS protection mode." }),
        );
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "error": "Database error" }),
        );
    };
    let proxy_active: Option<i64> = conn
        .query_row(
            "SELECT p.is_active FROM users u JOIN proxies p ON u.proxy_id = p.id WHERE u.id = ?1",
            params![user.id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if proxy_active == Some(1) {
        return json_resp(
            StatusCode::CONFLICT,
            json!({ "success": false, "error": "DNS protection is paused while proxy is active. Switch to Direct to change it." }),
        );
    }
    let _ = conn.execute(
        "UPDATE users SET dns_shield = ?1 WHERE id = ?2",
        params![mode, user.id],
    );
    drop(conn);
    crate::daemon::sync_dns_shield_now(&state);
    state.db.invalidate_sse_snapshot();

    let label = match mode.as_str() {
        "ads_scam" => "Ads & Scam Protection",
        "family" => "Family Protection",
        _ => "Standard DNS (Off)",
    };
    let _ = dns_shield_ip(&mode);
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "dns_shield": mode,
            "message": format!("DNS protection updated to {label}.")
        }),
    )
}

pub async fn sub_toggle_proxy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: Extensions,
    Path(portal_slug): Path<String>,
    body: Bytes,
) -> Response {
    if !check_portal_allowed(&state, &headers, &portal_slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut session = load_session(&state, &headers);
    let user = match verify_sub_session(&state, &headers, &mut session, &portal_slug) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ip = get_client_ip(&headers, &peer_ip_from_ext(&ext));
    let skey = sub_session_key(true, Some(user.id), &ip);
    if !state.limiter.check(&skey, 15, Duration::from_secs(60))
        || !state
            .limiter
            .check(&format!("sub_portal_ip:{ip}"), 60, Duration::from_secs(60))
    {
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "success": false, "error": "Too many requests. Please slow down and try again later." }),
        );
    }

    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if !verify_admin_csrf(&Method::POST, &headers, fc, jc, &session, &request_host(&headers)) {
        return json_resp(
            StatusCode::FORBIDDEN,
            json!({ "success": false, "error": "Invalid or missing CSRF token. Please refresh the page and try again." }),
        );
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "error": "Database error" }),
        );
    };
    let row = conn
        .query_row(
            "SELECT u.proxy_id, u.dns_shield, p.is_active, p.last_check_country FROM users u JOIN proxies p ON u.proxy_id = p.id WHERE u.id = ?1",
            params![user.id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?.unwrap_or_else(|| "off".into()),
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    let Some((pid, dns_raw, cur_active, p_country)) = row else {
        return json_resp(
            StatusCode::NOT_FOUND,
            json!({ "success": false, "error": "No proxy assigned to this account." }),
        );
    };

    let new_state = if let Some(val) = input.json.as_ref().and_then(|j| j.get("enabled")).and_then(|v| v.as_bool()) {
        if val { 1 } else { 0 }
    } else if cur_active == 1 {
        0
    } else {
        1
    };

    if new_state == 1 && !state.proxy.get_status().installed {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Proxy engine is not installed on the server." }),
        );
    }

    let target_pid = state.db.ensure_exclusive_user_proxy(&conn, user.id).unwrap_or(pid);
    let _ = conn.execute(
        "UPDATE proxies SET is_active = ?1 WHERE id = ?2",
        params![new_state, target_pid],
    );
    drop(conn);
    crate::daemon::sync_network_policies_now(&state);
    state.db.invalidate_sse_snapshot();

    let enabled = new_state == 1;
    json_resp(
        StatusCode::OK,
        json!({
            "success": true,
            "has_proxy": true,
            "proxy_enabled": enabled,
            "proxy_country": p_country.trim().to_ascii_uppercase(),
            "dns_shield": normalize_dns_shield(&dns_raw),
            "dns_shield_suspended": enabled,
            "message": if enabled { "Routing switched to Proxy." } else { "Routing switched to Direct." }
        }),
    )
}
