use crate::auth::{generate_api_key, generate_password_hash, sha256_hex, verify_password_hash};
use crate::backup::{build_full_backup, build_users_backup, execute_users_restore, has_valid_sqlite_ext, validate_uploaded_sqlite_db};
use crate::config::{local_commit_short, APP_VERSION, MAX_UPLOAD_SIZE};
use crate::metrics::{format_duration_minutes, now_str};
use crate::nginx::{update_nginx_panel_path, update_nginx_sub_path};
use crate::routes::{
    html_resp, is_ajax, json_resp, json_resp_with_session, load_session, parse_body_input,
    prefix_url, read_multipart_file_and_fields, redirect_resp, require_admin, script_root,
};
use crate::state::AppState;
use crate::templates::{render_template, API_DOCS_MD};
use crate::updater::{check_for_updates, get_update_status, run_panel_update};
use axum::body::{Body, Bytes};
use axum::extract::{Multipart, Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use minijinja::context;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub async fn settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    let admin = match require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        Ok(a) => a,
        Err(r) => return r,
    };

    let vpn_status = state.db.get_system_config("vpn_enabled", "1") == "1";
    let sub_portal_status = state.db.get_system_config("sub_portal_enabled", "1") == "1";
    let cur_path = state.db.get_system_config("panel_path", "");
    let cur_sub_path = state.db.get_sub_path();
    let server_domain = state.db.get_server_domain();
    let sub_portal_url = format!("{}/{cur_sub_path}", state.db.get_public_base_url(Some(&headers)));
    let session_timeout = state.db.get_admin_session_timeout_mins();
    let api_key_hash = state.db.get_system_config("api_key_hash", "");
    let api_key_created = !api_key_hash.is_empty();
    let api_key_mask = if api_key_created {
        state.db.get_system_config("api_key_display", "")
    } else {
        String::new()
    };
    let auto_delete_enabled = state.db.get_system_config("auto_delete_inactive_enabled", "0") == "1";
    let abuse_enabled = state.db.get_system_config("abuse_protection_enabled", "1") == "1";
    let auto_delete_days = state
        .db
        .get_system_config("auto_delete_inactive_days", "7")
        .parse::<i64>()
        .ok()
        .filter(|&d| (1..=90).contains(&d))
        .unwrap_or(7);
    let last_update_check: i64 = state
        .db
        .get_system_config("last_update_check", "0")
        .parse()
        .unwrap_or(0);
    let latest_commit: String = state
        .db
        .get_system_config("latest_available_commit", "")
        .chars()
        .take(7)
        .collect();

    let flashes = session.take_flashes();
    let globals = state.inject_globals(
        &session.ensure_csrf_token(),
        &admin.username,
        &script_root(&headers),
        flashes,
    );
    let locals = context! {
        vpn_enabled => vpn_status,
        abuse_protection_enabled => abuse_enabled,
        sub_portal_enabled => sub_portal_status,
        sub_portal_url => sub_portal_url,
        sub_path => cur_sub_path,
        server_domain => server_domain,
        panel_path => cur_path,
        api_key_created => api_key_created,
        api_key_mask => api_key_mask,
        api_base_url => state.db.get_api_base_url(Some(&headers)),
        api_stats => state.db.get_api_request_stats(),
        session_timeout => session_timeout,
        session_timeout_formatted => format_duration_minutes(session_timeout),
        auto_delete_inactive_enabled => auto_delete_enabled,
        auto_delete_inactive_days => auto_delete_days,
        update_available => state.db.get_system_config("update_available", "0") == "1",
        latest_version => state.db.get_system_config("latest_available_version", APP_VERSION),
        is_newer_commit => state.db.get_system_config("is_newer_commit", "0") == "1",
        latest_commit => latest_commit,
        current_commit => local_commit_short(&state.cfg.install_dir),
        last_update_check => last_update_check,
        update_release_notes => state.db.get_system_config("update_release_notes", ""),
        update_release_name => state.db.get_system_config("update_release_name", ""),
        update_release_url => state.db.get_system_config("update_release_url", ""),
        proxy_engine => state.proxy.get_status(),
    };

    match render_template(&state.templates, "settings.html", globals, locals) {
        Ok(html) => html_resp(&state, &headers, StatusCode::OK, html, &session),
        Err(e) => html_resp(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            e,
            &session,
        ),
    }
}

pub async fn settings_auto_delete_inactive(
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

    let enabled = match input.json.as_ref().and_then(|j| j.get("enabled")) {
        Some(Value::Bool(b)) => *b,
        _ => matches!(
            input.get_str("enabled").trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
    };
    let raw_days = {
        let s = input.get_str("days");
        if s.trim().is_empty() {
            state.db.get_system_config("auto_delete_inactive_days", "7")
        } else {
            s
        }
    };
    let days = match raw_days.trim().parse::<i64>() {
        Ok(d) if (1..=90).contains(&d) => d,
        _ => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json!({ "success": false, "error": "Days must be a whole number between 1 and 90." }),
            );
        }
    };

    let was_enabled = state.db.get_system_config("auto_delete_inactive_enabled", "0") == "1";
    if enabled && !was_enabled {
        if let Ok(conn) = state.db.open_conn() {
            let _ = conn.execute(
                "UPDATE users SET inactive_since = ?1 WHERE is_active = 0 AND (inactive_since IS NULL OR inactive_since = '')",
                params![now_str()],
            );
        }
    }

    state
        .db
        .set_system_config("auto_delete_inactive_enabled", if enabled { "1" } else { "0" });
    state
        .db
        .set_system_config("auto_delete_inactive_days", &days.to_string());

    let msg = if enabled {
        format!(
            "Auto-delete enabled: inactive users will be removed after {days} day{}.",
            if days == 1 { "" } else { "s" }
        )
    } else {
        "Auto-delete inactive users disabled.".to_string()
    };
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "enabled": enabled, "days": days, "message": msg }),
    )
}

pub async fn settings_install_proxy_engine(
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

pub async fn settings_update_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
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

pub async fn settings_update_start(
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
    let force = input
        .json
        .as_ref()
        .and_then(|j| j.get("force"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let info = check_for_updates(&state.db, false).await;
    if !info.update_available && !force {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": format!("You are already running the latest version (v{APP_VERSION}).") }),
        );
    }
    match run_panel_update(&state.db) {
        Ok(_) => json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "message": "Update process initiated.",
                "current_version": APP_VERSION,
                "target_version": info.latest_version,
                "target_commit": info.latest_commit,
            }),
        ),
        Err(msg) => json_resp(StatusCode::CONFLICT, json!({ "success": false, "error": msg })),
    }
}

pub async fn settings_update_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }
    let mut st = get_update_status(&state.db);
    if let Some(obj) = st.as_object_mut() {
        obj.insert("success".to_string(), Value::Bool(true));
    }
    json_resp(StatusCode::OK, st)
}

pub async fn settings_api_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }
    json_resp(
        StatusCode::OK,
        json!({ "success": true, "stats": state.db.get_api_request_stats() }),
    )
}

pub async fn create_api_key(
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
    let key = generate_api_key();
    let mask = format!("{}{}{}", &key[..7], "•".repeat(16), &key[key.len() - 4..]);
    state.db.set_system_config("api_key_hash", &sha256_hex(&key));
    state.db.set_system_config("api_key_display", &mask);
    state.db.set_system_config("api_key_created_at", &now_str());

    let msg = "API key created. Copy it now; it will not be shown again.";
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({ "success": true, "api_key": key, "message": msg }),
        );
    }
    session.push_flash("success", msg);
    redirect_resp(
        &state,
        &headers,
        &prefix_url(&headers, "/settings"),
        &session,
    )
}

pub async fn update_session_timeout(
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
    let settings_url = prefix_url(&headers, "/settings");

    let timeout_mins = match input.get_str("session_timeout").trim().parse::<i64>() {
        Ok(t) if (1..=43200).contains(&t) => t,
        _ => {
            let msg = "Session expiration duration must be an integer between 1 minute and 43200 minutes (1 month).";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &settings_url, &session);
        }
    };
    state
        .db
        .set_system_config("admin_session_timeout", &timeout_mins.to_string());
    let formatted = format_duration_minutes(timeout_mins);
    let msg = format!(
        "Admin session expiration duration updated to {timeout_mins} minutes ({formatted})."
    );
    if ajax {
        return json_resp_with_session(
            &state,
            &headers,
            StatusCode::OK,
            json!({
                "success": true,
                "message": msg,
                "session_timeout": timeout_mins,
                "session_timeout_formatted": formatted
            }),
            &session,
        );
    }
    session.push_flash("success", msg);
    redirect_resp(&state, &headers, &settings_url, &session)
}

pub async fn update_credentials(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    let admin = match require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let ajax = is_ajax(&headers) || input.is_json();
    let settings_url = prefix_url(&headers, "/settings");
    let login_url = prefix_url(&headers, "/login");

    let new_user_raw = input.get_str("new_username").trim().to_string();
    let curr_pass = input.get_str("current_password").trim().to_string();
    let new_pass = input.get_str("new_password").trim().to_string();
    let confirm_pass = input.get_str("confirm_password").trim().to_string();

    if curr_pass.is_empty() {
        let msg = "Current password is required to update credentials!";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &settings_url, &session);
    }

    let stored_hash = admin.password_hash.clone();
    let cp = curr_pass.clone();
    let ok = tokio::task::spawn_blocking(move || verify_password_hash(&stored_hash, &cp))
        .await
        .unwrap_or(false);
    if !ok {
        let msg = "Current password is incorrect!";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("danger", msg);
        return redirect_resp(&state, &headers, &settings_url, &session);
    }

    let Ok(conn) = state.db.open_conn() else {
        return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": "Database error" }));
    };

    let mut updated_username = None;
    let mut updated_hash = None;

    if !new_user_raw.is_empty() && new_user_raw != admin.username {
        let clean: String = new_user_raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '@' | '.' | '-'))
            .collect();
        if clean.len() < 3 {
            let msg = "Username must be at least 3 characters long!";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &settings_url, &session);
        }
        let taken: Option<i64> = conn
            .query_row(
                "SELECT id FROM admin WHERE username = ?1 AND id != ?2",
                params![clean, admin.id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if taken.is_some() {
            let msg = format!("Username '{clean}' is already taken!");
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &settings_url, &session);
        }
        updated_username = Some(clean);
    }

    if !new_pass.is_empty() {
        if new_pass != confirm_pass {
            let msg = "New passwords do not match!";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &settings_url, &session);
        }
        if new_pass.len() < 4 {
            let msg = "New password must be at least 4 characters long!";
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &settings_url, &session);
        }
        let np = new_pass.clone();
        let hash = tokio::task::spawn_blocking(move || generate_password_hash(&np))
            .await
            .unwrap();
        updated_hash = Some(hash);
    }

    if updated_username.is_none() && updated_hash.is_none() {
        let msg = "No changes were submitted.";
        if ajax {
            return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": msg }));
        }
        session.push_flash("info", msg);
        return redirect_resp(&state, &headers, &settings_url, &session);
    }

    if let Some(ref u) = updated_username {
        let _ = conn.execute("UPDATE admin SET username = ?1 WHERE id = ?2", params![u, admin.id]);
    }
    if let Some(ref h) = updated_hash {
        let _ = conn.execute("UPDATE admin SET password_hash = ?1 WHERE id = ?2", params![h, admin.id]);
    }
    session.clear_admin();

    let msg = "Credentials updated successfully. Please log in with your new credentials.";
    if ajax {
        return json_resp_with_session(
            &state,
            &headers,
            StatusCode::OK,
            json!({
                "success": true,
                "message": msg,
                "require_login": true,
                "redirect_url": login_url
            }),
            &session,
        );
    }
    session.push_flash("success", msg);
    redirect_resp(&state, &headers, &login_url, &session)
}

pub async fn update_path(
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
    let new_path = input.get_str("new_path");

    let clean_path = match update_nginx_panel_path(&state.db, &new_path, Some(&headers)) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("Failed to update panel path: {e}");
            if ajax {
                return json_resp(StatusCode::INTERNAL_SERVER_ERROR, json!({ "success": false, "error": msg }));
            }
            session.push_flash("danger", msg);
            return redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session);
        }
    };

    let base = state.db.get_public_base_url(Some(&headers));
    let full_url = if clean_path.is_empty() {
        format!("{base}/")
    } else {
        format!("{base}/{clean_path}/")
    };
    let msg = "Panel secret path updated successfully! Redirecting to new path...";
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "message": msg,
                "new_path": clean_path,
                "redirect_url": full_url
            }),
        );
    }
    session.push_flash("success", msg);
    redirect_resp(&state, &headers, &full_url, &session)
}

pub async fn update_sub_path(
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
    let new_sub = input.get_str("new_sub_path");

    let clean_sub = match update_nginx_sub_path(&state.db, &new_sub, Some(&headers)) {
        Ok(s) => s,
        Err(e) => {
            if ajax {
                return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": e }));
            }
            session.push_flash("danger", e);
            return redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session);
        }
    };

    let url = format!("{}/{clean_sub}", state.db.get_public_base_url(Some(&headers)));
    let msg = format!("Portal path updated to /{clean_sub}.");
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({ "success": true, "message": msg, "sub_path": clean_sub, "sub_portal_url": url }),
        );
    }
    session.push_flash("success", msg);
    redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session)
}

pub async fn toggle_vpn_service(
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
    let new_status = match input.json.as_ref().and_then(|j| j.get("state")).and_then(|v| v.as_bool()) {
        Some(b) => b,
        None => state.db.get_system_config("vpn_enabled", "1") != "1",
    };

    state.db.set_system_config("vpn_enabled", if new_status { "1" } else { "0" });
    state.vici.sync_ipsec_secrets(&state.db);
    if !new_status {
        state.vici.disconnect_all_sas(&state.db);
    }

    let msg = format!(
        "VPN Service is now {}.",
        if new_status {
            "enabled"
        } else {
            "disabled (Maintenance Mode)"
        }
    );
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({ "success": true, "vpn_enabled": new_status, "message": msg }),
        );
    }
    session.push_flash(if new_status { "success" } else { "warning" }, msg);
    redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session)
}

pub async fn toggle_abuse_protection(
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
    let new_status = match input.json.as_ref().and_then(|j| j.get("state")).and_then(|v| v.as_bool()) {
        Some(b) => b,
        None => state.db.get_system_config("abuse_protection_enabled", "1") != "1",
    };

    state
        .db
        .set_system_config("abuse_protection_enabled", if new_status { "1" } else { "0" });
    let (ok, detail) = state
        .firewall
        .sync_abuse_protection(&state.db, Some(new_status));
    let msg = if new_status && !ok {
        format!("Smart Abuse Protection saved as enabled ({detail}).")
    } else {
        format!(
            "Smart Abuse Protection is now {}.",
            if new_status { "enabled" } else { "disabled" }
        )
    };
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({
                "success": true,
                "abuse_protection_enabled": new_status,
                "applied": ok,
                "message": msg
            }),
        );
    }
    session.push_flash(if new_status { "success" } else { "warning" }, msg);
    redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session)
}

pub async fn toggle_sub_portal(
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
    let new_status = state.db.get_system_config("sub_portal_enabled", "1") != "1";
    state
        .db
        .set_system_config("sub_portal_enabled", if new_status { "1" } else { "0" });
    let msg = format!(
        "User Account Portal (/{}) is now {}.",
        state.db.get_sub_path(),
        if new_status { "enabled" } else { "disabled" }
    );
    if ajax {
        return json_resp(
            StatusCode::OK,
            json!({ "success": true, "sub_portal_enabled": new_status, "message": msg }),
        );
    }
    session.push_flash(if new_status { "success" } else { "warning" }, msg);
    redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session)
}

pub async fn add_admin(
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
    let settings_url = prefix_url(&headers, "/settings");
    let username: String = input
        .get_str("username")
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '@' | '.' | '-'))
        .collect();
    let password = input.get_str("password").trim().to_string();
    let confirm = input.get_str("confirm_password").trim().to_string();

    if username.is_empty() || password.is_empty() {
        session.push_flash("danger", "Username and password are required!");
        return redirect_resp(&state, &headers, &settings_url, &session);
    }
    if username.len() < 3 || username.len() > 64 {
        session.push_flash("danger", "Username must be between 3 and 64 characters!");
        return redirect_resp(&state, &headers, &settings_url, &session);
    }
    if password.len() < 4 {
        session.push_flash("danger", "Password must be at least 4 characters long!");
        return redirect_resp(&state, &headers, &settings_url, &session);
    }
    if password != confirm {
        session.push_flash("danger", "Passwords do not match!");
        return redirect_resp(&state, &headers, &settings_url, &session);
    }

    let hash = tokio::task::spawn_blocking(move || generate_password_hash(&password))
        .await
        .unwrap();
    if let Ok(conn) = state.db.open_conn() {
        match conn.execute(
            "INSERT INTO admin (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
            params![username, hash, now_str()],
        ) {
            Ok(_) => session.push_flash(
                "success",
                format!("Administrator '{username}' created successfully!"),
            ),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                session.push_flash(
                    "danger",
                    format!("Administrator with username '{username}' already exists!"),
                );
            }
            Err(_) => session.push_flash("danger", "Error creating administrator."),
        }
    }
    redirect_resp(&state, &headers, &settings_url, &session)
}

pub async fn edit_admin_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(admin_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        return r;
    }
    let settings_url = prefix_url(&headers, "/settings");
    let new_password = input.get_str("new_password").trim().to_string();
    let confirm = input.get_str("confirm_password").trim().to_string();

    if new_password.is_empty() || new_password != confirm {
        session.push_flash("danger", "Passwords are empty or do not match!");
        return redirect_resp(&state, &headers, &settings_url, &session);
    }
    if new_password.len() < 4 {
        session.push_flash("danger", "Password must be at least 4 characters long!");
        return redirect_resp(&state, &headers, &settings_url, &session);
    }

    if let Ok(conn) = state.db.open_conn() {
        let target: Option<String> = conn
            .query_row("SELECT username FROM admin WHERE id = ?1", params![admin_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        let Some(target_user) = target else {
            session.push_flash("danger", "Administrator not found!");
            return redirect_resp(&state, &headers, &settings_url, &session);
        };
        let hash = tokio::task::spawn_blocking(move || generate_password_hash(&new_password))
            .await
            .unwrap();
        let _ = conn.execute(
            "UPDATE admin SET password_hash = ?1 WHERE id = ?2",
            params![hash, admin_id],
        );
        session.push_flash(
            "success",
            format!("Password updated for administrator '{target_user}'!"),
        );
    }
    redirect_resp(&state, &headers, &settings_url, &session)
}

pub async fn delete_admin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(admin_id): Path<i64>,
    body: Bytes,
) -> Response {
    let mut session = load_session(&state, &headers);
    let input = parse_body_input(&headers, body).await;
    let (fc, jc) = input.get_csrf();
    let current = match require_admin(&state, &Method::POST, &headers, &mut session, fc, jc) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let settings_url = prefix_url(&headers, "/settings");

    if let Ok(conn) = state.db.open_conn() {
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM admin", [], |r| r.get(0))
            .unwrap_or(0);
        if total <= 1 {
            session.push_flash("danger", "Cannot delete the only remaining administrator!");
            return redirect_resp(&state, &headers, &settings_url, &session);
        }
        let target: Option<String> = conn
            .query_row("SELECT username FROM admin WHERE id = ?1", params![admin_id], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        let Some(target_user) = target else {
            session.push_flash("danger", "Administrator not found!");
            return redirect_resp(&state, &headers, &settings_url, &session);
        };
        let is_self = target_user == current.username;
        let _ = conn.execute("DELETE FROM admin WHERE id = ?1", params![admin_id]);
        if is_self {
            session.clear_admin();
            session.push_flash("info", "Your administrator account has been deleted.");
            return redirect_resp(&state, &headers, &prefix_url(&headers, "/login"), &session);
        }
        session.push_flash(
            "warning",
            format!("Administrator '{target_user}' deleted successfully."),
        );
    }
    redirect_resp(&state, &headers, &settings_url, &session)
}

pub async fn backup_users(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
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
        Err(e) => {
            session.push_flash("danger", format!("Error creating users backup: {e}"));
            redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session)
        }
    }
}

pub async fn backup_full(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }
    match build_full_backup(&state.db) {
        Ok((data, fname)) => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/x-sqlite3")
            .header(
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{fname}\""),
            )
            .body(Body::from(data))
            .unwrap(),
        Err(e) => {
            session.push_flash("danger", format!("Error creating full backup: {e}"));
            redirect_resp(&state, &headers, &prefix_url(&headers, "/settings"), &session)
        }
    }
}

pub async fn restore_users_validate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mp: Multipart,
) -> Response {
    let mut session = load_session(&state, &headers);
    let (file_opt, fields) = read_multipart_file_and_fields(mp).await;
    let fc = fields.get("csrf_token").map(|s| s.as_str());
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, None) {
        return r;
    }
    let Some((fname, bytes)) = file_opt else {
        return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": "No backup file uploaded." }));
    };
    if !has_valid_sqlite_ext(&fname) {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed." }),
        );
    }
    if bytes.len() > MAX_UPLOAD_SIZE {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Database file is too large (maximum allowed is 50MB)." }),
        );
    }
    match validate_uploaded_sqlite_db(&bytes, Some(&fname)) {
        Ok(users) => json_resp(StatusCode::OK, json!({ "success": true, "user_count": users.len() })),
        Err(e) => json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": e })),
    }
}

pub async fn restore_users_execute(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mp: Multipart,
) -> Response {
    let mut session = load_session(&state, &headers);
    let (file_opt, fields) = read_multipart_file_and_fields(mp).await;
    let fc = fields.get("csrf_token").map(|s| s.as_str());
    if let Err(r) = require_admin(&state, &Method::POST, &headers, &mut session, fc, None) {
        return r;
    }
    let confirm = fields.get("confirmation").map(|s| s.trim()).unwrap_or("");
    if !confirm.eq_ignore_ascii_case("RESTORE") {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Confirmation keyword mismatch. Please type RESTORE to confirm." }),
        );
    }
    let Some((fname, bytes)) = file_opt else {
        return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": "No backup file uploaded." }));
    };
    if !has_valid_sqlite_ext(&fname) {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed." }),
        );
    }
    if bytes.len() > MAX_UPLOAD_SIZE {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "error": "Database file exceeds maximum size of 50MB." }),
        );
    }
    let users = match validate_uploaded_sqlite_db(&bytes, Some(&fname)) {
        Ok(u) => u,
        Err(e) => return json_resp(StatusCode::BAD_REQUEST, json!({ "success": false, "error": e })),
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
        Err(e) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "success": false, "error": format!("Database restore failed: {e}") }),
        ),
    }
}

pub async fn api_docs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut session = load_session(&state, &headers);
    let admin = match require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let flashes = session.take_flashes();
    let globals = state.inject_globals(
        &session.ensure_csrf_token(),
        &admin.username,
        &script_root(&headers),
        flashes,
    );
    let locals = context! {
        api_base_url => state.db.get_api_base_url(Some(&headers)),
        portal_base_url => state.db.get_public_base_url(Some(&headers)),
    };
    match render_template(&state.templates, "api_docs.html", globals, locals) {
        Ok(html) => html_resp(&state, &headers, StatusCode::OK, html, &session),
        Err(e) => html_resp(&state, &headers, StatusCode::INTERNAL_SERVER_ERROR, e, &session),
    }
}

pub async fn api_docs_markdown(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let mut session = load_session(&state, &headers);
    if let Err(r) = require_admin(&state, &Method::GET, &headers, &mut session, None, None) {
        return r;
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/markdown; charset=utf-8")
        .header(
            CONTENT_DISPOSITION,
            "attachment; filename=\"ike-ui-api.md\"",
        )
        .body(Body::from(API_DOCS_MD.as_bytes().to_vec()))
        .unwrap()
}
