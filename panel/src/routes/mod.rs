pub mod admin;
pub mod api_v1;
pub mod portal;
pub mod settings;

use crate::auth::{
    attach_session_cookie, decode_session_cookie, extract_api_key, verify_admin_csrf, SessionData,
};
use crate::config::MAX_UPLOAD_SIZE;
use crate::db::AdminRow;
use crate::metrics::now_i64;
use crate::ratelimit::get_client_ip;
use crate::state::AppState;
use crate::templates::{static_mime_type, STATIC_DIR};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Request};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, LOCATION};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use minijinja::context;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/favicon.ico", get(favicon))
        .route("/static/{*path}", get(serve_static))
        .route("/login", get(admin::login_get).post(admin::login_post))
        .route("/logout", get(admin::logout))
        .route("/", get(admin::dashboard))
        .route("/api/users", get(admin::get_users_api))
        .route("/api/user/info/{user_id}", get(admin::get_user_info_api))
        .route("/api/network/top-users", get(admin::get_top_network_users))
        .route("/api/stream", get(admin::sse_stream))
        .route("/api/proxy/test", post(admin::api_test_raw_proxy))
        .route("/user/add", post(admin::add_user))
        .route("/user/edit/{user_id}", post(admin::edit_user))
        .route("/user/{user_id}/proxy/test", post(admin::test_user_proxy))
        .route("/user/{user_id}/proxy/toggle", post(admin::toggle_user_proxy))
        .route("/user/{user_id}/proxy/remove", post(admin::remove_user_proxy))
        .route("/user/toggle/{user_id}", post(admin::toggle_user))
        .route("/user/delete/{user_id}", post(admin::delete_user))
        .route("/user/reset-traffic/{user_id}", post(admin::reset_user_traffic))
        // Settings & Admin Management
        .route("/settings", get(settings::settings_get).post(settings::update_credentials))
        .route("/settings/auto-delete-inactive", post(settings::settings_auto_delete_inactive))
        .route("/settings/proxy-engine/install", post(settings::settings_install_proxy_engine))
        .route("/settings/update/check", get(settings::settings_update_check))
        .route("/settings/update/start", post(settings::settings_update_start))
        .route("/settings/update/status", get(settings::settings_update_status))
        .route("/settings/api-stats", get(settings::settings_api_stats))
        .route("/settings/create-api-key", post(settings::create_api_key))
        .route("/settings/update-session-timeout", post(settings::update_session_timeout))
        .route("/settings/update-credentials", post(settings::update_credentials))
        .route("/settings/update-path", post(settings::update_path))
        .route("/settings/update-sub-path", post(settings::update_sub_path))
        .route("/settings/toggle-vpn", post(settings::toggle_vpn_service))
        .route("/settings/toggle-abuse-protection", post(settings::toggle_abuse_protection))
        .route("/settings/toggle-sub-portal", post(settings::toggle_sub_portal))
        .route("/admin/add", post(settings::add_admin))
        .route("/admin/edit-password/{admin_id}", post(settings::edit_admin_password))
        .route("/admin/delete/{admin_id}", post(settings::delete_admin))
        .route("/backup/users", get(settings::backup_users))
        .route("/backup/full", get(settings::backup_full))
        .route("/restore/users/validate", post(settings::restore_users_validate))
        .route("/restore/users/execute", post(settings::restore_users_execute))
        .route("/api/v1/docs", get(settings::api_docs))
        .route("/api/v1/docs.md", get(settings::api_docs_markdown))
        // Public API v1
        .route("/api/v1/ping", get(api_v1::ping))
        .route("/api/v1/stats", get(api_v1::stats))
        .route("/api/v1/users", get(api_v1::list_users).post(api_v1::add_user))
        .route(
            "/api/v1/users/{user_id}",
            get(api_v1::get_user)
                .patch(api_v1::edit_user)
                .put(api_v1::edit_user)
                .delete(api_v1::delete_user),
        )
        .route("/api/v1/users/{user_id}/password", post(api_v1::change_password))
        .route("/api/v1/users/{user_id}/status", post(api_v1::change_status))
        .route("/api/v1/users/{user_id}/reset-traffic", post(api_v1::reset_traffic))
        .route("/api/v1/proxy/engine", get(api_v1::proxy_engine))
        .route("/api/v1/proxy/engine/install", post(api_v1::proxy_engine_install))
        .route("/api/v1/proxy/test", post(api_v1::test_raw_proxy))
        .route(
            "/api/v1/users/{user_id}/proxy",
            post(api_v1::set_user_proxy).delete(api_v1::remove_user_proxy),
        )
        .route("/api/v1/users/{user_id}/proxy/test", post(api_v1::test_user_proxy))
        .route("/api/v1/users/{user_id}/proxy/toggle", post(api_v1::toggle_user_proxy))
        .route("/api/v1/system/update/check", get(api_v1::system_update_check))
        .route("/api/v1/system/update", post(api_v1::system_update_trigger))
        .route("/api/v1/backup/users", get(api_v1::backup_users))
        .route("/api/v1/restore/users", post(api_v1::restore_users))
        // User Account Portal
        .route("/{portal_slug}", get(portal::sub_portal))
        .route("/{portal_slug}/login", post(portal::sub_login))
        .route("/{portal_slug}/logout", get(portal::sub_logout).post(portal::sub_logout))
        .route("/{portal_slug}/change-password", post(portal::sub_change_password))
        .route("/{portal_slug}/dns-shield", post(portal::sub_dns_shield))
        .route("/{portal_slug}/proxy/toggle", post(portal::sub_toggle_proxy))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_SIZE + 5 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers_mw))
        .with_state(state)
}

async fn security_headers_mw(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.entry("X-Content-Type-Options")
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    h.entry("X-Frame-Options")
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    h.entry("Referrer-Policy")
        .or_insert_with(|| HeaderValue::from_static("same-origin"));
    resp
}

async fn favicon() -> Response {
    if let Some(file) = STATIC_DIR.get_file("logo/favicon.ico") {
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "image/vnd.microsoft.icon")
            .header(CACHE_CONTROL, "public, max-age=86400")
            .body(Body::from(file.contents().to_vec()))
            .unwrap();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn serve_static(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.contains("..") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(file) = STATIC_DIR.get_file(clean) {
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, static_mime_type(clean))
            .header(CACHE_CONTROL, "public, max-age=3600")
            .body(Body::from(file.contents().to_vec()))
            .unwrap();
    }
    StatusCode::NOT_FOUND.into_response()
}

pub fn peer_ip_from_ext(ext: &axum::http::Extensions) -> String {
    ext.get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

pub fn script_root(headers: &HeaderMap) -> String {
    let raw = headers
        .get("X-Forwarded-Prefix")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

pub fn prefix_url(headers: &HeaderMap, path: &str) -> String {
    let root = script_root(headers);
    if root.is_empty() {
        if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        }
    } else if path == "/" || path.is_empty() {
        format!("{root}/")
    } else {
        format!("{root}{path}")
    }
}

pub fn request_host(headers: &HeaderMap) -> String {
    headers
        .get("X-Forwarded-Host")
        .or_else(|| headers.get(HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn is_ajax(headers: &HeaderMap) -> bool {
    let xrw = headers
        .get("X-Requested-With")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if xrw == "XMLHttpRequest" {
        return true;
    }
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        return true;
    }
    let accept = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    accept.contains("application/json") && !accept.contains("text/html")
}

pub fn cookie_is_secure(headers: &HeaderMap) -> bool {
    match headers
        .get("X-Forwarded-Proto")
        .and_then(|v| v.to_str().ok())
    {
        Some(p) if p.eq_ignore_ascii_case("http") => false,
        _ => true,
    }
}

pub fn load_session(state: &AppState, headers: &HeaderMap) -> SessionData {
    let mut sess = decode_session_cookie(headers, &state.cfg.secret_key);
    sess.ensure_csrf_token();
    sess.migrate_legacy_sub_password();
    sess
}

pub fn html_resp(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    html: String,
    session: &SessionData,
) -> Response {
    let mut resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(html))
        .unwrap();
    let max_age = if session.logged_in == Some(true) {
        Some(state.db.get_admin_session_timeout_mins() * 60)
    } else {
        None
    };
    attach_session_cookie(
        resp.headers_mut(),
        session,
        &state.cfg.secret_key,
        max_age,
        cookie_is_secure(headers),
    );
    resp
}

pub fn json_resp(status: StatusCode, val: Value) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(val.to_string()))
        .unwrap()
}

pub fn json_resp_with_session(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    val: Value,
    session: &SessionData,
) -> Response {
    let mut resp = json_resp(status, val);
    let max_age = if session.logged_in == Some(true) {
        Some(state.db.get_admin_session_timeout_mins() * 60)
    } else {
        None
    };
    attach_session_cookie(
        resp.headers_mut(),
        session,
        &state.cfg.secret_key,
        max_age,
        cookie_is_secure(headers),
    );
    resp
}

pub fn redirect_resp(
    state: &AppState,
    headers: &HeaderMap,
    location: &str,
    session: &SessionData,
) -> Response {
    let mut resp = Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, location)
        .body(Body::empty())
        .unwrap();
    let max_age = if session.logged_in == Some(true) {
        Some(state.db.get_admin_session_timeout_mins() * 60)
    } else {
        None
    };
    attach_session_cookie(
        resp.headers_mut(),
        session,
        &state.cfg.secret_key,
        max_age,
        cookie_is_secure(headers),
    );
    resp
}

pub fn rate_limit_resp(
    state: &AppState,
    headers: &HeaderMap,
    session: &mut SessionData,
    is_sub: bool,
    prefilled_user: &str,
) -> Response {
    let msg = "Too many requests. Please slow down and try again later.";
    if is_ajax(headers) {
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "success": false, "error": msg }),
        );
    }
    session.push_flash("danger", msg);
    let flashes = session.take_flashes();
    let globals = state.inject_globals(
        &session.ensure_csrf_token(),
        session.admin_user.as_deref().unwrap_or(""),
        &script_root(headers),
        flashes,
    );
    if is_sub {
        let html = crate::templates::render_template(
            &state.templates,
            "sub.html",
            globals,
            context! {
                is_logged_in => false,
                prefilled_username => prefilled_user,
                server_domain => state.db.get_server_domain(),
                error => msg,
            },
        )
        .unwrap_or_else(|e| e);
        return html_resp(state, headers, StatusCode::TOO_MANY_REQUESTS, html, session);
    }
    let html = crate::templates::render_template(
        &state.templates,
        "login.html",
        globals,
        context! {},
    )
    .unwrap_or_else(|e| e);
    html_resp(state, headers, StatusCode::TOO_MANY_REQUESTS, html, session)
}

pub fn require_admin(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
    session: &mut SessionData,
    form_csrf: Option<&str>,
    json_csrf: Option<&str>,
) -> Result<AdminRow, Response> {
    let ajax = is_ajax(headers);
    let login_url = prefix_url(headers, "/login");

    let (admin_user, auth_hash) = match (
        session.logged_in,
        session.admin_user.as_deref(),
        session.auth_hash.as_deref(),
    ) {
        (Some(true), Some(u), Some(h)) if !u.is_empty() && !h.is_empty() => {
            (u.to_string(), h.to_string())
        }
        _ => {
            session.clear_admin();
            if ajax {
                return Err(json_resp_with_session(
                    state,
                    headers,
                    StatusCode::UNAUTHORIZED,
                    json!({ "success": false, "error": "Unauthorized or session expired", "redirect": login_url }),
                    session,
                ));
            }
            return Err(redirect_resp(state, headers, &login_url, session));
        }
    };

    let timeout_mins = state.db.get_admin_session_timeout_mins();
    let now = now_i64();
    let login_time = session.login_time.unwrap_or(0);
    if login_time == 0 || (now - login_time) >= timeout_mins * 60 {
        session.clear_admin();
        if ajax {
            return Err(json_resp_with_session(
                state,
                headers,
                StatusCode::UNAUTHORIZED,
                json!({ "success": false, "error": "Session expired. Please sign in again.", "redirect": login_url }),
                session,
            ));
        }
        session.push_flash("warning", "Your session has expired. Please sign in again.");
        return Err(redirect_resp(state, headers, &login_url, session));
    }

    let admin = match state.db.get_admin_by_id_or_name(session.admin_id, &admin_user) {
        Some(a) if a.username == admin_user && a.password_hash == auth_hash => a,
        _ => {
            session.clear_admin();
            if ajax {
                return Err(json_resp_with_session(
                    state,
                    headers,
                    StatusCode::UNAUTHORIZED,
                    json!({ "success": false, "error": "Admin credentials were changed. Please log in again.", "redirect": login_url }),
                    session,
                ));
            }
            session.push_flash(
                "warning",
                "Admin credentials were changed. Please log in again.",
            );
            return Err(redirect_resp(state, headers, &login_url, session));
        }
    };

    let host = request_host(headers);
    if !verify_admin_csrf(method, headers, form_csrf, json_csrf, session, &host) {
        if ajax {
            return Err(json_resp(
                StatusCode::FORBIDDEN,
                json!({ "success": false, "error": "Invalid or missing CSRF token" }),
            ));
        }
        session.push_flash("danger", "Invalid or missing CSRF token.");
        return Err(redirect_resp(
            state,
            headers,
            &prefix_url(headers, "/"),
            session,
        ));
    }

    Ok(admin)
}

pub fn require_api_key(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: &str,
    path: &str,
) -> Result<(), Response> {
    let ip = get_client_ip(headers, peer_ip);
    if !state
        .limiter
        .check(&format!("api_sec:{ip}"), 30, Duration::from_secs(1))
        || !state
            .limiter
            .check(&format!("api_min:{ip}"), 600, Duration::from_secs(60))
    {
        return Err(json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "success": false, "error": "Too many requests. Please slow down and try again later." }),
        ));
    }

    let candidate = extract_api_key(headers);
    if !state.db.api_key_is_valid(&candidate) {
        return Err(json_resp(
            StatusCode::UNAUTHORIZED,
            json!({ "success": false, "error": "A valid API key is required." }),
        ));
    }

    if path.starts_with("/api/v1") && !path.starts_with("/api/v1/docs") {
        state.db.record_api_request();
    }
    Ok(())
}

pub fn api_error(message: &str, status: StatusCode) -> Response {
    json_resp(status, json!({ "success": false, "error": message }))
}

#[derive(Default)]
pub struct ParsedInput {
    pub form: HashMap<String, String>,
    pub json: Option<Value>,
}

impl ParsedInput {
    pub fn get_str(&self, key: &str) -> String {
        if let Some(v) = self.form.get(key) {
            return v.clone();
        }
        if let Some(Value::Object(ref map)) = self.json {
            if let Some(val) = map.get(key) {
                return match val {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
            }
        }
        String::new()
    }

    pub fn get_csrf(&self) -> (Option<&str>, Option<&str>) {
        let f = self.form.get("csrf_token").map(|s| s.as_str());
        let j = self
            .json
            .as_ref()
            .and_then(|v| v.get("csrf_token"))
            .and_then(|v| v.as_str());
        (f, j)
    }

    pub fn is_json(&self) -> bool {
        self.json.is_some()
    }
}

pub async fn parse_body_input(headers: &HeaderMap, body: axum::body::Bytes) -> ParsedInput {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut out = ParsedInput::default();
    if body.is_empty() {
        return out;
    }

    if ct.contains("application/json") {
        if let Ok(val) = serde_json::from_slice::<Value>(&body) {
            if val.is_object() {
                out.json = Some(val);
            }
        }
        return out;
    }

    if ct.contains("multipart/form-data") {
        parse_multipart_fields(&ct_orig(headers), &body, &mut out.form);
        return out;
    }

    if ct.contains("application/x-www-form-urlencoded") {
        for (k, v) in url::form_urlencoded::parse(&body) {
            out.form.insert(k.into_owned(), v.into_owned());
        }
        return out;
    }

    for (k, v) in url::form_urlencoded::parse(&body) {
        out.form.insert(k.into_owned(), v.into_owned());
    }
    if out.form.is_empty() {
        if let Ok(val) = serde_json::from_slice::<Value>(&body) {
            if val.is_object() {
                out.json = Some(val);
            }
        }
    }
    out
}

fn ct_orig(headers: &HeaderMap) -> String {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn parse_multipart_fields(content_type: &str, body: &[u8], out: &mut HashMap<String, String>) {
    let boundary = content_type
        .split(';')
        .skip(1)
        .find_map(|param| {
            let (k, v) = param.trim().split_once('=')?;
            if k.trim().eq_ignore_ascii_case("boundary") {
                Some(v.trim().trim_matches('"').to_string())
            } else {
                None
            }
        });
    let Some(boundary) = boundary.filter(|b| !b.is_empty()) else {
        return;
    };

    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();

    // Split body on `--boundary`
    let mut start = 0usize;
    while let Some(pos) = find_subslice(&body[start..], delim_bytes) {
        let part_start = start + pos + delim_bytes.len();
        if part_start + 2 <= body.len() && &body[part_start..part_start + 2] == b"--" {
            break;
        }
        let next_pos = match find_subslice(&body[part_start..], delim_bytes) {
            Some(p) => part_start + p,
            None => break,
        };
        let mut part = &body[part_start..next_pos];
        if part.starts_with(b"\r\n") {
            part = &part[2..];
        } else if part.starts_with(b"\n") {
            part = &part[1..];
        }
        if part.ends_with(b"\r\n") {
            part = &part[..part.len() - 2];
        } else if part.ends_with(b"\n") {
            part = &part[..part.len() - 1];
        }

        let (hdr_bytes, val_bytes) = if let Some(idx) = find_subslice(part, b"\r\n\r\n") {
            (&part[..idx], &part[idx + 4..])
        } else if let Some(idx) = find_subslice(part, b"\n\n") {
            (&part[..idx], &part[idx + 2..])
        } else {
            start = next_pos;
            continue;
        };

        let hdr_str = String::from_utf8_lossy(hdr_bytes);
        let mut field_name: Option<String> = None;
        let mut is_file = false;
        for line in hdr_str.lines() {
            if line.to_ascii_lowercase().starts_with("content-disposition:") {
                for seg in line.split(';') {
                    let s = seg.trim();
                    if let Some((k, v)) = s.split_once('=') {
                        let k = k.trim().to_ascii_lowercase();
                        let v = v.trim().trim_matches('"');
                        if k == "name" {
                            field_name = Some(v.to_string());
                        } else if k == "filename" {
                            is_file = true;
                        }
                    }
                }
            }
        }
        if !is_file {
            if let Some(name) = field_name {
                out.insert(name, String::from_utf8_lossy(val_bytes).into_owned());
            }
        }
        start = next_pos;
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub async fn read_multipart_file_and_fields(
    mut mp: Multipart,
) -> (Option<(String, Vec<u8>)>, HashMap<String, String>) {
    let mut file_data: Option<(String, Vec<u8>)> = None;
    let mut fields = HashMap::new();
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let fname = field.file_name().map(|s| s.to_string());
        if name == "backup_file" || name == "file" {
            if let Ok(bytes) = field.bytes().await {
                file_data = Some((fname.unwrap_or_default(), bytes.to_vec()));
            }
        } else if let Ok(text) = field.text().await {
            fields.insert(name, text);
        }
    }
    (file_data, fields)
}
