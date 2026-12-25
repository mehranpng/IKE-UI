use crate::auth::{generate_password_hash, verify_password_hash};
use crate::backup::validate_uploaded_sqlite_db;
use crate::config::Config;
use crate::metrics::now_str;
use crate::routes::build_router;
use crate::state::AppState;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rusqlite::params;
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use tower::ServiceExt;

fn test_state() -> (Arc<AppState>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ikeui_http_test_{}_{}",
        std::process::id(),
        crate::auth::generate_random_pwd(6)
    ));
    let _ = fs::create_dir_all(&dir);
    let db_path = dir.join("panel.db");
    let secret_key = b"0123456789abcdef0123456789abcdef".to_vec();
    let cfg = Config {
        install_dir: dir.clone(),
        db_path: db_path.clone(),
        config_dir: dir.clone(),
        secrets_path: dir.join("ipsec.secrets"),
        swanctl_secrets_path: dir.join("secrets.conf"),
        swanctl_conf_path: dir.join("ikev2-vpn.conf"),
        server_domain: "vpn.test.local".into(),
        bind_addr: "127.0.0.1:0".into(),
        sing_box_bin: dir.join("sing-box"),
        proxy_engine_config_path: dir.join("proxy-engine.json"),
        update_lock_file: dir.join("update.lock"),
        update_status_file: dir.join("update_status.json"),
        update_script_file: dir.join("updater.sh"),
        update_log_file: dir.join("update.log"),
        secret_key,
    };
    let state = Arc::new(AppState::new(cfg));
    state.db.init_db().expect("init_db");

    // Seed known admin
    let conn = state.db.open_conn().expect("open_conn");
    conn.execute("DELETE FROM admin", []).unwrap();
    conn.execute(
        "INSERT INTO admin (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
        params!["admin", generate_password_hash("AdminPass123"), now_str()],
    )
    .unwrap();
    state.db.set_system_config("panel_path", "secretpanel");
    state.db.set_system_config("sub_path", "sub");
    state.db.set_system_config("server_domain", "vpn.test.local");
    (state, dir)
}

fn extract_cookie_pair(headers: &axum::http::HeaderMap) -> String {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .last()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .unwrap_or("")
        .to_string()
}

fn extract_csrf(html: &str) -> String {
    let needle = "name=\"csrf-token\" content=\"";
    if let Some(pos) = html.find(needle) {
        let rest = &html[pos + needle.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    let needle2 = "name=\"csrf_token\" value=\"";
    if let Some(pos) = html.find(needle2) {
        let rest = &html[pos + needle2.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

#[tokio::test]
async fn test_full_http_flows_security_and_api_v1() {
    let (state, dir) = test_state();
    let app = build_router(Arc::clone(&state));

    // 1. GET /login with X-Forwarded-Prefix
    let req = Request::builder()
        .uri("/login")
        .header("X-Forwarded-Prefix", "/secretpanel")
        .header("X-Real-IP", "10.0.0.1")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("X-Content-Type-Options").unwrap(), "nosniff");
    assert_eq!(resp.headers().get("X-Frame-Options").unwrap(), "DENY");
    assert_eq!(resp.headers().get("Referrer-Policy").unwrap(), "same-origin");
    let cookie = extract_cookie_pair(resp.headers());
    assert!(cookie.starts_with("ike_session="));

    // 2. Wrong password returns 401
    let req = Request::builder()
        .method("POST")
        .uri("/login")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Requested-With", "XMLHttpRequest")
        .header("X-Real-IP", "10.0.0.2")
        .body(Body::from("username=admin&password=wrong"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid login returns 200 and session cookie
    let req = Request::builder()
        .method("POST")
        .uri("/login")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Requested-With", "XMLHttpRequest")
        .header("X-Forwarded-Prefix", "/secretpanel")
        .header("X-Real-IP", "10.0.0.3")
        .body(Body::from("username=admin&password=AdminPass123"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let admin_cookie = extract_cookie_pair(resp.headers());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let j: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(j["success"], true);
    assert_eq!(j["redirect"], "/secretpanel/");

    // 3b. Valid login via multipart/form-data (browser FormData) also returns 200
    let mp_boundary = "----IkeUiTestBoundary123";
    let mp_body = format!(
        "--{mp_boundary}\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nadmin\r\n--{mp_boundary}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nAdminPass123\r\n--{mp_boundary}--\r\n"
    );
    let req = Request::builder()
        .method("POST")
        .uri("/login")
        .header(
            CONTENT_TYPE,
            format!("multipart/form-data; boundary={mp_boundary}"),
        )
        .header("X-Requested-With", "XMLHttpRequest")
        .header("X-Forwarded-Prefix", "/secretpanel")
        .header("X-Real-IP", "10.0.0.4")
        .body(Body::from(mp_body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j["success"], true);

    // 4. GET / dashboard with prefix
    let req = Request::builder()
        .uri("/")
        .header(COOKIE, &admin_cookie)
        .header("X-Forwarded-Prefix", "/secretpanel")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let dash_html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let csrf = extract_csrf(&dash_html);
    assert!(!csrf.is_empty(), "CSRF token missing from dashboard");
    assert!(dash_html.contains("v2.0.0"));

    // 5. CSRF enforcement on POST /user/add
    let req = Request::builder()
        .method("POST")
        .uri("/user/add")
        .header(COOKIE, &admin_cookie)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Requested-With", "XMLHttpRequest")
        .body(Body::from("username=alice&password=AlicePass123&max_traffic_gb=10&duration_days=30&max_devices=2"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 6. POST /user/add with valid CSRF succeeds
    let req = Request::builder()
        .method("POST")
        .uri("/user/add")
        .header(COOKIE, &admin_cookie)
        .header("X-CSRFToken", &csrf)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Requested-With", "XMLHttpRequest")
        .body(Body::from("username=alice&password=AlicePass123&max_traffic_gb=10&duration_days=30&max_devices=2"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j["success"], true);
    assert_eq!(j["username"], "alice");

    // 7. GET /api/users finds alice
    let req = Request::builder()
        .uri("/api/users?q=alice&page=1&per_page=10")
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j["pagination"]["total_items"], 1);
    assert_eq!(j["users"][0]["username"], "alice");

    // 8. Sub-portal isolation: 404 when X-Forwarded-Prefix is non-empty
    let req = Request::builder()
        .uri("/sub")
        .header("X-Forwarded-Prefix", "/secretpanel")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 9. Sub-portal login + DNS Shield update
    let req = Request::builder()
        .method("POST")
        .uri("/sub/login")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Requested-With", "XMLHttpRequest")
        .header("X-Real-IP", "10.0.0.9")
        .body(Body::from("username=alice&password=AlicePass123"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sub_cookie = extract_cookie_pair(resp.headers());

    let req = Request::builder()
        .uri("/sub")
        .header(COOKIE, &sub_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sub_html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let sub_csrf = extract_csrf(&sub_html);
    assert!(sub_html.contains("alice"));

    let req = Request::builder()
        .method("POST")
        .uri("/sub/dns-shield")
        .header(COOKIE, &sub_cookie)
        .header("X-CSRFToken", &sub_csrf)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"mode":"ads_scam"}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j["dns_shield"], "ads_scam");

    // 10. Settings page renders with comma formatting & API key creation works
    let req = Request::builder()
        .uri("/settings")
        .header(COOKIE, &admin_cookie)
        .header("X-Forwarded-Prefix", "/secretpanel")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req = Request::builder()
        .method("POST")
        .uri("/settings/create-api-key")
        .header(COOKIE, &admin_cookie)
        .header("X-CSRFToken", &csrf)
        .header("X-Requested-With", "XMLHttpRequest")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let api_key = j["api_key"].as_str().unwrap().to_string();
    assert!(api_key.starts_with("sk-"));

    // 11. Public API v1 auth enforcement + CRUD
    let req = Request::builder().uri("/api/v1/ping").body(Body::empty()).unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    let req = Request::builder()
        .uri("/api/v1/ping")
        .header("X-API-Key", &api_key)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/users")
        .header("Authorization", format!("Bearer {api_key}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"bob","password":"BobPassword12","max_traffic_gb":5,"duration_days":7,"max_devices":3}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let bob_id = j["user"]["id"].as_i64().unwrap();

    let req = Request::builder()
        .uri("/api/v1/stats")
        .header("X-API-Key", &api_key)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j["version"], "2.0.0");
    assert_eq!(j["stats"]["total_accounts"], 2);

    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/users/{bob_id}"))
        .header("X-API-Key", &api_key)
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);

    // 12. Users backup downloads valid SQLite file that passes restore validator
    let req = Request::builder()
        .uri("/backup/users")
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bkp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed_users = validate_uploaded_sqlite_db(&bkp_bytes, Some("users.db")).unwrap();
    assert_eq!(parsed_users.len(), 1);
    assert_eq!(parsed_users[0].username, "alice");

    // 13. Full backup downloads valid SQLite file
    let req = Request::builder()
        .uri("/backup/full")
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let full_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(full_bytes.starts_with(b"SQLite format 3\0"));

    // 14. Rate limiter triggers 429 on repeated admin login failures for same IP+user
    let mut got_429 = false;
    for _ in 0..12 {
        let req = Request::builder()
            .method("POST")
            .uri("/login")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("X-Requested-With", "XMLHttpRequest")
            .header("X-Real-IP", "10.99.99.99")
            .body(Body::from("username=ratetest&password=bad"))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "Expected 429 rate limit on repeated login attempts");

    // 15. Verify scrypt hash verification works directly
    let h = generate_password_hash("checkme");
    assert!(verify_password_hash(&h, "checkme"));

    // 16. Verify SSE snapshot endpoint returns valid event stream
    let req = Request::builder()
        .uri("/api/stream")
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp
        .headers()
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/event-stream"));

    // Silence unused var warning
    let _ = cookie;
    let _ = fs::remove_dir_all(&dir);
}
