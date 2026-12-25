use axum::http::header::{COOKIE, ORIGIN, REFERER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn generate_random_pwd(length: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..length)
        .map(|_| ALNUM[rng.gen_range(0..ALNUM.len())] as char)
        .collect()
}

pub fn generate_random_lower(length: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..length)
        .map(|_| (b'a' + rng.gen_range(0..26)) as char)
        .collect()
}

pub fn generate_hex_token(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
    hex::encode(buf)
}

pub fn generate_api_key() -> String {
    let mut buf = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
    format!("sk-{}", URL_SAFE_NO_PAD.encode(buf))
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Generates a Werkzeug-compatible scrypt password hash:
/// `scrypt:32768:8:1$<16-char-alnum-salt>$<64-byte-hex>`
pub fn generate_password_hash(password: &str) -> String {
    let salt = generate_random_pwd(16);
    let log_n: u8 = 15; // 1 << 15 = 32768
    let r: u32 = 8;
    let p: u32 = 1;
    let params = scrypt::Params::new(log_n, r, p, 64).expect("valid scrypt params");
    let mut dk = [0u8; 64];
    scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut dk)
        .expect("scrypt derivation failed");
    format!("scrypt:32768:8:1${salt}${}", hex::encode(dk))
}

/// Verifies Werkzeug password hashes:
/// - `scrypt:N:r:p$<salt>$<hex>`
/// - `pbkdf2:sha256[:iters]$<salt>$<hex>`
/// - `pbkdf2:sha512[:iters]$<salt>$<hex>`
/// - `pbkdf2:sha1[:iters]$<salt>$<hex>`
pub fn verify_password_hash(stored_hash: &str, password: &str) -> bool {
    let mut parts = stored_hash.splitn(3, '$');
    let (method, salt, expected_hex) = match (parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(s), Some(h)) if !m.is_empty() && !h.is_empty() => (m, s, h),
        _ => return false,
    };

    let expected = match hex::decode(expected_hex) {
        Ok(b) if !b.is_empty() => b,
        _ => return false,
    };

    if method == "scrypt" || method.starts_with("scrypt:") {
        let mut iter = method.split(':');
        let _ = iter.next(); // "scrypt"
        let n: u64 = iter.next().and_then(|s| s.parse().ok()).unwrap_or(32768);
        let r: u32 = iter.next().and_then(|s| s.parse().ok()).unwrap_or(8);
        let p: u32 = iter.next().and_then(|s| s.parse().ok()).unwrap_or(1);
        if n == 0 || !n.is_power_of_two() || r == 0 || p == 0 {
            return false;
        }
        let log_n = n.trailing_zeros() as u8;
        if log_n > 22 {
            return false;
        }
        let params = match scrypt::Params::new(log_n, r, p, expected.len()) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let mut actual = vec![0u8; expected.len()];
        if scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut actual).is_err() {
            return false;
        }
        return actual.ct_eq(&expected).into();
    }

    if method == "pbkdf2" || method.starts_with("pbkdf2:") {
        let mut iter = method.split(':');
        let _ = iter.next(); // "pbkdf2"
        let digest = iter.next().unwrap_or("sha256");
        let iterations: u32 = iter.next().and_then(|s| s.parse().ok()).unwrap_or(600_000);
        if iterations == 0 {
            return false;
        }
        let mut actual = vec![0u8; expected.len()];
        match digest {
            "sha256" => {
                pbkdf2::pbkdf2_hmac::<Sha256>(
                    password.as_bytes(),
                    salt.as_bytes(),
                    iterations,
                    &mut actual,
                );
            }
            "sha512" => {
                pbkdf2::pbkdf2_hmac::<Sha512>(
                    password.as_bytes(),
                    salt.as_bytes(),
                    iterations,
                    &mut actual,
                );
            }
            "sha1" => {
                pbkdf2::pbkdf2_hmac::<Sha1>(
                    password.as_bytes(),
                    salt.as_bytes(),
                    iterations,
                    &mut actual,
                );
            }
            _ => return false,
        }
        return actual.ct_eq(&expected).into();
    }

    false
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SessionData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_in: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_logged_in: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_user_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_auth_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_login_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flashes: Vec<(String, String)>,
}

impl SessionData {
    pub fn ensure_csrf_token(&mut self) -> String {
        if let Some(ref tok) = self.csrf_token {
            if !tok.is_empty() {
                return tok.clone();
            }
        }
        let tok = generate_hex_token(32);
        self.csrf_token = Some(tok.clone());
        tok
    }

    pub fn clear_admin(&mut self) {
        self.logged_in = None;
        self.admin_id = None;
        self.admin_user = None;
        self.auth_hash = None;
        self.login_time = None;
        self.csrf_token = None;
        self.sub_logged_in = None;
        self.sub_user_id = None;
        self.sub_username = None;
        self.sub_auth_hash = None;
        self.sub_password = None;
        self.sub_login_time = None;
    }

    pub fn clear_sub(&mut self) {
        self.sub_logged_in = None;
        self.sub_user_id = None;
        self.sub_username = None;
        self.sub_auth_hash = None;
        self.sub_password = None;
        self.sub_login_time = None;
    }

    pub fn push_flash(&mut self, category: &str, message: impl Into<String>) {
        self.flashes.push((category.to_string(), message.into()));
    }

    pub fn take_flashes(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.flashes)
    }

    pub fn migrate_legacy_sub_password(&mut self) {
        if self.sub_auth_hash.is_none() {
            if let Some(pwd) = self.sub_password.take() {
                self.sub_auth_hash = Some(sha256_hex(&pwd));
            }
        }
    }
}

pub const SESSION_COOKIE_NAME: &str = "ike_session";

pub fn decode_session_cookie(headers: &HeaderMap, secret_key: &[u8]) -> SessionData {
    let raw_cookie = match get_cookie(headers, SESSION_COOKIE_NAME) {
        Some(v) => v,
        None => return SessionData::default(),
    };

    let (payload_b64, sig_b64) = match raw_cookie.split_once('.') {
        Some(pair) => pair,
        None => return SessionData::default(),
    };

    let sig_bytes = match URL_SAFE_NO_PAD.decode(sig_b64) {
        Ok(b) => b,
        Err(_) => return SessionData::default(),
    };

    let mut mac = match HmacSha256::new_from_slice(secret_key) {
        Ok(m) => m,
        Err(_) => return SessionData::default(),
    };
    mac.update(payload_b64.as_bytes());
    let expected = mac.finalize().into_bytes();
    if expected.as_slice().ct_eq(&sig_bytes).unwrap_u8() != 1 {
        return SessionData::default();
    }

    let payload_bytes = match URL_SAFE_NO_PAD.decode(payload_b64) {
        Ok(b) => b,
        Err(_) => return SessionData::default(),
    };
    serde_json::from_slice(&payload_bytes).unwrap_or_default()
}

pub fn encode_session_cookie(
    session: &SessionData,
    secret_key: &[u8],
    max_age_secs: Option<i64>,
    secure: bool,
) -> HeaderValue {
    let json = serde_json::to_vec(session).unwrap_or_else(|_| b"{}".to_vec());
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);

    let mut mac = HmacSha256::new_from_slice(secret_key).expect("HMAC key");
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={payload_b64}.{sig_b64}; Path=/; HttpOnly; SameSite=Lax"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    if let Some(age) = max_age_secs {
        cookie.push_str(&format!("; Max-Age={}", age.max(0)));
    }
    HeaderValue::from_str(&cookie).expect("valid Set-Cookie header")
}

pub fn attach_session_cookie(
    resp_headers: &mut HeaderMap,
    session: &SessionData,
    secret_key: &[u8],
    max_age_secs: Option<i64>,
    secure: bool,
) {
    let val = encode_session_cookie(session, secret_key, max_age_secs, secure);
    resp_headers.append(SET_COOKIE, val);
}

pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let s = val.to_str().ok()?;
        for part in s.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn verify_admin_csrf(
    method: &axum::http::Method,
    headers: &HeaderMap,
    form_token: Option<&str>,
    json_token: Option<&str>,
    session: &SessionData,
    host: &str,
) -> bool {
    if matches!(
        method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    ) {
        return true;
    }

    let expected = match session.csrf_token.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => return false,
    };

    let candidate = headers
        .get("X-CSRFToken")
        .or_else(|| headers.get("X-CSRF-Token"))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .or_else(|| form_token.filter(|s| !s.is_empty()))
        .or_else(|| json_token.filter(|s| !s.is_empty()));

    match candidate {
        Some(c) if constant_time_eq_str(expected, c) => {}
        _ => return false,
    }

    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let origin_host = origin
            .split("://")
            .last()
            .unwrap_or("")
            .trim_end_matches('/');
        if !host.is_empty() && origin_host != host {
            return false;
        }
    } else if let Some(referer) = headers.get(REFERER).and_then(|v| v.to_str().ok()) {
        let ref_host = referer
            .split("://")
            .last()
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("");
        if !host.is_empty() && ref_host != host {
            return false;
        }
    }

    true
}

pub fn extract_api_key(headers: &HeaderMap) -> String {
    if let Some(val) = headers.get("X-API-Key").and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(auth) = headers.get("Authorization").and_then(|v| v.to_str().ok()) {
        if auth.len() >= 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            return auth[7..].trim().to_string();
        }
    }
    String::new()
}

pub fn _unused_std_b64_guard(_: &str) -> String {
    STANDARD.encode(b"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrypt_roundtrip_and_format() {
        let h = generate_password_hash("StrongPass!123");
        assert!(h.starts_with("scrypt:32768:8:1$"));
        assert!(verify_password_hash(&h, "StrongPass!123"));
        assert!(!verify_password_hash(&h, "wrong"));
    }

    #[test]
    fn test_pbkdf2_werkzeug_verify() {
        let salt = "abcdef1234567890";
        let mut dk = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"secretpw", salt.as_bytes(), 1000, &mut dk);
        let stored = format!("pbkdf2:sha256:1000${salt}${}", hex::encode(dk));
        assert!(verify_password_hash(&stored, "secretpw"));
        assert!(!verify_password_hash(&stored, "nope"));
    }

    #[test]
    fn test_cookie_sign_and_tamper() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let mut sess = SessionData::default();
        sess.logged_in = Some(true);
        sess.admin_user = Some("rootadmin".into());
        let val = encode_session_cookie(&sess, secret, Some(3600), true);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(COOKIE, val.to_str().unwrap().split(';').next().unwrap().parse().unwrap());
        let decoded = decode_session_cookie(&hdrs, secret);
        assert_eq!(decoded.logged_in, Some(true));
        assert_eq!(decoded.admin_user.as_deref(), Some("rootadmin"));

        // Wrong secret must fail
        let bad = decode_session_cookie(&hdrs, b"wrong-secret-key-0123456789abcde");
        assert_eq!(bad.logged_in, None);
    }
}
