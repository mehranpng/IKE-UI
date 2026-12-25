use crate::auth::generate_random_pwd;
use crate::config::APP_VERSION;
use crate::db::Db;
use crate::metrics::now_str;
use crate::vici::ViciManager;
use chrono::Local;
use rusqlite::backup::Backup;
use rusqlite::{params, types::ValueRef, Connection};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct ParsedBackupUser {
    pub username: String,
    pub password: String,
    pub max_traffic_gb: f64,
    pub used_traffic_bytes: i64,
    pub created_at: String,
    pub expire_date: Option<String>,
    pub is_active: i64,
    pub note: String,
    pub last_online_at: Option<String>,
    pub last_ip: Option<String>,
    pub max_devices: i64,
    pub inactive_since: Option<String>,
}

pub fn has_valid_sqlite_ext(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3")
}

pub fn validate_uploaded_sqlite_db(
    file_bytes: &[u8],
    filename: Option<&str>,
) -> Result<Vec<ParsedBackupUser>, String> {
    if let Some(fname) = filename {
        if !has_valid_sqlite_ext(fname) {
            return Err(
                "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed.".into(),
            );
        }
    }
    if file_bytes.is_empty() {
        return Err("No file content received.".into());
    }
    if file_bytes.len() < 16 || &file_bytes[..16] != b"SQLite format 3\0" {
        return Err(
            "Invalid file signature. The uploaded file is not a valid SQLite 3 database.".into(),
        );
    }

    let tmp_path = std::env::temp_dir().join(format!(
        "ikeui_restore_{}_{}.db",
        std::process::id(),
        generate_random_pwd(8)
    ));
    let res = (|| -> Result<Vec<ParsedBackupUser>, String> {
        fs::write(&tmp_path, file_bytes)
            .map_err(|_| "Failed to write temporary database file.".to_string())?;
        let conn = Connection::open(&tmp_path)
            .map_err(|_| "Failed to parse database file. The uploaded file may be corrupted or invalid.".to_string())?;
        let _ = conn.busy_timeout(Duration::from_secs(5));
        let _ = conn.execute_batch("PRAGMA trusted_schema = OFF;");

        let integrity: String = conn
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
            .map_err(|_| "The database file appears corrupted (integrity check failed).".to_string())?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err("The database file appears corrupted (integrity check failed).".into());
        }

        let has_users: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='users'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            > 0;
        if !has_users {
            return Err("Incompatible database: Table 'users' was not found in the uploaded file.".into());
        }

        let mut col_stmt = conn
            .prepare("PRAGMA table_info(users);")
            .map_err(|_| "Failed to inspect users table.".to_string())?;
        let cols: HashSet<String> = col_stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|_| "Failed to read users columns.".to_string())?
            .flatten()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        drop(col_stmt);

        if !cols.contains("username") || !cols.contains("password") {
            return Err(
                "Incompatible table schema: Missing required 'username' or 'password' columns."
                    .into(),
            );
        }

        let mut stmt = conn
            .prepare("SELECT * FROM users;")
            .map_err(|_| "Failed to query users table.".to_string())?;
        let col_names: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        let mut parsed = Vec::new();
        let mut seen = HashSet::new();
        let now = now_str();
        let mut row_count = 0usize;

        let mut rows = stmt
            .query([])
            .map_err(|_| "Failed to iterate users rows.".to_string())?;
        while let Some(row) = rows
            .next()
            .map_err(|_| "Failed to read user row.".to_string())?
        {
            row_count += 1;
            let get_str = |name: &str| -> Option<String> {
                let idx = col_names.iter().position(|c| c == name)?;
                match row.get_ref(idx).ok()? {
                    ValueRef::Null => None,
                    ValueRef::Integer(i) => Some(i.to_string()),
                    ValueRef::Real(f) => Some(f.to_string()),
                    ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
                    ValueRef::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
                }
            };
            let uname = get_str("username").unwrap_or_default().trim().to_string();
            if uname.is_empty() {
                continue;
            }
            let lower = uname.to_ascii_lowercase();
            if !seen.insert(lower) {
                continue;
            }
            let mut pwd = get_str("password").unwrap_or_default().trim().to_string();
            if pwd.is_empty() {
                pwd = generate_random_pwd(8);
            }
            let max_traffic = get_str("max_traffic_gb")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let used_traffic = get_str("used_traffic_bytes")
                .and_then(|s| s.parse::<f64>().ok())
                .map(|f| f as i64)
                .unwrap_or(0);
            let created = get_str("created_at")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| now.clone());
            let expire = get_str("expire_date")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let is_active = match get_str("is_active").and_then(|s| s.parse::<i64>().ok()) {
                Some(0) => 0,
                _ => 1,
            };
            let note = get_str("note").unwrap_or_default().trim().to_string();
            let last_online = get_str("last_online_at")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let last_ip = get_str("last_ip")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let max_devices = get_str("max_devices")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(10)
                .clamp(1, 10);
            let inactive_since = get_str("inactive_since")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            parsed.push(ParsedBackupUser {
                username: uname,
                password: pwd,
                max_traffic_gb: max_traffic,
                used_traffic_bytes: used_traffic,
                created_at: created,
                expire_date: expire,
                is_active,
                note,
                last_online_at: last_online,
                last_ip,
                max_devices,
                inactive_since,
            });
        }

        if row_count == 0 {
            return Err("The uploaded database contains 0 user records.".into());
        }
        if parsed.is_empty() {
            return Err("No valid user accounts found in the database.".into());
        }
        Ok(parsed)
    })();

    let _ = fs::remove_file(&tmp_path);
    res
}

pub fn build_users_backup(db: &Db) -> Result<(Vec<u8>, String), String> {
    let conn = db.open_conn().map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare("SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, inactive_since FROM users ORDER BY id ASC")
        .map_err(|e| e.to_string())?;
    let now = now_str();
    let users: Vec<ParsedBackupUser> = stmt
        .query_map([], |r| {
            Ok(ParsedBackupUser {
                username: r.get("username")?,
                password: r.get("password")?,
                max_traffic_gb: r.get::<_, Option<f64>>("max_traffic_gb")?.unwrap_or(0.0),
                used_traffic_bytes: r.get::<_, Option<i64>>("used_traffic_bytes")?.unwrap_or(0),
                created_at: r
                    .get::<_, Option<String>>("created_at")?
                    .unwrap_or_else(|| now.clone()),
                expire_date: r.get("expire_date").ok().flatten(),
                is_active: r.get::<_, Option<i64>>("is_active")?.unwrap_or(1),
                note: r.get::<_, Option<String>>("note")?.unwrap_or_default(),
                last_online_at: r.get("last_online_at").ok().flatten(),
                last_ip: r.get("last_ip").ok().flatten(),
                max_devices: r
                    .get::<_, Option<i64>>("max_devices")
                    .ok()
                    .flatten()
                    .unwrap_or(10),
                inactive_since: r.get("inactive_since").ok().flatten(),
            })
        })
        .map_err(|e| e.to_string())?
        .flatten()
        .collect();
    drop(stmt);
    drop(conn);

    let tmp_path = std::env::temp_dir().join(format!(
        "ikeui_users_bkp_{}_{}.db",
        std::process::id(),
        generate_random_pwd(8)
    ));
    let res = (|| -> Result<(Vec<u8>, String), String> {
        let export = Connection::open(&tmp_path).map_err(|e| e.to_string())?;
        export
            .execute_batch(
                "
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    max_traffic_gb REAL DEFAULT 0,
                    used_traffic_bytes INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    expire_date TEXT,
                    is_active INTEGER DEFAULT 1,
                    note TEXT DEFAULT '',
                    last_online_at TEXT,
                    last_ip TEXT,
                    max_devices INTEGER DEFAULT 10,
                    inactive_since TEXT DEFAULT NULL,
                    dns_shield TEXT DEFAULT 'off'
                );
                CREATE TABLE _ike_backup_meta (
                    backup_type TEXT,
                    created_at TEXT,
                    app_version TEXT,
                    user_count INTEGER
                );
                ",
            )
            .map_err(|e| e.to_string())?;
        export
            .execute(
                "INSERT INTO _ike_backup_meta (backup_type, created_at, app_version, user_count) VALUES ('users_backup', ?1, ?2, ?3)",
                params![now, APP_VERSION, users.len() as i64],
            )
            .map_err(|e| e.to_string())?;
        for u in &users {
            export
                .execute(
                    "INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, inactive_since)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                    params![
                        u.username,
                        u.password,
                        u.max_traffic_gb,
                        u.used_traffic_bytes,
                        u.created_at,
                        u.expire_date,
                        u.is_active,
                        u.note,
                        u.last_online_at,
                        u.last_ip,
                        u.max_devices,
                        u.inactive_since
                    ],
                )
                .map_err(|e| e.to_string())?;
        }
        drop(export);
        let data = fs::read(&tmp_path).map_err(|e| e.to_string())?;
        let fname = format!(
            "ike_users_backup_{}.db",
            Local::now().format("%Y%m%d_%H%M%S")
        );
        Ok((data, fname))
    })();
    let _ = fs::remove_file(&tmp_path);
    res
}

pub fn build_full_backup(db: &Db) -> Result<(Vec<u8>, String), String> {
    let tmp_path = std::env::temp_dir().join(format!(
        "ikeui_full_bkp_{}_{}.db",
        std::process::id(),
        generate_random_pwd(8)
    ));
    let res = (|| -> Result<(Vec<u8>, String), String> {
        let src = db.open_conn().map_err(|e| e.to_string())?;
        let mut dst = Connection::open(&tmp_path).map_err(|e| e.to_string())?;
        {
            let backup = Backup::new(&src, &mut dst).map_err(|e| e.to_string())?;
            backup
                .run_to_completion(100, Duration::from_millis(5), None)
                .map_err(|e| e.to_string())?;
        }
        drop(dst);
        drop(src);
        let data = fs::read(&tmp_path).map_err(|e| e.to_string())?;
        let fname = format!(
            "ike_panel_full_backup_{}.db",
            Local::now().format("%Y%m%d_%H%M%S")
        );
        Ok((data, fname))
    })();
    let _ = fs::remove_file(&tmp_path);
    res
}

pub fn execute_users_restore(
    db: &Db,
    vici: &ViciManager,
    users: &[ParsedBackupUser],
) -> Result<(), String> {
    let mut conn = db.open_conn().map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let now = now_str();
    tx.execute("DELETE FROM users;", [])
        .map_err(|e| e.to_string())?;
    for u in users {
        let inact = if u.is_active == 0 {
            Some(u.inactive_since.clone().unwrap_or_else(|| now.clone()))
        } else {
            None
        };
        tx.execute(
            "INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, inactive_since)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                u.username,
                u.password,
                u.max_traffic_gb,
                u.used_traffic_bytes,
                u.created_at,
                u.expire_date,
                u.is_active,
                u.note,
                u.last_online_at,
                u.last_ip,
                u.max_devices,
                inact
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    drop(conn);

    vici.sync_ipsec_secrets(db);
    vici.disconnect_all_sas(db);
    let _ = Path::new("");
    Ok(())
}
