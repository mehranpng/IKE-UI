mod auth;
mod backup;
mod config;
mod daemon;
mod db;
mod firewall;
mod metrics;
mod nginx;
mod proxy;
mod ratelimit;
mod routes;
mod state;
mod templates;
#[cfg(test)]
mod tests_http;
mod updater;
mod vici;

use crate::auth::generate_password_hash;
use crate::config::{Config, APP_VERSION, BUILD_COMMIT};
use crate::metrics::now_str;
use crate::state::AppState;
use rusqlite::{params, OptionalExtension};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(cmd) = args.get(1).map(|s| s.as_str()) {
        match cmd {
            "--version" | "-v" | "-V" => {
                if BUILD_COMMIT.is_empty() {
                    println!("ike-ui {APP_VERSION}");
                } else {
                    let short: String = BUILD_COMMIT.chars().take(7).collect();
                    println!("ike-ui {APP_VERSION} ({short})");
                }
                return;
            }
            "--init-db" => {
                let cfg = Config::from_env();
                let db = db::Db::new(cfg);
                if let Err(e) = db.init_db() {
                    eprintln!("[!] init_db failed: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "--sync-secrets" => {
                let cfg = Config::from_env();
                let db = db::Db::new(cfg.clone());
                let _ = db.init_db();
                let vici = vici::ViciManager::new(cfg);
                vici.sync_ipsec_secrets(&db);
                return;
            }
            "--set-config" => {
                if args.len() < 4 {
                    eprintln!("Usage: ike-ui --set-config <key> <value>");
                    std::process::exit(1);
                }
                let cfg = Config::from_env();
                let db = db::Db::new(cfg);
                let _ = db.init_db();
                db.set_system_config(&args[2], &args[3]);
                return;
            }
            "--reset-admin" => {
                if args.len() < 4 {
                    eprintln!("Usage: ike-ui --reset-admin <username> <password>");
                    std::process::exit(1);
                }
                let cfg = Config::from_env();
                let db = db::Db::new(cfg);
                let _ = db.init_db();
                let conn = db.open_conn().expect("open db");
                let hash = generate_password_hash(&args[3]);
                let existing: Option<i64> = conn
                    .query_row("SELECT id FROM admin LIMIT 1", [], |r| r.get(0))
                    .optional()
                    .ok()
                    .flatten();
                if let Some(id) = existing {
                    conn.execute(
                        "UPDATE admin SET username = ?1, password_hash = ?2 WHERE id = ?3",
                        params![args[2], hash, id],
                    )
                    .expect("update admin");
                } else {
                    conn.execute(
                        "INSERT INTO admin (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
                        params![args[2], hash, now_str()],
                    )
                    .expect("insert admin");
                }
                return;
            }
            "--get-admin" => {
                let cfg = Config::from_env();
                let db = db::Db::new(cfg);
                if let Ok(conn) = db.open_conn() {
                    if let Ok(u) =
                        conn.query_row("SELECT username FROM admin LIMIT 1", [], |r| {
                            r.get::<_, String>(0)
                        })
                    {
                        println!("{u}");
                    }
                }
                return;
            }
            "--setup-initial" => {
                if args.len() < 7 {
                    eprintln!(
                        "Usage: ike-ui --setup-initial <domain> <port> <panel_path> <admin_user> <admin_pass>"
                    );
                    std::process::exit(1);
                }
                let cfg = Config::from_env();
                let db = db::Db::new(cfg.clone());
                if let Err(e) = db.init_db() {
                    eprintln!("[!] init_db failed: {e}");
                    std::process::exit(1);
                }
                let conn = db.open_conn().expect("open db");
                let hash = generate_password_hash(&args[6]);
                let existing: Option<i64> = conn
                    .query_row("SELECT id FROM admin LIMIT 1", [], |r| r.get(0))
                    .optional()
                    .ok()
                    .flatten();
                if let Some(id) = existing {
                    conn.execute(
                        "UPDATE admin SET username = ?1, password_hash = ?2 WHERE id = ?3",
                        params![args[5], hash, id],
                    )
                    .expect("update admin");
                } else {
                    conn.execute(
                        "INSERT INTO admin (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
                        params![args[5], hash, now_str()],
                    )
                    .expect("insert admin");
                }
                drop(conn);
                db.set_system_config("server_domain", &args[2]);
                db.set_system_config("panel_port", &args[3]);
                db.set_system_config("panel_path", &args[4]);
                let vici = vici::ViciManager::new(cfg);
                vici.sync_ipsec_secrets(&db);
                return;
            }
            other => {
                eprintln!("Unknown flag: {other}");
                std::process::exit(1);
            }
        }
    }

    let cfg = Config::from_env();
    let bind_addr = cfg.bind_addr.clone();
    let state = Arc::new(AppState::new(cfg));

    if let Err(e) = state.db.init_db() {
        eprintln!("[!] Error in init_db: {e}");
    }
    state.vici.sync_ipsec_secrets(&state.db);
    let _ = state.firewall.sync_abuse_protection(&state.db, None);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    daemon::start_accounting_daemon(Arc::clone(&state), shutdown_rx.clone());
    daemon::start_update_checker_daemon(Arc::clone(&state), shutdown_rx);

    let app = routes::build_router(Arc::clone(&state));
    let addr: SocketAddr = bind_addr.parse().unwrap_or_else(|_| {
        eprintln!("[!] Invalid BIND_ADDR '{bind_addr}', falling back to 127.0.0.1:8000");
        "127.0.0.1:8000".parse().unwrap()
    });
    println!("[*] Starting IKE-UI v{APP_VERSION} (Rust) on http://{addr}...");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TCP listener");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    })
    .await
    .expect("HTTP server failed");

    state.proxy.cleanup_proxy_routing();
    state.firewall.cleanup_dns_shield();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
