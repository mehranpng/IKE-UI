use crate::db::{ProxyFull, UserRow};
use crate::metrics::{now_f64, now_str};
use crate::state::AppState;
use crate::updater::check_for_updates;
use chrono::{Duration as ChronoDuration, Local, NaiveDateTime};
use rusqlite::{params, Connection};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

pub fn start_update_checker_daemon(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            _ = shutdown.changed() => return,
        }
        loop {
            let _ = check_for_updates(&state.db, true).await;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(6 * 3600)) => {}
                _ = shutdown.changed() => return,
            }
        }
    });
}

pub fn start_accounting_daemon(state: Arc<AppState>, shutdown: watch::Receiver<bool>) {
    let lock_dir = &state.cfg.config_dir;
    let _ = fs::create_dir_all(lock_dir);
    let lock_path = lock_dir.join("ike_accounting_daemon.lock");

    let lock_file = match OpenOptions::new().create(true).write(true).truncate(true).open(&lock_path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let locked = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 };
    if !locked {
        return;
    }

    std::thread::Builder::new()
        .name("AccountingDaemon".into())
        .spawn(move || {
            let _keep_lock = lock_file;
            run_accounting_loop(state, shutdown);
        })
        .ok();
}

fn load_users(conn: &Connection) -> Vec<UserRow> {
    let mut out = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, proxy_id, inactive_since, dns_shield FROM users",
    ) {
        if let Ok(rows) = stmt.query_map([], UserRow::from_row) {
            for u in rows.flatten() {
                out.push(u);
            }
        }
    }
    out
}

fn load_proxies_full(conn: &Connection) -> HashMap<i64, ProxyFull> {
    let mut map = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, name, protocol, host, port, username, password, is_active, last_check_country FROM proxies",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok(ProxyFull {
                id: r.get("id")?,
                name: r.get::<_, Option<String>>("name")?.unwrap_or_default(),
                protocol: r
                    .get::<_, Option<String>>("protocol")?
                    .unwrap_or_else(|| "socks5".into()),
                host: r.get::<_, Option<String>>("host")?.unwrap_or_default(),
                port: r.get::<_, Option<i64>>("port")?.unwrap_or(0),
                username: r.get::<_, Option<String>>("username")?.unwrap_or_default(),
                password: r.get::<_, Option<String>>("password")?.unwrap_or_default(),
                is_active: r.get::<_, Option<i64>>("is_active")?.unwrap_or(1),
                last_check_country: r
                    .get::<_, Option<String>>("last_check_country")
                    .ok()
                    .flatten()
                    .unwrap_or_default(),
            })
        }) {
            for p in rows.flatten() {
                map.insert(p.id, p);
            }
        }
    }
    map
}

fn run_accounting_loop(state: Arc<AppState>, shutdown: watch::Receiver<bool>) {
    const TRAFFIC_REFRESH_INTERVAL: f64 = 30.0;
    const ONLINE_REFRESH_INTERVAL: f64 = 30.0;

    let mut last_seen_child_bytes: HashMap<(String, String), (i64, f64)> = HashMap::new();
    let mut last_persisted_traffic: HashMap<(String, String), (i64, f64)> = HashMap::new();
    let mut last_persisted_online: HashMap<String, (String, f64)> = HashMap::new();
    let mut state_loaded = false;
    let mut startup_pending = true;
    let mut last_api_prune = 0.0_f64;
    let mut last_auto_delete = 0.0_f64;
    let mut last_traffic_prune = 0.0_f64;
    let mut daemon_conn: Option<(Connection, Option<u64>)> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let res = (|| -> Result<(), String> {
            let cur_ino = fs::metadata(&state.cfg.db_path).ok().map(|m| m.ino());
            let need_reopen = match daemon_conn.as_ref() {
                None => true,
                Some((_, old_ino)) => match (old_ino, cur_ino) {
                    (Some(a), Some(b)) => *a != b,
                    _ => false,
                },
            };
            if need_reopen {
                let c = state.db.open_conn().map_err(|e| e.to_string())?;
                daemon_conn = Some((c, cur_ino));
            }
            let conn = &daemon_conn.as_ref().unwrap().0;

            let mut users = load_users(conn);
            let db_usernames: HashSet<String> = users.iter().map(|u| u.username.clone()).collect();

            let vpn_enabled = state.db.get_system_config("vpn_enabled", "1") == "1";
            let mut online = state.vici.fetch_online_users_raw(&state.db, Some(&db_usernames));
            if !vpn_enabled && !online.is_empty() {
                state.vici.disconnect_all_sas(&state.db);
                online.clear();
            }
            state.vici.set_online_cache(online.clone());

            let active_usernames: HashSet<String> = online.keys().cloned().collect();
            let active_sas: HashSet<String> = online
                .values()
                .flat_map(|d| d.sa_ids.iter().cloned())
                .collect();
            state.vici.prune_live_speeds(&active_usernames, &active_sas, 60.0);

            let now_dt = Local::now().naive_local();
            let now_s = now_str();
            let now_ts = now_f64();

            if !state_loaded {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT username, child_key, bytes_total, last_seen FROM traffic_accounting",
                ) {
                    if let Ok(rows) = stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, f64>(3)?,
                        ))
                    }) {
                        for (u, ck, bt, ls) in rows.flatten() {
                            last_seen_child_bytes.insert((u.clone(), ck.clone()), (bt, ls));
                            last_persisted_traffic.insert((u, ck), (bt, ls));
                        }
                    }
                }
                state_loaded = true;
            }

            let mut user_deltas: HashMap<String, i64> = HashMap::new();
            let mut current_state: HashMap<(String, String), (i64, f64)> = HashMap::new();

            for (username, data) in &online {
                for sa in data.sas.values() {
                    for (ck, cdata) in &sa.child_sas {
                        let key = (username.clone(), ck.clone());
                        let curr_bytes = cdata.bytes_total.max(0);
                        let delta = match last_seen_child_bytes.get(&key) {
                            Some(&(prev_b, _)) => {
                                let prev_b = prev_b.max(0);
                                if curr_bytes >= prev_b {
                                    curr_bytes - prev_b
                                } else {
                                    curr_bytes
                                }
                            }
                            None if startup_pending => 0,
                            None => curr_bytes,
                        };
                        current_state.insert(key.clone(), (curr_bytes, now_ts));
                        if delta > 0 {
                            *user_deltas.entry(username.clone()).or_insert(0) += delta;
                        }

                        let should_persist = match last_persisted_traffic.get(&key) {
                            None => true,
                            Some(&(pb, pts)) => {
                                pb != curr_bytes || (now_ts - pts) >= TRAFFIC_REFRESH_INTERVAL
                            }
                        };
                        if should_persist {
                            let _ = conn.execute(
                                "INSERT OR REPLACE INTO traffic_accounting (username, child_key, bytes_total, last_seen)
                                 VALUES (?1, ?2, ?3, ?4)",
                                params![username, ck, curr_bytes, now_ts],
                            );
                            last_persisted_traffic.insert(key, (curr_bytes, now_ts));
                        }
                    }
                }
            }

            if (now_ts - last_traffic_prune) >= 300.0 {
                last_traffic_prune = now_ts;
                let cutoff = now_ts - 86_400.0;
                let _ = conn.execute(
                    "DELETE FROM traffic_accounting WHERE last_seen < ?1",
                    params![cutoff],
                );
                last_seen_child_bytes.retain(|_, &mut (_, ts)| ts >= cutoff);
                last_persisted_traffic.retain(|_, &mut (_, ts)| ts >= cutoff);
            }

            for (username, data) in &online {
                let cip = &data.client_ip;
                let need_upd = match last_persisted_online.get(username) {
                    None => true,
                    Some((prev_ip, pts)) => {
                        (!cip.is_empty() && prev_ip != cip)
                            || (now_ts - *pts) >= ONLINE_REFRESH_INTERVAL
                    }
                };
                if need_upd {
                    if !cip.is_empty() {
                        let _ = conn.execute(
                            "UPDATE users SET last_online_at = ?1, last_ip = ?2 WHERE username = ?3",
                            params![now_s, cip, username],
                        );
                    } else {
                        let _ = conn.execute(
                            "UPDATE users SET last_online_at = ?1 WHERE username = ?2",
                            params![now_s, username],
                        );
                    }
                    let stored_ip = if !cip.is_empty() {
                        cip.clone()
                    } else {
                        last_persisted_online
                            .get(username)
                            .map(|(p, _)| p.clone())
                            .unwrap_or_default()
                    };
                    last_persisted_online.insert(username.clone(), (stored_ip, now_ts));
                }
            }
            if last_persisted_online.len() > active_usernames.len() {
                last_persisted_online.retain(|u, _| active_usernames.contains(u));
            }

            let mut total_delta = 0i64;
            for (username, delta) in &user_deltas {
                let _ = conn.execute(
                    "UPDATE users SET used_traffic_bytes = COALESCE(used_traffic_bytes, 0) + ?1 WHERE username = ?2",
                    params![delta, username],
                );
                total_delta += *delta;
            }
            if total_delta > 0 {
                let _ = conn.execute(
                    "INSERT INTO system_config (key, value) VALUES ('all_time_traffic_bytes', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = CAST((CAST(COALESCE(system_config.value, '0') AS INTEGER) + excluded.value) AS TEXT)",
                    params![total_delta],
                );
            }

            if (now_ts - last_api_prune) > 300.0 {
                last_api_prune = now_ts;
                state.db.prune_api_request_logs();
            }

            last_seen_child_bytes.extend(current_state);
            startup_pending = false;

            if !user_deltas.is_empty() {
                users = load_users(conn);
            }
            let proxies_by_id = load_proxies_full(conn);

            let mut should_resync = false;
            for u in &users {
                let is_active = u.is_active;
                let inact_str = u.inactive_since.as_deref().unwrap_or("").trim();
                let mut needs_disable = false;

                if let Some(ref exp) = u.expire_date {
                    if let Ok(exp_dt) = NaiveDateTime::parse_from_str(exp, "%Y-%m-%d %H:%M:%S") {
                        if now_dt > exp_dt {
                            needs_disable = true;
                        }
                    }
                }
                if u.max_traffic_gb > 0.0 {
                    let max_bytes = u.max_traffic_gb * 1024.0 * 1024.0 * 1024.0;
                    if (u.used_traffic_bytes as f64) >= max_bytes {
                        needs_disable = true;
                    }
                }

                if needs_disable && is_active == 1 {
                    let _ = conn.execute(
                        "UPDATE users SET is_active = 0, inactive_since = COALESCE(NULLIF(inactive_since, ''), ?1) WHERE id = ?2",
                        params![now_s, u.id],
                    );
                    should_resync = true;
                    state.vici.disconnect_user_sas(&state.db, &u.username, Some(&online));
                } else if is_active == 0 && inact_str.is_empty() {
                    let _ = conn.execute(
                        "UPDATE users SET inactive_since = ?1 WHERE id = ?2",
                        params![now_s, u.id],
                    );
                } else if is_active == 1 && !inact_str.is_empty() {
                    let _ = conn.execute(
                        "UPDATE users SET inactive_since = NULL WHERE id = ?1",
                        params![u.id],
                    );
                } else if is_active == 1 && online.contains_key(&u.username) {
                    let max_dev = u.max_devices.clamp(1, 10);
                    state.vici.disconnect_excess_sas(&state.db, &u.username, max_dev, Some(&online));
                }
            }

            let mut auto_deleted_any = false;
            if (now_ts - last_auto_delete) >= 60.0 {
                last_auto_delete = now_ts;
                if state.db.get_system_config("auto_delete_inactive_enabled", "0") == "1" {
                    let days: i64 = state
                        .db
                        .get_system_config("auto_delete_inactive_days", "0")
                        .parse()
                        .unwrap_or(0);
                    if (1..=90).contains(&days) {
                        let candidates: Vec<(i64, String, String)> = conn
                            .prepare("SELECT id, username, inactive_since FROM users WHERE is_active = 0 AND inactive_since IS NOT NULL AND inactive_since != ''")
                            .ok()
                            .and_then(|mut s| {
                                s.query_map([], |r| {
                                    Ok((
                                        r.get::<_, i64>(0)?,
                                        r.get::<_, String>(1)?,
                                        r.get::<_, String>(2)?,
                                    ))
                                })
                                .ok()
                                .map(|it| it.flatten().collect())
                            })
                            .unwrap_or_default();
                        for (cid, cuser, cinact) in candidates {
                            if let Ok(idt) =
                                NaiveDateTime::parse_from_str(cinact.trim(), "%Y-%m-%d %H:%M:%S")
                            {
                                if now_dt >= idt + ChronoDuration::days(days) {
                                    state.db.clear_user_proxy(conn, cid);
                                    let _ = conn.execute("DELETE FROM users WHERE id = ?1", params![cid]);
                                    state.vici.disconnect_user_sas(&state.db, &cuser, Some(&online));
                                    should_resync = true;
                                    auto_deleted_any = true;
                                    eprintln!("[Auto-Delete] Removed inactive user '{cuser}' (inactive since {cinact}, limit {days}d)");
                                }
                            }
                        }
                    }
                }
            }

            if auto_deleted_any {
                state.vici.invalidate_online_cache(&state.db);
            }
            if should_resync {
                state.vici.sync_ipsec_secrets(&state.db);
            }

            state.proxy.reconcile_proxy_routing(&online, &users, &proxies_by_id);
            state
                .firewall
                .reconcile_dns_shield(&online, &users, Some(&proxies_by_id), false);
            Ok(())
        })();

        if let Err(e) = res {
            eprintln!("[!] Daemon exception: {e}");
            daemon_conn = None;
        }

        // Sleep in 100ms chunks so shutdown is immediate
        for _ in 0..20 {
            if *shutdown.borrow() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    drop(daemon_conn);
    state.proxy.cleanup_proxy_routing();
    state.firewall.cleanup_dns_shield();
}

pub fn sync_dns_shield_now(state: &AppState) {
    if let Ok(conn) = state.db.open_conn() {
        let users = load_users(&conn);
        let proxies = load_proxies_full(&conn);
        let online = state.vici.get_online_users(&state.db, 0.5);
        state
            .firewall
            .reconcile_dns_shield(&online, &users, Some(&proxies), true);
    }
}

pub fn sync_network_policies_now(state: &AppState) {
    if let Ok(conn) = state.db.open_conn() {
        let users = load_users(&conn);
        let proxies = load_proxies_full(&conn);
        let online = state.vici.get_online_users(&state.db, 0.5);
        state
            .firewall
            .reconcile_dns_shield(&online, &users, Some(&proxies), true);
        state.proxy.reconcile_proxy_routing(&online, &users, &proxies);
    }
}
