"""
IKE-UI v2.0.0 Python Migration Shim.

The backend was rewritten in Rust (panel-rs/, binary /opt/ike-ui/bin/ike-ui).
This minimal stdlib-only module keeps existing v1.x web/CLI updaters working
seamlessly during the single-click upgrade to v2.0.0 by ensuring SQLite tables
exist, recording updater flags, and invoking `install.sh --migrate-rust`.
"""

import os
import sqlite3
import subprocess
import sys

APP_VERSION = "2.0.0"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTALL_DIR = os.path.dirname(BASE_DIR)
DB_PATH = os.environ.get("DB_PATH", "/etc/strongswan-panel/panel.db")
INSTALL_SH = os.path.join(INSTALL_DIR, "install.sh")


def get_db():
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
        try:
            os.chmod(db_dir, 0o700)
        except Exception:
            pass
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    if os.path.exists(DB_PATH):
        try:
            os.chmod(DB_PATH, 0o600)
        except Exception:
            pass
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS system_config (
            key TEXT PRIMARY KEY,
            value TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT
        )
        """
    )
    conn.commit()
    conn.close()

    if os.environ.get("IKE_SKIP_MIGRATE_RUST") != "1" and os.path.isfile(INSTALL_SH):
        env = os.environ.copy()
        env["IKE_SKIP_MIGRATE_RUST"] = "1"
        try:
            subprocess.run(
                ["/bin/bash", INSTALL_SH, "--migrate-rust"],
                env=env,
                check=False,
            )
        except Exception as exc:
            print(f"[!] Rust migration hook warning: {exc}", file=sys.stderr)


def set_system_config(key, value):
    conn = get_db()
    conn.execute(
        """
        INSERT INTO system_config (key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (str(key), str(value)),
    )
    conn.commit()
    conn.close()


def sync_ipsec_secrets():
    bin_path = os.path.join(INSTALL_DIR, "bin", "ike-ui")
    if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
        subprocess.run([bin_path, "--sync-secrets"], check=False)
