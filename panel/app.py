import os
import sys
import math
import time
import datetime
import sqlite3
import subprocess
import shutil
import re
import json
import threading
import signal
import fcntl
import secrets
import string
import io
import tempfile
import hashlib
import hmac
import socket
import struct
from collections import deque
from functools import wraps
from urllib.parse import quote, unquote, urlparse
import ipaddress
import platform
import tarfile
import urllib.request
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response, stream_with_context, send_file, abort, has_request_context
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_limiter.errors import RateLimitExceeded

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTALL_DIR = os.path.dirname(BASE_DIR)
DB_PATH = os.environ.get("DB_PATH", "/etc/strongswan-panel/panel.db")
SECRETS_PATH = os.environ.get("SECRETS_PATH", "/etc/ipsec.secrets")
SWANCTL_SECRETS_PATH = os.environ.get("SWANCTL_SECRETS_PATH", "/etc/swanctl/conf.d/secrets.conf")
SWANCTL_CONF_PATH = os.environ.get("SWANCTL_CONF_PATH", "/etc/swanctl/conf.d/ikev2-vpn.conf")
SECRET_KEY_PATH = os.environ.get("SECRET_KEY_PATH", "/etc/strongswan-panel/secret.key")
CONFIG_DIR = os.path.dirname(DB_PATH) or "/etc/strongswan-panel"

def get_vpn_backend():
    if shutil.which("swanctl") and os.path.exists(SWANCTL_CONF_PATH):
        return "swanctl"
    if shutil.which("ipsec") and os.path.exists("/etc/ipsec.conf"):
        return "ipsec"
    if shutil.which("swanctl"):
        return "swanctl"
    return "ipsec"
SERVER_DOMAIN = os.environ.get("SERVER_DOMAIN", "vpn.example.com")
PANEL_PORT = int(os.environ.get("PANEL_PORT", 8000))

SING_BOX_VERSION = "1.11.4"
SING_BOX_BIN = os.environ.get("IKE_SING_BOX_BIN", os.path.join(INSTALL_DIR, "bin", "sing-box"))
PROXY_ENGINE_CONFIG_PATH = os.path.join(CONFIG_DIR, "proxy-engine.json")
PROXY_TUN_IFACE = "ike-proxy0"
PROXY_ROUTE_TABLE = "100"
PROXY_RULE_PREF = "1000"

def generate_random_pwd(length=8):
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))

def get_persistent_secret_key():
    key_candidates = [
        SECRET_KEY_PATH,
        os.path.join(BASE_DIR, "secret.key")
    ]
    for path in key_candidates:
        try:
            if os.path.exists(path):
                with open(path, "rb") as f:
                    k = f.read().strip()
                    if k:
                        return k
        except Exception:
            continue
    new_key = secrets.token_bytes(32)
    for path in key_candidates:
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(new_key)
            os.chmod(path, 0o600)
            return new_key
        except Exception:
            continue
    return new_key

get_secret_key = get_persistent_secret_key

APP_VERSION = "1.12.4"

SUB_SESSION_LIFETIME = 3 * 24 * 3600

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=1,
    x_port=1,
    x_prefix=1
)

app.secret_key = get_persistent_secret_key()
app.config["PERMANENT_SESSION_LIFETIME"] = datetime.timedelta(minutes=4320)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = True

def get_client_ip():
    if has_request_context():
        x_real_ip = request.headers.get("X-Real-IP")
        if x_real_ip:
            return x_real_ip.strip().split(",")[0].strip()
    return get_remote_address()

def _extract_login_username():
    if not has_request_context():
        return ""
    try:
        uname = request.form.get("username", "")
        if not uname and request.is_json:
            data = request.get_json(silent=True) or {}
            if isinstance(data, dict):
                uname = str(data.get("username", ""))
        return str(uname or "").strip().lower()[:64]
    except Exception:
        return ""

def get_sub_session_rate_limit_key():
    if has_request_context() and session.get("sub_logged_in") and session.get("sub_user_id"):
        return f"sub_user:{session.get('sub_user_id')}"
    return f"sub_ip:{get_client_ip()}"

def get_sub_login_rate_limit_key():
    uname = _extract_login_username()
    ip = get_client_ip()
    return f"sub_login:{ip}:{uname}" if uname else f"sub_login:{ip}:anon"

def get_admin_login_rate_limit_key():
    uname = _extract_login_username()
    ip = get_client_ip()
    return f"admin_login:{ip}:{uname}" if uname else f"admin_login:{ip}:anon"

def get_admin_login_ip_key():
    return f"admin_login_ip:{get_client_ip()}"

def get_sub_portal_ip_key():
    return f"sub_portal_ip:{get_client_ip()}"

def get_sub_login_ip_key():
    return f"sub_login_ip:{get_client_ip()}"

@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response

limiter = Limiter(
    get_client_ip,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)

def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

def verify_admin_csrf():
    if request.method in ("GET", "HEAD", "OPTIONS", "TRACE"):
        return True

    csrf_token = session.get("csrf_token")
    if not csrf_token:
        return False

    candidate = request.headers.get("X-CSRFToken") or request.headers.get("X-CSRF-Token")
    if not candidate:
        candidate = request.form.get("csrf_token")
    if not candidate and request.is_json and isinstance(request.get_json(silent=True), dict):
        candidate = request.get_json(silent=True).get("csrf_token")

    if not candidate or not hmac.compare_digest(csrf_token, candidate):
        return False

    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    host = request.host

    if origin:
        origin_host = origin.split("://")[-1].rstrip("/")
        if origin_host != host:
            return False
    elif referer:
        ref_host = referer.split("://")[-1].split("/")[0]
        if ref_host != host:
            return False

    return True

@app.errorhandler(429)
@app.errorhandler(RateLimitExceeded)
def ratelimit_handler(e):
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"
    sp = f"/{get_sub_path()}"
    is_sub = (request.path == sp or request.path.startswith(sp + "/"))
    msg = "Too many requests. Please slow down and try again later."
    if is_ajax:
        return jsonify({"success": False, "error": msg}), 429
    flash(msg, "danger")
    if is_sub:
        username_arg = (request.args.get("u") or request.args.get("username") or request.args.get("user") or "").strip()
        return render_template("sub.html",
                               is_logged_in=False,
                               prefilled_username=username_arg,
                               server_domain=get_system_config("server_domain", SERVER_DOMAIN),
                               error=msg), 429
    return render_template("login.html"), 429

@app.before_request
def sync_session_lifetime():
    try:
        timeout_mins = int(get_system_config("admin_session_timeout", "4320"))
        timeout_mins = max(1, min(43200, timeout_mins))
    except (ValueError, TypeError):
        timeout_mins = 4320
    app.permanent_session_lifetime = datetime.timedelta(minutes=timeout_mins)

@app.before_request
def enforce_sub_portal_isolation():
    sp = f"/{get_sub_path()}"
    if request.path == sp or request.path.startswith(sp + "/"):
        prefix = (request.script_root or request.headers.get("X-Forwarded-Prefix", "")).strip("/")
        if prefix:
            abort(404)

shutdown_event = threading.Event()

def signal_handler(signum, frame):
    shutdown_event.set()

try:
    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)
except Exception:
    pass

@app.context_processor
def inject_globals():
    try:
        session_timeout = int(get_system_config("admin_session_timeout", "4320"))
        session_timeout = max(1, min(43200, session_timeout))
    except (ValueError, TypeError):
        session_timeout = 4320

    cached_avail = (get_system_config("update_available", "0") == "1")
    latest_ver = get_system_config("latest_available_version", APP_VERSION)
    cached_is_newer_commit = (get_system_config("is_newer_commit", "0") == "1")
    if cached_avail:
        try:
            if not cached_is_newer_commit and parse_semver(APP_VERSION) >= parse_semver(latest_ver):
                cached_avail = False
                set_system_config("update_available", "0")
            elif cached_is_newer_commit:
                current_commit = get_local_commit()
                cached_commit = get_system_config("latest_available_commit", "")
                if current_commit and cached_commit and current_commit == cached_commit and parse_semver(APP_VERSION) >= parse_semver(latest_ver):
                    cached_avail = False
                    set_system_config("update_available", "0")
                    set_system_config("is_newer_commit", "0")
        except Exception:
            pass

    return dict(
        csrf_token=get_csrf_token(),
        app_version=APP_VERSION,
        current_admin=session.get("admin_user", ""),
        vpn_enabled=(get_system_config("vpn_enabled", "1") == "1"),
        update_available=cached_avail,
        latest_version=latest_ver,
        base_path=request.script_root,
        panel_path=get_system_config("panel_path", ""),
        sub_path=get_sub_path(),
        session_timeout=session_timeout,
        session_timeout_formatted=format_duration_minutes(session_timeout)
    )

prev_cpu_times = None
prev_net_bytes = None
prev_net_time = None
_sys_metrics_lock = threading.Lock()
_sys_metrics_cache = None
_sys_metrics_time = 0.0

def get_cpu_raw():
    try:
        with open('/proc/stat') as f:
            line = f.readline()
            vals = [float(x) for x in line.split()[1:8]]
            idle = vals[3] + vals[4]
            total = sum(vals)
            return idle, total
    except Exception:
        return 0, 0

def get_net_raw():
    rx, tx = 0, 0
    try:
        with open('/proc/net/dev') as f:
            for line in f:
                if ':' in line:
                    iface, data = line.split(':', 1)
                    if iface.strip() != 'lo':
                        fields = data.split()
                        rx += int(fields[0])
                        tx += int(fields[8])
    except Exception:
        pass
    return rx, tx

def format_speed(bps):
    if bps < 1024:
        return f"{bps:.0f} B/s"
    elif bps < 1024 * 1024:
        return f"{bps / 1024:.1f} KB/s"
    else:
        return f"{bps / (1024 * 1024):.2f} MB/s"

def get_system_metrics(ttl=1.5):
    global prev_cpu_times, prev_net_bytes, prev_net_time, _sys_metrics_cache, _sys_metrics_time
    now = time.time()

    with _sys_metrics_lock:
        if _sys_metrics_cache is not None and (now - _sys_metrics_time) < ttl:
            return _sys_metrics_cache

        try:
            total, used, free = shutil.disk_usage('/')
            disk_pct = round((used / total) * 100, 1)
            disk_used_gb = round(used / (1024**3), 1)
            disk_total_gb = round(total / (1024**3), 1)
        except Exception:
            disk_pct, disk_used_gb, disk_total_gb = 0, 0, 0

        try:
            mem = {}
            with open('/proc/meminfo') as f:
                for line in f:
                    parts = line.split(':')
                    if len(parts) == 2:
                        mem[parts[0].strip()] = int(parts[1].split()[0])
            mem_total = mem.get('MemTotal', 1)
            mem_avail = mem.get('MemAvailable', mem.get('MemFree', 0))
            mem_used = mem_total - mem_avail
            ram_pct = round((mem_used / mem_total) * 100, 1)
            ram_used_gb = round(mem_used / 1024 / 1024, 2)
            ram_total_gb = round(mem_total / 1024 / 1024, 2)
        except Exception:
            ram_pct, ram_used_gb, ram_total_gb = 0, 0, 0

        curr_idle, curr_total = get_cpu_raw()
        cpu_pct = 0.0
        if prev_cpu_times:
            p_idle, p_total = prev_cpu_times
            d_idle = curr_idle - p_idle
            d_total = curr_total - p_total
            if d_total > 0:
                cpu_pct = round(max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100)), 1)
        prev_cpu_times = (curr_idle, curr_total)

        curr_rx, curr_tx = get_net_raw()
        rx_spd, tx_spd = "0 B/s", "0 B/s"
        if prev_net_bytes and prev_net_time:
            dt = now - prev_net_time
            if dt > 0:
                p_rx, p_tx = prev_net_bytes
                rx_spd = format_speed(max(0, curr_rx - p_rx) / dt)
                tx_spd = format_speed(max(0, curr_tx - p_tx) / dt)
        prev_net_bytes = (curr_rx, curr_tx)
        prev_net_time = now

        cpu_cores = os.cpu_count() or 1

        _sys_metrics_cache = {
            "cpu_percent": cpu_pct,
            "cpu_cores": cpu_cores,
            "ram_used_gb": ram_used_gb,
            "ram_total_gb": ram_total_gb,
            "ram_percent": ram_pct,
            "disk_used_gb": disk_used_gb,
            "disk_total_gb": disk_total_gb,
            "disk_percent": disk_pct,
            "net_rx": rx_spd,
            "net_tx": tx_spd
        }
        _sys_metrics_time = now
        return _sys_metrics_cache

get_system_metrics(ttl=0)

_db_init_lock = threading.Lock()
_db_wal_initialized_key = None
_system_config_lock = threading.Lock()
_system_config_cache = {}
_system_config_cache_time = 0.0
SYSTEM_CONFIG_CACHE_TTL = 5.0

def _invalidate_system_config_cache():
    global _system_config_cache_time
    with _system_config_lock:
        _system_config_cache.clear()
        _system_config_cache_time = 0.0

def get_db():
    global _db_wal_initialized_key
    db_path = os.path.abspath(DB_PATH)
    needs_init = False
    try:
        st = os.stat(db_path)
        current_key = (db_path, st.st_ino)
        if _db_wal_initialized_key != current_key:
            needs_init = True
    except OSError:
        needs_init = True
        current_key = None

    if needs_init:
        db_dir = os.path.dirname(db_path)
        os.makedirs(db_dir, exist_ok=True)
        try:
            os.chmod(db_dir, 0o700)
        except Exception:
            pass

    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute("PRAGMA synchronous=NORMAL;")

    if needs_init:
        with _db_init_lock:
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                if os.path.exists(db_path):
                    try:
                        os.chmod(db_path, 0o600)
                    except Exception:
                        pass
                    st = os.stat(db_path)
                    _db_wal_initialized_key = (db_path, st.st_ino)
            except Exception:
                pass
    return conn

def get_db_usernames(cursor=None):
    own_conn = None
    try:
        if cursor is None:
            own_conn = get_db()
            cursor = own_conn.cursor()
        cursor.execute("SELECT username FROM users")
        return {row["username"] for row in cursor.fetchall()}
    except Exception:
        return set()
    finally:
        if own_conn is not None:
            try:
                own_conn.close()
            except Exception:
                pass

def _load_system_config_cache(force=False):
    global _system_config_cache_time
    now = time.time()
    with _system_config_lock:
        if not force and _system_config_cache_time > 0 and (now - _system_config_cache_time) < SYSTEM_CONFIG_CACHE_TTL:
            return _system_config_cache
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT key, value FROM system_config")
        rows = cursor.fetchall()
        conn.close()
        fresh = {row["key"]: row["value"] for row in rows if row["value"] is not None}
        with _system_config_lock:
            _system_config_cache.clear()
            _system_config_cache.update(fresh)
            _system_config_cache_time = now
            return _system_config_cache
    except Exception:
        with _system_config_lock:
            return _system_config_cache

def get_system_config(key, default="1"):
    cache = _load_system_config_cache()
    with _system_config_lock:
        val = cache.get(key)
    if val is not None:
        return val
    return default

def set_system_config(key, value):
    global _system_config_cache_time
    str_val = str(value)
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO system_config (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """, (key, str_val))
        conn.commit()
        conn.close()
        with _system_config_lock:
            _system_config_cache[key] = str_val
            if _system_config_cache_time == 0.0:
                _system_config_cache_time = time.time()
        invalidate_sse_snapshot()
    except Exception as e:
        print(f"[!] Error setting config {key}: {e}", file=sys.stderr)

def get_all_time_traffic_bytes(cursor=None):
    close_conn = False
    if cursor is None:
        conn = get_db()
        cursor = conn.cursor()
        close_conn = True
    try:
        cursor.execute("SELECT value FROM system_config WHERE key = 'all_time_traffic_bytes'")
        row = cursor.fetchone()
        try:
            all_time = int(row["value"]) if (row and row["value"] is not None) else 0
        except (ValueError, TypeError):
            all_time = 0

        cursor.execute("SELECT COALESCE(SUM(used_traffic_bytes), 0) as current_sum FROM users")
        c_row = cursor.fetchone()
        current_sum = int(c_row["current_sum"]) if (c_row and c_row["current_sum"]) else 0

        if current_sum > all_time:
            all_time = current_sum
            cursor.execute("""
                INSERT INTO system_config (key, value) VALUES ('all_time_traffic_bytes', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """, (str(all_time),))
            if close_conn:
                cursor.connection.commit()
        return all_time
    except Exception as e:
        print(f"[!] Error fetching all_time_traffic_bytes: {e}", file=sys.stderr)
        return 0
    finally:
        if close_conn:
            try:
                cursor.connection.close()
            except Exception:
                pass

def get_server_domain():
    domain = get_system_config("server_domain", "").strip()
    if domain and domain != "vpn.example.com":
        return domain

    for conf_path in ("/etc/nginx/sites-available/ike-ui", "/etc/nginx/sites-enabled/ike-ui"):
        if os.path.exists(conf_path):
            try:
                with open(conf_path, "r") as f:
                    content = f.read()
                    m_dom = re.search(r'server_name\s+([^;]+);', content)
                    if m_dom:
                        d = m_dom.group(1).strip()
                        if d:
                            return d
            except Exception:
                pass

    return domain or SERVER_DOMAIN

def get_panel_port():
    if has_request_context():
        xf_port = str(request.headers.get("X-Forwarded-Port", "")).strip()
        if xf_port and xf_port.isdigit():
            return xf_port
        host_hdr = str(request.headers.get("X-Forwarded-Host", "") or request.host or "").strip()
        if ":" in host_hdr:
            p = host_hdr.split(":")[-1].strip()
            if p.isdigit():
                return p
        env_port = str(request.environ.get("SERVER_PORT", "")).strip()
        if env_port and env_port.isdigit() and env_port not in ("8000",):
            return env_port

    db_port = str(get_system_config("panel_port", "") or "").strip()
    if db_port and db_port.isdigit() and db_port != "443":
        return db_port

    for conf_path in ("/etc/nginx/sites-available/ike-ui", "/etc/nginx/sites-enabled/ike-ui"):
        if os.path.exists(conf_path):
            try:
                with open(conf_path, "r") as f:
                    content = f.read()
                    m_port = re.search(r'listen\s+([0-9]+)\s+ssl', content)
                    if m_port:
                        nginx_port = m_port.group(1).strip()
                        if nginx_port.isdigit():
                            return nginx_port
            except Exception:
                pass

    return db_port if (db_port and db_port.isdigit()) else "443"

def get_public_base_url():
    domain = get_server_domain()
    port = get_panel_port()
    port_suffix = f":{port}" if str(port) not in ("", "443", "80") else ""
    return f"https://{domain}{port_suffix}"

def get_sub_path():
    raw = get_system_config("sub_path", "sub") or "sub"
    clean = re.sub(r'^/+|/+$', '', str(raw).strip())
    clean = re.sub(r'[^a-zA-Z0-9_-]', '', clean)
    return clean or "sub"

def get_panel_base_url():
    panel_path = get_system_config("panel_path", "")
    path_suffix = f"/{panel_path.strip('/') }" if panel_path.strip('/') else ""
    return f"{get_public_base_url()}{path_suffix}"

def get_api_base_url():
    return f"{get_panel_base_url()}/api/v1"

def mask_api_key(api_key):
    if not api_key:
        return ""
    if len(api_key) <= 10:
        return f"{api_key[:3]}{'•' * max(1, len(api_key) - 6)}{api_key[-3:]}"
    return f"{api_key[:7]}{'•' * 16}{api_key[-4:]}"

def generate_api_key():
    return "sk-" + secrets.token_urlsafe(32)

def api_key_is_valid(candidate):
    stored_hash = get_system_config("api_key_hash", "")
    if not candidate or not stored_hash:
        return False
    candidate_hash = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate_hash, stored_hash)

def format_duration_minutes(minutes):
    try:
        mins = int(minutes)
    except (ValueError, TypeError):
        return f"{minutes} mins"
    if mins <= 0:
        return "0 mins"
    if mins < 60:
        return f"{mins} min" if mins == 1 else f"{mins} mins"
    if mins % 1440 == 0:
        days = mins // 1440
        return f"{days} day" if days == 1 else f"{days} days"
    if mins < 1440 and mins % 60 == 0:
        hours = mins // 60
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    days = mins // 1440
    rem = mins % 1440
    hours = rem // 60
    m = rem % 60
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if m > 0:
        parts.append(f"{m}m")
    return " ".join(parts)

def format_established_time(raw_est):
    if raw_est is None:
        return ""
    s = str(raw_est).strip()
    if not s:
        return ""

    total_seconds = None
    if s.isdigit():
        total_seconds = int(s)
    else:
        body = re.sub(r'\s+ago$', '', s, flags=re.IGNORECASE).strip()
        unit_pattern = re.compile(
            r'(\d+)\s*(weeks?|w|days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)(?=\s|$)',
            re.IGNORECASE,
        )
        matches = list(unit_pattern.finditer(body))
        remainder = unit_pattern.sub('', body).strip()
        if matches and not remainder:
            total = 0
            for m in matches:
                val = int(m.group(1))
                unit = m.group(2).lower()
                if unit.startswith('w'):
                    total += val * 604800
                elif unit.startswith('d'):
                    total += val * 86400
                elif unit.startswith('h'):
                    total += val * 3600
                elif unit.startswith('m'):
                    total += val * 60
                else:
                    total += val
            total_seconds = total

    if total_seconds is None:
        return s

    if total_seconds < 60:
        return f"{total_seconds}s ago"
    days, rem = divmod(total_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)

    parts = []
    if days > 0:
        parts.append(f"{days}d")
        if hours > 0:
            parts.append(f"{hours}h")
    elif hours > 0:
        parts.append(f"{hours}h")
        if mins > 0:
            parts.append(f"{mins}m")
    else:
        parts.append(f"{mins}m")
        if secs > 0 and mins < 10:
            parts.append(f"{secs}s")
    return " ".join(parts) + " ago"

UPDATE_CACHE_TTL = 6 * 3600
GITHUB_REPO = "mehranpng/IKE-UI"
UPDATE_LOCK_FILE = os.path.join(CONFIG_DIR, "ike_ui_update.lock")
UPDATE_STATUS_FILE = os.path.join(CONFIG_DIR, "ike_ui_update_status.json")
UPDATE_SCRIPT_FILE = os.path.join(CONFIG_DIR, "ike_ui_updater.sh")
UPDATE_LOG_FILE = "/opt/ike-ui/update.log"

def parse_semver(ver_str):
    if not ver_str:
        return (0, 0, 0)
    ver_clean = str(ver_str).strip().lstrip("v")
    nums = [int(n) for n in re.findall(r'\d+', ver_clean)]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])

def is_newer_version(cur_ver, target_ver):
    return parse_semver(target_ver) > parse_semver(cur_ver)

def get_local_commit(install_dir=None):
    try:
        if not install_dir:
            install_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        res = subprocess.run(
            ["git", "-c", f"safe.directory={install_dir}", "rev-parse", "HEAD"],
            cwd=install_dir,
            capture_output=True,
            text=True,
            timeout=3,
            check=False
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""

def check_for_updates(force=False):
    """
    Checks GitHub for official stable releases.
    Uses 6-hour cache unless force=True.
    Checks both semantic version and commit hash to detect new builds of the same version.
    """
    install_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    current_commit = get_local_commit(install_dir)
    now = int(time.time())
    try:
        last_check = int(get_system_config("last_update_check", "0") or "0")
    except Exception:
        last_check = 0
    cached_avail = (get_system_config("update_available", "0") == "1")
    cached_ver = get_system_config("latest_available_version", APP_VERSION)
    cached_notes = get_system_config("update_release_notes", "")
    cached_url = get_system_config("update_release_url", "")
    cached_name = get_system_config("update_release_name", "")
    cached_commit = get_system_config("latest_available_commit", "")
    cached_is_newer_commit = (get_system_config("is_newer_commit", "0") == "1")

    # If cache says update is available, but local version/commit is now up to date, clear available flag
    if cached_avail:
        try:
            if cached_is_newer_commit:
                if current_commit and cached_commit and current_commit == cached_commit and (parse_semver(APP_VERSION) >= parse_semver(cached_ver)):
                    cached_avail = False
                    cached_is_newer_commit = False
                    set_system_config("update_available", "0")
                    set_system_config("is_newer_commit", "0")
            else:
                if parse_semver(APP_VERSION) >= parse_semver(cached_ver):
                    cached_avail = False
                    set_system_config("update_available", "0")
        except Exception:
            pass

    if not force and (now - last_check < UPDATE_CACHE_TTL) and last_check > 0:
        return {
            "success": True,
            "cached": True,
            "current_version": APP_VERSION,
            "latest_version": cached_ver,
            "current_commit": current_commit[:7] if current_commit else "",
            "latest_commit": cached_commit[:7] if cached_commit else "",
            "update_available": cached_avail,
            "is_newer_commit": cached_is_newer_commit,
            "release_name": cached_name,
            "release_notes": cached_notes,
            "html_url": cached_url,
            "last_checked": last_check
        }

    latest_tag = None
    latest_commit = ""
    release_name = ""
    release_notes = ""
    release_url = ""
    published_at = ""

    # 1. Query GitHub Releases API for official stable release
    try:
        url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": f"IKE-UI-Panel/{APP_VERSION}",
                "Accept": "application/vnd.github.v3+json"
            }
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                tag_raw = data.get("tag_name", "")
                if tag_raw:
                    latest_tag = tag_raw.lstrip("v")
                    release_name = data.get("name", f"Release {tag_raw}")
                    release_notes = data.get("body", "")
                    release_url = data.get("html_url", f"https://github.com/{GITHUB_REPO}/releases/tag/{tag_raw}")
                    published_at = data.get("published_at", "")

                    # Fetch commit SHA for this release tag from GitHub API
                    try:
                        commit_url = f"https://api.github.com/repos/{GITHUB_REPO}/commits/{tag_raw}"
                        c_req = urllib.request.Request(
                            commit_url,
                            headers={
                                "User-Agent": f"IKE-UI-Panel/{APP_VERSION}",
                                "Accept": "application/vnd.github.v3+json"
                            }
                        )
                        with urllib.request.urlopen(c_req, timeout=5) as c_resp:
                            if c_resp.status == 200:
                                c_data = json.loads(c_resp.read().decode("utf-8"))
                                latest_commit = c_data.get("sha", "")
                    except Exception:
                        pass
    except Exception:
        latest_tag = None

    # 2. Fallback: git ls-remote --tags if GitHub API was unavailable/rate limited or commit not resolved
    if not latest_tag or not latest_commit:
        try:
            res = subprocess.run(
                ["git", "ls-remote", "--tags", f"https://github.com/{GITHUB_REPO}.git"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False
            )
            if res.returncode == 0:
                tag_commits = {}
                for line in res.stdout.splitlines():
                    m = re.search(r'([0-9a-f]{40})\s+refs/tags/(v?[0-9]+\.[0-9]+(?:\.[0-9]+)?)(\^\{\})?', line)
                    if m:
                        sha = m.group(1)
                        t_name = m.group(2).lstrip("v")
                        is_peeled = bool(m.group(3))
                        if is_peeled or t_name not in tag_commits:
                            tag_commits[t_name] = sha

                if tag_commits:
                    sorted_tags = sorted(tag_commits.keys(), key=lambda t: parse_semver(t), reverse=True)
                    if not latest_tag and sorted_tags:
                        latest_tag = sorted_tags[0]
                        release_name = f"Release v{latest_tag}"
                        release_url = f"https://github.com/{GITHUB_REPO}/releases/tag/v{latest_tag}"
                    if latest_tag and latest_tag in tag_commits and not latest_commit:
                        latest_commit = tag_commits[latest_tag]
        except Exception:
            pass

    # 3. If still not found, check local git tags if in git repository
    if not latest_tag:
        try:
            res = subprocess.run(
                ["git", "-c", f"safe.directory={install_dir}", "tag", "-l"],
                cwd=install_dir,
                capture_output=True,
                text=True,
                timeout=3,
                check=False
            )
            if res.returncode == 0:
                tag_matches = re.findall(r'(v?[0-9]+\.[0-9]+(?:\.[0-9]+)?)', res.stdout)
                if tag_matches:
                    sorted_tags = sorted(tag_matches, key=lambda t: parse_semver(t), reverse=True)
                    if sorted_tags:
                        latest_tag = sorted_tags[0].lstrip("v")
                        release_name = f"Release v{latest_tag}"
                        release_url = f"https://github.com/{GITHUB_REPO}/releases/tag/v{latest_tag}"
        except Exception:
            pass

    if latest_tag and not latest_commit:
        try:
            res = subprocess.run(
                ["git", "-c", f"safe.directory={install_dir}", "rev-parse", f"v{latest_tag}^{{commit}}"],
                cwd=install_dir,
                capture_output=True,
                text=True,
                timeout=3,
                check=False
            )
            if res.returncode == 0:
                latest_commit = res.stdout.strip()
        except Exception:
            pass

    if not latest_tag:
        return {
            "success": False,
            "error": "Could not connect to GitHub to check for updates.",
            "current_version": APP_VERSION,
            "latest_version": cached_ver or APP_VERSION,
            "current_commit": current_commit[:7] if current_commit else "",
            "latest_commit": cached_commit[:7] if cached_commit else "",
            "update_available": cached_avail,
            "is_newer_commit": cached_is_newer_commit,
            "release_name": cached_name,
            "release_notes": cached_notes,
            "html_url": cached_url,
            "last_checked": last_check
        }

    is_newer_ver = is_newer_version(APP_VERSION, latest_tag)
    same_ver = (parse_semver(APP_VERSION) == parse_semver(latest_tag))
    is_newer_commit = False
    if same_ver and current_commit and latest_commit and current_commit != latest_commit:
        is_newer_commit = True

    has_update = is_newer_ver or is_newer_commit

    set_system_config("last_update_check", str(now))
    set_system_config("update_available", "1" if has_update else "0")
    set_system_config("latest_available_version", latest_tag)
    set_system_config("latest_available_commit", latest_commit or "")
    set_system_config("is_newer_commit", "1" if is_newer_commit else "0")
    set_system_config("update_release_notes", release_notes)
    set_system_config("update_release_url", release_url)
    set_system_config("update_release_name", release_name)

    return {
        "success": True,
        "cached": False,
        "current_version": APP_VERSION,
        "latest_version": latest_tag,
        "current_commit": current_commit[:7] if current_commit else "",
        "latest_commit": latest_commit[:7] if latest_commit else "",
        "update_available": has_update,
        "is_newer_commit": is_newer_commit,
        "release_name": release_name,
        "release_notes": release_notes,
        "html_url": release_url,
        "published_at": published_at,
        "last_checked": now
    }

def get_update_status():
    status_file = UPDATE_STATUS_FILE
    if not os.path.exists(status_file):
        return {
            "status": "idle",
            "progress": 0,
            "step": "idle",
            "message": "No update in progress",
            "error": None,
            "timestamp": int(time.time()),
            "log": ""
        }
    try:
        with open(status_file, "r") as f:
            data = json.load(f)
    except Exception:
        data = {
            "status": "unknown",
            "progress": 0,
            "step": "unknown",
            "message": "Reading status...",
            "error": None,
            "timestamp": int(time.time())
        }

    log_content = ""
    log_path = UPDATE_LOG_FILE if os.path.exists(UPDATE_LOG_FILE) else os.path.join(CONFIG_DIR, "update.log")
    if os.path.exists(log_path):
        try:
            with open(log_path, "r", errors="ignore") as f:
                lines = f.readlines()
                log_content = "".join(lines[-25:])
        except Exception:
            pass

    data["log"] = log_content
    return data

def run_panel_update():
    """
    Launches an isolated detached bash worker to update the panel to the latest stable release.
    """
    if os.path.exists(UPDATE_LOCK_FILE):
        try:
            with open(UPDATE_LOCK_FILE, "r") as lf:
                pid_str = lf.read().strip()
                if pid_str.isdigit():
                    pid = int(pid_str)
                    os.kill(pid, 0)
                    return False, "An update process is already in progress."
        except (OSError, ProcessLookupError):
            try:
                os.remove(UPDATE_LOCK_FILE)
            except Exception:
                pass
        except Exception:
            pass

    install_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if not os.path.exists(os.path.join(install_dir, "panel", "app.py")):
        install_dir = "/opt/ike-ui"

    updater_script = f"""#!/usr/bin/env bash
set -e

STATUS_FILE="{UPDATE_STATUS_FILE}"
LOCK_FILE="{UPDATE_LOCK_FILE}"
INSTALL_DIR="{install_dir}"
LOG_FILE="{UPDATE_LOG_FILE}"

mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
touch "$LOG_FILE" 2>/dev/null || LOG_FILE="{os.path.join(CONFIG_DIR, 'update.log')}"

exec >> "$LOG_FILE" 2>&1

echo "=========================================="
echo "IKE-UI Stable Update started at $(date)"
echo "Working directory: $INSTALL_DIR"
echo "=========================================="

update_status() {{
    local status="$1"
    local step="$2"
    local progress="$3"
    local msg="$4"
    local err="${{5:-}}"
    cat > "$STATUS_FILE" << EOF
{{
    "status": "$status",
    "step": "$step",
    "progress": $progress,
    "message": "$msg",
    "error": "$err",
    "timestamp": $(date +%s)
}}
EOF
}}

on_error() {{
    local exit_code=$?
    local line=$1
    echo "[!] Update error on line $line (code: $exit_code)"
    update_status "failed" "error" 0 "Update failed at line $line" "Check $LOG_FILE for details."
    rm -f "$LOCK_FILE"
    exit 1
}}

trap 'on_error $LINENO' ERR

echo "$$" > "$LOCK_FILE"

update_status "running" "fetching" 15 "Fetching latest stable releases from GitHub..."
cd "$INSTALL_DIR"
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=safe.directory
export GIT_CONFIG_VALUE_0="$INSTALL_DIR"
git remote set-url origin "https://github.com/mehranpng/IKE-UI.git" 2>/dev/null || true
git fetch --all --tags --prune --force
git fetch origin "+refs/tags/*:refs/tags/*" --prune --force 2>/dev/null || true

LATEST_TAG=$(git tag -l --sort=-v:refname | grep -E '^v?[0-9]+\\.[0-9]+' | head -n 1)
if [ -z "$LATEST_TAG" ]; then
    echo "[!] No release tags found"
    update_status "failed" "tag_not_found" 0 "No release tags found in repository" "No release tags found."
    rm -f "$LOCK_FILE"
    exit 1
fi

echo "[+] Latest stable release tag: $LATEST_TAG"
update_status "running" "checkout" 35 "Resetting codebase to stable tag $LATEST_TAG..."
git checkout -B main origin/main 2>/dev/null || true
git reset --hard "$LATEST_TAG"
chmod +x "${{INSTALL_DIR}}/install.sh" 2>/dev/null || true

update_status "running" "dependencies" 60 "Updating Python dependencies..."
if [ -d "${{INSTALL_DIR}}/venv" ]; then
    "${{INSTALL_DIR}}/venv/bin/pip" install --disable-pip-version-check --no-cache-dir -r "${{INSTALL_DIR}}/panel/requirements.txt"
fi

update_status "running" "database" 75 "Verifying database migrations..."
"${{INSTALL_DIR}}/venv/bin/python" -c "
import sys
sys.path.insert(0, '${{INSTALL_DIR}}/panel')
import app
app.init_db()
app.set_system_config('update_available', '0')
app.set_system_config('is_newer_commit', '0')
app.set_system_config('last_update_check', '0')
"

update_status "running" "nginx" 85 "Verifying web server configuration..."
if command -v nginx >/dev/null 2>&1; then
    if nginx -t >/dev/null 2>&1; then
        systemctl reload nginx 2>/dev/null || true
    fi
fi

"${{INSTALL_DIR}}/install.sh" --apply-firewall 2>/dev/null || true

if [ -f /etc/swanctl/conf.d/ikev2-vpn.conf ] && [ -w /etc/swanctl/conf.d ] && grep -q "dns = 1.1.1.1, 8.8.8.8" /etc/swanctl/conf.d/ikev2-vpn.conf 2>/dev/null; then
    sed -i 's|dns = 1\\.1\\.1\\.1, 8\\.8\\.8\\.8|dns = 10.10.11.1, 10.10.11.2|g' /etc/swanctl/conf.d/ikev2-vpn.conf 2>/dev/null || true
    if command -v swanctl >/dev/null 2>&1; then
        swanctl --load-pools --noprompt 2>/dev/null || true
        swanctl --load-conns --noprompt 2>/dev/null || true
    fi
fi

if [ -f /etc/systemd/system/ike-ui.service ] && [ -w /etc/systemd/system/ike-ui.service ] && [ -w /etc/systemd/system ]; then
    sed -i 's|gunicorn .* app:app|gunicorn --workers 1 --threads 16 --worker-class gthread --worker-connections 1000 --timeout 30 --graceful-timeout 2 -b 127.0.0.1:8000 app:app|g' /etc/systemd/system/ike-ui.service 2>/dev/null || true
    if ! grep -q "SWANCTL_SECRETS_PATH=" /etc/systemd/system/ike-ui.service; then
        sed -i '/SECRETS_PATH=/a Environment="SWANCTL_SECRETS_PATH=/etc/swanctl/conf.d/secrets.conf"' /etc/systemd/system/ike-ui.service 2>/dev/null || true
    fi
    if grep -q "^ReadWritePaths=" /etc/systemd/system/ike-ui.service; then
        sed -i 's| /etc/ipsec.secrets| -/etc/ipsec.secrets|g' /etc/systemd/system/ike-ui.service 2>/dev/null || true
        sed -i 's| --/etc/ipsec.secrets| -/etc/ipsec.secrets|g' /etc/systemd/system/ike-ui.service 2>/dev/null || true
        if ! grep -q "/etc/swanctl/conf.d" /etc/systemd/system/ike-ui.service; then
            sed -i 's|^ReadWritePaths=.*|& -/etc/swanctl/conf.d|' /etc/systemd/system/ike-ui.service 2>/dev/null || true
        fi
    fi
    if grep -q "^CapabilityBoundingSet=" /etc/systemd/system/ike-ui.service && ! grep -q "^CapabilityBoundingSet=.*CAP_NET_RAW" /etc/systemd/system/ike-ui.service; then
        sed -i 's|^CapabilityBoundingSet=.*|& CAP_NET_RAW|' /etc/systemd/system/ike-ui.service 2>/dev/null || true
    fi
    systemctl daemon-reload 2>/dev/null || true
fi

update_status "restarting" "service" 95 "Restarting IKE-UI panel service..."
rm -f "$LOCK_FILE"

cat > "$STATUS_FILE" << EOF
{{
    "status": "completed",
    "step": "done",
    "progress": 100,
    "message": "Successfully updated to $LATEST_TAG!",
    "error": null,
    "timestamp": $(date +%s)
}}
EOF

echo "[+] Update to $LATEST_TAG completed successfully. Restarting service..."

if command -v systemctl >/dev/null 2>&1; then
    systemctl restart --no-block ike-ui.service 2>/dev/null || systemctl restart --no-block ikev2-panel.service 2>/dev/null || true
fi
"""
    os.makedirs(CONFIG_DIR, exist_ok=True)
    script_path = UPDATE_SCRIPT_FILE
    with open(script_path, "w") as sf:
        sf.write(updater_script)
    os.chmod(script_path, 0o700)

    with open(UPDATE_STATUS_FILE, "w") as st:
        json.dump({
            "status": "running",
            "step": "starting",
            "progress": 5,
            "message": "Initializing update worker...",
            "error": None,
            "timestamp": int(time.time())
        }, st)
    os.chmod(UPDATE_STATUS_FILE, 0o600)

    launched = False
    if os.path.exists("/run/systemd/system"):
        try:
            res = subprocess.run([
                "systemd-run",
                "--unit=ike-ui-updater",
                "--remain-after-exit=no",
                "/bin/bash",
                script_path
            ], capture_output=True, text=True, check=False)
            if res.returncode == 0:
                launched = True
        except Exception:
            launched = False

    if not launched:
        subprocess.Popen(
            ["/bin/bash", script_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True
        )

    return True, "Update initiated successfully"

def update_checker_daemon():
    """Background thread that periodically checks for new releases every 6 hours."""
    time.sleep(30)
    while True:
        try:
            check_for_updates(force=True)
        except Exception as ex:
            print(f"[!] Update checker daemon error: {ex}", file=sys.stderr)
        time.sleep(6 * 3600)

update_daemon_thread = threading.Thread(target=update_checker_daemon, daemon=True, name="UpdateChecker")
update_daemon_thread.start()

def init_db():
    try:
        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS system_config (
            key TEXT PRIMARY KEY,
            value TEXT
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT
        )
        """)

        try:
            cursor.execute("ALTER TABLE admin ADD COLUMN created_at TEXT")
        except Exception:
            pass

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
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
            max_devices INTEGER DEFAULT 10,
            inactive_since TEXT DEFAULT NULL,
            dns_shield TEXT DEFAULT 'off'
        )
        """)

        try:
            cursor.execute("ALTER TABLE users ADD COLUMN last_online_at TEXT")
        except Exception:
            pass

        try:
            cursor.execute("ALTER TABLE users ADD COLUMN max_devices INTEGER DEFAULT 10")
        except Exception:
            pass

        try:
            cursor.execute("ALTER TABLE users ADD COLUMN last_ip TEXT")
        except Exception:
            pass

        try:
            cursor.execute("ALTER TABLE users ADD COLUMN proxy_id INTEGER DEFAULT NULL")
        except Exception:
            pass

        try:
            cursor.execute("ALTER TABLE users ADD COLUMN inactive_since TEXT DEFAULT NULL")
        except Exception:
            pass

        try:
            cursor.execute("ALTER TABLE users ADD COLUMN dns_shield TEXT DEFAULT 'off'")
        except Exception:
            pass

        try:
            backfill_now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cursor.execute("""
                UPDATE users
                SET inactive_since = ?
                WHERE is_active = 0 AND (inactive_since IS NULL OR inactive_since = '')
            """, (backfill_now,))
        except Exception:
            pass

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS proxies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'socks5',
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            username TEXT DEFAULT '',
            password TEXT DEFAULT '',
            is_active INTEGER DEFAULT 1,
            last_check_status TEXT DEFAULT '',
            last_check_ip TEXT DEFAULT '',
            last_check_country TEXT DEFAULT '',
            last_check_latency_ms INTEGER DEFAULT 0,
            last_check_at TEXT,
            created_at TEXT NOT NULL
        )
        """)

        try:
            cursor.execute("ALTER TABLE proxies ADD COLUMN last_check_country TEXT DEFAULT ''")
        except Exception:
            pass

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS traffic_accounting (
            username TEXT NOT NULL,
            child_key TEXT NOT NULL,
            bytes_total INTEGER NOT NULL DEFAULT 0,
            last_seen REAL NOT NULL,
            PRIMARY KEY (username, child_key)
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS api_request_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL
        )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_api_request_logs_timestamp ON api_request_logs (timestamp)")

        cursor.execute("UPDATE users SET max_devices = 10 WHERE max_devices IS NULL OR max_devices <= 0 OR max_devices > 10")

        cursor.execute("SELECT COUNT(*) as cnt FROM admin")
        if cursor.fetchone()["cnt"] == 0:
            rand_admin_user = ''.join(secrets.choice(string.ascii_lowercase) for _ in range(8))
            rand_admin_pass = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12))
            default_hash = generate_password_hash(rand_admin_pass)
            now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cursor.execute("INSERT INTO admin (username, password_hash, created_at) VALUES (?, ?, ?)", (rand_admin_user, default_hash, now))

        cursor.execute("SELECT value FROM system_config WHERE key = 'panel_port'")
        port_row = cursor.fetchone()
        if not port_row or not port_row["value"]:
            extracted_port = "443"
            for conf_path in ("/etc/nginx/sites-available/ike-ui", "/etc/nginx/sites-enabled/ike-ui"):
                if os.path.exists(conf_path):
                    try:
                        with open(conf_path, "r") as f:
                            m_port = re.search(r'listen\s+([0-9]+)\s+ssl', f.read())
                            if m_port and m_port.group(1).strip().isdigit():
                                extracted_port = m_port.group(1).strip()
                                break
                    except Exception:
                        pass
            cursor.execute("""
                INSERT INTO system_config (key, value) VALUES ('panel_port', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """, (extracted_port,))

        cursor.execute("SELECT value FROM system_config WHERE key = 'all_time_traffic_bytes'")
        at_row = cursor.fetchone()
        if not at_row or not at_row["value"]:
            cursor.execute("SELECT COALESCE(SUM(used_traffic_bytes), 0) as current_sum FROM users")
            c_row = cursor.fetchone()
            cur_sum = c_row["current_sum"] if (c_row and c_row["current_sum"]) else 0
            cursor.execute("""
                INSERT INTO system_config (key, value) VALUES ('all_time_traffic_bytes', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """, (str(cur_sum),))

        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[!] Error in init_db: {e}", file=sys.stderr)

sync_lock = threading.Lock()

def _terminate_all_sas():
    if get_vpn_backend() == "swanctl":
        subprocess.run(["swanctl", "--terminate", "--ike", "ikev2-vpn"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.run(["ipsec", "down", "ikev2-vpn"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def _terminate_sa(sa_id):
    if not sa_id:
        return
    if get_vpn_backend() == "swanctl":
        subprocess.run(["swanctl", "--terminate", "--ike-id", str(sa_id)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.run(["ipsec", "down", f"ikev2-vpn[{sa_id}]"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["ipsec", "down", str(sa_id)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def disconnect_all_sas():
    try:
        _terminate_all_sas()
        online = fetch_online_users_raw()
        for u, data in online.items():
            for sa_id in data.get("sa_ids", []):
                if sa_id:
                    _terminate_sa(sa_id)
        invalidate_online_cache()
    except Exception as e:
        print(f"[!] Error disconnecting all SAs: {e}", file=sys.stderr)

def disconnect_user_sas(username, online_dict=None):
    if not username:
        return
    try:
        if online_dict is None:
            online_dict = fetch_online_users_raw()
        user_info = online_dict.get(username)
        if user_info:
            for sa_id in user_info.get("sa_ids", []):
                if sa_id:
                    _terminate_sa(sa_id)
            invalidate_online_cache()
    except Exception as e:
        print(f"[!] Error disconnecting SAs for {username}: {e}", file=sys.stderr)

def disconnect_excess_sas(username, max_devices, online_dict=None):
    if not username:
        return
    try:
        max_dev = max(1, min(10, int(max_devices or 10)))
        if online_dict is None:
            online_dict = fetch_online_users_raw()
        user_info = online_dict.get(username)
        if user_info:
            sa_ids = user_info.get("sa_ids", [])
            if len(sa_ids) > max_dev:
                try:
                    sorted_sas = sorted(sa_ids, key=lambda x: int(x) if str(x).isdigit() else str(x))
                except Exception:
                    sorted_sas = list(sa_ids)
                excess_count = len(sorted_sas) - max_dev
                excess_sas = sorted_sas[:excess_count]
                for sa_id in excess_sas:
                    if sa_id:
                        _terminate_sa(sa_id)
                invalidate_online_cache()
    except Exception as e:
        print(f"[!] Error disconnecting excess SAs for {username}: {e}", file=sys.stderr)

def _write_secrets_file(path, content):
    parent_dir = os.path.dirname(os.path.abspath(path))
    written = False
    if os.access(parent_dir, os.W_OK):
        try:
            temp_file = f"{path}.tmp"
            with open(temp_file, "w") as f:
                f.write(content)
            os.chmod(temp_file, 0o600)
            os.replace(temp_file, path)
            written = True
        except (OSError, PermissionError):
            written = False

    if not written:
        with open(path, "w") as f:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            except Exception:
                pass
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass

def sync_ipsec_secrets():
    with sync_lock:
        try:
            backend = get_vpn_backend()
            vpn_enabled = (get_system_config("vpn_enabled", "1") == "1")
            if not vpn_enabled:
                if backend == "swanctl":
                    parent_dir = os.path.dirname(os.path.abspath(SWANCTL_SECRETS_PATH))
                    try:
                        os.makedirs(parent_dir, exist_ok=True)
                    except OSError:
                        pass
                    _write_secrets_file(SWANCTL_SECRETS_PATH, "secrets {\n}\n")
                    subprocess.run(["swanctl", "--load-creds", "--clear", "--noprompt"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    _write_secrets_file(SECRETS_PATH, ": RSA privkey.pem\n")
                    subprocess.run(["ipsec", "rereadsecrets"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return

            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("SELECT username, password, max_traffic_gb, used_traffic_bytes, expire_date, is_active FROM users")
            users = cursor.fetchall()
            conn.close()

            now = datetime.datetime.now()
            active_users = []

            for u in users:
                is_active = u["is_active"] if u["is_active"] is not None else 1
                if u["expire_date"]:
                    try:
                        exp_dt = datetime.datetime.strptime(u["expire_date"], "%Y-%m-%d %H:%M:%S")
                        if now > exp_dt:
                            is_active = 0
                    except Exception:
                        pass
                if u["max_traffic_gb"] and u["max_traffic_gb"] > 0:
                    max_bytes = u["max_traffic_gb"] * 1024 * 1024 * 1024
                    if (u["used_traffic_bytes"] or 0) >= max_bytes:
                        is_active = 0

                if is_active == 1:
                    clean_pwd = re.sub(r'[\r\n\x00]', '', str(u["password"])).replace('\\', '\\\\').replace('"', '\\"')
                    clean_uname = re.sub(r'[\r\n\x00]', '', str(u["username"])).replace('\\', '\\\\').replace('"', '\\"')
                    active_users.append((clean_uname, clean_pwd))

            if backend == "swanctl":
                parent_dir = os.path.dirname(os.path.abspath(SWANCTL_SECRETS_PATH))
                try:
                    os.makedirs(parent_dir, exist_ok=True)
                except OSError:
                    pass
                if not active_users:
                    content = "secrets {\n}\n"
                else:
                    blocks = ["secrets {"]
                    for idx, (clean_uname, clean_pwd) in enumerate(active_users):
                        blocks.append(f"    eap-{idx} {{")
                        blocks.append(f'        id = "{clean_uname}"')
                        blocks.append(f'        secret = "{clean_pwd}"')
                        blocks.append("    }")
                    blocks.append("}")
                    content = "\n".join(blocks) + "\n"
                _write_secrets_file(SWANCTL_SECRETS_PATH, content)
                subprocess.run(["swanctl", "--load-creds", "--clear", "--noprompt"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                active_lines = [": RSA privkey.pem"]
                for clean_uname, clean_pwd in active_users:
                    active_lines.append(f'"{clean_uname}" : EAP "{clean_pwd}"')
                _write_secrets_file(SECRETS_PATH, "\n".join(active_lines) + "\n")
                subprocess.run(["ipsec", "rereadsecrets"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            print(f"[!] Error syncing VPN secrets: {e}", file=sys.stderr)

user_live_speeds = {}
user_speed_lock = threading.Lock()
sa_live_speeds = {}
sa_speed_lock = threading.Lock()

def update_sa_live_speed(sa_id, total_in, total_out):
    now_t = time.time()
    with sa_speed_lock:
        prev = sa_live_speeds.get(sa_id)
        if prev:
            dt = now_t - prev['last_time']
            if dt < 0.8:
                return
            delta_in = max(0, total_in - prev['last_in'])
            delta_out = max(0, total_out - prev['last_out'])
            up_rate = delta_in / dt
            down_rate = delta_out / dt
            sa_live_speeds[sa_id] = {
                'speed_down': format_speed(down_rate),
                'speed_up': format_speed(up_rate),
                'down_rate': down_rate,
                'up_rate': up_rate,
                'last_in': total_in,
                'last_out': total_out,
                'last_time': now_t
            }
        else:
            sa_live_speeds[sa_id] = {
                'speed_down': '0 B/s',
                'speed_up': '0 B/s',
                'down_rate': 0,
                'up_rate': 0,
                'last_in': total_in,
                'last_out': total_out,
                'last_time': now_t
            }

def update_user_live_speed(username, total_in, total_out):
    now_t = time.time()
    with user_speed_lock:
        prev = user_live_speeds.get(username)
        if prev:
            dt = now_t - prev['last_time']
            if dt < 0.8:
                return
            delta_in = max(0, total_in - prev['last_in'])
            delta_out = max(0, total_out - prev['last_out'])
            up_rate = delta_in / dt
            down_rate = delta_out / dt
            user_live_speeds[username] = {
                'net_rx': format_speed(down_rate),
                'net_tx': format_speed(up_rate),
                'speed_down': format_speed(down_rate),
                'speed_up': format_speed(up_rate),
                'down_rate': down_rate,
                'up_rate': up_rate,
                'last_in': total_in,
                'last_out': total_out,
                'last_time': now_t
            }
        else:
            user_live_speeds[username] = {
                'net_rx': '0 B/s',
                'net_tx': '0 B/s',
                'speed_down': '0 B/s',
                'speed_up': '0 B/s',
                'down_rate': 0,
                'up_rate': 0,
                'last_in': total_in,
                'last_out': total_out,
                'last_time': now_t
            }

cached_online_users = {}
cached_online_time = 0.0
online_cache_lock = threading.Lock()
_sse_snapshot_lock = threading.Lock()
_sse_snapshot_json = None
_sse_snapshot_time = 0.0

def invalidate_sse_snapshot():
    global _sse_snapshot_time, _sse_snapshot_json
    with _sse_snapshot_lock:
        _sse_snapshot_time = 0.0
        _sse_snapshot_json = None

def set_online_cache(online_dict):
    global cached_online_users, cached_online_time
    with online_cache_lock:
        cached_online_users = online_dict if isinstance(online_dict, dict) else {}
        cached_online_time = time.time()

def invalidate_online_cache():
    global cached_online_time, cached_online_users
    with online_cache_lock:
        cached_online_time = 0.0
        cached_online_users = {}
    invalidate_sse_snapshot()

def prune_live_speeds(active_usernames, active_sa_ids, grace_seconds=60.0):
    now_t = time.time()
    with user_speed_lock:
        stale_users = [
            uname for uname, info in user_live_speeds.items()
            if uname not in active_usernames and (now_t - info.get('last_time', 0)) > grace_seconds
        ]
        for uname in stale_users:
            del user_live_speeds[uname]
    with sa_speed_lock:
        stale_sas = [
            sa_id for sa_id, info in sa_live_speeds.items()
            if sa_id not in active_sa_ids and (now_t - info.get('last_time', 0)) > grace_seconds
        ]
        for sa_id in stale_sas:
            del sa_live_speeds[sa_id]

_VICI_SOCK_PATHS = ("/run/charon.vici", "/var/run/charon.vici")
_VICI_CMD_REQUEST = 0
_VICI_CMD_RESPONSE = 1
_VICI_EVENT_REGISTER = 3
_VICI_EVENT_CONFIRM = 5
_VICI_EVENT = 7
_VICI_SECTION_START = 1
_VICI_SECTION_END = 2
_VICI_KEY_VALUE = 3
_VICI_LIST_START = 4
_VICI_LIST_ITEM = 5
_VICI_LIST_END = 6
_VICI_MAX_PACKET_LEN = 16 * 1024 * 1024

def _vici_recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Unexpected EOF from VICI socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

def _vici_send_packet(sock, pkt_type, name="", msg=b""):
    name_bytes = name.encode("utf-8") if isinstance(name, str) else name
    if pkt_type in (_VICI_CMD_REQUEST, _VICI_EVENT_REGISTER, _VICI_EVENT):
        payload = bytes([pkt_type, len(name_bytes)]) + name_bytes + msg
    else:
        payload = bytes([pkt_type]) + msg
    sock.sendall(struct.pack(">I", len(payload)) + payload)

def _vici_recv_packet(sock):
    header = _vici_recv_exact(sock, 4)
    (pkt_len,) = struct.unpack(">I", header)
    if pkt_len < 1 or pkt_len > _VICI_MAX_PACKET_LEN:
        raise ValueError(f"Invalid VICI packet length: {pkt_len}")
    payload = _vici_recv_exact(sock, pkt_len)
    pkt_type = payload[0]
    pos = 1
    name = ""
    if pkt_type in (_VICI_CMD_REQUEST, _VICI_EVENT_REGISTER, _VICI_EVENT):
        if pos >= pkt_len:
            raise ValueError("Truncated VICI packet name length")
        name_len = payload[pos]
        pos += 1
        if pos + name_len > pkt_len:
            raise ValueError("Truncated VICI packet name")
        name = payload[pos:pos + name_len].decode("utf-8", errors="replace")
        pos += name_len
    return pkt_type, name, payload[pos:]

def _vici_decode_message(data):
    root = {}
    stack = [root]
    current_list = None
    pos = 0
    n = len(data)
    while pos < n:
        elem_type = data[pos]
        pos += 1
        if elem_type == _VICI_SECTION_START:
            if pos >= n:
                raise ValueError("Truncated VICI section start")
            klen = data[pos]
            pos += 1
            if pos + klen > n:
                raise ValueError("Truncated VICI section name")
            key = data[pos:pos + klen].decode("utf-8", errors="replace")
            pos += klen
            section = {}
            parent = stack[-1]
            if key in parent:
                if isinstance(parent[key], list):
                    parent[key].append(section)
                else:
                    parent[key] = [parent[key], section]
            else:
                parent[key] = section
            stack.append(section)
        elif elem_type == _VICI_SECTION_END:
            if len(stack) > 1:
                stack.pop()
        elif elem_type == _VICI_KEY_VALUE:
            if pos >= n:
                raise ValueError("Truncated VICI key length")
            klen = data[pos]
            pos += 1
            if pos + klen + 2 > n:
                raise ValueError("Truncated VICI key/value header")
            key = data[pos:pos + klen].decode("utf-8", errors="replace")
            pos += klen
            (vlen,) = struct.unpack(">H", data[pos:pos + 2])
            pos += 2
            if pos + vlen > n:
                raise ValueError("Truncated VICI value")
            val = data[pos:pos + vlen].decode("utf-8", errors="replace")
            pos += vlen
            stack[-1][key] = val
        elif elem_type == _VICI_LIST_START:
            if pos >= n:
                raise ValueError("Truncated VICI list length")
            klen = data[pos]
            pos += 1
            if pos + klen > n:
                raise ValueError("Truncated VICI list name")
            key = data[pos:pos + klen].decode("utf-8", errors="replace")
            pos += klen
            current_list = []
            stack[-1][key] = current_list
        elif elem_type == _VICI_LIST_ITEM:
            if pos + 2 > n:
                raise ValueError("Truncated VICI list item length")
            (vlen,) = struct.unpack(">H", data[pos:pos + 2])
            pos += 2
            if pos + vlen > n:
                raise ValueError("Truncated VICI list item value")
            val = data[pos:pos + vlen].decode("utf-8", errors="replace")
            pos += vlen
            if current_list is not None:
                current_list.append(val)
        elif elem_type == _VICI_LIST_END:
            current_list = None
        else:
            raise ValueError(f"Unknown VICI element type: {elem_type}")
    return root

def _vici_list_sas(sock_paths=None, timeout=2.0):
    candidates = sock_paths if sock_paths is not None else _VICI_SOCK_PATHS
    sock_path = None
    for p in candidates:
        if os.path.exists(p):
            sock_path = p
            break
    if not sock_path:
        return None

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(sock_path)
        _vici_send_packet(sock, _VICI_EVENT_REGISTER, "list-sa")
        pkt_type, _, _ = _vici_recv_packet(sock)
        if pkt_type != _VICI_EVENT_CONFIRM:
            return None

        _vici_send_packet(sock, _VICI_CMD_REQUEST, "list-sas")
        results = []
        while True:
            pkt_type, name, body = _vici_recv_packet(sock)
            if pkt_type == _VICI_EVENT and name == "list-sa":
                msg = _vici_decode_message(body)
                for conn_name, sa_val in msg.items():
                    if isinstance(sa_val, list):
                        for item in sa_val:
                            if isinstance(item, dict):
                                results.append((conn_name, item))
                    elif isinstance(sa_val, dict):
                        results.append((conn_name, sa_val))
            elif pkt_type == _VICI_CMD_RESPONSE:
                break
            else:
                return None
        return results
    finally:
        try:
            sock.close()
        except Exception:
            pass

def _parse_vici_raw(text):
    """Parse `swanctl --list-sas --raw` output into a list of (conn_name, sa_dict) tuples."""
    n = len(text)
    pos = 0

    def skip_ws():
        nonlocal pos
        while pos < n and text[pos] in " \t\r\n":
            pos += 1

    def read_token(stop_chars):
        nonlocal pos
        skip_ws()
        if pos >= n:
            return ""
        ch = text[pos]
        if ch in ("'", '"'):
            quote_ch = ch
            pos += 1
            chars = []
            while pos < n and text[pos] != quote_ch:
                if text[pos] == "\\" and pos + 1 < n:
                    pos += 1
                chars.append(text[pos])
                pos += 1
            if pos < n:
                pos += 1
            return "".join(chars)
        start = pos
        while pos < n and text[pos] not in stop_chars:
            pos += 1
        return text[start:pos].strip()

    def parse_list():
        nonlocal pos
        pos += 1  # consume '['
        items = []
        while pos < n:
            skip_ws()
            if pos >= n:
                break
            if text[pos] == "]":
                pos += 1
                break
            val = read_token(" \t\r\n]")
            if val != "":
                items.append(val)
        return items

    def parse_section():
        nonlocal pos
        pos += 1  # consume '{'
        data = {}
        while pos < n:
            skip_ws()
            if pos >= n:
                break
            if text[pos] == "}":
                pos += 1
                break
            key = read_token("={}[\r\n")
            skip_ws()
            if pos >= n:
                break
            if text[pos] == "{":
                val = parse_section()
                if key in data:
                    if isinstance(data[key], list):
                        data[key].append(val)
                    else:
                        data[key] = [data[key], val]
                else:
                    data[key] = val
            elif text[pos] == "=":
                pos += 1
                skip_ws()
                if pos < n and text[pos] == "[":
                    data[key] = parse_list()
                elif pos < n and text[pos] == "{":
                    data[key] = parse_section()
                else:
                    data[key] = read_token(" \t\r\n{}[]")
            elif text[pos] == "}":
                pos += 1
                break
            else:
                # Unexpected char, advance to avoid infinite loop
                pos += 1
        return data

    results = []
    while pos < n:
        skip_ws()
        if pos >= n:
            break
        # Expect `list-sa event { ... }`
        header = read_token("{\r\n")
        skip_ws()
        if pos < n and text[pos] == "{":
            # Inside `list-sa event { <conn_name> { ... } }`
            pos += 1  # consume '{'
            while pos < n:
                skip_ws()
                if pos >= n:
                    break
                if text[pos] == "}":
                    pos += 1
                    break
                conn_name = read_token("={}[\r\n")
                skip_ws()
                if pos < n and text[pos] == "{":
                    sa_dict = parse_section()
                    if conn_name and isinstance(sa_dict, dict):
                        results.append((conn_name, sa_dict))
                elif pos < n and text[pos] == "}":
                    pos += 1
                    break
                else:
                    pos += 1
        else:
            pos += 1
    return results

def _match_db_user(candidates, db_users_set, db_users_lower):
    for cand in candidates:
        if not cand:
            continue
        cand_clean = cand
        if "\\" in cand_clean:
            cand_clean = cand_clean.split("\\")[-1]
        if "/" in cand_clean:
            cand_clean = cand_clean.split("/")[-1]
        if "@" in cand_clean and cand_clean not in db_users_set:
            cand_clean = cand_clean.split("@")[0]

        if cand in db_users_set:
            return cand
        elif cand_clean in db_users_set:
            return cand_clean
        elif cand.lower() in db_users_lower:
            return db_users_lower[cand.lower()]
        elif cand_clean.lower() in db_users_lower:
            return db_users_lower[cand_clean.lower()]
    return None

def _fetch_online_users_swanctl(db_users_set, db_users_lower):
    online = {}
    sa_entries = None
    try:
        sa_entries = _vici_list_sas()
    except Exception:
        sa_entries = None

    if sa_entries is None:
        res = subprocess.run(["swanctl", "--list-sas", "--raw"], capture_output=True, text=True, check=False)
        output = res.stdout or ""
        if not output.strip():
            return online
        sa_entries = _parse_vici_raw(output)

    for conn_name, sa in sa_entries:
        state = str(sa.get("state", "")).upper()
        if state != "ESTABLISHED":
            continue

        sa_id = str(sa.get("uniqueid", "")).strip()
        if not sa_id:
            continue

        candidates = []
        for field in ("remote-eap-id", "remote-id"):
            val = sa.get(field)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip("'\" \t"))

        matched_user = _match_db_user(candidates, db_users_set, db_users_lower)
        if not matched_user:
            continue

        raw_ip = str(sa.get("remote-host", "")).strip()
        client_ip = raw_ip if (raw_ip and not raw_ip.startswith("%") and raw_ip != "0.0.0.0") else ""

        est_raw = str(sa.get("established", "")).strip()
        established_str = format_established_time(est_raw)

        vip = None
        remote_vips = sa.get("remote-vips")
        if isinstance(remote_vips, list):
            for v in remote_vips:
                v_str = str(v).strip()
                if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", v_str) and v_str != "0.0.0.0":
                    vip = v_str
                    break
        elif isinstance(remote_vips, dict):
            for v in remote_vips.values():
                v_str = str(v).strip()
                if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", v_str) and v_str != "0.0.0.0":
                    vip = v_str
                    break
        elif isinstance(remote_vips, str):
            v_str = remote_vips.strip()
            if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", v_str) and v_str != "0.0.0.0":
                vip = v_str

        child_sas = {}
        bytes_in = 0
        bytes_out = 0
        raw_children = sa.get("child-sas")
        child_list = []
        if isinstance(raw_children, dict):
            for ch_name, ch_val in raw_children.items():
                if isinstance(ch_val, list):
                    for item in ch_val:
                        if isinstance(item, dict):
                            child_list.append(item)
                elif isinstance(ch_val, dict):
                    child_list.append(ch_val)

        if child_list:
            for idx, ch in enumerate(child_list, start=1):
                try:
                    c_in = int(ch.get("bytes-in", 0) or 0)
                except (ValueError, TypeError):
                    c_in = 0
                try:
                    c_out = int(ch.get("bytes-out", 0) or 0)
                except (ValueError, TypeError):
                    c_out = 0

                if not vip:
                    rem_ts = ch.get("remote-ts")
                    ts_items = rem_ts if isinstance(rem_ts, list) else ([rem_ts] if isinstance(rem_ts, str) else [])
                    for ts in ts_items:
                        vip_m = re.search(r"\b(10\.\d+\.\d+\.\d+)\b", str(ts))
                        if vip_m:
                            vip = vip_m.group(1)
                            break

                spi_in = str(ch.get("spi-in", "")).strip()
                spi_out = str(ch.get("spi-out", "")).strip()
                if spi_in and spi_out:
                    c_key = f"spi_{spi_in}_i--{spi_out}_o"
                elif spi_in:
                    c_key = f"spi_{spi_in}_i"
                else:
                    c_key = f"sa_{sa_id}_ch_{idx}"

                child_sas[c_key] = {
                    "child_key": c_key,
                    "child_id": str(ch.get("uniqueid", idx)),
                    "bytes_in": c_in,
                    "bytes_out": c_out,
                    "bytes_total": c_in + c_out
                }
                bytes_in += c_in
                bytes_out += c_out
        else:
            c_key = f"sa_{sa_id}_raw"
            child_sas[c_key] = {
                "child_key": c_key,
                "child_id": "0",
                "bytes_in": 0,
                "bytes_out": 0,
                "bytes_total": 0
            }

        if matched_user not in online:
            online[matched_user] = {
                "username": matched_user,
                "sa_ids": [sa_id],
                "vips": [vip] if vip else [],
                "client_ip": client_ip,
                "established": established_str,
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "bytes_total": bytes_in + bytes_out,
                "device_count": 1,
                "sas": {
                    sa_id: {
                        "sa_id": sa_id,
                        "bytes_in": bytes_in,
                        "bytes_out": bytes_out,
                        "bytes_total": bytes_in + bytes_out,
                        "vip": vip,
                        "client_ip": client_ip,
                        "established": established_str,
                        "child_sas": child_sas
                    }
                }
            }
        else:
            if sa_id not in online[matched_user]["sa_ids"]:
                online[matched_user]["sa_ids"].append(sa_id)
            if vip and vip not in online[matched_user]["vips"]:
                online[matched_user]["vips"].append(vip)
            if client_ip and not online[matched_user]["client_ip"]:
                online[matched_user]["client_ip"] = client_ip
            online[matched_user]["bytes_in"] += bytes_in
            online[matched_user]["bytes_out"] += bytes_out
            online[matched_user]["bytes_total"] += (bytes_in + bytes_out)
            online[matched_user]["sas"][sa_id] = {
                "sa_id": sa_id,
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "bytes_total": bytes_in + bytes_out,
                "vip": vip,
                "client_ip": client_ip,
                "established": established_str,
                "child_sas": child_sas
            }
            online[matched_user]["device_count"] = len(online[matched_user]["sa_ids"])

    for uname, udata in online.items():
        update_user_live_speed(uname, udata.get("bytes_in", 0), udata.get("bytes_out", 0))
        for sa_id, s_info in udata.get("sas", {}).items():
            update_sa_live_speed(sa_id, s_info.get("bytes_in", 0), s_info.get("bytes_out", 0))

    return online

def fetch_online_users_raw(db_users=None):
    online = {}
    try:
        if db_users is None:
            db_users = get_db_usernames()
        if not db_users:
            return online

        db_users_set = set(db_users)
        db_users_lower = {u.lower(): u for u in db_users}

        if get_vpn_backend() == "swanctl":
            return _fetch_online_users_swanctl(db_users_set, db_users_lower)

        res = subprocess.run(["ipsec", "statusall"], capture_output=True, text=True, check=False)
        output = res.stdout or ""

        lines = output.splitlines()
        sa_blocks = {}
        current_sa_id = None

        for line in lines:

            ike_match = re.search(r'(?:^|\s)[\w.-]*\[(\d+)\]:\s*(.*)$', line)
            if ike_match:
                sa_id = ike_match.group(1)
                current_sa_id = sa_id
                if current_sa_id not in sa_blocks:
                    sa_blocks[current_sa_id] = []
                sa_blocks[current_sa_id].append(line)
                continue

            child_match = re.search(r'(?:^|\s)[\w.-]*\{(\d+)\}:\s*(.*)$', line)
            if child_match:
                if current_sa_id is not None:
                    sa_blocks[current_sa_id].append(line)
                continue

            if current_sa_id is not None and (line.startswith(' ') or line.startswith('\t')):
                sa_blocks[current_sa_id].append(line)
            else:
                if line.strip() and not line.startswith(' '):
                    current_sa_id = None

        for sa_id, block_lines in sa_blocks.items():
            block_text = "\n".join(block_lines)

            if not re.search(r'ESTABLISHED', block_text, re.IGNORECASE):
                continue

            candidates = []

            eap_matches = re.findall(r'(?:Remote\s+)?EAP\s+identity(?:\s*\'%any\'\s*->)?\s*[:\s]\s*[\'\"]?([^\'\s\n\r,\]]+)', block_text, re.IGNORECASE)
            for m in eap_matches:
                candidates.append(m.strip("'\" \t"))

            rem_matches = re.findall(r'Remote\s+identity\s*[:\s]\s*[\'\"]?([^\'\s\n\r,\]]+)', block_text, re.IGNORECASE)
            for m in rem_matches:
                candidates.append(m.strip("'\" \t"))

            client_ip = None
            established_str = ""
            for bline in block_lines:
                if 'ESTABLISHED' in bline:
                    est_m = re.search(r'ESTABLISHED\s+([^,]+)', bline, re.IGNORECASE)
                    if est_m:
                        established_str = format_established_time(est_m.group(1).strip())
                    est_rem = re.search(r'\.\.\.[^\[\n\r]*\[([^\]]+)\]', bline)
                    if est_rem:
                        raw_id = est_rem.group(1).strip()
                        if ':' in raw_id and not raw_id.startswith('::'):
                            parts = raw_id.split(':')
                            candidates.append(parts[0].strip("'\" \t"))
                        candidates.append(raw_id.strip("'\" \t"))
                    ip_m = re.search(r'\.\.\.([0-9a-fA-F:.]+?)(?::\d+)?(?:\s*\[|\s*$)', bline)
                    if ip_m:
                        raw_ip = ip_m.group(1).strip()
                        if not raw_ip.startswith('%') and raw_ip != '0.0.0.0':
                            client_ip = raw_ip

            matched_user = None
            for cand in candidates:
                cand_clean = cand
                if '\\' in cand_clean:
                    cand_clean = cand_clean.split('\\')[-1]
                if '/' in cand_clean:
                    cand_clean = cand_clean.split('/')[-1]
                if '@' in cand_clean and cand_clean not in db_users_set:
                    cand_clean = cand_clean.split('@')[0]

                if cand in db_users_set:
                    matched_user = cand
                    break
                elif cand_clean in db_users_set:
                    matched_user = cand_clean
                    break
                elif cand.lower() in db_users_lower:
                    matched_user = db_users_lower[cand.lower()]
                    break
                elif cand_clean.lower() in db_users_lower:
                    matched_user = db_users_lower[cand_clean.lower()]
                    break

            if not matched_user:
                continue

            child_blocks = []
            curr_child_lines = []
            for bline in block_lines:
                if re.search(r'(?:^|\s)[\w.-]*\{\d+\}:', bline):
                    if re.search(r'\bINSTALLED\b|\bSPIs?:', bline, re.IGNORECASE):
                        if curr_child_lines:
                            child_blocks.append(curr_child_lines)
                        curr_child_lines = [bline]
                    else:
                        if curr_child_lines:
                            curr_child_lines.append(bline)
                elif curr_child_lines and (bline.startswith(' ') or bline.startswith('\t')):
                    curr_child_lines.append(bline)

            if curr_child_lines:
                child_blocks.append(curr_child_lines)

            child_sas = {}
            bytes_in = 0
            bytes_out = 0

            if child_blocks:
                for idx, ch_lines in enumerate(child_blocks, start=1):
                    ch_text = "\n".join(ch_lines)
                    c_in = 0
                    c_out = 0
                    for cline in ch_lines:
                        bm = re.search(r'(\d+)\s+bytes_i.*?(\d+)\s+bytes_o', cline)
                        if bm:
                            c_in += int(bm.group(1))
                            c_out += int(bm.group(2))

                    esp_spis = re.findall(r'\b([0-9a-fA-F]{4,16}_[io])\b', ch_text)
                    if len(esp_spis) >= 2:
                        c_key = f"spi_{esp_spis[0]}--{esp_spis[1]}"
                    elif len(esp_spis) == 1:
                        c_key = f"spi_{esp_spis[0]}"
                    else:
                        spi_generic = re.search(r'SPIs:\s*([0-9a-fA-F_]+)\s+([0-9a-fA-F_]+)', ch_text)
                        if spi_generic:
                            c_key = f"spi_{spi_generic.group(1)}--{spi_generic.group(2)}"
                        else:
                            c_key = f"sa_{sa_id}_ch_{idx}"

                    child_sas[c_key] = {
                        "child_key": c_key,
                        "child_id": str(idx),
                        "bytes_in": c_in,
                        "bytes_out": c_out,
                        "bytes_total": c_in + c_out
                    }
                    bytes_in += c_in
                    bytes_out += c_out
            else:
                for bline in block_lines:
                    bm = re.search(r'(\d+)\s+bytes_i.*?(\d+)\s+bytes_o', bline)
                    if bm:
                        bytes_in += int(bm.group(1))
                        bytes_out += int(bm.group(2))
                c_key = f"sa_{sa_id}_raw"
                child_sas[c_key] = {
                    "child_key": c_key,
                    "child_id": "0",
                    "bytes_in": bytes_in,
                    "bytes_out": bytes_out,
                    "bytes_total": bytes_in + bytes_out
                }

            vip = None
            for bline in block_lines:
                vip_m = re.search(r'===\s*(10\.\d+\.\d+\.\d+|(?:\d{1,3}\.){3}\d{1,3})', bline)
                if vip_m:
                    vip = vip_m.group(1)
                    break
            if not vip:
                for bline in block_lines:
                    vip_fallback = re.search(r'(?!0\.0\.0\.0)(\b10\.10\.10\.\d{1,3}\b)', bline)
                    if vip_fallback:
                        vip = vip_fallback.group(1)
                        break

            if matched_user not in online:
                online[matched_user] = {
                    "username": matched_user,
                    "sa_ids": [sa_id],
                    "vips": [vip] if vip else [],
                    "client_ip": client_ip or "",
                    "established": established_str,
                    "bytes_in": bytes_in,
                    "bytes_out": bytes_out,
                    "bytes_total": bytes_in + bytes_out,
                    "device_count": 1,
                    "sas": {
                        sa_id: {
                            "sa_id": sa_id,
                            "bytes_in": bytes_in,
                            "bytes_out": bytes_out,
                            "bytes_total": bytes_in + bytes_out,
                            "vip": vip,
                            "client_ip": client_ip or "",
                            "established": established_str,
                            "child_sas": child_sas
                        }
                    }
                }
            else:
                if sa_id not in online[matched_user]["sa_ids"]:
                    online[matched_user]["sa_ids"].append(sa_id)
                if vip and vip not in online[matched_user]["vips"]:
                    online[matched_user]["vips"].append(vip)
                if client_ip and not online[matched_user]["client_ip"]:
                    online[matched_user]["client_ip"] = client_ip
                online[matched_user]["bytes_in"] += bytes_in
                online[matched_user]["bytes_out"] += bytes_out
                online[matched_user]["bytes_total"] += (bytes_in + bytes_out)
                online[matched_user]["sas"][sa_id] = {
                    "sa_id": sa_id,
                    "bytes_in": bytes_in,
                    "bytes_out": bytes_out,
                    "bytes_total": bytes_in + bytes_out,
                    "vip": vip,
                    "client_ip": client_ip or "",
                    "established": established_str,
                    "child_sas": child_sas
                }
                online[matched_user]["device_count"] = len(online[matched_user]["sa_ids"])

        for uname, udata in online.items():
            update_user_live_speed(uname, udata.get("bytes_in", 0), udata.get("bytes_out", 0))
            for sa_id, s_info in udata.get("sas", {}).items():
                update_sa_live_speed(sa_id, s_info.get("bytes_in", 0), s_info.get("bytes_out", 0))

    except Exception as e:
        print(f"[!] Error parsing ipsec statusall: {e}", file=sys.stderr)

    return online

def get_online_users(ttl=1.5):
    global cached_online_users, cached_online_time
    now = time.time()
    with online_cache_lock:
        if cached_online_time > 0 and (now - cached_online_time) < ttl:
            return cached_online_users

    fresh_online = fetch_online_users_raw()
    with online_cache_lock:
        cached_online_users = fresh_online
        cached_online_time = time.time()
    return fresh_online

last_seen_child_bytes = {}
accounting_state_loaded = False
accounting_startup_pending = True

def _curl_escape(val):
    s = str(val or "").replace("\r", "").replace("\n", "").replace("\0", "")
    return s.replace("\\", "\\\\").replace('"', '\\"')

def parse_proxy_input(raw_str, default_protocol="socks5"):
    raw = str(raw_str or "").strip()
    if not raw:
        return None, "Proxy string cannot be empty."
    if any(c in raw for c in ("\r", "\n", "\0")):
        return None, "Proxy string contains invalid control characters."

    default_proto = (default_protocol or "socks5").strip().lower()
    if default_proto not in ("socks5", "http"):
        default_proto = "socks5"

    protocol = default_proto
    host = ""
    port = None
    username = ""
    password = ""

    if "://" in raw:
        try:
            parsed = urlparse(raw)
        except Exception:
            return None, "Invalid proxy URL format."
        scheme = (parsed.scheme or "").lower()
        if scheme in ("socks", "socks5", "socks5h"):
            protocol = "socks5"
        elif scheme in ("http", "https"):
            protocol = "http"
        else:
            return None, f"Unsupported proxy protocol '{scheme}'. Use socks5 or http."
        host = (parsed.hostname or "").strip()
        try:
            port = parsed.port
        except ValueError:
            return None, "Invalid port number in proxy URL."
        username = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
    elif "@" in raw:
        auth_part, addr_part = raw.rsplit("@", 1)
        if ":" not in addr_part:
            return None, "Missing port in host:port."
        host_part, port_str = addr_part.rsplit(":", 1)
        host = host_part.strip().strip("[]")
        try:
            port = int(port_str.strip())
        except ValueError:
            return None, "Invalid port number."
        if ":" in auth_part:
            u_raw, p_raw = auth_part.split(":", 1)
        else:
            u_raw, p_raw = auth_part, ""
        username = unquote(u_raw)
        password = unquote(p_raw)
    else:
        parts = raw.split(":")
        if len(parts) == 2:
            host = parts[0].strip()
            try:
                port = int(parts[1].strip())
            except ValueError:
                return None, "Invalid port number."
        elif len(parts) == 4:
            host = parts[0].strip()
            try:
                port = int(parts[1].strip())
            except ValueError:
                return None, "Invalid port number."
            username = parts[2]
            password = parts[3]
        else:
            return None, "Invalid proxy format. Use socks5://user:pass@host:port, user:pass@host:port, host:port:user:pass, or host:port."

    host = host.strip().strip("[]")
    if not host or len(host) > 253 or any(c.isspace() for c in host) or not re.match(r"^[a-zA-Z0-9._:-]+$", host):
        return None, "Invalid proxy host."
    if port is None or port < 1 or port > 65535:
        return None, "Proxy port must be between 1 and 65535."

    username = str(username or "").replace("\r", "").replace("\n", "").replace("\0", "")[:512]
    password = str(password or "").replace("\r", "").replace("\n", "").replace("\0", "")[:512]

    return {
        "protocol": protocol,
        "host": host,
        "port": int(port),
        "username": username,
        "password": password
    }, None

def test_proxy_connection(protocol, host, port, username="", password="", timeout=12):
    proto = (protocol or "socks5").strip().lower()
    if proto not in ("socks5", "http"):
        return {"success": False, "error": f"Unsupported protocol: {proto}"}
    host_clean = str(host or "").strip().strip("[]")
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return {"success": False, "error": "Invalid port."}
    if not host_clean or port_int < 1 or port_int > 65535:
        return {"success": False, "error": "Invalid host or port."}

    scheme = "socks5h" if proto == "socks5" else "http"
    cfg_lines = [f'proxy = "{scheme}://{_curl_escape(host_clean)}:{port_int}"']
    if username or password:
        cfg_lines.append(f'proxy-user = "{_curl_escape(username)}:{_curl_escape(password)}"')
    cfg_payload = "\n".join(cfg_lines) + "\n"

    try:
        res = subprocess.run(
            [
                "curl", "-sS", "--max-time", str(timeout),
                "-K", "-",
                "-w", "\nHTTP_CODE:%{http_code}\nTIME_TOTAL:%{time_total}\n",
                "https://ipinfo.io/json"
            ],
            input=cfg_payload,
            capture_output=True,
            text=True,
            timeout=timeout + 3
        )
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Connection timed out after {timeout}s."}
    except Exception as e:
        return {"success": False, "error": f"Test failed: {e}"}

    out = res.stdout or ""
    err = (res.stderr or "").strip()
    http_code = 0
    time_total = 0.0
    m_code = re.search(r"HTTP_CODE:(\d+)", out)
    if m_code:
        http_code = int(m_code.group(1))
    m_time = re.search(r"TIME_TOTAL:([0-9.]+)", out)
    if m_time:
        try:
            time_total = float(m_time.group(1))
        except ValueError:
            time_total = 0.0

    latency_ms = max(1, int(round(time_total * 1000))) if time_total > 0 else 0
    body = re.sub(r"\nHTTP_CODE:\d+\nTIME_TOTAL:[0-9.]+\s*$", "", out).strip()

    if res.returncode == 0 and http_code == 200:
        try:
            info = json.loads(body)
        except Exception:
            info = {}
        exit_ip = str(info.get("ip", "")).strip()
        if not exit_ip:
            return {"success": False, "error": "Proxy returned HTTP 200 but no IP info."}
        return {
            "success": True,
            "ip": exit_ip,
            "city": str(info.get("city", "")),
            "region": str(info.get("region", "")),
            "country": str(info.get("country", "")),
            "org": str(info.get("org", "")),
            "latency_ms": latency_ms
        }

    err_msg = err.splitlines()[-1] if err else f"HTTP {http_code}"
    return {"success": False, "error": err_msg[:220]}

def build_sing_box_config(active_proxies, vip_proxy_map):
    vips_by_proxy = {}
    for vip, pid in vip_proxy_map.items():
        vips_by_proxy.setdefault(pid, []).append(vip)

    outbounds = [{"type": "direct", "tag": "direct"}]
    dns_servers = [
        {"tag": "dns_direct", "address": "1.1.1.1", "detour": "direct"}
    ]
    dns_rules = [
        {"outbound": "any", "server": "dns_direct"}
    ]
    rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": [53], "action": "hijack-dns"},
        {"protocol": "quic", "action": "reject"}
    ]

    for pid in sorted(vips_by_proxy.keys()):
        p = active_proxies[pid]
        proto = (p["protocol"] or "socks5").lower()
        if proto == "socks5":
            ob = {
                "type": "socks",
                "tag": f"proxy_{pid}",
                "server": p["host"],
                "server_port": int(p["port"]),
                "version": "5"
            }
        else:
            ob = {
                "type": "http",
                "tag": f"proxy_{pid}",
                "server": p["host"],
                "server_port": int(p["port"])
            }
        if p.get("username"):
            ob["username"] = p["username"]
        if p.get("password"):
            ob["password"] = p["password"]
        outbounds.append(ob)

        vip_cidrs = [f"{vip}/32" for vip in sorted(vips_by_proxy[pid])]
        dns_servers.append({
            "tag": f"dns_proxy_{pid}",
            "address": "https://cloudflare-dns.com/dns-query",
            "address_resolver": "dns_direct",
            "detour": f"proxy_{pid}"
        })
        dns_rules.append({
            "source_ip_cidr": vip_cidrs,
            "server": f"dns_proxy_{pid}"
        })
        rules.append({
            "source_ip_cidr": vip_cidrs,
            "outbound": f"proxy_{pid}"
        })

    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "dns_direct",
            "strategy": "ipv4_only",
            "independent_cache": True
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "ike-tun-in",
                "interface_name": PROXY_TUN_IFACE,
                "address": ["10.99.0.1/30"],
                "mtu": 1360,
                "auto_route": False,
                "stack": "gvisor"
            }
        ],
        "outbounds": outbounds,
        "route": {
            "final": "direct",
            "rules": rules
        }
    }

proxy_engine_lock = threading.Lock()
sing_box_proc = None
_sing_box_stderr_buf = deque(maxlen=40)
last_proxy_routing_state = None
sing_box_missing_warned = False

def _drain_sing_box_stderr(pipe, buf):
    try:
        for line in iter(pipe.readline, b""):
            txt = line.decode("utf-8", errors="ignore").strip()
            if txt:
                buf.append(txt[:256])
    except Exception:
        pass
    finally:
        try:
            pipe.close()
        except Exception:
            pass

def _list_proxy_ip_rules():
    vips = set()
    try:
        res = subprocess.run(["ip", "-4", "rule", "show"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if f"lookup {PROXY_ROUTE_TABLE}" in line:
                    m = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)\b", line)
                    if m:
                        vips.add(m.group(1))
    except Exception:
        pass
    return vips

def _clear_all_proxy_ip_rules():
    for vip in _list_proxy_ip_rules():
        try:
            subprocess.run(["ip", "-4", "rule", "del", "from", f"{vip}/32", "table", PROXY_ROUTE_TABLE, "pref", PROXY_RULE_PREF], capture_output=True, timeout=3)
        except Exception:
            pass

_VIP_RE = re.compile(r"^10\.10\.10\.(\d{1,3})$")

def _stop_orphan_sing_box_procs(exclude_pid=None):
    try:
        proc_root = "/proc"
        if not os.path.isdir(proc_root):
            return
        for entry in os.listdir(proc_root):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == os.getpid() or (exclude_pid is not None and pid == exclude_pid):
                continue
            try:
                with open(os.path.join(proc_root, entry, "cmdline"), "rb") as f:
                    raw = f.read()
                if not raw:
                    continue
                parts = [p.decode("utf-8", errors="ignore") for p in raw.split(b"\0") if p]
                if len(parts) < 3:
                    continue
                exe_base = os.path.basename(parts[0])
                if exe_base == "sing-box" and PROXY_ENGINE_CONFIG_PATH in parts:
                    os.kill(pid, signal.SIGTERM)
            except Exception:
                continue
        deadline = time.time() + 1.5
        while time.time() < deadline:
            alive = False
            for entry in os.listdir(proc_root):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid == os.getpid() or (exclude_pid is not None and pid == exclude_pid):
                    continue
                try:
                    with open(os.path.join(proc_root, entry, "cmdline"), "rb") as f:
                        raw = f.read()
                    parts = [p.decode("utf-8", errors="ignore") for p in raw.split(b"\0") if p]
                    if parts and os.path.basename(parts[0]) == "sing-box" and PROXY_ENGINE_CONFIG_PATH in parts:
                        alive = True
                        break
                except Exception:
                    continue
            if not alive:
                break
            time.sleep(0.1)
    except Exception:
        pass

def _stop_sing_box_proc():
    global sing_box_proc
    if sing_box_proc is not None:
        proc = sing_box_proc
        sing_box_proc = None
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
        except Exception:
            pass
        if getattr(proc, "stderr", None):
            try:
                proc.stderr.close()
            except Exception:
                pass
    _stop_orphan_sing_box_procs()

def cleanup_proxy_routing():
    global last_proxy_routing_state
    with proxy_engine_lock:
        _clear_all_proxy_ip_rules()
        _stop_sing_box_proc()
        last_proxy_routing_state = None

def get_proxy_engine_status():
    installed = os.path.isfile(SING_BOX_BIN) and os.access(SING_BOX_BIN, os.X_OK)
    running = False
    try:
        res = subprocess.run(["ip", "link", "show", PROXY_TUN_IFACE], capture_output=True, timeout=2)
        running = (res.returncode == 0)
    except Exception:
        running = False
    routed_vips = len(_list_proxy_ip_rules())
    return {
        "installed": installed,
        "bin_path": SING_BOX_BIN,
        "version": SING_BOX_VERSION,
        "running": running,
        "routed_vips": routed_vips
    }

def install_sing_box_binary():
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        sb_arch = "amd64"
    elif arch in ("aarch64", "arm64"):
        sb_arch = "arm64"
    else:
        return False, f"Unsupported CPU architecture: {arch}"

    url = f"https://github.com/SagerNet/sing-box/releases/download/v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-linux-{sb_arch}.tar.gz"
    bin_dir = os.path.dirname(SING_BOX_BIN)
    os.makedirs(bin_dir, exist_ok=True)
    tmp_tgz = None
    tmp_bin = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
            tmp_tgz = tf.name
        req = urllib.request.Request(url, headers={"User-Agent": f"IKE-UI/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=45) as resp, open(tmp_tgz, "wb") as out_f:
            shutil.copyfileobj(resp, out_f)

        with tarfile.open(tmp_tgz, "r:gz") as tar:
            member = None
            for m in tar.getmembers():
                if m.isfile() and os.path.basename(m.name) == "sing-box":
                    member = m
                    break
            if not member:
                return False, "sing-box binary not found inside archive."
            with tar.extractfile(member) as src_f:
                with tempfile.NamedTemporaryFile(dir=bin_dir, prefix="sing-box.tmp.", delete=False) as bf:
                    tmp_bin = bf.name
                    shutil.copyfileobj(src_f, bf)
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, SING_BOX_BIN)
        tmp_bin = None
        return True, f"sing-box v{SING_BOX_VERSION} installed."
    except Exception as e:
        return False, f"Failed to install sing-box: {e}"
    finally:
        for p in (tmp_tgz, tmp_bin):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    pass

def reconcile_proxy_routing(online, users_rows, proxies_by_id):
    global sing_box_proc, last_proxy_routing_state, sing_box_missing_warned

    vip_proxy_map = {}
    relevant_proxies = {}
    for u in users_rows:
        is_act = 1 if u["is_active"] is None else int(u["is_active"])
        if is_act != 1:
            continue
        pid = u["proxy_id"] if "proxy_id" in u.keys() else None
        if not pid or pid not in proxies_by_id:
            continue
        p = proxies_by_id[pid]
        if int(p.get("is_active", 1) or 0) != 1:
            continue
        uname = u["username"]
        u_online = online.get(uname)
        if not u_online:
            continue
        for raw_vip in (u_online.get("vips") or []):
            try:
                ip_obj = ipaddress.IPv4Address(str(raw_vip).strip())
            except Exception:
                continue
            vip_str = str(ip_obj)
            m_vip = _VIP_RE.match(vip_str)
            if not m_vip or not (0 < int(m_vip.group(1)) < 255):
                continue
            vip_proxy_map[vip_str] = pid
            relevant_proxies[pid] = p

    with proxy_engine_lock:
        if not vip_proxy_map:
            if last_proxy_routing_state is not None or (sing_box_proc is not None and sing_box_proc.poll() is None):
                _clear_all_proxy_ip_rules()
                _stop_sing_box_proc()
                last_proxy_routing_state = None
            return

        if not (os.path.isfile(SING_BOX_BIN) and os.access(SING_BOX_BIN, os.X_OK)):
            if not sing_box_missing_warned:
                print(f"[!] Proxy routing skipped: sing-box binary not found at {SING_BOX_BIN}", file=sys.stderr)
                sing_box_missing_warned = True
            return
        sing_box_missing_warned = False

        proxies_sig = tuple(
            (pid, relevant_proxies[pid]["protocol"], relevant_proxies[pid]["host"], int(relevant_proxies[pid]["port"]),
             relevant_proxies[pid].get("username", ""), relevant_proxies[pid].get("password", ""))
            for pid in sorted(relevant_proxies.keys())
        )
        vips_sig = tuple(sorted(vip_proxy_map.items()))
        new_state = (proxies_sig, vips_sig)
        proc_alive = sing_box_proc is not None and sing_box_proc.poll() is None

        if new_state == last_proxy_routing_state and proc_alive:
            return

        prev_proxies_sig = last_proxy_routing_state[0] if last_proxy_routing_state else None
        prev_vips_sig = last_proxy_routing_state[1] if last_proxy_routing_state else ()
        only_vips_removed = (
            proc_alive
            and proxies_sig == prev_proxies_sig
            and set(vips_sig).issubset(set(prev_vips_sig))
        )

        if not only_vips_removed and (proxies_sig != prev_proxies_sig or not proc_alive or vips_sig != prev_vips_sig):
            cfg = build_sing_box_config(relevant_proxies, vip_proxy_map)
            cfg_dir = os.path.dirname(PROXY_ENGINE_CONFIG_PATH)
            os.makedirs(cfg_dir, exist_ok=True)
            tmp_cfg = PROXY_ENGINE_CONFIG_PATH + ".tmp"
            with open(tmp_cfg, "w") as f:
                json.dump(cfg, f, indent=2)
            os.chmod(tmp_cfg, 0o600)
            os.replace(tmp_cfg, PROXY_ENGINE_CONFIG_PATH)

            _stop_sing_box_proc()
            _sing_box_stderr_buf.clear()
            sing_box_proc = subprocess.Popen(
                [SING_BOX_BIN, "run", "-c", PROXY_ENGINE_CONFIG_PATH],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE
            )
            if sing_box_proc.stderr is not None:
                threading.Thread(
                    target=_drain_sing_box_stderr,
                    args=(sing_box_proc.stderr, _sing_box_stderr_buf),
                    daemon=True,
                    name="SingBoxStderrDrain"
                ).start()

            tun_ready = False
            for _ in range(30):
                if sing_box_proc.poll() is not None:
                    break
                chk = subprocess.run(["ip", "link", "show", PROXY_TUN_IFACE], capture_output=True, timeout=2)
                if chk.returncode == 0 and sing_box_proc.poll() is None:
                    tun_ready = True
                    break
                time.sleep(0.1)

            if not tun_ready:
                err_txt = " | ".join(_sing_box_stderr_buf).strip()
                print(f"[!] sing-box failed to bring up {PROXY_TUN_IFACE}: {err_txt[:300]}", file=sys.stderr)
                _clear_all_proxy_ip_rules()
                _stop_sing_box_proc()
                last_proxy_routing_state = None
                return

            subprocess.run(["ip", "route", "replace", "default", "dev", PROXY_TUN_IFACE, "table", PROXY_ROUTE_TABLE], capture_output=True, timeout=3)

        desired_vips = set(vip_proxy_map.keys())
        existing_vips = _list_proxy_ip_rules()
        for stale_vip in existing_vips - desired_vips:
            subprocess.run(["ip", "-4", "rule", "del", "from", f"{stale_vip}/32", "table", PROXY_ROUTE_TABLE, "pref", PROXY_RULE_PREF], capture_output=True, timeout=3)
        for missing_vip in desired_vips - existing_vips:
            subprocess.run(["ip", "-4", "rule", "add", "from", f"{missing_vip}/32", "table", PROXY_ROUTE_TABLE, "pref", PROXY_RULE_PREF], capture_output=True, timeout=3)

        last_proxy_routing_state = new_state

DNS_SHIELD_MODES = {
    "off": None,
    "ads_scam": "94.140.14.14",
    "family": "94.140.14.15",
}
DNS_SHIELD_CHAIN = "IKE_DNS_SHIELD"
DNS_SHIELD_FWD_CHAIN = "IKE_DNS_SHIELD_FWD"
DNS_SHIELD_DOH_CHAIN = "IKE_DNS_BLOCK_DOH"
DNS_SHIELD_DOH_IPS = (
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
)
dns_shield_lock = threading.Lock()
_last_dns_shield_state = None

def _run_iptables(args, log_error=False):
    res = subprocess.run(["iptables", *args], check=False, capture_output=True, text=True)
    if log_error and res.returncode != 0:
        err = (res.stderr or "").strip()
        print(f"[!] iptables {' '.join(args)} failed ({res.returncode}): {err}", file=sys.stderr)
    return res

def normalize_dns_shield(val):
    s = str(val or "").strip().lower()
    return s if s in DNS_SHIELD_MODES else "off"

def _clear_dns_shield_chain():
    for _ in range(10):
        rm = _run_iptables(["-t", "nat", "-D", "PREROUTING", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_CHAIN])
        if rm.returncode != 0:
            break
    _run_iptables(["-t", "nat", "-F", DNS_SHIELD_CHAIN])
    _run_iptables(["-t", "nat", "-X", DNS_SHIELD_CHAIN])

    for _ in range(10):
        rm = _run_iptables(["-D", "FORWARD", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_FWD_CHAIN])
        if rm.returncode != 0:
            break
    _run_iptables(["-F", DNS_SHIELD_FWD_CHAIN])
    _run_iptables(["-X", DNS_SHIELD_FWD_CHAIN])
    _run_iptables(["-F", DNS_SHIELD_DOH_CHAIN])
    _run_iptables(["-X", DNS_SHIELD_DOH_CHAIN])

def cleanup_dns_shield():
    global _last_dns_shield_state
    with dns_shield_lock:
        try:
            if shutil.which("iptables"):
                _clear_dns_shield_chain()
        except Exception as e:
            print(f"[!] Error cleaning up DNS Shield: {e}", file=sys.stderr)
        _last_dns_shield_state = {}

def reconcile_dns_shield(online, users, proxies_by_id=None, force=False):
    global _last_dns_shield_state
    desired = {}
    for u in (users or []):
        try:
            is_act = u["is_active"] if isinstance(u, dict) else (u["is_active"] if "is_active" in u.keys() else 1)
            if is_act is None:
                is_act = 1
            if int(is_act) != 1:
                continue
            pid = u["proxy_id"] if isinstance(u, dict) else (u["proxy_id"] if "proxy_id" in u.keys() else None)
            if pid and proxies_by_id:
                try:
                    p_obj = proxies_by_id.get(int(pid))
                except (TypeError, ValueError):
                    p_obj = proxies_by_id.get(pid)
                if p_obj and int(p_obj.get("is_active", 0) or 0) == 1:
                    continue
            uname = u["username"]
            raw_mode = u["dns_shield"] if isinstance(u, dict) else (u["dns_shield"] if "dns_shield" in u.keys() else "off")
            mode = normalize_dns_shield(raw_mode)
            dns_ip = DNS_SHIELD_MODES.get(mode)
            if not dns_ip or uname not in (online or {}):
                continue
            for vip in online[uname].get("vips", []):
                vip_str = str(vip or "").strip()
                m = _VIP_RE.match(vip_str)
                if m and 0 < int(m.group(1)) < 255:
                    desired[vip_str] = dns_ip
        except Exception:
            continue

    with dns_shield_lock:
        if not force and _last_dns_shield_state == desired:
            return
        if not shutil.which("iptables"):
            _last_dns_shield_state = dict(desired)
            return
        try:
            if not desired:
                _clear_dns_shield_chain()
                _last_dns_shield_state = {}
                return

            # 1. NAT DNAT rules for UDP/TCP port 53 to AdGuard DNS
            _run_iptables(["-t", "nat", "-N", DNS_SHIELD_CHAIN])
            _run_iptables(["-t", "nat", "-F", DNS_SHIELD_CHAIN], log_error=True)

            for vip_str in sorted(desired.keys()):
                dns_ip = desired[vip_str]
                for proto in ("udp", "tcp"):
                    _run_iptables(
                        [
                            "-t", "nat", "-A", DNS_SHIELD_CHAIN,
                            "-s", f"{vip_str}/32", "-p", proto, "--dport", "53",
                            "-j", "DNAT", "--to-destination", f"{dns_ip}:53"
                        ],
                        log_error=True,
                    )

            chk = _run_iptables(["-t", "nat", "-C", "PREROUTING", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_CHAIN])
            if chk.returncode != 0:
                _run_iptables(
                    ["-t", "nat", "-I", "PREROUTING", "1", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_CHAIN],
                    log_error=True,
                )

            # 2. Filter table REJECT rules for DoT (853) and known public DoH IPs (443)
            # Fail fast with REJECT so browsers/OSes immediately fall back to port 53.
            _run_iptables(["-N", DNS_SHIELD_DOH_CHAIN])
            _run_iptables(["-F", DNS_SHIELD_DOH_CHAIN], log_error=True)
            _run_iptables(["-A", DNS_SHIELD_DOH_CHAIN, "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset"], log_error=True)
            _run_iptables(["-A", DNS_SHIELD_DOH_CHAIN, "-p", "udp", "--dport", "853", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"], log_error=True)
            for doh_ip in DNS_SHIELD_DOH_IPS:
                _run_iptables(["-A", DNS_SHIELD_DOH_CHAIN, "-d", f"{doh_ip}/32", "-p", "tcp", "--dport", "443", "-j", "REJECT", "--reject-with", "tcp-reset"], log_error=True)
                _run_iptables(["-A", DNS_SHIELD_DOH_CHAIN, "-d", f"{doh_ip}/32", "-p", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"], log_error=True)
            _run_iptables(["-A", DNS_SHIELD_DOH_CHAIN, "-j", "RETURN"], log_error=True)

            _run_iptables(["-N", DNS_SHIELD_FWD_CHAIN])
            _run_iptables(["-F", DNS_SHIELD_FWD_CHAIN], log_error=True)
            for vip_str in sorted(desired.keys()):
                _run_iptables(["-A", DNS_SHIELD_FWD_CHAIN, "-s", f"{vip_str}/32", "-j", DNS_SHIELD_DOH_CHAIN], log_error=True)
            _run_iptables(["-A", DNS_SHIELD_FWD_CHAIN, "-j", "RETURN"], log_error=True)

            chk_fwd = _run_iptables(["-C", "FORWARD", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_FWD_CHAIN])
            if chk_fwd.returncode != 0:
                _run_iptables(
                    ["-I", "FORWARD", "1", "-s", "10.10.10.0/24", "-j", DNS_SHIELD_FWD_CHAIN],
                    log_error=True,
                )

            _last_dns_shield_state = dict(desired)
        except Exception as e:
            print(f"[!] Error reconciling DNS Shield: {e}", file=sys.stderr)

def sync_dns_shield_now():
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, is_active, proxy_id, dns_shield FROM users WHERE is_active = 1")
        users = cursor.fetchall()
        cursor.execute("SELECT id, is_active FROM proxies")
        proxies_by_id = {row["id"]: dict(row) for row in cursor.fetchall()}
        conn.close()
        online = get_online_users(ttl=0.5)
        reconcile_dns_shield(online, users, proxies_by_id=proxies_by_id, force=True)
    except Exception as e:
        print(f"[!] Error syncing DNS Shield: {e}", file=sys.stderr)

def sync_network_policies_now():
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, is_active, proxy_id, dns_shield FROM users WHERE is_active = 1")
        users = cursor.fetchall()
        cursor.execute("SELECT id, name, protocol, host, port, username, password, is_active FROM proxies")
        proxies_by_id = {row["id"]: dict(row) for row in cursor.fetchall()}
        conn.close()
        online = get_online_users(ttl=0.5)
        reconcile_dns_shield(online, users, proxies_by_id=proxies_by_id, force=True)
        reconcile_proxy_routing(online, users, proxies_by_id)
    except Exception as e:
        print(f"[!] Error syncing network policies: {e}", file=sys.stderr)

def accounting_daemon():
    global last_seen_child_bytes, accounting_state_loaded, accounting_startup_pending
    last_api_daemon_prune_time = 0
    last_auto_delete_check_time = 0
    last_traffic_prune_time = 0
    last_persisted_traffic = {}
    last_persisted_online = {}
    daemon_conn = None
    daemon_conn_ino = None
    db_abs_path = os.path.abspath(DB_PATH)
    TRAFFIC_REFRESH_INTERVAL = 30.0
    ONLINE_REFRESH_INTERVAL = 30.0

    def _ensure_daemon_conn():
        nonlocal daemon_conn, daemon_conn_ino
        try:
            cur_ino = os.stat(db_abs_path).st_ino
        except OSError:
            cur_ino = None
        if daemon_conn is None or (cur_ino is not None and daemon_conn_ino is not None and cur_ino != daemon_conn_ino):
            if daemon_conn is not None:
                try:
                    daemon_conn.close()
                except Exception:
                    pass
            daemon_conn = get_db()
            try:
                daemon_conn_ino = os.stat(db_abs_path).st_ino
            except OSError:
                daemon_conn_ino = None
        return daemon_conn

    while not shutdown_event.is_set():
        try:
            conn = _ensure_daemon_conn()
            cursor = conn.cursor()

            cursor.execute("SELECT id, username, max_traffic_gb, used_traffic_bytes, expire_date, is_active, max_devices, proxy_id, inactive_since, dns_shield FROM users")
            users = cursor.fetchall()
            db_usernames = {u["username"] for u in users}

            vpn_enabled = (get_system_config("vpn_enabled", "1") == "1")
            online = fetch_online_users_raw(db_users=db_usernames)
            if not vpn_enabled and online:
                disconnect_all_sas()
                online = {}
            set_online_cache(online)

            active_usernames = set(online.keys())
            active_sa_ids = {
                sa_id
                for data in online.values()
                for sa_id in data.get("sa_ids", [])
            }
            prune_live_speeds(active_usernames, active_sa_ids)

            now = datetime.datetime.now()
            now_str = now.strftime("%Y-%m-%d %H:%M:%S")
            now_ts = time.time()

            user_deltas = {}

            if not accounting_state_loaded:
                cursor.execute("""
                    SELECT username, child_key, bytes_total, last_seen
                    FROM traffic_accounting
                """)
                for state in cursor.fetchall():
                    key = (state["username"], state["child_key"])
                    last_seen_child_bytes[key] = {
                        "bytes": state["bytes_total"],
                        "last_seen": state["last_seen"]
                    }
                    last_persisted_traffic[key] = (state["bytes_total"], state["last_seen"] or 0.0)
                accounting_state_loaded = True

            current_state = {}
            for username, data in online.items():
                for sa_id, sa_data in data.get("sas", {}).items():
                    for child_key, c_data in sa_data.get("child_sas", {}).items():
                        state_key = (username, child_key)
                        curr_bytes = max(0, int(c_data.get("bytes_total", 0) or 0))
                        previous = last_seen_child_bytes.get(state_key)

                        if previous is not None:
                            prev_bytes = max(0, int(previous.get("bytes", 0) or 0))
                            delta = curr_bytes - prev_bytes if curr_bytes >= prev_bytes else curr_bytes
                        elif accounting_startup_pending:
                            delta = 0
                        else:
                            delta = curr_bytes

                        current_state[state_key] = {
                            "bytes": curr_bytes,
                            "last_seen": now_ts
                        }

                        if delta > 0:
                            user_deltas[username] = user_deltas.get(username, 0) + delta

                        persisted = last_persisted_traffic.get(state_key)
                        if (
                            persisted is None
                            or persisted[0] != curr_bytes
                            or (now_ts - persisted[1]) >= TRAFFIC_REFRESH_INTERVAL
                        ):
                            cursor.execute("""
                                INSERT OR REPLACE INTO traffic_accounting
                                    (username, child_key, bytes_total, last_seen)
                                VALUES (?, ?, ?, ?)
                            """, (username, child_key, curr_bytes, now_ts))
                            last_persisted_traffic[state_key] = (curr_bytes, now_ts)

            if (now_ts - last_traffic_prune_time) >= 300:
                last_traffic_prune_time = now_ts
                cutoff_ts = now_ts - 86400
                cursor.execute("""
                    DELETE FROM traffic_accounting
                    WHERE last_seen < ?
                """, (cutoff_ts,))
                expired_keys = [k for k, v in last_seen_child_bytes.items() if v.get("last_seen", 0) < cutoff_ts]
                for k in expired_keys:
                    last_seen_child_bytes.pop(k, None)
                    last_persisted_traffic.pop(k, None)
                stale_persisted = [k for k, (_, ts) in last_persisted_traffic.items() if ts < cutoff_ts]
                for k in stale_persisted:
                    last_persisted_traffic.pop(k, None)

            for username, data in online.items():
                client_ip = data.get("client_ip") or ""
                prev_on = last_persisted_online.get(username)
                if (
                    prev_on is None
                    or (client_ip and prev_on[0] != client_ip)
                    or (now_ts - prev_on[1]) >= ONLINE_REFRESH_INTERVAL
                ):
                    if client_ip:
                        cursor.execute("""
                            UPDATE users
                            SET last_online_at = ?, last_ip = ?
                            WHERE username = ?
                        """, (now_str, client_ip, username))
                    else:
                        cursor.execute("""
                            UPDATE users
                            SET last_online_at = ?
                            WHERE username = ?
                        """, (now_str, username))
                    last_persisted_online[username] = (client_ip or (prev_on[0] if prev_on else ""), now_ts)

            if len(last_persisted_online) > len(active_usernames):
                offline_persisted = [u for u in last_persisted_online if u not in active_usernames]
                for u in offline_persisted:
                    last_persisted_online.pop(u, None)

            for username, delta in user_deltas.items():
                cursor.execute("""
                    UPDATE users
                    SET used_traffic_bytes = COALESCE(used_traffic_bytes, 0) + ?
                    WHERE username = ?
                """, (delta, username))

            total_delta = sum(user_deltas.values())
            if total_delta > 0:
                cursor.execute("""
                    INSERT INTO system_config (key, value) VALUES ('all_time_traffic_bytes', ?)
                    ON CONFLICT(key) DO UPDATE SET value = CAST((CAST(COALESCE(system_config.value, '0') AS INTEGER) + excluded.value) AS TEXT)
                """, (total_delta,))

            conn.commit()

            if now_ts - last_api_daemon_prune_time > 300:
                last_api_daemon_prune_time = now_ts
                prune_api_request_logs()

            last_seen_child_bytes.update(current_state)
            accounting_startup_pending = False

            if user_deltas:
                cursor.execute("SELECT id, username, max_traffic_gb, used_traffic_bytes, expire_date, is_active, max_devices, proxy_id, inactive_since, dns_shield FROM users")
                users = cursor.fetchall()
            cursor.execute("SELECT id, name, protocol, host, port, username, password, is_active FROM proxies")
            proxies_by_id = {row["id"]: dict(row) for row in cursor.fetchall()}

            should_resync = False
            for u in users:
                is_active = u["is_active"] if u["is_active"] is not None else 1
                inactive_since_val = (u["inactive_since"] or "").strip() if "inactive_since" in u.keys() else ""
                needs_disable = False

                if u["expire_date"]:
                    try:
                        exp_dt = datetime.datetime.strptime(u["expire_date"], "%Y-%m-%d %H:%M:%S")
                        if now > exp_dt:
                            needs_disable = True
                    except Exception:
                        pass

                if u["max_traffic_gb"] and u["max_traffic_gb"] > 0:
                    max_bytes = u["max_traffic_gb"] * 1024 * 1024 * 1024
                    if (u["used_traffic_bytes"] or 0) >= max_bytes:
                        needs_disable = True

                if needs_disable and is_active == 1:
                    cursor.execute(
                        "UPDATE users SET is_active = 0, inactive_since = COALESCE(NULLIF(inactive_since, ''), ?) WHERE id = ?",
                        (now_str, u["id"])
                    )
                    should_resync = True
                    disconnect_user_sas(u["username"], online)
                elif is_active == 0 and not inactive_since_val:
                    cursor.execute("UPDATE users SET inactive_since = ? WHERE id = ?", (now_str, u["id"]))
                elif is_active == 1 and inactive_since_val:
                    cursor.execute("UPDATE users SET inactive_since = NULL WHERE id = ?", (u["id"],))
                elif is_active == 1 and u["username"] in online:

                    user_max_dev = u["max_devices"] if u["max_devices"] is not None and u["max_devices"] > 0 else 10
                    try:
                        user_max_dev = max(1, min(10, int(user_max_dev)))
                    except (ValueError, TypeError):
                        user_max_dev = 10
                    disconnect_excess_sas(u["username"], user_max_dev, online)

            auto_deleted_any = False
            if now_ts - last_auto_delete_check_time >= 60:
                last_auto_delete_check_time = now_ts
                if get_system_config("auto_delete_inactive_enabled", "0") == "1":
                    try:
                        auto_del_days = int(get_system_config("auto_delete_inactive_days", "0"))
                    except (ValueError, TypeError):
                        auto_del_days = 0
                    if 1 <= auto_del_days <= 90:
                        cursor.execute("""
                            SELECT id, username, inactive_since
                            FROM users
                            WHERE is_active = 0 AND inactive_since IS NOT NULL AND inactive_since != ''
                        """)
                        for candidate in cursor.fetchall():
                            try:
                                inact_dt = datetime.datetime.strptime(str(candidate["inactive_since"]).strip(), "%Y-%m-%d %H:%M:%S")
                            except Exception:
                                continue
                            if now >= inact_dt + datetime.timedelta(days=auto_del_days):
                                _clear_user_proxy(cursor, candidate["id"])
                                cursor.execute("DELETE FROM users WHERE id = ?", (candidate["id"],))
                                disconnect_user_sas(candidate["username"], online)
                                should_resync = True
                                auto_deleted_any = True
                                print(f"[Auto-Delete] Removed inactive user '{candidate['username']}' (inactive since {candidate['inactive_since']}, limit {auto_del_days}d)")

            conn.commit()

            if auto_deleted_any:
                invalidate_online_cache()

            if should_resync:
                sync_ipsec_secrets()

            try:
                reconcile_proxy_routing(online, users, proxies_by_id)
            except Exception as pe:
                print(f"[!] Proxy routing reconcile error: {pe}", file=sys.stderr)

            try:
                reconcile_dns_shield(online, users, proxies_by_id=proxies_by_id)
            except Exception as de:
                print(f"[!] DNS Shield reconcile error: {de}", file=sys.stderr)

        except Exception as e:
            print(f"[!] Daemon exception: {e}", file=sys.stderr)
            if daemon_conn is not None:
                try:
                    daemon_conn.close()
                except Exception:
                    pass
                daemon_conn = None
                daemon_conn_ino = None

        if shutdown_event.wait(2):
            break

    if daemon_conn is not None:
        try:
            daemon_conn.close()
        except Exception:
            pass
    cleanup_proxy_routing()
    cleanup_dns_shield()

daemon_lock_handle = None

def start_accounting_daemon():
    global daemon_lock_handle
    lock_dir = os.path.dirname(os.path.abspath(DB_PATH))
    os.makedirs(lock_dir, exist_ok=True)
    lock_file = os.path.join(lock_dir, "ike_accounting_daemon.lock")
    try:
        daemon_lock_handle = open(lock_file, "w")
        fcntl.flock(daemon_lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, BlockingIOError, PermissionError):

        return

    t = threading.Thread(target=accounting_daemon, daemon=True)
    t.start()

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
        admin_id = session.get("admin_id")
        admin_user = session.get("admin_user")
        auth_hash = session.get("auth_hash")
        logged_in = session.get("logged_in")

        if not logged_in or not admin_user or not auth_hash:
            session.clear()
            if is_ajax:
                return jsonify({"success": False, "error": "Unauthorized or session expired", "redirect": url_for("login")}), 401
            return redirect(url_for("login"))

        try:
            timeout_mins = int(get_system_config("admin_session_timeout", "4320"))
            timeout_mins = max(1, min(43200, timeout_mins))
        except (ValueError, TypeError):
            timeout_mins = 4320

        now = int(time.time())
        login_time = session.get("login_time")
        if not login_time or (now - int(login_time)) >= (timeout_mins * 60):
            session.clear()
            if is_ajax:
                return jsonify({"success": False, "error": "Session expired. Please sign in again.", "redirect": url_for("login")}), 401
            flash("Your session has expired. Please sign in again.", "warning")
            return redirect(url_for("login"))

        try:
            conn = get_db()
            cursor = conn.cursor()
            if admin_id:
                cursor.execute("SELECT id, username, password_hash FROM admin WHERE id = ?", (admin_id,))
            else:
                cursor.execute("SELECT id, username, password_hash FROM admin WHERE username = ?", (admin_user,))
            admin = cursor.fetchone()
            conn.close()

            if not admin or admin["username"] != admin_user or admin["password_hash"] != auth_hash:
                session.clear()
                if is_ajax:
                    return jsonify({"success": False, "error": "Admin credentials were changed. Please log in again.", "redirect": url_for("login")}), 401
                flash("Admin credentials were changed. Please log in again.", "warning")
                return redirect(url_for("login"))
        except Exception:
            session.clear()
            if is_ajax:
                return jsonify({"success": False, "error": "Session validation error", "redirect": url_for("login")}), 401
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and not verify_admin_csrf():
            if is_ajax:
                return jsonify({"success": False, "error": "Invalid or missing CSRF token"}), 403
            flash("Invalid or missing CSRF token.", "danger")
            return redirect(url_for("dashboard"))

        return f(*args, **kwargs)
    return decorated_function

def clear_sub_session():
    session.pop("sub_logged_in", None)
    session.pop("sub_user_id", None)
    session.pop("sub_username", None)
    session.pop("sub_password", None)
    session.pop("sub_auth_hash", None)
    session.pop("sub_login_time", None)

def sub_login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"
        sub_id = session.get("sub_user_id")
        sub_user = session.get("sub_username")
        sub_logged = session.get("sub_logged_in")
        sub_login_time = session.get("sub_login_time")
        sub_auth_hash = session.get("sub_auth_hash")

        # Migrate legacy session containing sub_password to sub_auth_hash seamlessly
        if not sub_auth_hash and session.get("sub_password"):
            sub_auth_hash = hashlib.sha256(str(session.get("sub_password")).encode("utf-8")).hexdigest()
            session["sub_auth_hash"] = sub_auth_hash
            session.pop("sub_password", None)

        if not sub_logged or not sub_id or not sub_user or not sub_auth_hash:
            clear_sub_session()
            sp = get_sub_path()
            if is_ajax:
                return jsonify({"success": False, "error": "Unauthorized or session expired", "redirect": url_for("sub_portal", portal_slug=sp)}), 401
            return redirect(url_for("sub_portal", portal_slug=sp))

        now = int(time.time())
        if sub_login_time and (now - int(sub_login_time)) > SUB_SESSION_LIFETIME:
            clear_sub_session()
            sp = get_sub_path()
            if is_ajax:
                return jsonify({"success": False, "error": "Your session has expired (3-day limit). Please sign in again.", "redirect": url_for("sub_portal", portal_slug=sp, u=sub_user)}), 401
            flash("Your session has expired (3-day limit). Please sign in again.", "warning")
            return redirect(url_for("sub_portal", portal_slug=sp, u=sub_user))

        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, password FROM users WHERE id = ?", (sub_id,))
            user_db = cursor.fetchone()
            conn.close()

            expected_hash = hashlib.sha256(str(user_db["password"]).encode("utf-8")).hexdigest() if user_db else ""
            if not user_db or user_db["username"] != sub_user or not hmac.compare_digest(expected_hash, sub_auth_hash):
                clear_sub_session()
                sp = get_sub_path()
                if is_ajax:
                    return jsonify({"success": False, "error": "Account credentials were changed. Please log in again.", "redirect": url_for("sub_portal", portal_slug=sp, u=sub_user)}), 401
                flash("Account credentials were changed. Please sign in again.", "warning")
                return redirect(url_for("sub_portal", portal_slug=sp, u=sub_user))
        except Exception:
            clear_sub_session()
            sp = get_sub_path()
            if is_ajax:
                return jsonify({"success": False, "error": "Session validation error", "redirect": url_for("sub_portal", portal_slug=sp)}), 401
            return redirect(url_for("sub_portal", portal_slug=sp))

        return f(*args, **kwargs)
    return decorated_function

def format_bytes_val(bytes_val):
    if bytes_val is None:
        return "0 B"
    try:
        b = float(bytes_val)
    except Exception:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if b < 1024.0 or unit == 'TB':
            return f"{b:.2f} {unit}"
        b /= 1024.0
    return f"{b:.2f} GB"

def format_last_online_str(last_seen_str):
    if not last_seen_str:
        return None
    try:
        dt = datetime.datetime.strptime(last_seen_str, "%Y-%m-%d %H:%M:%S")
        now = datetime.datetime.now()
        diff = (now - dt).total_seconds()
        if diff < 60:
            return "Just now"
        elif diff < 3600:
            mins = int(diff // 60)
            return f"{mins}m ago"
        elif diff < 86400:
            hours = int(diff // 3600)
            return f"{hours}h ago"
        else:
            days = int(diff // 86400)
            return f"{days}d ago"
    except Exception:
        return last_seen_str[:16]

def calc_remaining_days(expire_date_str):
    if not expire_date_str:
        return ""
    try:
        exp_dt = datetime.datetime.strptime(expire_date_str, "%Y-%m-%d %H:%M:%S")
        diff = exp_dt - datetime.datetime.now()
        if diff.total_seconds() <= 0:
            return 0
        return max(0, diff.days + (1 if diff.seconds > 0 else 0))
    except Exception:
        return ""

@app.template_filter('format_bytes')
def format_bytes(bytes_val):
    return format_bytes_val(bytes_val)

@app.template_filter('traffic_percent')
def traffic_percent(used_bytes, max_gb):
    try:
        if not max_gb or float(max_gb) <= 0:
            return 0
        if not used_bytes or float(used_bytes) <= 0:
            return 0
        max_bytes = float(max_gb) * 1024 * 1024 * 1024
        pct = (float(used_bytes) / max_bytes) * 100
        return min(round(pct, 1), 100)
    except Exception:
        return 0

@app.template_filter('time_remaining')
def time_remaining(expire_date_str):
    if not expire_date_str:
        return "Unlimited"
    try:
        exp_dt = datetime.datetime.strptime(expire_date_str, "%Y-%m-%d %H:%M:%S")
        now = datetime.datetime.now()
        if now >= exp_dt:
            return "Expired"
        diff = exp_dt - now
        days = diff.days
        hours = diff.seconds // 3600
        if days > 0:
            return f"{days}d {hours}h left"
        return f"{hours}h left"
    except Exception:
        return "Unlimited"

@app.template_filter('format_last_seen')
def format_last_seen(last_seen_str):
    return format_last_online_str(last_seen_str)

@app.template_filter('get_remaining_days')
def get_remaining_days_filter(expire_date_str):
    return calc_remaining_days(expire_date_str)

@app.route("/favicon.ico")
def favicon():
    return send_file(os.path.join(BASE_DIR, "static", "logo", "favicon.ico"), mimetype="image/vnd.microsoft.icon")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10/minute", key_func=get_admin_login_rate_limit_key, methods=["POST"])
@limiter.limit("60/minute", key_func=get_admin_login_ip_key)
def login():
    if session.get("logged_in") and session.get("admin_user"):
        admin_id = session.get("admin_id")
        admin_user = session.get("admin_user")
        auth_hash = session.get("auth_hash")

        valid = False
        if auth_hash:
            try:
                timeout_mins = int(get_system_config("admin_session_timeout", "4320"))
                timeout_mins = max(1, min(43200, timeout_mins))
            except (ValueError, TypeError):
                timeout_mins = 4320
            now = int(time.time())
            login_time = session.get("login_time")
            if login_time and (now - int(login_time)) < (timeout_mins * 60):
                try:
                    conn = get_db()
                    cursor = conn.cursor()
                    if admin_id:
                        cursor.execute("SELECT id, username, password_hash FROM admin WHERE id = ?", (admin_id,))
                    else:
                        cursor.execute("SELECT id, username, password_hash FROM admin WHERE username = ?", (admin_user,))
                    admin = cursor.fetchone()
                    conn.close()
                    if admin and admin["username"] == admin_user and admin["password_hash"] == auth_hash:
                        valid = True
                except Exception:
                    pass

        if valid:
            return redirect(url_for("dashboard"))
        else:
            session.clear()

    if request.method == "POST":
        is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM admin WHERE username = ?", (username,))
            admin = cursor.fetchone()
            conn.close()

            if admin and check_password_hash(admin["password_hash"], password):
                session.permanent = True
                session["logged_in"] = True
                session["admin_id"] = admin["id"]
                session["admin_user"] = admin["username"]
                session["auth_hash"] = admin["password_hash"]
                session["login_time"] = int(time.time())
                if is_ajax:
                    return jsonify({"success": True, "redirect": url_for("dashboard")})
                return redirect(url_for("dashboard"))
            else:
                if is_ajax:
                    return jsonify({"success": False, "error": "Invalid username or password!"}), 401
                flash("Invalid username or password!", "danger")
        except Exception as e:
            if is_ajax:
                return jsonify({"success": False, "error": f"Login error: {e}"}), 500
            flash(f"Login error: {e}", "danger")

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

def get_proxies_map(cursor=None):
    own_conn = None
    try:
        if cursor is None:
            own_conn = get_db()
            cursor = own_conn.cursor()
        cursor.execute("SELECT id, name, protocol, host, port, is_active, last_check_country FROM proxies ORDER BY id DESC")
        return {row["id"]: dict(row) for row in cursor.fetchall()}
    except Exception:
        return {}
    finally:
        if own_conn is not None:
            own_conn.close()

def format_user_payload(u, online, proxies_map=None):
    uname = u.get("username") if isinstance(u, dict) else u["username"]
    is_act = u.get("is_active") if isinstance(u, dict) else u["is_active"]
    is_act = 1 if is_act is None else int(is_act)

    raw_max_dev = u.get("max_devices") if isinstance(u, dict) else u["max_devices"]
    try:
        max_dev = int(raw_max_dev) if raw_max_dev is not None else 10
        max_dev = max(1, min(10, max_dev))
    except (ValueError, TypeError):
        max_dev = 10

    online_info = online.get(uname, {}) if is_act == 1 else {}
    is_on = (is_act == 1) and (uname in online)

    if is_on:
        raw_dev_cnt = online_info.get("device_count", 1)
        dev_cnt = max(1, min(raw_dev_cnt, max_dev))
    else:
        dev_cnt = 0

    last_seen_raw = u.get("last_online_at") if isinstance(u, dict) else u["last_online_at"]
    last_seen_formatted = format_last_online_str(last_seen_raw)
    created_at_raw = u.get("created_at") if isinstance(u, dict) else (u["created_at"] if "created_at" in u.keys() else "")
    used_bytes = (u.get("used_traffic_bytes") if isinstance(u, dict) else u["used_traffic_bytes"]) or 0
    max_gb = (u.get("max_traffic_gb") if isinstance(u, dict) else u["max_traffic_gb"]) or 0
    exp_date = (u.get("expire_date") if isinstance(u, dict) else u["expire_date"]) or ""
    note = (u.get("note") if isinstance(u, dict) else u["note"]) or ""
    u_id = u.get("id") if isinstance(u, dict) else u["id"]
    u_pwd = u.get("password") if isinstance(u, dict) else u["password"]

    saved_last_ip = u.get("last_ip") if isinstance(u, dict) else (u["last_ip"] if "last_ip" in u.keys() else "")
    last_ip_val = saved_last_ip or ""
    if is_on:
        live_client_ip = online_info.get("client_ip")
        if live_client_ip:
            last_ip_val = live_client_ip

    live_net = None
    if is_on:
        with user_speed_lock:
            spd = user_live_speeds.get(uname, {})
            down_spd = spd.get('speed_down', spd.get('net_rx', '0 B/s'))
            up_spd = spd.get('speed_up', spd.get('net_tx', '0 B/s'))

        bytes_in = online_info.get("bytes_in", 0)
        bytes_out = online_info.get("bytes_out", 0)

        devices = []
        sas_dict = online_info.get("sas", {})
        if sas_dict:
            for sa_id, sa_item in sas_dict.items():
                with sa_speed_lock:
                    s_spd = sa_live_speeds.get(sa_id, {})
                    d_down = s_spd.get('speed_down', '0 B/s')
                    d_up = s_spd.get('speed_up', '0 B/s')

                d_in = sa_item.get("bytes_in", 0)
                d_out = sa_item.get("bytes_out", 0)
                devices.append({
                    "sa_id": sa_id,
                    "client_ip": sa_item.get("client_ip", "") or online_info.get("client_ip", ""),
                    "vip": sa_item.get("vip", ""),
                    "established": sa_item.get("established", "") or "Active",
                    "speed_down": d_down,
                    "speed_up": d_up,
                    "bytes_down": format_bytes_val(d_out),
                    "bytes_up": format_bytes_val(d_in),
                    "bytes_total": format_bytes_val(d_in + d_out)
                })

        down_rate = spd.get('down_rate', 0)
        up_rate = spd.get('up_rate', 0)
        live_net = {
            "speed_down": down_spd,
            "speed_up": up_spd,
            "rate_down": down_rate,
            "rate_up": up_rate,
            "speed_bps": down_rate + up_rate,
            "net_rx": down_spd,
            "net_tx": up_spd,
            "bytes_down": format_bytes_val(bytes_out),
            "bytes_up": format_bytes_val(bytes_in),
            "bytes_in": format_bytes_val(bytes_in),
            "bytes_out": format_bytes_val(bytes_out),
            "bytes_total": format_bytes_val(bytes_in + bytes_out),
            "vip": (online_info.get("vips") or [""])[0],
            "client_ip": online_info.get("client_ip", ""),
            "established": online_info.get("established", ""),
            "devices": devices
        }

    proxy_id = u.get("proxy_id") if isinstance(u, dict) else (u["proxy_id"] if "proxy_id" in u.keys() else None)
    try:
        proxy_id = int(proxy_id) if proxy_id is not None and str(proxy_id).strip() != "" else None
    except (TypeError, ValueError):
        proxy_id = None
    proxy_info = (proxies_map or {}).get(proxy_id) if proxy_id else None
    has_proxy = bool(proxy_info is not None)
    proxy_enabled = bool(proxy_info and int(proxy_info.get("is_active", 0) or 0) == 1)
    proxy_country = str((proxy_info or {}).get("last_check_country") or "").strip().upper()

    return {
        "id": u_id,
        "username": uname,
        "password": u_pwd,
        "is_online": is_on,
        "device_count": dev_cnt,
        "last_online_at": last_seen_raw or "",
        "last_seen_formatted": last_seen_formatted or "",
        "last_ip": last_ip_val,
        "created_at": created_at_raw or "",
        "used_traffic_bytes": used_bytes,
        "used_traffic_formatted": format_bytes_val(used_bytes),
        "max_traffic_gb": max_gb,
        "traffic_percent": traffic_percent(used_bytes, max_gb),
        "expire_date": exp_date,
        "remaining_days": calc_remaining_days(exp_date),
        "time_remaining": time_remaining(exp_date),
        "is_active": is_act,
        "max_devices": max_dev,
        "note": note,
        "dns_shield": normalize_dns_shield(u.get("dns_shield") if isinstance(u, dict) else (u["dns_shield"] if "dns_shield" in u.keys() else "off")),
        "dns_shield_suspended": bool(has_proxy and proxy_enabled),
        "has_proxy": has_proxy,
        "proxy_enabled": proxy_enabled,
        "proxy_country": proxy_country,
        "portal_url": f"{get_public_base_url()}/{get_sub_path()}?u={quote(str(uname))}",
        "live_net": live_net
    }

@app.route("/api/user/info/<int:user_id>", methods=["GET"])
@login_required
def get_user_info_api(user_id):
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        proxies_map = get_proxies_map(cursor)
        conn.close()
        if not row:
            return jsonify({"success": False, "error": "User not found"}), 404

        online = get_online_users()
        user_data = format_user_payload(dict(row), online, proxies_map)
        return jsonify({"success": True, "user": user_data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/<portal_slug>", methods=["GET"])
@limiter.limit("60/minute", key_func=get_sub_session_rate_limit_key)
@limiter.limit("180/minute", key_func=get_sub_portal_ip_key)
def sub_portal(portal_slug):
    if portal_slug != get_sub_path():
        abort(404)
    if get_system_config("sub_portal_enabled", "1") != "1":
        abort(404)

    sub_id = session.get("sub_user_id")
    sub_user = session.get("sub_username")
    sub_logged = session.get("sub_logged_in")
    sub_login_time = session.get("sub_login_time")
    sub_auth_hash = session.get("sub_auth_hash")

    # Migrate legacy session containing sub_password to sub_auth_hash seamlessly
    if not sub_auth_hash and session.get("sub_password"):
        sub_auth_hash = hashlib.sha256(str(session.get("sub_password")).encode("utf-8")).hexdigest()
        session["sub_auth_hash"] = sub_auth_hash
        session.pop("sub_password", None)

    now = int(time.time())

    is_valid = False
    user_data = None

    if sub_logged and sub_id and sub_user and sub_auth_hash:
        if sub_login_time and (now - int(sub_login_time)) <= SUB_SESSION_LIFETIME:
            try:
                conn = get_db()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users WHERE id = ?", (sub_id,))
                row = cursor.fetchone()
                proxies_map = get_proxies_map(cursor) if row else {}
                conn.close()
                if row and row["username"] == sub_user:
                    expected_hash = hashlib.sha256(str(row["password"]).encode("utf-8")).hexdigest()
                    if hmac.compare_digest(expected_hash, sub_auth_hash):
                        is_valid = True
                        online = get_online_users()
                        user_data = format_user_payload(dict(row), online, proxies_map)
            except Exception:
                is_valid = False

    if not is_valid:
        clear_sub_session()
        username_arg = (request.args.get("u") or request.args.get("username") or request.args.get("user") or "").strip()
        return render_template(
            "sub.html",
            is_logged_in=False,
            prefilled_username=username_arg,
            server_domain=get_system_config("server_domain", SERVER_DOMAIN)
        )

    return render_template(
        "sub.html",
        is_logged_in=True,
        user=user_data,
        server_domain=get_system_config("server_domain", SERVER_DOMAIN)
    )

@app.route("/<portal_slug>/login", methods=["POST"])
@limiter.limit("10/minute", key_func=get_sub_login_rate_limit_key)
@limiter.limit("120/minute", key_func=get_sub_login_ip_key)
def sub_login(portal_slug):
    if portal_slug != get_sub_path():
        abort(404)
    if get_system_config("sub_portal_enabled", "1") != "1":
        abort(404)

    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    if not username or not password:
        msg = "Username and password are required!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug, u=username))

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username,))
        user = cursor.fetchone()
        conn.close()

        if user and user["password"] == password:
            session["sub_logged_in"] = True
            session["sub_user_id"] = user["id"]
            session["sub_username"] = user["username"]
            session["sub_auth_hash"] = hashlib.sha256(str(user["password"]).encode("utf-8")).hexdigest()
            session.pop("sub_password", None)
            session["sub_login_time"] = int(time.time())

            if is_ajax:
                return jsonify({"success": True, "redirect": url_for("sub_portal", portal_slug=portal_slug)})
            return redirect(url_for("sub_portal", portal_slug=portal_slug))
        else:
            msg = "Invalid username or password!"
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 401
            flash(msg, "danger")
            return redirect(url_for("sub_portal", portal_slug=portal_slug, u=username))
    except Exception as e:
        msg = f"Login error: {e}"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 500
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug, u=username))

@app.route("/<portal_slug>/logout", methods=["GET", "POST"])
@limiter.limit("30/minute", key_func=get_sub_session_rate_limit_key)
def sub_logout(portal_slug):
    if portal_slug != get_sub_path():
        abort(404)
    if get_system_config("sub_portal_enabled", "1") != "1":
        abort(404)

    username = session.get("sub_username", "")
    clear_sub_session()
    if username:
        return redirect(url_for("sub_portal", portal_slug=portal_slug, u=username))
    return redirect(url_for("sub_portal", portal_slug=portal_slug))

@app.route("/<portal_slug>/change-password", methods=["POST"])
@sub_login_required
@limiter.limit("10/minute", key_func=get_sub_session_rate_limit_key)
def sub_change_password(portal_slug):
    if portal_slug != get_sub_path():
        abort(404)
    if get_system_config("sub_portal_enabled", "1") != "1":
        abort(404)

    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"

    if not verify_admin_csrf():
        msg = "Invalid or missing CSRF token. Please refresh the page and try again."
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 403
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))
    sub_id = session.get("sub_user_id")
    sub_user = session.get("sub_username")

    new_pass = request.form.get("new_password", "").strip()
    confirm_pass = request.form.get("confirm_password", "").strip()

    if not new_pass or not confirm_pass:
        msg = "New password and confirmation are required!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))

    if new_pass != confirm_pass:
        msg = "New passwords do not match!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))

    if len(new_pass) < 6:
        msg = "Password must be at least 6 characters!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))

    if len(new_pass) > 24:
        msg = "Password length cannot exceed 24 characters!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))

    if any(c in new_pass for c in ('\r', '\n', '\0', '<', '>', '"', "'", '`', '$', '\\')):
        msg = "Password contains invalid characters!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET password = ? WHERE id = ?", (new_pass, sub_id))
        conn.commit()
        conn.close()

        sync_ipsec_secrets()
        disconnect_user_sas(sub_user)
        clear_sub_session()

        msg = "Password changed successfully! Please sign in with your new password."
        redirect_target = url_for("sub_portal", portal_slug=portal_slug, u=sub_user)

        if is_ajax:
            return jsonify({
                "success": True,
                "message": msg,
                "redirect": redirect_target
            })
        flash(msg, "success")
        return redirect(redirect_target)
    except Exception as e:
        msg = f"Error changing password: {e}"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 500
        flash(msg, "danger")
        return redirect(url_for("sub_portal", portal_slug=portal_slug))

@app.route("/<portal_slug>/dns-shield", methods=["POST"])
@sub_login_required
@limiter.limit("10/minute", key_func=get_sub_session_rate_limit_key)
@limiter.limit("60/minute", key_func=get_sub_portal_ip_key)
def sub_dns_shield(portal_slug):
    if portal_slug != get_sub_path():
        abort(404)
    if get_system_config("sub_portal_enabled", "1") != "1":
        abort(404)

    if not verify_admin_csrf():
        return jsonify({"success": False, "error": "Invalid or missing CSRF token. Please refresh the page and try again."}), 403

    data = request.get_json(silent=True) if request.is_json else None
    if isinstance(data, dict):
        raw_mode = data.get("mode", "")
    else:
        raw_mode = request.form.get("mode", "")

    mode = str(raw_mode or "").strip().lower()
    if mode not in DNS_SHIELD_MODES:
        return jsonify({"success": False, "error": "Invalid DNS protection mode."}), 400

    sub_id = session.get("sub_user_id")
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT p.is_active AS proxy_active
            FROM users u
            JOIN proxies p ON u.proxy_id = p.id
            WHERE u.id = ?
        """, (sub_id,))
        p_row = cursor.fetchone()
        if p_row and int(p_row["proxy_active"] or 0) == 1:
            conn.close()
            return jsonify({
                "success": False,
                "error": "DNS protection is paused while proxy is active. Switch to Direct to change it."
            }), 409
        cursor.execute("UPDATE users SET dns_shield = ? WHERE id = ?", (mode, sub_id))
        conn.commit()
        conn.close()

        sync_dns_shield_now()

        labels = {
            "off": "Standard DNS (Off)",
            "ads_scam": "Ads & Scam Protection",
            "family": "Family Protection",
        }
        return jsonify({
            "success": True,
            "dns_shield": mode,
            "message": f"DNS protection updated to {labels[mode]}."
        })
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to update DNS protection: {e}"}), 500

@app.route("/<portal_slug>/proxy/toggle", methods=["POST"])
@sub_login_required
@limiter.limit("15/minute", key_func=get_sub_session_rate_limit_key)
@limiter.limit("60/minute", key_func=get_sub_portal_ip_key)
def sub_toggle_proxy(portal_slug):
    if portal_slug != get_sub_path():
        abort(404)
    if get_system_config("sub_portal_enabled", "1") != "1":
        abort(404)

    if not verify_admin_csrf():
        return jsonify({"success": False, "error": "Invalid or missing CSRF token. Please refresh the page and try again."}), 403

    data = request.get_json(silent=True) if request.is_json else None
    sub_id = session.get("sub_user_id")
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT u.id, u.proxy_id, u.dns_shield, p.is_active AS proxy_active, p.last_check_country AS proxy_country
            FROM users u
            JOIN proxies p ON u.proxy_id = p.id
            WHERE u.id = ?
        """, (sub_id,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return jsonify({"success": False, "error": "No proxy assigned to this account."}), 404

        if isinstance(data, dict) and "enabled" in data:
            new_state = 1 if bool(data["enabled"]) else 0
        else:
            new_state = 0 if int(row["proxy_active"] or 0) == 1 else 1

        if new_state == 1 and not get_proxy_engine_status()["installed"]:
            conn.close()
            return jsonify({"success": False, "error": "Proxy engine is not installed on the server."}), 400

        target_pid = _ensure_exclusive_user_proxy(cursor, sub_id) or row["proxy_id"]
        cursor.execute("UPDATE proxies SET is_active = ? WHERE id = ?", (new_state, target_pid))
        conn.commit()
        conn.close()

        sync_network_policies_now()

        dns_mode = normalize_dns_shield(row["dns_shield"])
        proxy_enabled = bool(new_state == 1)
        proxy_country = str(row["proxy_country"] or "").strip().upper()
        return jsonify({
            "success": True,
            "has_proxy": True,
            "proxy_enabled": proxy_enabled,
            "proxy_country": proxy_country,
            "dns_shield": dns_mode,
            "dns_shield_suspended": proxy_enabled,
            "message": "Routing switched to Proxy." if proxy_enabled else "Routing switched to Direct."
        })
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to toggle proxy: {e}"}), 500

@app.route("/")
@login_required
def dashboard():
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) as total FROM users")
        total_row = cursor.fetchone()
        total_users = total_row["total"] if total_row else 0

        cursor.execute("SELECT COUNT(*) as active FROM users WHERE is_active = 1")
        active_row = cursor.fetchone()
        active_users = active_row["active"] if active_row else 0

        cursor.execute("SELECT COALESCE(SUM(used_traffic_bytes), 0) as total_traf FROM users")
        traf_row = cursor.fetchone()
        total_traffic_bytes = traf_row["total_traf"] if traf_row else 0
        all_time_traffic_bytes = get_all_time_traffic_bytes(cursor)

        cursor.execute("SELECT * FROM users ORDER BY id DESC LIMIT 10")
        initial_users = cursor.fetchall()
        proxies_map = get_proxies_map(cursor)
        conn.close()
    except Exception as e:
        total_users = 0
        active_users = 0
        total_traffic_bytes = 0
        all_time_traffic_bytes = 0
        initial_users = []
        proxies_map = {}
        print(f"[!] Error fetching dashboard data: {e}", file=sys.stderr)

    online = get_online_users()

    online_count = 0
    if online:
        try:
            conn2 = get_db()
            cur2 = conn2.cursor()
            placeholders = ",".join("?" for _ in online.keys())
            cur2.execute(f"SELECT COUNT(*) as cnt FROM users WHERE is_active = 1 AND username IN ({placeholders})", list(online.keys()))
            cnt_row = cur2.fetchone()
            online_count = cnt_row["cnt"] if cnt_row else 0
            conn2.close()
        except Exception:
            online_count = len(online)

    sys_metrics = get_system_metrics()
    users_formatted = [format_user_payload(dict(u), online, proxies_map) for u in initial_users]
    safe_users_json = json.dumps(users_formatted).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")

    return render_template("dashboard.html",
                           users=initial_users,
                           users_formatted=users_formatted,
                           users_json=safe_users_json,
                           online=online,
                           total_users=total_users,
                           active_users=active_users,
                           online_count=online_count,
                           total_traffic_bytes=total_traffic_bytes,
                           all_time_traffic_bytes=all_time_traffic_bytes,
                           sys=sys_metrics,
                           server_domain=get_server_domain(),
                           portal_base_url=get_public_base_url(),
                           proxy_engine_installed=get_proxy_engine_status()["installed"])

@app.route("/api/users", methods=["GET"])
@login_required
def get_users_api():
    try:
        try:
            page = int(request.args.get("page", 1))
            if page < 1:
                page = 1
        except (ValueError, TypeError):
            page = 1

        try:
            per_page = int(request.args.get("per_page", 10))
            if per_page not in [10, 30, 50, 100]:
                per_page = min(max(1, per_page), 100)
        except (ValueError, TypeError):
            per_page = 10

        sort_col = request.args.get("sort", "").strip().lower()
        sort_dir = request.args.get("dir", "").strip().lower()
        if sort_dir not in ["asc", "desc"]:
            sort_dir = "desc" if sort_col in ["traffic", "account_status", "live_status"] else "asc"

        q = request.args.get("q", "").strip()

        conn = get_db()
        cursor = conn.cursor()

        where_clauses = []
        where_params = []

        if q:
            where_clauses.append("(LOWER(username) LIKE ? OR LOWER(COALESCE(note, '')) LIKE ?)")
            where_params.extend([f"%{q.lower()}%", f"%{q.lower()}%"])

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        cursor.execute(f"SELECT COUNT(*) as total FROM users {where_sql}", where_params)
        count_row = cursor.fetchone()
        total_items = count_row["total"] if count_row else 0

        total_pages = max(1, math.ceil(total_items / per_page)) if total_items > 0 else 1
        if page > total_pages:
            page = total_pages

        online = get_online_users()

        order_sql = "id DESC"
        sort_params = []

        if sort_col == "username":
            order_sql = f"LOWER(username) {sort_dir.upper()}"
        elif sort_col == "traffic":
            order_sql = f"used_traffic_bytes {sort_dir.upper()}, id DESC"
        elif sort_col == "expiration":
            if sort_dir == "asc":
                order_sql = "CASE WHEN expire_date IS NULL OR expire_date = '' THEN 1 ELSE 0 END ASC, expire_date ASC, id DESC"
            else:
                order_sql = "CASE WHEN expire_date IS NULL OR expire_date = '' THEN 1 ELSE 0 END DESC, expire_date DESC, id DESC"
        elif sort_col == "account_status":
            order_sql = f"is_active {sort_dir.upper()}, id DESC"
        elif sort_col == "live_status":
            online_unames = list(online.keys())
            if online_unames:
                placeholders = ",".join("?" for _ in online_unames)
                if sort_dir == "asc":
                    order_sql = f"CASE WHEN is_active = 1 AND username IN ({placeholders}) THEN 1 ELSE 0 END ASC, CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at ASC, id DESC"
                else:
                    order_sql = f"CASE WHEN is_active = 1 AND username IN ({placeholders}) THEN 1 ELSE 0 END DESC, CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at DESC, id DESC"
                sort_params = list(online_unames)
            else:
                if sort_dir == "asc":
                    order_sql = "CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at ASC, id DESC"
                else:
                    order_sql = "CASE WHEN last_online_at IS NULL OR last_online_at = '' THEN 1 ELSE 0 END ASC, last_online_at DESC, id DESC"

        offset = (page - 1) * per_page
        query_sql = f"SELECT * FROM users {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
        full_params = where_params + sort_params + [per_page, offset]

        cursor.execute(query_sql, full_params)
        rows = cursor.fetchall()
        proxies_map = get_proxies_map(cursor)
        conn.close()

        users_formatted = [format_user_payload(dict(u), online, proxies_map) for u in rows]
        start_index = (page - 1) * per_page if total_items > 0 else 0
        end_index = min(start_index + per_page, total_items)

        return jsonify({
            "success": True,
            "users": users_formatted,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total_items,
                "total_pages": total_pages,
                "start_index": start_index,
                "end_index": end_index
            }
        })
    except Exception as e:
        print(f"[!] Error in get_users_api: {e}", file=sys.stderr)
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/network/top-users", methods=["GET"])
@login_required
def get_top_network_users():
    try:
        online = get_online_users()
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE is_active = 1")
        rows = cursor.fetchall()
        proxies_map = get_proxies_map(cursor)
        conn.close()
        users = [format_user_payload(dict(r), online, proxies_map) for r in rows if r["username"] in online]
        users.sort(key=lambda u: (u.get("live_net") or {}).get("speed_bps", 0), reverse=True)
        users = users[:10]
        return jsonify({"success": True, "users": users})
    except Exception as e:
        print(f"[!] Error in get_top_network_users: {e}", file=sys.stderr)
        return jsonify({"success": False, "error": str(e)}), 500

def get_dashboard_snapshot_json(ttl=1.5):
    global _sse_snapshot_json, _sse_snapshot_time
    now = time.time()
    with _sse_snapshot_lock:
        if _sse_snapshot_json is not None and (now - _sse_snapshot_time) < ttl:
            return _sse_snapshot_json

    online = get_online_users()

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users ORDER BY id DESC")
        all_users = cursor.fetchall()
        proxies_map = get_proxies_map(cursor)
        all_time_traffic_bytes = get_all_time_traffic_bytes(cursor)
    finally:
        conn.close()

    total_users = len(all_users)
    active_users = sum(1 for u in all_users if (u["is_active"] or 0) == 1)
    total_traffic_bytes = sum((u["used_traffic_bytes"] or 0) for u in all_users)
    online_count = sum(1 for u in all_users if (u["is_active"] or 0) == 1 and u["username"] in online) if online else 0

    users_live = {
        u["id"]: format_user_payload(dict(u), online, proxies_map)
        for u in all_users
    }

    sys_metrics = get_system_metrics()

    payload = {
        "stats": {
            "total_users": total_users,
            "active_users": active_users,
            "online_count": online_count,
            "total_traffic": format_bytes_val(total_traffic_bytes),
            "all_time_traffic": format_bytes_val(all_time_traffic_bytes)
        },
        "sys": sys_metrics,
        "vpn_enabled": (get_system_config("vpn_enabled", "1") == "1"),
        "update_available": (get_system_config("update_available", "0") == "1"),
        "latest_version": get_system_config("latest_available_version", APP_VERSION),
        "users_live": users_live
    }
    serialized = json.dumps(payload)
    with _sse_snapshot_lock:
        _sse_snapshot_json = serialized
        _sse_snapshot_time = time.time()
    return serialized

@app.route("/api/stream")
@login_required
def sse_stream():
    stream_admin_id = session.get("admin_id")
    stream_admin_user = session.get("admin_user")
    stream_auth_hash = session.get("auth_hash")
    stream_login_time = session.get("login_time")
    try:
        stream_timeout_mins = max(1, min(43200, int(get_system_config("admin_session_timeout", "4320"))))
    except (ValueError, TypeError):
        stream_timeout_mins = 4320

    def event_generator():
        ticks = 0
        while not shutdown_event.is_set() and ticks < 15:
            ticks += 1
            try:
                if not stream_login_time or (int(time.time()) - int(stream_login_time)) >= (stream_timeout_mins * 60):
                    break
                conn = get_db()
                try:
                    cursor = conn.cursor()
                    if stream_admin_id:
                        cursor.execute("SELECT id, username, password_hash FROM admin WHERE id = ?", (stream_admin_id,))
                    else:
                        cursor.execute("SELECT id, username, password_hash FROM admin WHERE username = ?", (stream_admin_user,))
                    admin = cursor.fetchone()
                finally:
                    conn.close()
                if not admin or admin["username"] != stream_admin_user or admin["password_hash"] != stream_auth_hash:
                    break

                yield f"data: {get_dashboard_snapshot_json()}\n\n"
            except GeneratorExit:
                break
            except Exception as e:
                print(f"[!] Error in SSE generator: {e}", file=sys.stderr)

            if shutdown_event.wait(2):
                break

    response = Response(stream_with_context(event_generator()), mimetype="text/event-stream")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    response.headers["Connection"] = "keep-alive"
    return response

def _ensure_exclusive_user_proxy(cursor, user_id):
    cursor.execute("SELECT proxy_id FROM users WHERE id = ?", (user_id,))
    u_row = cursor.fetchone()
    pid = u_row["proxy_id"] if u_row and "proxy_id" in u_row.keys() else None
    if not pid:
        return None
    cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE proxy_id = ?", (pid,))
    cnt_row = cursor.fetchone()
    if cnt_row and (cnt_row["cnt"] or 0) > 1:
        cursor.execute("""
            SELECT protocol, host, port, username, password, is_active,
                   last_check_status, last_check_ip, last_check_country,
                   last_check_latency_ms, last_check_at
            FROM proxies WHERE id = ?
        """, (pid,))
        p_row = cursor.fetchone()
        if not p_row:
            return None
        cursor.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        un_row = cursor.fetchone()
        uname = un_row["username"] if un_row else str(user_id)
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO proxies (
                name, protocol, host, port, username, password, is_active,
                last_check_status, last_check_ip, last_check_country,
                last_check_latency_ms, last_check_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            f"user:{uname}", p_row["protocol"], p_row["host"], p_row["port"],
            p_row["username"] or "", p_row["password"] or "", int(p_row["is_active"] or 0),
            p_row["last_check_status"] or "", p_row["last_check_ip"] or "", p_row["last_check_country"] or "",
            int(p_row["last_check_latency_ms"] or 0), p_row["last_check_at"], now_str
        ))
        new_pid = cursor.lastrowid
        cursor.execute("UPDATE users SET proxy_id = ? WHERE id = ?", (new_pid, user_id))
        return new_pid
    return pid

def _save_user_proxy(cursor, user_id, username, raw_proxy, proxy_country=""):
    parsed, err = parse_proxy_input(raw_proxy)
    if err:
        return False, err
    cc = str(proxy_country or "").strip().upper()[:2]
    existing_pid = _ensure_exclusive_user_proxy(cursor, user_id)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pname = f"user:{username}"
    if existing_pid:
        cursor.execute("SELECT id FROM proxies WHERE id = ?", (existing_pid,))
        if cursor.fetchone():
            cursor.execute("""
                UPDATE proxies
                SET name = ?, protocol = ?, host = ?, port = ?, username = ?, password = ?, is_active = 1,
                    last_check_status = '', last_check_ip = '', last_check_country = ?, last_check_latency_ms = 0, last_check_at = NULL
                WHERE id = ?
            """, (pname, parsed["protocol"], parsed["host"], parsed["port"], parsed["username"], parsed["password"], cc, existing_pid))
            return True, None
    cursor.execute("""
        INSERT INTO proxies (name, protocol, host, port, username, password, is_active, last_check_country, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
    """, (pname, parsed["protocol"], parsed["host"], parsed["port"], parsed["username"], parsed["password"], cc, now_str))
    new_pid = cursor.lastrowid
    cursor.execute("UPDATE users SET proxy_id = ? WHERE id = ?", (new_pid, user_id))
    return True, None

def _clear_user_proxy(cursor, user_id):
    cursor.execute("SELECT proxy_id FROM users WHERE id = ?", (user_id,))
    u_row = cursor.fetchone()
    old_pid = u_row["proxy_id"] if u_row and "proxy_id" in u_row.keys() else None
    cursor.execute("UPDATE users SET proxy_id = NULL WHERE id = ?", (user_id,))
    if old_pid:
        cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE proxy_id = ?", (old_pid,))
        cnt_row = cursor.fetchone()
        if not cnt_row or (cnt_row["cnt"] or 0) == 0:
            cursor.execute("DELETE FROM proxies WHERE id = ?", (old_pid,))

@app.route("/user/add", methods=["POST"])
@login_required
def add_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    raw_traffic = request.form.get("max_traffic_gb", "").strip()
    max_traffic_gb = float(raw_traffic) if raw_traffic else 0.0

    raw_days = request.form.get("duration_days", "").strip()
    duration_days = int(raw_days) if raw_days else 0

    raw_devices = request.form.get("max_devices", "10").strip()
    try:
        max_devices = int(raw_devices) if raw_devices else 10
        max_devices = max(1, min(10, max_devices))
    except ValueError:
        max_devices = 10

    note = request.form.get("note", "").strip()
    raw_proxy = request.form.get("raw_proxy", "").strip()

    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"

    if not username or not password:
        if is_ajax:
            return jsonify({"success": False, "error": "Username and password are required!"}), 400
        flash("Username and password are required!", "danger")
        return redirect(url_for("dashboard"))

    if any(c in username for c in ('\r', '\n', '\0')) or any(c in password for c in ('\r', '\n', '\0', '<', '>', '"', "'", '`', '$', '\\')):
        msg = "Username and password contain invalid characters!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("dashboard"))

    if not re.match(r'^[a-zA-Z0-9_@.-]+$', username):
        msg = "Username can only contain alphanumeric characters, _, -, ., and @."
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("dashboard"))

    if note:
        note = re.sub(r'[<>]', '', note)[:250].strip()

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username,))
        existing_user = cursor.fetchone()
        if existing_user:
            conn.close()
            if is_ajax:
                return jsonify({"success": False, "error": f"User '{username}' already exists!"}), 400
            flash(f"User '{username}' already exists!", "danger")
            return redirect(url_for("dashboard"))
    except Exception as e:
        pass

    expire_date = None
    if duration_days > 0:
        expire_date = (datetime.datetime.now() + datetime.timedelta(days=duration_days)).strftime("%Y-%m-%d %H:%M:%S")

    created_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        if raw_proxy:
            if not get_proxy_engine_status()["installed"]:
                msg = "Proxy engine is not installed. Please install it from Settings first."
                if is_ajax:
                    return jsonify({"success": False, "error": msg}), 400
                flash(msg, "danger")
                return redirect(url_for("dashboard"))
            _, proxy_err = parse_proxy_input(raw_proxy)
            if proxy_err:
                if is_ajax:
                    return jsonify({"success": False, "error": proxy_err}), 400
                flash(proxy_err, "danger")
                return redirect(url_for("dashboard"))

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, max_devices, proxy_id)
            VALUES (?, ?, ?, 0, ?, ?, 1, ?, NULL, ?, NULL)
        """, (username, password, max_traffic_gb, created_at, expire_date, note, max_devices))
        user_id = cursor.lastrowid
        has_proxy = False
        proxy_country = ""
        if raw_proxy:
            proxy_country = str(request.form.get("proxy_country") or "").strip().upper()[:2]
            ok_p, err_p = _save_user_proxy(cursor, user_id, username, raw_proxy, proxy_country)
            if not ok_p:
                conn.rollback()
                conn.close()
                if is_ajax:
                    return jsonify({"success": False, "error": err_p}), 400
                flash(err_p, "danger")
                return redirect(url_for("dashboard"))
            has_proxy = True
        conn.commit()
        conn.close()

        sync_ipsec_secrets()

        traffic_display = f"{max_traffic_gb} GB" if max_traffic_gb > 0 else "Unlimited"
        expire_display = f"{duration_days} Days" if duration_days > 0 else "∞ Lifetime"

        if is_ajax:
            return jsonify({
                "success": True,
                "user_id": user_id,
                "username": username,
                "password": password,
                "server": get_server_domain(),
                "portal_url": f"{get_public_base_url()}/{get_sub_path()}?u={quote(str(username))}",
                "max_traffic": traffic_display,
                "max_traffic_gb": max_traffic_gb,
                "expire": expire_display,
                "expire_date": expire_date or "",
                "remaining_days": duration_days if duration_days > 0 else "",
                "max_devices": max_devices,
                "note": note,
                "has_proxy": has_proxy,
                "proxy_enabled": has_proxy,
                "proxy_country": proxy_country
            })

        flash(f"User '{username}' added successfully!", "success")
    except sqlite3.IntegrityError:
        if is_ajax:
            return jsonify({"success": False, "error": f"User '{username}' already exists!"}), 400
        flash(f"User '{username}' already exists!", "danger")
    except Exception as e:
        if is_ajax:
            return jsonify({"success": False, "error": f"Error adding user: {e}"}), 500
        flash(f"Error adding user: {e}", "danger")

    return redirect(url_for("dashboard"))

@app.route("/user/edit/<int:user_id>", methods=["POST"])
@login_required
def edit_user(user_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()

    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"

    if not user:
        conn.close()
        if is_ajax:
            return jsonify({"success": False, "error": "User not found!"}), 404
        flash("User not found!", "danger")
        return redirect(url_for("dashboard"))

    change_pwd = request.form.get("change_password") == "yes"
    raw_pwd = request.form.get("password", "").strip()

    if change_pwd and raw_pwd:
        if any(c in raw_pwd for c in ('\r', '\n', '\0', '<', '>', '"', "'", '`', '$', '\\')):
            conn.close()
            msg = "Password contains invalid characters!"
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 400
            flash(msg, "danger")
            return redirect(url_for("dashboard"))
        new_password = raw_pwd
        pwd_was_changed = True
    else:
        new_password = user["password"]
        pwd_was_changed = False

    raw_traffic = request.form.get("max_traffic_gb", "").strip()
    if raw_traffic == "":
        max_traffic_gb = 0.0
        traffic_display = "Unlimited"
    else:
        try:
            val = float(raw_traffic)
            max_traffic_gb = 0.0001 if val == 0 else val
            traffic_display = f"{val} GB" if val > 0 else "0 GB (Disabled)"
        except ValueError:
            max_traffic_gb = user["max_traffic_gb"]
            traffic_display = f"{user['max_traffic_gb']} GB" if user['max_traffic_gb'] > 0 else "Unlimited"

    raw_days = request.form.get("duration_days", "").strip()
    if raw_days == "":
        new_expire = None
        expire_display = "∞ Lifetime"
        time_rem = "Unlimited"
        rem_days = ""
    else:
        try:
            days_val = int(raw_days)
            if days_val == 0:
                new_expire = (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
                expire_display = "Expired"
                time_rem = "Expired"
                rem_days = 0
            else:
                new_expire = (datetime.datetime.now() + datetime.timedelta(days=days_val)).strftime("%Y-%m-%d %H:%M:%S")
                expire_display = f"{days_val} Days"
                time_rem = f"{days_val}d left"
                rem_days = days_val
        except ValueError:
            new_expire = user["expire_date"]
            expire_display = calc_remaining_days(user["expire_date"])
            time_rem = time_remaining(user["expire_date"])
            rem_days = calc_remaining_days(user["expire_date"])

    raw_devices = request.form.get("max_devices", "").strip()
    if raw_devices == "":
        existing_dev = user["max_devices"] if ("max_devices" in user.keys() and user["max_devices"] is not None) else 10
        try:
            max_devices = max(1, min(10, int(existing_dev)))
        except (ValueError, TypeError):
            max_devices = 10
    else:
        try:
            val_dev = int(raw_devices)
            max_devices = max(1, min(10, val_dev))
        except ValueError:
            existing_dev = user["max_devices"] if ("max_devices" in user.keys() and user["max_devices"] is not None) else 10
            max_devices = max(1, min(10, int(existing_dev or 10)))

    raw_note = request.form.get("note", "").strip()
    note = re.sub(r'[<>]', '', raw_note)[:250].strip()

    proxy_action = request.form.get("proxy_action", "keep").strip().lower()
    raw_proxy = request.form.get("raw_proxy", "").strip()

    if proxy_action == "remove":
        _clear_user_proxy(cursor, user_id)
    elif proxy_action == "set" and raw_proxy:
        if not get_proxy_engine_status()["installed"]:
            conn.close()
            msg = "Proxy engine is not installed. Please install it from Settings first."
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 400
            flash(msg, "danger")
            return redirect(url_for("dashboard"))
        ok_p, proxy_err = _save_user_proxy(cursor, user_id, user["username"], raw_proxy, request.form.get("proxy_country") or "")
        if not ok_p:
            conn.close()
            if is_ajax:
                return jsonify({"success": False, "error": proxy_err}), 400
            flash(proxy_err, "danger")
            return redirect(url_for("dashboard"))

    query = """
        UPDATE users
        SET password = ?, max_traffic_gb = ?, expire_date = ?, note = ?, max_devices = ?
        WHERE id = ?
    """
    params = [new_password, max_traffic_gb, new_expire, note, max_devices, user_id]

    cursor.execute(query, params)
    cursor.execute("""
        SELECT u.proxy_id, p.is_active AS proxy_active, p.last_check_country AS proxy_country
        FROM users u
        LEFT JOIN proxies p ON u.proxy_id = p.id
        WHERE u.id = ?
    """, (user_id,))
    p_row = cursor.fetchone()
    has_proxy = bool(p_row and p_row["proxy_id"] and p_row["proxy_active"] is not None)
    proxy_enabled = bool(has_proxy and int(p_row["proxy_active"] or 0) == 1)
    proxy_country = str(p_row["proxy_country"] or "").strip().upper() if has_proxy and p_row["proxy_country"] else ""
    conn.commit()
    conn.close()

    sync_ipsec_secrets()
    if proxy_action in ("set", "remove"):
        sync_network_policies_now()
    if pwd_was_changed:
        disconnect_user_sas(user["username"])
    else:
        disconnect_excess_sas(user["username"], max_devices)

    if is_ajax:
        return jsonify({
            "success": True,
            "user_id": user_id,
            "password_changed": pwd_was_changed,
            "username": user["username"],
            "password": new_password,
            "server": get_server_domain(),
            "portal_url": f"{get_public_base_url()}/{get_sub_path()}?u={quote(str(user['username']))}",
            "max_traffic": traffic_display,
            "max_traffic_gb": max_traffic_gb,
            "expire": expire_display,
            "time_remaining": time_rem,
            "expire_date": new_expire or "",
            "remaining_days": rem_days,
            "max_devices": max_devices,
            "note": note,
            "has_proxy": has_proxy,
            "proxy_enabled": proxy_enabled,
            "proxy_country": proxy_country
        })

    flash(f"User '{user['username']}' updated successfully!", "success")
    return redirect(url_for("dashboard"))

@app.route("/user/<int:user_id>/proxy/test", methods=["POST"])
@login_required
def test_user_proxy(user_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT p.id, p.protocol, p.host, p.port, p.username, p.password
        FROM users u
        JOIN proxies p ON u.proxy_id = p.id
        WHERE u.id = ?
    """, (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "error": "No proxy assigned to this user."}), 404
    target_pid = _ensure_exclusive_user_proxy(cursor, user_id) or row["id"]
    conn.commit()
    conn.close()

    result = test_proxy_connection(
        row["protocol"], row["host"], row["port"],
        row["username"] or "", row["password"] or ""
    )
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    cursor = conn.cursor()
    if result.get("success"):
        cc = str(result.get("country") or "").strip().upper()[:2]
        cursor.execute("""
            UPDATE proxies
            SET last_check_status = 'ok', last_check_ip = ?, last_check_country = ?, last_check_latency_ms = ?, last_check_at = ?
            WHERE id = ?
        """, (result["ip"], cc, result["latency_ms"], now_str, target_pid))
    else:
        cursor.execute("""
            UPDATE proxies
            SET last_check_status = ?, last_check_ip = '', last_check_latency_ms = 0, last_check_at = ?
            WHERE id = ?
        """, (f"err: {result.get('error', 'Failed')}"[:180], now_str, target_pid))
    conn.commit()
    conn.close()
    return jsonify(result)

@app.route("/user/<int:user_id>/proxy/toggle", methods=["POST"])
@login_required
def toggle_user_proxy(user_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.id, u.proxy_id, p.is_active AS proxy_active
        FROM users u
        JOIN proxies p ON u.proxy_id = p.id
        WHERE u.id = ?
    """, (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "error": "No proxy assigned to this user."}), 404
    new_state = 0 if int(row["proxy_active"] or 0) == 1 else 1
    if new_state == 1 and not get_proxy_engine_status()["installed"]:
        conn.close()
        return jsonify({"success": False, "error": "Proxy engine is not installed. Please install it from Settings first."}), 400
    target_pid = _ensure_exclusive_user_proxy(cursor, user_id) or row["proxy_id"]
    cursor.execute("UPDATE proxies SET is_active = ? WHERE id = ?", (new_state, target_pid))
    conn.commit()
    conn.close()
    sync_network_policies_now()
    return jsonify({
        "success": True,
        "user_id": user_id,
        "has_proxy": True,
        "proxy_enabled": bool(new_state == 1)
    })

@app.route("/user/<int:user_id>/proxy/remove", methods=["POST"])
@login_required
def remove_user_proxy(user_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE id = ?", (user_id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"success": False, "error": "User not found."}), 404
    _clear_user_proxy(cursor, user_id)
    conn.commit()
    conn.close()
    sync_network_policies_now()
    return jsonify({"success": True, "user_id": user_id, "has_proxy": False, "proxy_enabled": False})

@app.route("/user/toggle/<int:user_id>", methods=["POST"])
@login_required
def toggle_user(user_id):
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username, is_active FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    if user:
        new_state = 0 if (user["is_active"] or 0) == 1 else 1
        inactive_since_val = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") if new_state == 0 else None
        cursor.execute("UPDATE users SET is_active = ?, inactive_since = ? WHERE id = ?", (new_state, inactive_since_val, user_id))
        conn.commit()
        conn.close()
        sync_ipsec_secrets()

        if new_state == 0:
            disconnect_user_sas(user["username"])
        invalidate_online_cache()

        status_str = "Enabled" if new_state == 1 else "Disabled"
        if is_ajax:
            return jsonify({
                "success": True,
                "user_id": user_id,
                "is_active": new_state,
                "username": user["username"],
                "message": f"User '{user['username']}' is now {status_str}."
            })
        flash(f"User '{user['username']}' is now {status_str}.", "info")
    else:
        conn.close()
        if is_ajax:
            return jsonify({"success": False, "error": "User not found!"}), 404
        flash("User not found!", "danger")
    return redirect(url_for("dashboard"))

@app.route("/user/delete/<int:user_id>", methods=["POST"])
@login_required
def delete_user(user_id):
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    if user:
        username = user["username"]
        _clear_user_proxy(cursor, user_id)
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        conn.close()
        sync_ipsec_secrets()
        disconnect_user_sas(username)

        if is_ajax:
            return jsonify({
                "success": True,
                "user_id": user_id,
                "username": username,
                "message": f"User '{username}' deleted successfully!"
            })
        flash(f"User '{username}' deleted successfully!", "warning")
    else:
        conn.close()
        if is_ajax:
            return jsonify({"success": False, "error": "User not found!"}), 404
        flash("User not found!", "danger")
    return redirect(url_for("dashboard"))

@app.route("/user/reset-traffic/<int:user_id>", methods=["POST"])
@login_required
def reset_user_traffic(user_id):
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    if user:
        cursor.execute("UPDATE users SET used_traffic_bytes = 0 WHERE id = ?", (user_id,))
        conn.commit()
        conn.close()
        invalidate_online_cache()

        if is_ajax:
            return jsonify({
                "success": True,
                "user_id": user_id,
                "username": user["username"],
                "message": f"Traffic usage for user '{user['username']}' has been reset to 0."
            })
        flash(f"Traffic usage for user '{user['username']}' has been reset to 0.", "success")
    else:
        conn.close()
        if is_ajax:
            return jsonify({"success": False, "error": "User not found!"}), 404
        flash("User not found!", "danger")
    return redirect(url_for("dashboard"))

_last_api_prune_time = 0

def prune_api_request_logs():
    """Delete API request logs that fall outside the active statistical observation windows
    (older than the current calendar month and older than 7 days) to prevent DB accumulation."""
    global _last_api_prune_time
    try:
        now_dt = datetime.datetime.now()
        month_start_ts = now_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()
        seven_days_ts = (now_dt - datetime.timedelta(days=7)).timestamp()
        cutoff_ts = min(month_start_ts, seven_days_ts)

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM api_request_logs WHERE timestamp < ?", (cutoff_ts,))
        conn.commit()
        conn.close()
        _last_api_prune_time = time.time()
    except Exception as e:
        print(f"[!] Error pruning API request logs: {e}", file=sys.stderr)

def record_api_request():
    """Record an incoming API request timestamp and periodically prune stale records."""
    global _last_api_prune_time
    try:
        now_ts = time.time()
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO api_request_logs (timestamp) VALUES (?)", (now_ts,))
        conn.commit()
        conn.close()

        if time.time() - _last_api_prune_time > 600:
            prune_api_request_logs()
    except Exception as e:
        print(f"[!] Error recording API request: {e}", file=sys.stderr)

def get_api_request_stats():
    """Calculate the 4 API request metrics across observation windows."""
    prune_api_request_logs()
    now_dt = datetime.datetime.now()
    one_hour_ts = (now_dt - datetime.timedelta(hours=1)).timestamp()
    today_start_ts = now_dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    seven_days_ts = (now_dt - datetime.timedelta(days=7)).timestamp()
    month_start_ts = now_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT
                COUNT(CASE WHEN timestamp >= ? THEN 1 END) AS past_1_hour,
                COUNT(CASE WHEN timestamp >= ? THEN 1 END) AS today,
                COUNT(CASE WHEN timestamp >= ? THEN 1 END) AS past_7_days,
                COUNT(CASE WHEN timestamp >= ? THEN 1 END) AS current_month
            FROM api_request_logs
        """, (one_hour_ts, today_start_ts, seven_days_ts, month_start_ts))
        row = cursor.fetchone()
        conn.close()

        if row:
            return {
                "past_1_hour": int(row["past_1_hour"] or 0),
                "today": int(row["today"] or 0),
                "past_7_days": int(row["past_7_days"] or 0),
                "current_month": int(row["current_month"] or 0),
            }
    except Exception as e:
        print(f"[!] Error retrieving API stats: {e}", file=sys.stderr)

    return {
        "past_1_hour": 0,
        "today": 0,
        "past_7_days": 0,
        "current_month": 0,
    }

def api_error(message, status=400):
    return jsonify({"success": False, "error": message}), status

def api_auth_required(f):
    @wraps(f)
    @limiter.limit("30/second; 600/minute")
    def decorated_function(*args, **kwargs):
        candidate = request.headers.get("X-API-Key", "").strip()
        if not candidate:
            auth = request.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                candidate = auth[7:].strip()
        if not api_key_is_valid(candidate):
            return api_error("A valid API key is required.", 401)
        if request.path.startswith("/api/v1") and not request.path.startswith("/api/v1/docs"):
            record_api_request()
        return f(*args, **kwargs)
    return decorated_function

def api_user_payload(user, include_password=False):
    online = get_online_users()
    proxies_map = get_proxies_map()
    payload = format_user_payload(dict(user), online, proxies_map)
    payload["portal_url"] = f"{get_public_base_url()}/{get_sub_path()}?u={quote(str(user['username']))}"
    if not include_password:
        payload.pop("password", None)
    else:
        payload["password"] = user["password"]
    return payload

def api_user_by_id(user_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()
    return user

def api_json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}

def api_parse_user_values(data, existing=None):
    username = str(data.get("username", existing["username"] if existing else "")).strip()
    password = str(data.get("password", existing["password"] if existing else "")).strip()
    note = str(data.get("note", existing["note"] if existing else "")).strip()

    try:
        traffic = float(data.get("max_traffic_gb", existing["max_traffic_gb"] if existing else 0) or 0)
        if traffic < 0:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("max_traffic_gb must be a non-negative number.")

    raw_devices = data.get("max_devices", existing["max_devices"] if existing else 10)
    try:
        max_devices = max(1, min(10, int(raw_devices)))
    except (TypeError, ValueError):
        raise ValueError("max_devices must be an integer between 1 and 10.")

    duration = data.get("duration_days", None)
    if duration is None and existing:
        expire_date = existing["expire_date"]
    else:
        try:
            duration = int(duration or 0)
            if duration < 0:
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError("duration_days must be a non-negative integer.")
        expire_date = None if duration == 0 else (datetime.datetime.now() + datetime.timedelta(days=duration)).strftime("%Y-%m-%d %H:%M:%S")

    if not username or (not existing and not password):
        raise ValueError("username and password are required.")
    if existing and "password" in data and not password:
        raise ValueError("password cannot be empty.")
    if any(c in username for c in ('\r', '\n', '\0')) or any(c in password for c in ('\r', '\n', '\0', '<', '>', '"', "'", '`', '$', '\\')):
        raise ValueError("username and password contain invalid characters.")
    if not re.match(r'^[a-zA-Z0-9_@.-]+$', username):
        raise ValueError("username can only contain alphanumeric characters, _, -, ., and @.")
    if len(username) > 128 or len(password) > 256:
        raise ValueError("username or password is too long.")
    note = re.sub(r'[<>]', '', note)[:250].strip()
    return username, password, traffic, expire_date, note, max_devices

@app.route("/api/v1/users", methods=["GET"])
@api_auth_required
def public_api_users():
    q = request.args.get("q", "").strip()
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 25))))
    except (TypeError, ValueError):
        return api_error("page and per_page must be integers.")

    conn = get_db()
    cursor = conn.cursor()
    where = "WHERE LOWER(username) LIKE ? OR LOWER(COALESCE(note, '')) LIKE ?" if q else ""
    params = [f"%{q.lower()}%", f"%{q.lower()}%"] if q else []
    cursor.execute(f"SELECT COUNT(*) AS total FROM users {where}", params)
    total = cursor.fetchone()["total"]
    cursor.execute(f"SELECT * FROM users {where} ORDER BY id DESC LIMIT ? OFFSET ?", params + [per_page, (page - 1) * per_page])
    users = cursor.fetchall()
    conn.close()
    return jsonify({"success": True, "users": [api_user_payload(u) for u in users], "pagination": {
        "page": page, "per_page": per_page, "total_items": total,
        "total_pages": max(1, math.ceil(total / per_page))
    }})

@app.route("/api/v1/stats", methods=["GET"])
@api_auth_required
def public_api_stats():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) AS total_accounts, SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) AS active_users, COALESCE(SUM(used_traffic_bytes), 0) AS total_consumption_bytes FROM users")
    row = cursor.fetchone()
    cursor.execute("SELECT username FROM users WHERE is_active = 1")
    active_usernames = {user["username"] for user in cursor.fetchall()}
    all_time_consumption_bytes = get_all_time_traffic_bytes(cursor)
    conn.close()

    online = get_online_users()
    online_users = sum(1 for username in online if username in active_usernames)
    total_consumption_bytes = int(row["total_consumption_bytes"] or 0) if row else 0

    return jsonify({
        "success": True,
        "version": APP_VERSION,
        "stats": {
            "total_accounts": int(row["total_accounts"] or 0) if row else 0,
            "active_users": int(row["active_users"] or 0) if row else 0,
            "online_users": online_users,
            "total_consumption_bytes": total_consumption_bytes,
            "total_consumption": format_bytes_val(total_consumption_bytes),
            "all_time_consumption_bytes": all_time_consumption_bytes,
            "all_time_consumption": format_bytes_val(all_time_consumption_bytes)
        },
        "system": get_system_metrics()
    })

@app.route("/api/v1/ping", methods=["GET"])
@api_auth_required
def public_api_ping():
    now = datetime.datetime.now()
    return jsonify({
        "success": True,
        "message": "pong",
        "timestamp": int(now.timestamp()),
        "server_time": now.strftime("%Y-%m-%d %H:%M:%S")
    })

@app.route("/api/v1/system/update/check", methods=["GET"])
@api_auth_required
def api_system_update_check():
    force = request.args.get("force", "").lower() in ["1", "true", "yes"]
    res = check_for_updates(force=force)
    return jsonify(res)

@app.route("/api/v1/system/update", methods=["POST"])
@api_auth_required
def api_system_update_trigger():
    check_info = check_for_updates(force=False)
    force = False
    if request.is_json:
        data = request.get_json(silent=True) or {}
        force = bool(data.get("force", False))

    if not check_info.get("update_available") and not force:
        return jsonify({
            "success": False,
            "error": f"You are already running the latest version (v{APP_VERSION})."
        }), 400

    ok, msg = run_panel_update()
    if not ok:
        return jsonify({"success": False, "error": msg}), 409

    return jsonify({
        "success": True,
        "message": "Stable update process initiated in background.",
        "current_version": APP_VERSION,
        "target_version": check_info.get("latest_version"),
        "target_commit": check_info.get("latest_commit")
    }), 202

@app.route("/api/v1/users/<int:user_id>", methods=["GET"])
@api_auth_required
def public_api_get_user(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    return jsonify({"success": True, "user": api_user_payload(user)})

@app.route("/api/v1/users", methods=["POST"])
@api_auth_required
def public_api_add_user():
    data = api_json_body()
    try:
        username, password, traffic, expire_date, note, max_devices = api_parse_user_values(data)
    except ValueError as exc:
        return api_error(str(exc))
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username,))
        if cursor.fetchone():
            return api_error(f"User '{username}' already exists.", 409)
        raw_proxy = str(data.get("raw_proxy") or "").strip()
        proxy_country = str(data.get("proxy_country") or "").strip().upper()[:2]
        if raw_proxy:
            if not get_proxy_engine_status()["installed"]:
                return api_error("Proxy engine is not installed. Install it first via Settings or POST /api/v1/proxy/engine/install.", 400)
            _, proxy_err = parse_proxy_input(raw_proxy)
            if proxy_err:
                return api_error(proxy_err, 400)
        created_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, max_devices, proxy_id)
                        VALUES (?, ?, ?, 0, ?, ?, 1, ?, NULL, ?, NULL)""", (username, password, traffic, created_at, expire_date, note, max_devices))
        user_id = cursor.lastrowid
        if raw_proxy:
            ok_p, err_p = _save_user_proxy(cursor, user_id, username, raw_proxy, proxy_country)
            if not ok_p:
                conn.rollback()
                return api_error(err_p, 400)
        conn.commit()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
    except sqlite3.IntegrityError:
        return api_error(f"User '{username}' already exists.", 409)
    finally:
        conn.close()
    sync_ipsec_secrets()
    return jsonify({"success": True, "user": api_user_payload(user, include_password=True)}), 201

@app.route("/api/v1/users/<int:user_id>", methods=["PATCH", "PUT"])
@api_auth_required
def public_api_edit_user(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    data = api_json_body()
    try:
        username, password, traffic, expire_date, note, max_devices = api_parse_user_values(data, user)
    except ValueError as exc:
        return api_error(str(exc))
    if username.lower() != user["username"].lower():
        return api_error("Username cannot be changed; create a new user instead.")
    is_active = user["is_active"]
    inactive_since_val = user["inactive_since"] if "inactive_since" in user.keys() else None
    if "is_active" in data:
        is_active = 1 if bool(data["is_active"]) else 0
        if is_active == 0:
            if not (inactive_since_val or "").strip():
                inactive_since_val = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        else:
            inactive_since_val = None
    conn = get_db()
    cursor = conn.cursor()
    proxy_changed = False
    if data.get("remove_proxy") is True:
        _clear_user_proxy(cursor, user_id)
        proxy_changed = True
    elif str(data.get("raw_proxy") or "").strip():
        if not get_proxy_engine_status()["installed"]:
            conn.close()
            return api_error("Proxy engine is not installed. Install it first via Settings or POST /api/v1/proxy/engine/install.", 400)
        proxy_country = str(data.get("proxy_country") or "").strip().upper()[:2]
        ok_p, proxy_err = _save_user_proxy(cursor, user_id, user["username"], str(data.get("raw_proxy")).strip(), proxy_country)
        if not ok_p:
            conn.close()
            return api_error(proxy_err, 400)
        proxy_changed = True
    if "proxy_enabled" in data and data.get("remove_proxy") is not True:
        want_enabled = bool(data["proxy_enabled"])
        cursor.execute("SELECT proxy_id FROM users WHERE id = ?", (user_id,))
        u_prow = cursor.fetchone()
        pid = u_prow["proxy_id"] if u_prow else None
        if not pid:
            conn.close()
            return api_error("No proxy assigned to this user.", 400)
        if want_enabled and not get_proxy_engine_status()["installed"]:
            conn.close()
            return api_error("Proxy engine is not installed. Install it first via Settings or POST /api/v1/proxy/engine/install.", 400)
        target_pid = _ensure_exclusive_user_proxy(cursor, user_id) or pid
        cursor.execute("UPDATE proxies SET is_active = ? WHERE id = ?", (1 if want_enabled else 0, target_pid))
        proxy_changed = True
    cursor.execute("UPDATE users SET password = ?, max_traffic_gb = ?, expire_date = ?, note = ?, max_devices = ?, is_active = ?, inactive_since = ? WHERE id = ?",
                 (password, traffic, expire_date, note, max_devices, is_active, inactive_since_val, user_id))
    conn.commit()
    conn.close()
    sync_ipsec_secrets()
    if proxy_changed:
        sync_network_policies_now()
    if password != user["password"] or not is_active:
        disconnect_user_sas(user["username"])
    else:
        disconnect_excess_sas(user["username"], max_devices)
    updated = api_user_by_id(user_id)
    return jsonify({"success": True, "user": api_user_payload(updated, include_password=password != user["password"])})

@app.route("/api/v1/users/<int:user_id>/password", methods=["POST"])
@api_auth_required
def public_api_change_password(user_id):
    user = api_user_by_id(user_id)
    password = str(api_json_body().get("password", "")).strip()
    if not user:
        return api_error("User not found.", 404)
    if not password:
        return api_error("password is required.")
    if len(password) > 256:
        return api_error("password is too long.")
    if any(c in password for c in ('\r', '\n', '\0', '<', '>', '"', "'", '`', '$', '\\')):
        return api_error("password contains invalid characters.")
    conn = get_db()
    conn.execute("UPDATE users SET password = ? WHERE id = ?", (password, user_id))
    conn.commit()
    conn.close()
    sync_ipsec_secrets()
    disconnect_user_sas(user["username"])
    updated = api_user_by_id(user_id)
    return jsonify({"success": True, "user": api_user_payload(updated, include_password=True)})

@app.route("/api/v1/users/<int:user_id>/status", methods=["POST"])
@api_auth_required
def public_api_change_status(user_id):
    user = api_user_by_id(user_id)
    data = api_json_body()
    if not user:
        return api_error("User not found.", 404)
    if "is_active" not in data:
        return api_error("is_active is required.")
    is_active = 1 if bool(data["is_active"]) else 0
    conn = get_db()
    if is_active == 0:
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE users SET is_active = 0, inactive_since = COALESCE(NULLIF(inactive_since, ''), ?) WHERE id = ?", (now_str, user_id))
    else:
        conn.execute("UPDATE users SET is_active = 1, inactive_since = NULL WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    sync_ipsec_secrets()
    if not is_active:
        disconnect_user_sas(user["username"])
    invalidate_online_cache()
    return jsonify({"success": True, "user": api_user_payload(api_user_by_id(user_id))})

@app.route("/api/v1/users/<int:user_id>", methods=["DELETE"])
@api_auth_required
def public_api_delete_user(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    conn = get_db()
    cursor = conn.cursor()
    _clear_user_proxy(cursor, user_id)
    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    sync_ipsec_secrets()
    disconnect_user_sas(user["username"])
    return jsonify({"success": True, "message": f"User '{user['username']}' deleted."})

@app.route("/api/v1/users/<int:user_id>/reset-traffic", methods=["POST"])
@api_auth_required
def public_api_reset_traffic(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    conn = get_db()
    conn.execute("UPDATE users SET used_traffic_bytes = 0 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    invalidate_online_cache()
    updated = api_user_by_id(user_id)
    return jsonify({
        "success": True,
        "message": f"Traffic usage for user '{user['username']}' has been reset to 0.",
        "user": api_user_payload(updated)
    })

@app.route("/api/v1/proxy/engine", methods=["GET"])
@api_auth_required
def public_api_proxy_engine():
    return jsonify({"success": True, "engine": get_proxy_engine_status()})

@app.route("/api/v1/proxy/engine/install", methods=["POST"])
@api_auth_required
def public_api_proxy_engine_install():
    ok, msg = install_sing_box_binary()
    status_code = 200 if ok else 500
    return jsonify({"success": ok, "message": msg, "engine": get_proxy_engine_status()}), status_code

@app.route("/api/v1/proxy/test", methods=["POST"])
@api_auth_required
def public_api_test_raw_proxy():
    data = api_json_body()
    raw_proxy = str(data.get("raw_proxy") or "").strip()
    parsed, err = parse_proxy_input(raw_proxy)
    if err:
        return api_error(err, 400)
    result = test_proxy_connection(
        parsed["protocol"], parsed["host"], parsed["port"],
        parsed["username"], parsed["password"]
    )
    return jsonify(result), (200 if result.get("success") else 400)

@app.route("/api/v1/users/<int:user_id>/proxy", methods=["POST"])
@api_auth_required
def public_api_set_user_proxy(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    if not get_proxy_engine_status()["installed"]:
        return api_error("Proxy engine is not installed. Install it first via POST /api/v1/proxy/engine/install.", 400)
    data = api_json_body()
    raw_proxy = str(data.get("raw_proxy") or "").strip()
    if not raw_proxy:
        return api_error("raw_proxy is required.", 400)
    proxy_country = str(data.get("proxy_country") or "").strip().upper()[:2]
    conn = get_db()
    cursor = conn.cursor()
    ok_p, err_p = _save_user_proxy(cursor, user_id, user["username"], raw_proxy, proxy_country)
    if not ok_p:
        conn.close()
        return api_error(err_p, 400)
    conn.commit()
    conn.close()
    sync_network_policies_now()
    return jsonify({"success": True, "user": api_user_payload(api_user_by_id(user_id))})

@app.route("/api/v1/users/<int:user_id>/proxy/test", methods=["POST"])
@api_auth_required
def public_api_test_user_proxy(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT p.id, p.protocol, p.host, p.port, p.username, p.password
        FROM users u
        JOIN proxies p ON u.proxy_id = p.id
        WHERE u.id = ?
    """, (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return api_error("No proxy assigned to this user.", 404)
    target_pid = _ensure_exclusive_user_proxy(cursor, user_id) or row["id"]
    conn.commit()
    conn.close()
    result = test_proxy_connection(
        row["protocol"], row["host"], row["port"],
        row["username"] or "", row["password"] or ""
    )
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    cursor = conn.cursor()
    if result.get("success"):
        cc = str(result.get("country") or "").strip().upper()[:2]
        cursor.execute("""
            UPDATE proxies
            SET last_check_status = 'ok', last_check_ip = ?, last_check_country = ?, last_check_latency_ms = ?, last_check_at = ?
            WHERE id = ?
        """, (result["ip"], cc, result["latency_ms"], now_str, target_pid))
    else:
        cursor.execute("""
            UPDATE proxies
            SET last_check_status = ?, last_check_ip = '', last_check_latency_ms = 0, last_check_at = ?
            WHERE id = ?
        """, (f"err: {result.get('error', 'Failed')}"[:180], now_str, target_pid))
    conn.commit()
    conn.close()
    return jsonify(result), (200 if result.get("success") else 400)

@app.route("/api/v1/users/<int:user_id>/proxy/toggle", methods=["POST"])
@api_auth_required
def public_api_toggle_user_proxy(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    data = api_json_body()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.id, u.proxy_id, p.is_active AS proxy_active
        FROM users u
        JOIN proxies p ON u.proxy_id = p.id
        WHERE u.id = ?
    """, (user_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return api_error("No proxy assigned to this user.", 404)
    if "enabled" in data:
        new_state = 1 if bool(data["enabled"]) else 0
    else:
        new_state = 0 if int(row["proxy_active"] or 0) == 1 else 1
    if new_state == 1 and not get_proxy_engine_status()["installed"]:
        conn.close()
        return api_error("Proxy engine is not installed. Install it first via POST /api/v1/proxy/engine/install.", 400)
    target_pid = _ensure_exclusive_user_proxy(cursor, user_id) or row["proxy_id"]
    cursor.execute("UPDATE proxies SET is_active = ? WHERE id = ?", (new_state, target_pid))
    conn.commit()
    conn.close()
    sync_network_policies_now()
    return jsonify({
        "success": True,
        "user_id": user_id,
        "has_proxy": True,
        "proxy_enabled": bool(new_state == 1),
        "user": api_user_payload(api_user_by_id(user_id))
    })

@app.route("/api/v1/users/<int:user_id>/proxy", methods=["DELETE"])
@api_auth_required
def public_api_remove_user_proxy(user_id):
    user = api_user_by_id(user_id)
    if not user:
        return api_error("User not found.", 404)
    conn = get_db()
    cursor = conn.cursor()
    _clear_user_proxy(cursor, user_id)
    conn.commit()
    conn.close()
    sync_network_policies_now()
    return jsonify({
        "success": True,
        "user_id": user_id,
        "has_proxy": False,
        "proxy_enabled": False,
        "user": api_user_payload(api_user_by_id(user_id))
    })

@app.route("/api/v1/docs")
@login_required
def api_docs():
    return render_template(
        "api_docs.html",
        api_base_url=get_api_base_url(),
        portal_base_url=get_public_base_url(),
    )

@app.route("/api/v1/docs.md")
@login_required
def api_docs_markdown():
    path = os.path.join(BASE_DIR, "api_documentation.md")
    return send_file(path, mimetype="text/markdown", as_attachment=True, download_name="ike-ui-api.md")

RESERVED_SYSTEM_PATHS = {
    "login", "logout", "settings", "user", "users", "admin",
    "api", "api-docs", "proxies", "proxy", "backup", "restore",
    "static", "subscription", "health"
}
RESERVED_PANEL_PATHS = RESERVED_SYSTEM_PATHS | {"sub"}

def _nginx_supports_http2_directive():
    try:
        res = subprocess.run(["nginx", "-v"], capture_output=True, text=True, check=False)
        ver_text = (res.stderr or "") + (res.stdout or "")
        m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", ver_text)
        if m:
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            return ver >= (1, 25, 1)
    except Exception:
        pass
    return False

def _write_nginx_config(clean_panel_path, clean_sub_path):
    conf_path = "/etc/nginx/sites-available/ike-ui"
    if not os.path.exists(os.path.dirname(conf_path)) and os.path.exists("/etc/nginx/sites-enabled"):
        conf_path = "/etc/nginx/sites-enabled/ike-ui"

    domain = get_server_domain()
    port = get_panel_port()
    clean_sub_path = clean_sub_path or "sub"

    redirect_port = f":{port}" if str(port) != "443" else ""
    if _nginx_supports_http2_directive():
        listen_ssl_block = f"    listen {port} ssl;\n    http2 on;"
    else:
        listen_ssl_block = f"    listen {port} ssl http2;"

    nginx_conf = f"""server {{
    listen 80;
    server_name {domain};
    return 301 https://$host{redirect_port}$request_uri;
}}

server {{
{listen_ssl_block}
    server_name {domain};

    client_max_body_size 50M;

    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
"""
    if clean_panel_path:
        nginx_conf += f"""
    location = /{clean_panel_path} {{
        return 301 /{clean_panel_path}/;
    }}

    location ^~ /{clean_panel_path}/{clean_sub_path} {{
        return 404;
    }}

    location /{clean_panel_path}/ {{
        proxy_pass http://127.0.0.1:8000/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix /{clean_panel_path};
        proxy_set_header CF-Connecting-IP "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }}

    location /{clean_sub_path} {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix "";
        proxy_set_header CF-Connecting-IP "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }}

    location /static {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix "";
        proxy_set_header CF-Connecting-IP "";
    }}

    location / {{
        return 404;
    }}
}}
"""
    else:
        nginx_conf += f"""
    location / {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_set_header X-Forwarded-Prefix "";
        proxy_set_header CF-Connecting-IP "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
    }}
}}
"""
    if os.path.exists(os.path.dirname(conf_path)):
        backup_path = f"{conf_path}.bak"
        try:
            if os.path.exists(conf_path):
                shutil.copy2(conf_path, backup_path)
            with open(conf_path, "w") as f:
                f.write(nginx_conf)
            res = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
            if res.returncode != 0:
                if os.path.exists(backup_path):
                    shutil.copy2(backup_path, conf_path)
                return False, f"Nginx test failed: {res.stderr}"
            subprocess.run(["systemctl", "reload", "nginx"], check=False)
        except Exception as ex:
            if os.path.exists(backup_path):
                shutil.copy2(backup_path, conf_path)
            return False, str(ex)
    return True, None

def update_nginx_panel_path(new_path):
    try:
        clean_path = re.sub(r'^/+|/+$', '', str(new_path or "").strip())
        if clean_path.lower() in ("/", "root"):
            clean_path = ""
        else:
            clean_path = re.sub(r'[^a-zA-Z0-9_-]', '', clean_path)

        cur_sub = get_sub_path()
        if clean_path and clean_path.lower() in RESERVED_PANEL_PATHS:
            return False, f"Path '/{clean_path}' is a reserved system path and cannot be used."
        if clean_path and clean_path.lower() == cur_sub.lower():
            return False, f"Path '/{clean_path}' is currently used by the User Account Portal."

        ok, err = _write_nginx_config(clean_path, cur_sub)
        if not ok:
            return False, err

        set_system_config("panel_path", clean_path)
        return True, clean_path
    except Exception as e:
        return False, str(e)

def update_nginx_sub_path(new_sub_path):
    try:
        raw = str(new_sub_path or "").strip()
        raw = re.sub(r'^/+|/+$', '', raw)
        clean_sub = re.sub(r'[^a-zA-Z0-9_-]', '', raw)
        if not clean_sub or clean_sub != raw or len(clean_sub) > 64:
            return False, "Portal path cannot be empty and must be 1-64 alphanumeric, '-' or '_' characters."

        if clean_sub.lower() in RESERVED_SYSTEM_PATHS:
            return False, f"Path '/{clean_sub}' is a reserved system path and cannot be used."

        cur_panel_path = get_system_config("panel_path", "")
        if cur_panel_path and clean_sub.lower() == cur_panel_path.lower():
            return False, "Portal path cannot be the same as the Panel Secret Path."

        ok, err = _write_nginx_config(cur_panel_path, clean_sub)
        if not ok:
            return False, err

        set_system_config("sub_path", clean_sub)
        return True, clean_sub
    except Exception as e:
        return False, str(e)

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        return update_credentials()

    vpn_status = (get_system_config("vpn_enabled", "1") == "1")
    sub_portal_status = (get_system_config("sub_portal_enabled", "1") == "1")
    cur_path = get_system_config("panel_path", "")
    cur_sub_path = get_sub_path()
    server_domain = get_server_domain()
    sub_portal_url = f"{get_public_base_url()}/{cur_sub_path}"
    try:
        session_timeout = int(get_system_config("admin_session_timeout", "4320"))
        session_timeout = max(1, min(43200, session_timeout))
    except (ValueError, TypeError):
        session_timeout = 4320
    session_timeout_formatted = format_duration_minutes(session_timeout)
    api_key_hash = get_system_config("api_key_hash", "")
    auto_delete_inactive_enabled = (get_system_config("auto_delete_inactive_enabled", "0") == "1")
    abuse_protection_enabled = (get_system_config("abuse_protection_enabled", "1") == "1")
    try:
        auto_delete_inactive_days = int(get_system_config("auto_delete_inactive_days", "7"))
        if not (1 <= auto_delete_inactive_days <= 90):
            auto_delete_inactive_days = 7
    except (ValueError, TypeError):
        auto_delete_inactive_days = 7

    return render_template(
        "settings.html",
        vpn_enabled=vpn_status,
        abuse_protection_enabled=abuse_protection_enabled,
        sub_portal_enabled=sub_portal_status,
        sub_portal_url=sub_portal_url,
        sub_path=cur_sub_path,
        server_domain=server_domain,
        panel_path=cur_path,
        api_key_created=bool(api_key_hash),
        api_key_mask=get_system_config("api_key_display", "") if api_key_hash else "",
        api_base_url=get_api_base_url(),
        api_stats=get_api_request_stats(),
        session_timeout=session_timeout,
        session_timeout_formatted=session_timeout_formatted,
        auto_delete_inactive_enabled=auto_delete_inactive_enabled,
        auto_delete_inactive_days=auto_delete_inactive_days,
        update_available=(get_system_config("update_available", "0") == "1"),
        latest_version=get_system_config("latest_available_version", APP_VERSION),
        is_newer_commit=(get_system_config("is_newer_commit", "0") == "1"),
        latest_commit=get_system_config("latest_available_commit", "")[:7],
        current_commit=get_local_commit()[:7],
        last_update_check=int(get_system_config("last_update_check", "0") or "0"),
        update_release_notes=get_system_config("update_release_notes", ""),
        update_release_name=get_system_config("update_release_name", ""),
        update_release_url=get_system_config("update_release_url", ""),
        proxy_engine=get_proxy_engine_status()
    )

@app.route("/settings/auto-delete-inactive", methods=["POST"])
@login_required
def settings_auto_delete_inactive():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form.to_dict()

    raw_enabled = data.get("enabled")
    if isinstance(raw_enabled, bool):
        enabled = raw_enabled
    else:
        enabled = str(raw_enabled or "").strip().lower() in ("1", "true", "yes", "on")

    raw_days = data.get("days", get_system_config("auto_delete_inactive_days", "7"))
    try:
        days = int(str(raw_days).strip())
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Days must be a whole number between 1 and 90."}), 400

    if days < 1 or days > 90:
        return jsonify({"success": False, "error": "Days must be between 1 and 90."}), 400

    was_enabled = (get_system_config("auto_delete_inactive_enabled", "0") == "1")
    if enabled and not was_enabled:
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = get_db()
        conn.execute("""
            UPDATE users
            SET inactive_since = ?
            WHERE is_active = 0 AND (inactive_since IS NULL OR inactive_since = '')
        """, (now_str,))
        conn.commit()
        conn.close()

    set_system_config("auto_delete_inactive_enabled", "1" if enabled else "0")
    set_system_config("auto_delete_inactive_days", str(days))

    msg = f"Auto-delete enabled: inactive users will be removed after {days} day{'s' if days != 1 else ''}." if enabled else "Auto-delete inactive users disabled."
    return jsonify({
        "success": True,
        "enabled": enabled,
        "days": days,
        "message": msg
    })

@app.route("/settings/proxy-engine/install", methods=["POST"])
@login_required
def settings_install_proxy_engine():
    ok, msg = install_sing_box_binary()
    status_code = 200 if ok else 500
    return jsonify({"success": ok, "message": msg, "engine": get_proxy_engine_status()}), status_code

@app.route("/settings/update/check", methods=["GET"])
@login_required
def settings_update_check():
    force = request.args.get("force", "").lower() in ["1", "true", "yes"]
    res = check_for_updates(force=force)
    return jsonify(res)

@app.route("/settings/update/start", methods=["POST"])
@login_required
def settings_update_start():
    check_info = check_for_updates(force=False)
    force = False
    if request.is_json:
        data = request.get_json(silent=True) or {}
        force = bool(data.get("force", False))

    if not check_info.get("update_available") and not force:
        return jsonify({
            "success": False,
            "error": f"You are already running the latest version (v{APP_VERSION})."
        }), 400

    ok, msg = run_panel_update()
    if not ok:
        return jsonify({"success": False, "error": msg}), 409

    return jsonify({
        "success": True,
        "message": "Update process initiated.",
        "current_version": APP_VERSION,
        "target_version": check_info.get("latest_version"),
        "target_commit": check_info.get("latest_commit")
    })

@app.route("/settings/update/status", methods=["GET"])
@login_required
def settings_update_status():
    status = get_update_status()
    return jsonify({"success": True, **status})

@app.route("/settings/api-stats", methods=["GET"])
@login_required
def settings_api_stats():
    return jsonify({"success": True, "stats": get_api_request_stats()})

@app.route("/settings/create-api-key", methods=["POST"])
@login_required
def create_api_key():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    api_key = generate_api_key()
    set_system_config("api_key_hash", hashlib.sha256(api_key.encode("utf-8")).hexdigest())
    set_system_config("api_key_display", f"{api_key[:7]}{'•' * 16}{api_key[-4:]}")
    set_system_config("api_key_created_at", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    if is_ajax:
        return jsonify({"success": True, "api_key": api_key, "message": "API key created. Copy it now; it will not be shown again."})
    flash("API key created. Copy it now; it will not be shown again.", "success")
    return redirect(url_for("settings"))

@app.route("/settings/update-session-timeout", methods=["POST"])
@login_required
def update_session_timeout():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    raw_timeout = request.form.get("session_timeout", "").strip()

    try:
        timeout_mins = int(raw_timeout)
        if timeout_mins < 1 or timeout_mins > 43200:
            raise ValueError("Timeout out of range (1 to 43200 minutes)")
    except (ValueError, TypeError):
        msg = "Session expiration duration must be an integer between 1 minute and 43200 minutes (1 month)."
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("settings"))

    set_system_config("admin_session_timeout", str(timeout_mins))
    formatted_duration = format_duration_minutes(timeout_mins)
    msg = f"Admin session expiration duration updated to {timeout_mins} minutes ({formatted_duration})."

    if is_ajax:
        return jsonify({
            "success": True,
            "message": msg,
            "session_timeout": timeout_mins,
            "session_timeout_formatted": formatted_duration
        })
    flash(msg, "success")
    return redirect(url_for("settings"))

@app.route("/settings/update-credentials", methods=["POST"])
@login_required
def update_credentials():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    curr_user = session.get("admin_user", "")
    new_user = request.form.get("new_username", "").strip()
    curr_pass = request.form.get("current_password", "").strip()
    new_pass = request.form.get("new_password", "").strip()
    confirm_pass = request.form.get("confirm_password", "").strip()

    if not curr_pass:
        msg = "Current password is required to update credentials!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("settings"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE username = ?", (curr_user,))
    admin = cursor.fetchone()

    if not admin or not check_password_hash(admin["password_hash"], curr_pass):
        conn.close()
        msg = "Current password is incorrect!"
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "danger")
        return redirect(url_for("settings"))

    updates = []
    params = []

    if new_user and new_user != curr_user:
        new_user = re.sub(r'[^a-zA-Z0-9_@.-]', '', new_user)
        if len(new_user) < 3:
            conn.close()
            msg = "Username must be at least 3 characters long!"
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 400
            flash(msg, "danger")
            return redirect(url_for("settings"))

        cursor.execute("SELECT id FROM admin WHERE username = ? AND id != ?", (new_user, admin["id"]))
        if cursor.fetchone():
            conn.close()
            msg = f"Username '{new_user}' is already taken!"
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 400
            flash(msg, "danger")
            return redirect(url_for("settings"))

        updates.append("username = ?")
        params.append(new_user)

    if new_pass:
        if new_pass != confirm_pass:
            conn.close()
            msg = "New passwords do not match!"
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 400
            flash(msg, "danger")
            return redirect(url_for("settings"))

        if len(new_pass) < 4:
            conn.close()
            msg = "New password must be at least 4 characters long!"
            if is_ajax:
                return jsonify({"success": False, "error": msg}), 400
            flash(msg, "danger")
            return redirect(url_for("settings"))

        updates.append("password_hash = ?")
        params.append(generate_password_hash(new_pass))

    if not updates:
        conn.close()
        msg = "No changes were submitted."
        if is_ajax:
            return jsonify({"success": False, "error": msg}), 400
        flash(msg, "info")
        return redirect(url_for("settings"))

    params.append(admin["id"])
    cursor.execute(f"UPDATE admin SET {', '.join(updates)} WHERE id = ?", tuple(params))
    conn.commit()
    conn.close()

    session.clear()

    msg = "Credentials updated successfully. Please log in with your new credentials."
    if is_ajax:
        return jsonify({
            "success": True,
            "message": msg,
            "require_login": True,
            "redirect_url": url_for("login")
        })
    flash(msg, "success")
    return redirect(url_for("login"))

@app.route("/settings/update-path", methods=["POST"])
@login_required
def update_path():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    new_path = request.form.get("new_path", "").strip()

    ok, result = update_nginx_panel_path(new_path)
    if not ok:
        if is_ajax:
            return jsonify({"success": False, "error": f"Failed to update panel path: {result}"}), 500
        flash(f"Failed to update panel path: {result}", "danger")
        return redirect(url_for("settings"))

    clean_path = result
    domain = get_server_domain()
    port = get_panel_port()

    port_str = f":{port}" if str(port) != "443" else ""
    path_str = f"/{clean_path}" if clean_path else ""
    new_full_url = f"https://{domain}{port_str}{path_str}/"

    msg = "Panel secret path updated successfully! Redirecting to new path..."
    if is_ajax:
        return jsonify({
            "success": True,
            "message": msg,
            "new_path": clean_path,
            "redirect_url": new_full_url
        })
    flash(msg, "success")
    return redirect(new_full_url)

@app.route("/settings/update-sub-path", methods=["POST"])
@login_required
def update_sub_path():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"
    if request.is_json:
        data = request.get_json(silent=True) or {}
        new_sub_path = str(data.get("new_sub_path", "")).strip()
    else:
        new_sub_path = request.form.get("new_sub_path", "").strip()

    ok, result = update_nginx_sub_path(new_sub_path)
    if not ok:
        if is_ajax:
            return jsonify({"success": False, "error": result}), 400
        flash(result, "danger")
        return redirect(url_for("settings"))

    clean_sub = result
    new_portal_url = f"{get_public_base_url()}/{clean_sub}"
    msg = f"Portal path updated to /{clean_sub}."
    if is_ajax:
        return jsonify({
            "success": True,
            "message": msg,
            "sub_path": clean_sub,
            "sub_portal_url": new_portal_url
        })
    flash(msg, "success")
    return redirect(url_for("settings"))

@app.route("/settings/toggle-vpn", methods=["POST"])
@login_required
def toggle_vpn_service():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    data = request.get_json(silent=True) or {}
    if "state" in data:
        new_status = bool(data["state"])
    else:
        current_status = (get_system_config("vpn_enabled", "1") == "1")
        new_status = not current_status

    set_system_config("vpn_enabled", "1" if new_status else "0")
    sync_ipsec_secrets()
    if not new_status:
        disconnect_all_sas()

    status_text = "enabled" if new_status else "disabled (Maintenance Mode)"
    msg = f"VPN Service is now {status_text}."
    if is_ajax:
        return jsonify({
            "success": True,
            "vpn_enabled": new_status,
            "message": msg
        })
    flash(msg, "success" if new_status else "warning")
    return redirect(url_for("settings"))

ABUSE_CHAIN = "IKE_ABUSE_GUARD"
abuse_lock = threading.Lock()

def sync_abuse_protection(enabled=None):
    with abuse_lock:
        try:
            if enabled is None:
                enabled = (get_system_config("abuse_protection_enabled", "1") == "1")
            if not shutil.which("iptables"):
                return False, "iptables not available"

            # Always remove existing jump rules first to prevent duplicates
            for _ in range(10):
                rm = subprocess.run(
                    ["iptables", "-D", "FORWARD", "-s", "10.10.10.0/24", "-j", ABUSE_CHAIN],
                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                if rm.returncode != 0:
                    break

            if not enabled:
                subprocess.run(["iptables", "-F", ABUSE_CHAIN], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["iptables", "-X", ABUSE_CHAIN], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True, "disabled"

            subprocess.run(["iptables", "-N", ABUSE_CHAIN], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["iptables", "-F", ABUSE_CHAIN], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 1. Always allow established/related traffic so active connections are never interrupted
            res = subprocess.run(
                ["iptables", "-A", ABUSE_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            if res.returncode != 0:
                subprocess.run(
                    ["iptables", "-A", ABUSE_CHAIN, "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "RETURN"],
                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )

            # 2. Block internal/private datacenter network probing (no public port blocked)
            for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"):
                subprocess.run(
                    ["iptables", "-A", ABUSE_CHAIN, "-d", cidr, "-j", "DROP"],
                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )

            # 3. Anti brute-force rate limit on sensitive TCP ports (NEW SYN only; normal work allowed)
            subprocess.run(
                [
                    "iptables", "-A", ABUSE_CHAIN, "-p", "tcp", "--syn",
                    "-m", "multiport", "--dports", "22,23,25,445,3389,3306,5432,6379,27017",
                    "-m", "hashlimit", "--hashlimit-name", "ike_sens_ports",
                    "--hashlimit-mode", "srcip", "--hashlimit-above", "6/min",
                    "--hashlimit-burst", "10", "-j", "DROP"
                ],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

            # 4. Anti port-scan global TCP SYN rate limit
            subprocess.run(
                [
                    "iptables", "-A", ABUSE_CHAIN, "-p", "tcp", "--syn",
                    "-m", "hashlimit", "--hashlimit-name", "ike_syn_scan",
                    "--hashlimit-mode", "srcip", "--hashlimit-above", "50/sec",
                    "--hashlimit-burst", "100", "-j", "DROP"
                ],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

            # 5. Anti connection-flood concurrent TCP connection limit per client IP
            subprocess.run(
                [
                    "iptables", "-A", ABUSE_CHAIN, "-p", "tcp", "--syn",
                    "-m", "connlimit", "--connlimit-above", "250", "--connlimit-mask", "32",
                    "-j", "DROP"
                ],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

            # 6. Anti UDP-flood on non-DNS/non-QUIC flows
            subprocess.run(
                [
                    "iptables", "-A", ABUSE_CHAIN, "-p", "udp",
                    "-m", "multiport", "!", "--dports", "53,443",
                    "-m", "hashlimit", "--hashlimit-name", "ike_udp_flood",
                    "--hashlimit-mode", "srcip", "--hashlimit-above", "150/sec",
                    "--hashlimit-burst", "300", "-j", "DROP"
                ],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

            # 7. Default return to normal forwarding rules
            subprocess.run(["iptables", "-A", ABUSE_CHAIN, "-j", "RETURN"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Attach chain at top of FORWARD for VPN subnet
            subprocess.run(
                ["iptables", "-I", "FORWARD", "1", "-s", "10.10.10.0/24", "-j", ABUSE_CHAIN],
                check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            return True, "enabled"
        except Exception as e:
            print(f"[!] Error syncing abuse protection: {e}", file=sys.stderr)
            return False, str(e)

@app.route("/settings/toggle-abuse-protection", methods=["POST"])
@login_required
def toggle_abuse_protection():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json or request.accept_mimetypes.best == "application/json"
    data = request.get_json(silent=True) or {}
    if "state" in data:
        new_status = bool(data["state"])
    else:
        current_status = (get_system_config("abuse_protection_enabled", "1") == "1")
        new_status = not current_status

    set_system_config("abuse_protection_enabled", "1" if new_status else "0")
    ok, detail = sync_abuse_protection(new_status)

    status_text = "enabled" if new_status else "disabled"
    msg = f"Smart Abuse Protection is now {status_text}."
    if new_status and not ok:
        msg = f"Smart Abuse Protection saved as enabled ({detail})."

    if is_ajax:
        return jsonify({
            "success": True,
            "abuse_protection_enabled": new_status,
            "applied": ok,
            "message": msg
        })
    flash(msg, "success" if new_status else "warning")
    return redirect(url_for("settings"))

@app.route("/settings/toggle-sub-portal", methods=["POST"])
@login_required
def toggle_sub_portal():
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.accept_mimetypes.best == "application/json"
    current_status = (get_system_config("sub_portal_enabled", "1") == "1")
    new_status = not current_status
    set_system_config("sub_portal_enabled", "1" if new_status else "0")

    status_text = "enabled" if new_status else "disabled"
    msg = f"User Account Portal (/{get_sub_path()}) is now {status_text}."
    if is_ajax:
        return jsonify({
            "success": True,
            "sub_portal_enabled": new_status,
            "message": msg
        })
    flash(msg, "success" if new_status else "warning")
    return redirect(url_for("settings"))

@app.route("/admin/add", methods=["POST"])
@login_required
def add_admin():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()
    confirm = request.form.get("confirm_password", "").strip()

    if not username or not password:
        flash("Username and password are required!", "danger")
        return redirect(url_for("settings"))

    username = re.sub(r'[^a-zA-Z0-9_@.-]', '', username)
    if len(username) < 3 or len(username) > 64:
        flash("Username must be between 3 and 64 characters!", "danger")
        return redirect(url_for("settings"))

    if len(password) < 4:
        flash("Password must be at least 4 characters long!", "danger")
        return redirect(url_for("settings"))

    if password != confirm:
        flash("Passwords do not match!", "danger")
        return redirect(url_for("settings"))

    try:
        conn = get_db()
        cursor = conn.cursor()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("INSERT INTO admin (username, password_hash, created_at) VALUES (?, ?, ?)",
                       (username, generate_password_hash(password), now))
        conn.commit()
        conn.close()
        flash(f"Administrator '{username}' created successfully!", "success")
    except sqlite3.IntegrityError:
        flash(f"Administrator with username '{username}' already exists!", "danger")
    except Exception:
        flash("Error creating administrator.", "danger")

    return redirect(url_for("settings"))

@app.route("/admin/edit-password/<int:admin_id>", methods=["POST"])
@login_required
def edit_admin_password(admin_id):
    new_password = request.form.get("new_password", "").strip()
    confirm = request.form.get("confirm_password", "").strip()

    if not new_password or new_password != confirm:
        flash("Passwords are empty or do not match!", "danger")
        return redirect(url_for("settings"))

    if len(new_password) < 4:
        flash("Password must be at least 4 characters long!", "danger")
        return redirect(url_for("settings"))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admin WHERE id = ?", (admin_id,))
    target_admin = cursor.fetchone()

    if not target_admin:
        conn.close()
        flash("Administrator not found!", "danger")
        return redirect(url_for("settings"))

    cursor.execute("UPDATE admin SET password_hash = ? WHERE id = ?", (generate_password_hash(new_password), admin_id))
    conn.commit()
    conn.close()

    flash(f"Password updated for administrator '{target_admin['username']}'!", "success")
    return redirect(url_for("settings"))

@app.route("/admin/delete/<int:admin_id>", methods=["POST"])
@login_required
def delete_admin(admin_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as cnt FROM admin")
    total_admins = cursor.fetchone()["cnt"]

    if total_admins <= 1:
        conn.close()
        flash("Cannot delete the only remaining administrator!", "danger")
        return redirect(url_for("settings"))

    cursor.execute("SELECT * FROM admin WHERE id = ?", (admin_id,))
    target_admin = cursor.fetchone()

    if not target_admin:
        conn.close()
        flash("Administrator not found!", "danger")
        return redirect(url_for("settings"))

    is_self = (target_admin["username"] == session.get("admin_user"))

    cursor.execute("DELETE FROM admin WHERE id = ?", (admin_id,))
    conn.commit()
    conn.close()

    if is_self:
        session.clear()
        flash("Your administrator account has been deleted.", "info")
        return redirect(url_for("login"))

    flash(f"Administrator '{target_admin['username']}' deleted successfully.", "warning")
    return redirect(url_for("settings"))

def validate_uploaded_sqlite_db(file_bytes, filename=None):
    if filename:
        ext = os.path.splitext(filename)[1].lower()
        if ext not in [".db", ".sqlite", ".sqlite3"]:
            return False, "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed.", []

    if not file_bytes:
        return False, "No file content received.", []

    if len(file_bytes) < 16 or not file_bytes.startswith(b"SQLite format 3\x00"):
        return False, "Invalid file signature. The uploaded file is not a valid SQLite 3 database.", []

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_file:
            tmp_file.write(file_bytes)
            tmp_path = tmp_file.name

        test_conn = sqlite3.connect(tmp_path, timeout=5.0)
        test_conn.row_factory = sqlite3.Row
        test_cur = test_conn.cursor()
        test_cur.execute("PRAGMA trusted_schema = OFF;")

        test_cur.execute("PRAGMA integrity_check;")
        check_row = test_cur.fetchone()
        if not check_row or str(check_row[0]).lower() != "ok":
            test_conn.close()
            return False, "The database file appears corrupted (integrity check failed).", []

        test_cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users';")
        if not test_cur.fetchone():
            test_conn.close()
            return False, "Incompatible database: Table 'users' was not found in the uploaded file.", []

        test_cur.execute("PRAGMA table_info(users);")
        col_rows = test_cur.fetchall()
        cols = {row["name"].lower() for row in col_rows}

        if "username" not in cols or "password" not in cols:
            test_conn.close()
            return False, "Incompatible table schema: Missing required 'username' or 'password' columns.", []

        test_cur.execute("SELECT * FROM users;")
        rows = test_cur.fetchall()
        test_conn.close()

        if not rows:
            return False, "The uploaded database contains 0 user records.", []

        parsed_users = []
        seen_usernames = set()
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for r in rows:
            r_dict = dict(r)
            uname = str(r_dict.get("username", "")).strip()
            if not uname:
                continue

            uname_lower = uname.lower()
            if uname_lower in seen_usernames:
                continue
            seen_usernames.add(uname_lower)

            pwd = str(r_dict.get("password", "")).strip()
            if not pwd:
                pwd = generate_random_pwd(8)

            try:
                max_traffic = float(r_dict.get("max_traffic_gb") or 0.0)
            except (ValueError, TypeError):
                max_traffic = 0.0

            try:
                used_traffic = int(r_dict.get("used_traffic_bytes") or 0)
            except (ValueError, TypeError):
                used_traffic = 0

            created = str(r_dict.get("created_at") or now_str).strip()
            expire = r_dict.get("expire_date")
            expire = str(expire).strip() if expire else None

            try:
                is_active = int(r_dict.get("is_active") if r_dict.get("is_active") is not None else 1)
                is_active = 1 if is_active == 1 else 0
            except (ValueError, TypeError):
                is_active = 1

            note = str(r_dict.get("note") or "").strip()
            last_online = r_dict.get("last_online_at")
            last_online = str(last_online).strip() if last_online else None
            last_ip = r_dict.get("last_ip")
            last_ip = str(last_ip).strip() if last_ip else None

            try:
                max_dev = int(r_dict.get("max_devices") or 10)
                max_dev = max(1, min(10, max_dev))
            except (ValueError, TypeError):
                max_dev = 10

            inactive_since = r_dict.get("inactive_since")
            inactive_since = str(inactive_since).strip() if inactive_since else None

            parsed_users.append({
                "username": uname,
                "password": pwd,
                "max_traffic_gb": max_traffic,
                "used_traffic_bytes": used_traffic,
                "created_at": created,
                "expire_date": expire,
                "is_active": is_active,
                "note": note,
                "last_online_at": last_online,
                "last_ip": last_ip,
                "max_devices": max_dev,
                "inactive_since": inactive_since
            })

        if not parsed_users:
            return False, "No valid user accounts found in the database.", []

        return True, None, parsed_users

    except Exception as e:
        print(f"[!] Error validating uploaded database: {e}", file=sys.stderr)
        return False, "Failed to parse database file. The uploaded file may be corrupted or invalid.", []
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

def build_users_backup():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users ORDER BY id ASC")
    users = [dict(u) for u in cursor.fetchall()]
    conn.close()

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_file:
        tmp_path = tmp_file.name

    try:
        export_conn = sqlite3.connect(tmp_path)
        export_cur = export_conn.cursor()

        export_cur.execute("""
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
        )
        """)

        export_cur.execute("""
        CREATE TABLE _ike_backup_meta (
            backup_type TEXT,
            created_at TEXT,
            app_version TEXT,
            user_count INTEGER
        )
        """)

        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        export_cur.execute(
            "INSERT INTO _ike_backup_meta (backup_type, created_at, app_version, user_count) VALUES ('users_backup', ?, ?, ?)",
            (now_str, APP_VERSION, len(users))
        )

        for u in users:
            export_cur.execute("""
                INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, inactive_since)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                u.get("username"),
                u.get("password"),
                u.get("max_traffic_gb", 0),
                u.get("used_traffic_bytes", 0),
                u.get("created_at", now_str),
                u.get("expire_date"),
                u.get("is_active", 1),
                u.get("note", ""),
                u.get("last_online_at"),
                u.get("last_ip"),
                u.get("max_devices", 10),
                u.get("inactive_since")
            ))

        export_conn.commit()
        export_conn.close()

        with open(tmp_path, "rb") as f:
            data = f.read()

        filename = f"ike_users_backup_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        return data, filename
    finally:
        try:
            os.remove(tmp_path)
        except Exception:
            pass

@app.route("/backup/users", methods=["GET"])
@login_required
def backup_users():
    try:
        data, filename = build_users_backup()
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name=filename,
            mimetype="application/x-sqlite3"
        )
    except Exception as e:
        print(f"[!] Error creating users backup: {e}", file=sys.stderr)
        flash(f"Error creating users backup: {e}", "danger")
        return redirect(url_for("settings"))

@app.route("/api/v1/backup/users", methods=["GET"])
@api_auth_required
def public_api_backup_users():
    try:
        data, filename = build_users_backup()
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name=filename,
            mimetype="application/x-sqlite3"
        )
    except Exception as e:
        print(f"[!] Error creating API users backup: {e}", file=sys.stderr)
        return api_error("Could not create users backup.", 500)

@app.route("/backup/full", methods=["GET"])
@login_required
def backup_full():
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_file:
            tmp_path = tmp_file.name

        src_conn = get_db()
        dest_conn = sqlite3.connect(tmp_path)
        with dest_conn:
            src_conn.backup(dest_conn)
        dest_conn.close()
        src_conn.close()

        with open(tmp_path, "rb") as f:
            data = f.read()

        try:
            os.remove(tmp_path)
        except Exception:
            pass

        filename = f"ike_panel_full_backup_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name=filename,
            mimetype="application/x-sqlite3"
        )
    except Exception as e:
        print(f"[!] Error creating full database backup: {e}", file=sys.stderr)
        flash(f"Error creating full backup: {e}", "danger")
        return redirect(url_for("settings"))

def execute_users_restore(users):
    conn = get_db()
    cursor = conn.cursor()
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("DELETE FROM users;")
    for u in users:
        inact_since = (u.get("inactive_since") or now_str) if int(u.get("is_active") or 0) == 0 else None
        cursor.execute("""
            INSERT INTO users (username, password, max_traffic_gb, used_traffic_bytes, created_at, expire_date, is_active, note, last_online_at, last_ip, max_devices, inactive_since)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            u["username"],
            u["password"],
            u["max_traffic_gb"],
            u["used_traffic_bytes"],
            u["created_at"],
            u["expire_date"],
            u["is_active"],
            u["note"],
            u.get("last_online_at"),
            u.get("last_ip"),
            u["max_devices"],
            inact_since
        ))

    conn.commit()
    conn.close()

    sync_ipsec_secrets()
    disconnect_all_sas()

@app.route("/restore/users/validate", methods=["POST"])
@login_required
def restore_users_validate():
    if "backup_file" not in request.files:
        return jsonify({"success": False, "error": "No backup file uploaded."}), 400

    file = request.files["backup_file"]
    if not file or not file.filename:
        return jsonify({"success": False, "error": "Please select a valid database file."}), 400

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in [".db", ".sqlite", ".sqlite3"]:
        return jsonify({"success": False, "error": "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed."}), 400

    sig = file.read(16)
    if len(sig) < 16 or sig != b"SQLite format 3\x00":
        return jsonify({"success": False, "error": "Invalid file signature. The uploaded file is not a valid SQLite database."}), 400
    file.seek(0)

    file_bytes = file.read()
    if len(file_bytes) > 50 * 1024 * 1024:
        return jsonify({"success": False, "error": "Database file is too large (maximum allowed is 50MB)."}), 400

    is_valid, error_msg, users = validate_uploaded_sqlite_db(file_bytes, filename=file.filename)
    if not is_valid:
        return jsonify({"success": False, "error": error_msg}), 400

    return jsonify({
        "success": True,
        "user_count": len(users)
    })

@app.route("/restore/users/execute", methods=["POST"])
@login_required
def restore_users_execute():
    confirm_text = request.form.get("confirmation", "").strip()
    if confirm_text.upper() != "RESTORE":
        return jsonify({
            "success": False,
            "error": "Confirmation keyword mismatch. Please type RESTORE to confirm."
        }), 400

    if "backup_file" not in request.files:
        return jsonify({"success": False, "error": "No backup file uploaded."}), 400

    file = request.files["backup_file"]
    if not file or not file.filename:
        return jsonify({"success": False, "error": "Please select a valid database file."}), 400

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in [".db", ".sqlite", ".sqlite3"]:
        return jsonify({"success": False, "error": "Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed."}), 400

    sig = file.read(16)
    if len(sig) < 16 or sig != b"SQLite format 3\x00":
        return jsonify({"success": False, "error": "Invalid file signature. The uploaded file is not a valid SQLite database."}), 400
    file.seek(0)

    file_bytes = file.read()
    if len(file_bytes) > 50 * 1024 * 1024:
        return jsonify({"success": False, "error": "Database file exceeds maximum size of 50MB."}), 400

    is_valid, error_msg, users = validate_uploaded_sqlite_db(file_bytes, filename=file.filename)
    if not is_valid:
        return jsonify({"success": False, "error": error_msg}), 400

    try:
        execute_users_restore(users)
        return jsonify({
            "success": True,
            "message": f"Successfully restored {len(users)} users!",
            "restored_count": len(users)
        })
    except Exception as e:
        print(f"[!] Error during users restore: {e}", file=sys.stderr)
        return jsonify({"success": False, "error": f"Database restore failed: {e}"}), 500

@app.route("/api/v1/restore/users", methods=["POST"])
@api_auth_required
def public_api_restore_users():
    file = request.files.get("backup_file") or request.files.get("file")
    if not file or not file.filename:
        return api_error("No backup file uploaded. Please provide a valid database file in 'backup_file' or 'file'.", 400)

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in [".db", ".sqlite", ".sqlite3"]:
        return api_error("Invalid file format. Only .db, .sqlite, and .sqlite3 files are allowed.", 400)

    sig = file.read(16)
    if len(sig) < 16 or sig != b"SQLite format 3\x00":
        return api_error("Invalid file signature. The uploaded file is not a valid SQLite database.", 400)
    file.seek(0)

    file_bytes = file.read()
    if len(file_bytes) > 50 * 1024 * 1024:
        return api_error("Database file exceeds maximum size of 50MB.", 400)

    is_valid, error_msg, users = validate_uploaded_sqlite_db(file_bytes, filename=file.filename)
    if not is_valid:
        return api_error(error_msg or "Invalid database backup file.", 400)

    try:
        execute_users_restore(users)
        return jsonify({
            "success": True,
            "message": f"Successfully restored {len(users)} users!",
            "restored_count": len(users)
        }), 200
    except Exception as e:
        print(f"[!] Error during API users restore: {e}", file=sys.stderr)
        return api_error(f"Database restore failed: {e}", 500)

@app.route("/api/proxy/test", methods=["POST"])
@login_required
def api_test_raw_proxy():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form.to_dict()
    raw_proxy = str(data.get("raw_proxy") or "").strip()
    parsed, err = parse_proxy_input(raw_proxy)
    if err:
        return jsonify({"success": False, "error": err}), 400
    result = test_proxy_connection(
        parsed["protocol"], parsed["host"], parsed["port"],
        parsed["username"], parsed["password"]
    )
    return jsonify(result)

init_db()
sync_ipsec_secrets()
try:
    sync_abuse_protection()
except Exception:
    pass
start_accounting_daemon()

if __name__ == "__main__":
    print(f"[*] Starting IKE-UI Panel on 0.0.0.0:{PANEL_PORT}...")
    app.run(host="0.0.0.0", port=PANEL_PORT, debug=False)
