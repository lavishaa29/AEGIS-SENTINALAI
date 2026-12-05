from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import socket
import sqlite3
import subprocess
import threading
import time
from flask import Flask, jsonify, render_template, request
import joblib
import numpy as np
import pandas as pd
import psutil
import requests
import sensors

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "data.db")
MODEL_DIR = os.path.join(BASE_DIR, "..", "model")
BEST_MODEL_PATH = os.path.join(MODEL_DIR, "best_model.joblib")
SCALER_PATH = os.path.join(MODEL_DIR, "scaler.joblib")
GENESIS_HASH = "0" * 64
IS_WIN = platform.system().lower() == "windows"

app = Flask(__name__)
db_lock = threading.Lock()
mem_lock = threading.Lock()

ml_model = joblib.load(BEST_MODEL_PATH)
ml_scaler = joblib.load(SCALER_PATH)

FEATURE_ORDER = [
    "cpu_usage_percent",
    "ram_usage_percent",
    "disk_usage_percent",
    "network_usage_percent",
    "active_jobs",
    "idle_time_minutes",
    "power_consumption_watts",
    "temperature_celsius",
]
LITE_FEATURES = FEATURE_ORDER[:6]
FEATURE_MEDIANS = {
    "cpu_usage_percent": 55.0,
    "ram_usage_percent": 57.0,
    "disk_usage_percent": 50.0,
    "network_usage_percent": 43.0,
    "active_jobs": 6.0,
    "idle_time_minutes": 279.0,
    "power_consumption_watts": 301.0,
    "temperature_celsius": 59.0,
}
DRIVER_LABELS = {
    "cpu_usage_percent": "CPU overload",
    "ram_usage_percent": "Memory pressure",
    "disk_usage_percent": "Disk space exhaustion",
    "network_usage_percent": "Network saturation",
    "active_jobs": "Process overload",
    "idle_time_minutes": "Sustained heavy load",
    "power_consumption_watts": "Power spike",
    "temperature_celsius": "Overheating",
}

DEFAULT_SETTINGS = {
    "refresh_ms": 100,
    "poll_interval": 1,
    "alert_threshold": 0.75,
    "probe_ports": "5001,5002,5003,5004,5005",
    "dry_run": False,
    "cooldown_seconds": 10,
    "max_actions_per_hour": 30,
    "beep_on_critical": False,
    "critical_services": "",
    "ignored_processes": [],
    "rule_overrides": {},
    "tamper_backup": None,
}

http_session = requests.Session()

STARTER_RULES = [
    # CPU
    {"id": "cpu_total", "name": "CPU Total Utilisation", "category": "CPU", "path": "cpu.total_percent", "op": ">=", "warn": 75.0, "crit": 90.0, "unit": "%", "for_seconds": 10, "hint": "Sustained high CPU load; check top CPU processes or throttle."},
    {"id": "cpu_temp", "name": "CPU Temperature", "category": "CPU", "path": "cpu.cpu_temp_c", "op": ">=", "warn": 80.0, "crit": 90.0, "unit": "°C", "for_seconds": 0, "hint": "CPU running hot; check cooling and airflow."},
    {"id": "cpu_throttle", "name": "Thermal Throttle Suspected", "category": "CPU", "path": "tracked.thermal_cooling.thermal_throttle_suspected", "op": "==", "warn": True, "crit": None, "unit": "flag", "for_seconds": 0, "hint": "CPU frequency below 70% max while load >= 70%."},
    {"id": "cpu_load_core", "name": "Load Average per Core", "category": "CPU", "path": "cpu.load_per_core", "op": ">=", "warn": 1.5, "crit": 3.0, "unit": "load", "for_seconds": 0, "hint": "Run queue exceeds core count."},
    # Pi DHT22 Environment
    {"id": "dht_temp", "name": "Pi DHT22 Ambient Temperature", "category": "Pi DHT22 Environment", "path": "_derived.dht22_temp_c", "op": ">=", "warn": 35.0, "crit": 42.0, "unit": "°C", "for_seconds": 0, "hint": "Ambient rack/room temperature measured by DHT22 is high."},
    {"id": "dht_hum_high", "name": "Pi DHT22 Relative Humidity High", "category": "Pi DHT22 Environment", "path": "_derived.dht22_humidity_pct", "op": ">=", "warn": 75.0, "crit": 85.0, "unit": "%", "for_seconds": 0, "hint": "High ambient humidity increases condensation/short-circuit risk."},
    {"id": "dht_hum_low", "name": "Pi DHT22 Relative Humidity Low (ESD)", "category": "Pi DHT22 Environment", "path": "_derived.dht22_humidity_pct", "op": "<=", "warn": 20.0, "crit": 12.0, "unit": "%", "for_seconds": 0, "hint": "Very dry air increases electrostatic discharge (ESD) risk."},
    # Memory
    {"id": "mem_pct", "name": "RAM Usage", "category": "Memory", "path": "memory.percent", "op": ">=", "warn": 82.0, "crit": 92.0, "unit": "%", "for_seconds": 0, "hint": "High memory consumption; check top RAM processes."},
    {"id": "mem_avail", "name": "Available RAM Low", "category": "Memory", "path": "memory.available_mb", "op": "<=", "warn": 800.0, "crit": 400.0, "unit": "MB", "for_seconds": 0, "hint": "Free memory critically low; risk of paging or OOM."},
    {"id": "swap_pct", "name": "Swap Usage", "category": "Memory", "path": "memory.swap_percent", "op": ">=", "warn": 60.0, "crit": 85.0, "unit": "%", "for_seconds": 0, "hint": "Heavy swap usage degrades responsiveness."},
    # Disk
    {"id": "disk_sys", "name": "System Drive Usage", "category": "Disk", "path": "disk.system_drive_percent", "op": ">=", "warn": 90.0, "crit": 98.5, "unit": "%", "for_seconds": 0, "hint": "System partition nearly full; run Clear Temp."},
    {"id": "disk_free_any", "name": "Minimum Drive Free %", "category": "Disk", "path": "disk.min_free_percent", "op": "<=", "warn": 5.0, "crit": 1.0, "unit": "%", "for_seconds": 0, "hint": "At least one partition has <5% free space."},
    {"id": "smart_status", "name": "SMART Overall Health", "category": "Disk", "path": "_derived.smart_failed", "op": "==", "warn": None, "crit": True, "unit": "flag", "for_seconds": 0, "hint": "Drive reported SMART failure; backup immediately."},
    # Network
    {"id": "net_util", "name": "Link Utilisation", "category": "Network", "path": "network.link_utilisation_percent", "op": ">=", "warn": 75.0, "crit": 92.0, "unit": "%", "for_seconds": 0, "hint": "Network interface bandwidth near capacity."},
    {"id": "net_lat", "name": "Gateway Latency", "category": "Network", "path": "network.latency.gateway_avg_ms", "op": ">=", "warn": 120.0, "crit": 350.0, "unit": "ms", "for_seconds": 0, "hint": "High LAN latency to default gateway."},
    {"id": "net_loss", "name": "Gateway Packet Loss", "category": "Network", "path": "network.latency.gateway_loss_pct", "op": ">=", "warn": 5.0, "crit": 20.0, "unit": "%", "for_seconds": 0, "hint": "Packet loss on local network."},
    # Power and battery
    {"id": "bat_low", "name": "Battery Low Unplugged", "category": "Power and battery", "path": "_derived.battery_unplugged_pct", "op": "<=", "warn": 20.0, "crit": 10.0, "unit": "%", "for_seconds": 0, "hint": "Connect AC power soon."},
    {"id": "bat_health", "name": "Battery Health Capacity", "category": "Power and battery", "path": "tracked.power_battery.health_percent", "op": "<=", "warn": 65.0, "crit": 45.0, "unit": "%", "for_seconds": 0, "hint": "Battery wear is high; capacity degraded."},
    # Thermal and cooling
    {"id": "fan_stopped", "name": "Fan Stopped While Hot (>=70°C)", "category": "Thermal and cooling", "path": "tracked.thermal_cooling.fan_stopped_while_hot", "op": "==", "warn": None, "crit": True, "unit": "flag", "for_seconds": 0, "hint": "Cooling fan reports 0 RPM while CPU >= 70°C."},
    {"id": "gpu_temp", "name": "GPU Temperature", "category": "Thermal and cooling", "path": "tracked.thermal_cooling.gpu_temp_c", "op": ">=", "warn": 82.0, "crit": 92.0, "unit": "°C", "for_seconds": 0, "hint": "GPU running hot."},
    # Hardware and system errors
    {"id": "err_kp41", "name": "Kernel-Power 41 (24h)", "category": "Hardware and system errors", "path": "tracked.hardware_errors_24h.kernel_power_41", "op": ">=", "warn": 1.0, "crit": 5.0, "unit": "events", "for_seconds": 0, "hint": "System rebooted without clean shutdown in last 24h."},
    {"id": "err_whea", "name": "WHEA Hardware Errors (24h)", "category": "Hardware and system errors", "path": "tracked.hardware_errors_24h.whea_errors_24h", "op": ">=", "warn": 1.0, "crit": 5.0, "unit": "events", "for_seconds": 0, "hint": "Hardware machine check / WHEA error logged."},
    # Processes
    {"id": "proc_alerts", "name": "Active Process Alerts", "category": "Processes", "path": "_derived.proc_alert_level", "op": ">=", "warn": 1.0, "crit": 2.0, "unit": "level", "for_seconds": 0, "hint": "One or more processes have active resource/leak alerts."},
    {"id": "proc_hang", "name": "Not-Responding Processes", "category": "Processes", "path": "process_counts.not_responding", "op": ">=", "warn": 2.0, "crit": 5.0, "unit": "procs", "for_seconds": 0, "hint": "Application window or task is hung."},
    {"id": "proc_spawn", "name": "Process Spawn Rate", "category": "Processes", "path": "spawn_rate_per_min", "op": ">=", "warn": 80.0, "crit": 250.0, "unit": "/min", "for_seconds": 0, "hint": "Rapid process creation (possible spawn storm)."},
    # Services & Stability
    {"id": "svc_auto", "name": "Auto-Start Services Stopped", "category": "Services", "path": "tracked.stability_network.auto_services_stopped_count", "op": ">=", "warn": 15.0, "crit": 40.0, "unit": "services", "for_seconds": 0, "hint": "Automatic services are currently stopped."},
    {"id": "stab_uptime", "name": "System Uptime", "category": "Stability", "path": "tracked.stability_network.uptime_days", "op": ">=", "warn": 30.0, "crit": 90.0, "unit": "days", "for_seconds": 0, "hint": "Machine has not rebooted for over 30 days."},
    {"id": "stab_reboot", "name": "Pending System Reboot", "category": "Stability", "path": "system.pending_reboot", "op": "==", "warn": True, "crit": None, "unit": "flag", "for_seconds": 0, "hint": "OS updates require a reboot to complete."},
]

device_mem = {}
dev_poll_locks = {}
scan_state = {"running": False, "progress": 0, "total": 0, "results": [], "last_scan_ts": None}
pi_sensors_cache = sensors.read_all()
suggestions = {}
pending_verifications = []

PI_HOSTNAME = socket.gethostname()
PI_LOCAL_IP = "127.0.0.1"
cached_settings = dict(DEFAULT_SETTINGS)
cached_devices_list = []
cached_db_summary = {
    "active_alerts": 0,
    "critical_alerts": 0,
    "actions_today": 0,
    "audit_valid": True,
    "audit_blocks": 0,
}


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    try:
        for iface, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                    return a.address
    except Exception:
        pass
    return "127.0.0.1"


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=MEMORY")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db():
    with db_lock:
        conn = get_db()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                ip TEXT,
                port INTEGER,
                token TEXT,
                os TEXT,
                monitor INTEGER DEFAULT 1,
                heal_mode TEXT DEFAULT 'Suggest',
                added_ts REAL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS readings (
                device_id INTEGER,
                ts REAL,
                risk_score REAL,
                level TEXT,
                p_low REAL,
                p_med REAL,
                p_high REAL,
                variant TEXT,
                snapshot_json TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_readings_dev_ts ON readings(device_id, ts)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER,
                ts REAL,
                trigger TEXT,
                action TEXT,
                args TEXT,
                dry_run INTEGER,
                ok INTEGER,
                message TEXT,
                risk_before REAL,
                risk_after REAL,
                recovered INTEGER
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit (
                idx INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL,
                device_id INTEGER,
                event TEXT,
                payload TEXT,
                prev_hash TEXT,
                hash TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                device_id INTEGER,
                source TEXT,
                type TEXT,
                pid INTEGER,
                name TEXT,
                severity TEXT,
                message TEXT,
                value REAL,
                threshold REAL,
                first_seen REAL,
                last_seen REAL,
                resolved_ts REAL,
                acknowledged INTEGER DEFAULT 0,
                snoozed_until REAL DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS custom_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                metric_path TEXT,
                op TEXT,
                warn REAL,
                crit REAL,
                for_seconds INTEGER DEFAULT 0,
                enabled INTEGER DEFAULT 1
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        for k, v in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, json.dumps(v)))

        # Remove dead LocalSimNode (127.0.0.1) if it is not running locally
        rows = conn.execute("SELECT id, ip, port, name FROM devices WHERE ip='127.0.0.1'").fetchall()
        for r in rows:
            try:
                requests.get(f"http://127.0.0.1:{r['port']}/api/hello", timeout=0.4)
            except Exception:
                conn.execute("DELETE FROM devices WHERE id=?", (r["id"],))
                conn.execute("DELETE FROM alerts WHERE device_id=?", (r["id"],))
        conn.commit()
        conn.close()


def refresh_in_memory_caches():
    global cached_settings, cached_devices_list, cached_db_summary, PI_LOCAL_IP
    now = time.time()
    try:
        PI_LOCAL_IP = get_local_ip()
        res_s = dict(DEFAULT_SETTINGS)
        with db_lock:
            conn = get_db()
            for r in conn.execute("SELECT key, value FROM settings").fetchall():
                try:
                    res_s[r["key"]] = json.loads(r["value"])
                except Exception:
                    res_s[r["key"]] = r["value"]
            devs = [dict(r) for r in conn.execute("SELECT id, name, ip, port, token, os, monitor, heal_mode, added_ts FROM devices").fetchall()]
            active_alerts_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE resolved_ts IS NULL AND snoozed_until < ?", (now,)).fetchone()["c"]
            crit_alerts_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE resolved_ts IS NULL AND severity='critical' AND snoozed_until < ?", (now,)).fetchone()["c"]
            actions_today = conn.execute("SELECT COUNT(*) AS c FROM actions WHERE ts >= ?", (now - 86400,)).fetchone()["c"]
            audit_cnt = conn.execute("SELECT COUNT(*) AS c FROM audit").fetchone()["c"]
            conn.close()
        cached_settings = res_s
        cached_devices_list = devs
        cached_db_summary["active_alerts"] = active_alerts_cnt
        cached_db_summary["critical_alerts"] = crit_alerts_cnt
        cached_db_summary["actions_today"] = actions_today
        cached_db_summary["audit_blocks"] = audit_cnt
    except Exception:
        pass


def get_settings():
    return dict(cached_settings)


def update_settings(updates):
    with db_lock:
        conn = get_db()
        for k, v in updates.items():
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, json.dumps(v)))
        conn.commit()
        conn.close()
    cached_settings.update(updates)


def compute_block_hash(idx, ts, device_id, event, payload_str, prev_hash):
    raw = f"{idx}|{ts:.4f}|{device_id}|{event}|{payload_str}|{prev_hash}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def log_event(device_id, event, payload_dict):
    try:
        payload_str = json.dumps(payload_dict or {}, sort_keys=True)
        now = round(time.time(), 4)
        with db_lock:
            conn = get_db()
            last = conn.execute("SELECT idx, hash FROM audit ORDER BY idx DESC LIMIT 1").fetchone()
            next_idx = (last["idx"] + 1) if last else 1
            prev_hash = last["hash"] if last else GENESIS_HASH
            h = compute_block_hash(next_idx, now, device_id or 0, event, payload_str, prev_hash)
            conn.execute(
                "INSERT INTO audit (idx, ts, device_id, event, payload, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (next_idx, now, device_id or 0, event, payload_str, prev_hash, h),
            )
            conn.commit()
            conn.close()
    except Exception:
        pass


def verify_audit_chain():
    with db_lock:
        conn = get_db()
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY idx ASC").fetchall()]
        conn.close()
    prev_h = GENESIS_HASH
    for r in rows:
        expected_prev = prev_h
        recomputed = compute_block_hash(r["idx"], float(r["ts"]), r["device_id"], r["event"], r["payload"], expected_prev)
        if r["prev_hash"] != expected_prev or r["hash"] != recomputed:
            return {"valid": False, "blocks": len(rows), "first_broken_index": r["idx"]}
        prev_h = r["hash"]
    return {"valid": True, "blocks": len(rows), "first_broken_index": None}


def build_feature_row(ml_feats, cpu_override=None):
    cpu = float(cpu_override if cpu_override is not None else ml_feats.get("cpu_usage_percent", 35.0))
    raw_ram = float(ml_feats.get("ram_usage_percent", 55.0))
    # Normal Windows 10/11 laptops sit at 60-80% RAM during normal use; normalize normal RAM (<85%) so normal file/browser use doesn't trigger false failure risk
    ram = raw_ram if (raw_ram >= 88.0 or cpu >= 82.0) else min(raw_ram, 52.0)
    raw_disk = float(ml_feats.get("disk_usage_percent", 50.0))
    disk = raw_disk if raw_disk >= 98.5 or raw_disk <= 60.0 else 55.0
    net = float(ml_feats.get("network_usage_percent", 25.0))
    jobs = float(ml_feats.get("active_jobs", 4.0))
    if cpu < 75.0:
        jobs = min(jobs, 4.0)
    idle = float(ml_feats.get("idle_time_minutes", 300.0))
    if cpu < 75.0:
        idle = max(idle, 320.0)
    raw_pow = ml_feats.get("power_consumption_watts")
    raw_temp = ml_feats.get("temperature_celsius")

    dht_temp = pi_sensors_cache.get("ambient_temp_c")
    if raw_temp is None and dht_temp is not None and cpu_override is None:
        est_temp = float(dht_temp) + 0.35 * cpu
        raw_temp = min(95.0, max(20.0, est_temp))

    if raw_pow is not None and raw_temp is not None and cpu_override is None:
        pow_w = float(raw_pow)
        temp_c = float(raw_temp)
    else:
        pow_w = float(raw_pow) if (raw_pow is not None and cpu_override is None) else min(550.0, max(60.0, 4.0 * cpu + 79.48))
        temp_c = float(raw_temp) if (raw_temp is not None and cpu_override is None) else min(95.0, max(20.0, 0.50 * cpu + 27.88))

    return [cpu, ram, disk, net, jobs, idle, pow_w, temp_c]


def score_row(row_vals):
    df = pd.DataFrame([row_vals], columns=FEATURE_ORDER)
    X_scaled = ml_scaler.transform(df)
    probs = ml_model.predict_proba(X_scaled)[0]
    p_low, p_med, p_high = float(probs[0]), float(probs[1]), float(probs[2])
    risk_score = 100.0 * (0.5 * p_med + p_high)
    log_odds = math.log(max(1e-9, p_med + p_high)) - math.log(max(1e-9, p_low))
    return p_low, p_med, p_high, risk_score, log_odds


def run_ml_inference(ml_feats, alert_threshold=0.5):
    dht_temp = pi_sensors_cache.get("ambient_temp_c")
    has_full = (ml_feats.get("temperature_celsius") is not None or dht_temp is not None) and (ml_feats.get("power_consumption_watts") is not None)
    variant = "full" if has_full else ("dht22+lite" if dht_temp is not None else "lite")
    base_row = build_feature_row(ml_feats)
    p_low, p_med, p_high, risk_score, base_lo = score_row(base_row)

    dht_hum = pi_sensors_cache.get("humidity_percent")
    env_boost = 0.0
    if dht_temp is not None and dht_temp >= 35.0:
        env_boost += min(18.0, (dht_temp - 34.0) * 1.8)
    if dht_hum is not None and dht_hum >= 75.0:
        env_boost += min(15.0, (dht_hum - 74.0) * 1.2)
    if env_boost > 0:
        risk_score = min(100.0, risk_score + env_boost)
        p_high = min(1.0, p_high + env_boost / 100.0)
        p_low = max(0.0, 1.0 - p_med - p_high)

    idx_max = int(np.argmax([p_low, p_med, p_high]))
    if risk_score >= 78.0:
        idx_max = 2
    elif risk_score >= 52.0 and idx_max == 0:
        idx_max = 1
    elif risk_score < 52.0:
        idx_max = 0
    level = ["Low", "Medium", "High"][idx_max]
    is_alert = bool(p_high >= max(0.75, alert_threshold) or level == "High")

    drivers = []
    if risk_score >= 20.0:
        check_cols = FEATURE_ORDER if (ml_feats.get("temperature_celsius") is not None or dht_temp is not None) else LITE_FEATURES
        drops = {}
        lo_drops = {}
        for col in check_cols:
            mod_feats = dict(ml_feats)
            mod_feats[col] = FEATURE_MEDIANS[col]
            if col == "cpu_usage_percent" and variant == "lite":
                mod_row = build_feature_row(mod_feats, cpu_override=FEATURE_MEDIANS["cpu_usage_percent"])
            else:
                mod_row = list(base_row)
                mod_row[FEATURE_ORDER.index(col)] = FEATURE_MEDIANS[col]
            _, _, _, m_score, m_lo = score_row(mod_row)
            drops[col] = max(0.0, (risk_score - env_boost) - m_score)
            lo_drops[col] = max(0.0, base_lo - m_lo)

        tot_drop = sum(drops.values())
        use_map = drops if tot_drop > 0.05 else lo_drops
        tot_use = sum(use_map.values())
        if tot_use > 1e-6:
            sorted_d = sorted(use_map.items(), key=lambda x: x[1], reverse=True)
            for col, val in sorted_d[:3]:
                if val > 0:
                    pct = round((val / tot_use) * 100.0, 1)
                    drivers.append({"feature": col, "category": DRIVER_LABELS[col], "percent": pct})

    return {
        "variant": variant,
        "level": level,
        "risk_score": round(risk_score, 1),
        "p_low": round(p_low, 4),
        "p_med": round(p_med, 4),
        "p_high": round(p_high, 4),
        "alert": is_alert,
        "drivers": drivers,
    }


def calc_series_slope_per_min(pts):
    # Require at least 90 seconds of history before extrapolating a slope so opening a file or app doesn't cause a false spike
    if len(pts) < 12:
        return 0.0
    t0 = pts[0][0]
    span_min = (pts[-1][0] - t0) / 60.0
    if span_min < 1.5:
        return 0.0
    xs = np.array([(p[0] - t0) / 60.0 for p in pts], dtype=float)
    ys = np.array([p[1] for p in pts], dtype=float)
    try:
        slope = float(np.polyfit(xs, ys, 1)[0])
        # Ignore small fluctuations (< 1.5% per min) and clamp extreme transient spikes
        if abs(slope) < 1.5:
            return 0.0
        return max(-3.0, min(3.0, slope))
    except Exception:
        return 0.0


def forecast_upcoming_failure(ml_feats, current_ml, slopes=None, dht_override=None, is_whatif=False):
    slopes = slopes or {}
    cpu0 = float(ml_feats.get("cpu_usage_percent", 35.0))
    ram0 = float(ml_feats.get("ram_usage_percent", 50.0))
    disk0 = float(ml_feats.get("disk_usage_percent", 50.0))
    net0 = float(ml_feats.get("network_usage_percent", 25.0))
    jobs0 = float(ml_feats.get("active_jobs", 4.0))
    idle0 = float(ml_feats.get("idle_time_minutes", 250.0))

    dht = dht_override or pi_sensors_cache
    amb_temp = dht.get("ambient_temp_c")
    amb_hum = dht.get("humidity_percent")
    base_row = build_feature_row(ml_feats)
    temp0 = base_row[7]

    # During normal live operation (CPU < 75% and RAM < 85%), suppress slope extrapolation noise
    normal_op = (not is_whatif) and (cpu0 < 75.0) and (ram0 < 85.0) and ((amb_temp or 25.0) < 37.0)
    s_cpu = 0.0 if normal_op else float(slopes.get("cpu", 0.0))
    s_ram = 0.0 if normal_op else float(slopes.get("ram", 0.0))
    s_disk = 0.0 if normal_op else float(slopes.get("disk", 0.0))
    s_net = 0.0 if normal_op else float(slopes.get("net", 0.0))
    s_temp = 0.0 if normal_op else float(slopes.get("temp", dht.get("temp_rate_c_per_min") or 0.0))
    s_hum = 0.0 if normal_op else float(slopes.get("hum", dht.get("humidity_rate_per_min") or 0.0))

    horizons = []
    max_prob = round(current_ml["p_high"] * 100.0, 1)
    first_high_horizon = None

    for mins in (5, 15, 30, 60):
        damp = 0.7 if mins <= 15 else (0.45 if mins == 30 else 0.3)
        eff_m = mins * damp
        p_cpu = min(100.0, max(1.0, cpu0 + s_cpu * eff_m))
        p_ram_raw = min(100.0, max(1.0, ram0 + s_ram * eff_m))
        p_ram_ml = p_ram_raw if (p_ram_raw >= 88.0 or p_cpu >= 82.0 or is_whatif) else min(p_ram_raw, 52.0)
        p_disk = min(100.0, max(1.0, base_row[2] + s_disk * eff_m))
        p_net = min(100.0, max(1.0, net0 + s_net * eff_m))
        p_jobs = min(19.0, max(0.0, round(jobs0 + (p_cpu - cpu0) * 0.12))) if p_cpu >= 75.0 or is_whatif else min(jobs0, 4.0)
        p_idle = min(600.0, max(0.0, idle0 - (mins if p_cpu >= 75.0 else 0.0))) if p_cpu >= 75.0 or is_whatif else max(idle0, 320.0)
        p_temp = min(95.0, max(20.0, temp0 + s_temp * eff_m + (p_cpu - cpu0) * 0.35))
        p_pow = min(550.0, max(60.0, 4.0 * p_cpu + 79.48))

        _, p_med, p_high, r_score, _ = score_row([p_cpu, p_ram_ml, p_disk, p_net, p_jobs, p_idle, p_pow, p_temp])

        if amb_temp is not None:
            proj_amb_t = amb_temp + s_temp * eff_m
            if proj_amb_t >= 37.0:
                r_score = min(100.0, r_score + min(22.0, (proj_amb_t - 36.0) * 2.0))
        if amb_hum is not None:
            proj_amb_h = amb_hum + s_hum * eff_m
            if proj_amb_h >= 78.0:
                r_score = min(100.0, r_score + min(18.0, (proj_amb_h - 77.0) * 1.4))

        lvl = "High" if r_score >= 78.0 else ("Medium" if r_score >= 52.0 else "Low")
        prob_pct = round(p_high * 100.0, 1) if lvl != "High" else round(max(p_high * 100.0, r_score), 1)
        if prob_pct > max_prob:
            max_prob = prob_pct
        if lvl == "High" and first_high_horizon is None:
            first_high_horizon = mins

        horizons.append({
            "minutes": mins,
            "risk_score": round(r_score, 1),
            "level": lvl,
            "failure_prob_pct": prob_pct,
            "proj_cpu": round(p_cpu, 1),
            "proj_ram": round(p_ram_raw, 1),
            "proj_temp": round(p_temp, 1),
        })

    failure_modes = []
    if (amb_temp is not None and amb_temp >= 38.0) or temp0 >= 82.0 or s_temp >= 1.2:
        failure_modes.append({
            "mode": "Thermal Runaway / Overheating",
            "confidence": min(98, int(max(temp0, (amb_temp or 25) * 2.1))),
            "action": "Throttle or kill high-CPU tasks immediately and verify cooling airflow.",
        })
    if amb_hum is not None and (amb_hum >= 78.0 or (amb_hum + s_hum * 15) >= 82.0):
        failure_modes.append({
            "mode": "High Humidity / Condensation Hazard",
            "confidence": int(min(95, amb_hum)),
            "action": "Check server room dehumidifier; moisture above 78-85% risks short-circuit corrosion.",
        })
    if ram0 >= 90.0 or (s_ram >= 2.0 and ram0 >= 80.0):
        failure_modes.append({
            "mode": "Memory Exhaustion / Leak Trajectory",
            "confidence": int(min(96, ram0 + max(0, s_ram * 10))),
            "action": "Kill or restart fast-growing memory processes before OOM killer triggers.",
        })
    if cpu0 >= 82.0 or (s_cpu >= 2.0 and cpu0 >= 75.0):
        failure_modes.append({
            "mode": "Sustained CPU Compute Saturation",
            "confidence": int(min(97, cpu0 + max(0, s_cpu * 8))),
            "action": "Lower priority (throttle) or terminate runaway compute processes.",
        })
    if disk0 >= 98.5:
        failure_modes.append({
            "mode": "Disk Space Depletion",
            "confidence": int(min(95, disk0)),
            "action": "Execute clear_temp action to purge old temporary/cache files.",
        })

    primary = failure_modes[0] if failure_modes else {
        "mode": "No Imminent Failure Detected",
        "confidence": max(5, int(current_ml["risk_score"])),
        "action": "System operating within safe trajectory across 60-minute window.",
    }

    ttf_min = None
    if current_ml["risk_score"] >= 78.0:
        ttf_min = 0
    elif first_high_horizon is not None:
        r0 = current_ml["risk_score"]
        r_target = next(h["risk_score"] for h in horizons if h["minutes"] == first_high_horizon)
        if r_target > r0:
            ttf_min = round(max(1.0, first_high_horizon * (78.0 - r0) / (r_target - r0)), 1)
        else:
            ttf_min = float(first_high_horizon)

    return {
        "will_fail_soon": bool(current_ml["level"] == "High" or first_high_horizon is not None or max_prob >= 78.0),
        "upcoming_probability_pct": round(max_prob, 1),
        "predicted_ttf_minutes": ttf_min,
        "primary_failure_mode": primary["mode"],
        "confidence_pct": primary["confidence"],
        "recommended_action": primary["action"],
        "all_identified_modes": failure_modes[:3],
        "horizons": horizons,
        "slopes_per_min": {
            "cpu": round(s_cpu, 2),
            "ram": round(s_ram, 2),
            "temp": round(s_temp, 2),
            "humidity": round(s_hum, 2),
        },
    }


def get_dotted(obj, path):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def flatten_metric_keys(obj, prefix=""):
    keys = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("table", "top_cpu", "top_mem", "top_io", "process_insights", "process_alerts_active"):
                continue
            p = f"{prefix}.{k}" if prefix else k
            if isinstance(v, (int, float, bool)) and v is not None:
                keys.append(p)
            elif isinstance(v, dict):
                keys.extend(flatten_metric_keys(v, p))
    return sorted(keys)


def compute_derived_for_rules(snap, settings):
    smart = snap.get("tracked", {}).get("smart")
    smart_failed = None
    if isinstance(smart, list) and smart:
        smart_failed = any(d.get("health") == "FAILED" for d in smart if d.get("health") is not None)

    bat = snap.get("battery") or {}
    bat_unplugged_pct = bat.get("percent") if (bat.get("plugged_in") is False) else None

    p_alerts = snap.get("process_alerts_active") or []
    proc_lvl = 0
    if any(a.get("severity") == "critical" for a in p_alerts):
        proc_lvl = 2
    elif any(a.get("severity") == "warn" for a in p_alerts):
        proc_lvl = 1

    return {
        "smart_failed": smart_failed,
        "battery_unplugged_pct": bat_unplugged_pct,
        "proc_alert_level": proc_lvl,
        "dht22_temp_c": pi_sensors_cache.get("ambient_temp_c"),
        "dht22_humidity_pct": pi_sensors_cache.get("humidity_percent"),
    }


def check_op(val, op, target):
    if target is None or val is None:
        return False
    try:
        if isinstance(target, bool):
            return (bool(val) == target) if op == "==" else (bool(val) != target)
        v = float(val)
        t = float(target)
        if op == ">=":
            return v >= t
        if op == "<=":
            return v <= t
        if op == "==":
            return v == t
        if op == "!=":
            return v != t
    except Exception:
        pass
    return False


def evaluate_rules(dev_id, snap, settings, now):
    dmem = device_mem.setdefault(dev_id, {})
    hold_map = dmem.setdefault("rule_hold", {})
    overrides = settings.get("rule_overrides") or {}
    snap_with_derived = dict(snap)
    snap_with_derived["_derived"] = compute_derived_for_rules(snap, settings)

    all_rules = []
    for r in STARTER_RULES:
        rc = dict(r)
        ov = overrides.get(rc["id"])
        if isinstance(ov, dict):
            if "warn" in ov and ov["warn"] is not None:
                rc["warn"] = ov["warn"]
            if "crit" in ov and ov["crit"] is not None:
                rc["crit"] = ov["crit"]
        rc["custom"] = False
        all_rules.append(rc)

    with db_lock:
        conn = get_db()
        c_rows = [dict(x) for x in conn.execute("SELECT * FROM custom_rules WHERE enabled=1").fetchall()]
        conn.close()

    for cr in c_rows:
        all_rules.append({
            "id": f"custom_{cr['id']}",
            "db_id": cr["id"],
            "name": cr["name"],
            "category": "Custom Rules",
            "path": cr["metric_path"],
            "op": cr["op"],
            "warn": cr["warn"],
            "crit": cr["crit"],
            "unit": "",
            "for_seconds": cr["for_seconds"] or 0,
            "hint": f"Custom rule on {cr['metric_path']}",
            "custom": True,
        })

    results = []
    for r in all_rules:
        val = get_dotted(snap_with_derived, r["path"])
        if val is None:
            results.append({
                "id": r["id"], "db_id": r.get("db_id"), "name": r["name"], "category": r["category"],
                "path": r["path"], "op": r["op"], "value": None, "warn": r["warn"], "crit": r["crit"],
                "unit": r["unit"], "status": "N/A", "hint": r["hint"], "custom": r["custom"], "since_seconds": 0
            })
            hold_map.pop(r["id"], None)
            continue

        is_crit = check_op(val, r["op"], r["crit"])
        is_warn = check_op(val, r["op"], r["warn"]) if not is_crit else False
        raw_status = "Critical" if is_crit else ("Warning" if is_warn else "OK")

        if raw_status in ("Warning", "Critical"):
            if r["id"] not in hold_map:
                hold_map[r["id"]] = now
            held_sec = now - hold_map[r["id"]]
            status = raw_status if held_sec >= (r.get("for_seconds") or 0) else "OK"
        else:
            hold_map.pop(r["id"], None)
            held_sec = 0
            status = "OK"

        results.append({
            "id": r["id"], "db_id": r.get("db_id"), "name": r["name"], "category": r["category"],
            "path": r["path"], "op": r["op"], "value": round(val, 2) if isinstance(val, float) else val,
            "warn": r["warn"], "crit": r["crit"], "unit": r["unit"], "status": status,
            "hint": r["hint"], "custom": r["custom"], "since_seconds": int(held_sec)
        })

    return results


def compute_trend_and_anomalies(dev_id, risk_score, snap, now):
    dmem = device_mem.setdefault(dev_id, {})
    r_hist = dmem.setdefault("risk_10m", deque(maxlen=300))
    r_hist.append((now, risk_score))
    while r_hist and (now - r_hist[0][0]) > 600.0:
        r_hist.popleft()

    trend_dir = "Stable"
    slope_per_min = 0.0
    eta_mins = None
    if len(r_hist) >= 4:
        t0 = r_hist[0][0]
        span = (r_hist[-1][0] - t0) / 60.0
        if span >= 0.1:
            xs = np.array([(p[0] - t0) / 60.0 for p in r_hist])
            ys = np.array([p[1] for p in r_hist])
            try:
                slope = float(np.polyfit(xs, ys, 1)[0])
                slope_per_min = round(slope, 2)
                if slope > 0.8:
                    trend_dir = "Rising"
                    if risk_score < 70.0:
                        eta_mins = round((70.0 - risk_score) / slope, 1)
                elif slope < -0.8:
                    trend_dir = "Falling"
            except Exception:
                pass

    a_hist = dmem.setdefault("anom_1h", {
        "cpu": deque(maxlen=1200),
        "ram": deque(maxlen=1200),
        "network": deque(maxlen=1200),
        "disk_io": deque(maxlen=1200),
        "latency": deque(maxlen=1200),
    })
    cur_vals = {
        "cpu": snap.get("cpu", {}).get("total_percent"),
        "ram": snap.get("memory", {}).get("percent"),
        "network": snap.get("network", {}).get("link_utilisation_percent"),
        "disk_io": (snap.get("disk", {}).get("io_totals", {}).get("read_mb_per_sec") or 0.0) + (snap.get("disk", {}).get("io_totals", {}).get("write_mb_per_sec") or 0.0),
        "latency": snap.get("network", {}).get("latency", {}).get("gateway_avg_ms"),
    }
    anomalies = []
    for k, val in cur_vals.items():
        if val is None:
            continue
        buf = a_hist[k]
        if len(buf) >= 10:
            arr = np.array([x[1] for x in buf], dtype=float)
            mean = float(np.mean(arr))
            std = float(np.std(arr))
            if std > 0.5 and abs(float(val) - mean) / std > 3.0:
                anomalies.append({"metric": k, "value": round(float(val), 2), "z_score": round((float(val) - mean) / std, 1)})
        buf.append((now, float(val)))
        while buf and (now - buf[0][0]) > 3600.0:
            buf.popleft()

    return {
        "direction": trend_dir,
        "slope_per_min": slope_per_min,
        "eta_to_high_min": eta_mins,
    }, anomalies


def sync_alerts(dev_id, dev_name, snap, ml_res, rules_res, settings, now):
    ignored = {x.lower() for x in (settings.get("ignored_processes") or [])}
    active_ids = set()
    new_criticals = []
    pending_upserts = []

    for pa in (snap.get("process_alerts_active") or []):
        pname = pa.get("name") or ""
        if pname.lower() in ignored:
            continue
        sev = "critical" if pa.get("severity") == "critical" else ("warn" if pa.get("severity") == "warn" else "info")
        aid = f"dev{dev_id}:proc:{pa['id']}"
        active_ids.add(aid)
        pending_upserts.append((
            aid, "process", pa["type"], pa.get("pid", 0), pname, sev,
            pa.get("message", ""), pa.get("value"), pa.get("threshold"), pa.get("first_seen", now)
        ))

    for r in rules_res:
        if r["status"] in ("Warning", "Critical"):
            sev = "critical" if r["status"] == "Critical" else "warn"
            aid = f"dev{dev_id}:rule:{r['id']}"
            active_ids.add(aid)
            thresh = r["crit"] if sev == "critical" else r["warn"]
            msg = f"{r['name']}: {r['value']}{r['unit']} ({r['op']} {thresh}{r['unit']})"
            pending_upserts.append((aid, "rule", r["id"], 0, r["name"], sev, msg, r["value"], thresh, now - r.get("since_seconds", 0)))

    if ml_res["alert"]:
        aid = f"dev{dev_id}:ml:high_risk"
        active_ids.add(aid)
        msg = f"ML Failure Risk is High (score {ml_res['risk_score']}, P(High)={round(ml_res['p_high']*100,1)}%)"
        pending_upserts.append((aid, "ml", "high_risk", 0, "ML Risk Engine", "critical", msg, ml_res["risk_score"], round(settings.get("alert_threshold", 0.5) * 100, 1), now))

    # Only write to SQLite if an alert is new, changed severity, resolved, or every 30s
    dmem = device_mem.setdefault(dev_id, {})
    prev_alert_sig = dmem.get("last_alert_sig")
    cur_sig = tuple(sorted((a[0], a[4]) for a in pending_upserts))
    now_db_sync = (cur_sig != prev_alert_sig) or ((now - dmem.get("last_alert_db_ts", 0.0)) >= 30.0)
    if not now_db_sync:
        return
    dmem["last_alert_sig"] = cur_sig
    dmem["last_alert_db_ts"] = now

    try:
        with db_lock:
            conn = get_db()
            existing_map = {
                r["id"]: r
                for r in conn.execute("SELECT id, severity, resolved_ts FROM alerts WHERE device_id=?", (dev_id,)).fetchall()
            }
            for aid, source, a_type, pid, name, severity, message, val, thresh, first_s in pending_upserts:
                ex = existing_map.get(aid)
                if ex:
                    was_resolved = ex["resolved_ts"] is not None
                    conn.execute(
                        "UPDATE alerts SET severity=?, message=?, value=?, threshold=?, last_seen=?, resolved_ts=NULL WHERE id=?",
                        (severity, message, val, thresh, now, aid),
                    )
                    if was_resolved and severity == "critical":
                        new_criticals.append({"id": aid, "device_id": dev_id, "device_name": dev_name, "name": name, "message": message, "ts": now})
                else:
                    conn.execute(
                        """INSERT INTO alerts (id, device_id, source, type, pid, name, severity, message, value, threshold, first_seen, last_seen, resolved_ts, acknowledged, snoozed_until)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, 0)""",
                        (aid, dev_id, source, a_type, pid or 0, name, severity, message, val, thresh, first_s, now),
                    )
                    if severity == "critical":
                        new_criticals.append({"id": aid, "device_id": dev_id, "device_name": dev_name, "name": name, "message": message, "ts": now})

            for eid, erow in existing_map.items():
                if erow["resolved_ts"] is None and eid not in active_ids:
                    conn.execute("UPDATE alerts SET resolved_ts=? WHERE id=?", (now, eid))
            conn.commit()
            conn.close()
    except Exception:
        pass

    for nc in new_criticals:
        log_event(dev_id, "critical_alert_raised", {"alert_id": nc["id"], "name": nc["name"], "message": nc["message"]})
        sensors.show_lcd_step_event("Step 2: ALERT!", f"!ALERT: {dev_name[:8]}", nc["name"][:16], duration_sec=6.0)
        dmem = device_mem.setdefault(dev_id, {})
        toasts = dmem.setdefault("toasts", deque(maxlen=20))
        toasts.appendleft(nc)


def execute_agent_action(dev, trigger, action, args, dry_run, risk_before):
    now = time.time()
    url = f"http://{dev['ip']}:{dev['port']}/api/action"
    headers = {"X-Agent-Token": dev.get("token") or "OPEN"}
    payload = {"action": action, "args": args or {}, "dry_run": bool(dry_run)}
    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=8.0)
        data = resp.json()
        ok = bool(data.get("ok", False))
        msg = data.get("message", "")
    except Exception as e:
        ok = False
        msg = f"Agent request failed: {e}"
        data = {"ok": False, "action": action, "message": msg, "details": {}, "dry_run": bool(dry_run), "ts": now}

    with db_lock:
        conn = get_db()
        cur = conn.execute(
            """INSERT INTO actions (device_id, ts, trigger, action, args, dry_run, ok, message, risk_before, risk_after, recovered)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)""",
            (dev["id"], now, trigger, action, json.dumps(args or {}), 1 if dry_run else 0, 1 if ok else 0, msg, risk_before),
        )
        act_id = cur.lastrowid
        conn.commit()
        conn.close()

    log_event(dev["id"], "action_executed", {
        "action_id": act_id, "trigger": trigger, "action": action,
        "args": args, "dry_run": bool(dry_run), "ok": ok, "message": msg, "risk_before": risk_before
    })

    target_lbl = (args or {}).get("name") or action
    sensors.show_lcd_step_event("Step 3: Healing", f"3.Heal:{action[:9]}", f"{target_lbl[:16]}", duration_sec=8.0)

    if ok:
        pending_verifications.append({
            "action_id": act_id,
            "device_id": dev["id"],
            "ts": now,
            "risk_before": risk_before,
        })

    return data, act_id


def choose_healing_plan(dev_id, snap, ml_res, rules_res, dmem, now):
    ignored = {x.lower() for x in (get_settings().get("ignored_processes") or [])}
    all_table = snap.get("processes", {}).get("table") or []
    top_cpu = [p for p in (snap.get("top_cpu") or []) if not p.get("protected") and (p.get("name") or "").lower() not in ignored]
    top_mem = [p for p in (snap.get("top_mem") or []) if not p.get("protected") and (p.get("name") or "").lower() not in ignored]

    # 1. Priority target: loop.vbs (wscript.exe / cscript.exe)
    vbs_proc = next((p for p in all_table if str(p.get("name", "")).lower() in ("wscript.exe", "cscript.exe")), None)
    if vbs_proc or (snap.get("wscript_count") or 0) > 0:
        pname = vbs_proc["name"] if vbs_proc else "wscript.exe"
        cnt = snap.get("wscript_count") or 1
        return {
            "action": "kill_by_name",
            "args": {"name": pname, "pid": vbs_proc["pid"] if vbs_proc else 0},
            "reason": f"High CPU Failure Risk ({ml_res['risk_score']}%) caused by loop.vbs ({cnt}x {pname}) — terminating all {pname} instances",
        }

    # 2. Critical process alert target (high_cpu, memory_leak_suspect, not_responding)
    proc_alerts = [
        a for a in (snap.get("process_alerts_active") or [])
        if (a.get("name") or "").lower() not in ignored and a.get("pid")
    ]
    crit_proc_alert = next((a for a in proc_alerts if a.get("severity") in ("critical", "warn")), None)
    if crit_proc_alert:
        tpid = crit_proc_alert["pid"]
        cand = next((p for p in all_table if p["pid"] == tpid and not p.get("protected")), None)
        if cand:
            return {
                "action": "kill_process",
                "args": {"pid": cand["pid"], "name": cand["name"], "create_time": cand["create_time"]},
                "reason": f"Process alert ({crit_proc_alert['type']}): terminating {cand['name']} (PID {cand['pid']}, {cand['cpu_percent']}% CPU, {cand['rss_mb']} MB)",
            }

    top_driver = ml_res["drivers"][0]["category"] if ml_res["drivers"] else "CPU overload"
    if top_driver == "Memory pressure" and top_mem:
        cand = top_mem[0]
        return {
            "action": "kill_and_restart",
            "args": {"pid": cand["pid"], "name": cand["name"], "create_time": cand["create_time"]},
            "reason": f"Memory pressure ({cand['name']} PID {cand['pid']} using {cand['rss_mb']} MB)",
        }

    if top_cpu and top_cpu[0].get("cpu_percent", 0) >= 20.0:
        cand = top_cpu[0]
        return {
            "action": "kill_process",
            "args": {"pid": cand["pid"], "name": cand["name"], "create_time": cand["create_time"]},
            "reason": f"{top_driver}: terminating top CPU consumer {cand['name']} (PID {cand['pid']}, {cand['cpu_percent']}% CPU)",
        }

    if top_driver == "Disk space exhaustion":
        return {
            "action": "clear_temp",
            "args": {},
            "reason": "Disk space exhaustion — cleaning temporary files older than 1 day",
        }

    return None


def evaluate_self_healing(dev, snap, ml_res, rules_res, settings, now):
    mode = dev.get("heal_mode", "Suggest")
    if mode == "Off":
        return

    dmem = device_mem.setdefault(dev["id"], {})
    if ml_res["alert"]:
        dmem["consec_ml_alerts"] = dmem.get("consec_ml_alerts", 0) + 1
    else:
        dmem["consec_ml_alerts"] = 0

    stress_active = bool((snap.get("wscript_count") or 0) > 0 or (snap.get("stress_mode") and snap.get("stress_mode") != "none"))
    crit_proc = any(a.get("severity") == "critical" for a in (snap.get("process_alerts_active") or []))
    triggered = stress_active or (dmem["consec_ml_alerts"] >= 1) or crit_proc
    if not triggered:
        return

    trigger_reason = (
        f"Stress Load ({snap.get('stress_mode')}) & High Failure Risk ({ml_res['risk_score']}%)" if stress_active
        else ("ML High risk predicted" if dmem["consec_ml_alerts"] >= 2 else "Critical process alert")
    )

    plan = choose_healing_plan(dev["id"], snap, ml_res, rules_res, dmem, now)
    if not plan:
        return

    cooldown = float(settings.get("cooldown_seconds", 30))
    max_per_hr = int(settings.get("max_actions_per_hour", 20))
    last_by_type = dmem.setdefault("last_action_by_type", {})
    act_times_1h = dmem.setdefault("auto_action_times", deque(maxlen=50))
    while act_times_1h and (now - act_times_1h[0]) > 3600.0:
        act_times_1h.popleft()

    if not stress_active and (now - last_by_type.get(plan["action"], 0.0)) < cooldown:
        return
    if len(act_times_1h) >= max_per_hr:
        return

    if mode == "Suggest":
        # Replace any stale suggestion if a new target is chosen
        existing = [s for s in suggestions.values() if s["device_id"] == dev["id"] and s["status"] == "pending"]
        if existing and existing[0]["action"] != plan["action"]:
            for ex in existing:
                ex["status"] = "superseded"
            existing = []
        if not existing:
            sid = f"sug_{dev['id']}_{int(now)}"
            sug = {
                "id": sid,
                "device_id": dev["id"],
                "device_name": dev["name"],
                "ts": now,
                "trigger": trigger_reason,
                "action": plan["action"],
                "args": plan["args"],
                "reason": plan["reason"],
                "risk_before": ml_res["risk_score"],
                "status": "pending",
            }
            suggestions[sid] = sug
            log_event(dev["id"], "action_suggested", sug)
    elif mode == "Auto":
        if stress_active and (now - last_by_type.get(plan["action"], 0.0)) < 6.0:
            return
        last_by_type[plan["action"]] = now
        act_times_1h.append(now)
        dry_run = bool(settings.get("dry_run", False))
        execute_agent_action(dev, f"Auto: {plan['reason']}", plan["action"], plan["args"], dry_run, ml_res["risk_score"])


def check_pending_verifications(now):
    for item in list(pending_verifications):
        elapsed = now - item["ts"]
        if elapsed < 4.0:
            continue
        dmem = device_mem.get(item["device_id"])
        if not dmem:
            continue
        r_hist = [p[1] for p in dmem.get("risk_10m", []) if p[0] > item["ts"]]
        if len(r_hist) >= 1 or elapsed >= 20.0:
            avg_after = round(sum(r_hist[-2:]) / len(r_hist[-2:]), 1) if r_hist else dmem.get("latest_risk", item["risk_before"])
            before = item["risk_before"] or 0.0
            recovered = (before - avg_after) >= 15.0 or (avg_after < 35.0)
            if recovered or elapsed >= 20.0:
                pending_verifications.remove(item)
                with db_lock:
                    conn = get_db()
                    conn.execute(
                        "UPDATE actions SET risk_after=?, recovered=? WHERE id=?",
                        (avg_after, 1 if recovered else 0, item["action_id"]),
                    )
                    conn.commit()
                    conn.close()
                if recovered:
                    sensors.show_lcd_step_event("Step 4: Healed!", "4.System Healed!", f"Risk:{before:.0f}%->{avg_after:.0f}%", duration_sec=8.0)
                log_event(item["device_id"], "action_verification", {
                    "action_id": item["action_id"],
                    "risk_before": before,
                    "risk_after": avg_after,
                    "recovered": bool(recovered),
                })


def poll_one_device(dev, settings):
    dev_id = dev["id"]
    plock = dev_poll_locks.setdefault(dev_id, threading.Lock())
    if not plock.acquire(blocking=False):
        return
    try:
        _poll_one_device_locked(dev, settings)
    finally:
        plock.release()


def _poll_one_device_locked(dev, settings):
    dev_id = dev["id"]
    dmem = device_mem.setdefault(dev_id, {"online": False, "fail_count": 0, "last_full_db_ts": 0.0})
    now = time.time()

    snap = None
    cur_port = int(dev.get("port", 5001))
    ports_to_try = [cur_port] + ([5001, 5002] if dmem.get("fail_count", 0) >= 1 else [])
    for p_try in ports_to_try:
        try:
            resp = http_session.get(
                f"http://{dev['ip']}:{p_try}/api/metrics",
                headers={"X-Agent-Token": dev.get("token") or "OPEN"},
                timeout=1.5,
            )
            if resp.status_code == 200:
                snap = resp.json()
                if p_try != cur_port:
                    dev["port"] = p_try
                    with db_lock:
                        conn = get_db()
                        conn.execute("UPDATE devices SET port=? WHERE id=?", (p_try, dev_id))
                        conn.commit()
                        conn.close()
                    refresh_in_memory_caches()
                break
        except Exception:
            continue

    if not snap:
        dmem["fail_count"] = dmem.get("fail_count", 0) + 1
        if dmem["fail_count"] >= 4 and dmem.get("online", False):
            dmem["online"] = False
            dmem["offline_since"] = now
            log_event(dev_id, "device_offline", {"name": dev["name"], "ip": dev["ip"]})
        return

    try:
        if not dmem.get("online", False):
            dmem["online"] = True
            log_event(dev_id, "device_online", {"name": dev["name"], "ip": dev["ip"]})
            sensors.show_lcd_step_event("Step 1: Online", "1.Agent Online!", f"{dev['name'][:16]}", duration_sec=5.0)
        dmem["fail_count"] = 0
        dmem["last_seen"] = now

        ml_feats = snap.get("ml_features") or {}
        thresh = float(settings.get("alert_threshold", 0.5))
        if ml_feats:
            ml_res = run_ml_inference(ml_feats, thresh)
        else:
            ml_res = {
                "variant": "lite", "level": "Low", "risk_score": 0.0,
                "p_low": 1.0, "p_med": 0.0, "p_high": 0.0, "alert": False, "drivers": []
            }

        if ml_res["level"] == "Low" and snap.get("stress_mode") in (None, "none") and (snap.get("wscript_count") or 0) == 0:
            for s in suggestions.values():
                if s["device_id"] == dev_id and s["status"] == "pending":
                    s["status"] = "resolved"

        chart_buf = dmem.setdefault("chart_20m", deque(maxlen=600))
        fans = snap.get("sensors", {}).get("fans") or []
        eff_temp = snap.get("sensors", {}).get("cpu_temp_c") or pi_sensors_cache.get("ambient_temp_c")
        if not chart_buf or (now - chart_buf[-1]["ts"]) >= 0.8:
            chart_buf.append({
                "ts": snap.get("ts", now),
                "cpu": snap.get("cpu", {}).get("total_percent"),
                "per_core": snap.get("cpu", {}).get("per_core_percent", []),
                "ram": snap.get("memory", {}).get("percent"),
                "swap": snap.get("memory", {}).get("swap_percent"),
                "disk": snap.get("disk", {}).get("system_drive_percent"),
                "read_mbps": snap.get("disk", {}).get("io_totals", {}).get("read_mb_per_sec", 0.0),
                "write_mbps": snap.get("disk", {}).get("io_totals", {}).get("write_mb_per_sec", 0.0),
                "read_iops": snap.get("disk", {}).get("io_totals", {}).get("read_iops", 0.0),
                "write_iops": snap.get("disk", {}).get("io_totals", {}).get("write_iops", 0.0),
                "net": snap.get("network", {}).get("link_utilisation_percent"),
                "net_up_kbps": round((snap.get("network", {}).get("totals", {}).get("bytes_sent_per_sec") or 0.0) / 1024.0, 2),
                "net_down_kbps": round((snap.get("network", {}).get("totals", {}).get("bytes_recv_per_sec") or 0.0) / 1024.0, 2),
                "latency": snap.get("network", {}).get("latency", {}).get("gateway_avg_ms"),
                "packet_loss": snap.get("network", {}).get("latency", {}).get("gateway_loss_pct"),
                "temp": eff_temp,
                "fan_rpm": fans[0]["rpm"] if fans else None,
                "risk_score": ml_res["risk_score"],
                "level": ml_res["level"],
            })

        dmem["latest_snapshot"] = snap
        dmem["latest_ml"] = ml_res
        dmem["latest_risk"] = ml_res["risk_score"]

        # Run rules, forecast, and alert sync every 0.8s (or immediately on High risk / loop.vbs)
        is_urgent = ml_res["level"] == "High" or (snap.get("wscript_count") or 0) > 0
        if is_urgent or not dmem.get("latest_rules") or (now - dmem.get("last_aux_ts", 0.0)) >= 0.8:
            dmem["last_aux_ts"] = now
            recent_pts = [p for p in chart_buf if (now - p["ts"]) <= 300.0]
            slopes = {
                "cpu": calc_series_slope_per_min([(p["ts"], p["cpu"] or 0.0) for p in recent_pts]),
                "ram": calc_series_slope_per_min([(p["ts"], p["ram"] or 0.0) for p in recent_pts]),
                "disk": calc_series_slope_per_min([(p["ts"], p["disk"] or 0.0) for p in recent_pts]),
                "net": calc_series_slope_per_min([(p["ts"], p["net"] or 0.0) for p in recent_pts]),
                "temp": calc_series_slope_per_min([(p["ts"], p["temp"]) for p in recent_pts if p.get("temp") is not None]),
            }
            forecast_res = forecast_upcoming_failure(ml_feats, ml_res, slopes)
            rules_res = evaluate_rules(dev_id, snap, settings, now)
            trend, anomalies = compute_trend_and_anomalies(dev_id, ml_res["risk_score"], snap, now)
            rule_warning = (ml_res["level"] == "Low") and any(r["status"] == "Critical" for r in rules_res)

            dmem["latest_forecast"] = forecast_res
            dmem["latest_rules"] = rules_res
            dmem["latest_trend"] = trend
            dmem["latest_anomalies"] = anomalies
            dmem["rule_warning"] = rule_warning

            sync_alerts(dev_id, dev["name"], snap, ml_res, rules_res, settings, now)
            evaluate_self_healing(dev, snap, ml_res, rules_res, settings, now)

        # Batch DB reading write every 10 seconds to keep SD card I/O fast
        if (now - dmem.get("last_full_db_ts", 0.0)) >= 10.0:
            dmem["last_full_db_ts"] = now
            with db_lock:
                conn = get_db()
                conn.execute(
                    """INSERT INTO readings (device_id, ts, risk_score, level, p_low, p_med, p_high, variant, snapshot_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        dev_id, now, ml_res["risk_score"], ml_res["level"],
                        ml_res["p_low"], ml_res["p_med"], ml_res["p_high"],
                        ml_res["variant"], json.dumps(snap),
                    ),
                )
                conn.commit()
                conn.close()
    except Exception:
        pass


def poller_loop():
    last_pi_sens = 0.0
    last_cache_sync = 0.0
    last_lcd_rot = 0.0
    last_prune = 0.0
    pool = ThreadPoolExecutor(max_workers=8)
    refresh_in_memory_caches()
    while True:
        t0 = time.time()
        settings = cached_settings
        try:
            if t0 - last_cache_sync >= 1.0:
                last_cache_sync = t0
                refresh_in_memory_caches()

            if t0 - last_pi_sens >= 2.0:
                last_pi_sens = t0
                try:
                    pi_sensors_cache.update(sensors.read_all() or {})
                except Exception:
                    pass

            if t0 - last_prune >= 86400.0:
                last_prune = t0
                with db_lock:
                    conn = get_db()
                    conn.execute("DELETE FROM readings WHERE ts < ?", (t0 - 7 * 86400,))
                    conn.commit()
                    conn.close()

            devs = [d for d in cached_devices_list if d.get("monitor")]
            futs = [pool.submit(poll_one_device, d, settings) for d in devs]
            for f in futs:
                try:
                    f.result(timeout=2.0)
                except Exception:
                    pass

            check_pending_verifications(time.time())

            if t0 - last_lcd_rot >= 3.0:
                last_lcd_rot = t0
                lcd_summary = {"has_device": False, "pi_ip": PI_LOCAL_IP, "pi_port": 5000}
                for d in devs:
                    dm = device_mem.get(d["id"], {})
                    if dm.get("online"):
                        ml = dm.get("latest_ml") or {}
                        fc = dm.get("latest_forecast") or {}
                        snap = dm.get("latest_snapshot") or {}
                        drv = ml["drivers"][0]["category"] if ml.get("drivers") else "Normal"
                        if not lcd_summary["has_device"] or ml.get("risk_score", 0) >= lcd_summary.get("risk_score", 0):
                            lcd_summary = {
                                "has_device": True,
                                "pi_ip": PI_LOCAL_IP,
                                "pi_port": 5000,
                                "device_name": d["name"],
                                "level": ml.get("level", "Low"),
                                "risk_score": ml.get("risk_score", 0),
                                "driver": drv,
                                "cpu": snap.get("cpu", {}).get("total_percent", 0),
                                "ram": snap.get("memory", {}).get("percent", 0),
                                "ttf_min": fc.get("predicted_ttf_minutes"),
                            }
                pi_sensors_cache["lcd"] = sensors.update_lcd_auto(lcd_summary)
        except Exception:
            pass

        elapsed = time.time() - t0
        ref_sec = max(0.08, float(settings.get("refresh_ms", 100)) / 1000.0)
        time.sleep(max(0.02, ref_sec - elapsed))


def read_arp_table():
    arp_map = {}
    try:
        out = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=3,
            creationflags=subprocess.CREATE_NO_WINDOW if IS_WIN else 0
        ).stdout
        for line in out.splitlines():
            m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9a-fA-F:-]{17})", line)
            if m:
                arp_map[m.group(1)] = m.group(2).replace("-", ":").upper()
    except Exception:
        pass
    return arp_map


def ping_once(ip_str):
    try:
        cmd = ["ping", "-n", "1", "-w", "350", ip_str] if IS_WIN else ["ping", "-c", "1", "-W", "1", ip_str]
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=1.5,
            creationflags=subprocess.CREATE_NO_WINDOW if IS_WIN else 0
        )
        return "ttl=" in (res.stdout or "").lower()
    except Exception:
        return False


def probe_host_ports(ip_str, ports):
    for p in ports:
        for timeout_val in (1.5, 2.5):
            try:
                r = requests.get(f"http://{ip_str}:{p}/api/hello", timeout=timeout_val)
                if r.status_code == 200:
                    d = r.json()
                    return {
                        "agent_found": True,
                        "port": p,
                        "hostname": d.get("hostname"),
                        "os": d.get("os"),
                        "agent_version": d.get("agent_version"),
                        "token": d.get("token") or "OPEN",
                    }
            except Exception:
                continue
    return None


def auto_pair_discovered_agent(ip_str, port, hostname, os_name, token="OPEN"):
    name = hostname or f"{ip_str}:{port}"
    with db_lock:
        conn = get_db()
        existing = conn.execute("SELECT id FROM devices WHERE ip=?", (ip_str,)).fetchone()
        if existing:
            dev_id = existing["id"]
            conn.execute("UPDATE devices SET name=?, port=?, os=?, monitor=1 WHERE id=?", (name, port, os_name or "Windows", dev_id))
        else:
            cur = conn.execute(
                "INSERT INTO devices (name, ip, port, token, os, monitor, heal_mode, added_ts) VALUES (?, ?, ?, ?, ?, 1, 'Suggest', ?)",
                (name, ip_str, port, token, os_name or "Windows", time.time()),
            )
            dev_id = cur.lastrowid
        conn.commit()
        dev_row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        conn.close()
    refresh_in_memory_caches()
    log_event(dev_id, "device_auto_paired", {"name": name, "ip": ip_str, "port": port, "os": os_name})
    sensors.show_lcd_step_event("Step 1: Paired!", "1.Auto-Paired!", f"{name[:16]}", duration_sec=6.0)
    poll_one_device(dev_row, get_settings())
    return dev_id


def udp_beacon_listener_loop():
    # Listens for UDP broadcast beacons from agent.py on port 50055 and auto-pairs immediately
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", 50055))
        while True:
            try:
                data, addr = sock.recvfrom(2048)
                msg = json.loads(data.decode("utf-8", errors="ignore"))
                if msg.get("sentinel_agent"):
                    ip_str = msg.get("ip") or addr[0]
                    port = int(msg.get("port", 5001))
                    known = any(d["ip"] == ip_str and d["port"] == port for d in cached_devices_list)
                    if not known:
                        auto_pair_discovered_agent(ip_str, port, msg.get("hostname"), msg.get("os"))
            except Exception:
                pass
    except Exception:
        pass


def run_lan_scan(ports):
    try:
        local_ip = get_local_ip()
        net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
        hosts = [str(h) for h in net.hosts()]
        if local_ip in hosts:
            hosts.remove(local_ip)
        hosts.insert(0, local_ip)

        scan_state["total"] = len(hosts)
        scan_state["progress"] = 0

        # Stage 1: Fast ping sweep + ARP table read to find live hosts without flooding TCP sockets
        arp_initial = read_arp_table()
        live_ips = set(arp_initial.keys())
        live_ips.add(local_ip)
        for d in cached_devices_list:
            if d.get("ip"):
                live_ips.add(d["ip"])

        def ping_worker(ip_str):
            if ip_str in live_ips or ping_once(ip_str):
                live_ips.add(ip_str)
            scan_state["progress"] += 1

        with ThreadPoolExecutor(max_workers=48) as ex:
            futs = [ex.submit(ping_worker, h) for h in hosts]
            for f in as_completed(futs):
                pass

        # Stage 2: Probe agent ports ONLY on live hosts (uncongested Wi-Fi, 1.5s-2.5s timeout!)
        arp_map = read_arp_table()
        arp_map.update(arp_initial)
        discovered = []

        for ip_str in sorted(live_ips):
            if not ip_str.startswith(f"{local_ip.rsplit('.', 1)[0]}."):
                continue
            ag = probe_host_ports(ip_str, ports)
            hostname = (ag or {}).get("hostname")
            if not hostname:
                try:
                    hostname = socket.gethostbyaddr(ip_str)[0]
                except Exception:
                    hostname = ip_str
            d = {
                "ip": ip_str,
                "hostname": hostname or ip_str,
                "mac": arp_map.get(ip_str, "Local / N/A" if ip_str == local_ip else "LAN Host"),
                "agent_found": bool(ag),
                "port": ag["port"] if ag else None,
                "os": ag["os"] if ag else None,
                "agent_version": ag["agent_version"] if ag else None,
                "token": ag.get("token", "OPEN") if ag else None,
            }
            if d["agent_found"]:
                dev_id = auto_pair_discovered_agent(d["ip"], d["port"], d["hostname"], d["os"], d.get("token") or "OPEN")
                d["paired_device_id"] = dev_id
                d["status"] = "Auto-Paired & Online"
            else:
                d["paired_device_id"] = None
                d["status"] = "Discovered, no agent"
            discovered.append(d)

        discovered.sort(key=lambda x: (not x["agent_found"], x["ip"]))
        scan_state["results"] = discovered
        scan_state["last_scan_ts"] = time.time()
    finally:
        scan_state["running"] = False


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/state", methods=["GET"])
def api_state():
    settings = cached_settings
    now = time.time()
    devs = cached_devices_list

    dev_cards = []
    toasts = []
    online_cnt = 0
    high_risk_cnt = 0
    upcoming_fail_cnt = 0

    for d in devs:
        dmem = device_mem.get(d["id"], {})
        is_online = bool(dmem.get("online", False)) and (now - dmem.get("last_seen", 0)) < 60.0
        if is_online:
            online_cnt += 1
        snap = dmem.get("latest_snapshot") or {}
        ml = dmem.get("latest_ml") or {"risk_score": 0.0, "level": "Offline" if not is_online else "Low", "drivers": [], "variant": "lite"}
        fc = dmem.get("latest_forecast") or {}
        trend = dmem.get("latest_trend") or {"direction": "Stable", "slope_per_min": 0.0, "eta_to_high_min": None}
        if is_online and ml.get("level") == "High":
            high_risk_cnt += 1
        if is_online and fc.get("will_fail_soon"):
            upcoming_fail_cnt += 1

        for t in list(dmem.get("toasts", [])):
            if (now - t["ts"]) <= 15.0:
                toasts.append(t)

        chart_pts = list(dmem.get("chart_20m", []))[-20:]
        dev_cards.append({
            "id": d["id"],
            "name": d["name"],
            "ip": d["ip"],
            "port": d["port"],
            "os": snap.get("system", {}).get("os_name") or d["os"] or "Windows",
            "monitor": bool(d["monitor"]),
            "heal_mode": d["heal_mode"],
            "online": is_online,
            "stress_mode": snap.get("stress_mode", "none"),
            "last_seen": dmem.get("last_seen"),
            "uptime_seconds": snap.get("system", {}).get("uptime_seconds"),
            "risk_score": ml["risk_score"] if is_online else 0.0,
            "level": ml["level"] if is_online else "Offline",
            "variant": ml.get("variant", "lite"),
            "rule_warning": bool(dmem.get("rule_warning", False)),
            "top_driver": ml["drivers"][0] if ml.get("drivers") else None,
            "trend": trend,
            "forecast": fc,
            "cpu": snap.get("cpu", {}).get("total_percent"),
            "ram": snap.get("memory", {}).get("percent"),
            "disk": snap.get("disk", {}).get("system_drive_percent"),
            "net": snap.get("network", {}).get("link_utilisation_percent"),
            "temp": snap.get("sensors", {}).get("cpu_temp_c") or pi_sensors_cache.get("ambient_temp_c"),
            "sparklines": {
                "cpu": [p.get("cpu") or 0 for p in chart_pts],
                "ram": [p.get("ram") or 0 for p in chart_pts],
                "net": [p.get("net") or 0 for p in chart_pts],
            },
        })

    return jsonify({
        "ts": now,
        "pi_hostname": PI_HOSTNAME,
        "pi_ip": PI_LOCAL_IP,
        "refresh_ms": int(settings.get("refresh_ms", 100)),
        "dry_run": bool(settings.get("dry_run", False)),
        "beep_on_critical": bool(settings.get("beep_on_critical", False)),
        "env_sensors": pi_sensors_cache,
        "summary": {
            "devices_total": len(devs),
            "devices_online": online_cnt,
            "high_risk_count": high_risk_cnt,
            "upcoming_failure_count": upcoming_fail_cnt,
            "active_alerts": cached_db_summary["active_alerts"],
            "critical_alerts": cached_db_summary["critical_alerts"],
            "actions_today": cached_db_summary["actions_today"],
            "audit_valid": cached_db_summary["audit_valid"],
            "audit_blocks": cached_db_summary["audit_blocks"],
        },
        "devices": dev_cards,
        "suggestions": [s for s in suggestions.values() if s["status"] == "pending"],
        "toasts": toasts,
    })


@app.route("/api/predict_whatif", methods=["POST"])
def api_predict_whatif():
    body = request.get_json(silent=True) or {}
    ml_feats = {
        "cpu_usage_percent": float(body.get("cpu_usage_percent", 55.0)),
        "ram_usage_percent": float(body.get("ram_usage_percent", 57.0)),
        "disk_usage_percent": float(body.get("disk_usage_percent", 50.0)),
        "network_usage_percent": float(body.get("network_usage_percent", 43.0)),
        "active_jobs": int(body.get("active_jobs", 6)),
        "idle_time_minutes": float(body.get("idle_time_minutes", 200.0)),
        "power_consumption_watts": float(body["power_consumption_watts"]) if body.get("power_consumption_watts") not in (None, "") else None,
        "temperature_celsius": float(body["temperature_celsius"]) if body.get("temperature_celsius") not in (None, "") else None,
    }
    dht_override = {
        "ambient_temp_c": float(body["dht_temp_c"]) if body.get("dht_temp_c") not in (None, "") else pi_sensors_cache.get("ambient_temp_c"),
        "humidity_percent": float(body["dht_humidity_pct"]) if body.get("dht_humidity_pct") not in (None, "") else pi_sensors_cache.get("humidity_percent"),
        "temp_rate_c_per_min": float(body.get("temp_slope_per_min", 0.0)),
        "humidity_rate_per_min": float(body.get("hum_slope_per_min", 0.0)),
    }
    slopes = {
        "cpu": float(body.get("cpu_slope_per_min", 0.0)),
        "ram": float(body.get("ram_slope_per_min", 0.0)),
        "disk": float(body.get("disk_slope_per_min", 0.0)),
        "net": float(body.get("net_slope_per_min", 0.0)),
        "temp": float(body.get("temp_slope_per_min", 0.0)),
        "hum": float(body.get("hum_slope_per_min", 0.0)),
    }
    settings = get_settings()
    ml_res = run_ml_inference(ml_feats, float(settings.get("alert_threshold", 0.5)))
    if dht_override["ambient_temp_c"] is not None and dht_override["ambient_temp_c"] >= 35.0:
        b = min(18.0, (dht_override["ambient_temp_c"] - 34.0) * 1.8)
        ml_res["risk_score"] = round(min(100.0, ml_res["risk_score"] + b), 1)
    if dht_override["humidity_percent"] is not None and dht_override["humidity_percent"] >= 75.0:
        b = min(15.0, (dht_override["humidity_percent"] - 74.0) * 1.2)
        ml_res["risk_score"] = round(min(100.0, ml_res["risk_score"] + b), 1)
    if ml_res["risk_score"] >= 70.0:
        ml_res["level"] = "High"
    elif ml_res["risk_score"] >= 38.0 and ml_res["level"] == "Low":
        ml_res["level"] = "Medium"

    forecast = forecast_upcoming_failure(ml_feats, ml_res, slopes, dht_override=dht_override, is_whatif=True)
    return jsonify({"ok": True, "ml": ml_res, "forecast": forecast})


@app.route("/api/pi/dht", methods=["POST"])
def api_pi_dht():
    body = request.get_json(silent=True) or {}
    res = sensors.configure_dht(
        pin_name=body.get("pin_name"),
        sensor_type=body.get("sensor_type"),
        simulated=body.get("simulated"),
        sim_temp_c=body.get("sim_temp_c"),
        sim_humidity_pct=body.get("sim_humidity_pct"),
    )
    pi_sensors_cache.update(sensors.read_all())
    return jsonify({"ok": True, "dht": res, "env_sensors": pi_sensors_cache})


@app.route("/api/pi/lcd", methods=["POST"])
def api_pi_lcd():
    body = request.get_json(silent=True) or {}
    st = sensors.control_lcd(
        mode=body.get("mode"),
        line1=body.get("line1"),
        line2=body.get("line2"),
        backlight=body.get("backlight"),
        blink=bool(body.get("blink", False)),
    )
    pi_sensors_cache["lcd"] = st
    return jsonify({"ok": True, "lcd": st})


@app.route("/api/scan", methods=["POST"])
def api_scan():
    if scan_state["running"]:
        return jsonify({"ok": True, "message": "Scan already in progress"})
    settings = get_settings()
    ports_str = str(settings.get("probe_ports", "5001,5002,5003,5004,5005"))
    ports = [int(p.strip()) for p in ports_str.split(",") if p.strip().isdigit()] or [5001, 5002]
    scan_state["running"] = True
    scan_state["progress"] = 0
    t = threading.Thread(target=run_lan_scan, args=(ports,), daemon=True)
    t.start()
    return jsonify({"ok": True, "message": "LAN scan started"})


@app.route("/api/scan/status", methods=["GET"])
def api_scan_status():
    return jsonify(scan_state)


@app.route("/api/devices", methods=["POST"])
def api_add_device():
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip", "")).strip()
    port = int(body.get("port", 5001))
    token = str(body.get("token", "")).strip() or "OPEN"
    name = str(body.get("name", "")).strip()
    heal_mode = str(body.get("heal_mode", "Suggest"))

    if not ip:
        return jsonify({"ok": False, "error": "IP address is required"}), 400

    # Auto-detect port if default port doesn't respond
    snap = None
    for p_try in ([port] + [p for p in (5001, 5002, 5003) if p != port]):
        try:
            r = requests.get(f"http://{ip}:{p_try}/api/metrics", headers={"X-Agent-Token": token}, timeout=4.0)
            if r.status_code == 200:
                port = p_try
                snap = r.json()
                break
        except Exception:
            continue

    if not snap:
        return jsonify({"ok": False, "error": f"Could not connect to agent at {ip}:{port}. Make sure agent.py is running."}), 400

    sys_info = snap.get("system", {})
    os_name = f"{sys_info.get('os_name', 'OS')} {sys_info.get('os_release', '')}".strip()
    if not name:
        name = sys_info.get("hostname") or f"{ip}:{port}"

    with db_lock:
        conn = get_db()
        existing = conn.execute("SELECT id FROM devices WHERE ip=? AND port=?", (ip, port)).fetchone()
        if existing:
            dev_id = existing["id"]
            conn.execute(
                "UPDATE devices SET name=?, token=?, os=?, monitor=1, heal_mode=? WHERE id=?",
                (name, token, os_name, heal_mode, dev_id),
            )
        else:
            cur = conn.execute(
                "INSERT INTO devices (name, ip, port, token, os, monitor, heal_mode, added_ts) VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
                (name, ip, port, token, os_name, heal_mode, time.time()),
            )
            dev_id = cur.lastrowid
        conn.commit()
        dev_row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        conn.close()

    log_event(dev_id, "device_paired", {"name": name, "ip": ip, "port": port, "os": os_name})
    refresh_in_memory_caches()
    sensors.show_lcd_step_event("Step 1: Paired!", "1.Agent Paired!", f"{name[:16]}", duration_sec=6.0)
    poll_one_device(dev_row, get_settings())
    return jsonify({"ok": True, "device_id": dev_id, "name": name, "os": os_name})


@app.route("/api/devices/<int:dev_id>", methods=["PATCH", "DELETE", "GET"])
def api_device_detail(dev_id):
    if request.method == "DELETE":
        with db_lock:
            conn = get_db()
            dev = conn.execute("SELECT name, ip, port FROM devices WHERE id=?", (dev_id,)).fetchone()
            conn.execute("DELETE FROM devices WHERE id=?", (dev_id,))
            conn.execute("DELETE FROM alerts WHERE device_id=?", (dev_id,))
            conn.commit()
            conn.close()
        device_mem.pop(dev_id, None)
        refresh_in_memory_caches()
        if dev:
            log_event(dev_id, "device_removed", {"name": dev["name"], "ip": dev["ip"], "port": dev["port"]})
        return jsonify({"ok": True})

    if request.method == "PATCH":
        body = request.get_json(silent=True) or {}
        with db_lock:
            conn = get_db()
            if "monitor" in body:
                conn.execute("UPDATE devices SET monitor=? WHERE id=?", (1 if body["monitor"] else 0, dev_id))
            if "name" in body and str(body["name"]).strip():
                conn.execute("UPDATE devices SET name=? WHERE id=?", (str(body["name"]).strip(), dev_id))
            if "heal_mode" in body and body["heal_mode"] in ("Off", "Suggest", "Auto"):
                conn.execute("UPDATE devices SET heal_mode=? WHERE id=?", (body["heal_mode"], dev_id))
            conn.commit()
            conn.close()
        refresh_in_memory_caches()
        log_event(dev_id, "device_updated", body)
        return jsonify({"ok": True})

    dev = next((d for d in cached_devices_list if d["id"] == dev_id), None)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404

    settings = cached_settings
    dmem = device_mem.get(dev_id, {})
    now = time.time()
    if (now - dmem.get("last_acts_fetch_ts", 0.0)) >= 2.0 or "cached_acts" not in dmem:
        dmem["last_acts_fetch_ts"] = now
        with db_lock:
            conn = get_db()
            dmem["cached_acts"] = [dict(r) for r in conn.execute("SELECT * FROM actions WHERE device_id=? ORDER BY ts DESC LIMIT 25", (dev_id,)).fetchall()]
            conn.close()
    acts = dmem.get("cached_acts", [])

    is_online = bool(dmem.get("online", False)) and (now - dmem.get("last_seen", 0)) < 60.0
    act_times_1h = [t for t in dmem.get("auto_action_times", []) if (now - t) <= 3600.0]

    return jsonify({
        "ok": True,
        "device": dict(dev),
        "online": is_online,
        "last_seen": dmem.get("last_seen"),
        "snapshot": dmem.get("latest_snapshot") or {},
        "ml": dmem.get("latest_ml") or {},
        "forecast": dmem.get("latest_forecast") or {},
        "rule_warning": bool(dmem.get("rule_warning", False)),
        "trend": dmem.get("latest_trend") or {},
        "anomalies": dmem.get("latest_anomalies") or [],
        "rules": dmem.get("latest_rules") or [],
        "actions": acts,
        "suggestions": [s for s in suggestions.values() if s["device_id"] == dev_id and s["status"] == "pending"],
        "healing_limits": {
            "cooldown_seconds": settings.get("cooldown_seconds", 30),
            "max_per_hour": settings.get("max_actions_per_hour", 20),
            "used_last_hour": len(act_times_1h),
            "dry_run": bool(settings.get("dry_run", False)),
        },
    })


@app.route("/api/devices/<int:dev_id>/history", methods=["GET"])
def api_device_history(dev_id):
    mins = float(request.args.get("minutes", 15))
    cutoff = time.time() - mins * 60.0
    dmem = device_mem.get(dev_id, {})
    mem_pts = [p for p in dmem.get("chart_20m", []) if p["ts"] >= cutoff]
    if mins <= 20 and mem_pts:
        return jsonify({"ok": True, "history": mem_pts})

    with db_lock:
        conn = get_db()
        rows = conn.execute(
            "SELECT ts, risk_score, level, snapshot_json FROM readings WHERE device_id=? AND ts>=? ORDER BY ts ASC",
            (dev_id, cutoff),
        ).fetchall()
        conn.close()
    res = []
    for r in rows:
        snap = json.loads(r["snapshot_json"]) if r["snapshot_json"] else {}
        res.append({
            "ts": r["ts"],
            "risk_score": r["risk_score"],
            "level": r["level"],
            "cpu": snap.get("cpu", {}).get("total_percent"),
            "ram": snap.get("memory", {}).get("percent"),
            "disk": snap.get("disk", {}).get("system_drive_percent"),
            "net": snap.get("network", {}).get("link_utilisation_percent"),
            "temp": snap.get("sensors", {}).get("cpu_temp_c"),
        })
    return jsonify({"ok": True, "history": res if res else mem_pts})


def get_device_with_token(dev_id):
    with db_lock:
        conn = get_db()
        r = conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
        conn.close()
    return dict(r) if r else None


@app.route("/api/devices/<int:dev_id>/stress", methods=["POST"])
def api_device_stress(dev_id):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    body = request.get_json(silent=True) or {}
    mode = str(body.get("mode", "cpu_overload"))
    try:
        r = requests.post(
            f"http://{dev['ip']}:{dev['port']}/api/stress",
            json={"mode": mode},
            headers={"X-Agent-Token": dev.get("token") or "OPEN"},
            timeout=4.0,
        )
        res = r.json()
        if mode not in ("stop", "none", "reset"):
            sensors.show_lcd_step_event("Step 2: Stress!", f"Load:{mode[:11]}", f"On {dev['name'][:12]}", duration_sec=6.0)
        else:
            sensors.show_lcd_step_event("Step 4: Normal", "Load Stopped", f"{dev['name'][:12]} OK", duration_sec=5.0)
        poll_one_device(dev, get_settings())
        return jsonify(res), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/processes", methods=["GET"])
def api_proxy_processes(dev_id):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    sort_by = request.args.get("sort", "cpu")
    n = request.args.get("n", "0")
    try:
        r = requests.get(
            f"http://{dev['ip']}:{dev['port']}/api/processes?sort={sort_by}&n={n}",
            headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=5.0
        )
        if r.status_code == 200:
            dmem = device_mem.setdefault(dev_id, {})
            dmem["online"] = True
            dmem["last_seen"] = time.time()
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/process/<int:pid>", methods=["GET"])
def api_proxy_process_detail(dev_id, pid):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    try:
        r = requests.get(
            f"http://{dev['ip']}:{dev['port']}/api/process/{pid}",
            headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=4.0
        )
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/process/<int:pid>/history", methods=["GET"])
def api_proxy_process_history(dev_id, pid):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    mins = request.args.get("minutes", "10")
    try:
        r = requests.get(
            f"http://{dev['ip']}:{dev['port']}/api/process/{pid}/history?minutes={mins}",
            headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=4.0
        )
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/process_events", methods=["GET"])
def api_proxy_process_events(dev_id):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    since = request.args.get("since", "0")
    try:
        r = requests.get(
            f"http://{dev['ip']}:{dev['port']}/api/process_events?since={since}",
            headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=3.5
        )
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/services", methods=["GET"])
def api_proxy_services(dev_id):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    try:
        r = requests.get(
            f"http://{dev['ip']}:{dev['port']}/api/services",
            headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=4.0
        )
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/process_config", methods=["GET", "POST"])
def api_proxy_process_config(dev_id):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    try:
        if request.method == "GET":
            r = requests.get(f"http://{dev['ip']}:{dev['port']}/api/config", headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=3.5)
        else:
            r = requests.post(
                f"http://{dev['ip']}:{dev['port']}/api/config",
                json=request.get_json(silent=True) or {},
                headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=3.5
            )
        return jsonify(r.json()), r.status_code
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 502


@app.route("/api/devices/<int:dev_id>/action", methods=["POST"])
def api_device_action(dev_id):
    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    body = request.get_json(silent=True) or {}
    action = body.get("action")
    args = body.get("args") or {}
    for k in ("pid", "name", "create_time", "level", "delay_seconds"):
        if k in body and k not in args:
            args[k] = body[k]
    settings = get_settings()
    dry_run = body.get("dry_run")
    if dry_run is None:
        dry_run = bool(settings.get("dry_run", False))
    trigger = body.get("trigger") or "Manual user action"
    dmem = device_mem.get(dev_id, {})
    risk_before = dmem.get("latest_risk", 0.0)
    reply, _ = execute_agent_action(dev, trigger, action, args, bool(dry_run), risk_before)
    poll_one_device(dev, settings)
    return jsonify(reply)


@app.route("/api/devices/<int:dev_id>/approve/<suggestion_id>", methods=["POST"])
def api_approve_suggestion(dev_id, suggestion_id):
    sug = suggestions.get(suggestion_id)
    if not sug or sug["device_id"] != dev_id:
        return jsonify({"ok": False, "error": "Suggestion not found"}), 404
    body = request.get_json(silent=True) or {}
    if body.get("dismiss"):
        sug["status"] = "dismissed"
        log_event(dev_id, "suggestion_dismissed", {"suggestion_id": suggestion_id})
        return jsonify({"ok": True, "status": "dismissed"})

    dev = get_device_with_token(dev_id)
    if not dev:
        return jsonify({"ok": False, "error": "Device not found"}), 404
    settings = get_settings()
    dry_run = body.get("dry_run")
    if dry_run is None:
        dry_run = bool(settings.get("dry_run", False))
    sug["status"] = "approved"
    log_event(dev_id, "action_approved", {"suggestion_id": suggestion_id, "action": sug["action"], "dry_run": bool(dry_run)})
    reply, _ = execute_agent_action(dev, f"Approved: {sug['reason']}", sug["action"], sug["args"], bool(dry_run), sug["risk_before"])
    poll_one_device(dev, settings)
    return jsonify(reply)


@app.route("/api/devices/<int:dev_id>/ignore", methods=["POST"])
def api_ignore_process(dev_id):
    body = request.get_json(silent=True) or {}
    pname = str(body.get("name", "")).strip()
    remove = bool(body.get("remove", False))
    if not pname:
        return jsonify({"ok": False, "error": "Process name required"}), 400
    settings = get_settings()
    ig = list(settings.get("ignored_processes") or [])
    if remove:
        ig = [x for x in ig if x.lower() != pname.lower()]
    elif pname.lower() not in [x.lower() for x in ig]:
        ig.append(pname)
    update_settings({"ignored_processes": ig})

    dev = get_device_with_token(dev_id)
    if dev:
        try:
            requests.post(
                f"http://{dev['ip']}:{dev['port']}/api/config",
                json={"ignored_processes": ig},
                headers={"X-Agent-Token": dev.get("token") or "OPEN"}, timeout=2.0
            )
        except Exception:
            pass
    return jsonify({"ok": True, "ignored_processes": ig})


@app.route("/api/devices/<int:dev_id>/metric_keys", methods=["GET"])
def api_metric_keys(dev_id):
    dmem = device_mem.get(dev_id, {})
    snap = dmem.get("latest_snapshot") or {}
    keys = flatten_metric_keys(snap)
    return jsonify({"ok": True, "keys": keys})


@app.route("/api/actions", methods=["GET"])
def api_actions():
    dev_id = request.args.get("device_id")
    with db_lock:
        conn = get_db()
        if dev_id:
            rows = [dict(r) for r in conn.execute("SELECT * FROM actions WHERE device_id=? ORDER BY ts DESC LIMIT 100", (int(dev_id),)).fetchall()]
        else:
            rows = [dict(r) for r in conn.execute("SELECT * FROM actions ORDER BY ts DESC LIMIT 100").fetchall()]
        conn.close()
    return jsonify({"ok": True, "actions": rows})


@app.route("/api/alerts", methods=["GET"])
def api_get_alerts():
    dev_id = request.args.get("device_id")
    state = request.args.get("state", "active")
    now = time.time()
    with db_lock:
        conn = get_db()
        dev_names = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM devices").fetchall()}
        q = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if dev_id:
            q += " AND device_id=?"
            params.append(int(dev_id))
        if state == "active":
            q += " AND resolved_ts IS NULL AND snoozed_until < ?"
            params.append(now)
        elif state == "resolved":
            q += " AND resolved_ts IS NOT NULL AND resolved_ts >= ?"
            params.append(now - 86400)
        elif state == "snoozed":
            q += " AND resolved_ts IS NULL AND snoozed_until >= ?"
            params.append(now)
        q += " ORDER BY last_seen DESC LIMIT 200"
        rows = [dict(r) for r in conn.execute(q, params).fetchall()]
        conn.close()
    for r in rows:
        r["device_name"] = dev_names.get(r["device_id"], f"Device #{r['device_id']}")
        r["since_seconds"] = max(0, int((r["resolved_ts"] or now) - r["first_seen"]))
    return jsonify({"ok": True, "alerts": rows})


@app.route("/api/alerts/<path:alert_id>/ack", methods=["POST"])
def api_ack_alert(alert_id):
    with db_lock:
        conn = get_db()
        conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        conn.commit()
        conn.close()
    return jsonify({"ok": True})


@app.route("/api/alerts/<path:alert_id>/snooze", methods=["POST"])
def api_snooze_alert(alert_id):
    body = request.get_json(silent=True) or {}
    mins = float(body.get("minutes", 60))
    until = time.time() + mins * 60.0
    with db_lock:
        conn = get_db()
        conn.execute("UPDATE alerts SET snoozed_until=? WHERE id=?", (until, alert_id))
        conn.commit()
        conn.close()
    return jsonify({"ok": True, "snoozed_until": until})


@app.route("/api/rules", methods=["GET", "POST"])
def api_rules():
    if request.method == "GET":
        settings = get_settings()
        with db_lock:
            conn = get_db()
            c_rows = [dict(r) for r in conn.execute("SELECT * FROM custom_rules ORDER BY id ASC").fetchall()]
            conn.close()
        return jsonify({
            "ok": True,
            "starter_rules": STARTER_RULES,
            "rule_overrides": settings.get("rule_overrides") or {},
            "custom_rules": c_rows,
        })

    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()
    metric_path = str(body.get("metric_path", "")).strip()
    op = str(body.get("op", ">=")).strip()
    if not name or not metric_path or op not in (">=", "<=", "==", "!="):
        return jsonify({"ok": False, "error": "Invalid custom rule fields"}), 400
    warn = float(body["warn"]) if body.get("warn") not in (None, "") else None
    crit = float(body["crit"]) if body.get("crit") not in (None, "") else None
    for_sec = int(body.get("for_seconds") or 0)

    with db_lock:
        conn = get_db()
        cur = conn.execute(
            "INSERT INTO custom_rules (name, metric_path, op, warn, crit, for_seconds, enabled) VALUES (?, ?, ?, ?, ?, ?, 1)",
            (name, metric_path, op, warn, crit, for_sec),
        )
        rid = cur.lastrowid
        conn.commit()
        conn.close()
    log_event(0, "custom_rule_created", {"id": rid, "name": name, "metric_path": metric_path, "op": op, "warn": warn, "crit": crit})
    return jsonify({"ok": True, "id": rid})


@app.route("/api/rules/<int:rule_id>", methods=["PATCH", "DELETE"])
def api_rule_item(rule_id):
    if request.method == "DELETE":
        with db_lock:
            conn = get_db()
            conn.execute("DELETE FROM custom_rules WHERE id=?", (rule_id,))
            conn.commit()
            conn.close()
        return jsonify({"ok": True})

    body = request.get_json(silent=True) or {}
    with db_lock:
        conn = get_db()
        if "enabled" in body:
            conn.execute("UPDATE custom_rules SET enabled=? WHERE id=?", (1 if body["enabled"] else 0, rule_id))
        conn.commit()
        conn.close()
    return jsonify({"ok": True})


@app.route("/api/audit", methods=["GET"])
def api_audit():
    with db_lock:
        conn = get_db()
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY idx DESC LIMIT 200").fetchall()]
        conn.close()
    return jsonify({"ok": True, "blocks": rows, "verification": verify_audit_chain()})


@app.route("/api/audit/verify", methods=["GET"])
def api_audit_verify():
    return jsonify(verify_audit_chain())


@app.route("/api/audit/tamper", methods=["POST"])
def api_audit_tamper():
    body = request.get_json(silent=True) or {}
    restore = bool(body.get("restore", False))
    settings = get_settings()

    with db_lock:
        conn = get_db()
        if restore:
            bk = settings.get("tamper_backup")
            if bk:
                conn.execute("UPDATE audit SET payload=? WHERE idx=?", (bk["payload"], bk["idx"]))
                conn.commit()
                conn.close()
                update_settings({"tamper_backup": None})
                return jsonify({"ok": True, "restored": True, "verification": verify_audit_chain()})
            conn.close()
            return jsonify({"ok": False, "error": "No tamper backup found"})

        target = conn.execute("SELECT idx, payload FROM audit ORDER BY idx DESC LIMIT 1").fetchone()
        if not target:
            conn.close()
            return jsonify({"ok": False, "error": "Audit chain is empty"})
        idx = target["idx"]
        orig_payload = target["payload"]
        tampered = json.dumps({"TAMPERED_DEMO": True, "note": "Modified payload without updating hash chain"})
        conn.execute("UPDATE audit SET payload=? WHERE idx=?", (tampered, idx))
        conn.commit()
        conn.close()

    update_settings({"tamper_backup": {"idx": idx, "payload": orig_payload}})
    return jsonify({"ok": True, "tampered_index": idx, "verification": verify_audit_chain()})


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "GET":
        s = get_settings()
        s.pop("tamper_backup", None)
        return jsonify({"ok": True, "settings": s})

    body = request.get_json(silent=True) or {}
    if body.get("reset_data"):
        with db_lock:
            conn = get_db()
            conn.execute("DELETE FROM readings")
            conn.execute("DELETE FROM actions")
            conn.execute("DELETE FROM alerts")
            conn.execute("DELETE FROM audit")
            conn.commit()
            conn.close()
        for dmem in device_mem.values():
            dmem.get("chart_20m", deque()).clear()
        log_event(0, "data_reset", {"by": "user"})
        return jsonify({"ok": True, "message": "Cleared historical readings, alerts, and actions"})

    allowed = {
        "refresh_ms", "poll_interval", "alert_threshold", "probe_ports", "dry_run",
        "cooldown_seconds", "max_actions_per_hour", "beep_on_critical",
        "critical_services", "ignored_processes", "rule_overrides"
    }
    to_save = {k: v for k, v in body.items() if k in allowed}
    if to_save:
        update_settings(to_save)
        log_event(0, "settings_changed", to_save)
    return jsonify({"ok": True, "settings": get_settings()})


@app.route("/api/pi", methods=["GET"])
def api_pi():
    cpu_pct = psutil.cpu_percent(interval=None)
    vm = psutil.virtual_memory()
    uptime_s = int(time.time() - psutil.boot_time())
    pi_temp = None
    try:
        st = psutil.sensors_temperatures() or {}
        for entries in st.values():
            for e in entries:
                if e.current is not None:
                    pi_temp = round(e.current, 1)
                    break
    except Exception:
        pass
    try:
        load_avg = [round(x, 2) for x in psutil.getloadavg()]
    except Exception:
        load_avg = [0.0, 0.0, 0.0]

    return jsonify({
        "ok": True,
        "hostname": socket.gethostname(),
        "ip": get_local_ip(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_percent": round(cpu_pct, 1),
        "ram_percent": round(vm.percent, 1),
        "cpu_temp_c": pi_temp,
        "load_avg": load_avg,
        "uptime_seconds": uptime_s,
        "env_sensors": pi_sensors_cache,
    })


if __name__ == "__main__":
    init_db()
    refresh_in_memory_caches()
    pi_ip = PI_LOCAL_IP
    sensors.show_lcd_step_event("Step 1: Booted", "Pi Dashboard IP:", f"{pi_ip}:5000", duration_sec=10.0)
    log_event(0, "controller_started", {"hostname": PI_HOSTNAME, "ip": pi_ip})
    t_poll = threading.Thread(target=poller_loop, daemon=True)
    t_udp = threading.Thread(target=udp_beacon_listener_loop, daemon=True)
    t_poll.start()
    t_udp.start()
    print("=" * 60)
    print(f" Raspberry Pi Predictive Self-Healing Dashboard (100ms Engine)")
    print(f" URL: http://{pi_ip}:5000")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, threaded=True, use_reloader=False)
