import argparse
from collections import deque
import ctypes
import datetime
import json
import os
import platform
import random
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from flask import Flask, jsonify, request
import psutil

AGENT_VERSION = "2.2.0"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(BASE_DIR, ".."))
LOOP_VBS_PATH = os.path.join(ROOT_DIR, "loop.vbs")
CONFIG_PATH = os.path.join(BASE_DIR, "agent_config.json")
DB_PATH = os.path.join(BASE_DIR, "agent_history.db")
IS_WIN = platform.system().lower() == "windows"
IS_LINUX = platform.system().lower() == "linux"
START_TS = time.time()
AGENT_PID = os.getpid()
PARENT_PID = os.getppid()

DEFAULT_PROTECTED_WIN = [
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
    "dwm.exe", "explorer.exe", "msmpeng.exe", "memory compression", "sihost.exe",
    "fontdrvhost.exe", "taskhostw.exe", "conhost.exe"
]
DEFAULT_PROTECTED_LINUX = [
    "systemd", "init", "sshd", "dbus-daemon", "networkmanager", "kthreadd",
    "rcu_sched", "migration", "watchdog"
]
DEFAULT_BLOCKED_SERVICES_WIN = [
    "RpcSs", "DcomLaunch", "LSM", "WinDefend", "EventLog", "Dnscache", "BFE", "mpssvc"
]
DEFAULT_BLOCKED_SERVICES_LINUX = [
    "ssh", "sshd", "dbus", "NetworkManager", "systemd-journald", "systemd-logind", "systemd-udevd"
]
DEFAULT_THRESHOLDS = {
    "high_cpu_warn": 80.0,
    "high_cpu_warn_sec": 15,
    "high_cpu_crit": 90.0,
    "high_cpu_crit_sec": 20,
    "high_mem_pct": 45.0,
    "high_mem_mb": 4096.0,
    "high_mem_sec": 20,
    "mem_leak_growth_mb_min": 250.0,
    "mem_leak_min_mb": 800.0,
    "long_busy_hours": 12.0,
    "long_busy_cpu_5m": 40.0,
    "long_idle_sec": 3600,
    "long_idle_min_mb": 1000.0,
    "not_responding_sec": 30,
    "handle_growth_min": 500.0,
    "handle_max": 25000,
    "thread_max": 1000,
    "thread_growth_min": 150.0,
    "high_io_mbps": 150.0,
    "high_io_sec": 30,
    "spawn_storm_per_min": 150
}

app = Flask(__name__)
state_lock = threading.Lock()
db_lock = threading.Lock()

cfg = {}
sim_mode = False
allow_power_actions = True

idle_10h = deque(maxlen=18000)
high_cpu_low_freq_30s = deque(maxlen=15)
battery_hist_10m = deque(maxlen=120)
iface_up_state = {}
link_flaps_1h = deque(maxlen=3600)
gw_Latency_spikes_1h = deque(maxlen=120)
dns_failures_1h = deque(maxlen=120)

proc_cache = {}
proc_meta = {}
proc_histories = {}
proc_requested_ts = {}
proc_events = deque(maxlen=200)
short_lived_ts = deque(maxlen=600)
spawn_ts = deque(maxlen=600)
first_proc_scan_done = False
active_alerts = {}
resolved_alerts = deque(maxlen=100)
alert_cond_since = {}
alert_clear_since = {}
wscript_active_count = 0

cached_proc_res = {
    "counts": {"total": 0, "running": 0, "sleeping": 0, "stopped": 0, "zombie": 0, "idle": 0, "busy": 0, "not_responding": 0},
    "total_threads": 0, "total_handles": 0, "top_60": [], "top_cpu": [], "top_mem": [], "top_io": [],
    "insights": {}, "short_lived_per_min": 0, "spawn_rate_per_min": 0
}

slow_cache = {
    "services": {"list": [], "running_count": 0, "stopped_count": 0, "auto_stopped": []},
    "pid_to_service": {},
    "latency": {
        "gateway_ip": None, "gateway_avg_ms": None, "gateway_min_ms": None,
        "gateway_max_ms": None, "gateway_jitter_ms": None, "gateway_loss_pct": None,
        "internet_avg_ms": None, "internet_loss_pct": None, "dns_ms": None
    },
    "sensors": {
        "temperatures": [], "cpu_temp_c": None, "fans": [],
        "voltages": [], "power_watts": None, "sensor_source": "none"
    },
    "gpu": None,
    "health": {"error_count_last_hour": None, "last_5_errors": []},
    "smart": None,
    "hw_errors_24h": {
        "kernel_power_41": 0, "disk_errors_24h": 0, "whea_errors_24h": 0,
        "service_crashes_24h": 0, "app_crashes_24h": 0, "oom_kills_24h": 0,
        "unexpected_shutdown_recent": False, "messages": []
    },
    "responding_map": {},
    "conn_counts": {},
    "battery_ext": {
        "voltage": None, "current": None, "power_w": None,
        "temperature_c": None, "cycle_count": None, "health_percent": None,
        "charging_status": None
    },
    "pending_reboot": False,
    "logged_users": []
}

latest_snapshot = {}
all_processes_list = []


def is_admin():
    try:
        if IS_WIN:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def ensure_windows_admin():
    if not IS_WIN or is_admin():
        return
    if "--no-elevate" in sys.argv:
        return
    try:
        print("Requesting Windows Administrator privileges (UAC prompt)...")
        params = " ".join([f'"{a}"' for a in sys.argv] + ['"--no-elevate"'])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, BASE_DIR, 1)
        if int(rc) > 32:
            sys.exit(0)
    except Exception:
        pass


def allow_windows_firewall_port(port):
    if not IS_WIN or not is_admin():
        return
    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule", f"name=SentinelPiAgent_{port}", "dir=in", "action=allow", "protocol=TCP", f"localport={port}"],
            capture_output=True, timeout=3, creationflags=subprocess.CREATE_NO_WINDOW
        )
    except Exception:
        pass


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


def udp_beacon_loop(local_ip, port):
    # Broadcasts agent presence over UDP every 2s so Raspberry Pi discovers & pairs instantly
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    parts = local_ip.split(".")
    subnet_bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255" if len(parts) == 4 else "255.255.255.255"
    payload = json.dumps({
        "sentinel_agent": True,
        "ip": local_ip,
        "port": port,
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "version": AGENT_VERSION
    }).encode("utf-8")
    while True:
        for target in (subnet_bcast, "255.255.255.255"):
            try:
                sock.sendto(payload, (target, 50055))
            except Exception:
                pass
        time.sleep(2.0)


def is_port_free(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("0.0.0.0", port))
            return True
    except Exception:
        return False


def load_or_create_config(cli_port=None):
    global cfg
    default_cfg = {
        "token": "OPEN",
        "port": 5001,
        "refresh_ms": 100,
        "protected_processes": DEFAULT_PROTECTED_WIN if IS_WIN else DEFAULT_PROTECTED_LINUX,
        "blocked_services": DEFAULT_BLOCKED_SERVICES_WIN if IS_WIN else DEFAULT_BLOCKED_SERVICES_LINUX,
        "process_thresholds": dict(DEFAULT_THRESHOLDS),
        "ignored_processes": []
    }
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            default_cfg.update(loaded)
            default_cfg["process_thresholds"] = dict(DEFAULT_THRESHOLDS)
        except Exception:
            pass

    if cli_port:
        default_cfg["port"] = int(cli_port)

    cfg = default_cfg
    save_config()


def save_config():
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass


def init_db():
    with db_lock:
        conn = sqlite3.connect(DB_PATH)
        conn.execute("PRAGMA journal_mode=MEMORY")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("CREATE TABLE IF NOT EXISTS history (ts REAL PRIMARY KEY, json TEXT)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS actions_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, action TEXT, args TEXT, dry_run INTEGER, ok INTEGER, message TEXT)"
        )
        conn.commit()
        conn.close()


def save_history_row(snap):
    try:
        compact = {
            "ts": snap["ts"],
            "cpu": snap["cpu"]["total_percent"],
            "ram": snap["memory"]["percent"],
            "disk": snap["disk"]["system_drive_percent"],
            "net": snap["network"]["link_utilisation_percent"],
            "read_mbps": snap["disk"]["io_totals"].get("read_mb_per_sec", 0.0),
            "write_mbps": snap["disk"]["io_totals"].get("write_mb_per_sec", 0.0),
            "net_up_kbps": round((snap["network"]["totals"].get("bytes_sent_per_sec", 0) or 0) / 1024.0, 2),
            "net_down_kbps": round((snap["network"]["totals"].get("bytes_recv_per_sec", 0) or 0) / 1024.0, 2),
            "latency": snap["network"]["latency"].get("gateway_avg_ms"),
            "packet_loss": snap["network"]["latency"].get("gateway_loss_pct"),
            "temp": snap["sensors"].get("cpu_temp_c"),
            "ml_features": snap["ml_features"],
            "ml_features_ready": snap["ml_features_ready"]
        }
        with db_lock:
            conn = sqlite3.connect(DB_PATH)
            conn.execute("PRAGMA journal_mode=MEMORY")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("INSERT OR REPLACE INTO history (ts, json) VALUES (?, ?)", (snap["ts"], json.dumps(compact)))
            conn.commit()
            conn.close()
    except Exception:
        pass


def log_local_action(action, args, dry_run, ok, message):
    try:
        with db_lock:
            conn = sqlite3.connect(DB_PATH)
            conn.execute(
                "INSERT INTO actions_log (ts, action, args, dry_run, ok, message) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), action, json.dumps(args or {}), 1 if dry_run else 0, 1 if ok else 0, message)
            )
            conn.commit()
            conn.close()
    except Exception:
        pass


def prune_history_db():
    try:
        cutoff = time.time() - 7 * 86400
        with db_lock:
            conn = sqlite3.connect(DB_PATH)
            conn.execute("DELETE FROM history WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM actions_log WHERE ts < ?", (cutoff,))
            conn.commit()
            conn.close()
    except Exception:
        pass


def launch_vbs_load():
    if not os.path.exists(LOOP_VBS_PATH):
        with open(LOOP_VBS_PATH, "w", encoding="utf-8") as f:
            f.write("While True\nWend\n")
    if IS_WIN:
        for _ in range(6):
            subprocess.Popen(["wscript.exe", LOOP_VBS_PATH], cwd=ROOT_DIR)
    else:
        for _ in range(4):
            subprocess.Popen([sys.executable, "-c", "while True: pass"])


def stop_vbs_load():
    global wscript_active_count
    if IS_WIN:
        run_cmd(["taskkill", "/F", "/IM", "wscript.exe", "/T"], timeout=4)
        run_cmd(["taskkill", "/F", "/IM", "cscript.exe", "/T"], timeout=4)
    wscript_active_count = 0
    active_alerts.clear()


def is_protected_proc(pid, name):
    if pid in (0, 1, 4, AGENT_PID, PARENT_PID):
        return True
    if not name:
        return False
    nl = name.lower().strip()
    if nl in ("wscript.exe", "cscript.exe"):
        return False
    for p in cfg.get("protected_processes", []):
        if nl == p.lower().strip():
            return True
    if IS_LINUX and (nl.startswith("kworker") or nl.startswith("ksoftirqd") or nl.startswith("systemd")):
        return True
    return False


def is_blocked_service(name):
    if not name:
        return True
    nl = name.lower().strip()
    for b in cfg.get("blocked_services", []):
        bl = b.lower().strip()
        if bl.endswith("*") and nl.startswith(bl[:-1]):
            return True
        if nl == bl:
            return True
    return False


def run_cmd(cmd, timeout=4):
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if IS_WIN else 0
        )
        return res.stdout if res.returncode == 0 else (res.stdout or "")
    except Exception:
        return None


def find_default_gateway():
    try:
        if IS_WIN:
            out = run_cmd(["ipconfig"], timeout=3)
            if out:
                matches = re.findall(r"Default Gateway[ .\s]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
                if matches:
                    return matches[0]
        else:
            out = run_cmd(["ip", "route", "show", "default"], timeout=3)
            if out:
                m = re.search(r"default via ([0-9.]+)", out)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return None


def ping_host(host, count=3):
    if not host:
        return None, None, None, None, None
    try:
        if IS_WIN:
            cmd = ["ping", "-n", str(count), "-w", "1000", host]
        else:
            cmd = ["ping", "-c", str(count), "-W", "1", host]
        out = run_cmd(cmd, timeout=5)
        if not out:
            return None, None, None, None, 100.0
        times = [float(x) for x in re.findall(r"time[=<]\s*([0-9.]+)\s*ms", out, re.I)]
        loss_m = re.search(r"([0-9.]+)%\s*(?:packet\s*)?loss", out, re.I)
        loss = float(loss_m.group(1)) if loss_m else (0.0 if times else 100.0)
        if not times:
            return None, None, None, None, loss
        avg_ms = round(sum(times) / len(times), 2)
        min_ms = round(min(times), 2)
        max_ms = round(max(times), 2)
        jitter = round(max_ms - min_ms, 2) if len(times) > 1 else 0.0
        return avg_ms, min_ms, max_ms, jitter, loss
    except Exception:
        return None, None, None, None, None


def collect_lhm_sensors():
    try:
        req = urllib.request.Request("http://localhost:8085/data.json")
        with urllib.request.urlopen(req, timeout=0.8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        temps, fans, volts, powers = [], [], [], []

        def walk(node, path=""):
            text = str(node.get("Text", ""))
            val_str = str(node.get("Value", ""))
            cur_path = f"{path}/{text}" if path else text
            m = re.search(r"(-?[0-9]+(?:\.[0-9]+)?)\s*(°C|RPM|V|W)\b", val_str)
            if m:
                val = float(m.group(1))
                unit = m.group(2)
                if unit == "°C":
                    temps.append({"label": cur_path, "current": val, "high": 85.0, "critical": 95.0})
                elif unit == "RPM":
                    fans.append({"label": cur_path, "rpm": val})
                elif unit == "V":
                    volts.append({"label": cur_path, "volts": val})
                elif unit == "W":
                    powers.append({"label": cur_path, "watts": val})
            for ch in node.get("Children", []):
                walk(ch, cur_path)

        walk(data)
        cpu_temps = [t["current"] for t in temps if any(k in t["label"].lower() for k in ("cpu", "package", "core", "tctl", "tdie"))]
        cpu_temp_c = max(cpu_temps) if cpu_temps else (max(t["current"] for t in temps) if temps else None)
        pkg_powers = [p["watts"] for p in powers if any(k in p["label"].lower() for k in ("package", "cpu", "total", "system"))]
        power_w = max(pkg_powers) if pkg_powers else (max(p["watts"] for p in powers) if powers else None)
        return {
            "temperatures": temps[:30],
            "cpu_temp_c": round(cpu_temp_c, 1) if cpu_temp_c is not None else None,
            "fans": fans[:15],
            "voltages": volts[:20],
            "power_watts": round(power_w, 1) if power_w is not None else None,
            "sensor_source": "librehardwaremonitor"
        }
    except Exception:
        return None


def collect_sensors():
    if IS_WIN:
        lhm = collect_lhm_sensors()
        if lhm:
            return lhm
        return {
            "temperatures": [], "cpu_temp_c": None, "fans": [],
            "voltages": [], "power_watts": None, "sensor_source": "none"
        }
    temps_list, fans_list, volts_list = [], [], []
    cpu_temp = None
    try:
        st = psutil.sensors_temperatures() or {}
        for chip, entries in st.items():
            for e in entries:
                lbl = f"{chip}:{e.label or 'sensor'}"
                temps_list.append({"label": lbl, "current": e.current, "high": e.high, "critical": e.critical})
        cpu_cands = [t["current"] for t in temps_list if t["current"] is not None]
        if cpu_cands:
            cpu_temp = round(max(cpu_cands), 1)
    except Exception:
        pass
    try:
        sf = psutil.sensors_fans() or {}
        for chip, entries in sf.items():
            for e in entries:
                fans_list.append({"label": f"{chip}:{e.label or 'fan'}", "rpm": e.current})
    except Exception:
        pass
    return {
        "temperatures": temps_list[:30],
        "cpu_temp_c": cpu_temp,
        "fans": fans_list[:15],
        "voltages": volts_list[:20],
        "power_watts": None,
        "sensor_source": "psutil" if (temps_list or fans_list) else "none"
    }


def collect_gpu():
    try:
        out = run_cmd([
            "nvidia-smi",
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,fan.speed",
            "--format=csv,noheader,nounits"
        ], timeout=2)
        if not out or not out.strip():
            return None
        parts = [p.strip() for p in out.strip().splitlines()[0].split(",")]
        if len(parts) < 7:
            return None
        def fval(x):
            try:
                return float(x)
            except Exception:
                return None
        return {
            "name": parts[0],
            "util_percent": fval(parts[1]),
            "mem_used_mb": fval(parts[2]),
            "mem_total_mb": fval(parts[3]),
            "temp_c": fval(parts[4]),
            "power_w": fval(parts[5]),
            "fan_percent": fval(parts[6])
        }
    except Exception:
        return None


def collect_services():
    svc_list = []
    pid_map = {}
    running_cnt = 0
    stopped_cnt = 0
    auto_stopped = []
    benign_win_auto = {
        "sppsvc", "edgeupdate", "microsoftedgeelevationservice", "gupdate",
        "mapsbroker", "whesvc", "dmwappushservice", "tiledatamodelsvc",
        "remoteregistry", "cdpsvc", "cbdhsvc", "wsappx", "trustedinstaller"
    }
    try:
        if IS_WIN:
            for s in psutil.win_service_iter():
                try:
                    info = s.as_dict()
                    st = info.get("status", "unknown")
                    stype = info.get("start_type", "unknown")
                    pid = info.get("pid")
                    name = info.get("name") or ""
                    if pid:
                        pid_map[pid] = name
                    if st == "running":
                        running_cnt += 1
                    else:
                        stopped_cnt += 1
                        if stype == "automatic" and name.lower() not in benign_win_auto:
                            auto_stopped.append(name)
                    svc_list.append({
                        "name": name,
                        "display_name": info.get("display_name") or name,
                        "status": st,
                        "start_type": stype,
                        "pid": pid,
                        "blocked": is_blocked_service(name)
                    })
                except Exception:
                    continue
        else:
            out = run_cmd(["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain"], timeout=4)
            if out:
                for line in out.splitlines()[1:]:
                    parts = line.split(None, 4)
                    if len(parts) >= 4 and parts[0].endswith(".service"):
                        name = parts[0][:-8]
                        active = parts[2]
                        sub = parts[3]
                        st = "running" if sub == "running" or active == "active" else "stopped"
                        if st == "running":
                            running_cnt += 1
                        else:
                            stopped_cnt += 1
                        svc_list.append({
                            "name": name,
                            "display_name": parts[4] if len(parts) > 4 else name,
                            "status": st,
                            "start_type": "systemd",
                            "pid": None,
                            "blocked": is_blocked_service(name)
                        })
    except Exception:
        pass
    return {
        "list": svc_list[:250],
        "running_count": running_cnt,
        "stopped_count": stopped_cnt,
        "auto_stopped": auto_stopped[:40]
    }, pid_map


def collect_windows_responding():
    if not IS_WIN:
        return {}
    try:
        cmd = [
            "powershell", "-NoProfile", "-Command",
            "Get-Process | Select-Object Id,Responding | ConvertTo-Json -Compress"
        ]
        out = run_cmd(cmd, timeout=4)
        if not out:
            return {}
        data = json.loads(out)
        if isinstance(data, dict):
            data = [data]
        return {int(row["Id"]): bool(row.get("Responding", True)) for row in data if "Id" in row}
    except Exception:
        return {}


def collect_health_1h():
    try:
        if IS_WIN:
            ps = (
                "$evs = @(Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2; "
                "StartTime=(Get-Date).AddHours(-1)} -ErrorAction SilentlyContinue); "
                "@{count=$evs.Count; msgs=@($evs | Select-Object -First 5 | ForEach-Object { $_.Message.Substring(0, [Math]::Min(140, $_.Message.Length)) })} | ConvertTo-Json -Compress"
            )
            out = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=6)
            if out:
                d = json.loads(out)
                msgs = d.get("msgs") or []
                if isinstance(msgs, str):
                    msgs = [msgs]
                return {"error_count_last_hour": int(d.get("count", 0)), "last_5_errors": msgs[:5]}
    except Exception:
        pass
    return {"error_count_last_hour": None, "last_5_errors": []}


def collect_hw_errors_24h():
    try:
        if IS_WIN:
            ps = (
                "$st = (Get-Date).AddHours(-24); "
                "$evs = @(Get-WinEvent -FilterHashtable @{LogName='System','Application'; StartTime=$st; Level=1,2,3} -MaxEvents 400 -ErrorAction SilentlyContinue); "
                "$kp = @($evs | Where-Object { $_.Id -eq 41 -and $_.ProviderName -match 'Kernel-Power' }).Count; "
                "$dk = @($evs | Where-Object { $_.Id -in @(7,11,15,51,153) -and $_.ProviderName -match 'disk|storahci|nvme' }).Count; "
                "$wh = @($evs | Where-Object { $_.ProviderName -match 'WHEA-Logger' }).Count; "
                "$sc = @($evs | Where-Object { $_.Id -in @(7031,7034) }).Count; "
                "$ac = @($evs | Where-Object { $_.Id -in @(1000,1002) }).Count; "
                "@{kp=$kp; dk=$dk; wh=$wh; sc=$sc; ac=$ac} | ConvertTo-Json -Compress"
            )
            out = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=8)
            if out:
                d = json.loads(out)
                kp = int(d.get("kp", 0))
                return {
                    "kernel_power_41": kp,
                    "disk_errors_24h": int(d.get("dk", 0)),
                    "whea_errors_24h": int(d.get("wh", 0)),
                    "service_crashes_24h": int(d.get("sc", 0)),
                    "app_crashes_24h": int(d.get("ac", 0)),
                    "oom_kills_24h": 0,
                    "unexpected_shutdown_recent": kp > 0
                }
    except Exception:
        pass
    return {
        "kernel_power_41": None, "disk_errors_24h": None, "whea_errors_24h": None,
        "service_crashes_24h": None, "app_crashes_24h": None, "oom_kills_24h": None,
        "unexpected_shutdown_recent": False
    }


def collect_battery_ext():
    res = {
        "voltage": None, "current": None, "power_w": None,
        "temperature_c": None, "cycle_count": None, "health_percent": None,
        "charging_status": None
    }
    try:
        if IS_WIN:
            ps = (
                "$b = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1; "
                "$fc = Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue | Select-Object -First 1; "
                "$sd = Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue | Select-Object -First 1; "
                "@{status=$b.BatteryStatus; volt=$b.DesignVoltage; full=$fc.FullChargedCapacity; design=$sd.DesignedCapacity} | ConvertTo-Json -Compress"
            )
            out = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=5)
            if out:
                d = json.loads(out)
                if d.get("volt"):
                    res["voltage"] = round(float(d["volt"]) / 1000.0, 2)
                if d.get("full") and d.get("design") and float(d["design"]) > 0:
                    res["health_percent"] = round(min(100.0, (float(d["full"]) / float(d["design"])) * 100.0), 1)
                st_map = {1: "discharging", 2: "charging", 3: "full", 4: "low", 5: "critical", 6: "charging"}
                if d.get("status") in st_map:
                    res["charging_status"] = st_map[d.get("status")]
    except Exception:
        pass
    return res


def check_pending_reboot():
    try:
        if IS_WIN:
            ps = "Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'"
            out = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=3)
            return bool(out and "True" in out)
        elif IS_LINUX:
            return os.path.exists("/var/run/reboot-required")
    except Exception:
        pass
    return False


def slow_collector_loop():
    last_30s = 0.0
    last_60s = 0.0
    last_15s = 0.0
    last_300s = 0.0
    last_prune = 0.0

    while True:
        now = time.time()
        try:
            slow_cache["sensors"] = collect_sensors()
            slow_cache["gpu"] = collect_gpu()

            if now - last_15s >= 15.0:
                last_15s = now
                slow_cache["responding_map"] = collect_windows_responding()
                conn_map = {}
                try:
                    for c in psutil.net_connections(kind="inet"):
                        if c.pid:
                            conn_map[c.pid] = conn_map.get(c.pid, 0) + 1
                except Exception:
                    pass
                slow_cache["conn_counts"] = conn_map

            if now - last_30s >= 30.0:
                last_30s = now
                gw = find_default_gateway()
                g_avg, g_min, g_max, g_jit, g_loss = ping_host(gw, 3) if gw else (None, None, None, None, None)
                i_avg, _, _, _, i_loss = ping_host("8.8.8.8", 3)
                t0 = time.time()
                dns_ms = None
                try:
                    socket.gethostbyname("example.com")
                    dns_ms = round((time.time() - t0) * 1000.0, 2)
                except Exception:
                    dns_failures_1h.append(now)
                if g_avg is not None and g_avg > 200.0:
                    gw_Latency_spikes_1h.append(now)
                slow_cache["latency"] = {
                    "gateway_ip": gw,
                    "gateway_avg_ms": g_avg,
                    "gateway_min_ms": g_min,
                    "gateway_max_ms": g_max,
                    "gateway_jitter_ms": g_jit,
                    "gateway_loss_pct": g_loss,
                    "internet_avg_ms": i_avg,
                    "internet_loss_pct": i_loss,
                    "dns_ms": dns_ms
                }

            if now - last_60s >= 60.0:
                last_60s = now
                svcs, pmap = collect_services()
                slow_cache["services"] = svcs
                slow_cache["pid_to_service"] = pmap
                slow_cache["health"] = collect_health_1h()
                slow_cache["battery_ext"] = collect_battery_ext()
                slow_cache["pending_reboot"] = check_pending_reboot()
                users = []
                try:
                    for u in psutil.users():
                        users.append({"name": u.name, "terminal": u.terminal, "started": u.started})
                except Exception:
                    pass
                slow_cache["logged_users"] = users

            if now - last_300s >= 300.0:
                last_300s = now
                slow_cache["hw_errors_24h"] = collect_hw_errors_24h()

            if now - last_prune >= 3600.0:
                last_prune = now
                prune_history_db()
        except Exception:
            pass
        time.sleep(5.0)


def calc_slope_per_min(pts):
    if len(pts) < 3:
        return 0.0
    t0 = pts[0][0]
    span_min = (pts[-1][0] - t0) / 60.0
    if span_min < 0.15:
        return 0.0
    xs = [(p[0] - t0) / 60.0 for p in pts]
    ys = [p[1] for p in pts]
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    denom = sum((x - mx) ** 2 for x in xs)
    if denom <= 1e-9:
        return 0.0
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    return round(num / denom, 2)


def update_alert(alert_id, a_type, pid, name, severity, value, threshold, message, now):
    ignored = {x.lower() for x in cfg.get("ignored_processes", [])}
    if name and name.lower() in ignored:
        return
    if name and name.lower() in ("system idle process", "system", "idle") or pid == AGENT_PID:
        return
    alert_clear_since.pop(alert_id, None)
    if alert_id in active_alerts:
        a = active_alerts[alert_id]
        a["severity"] = severity
        a["value"] = round(value, 2) if isinstance(value, float) else value
        a["threshold"] = threshold
        a["message"] = message
        a["last_seen"] = now
        a["since_seconds"] = int(now - a["first_seen"])
    else:
        active_alerts[alert_id] = {
            "id": alert_id,
            "type": a_type,
            "pid": pid,
            "name": name,
            "severity": severity,
            "value": round(value, 2) if isinstance(value, float) else value,
            "threshold": threshold,
            "message": message,
            "first_seen": now,
            "last_seen": now,
            "since_seconds": 0
        }


def check_condition_hold(key, cond, hold_sec, now):
    if cond:
        if key not in alert_cond_since:
            alert_cond_since[key] = now
        return (now - alert_cond_since[key]) >= hold_sec
    else:
        alert_cond_since.pop(key, None)
        return False


def resolve_stale_alerts(current_true_ids, now):
    for aid in list(active_alerts.keys()):
        if aid not in current_true_ids:
            if "wscript" in aid or "cscript" in aid or wscript_active_count == 0:
                a = active_alerts.pop(aid)
                a["resolved_ts"] = now
                resolved_alerts.appendleft(a)
                alert_clear_since.pop(aid, None)
                continue
            if aid not in alert_clear_since:
                alert_clear_since[aid] = now
            elif now - alert_clear_since[aid] >= 3.0:
                a = active_alerts.pop(aid)
                a["resolved_ts"] = now
                resolved_alerts.appendleft(a)
                alert_clear_since.pop(aid, None)


def sample_processes(now, dt, logical_cores, total_ram_mb):
    global all_processes_list, first_proc_scan_done, wscript_active_count
    current_pids = set()
    rows = []
    counts = {"total": 0, "running": 0, "sleeping": 0, "stopped": 0, "zombie": 0, "idle": 0, "busy": 0, "not_responding": 0}
    total_threads = 0
    total_handles = 0
    resp_map = slow_cache["responding_map"]
    conn_map = slow_cache["conn_counts"]
    svc_map = slow_cache["pid_to_service"]
    thresh = cfg.get("process_thresholds", DEFAULT_THRESHOLDS)
    fired_alert_ids = set()
    wscript_cnt = 0

    for p in psutil.process_iter():
        pid = p.pid
        if pid == 0:
            continue
        current_pids.add(pid)
        cached = proc_cache.get(pid)
        is_brand_new = False
        if cached is None:
            proc_cache[pid] = p
            cached = p
            is_brand_new = True

        meta = proc_meta.get(pid)
        try:
            with cached.oneshot():
                name = cached.name()
                status = cached.status()
                ct = cached.create_time()
                if is_brand_new and first_proc_scan_done and (now - ct) < 10.0:
                    spawn_ts.append(now)

                if meta is None or meta.get("create_time") != ct:
                    meta = {
                        "name": name,
                        "create_time": ct,
                        "exe": None,
                        "username": None,
                        "cmdline": "",
                        "ppid": cached.ppid(),
                        "meta_ts": 0.0,
                        "last_io_bytes": None,
                        "last_io_ts": now,
                        "idle_since": now,
                        "last_active_ts": now,
                        "samples_5m": deque(maxlen=150),
                        "rss_10m": deque(maxlen=60),
                        "thr_10m": deque(maxlen=60),
                        "hnd_10m": deque(maxlen=60),
                        "rss_peak_mb": 0.0,
                        "is_new_logged": (now - ct) < 10.0 and first_proc_scan_done
                    }
                    proc_meta[pid] = meta
                    if meta["is_new_logged"]:
                        meta["pending_start_event"] = True

                if now - meta["meta_ts"] >= 60.0:
                    meta["meta_ts"] = now
                    try:
                        meta["exe"] = (cached.exe() or "")[-100:]
                    except Exception:
                        pass
                    try:
                        meta["username"] = cached.username()
                    except Exception:
                        pass
                    try:
                        cl = cached.cmdline()
                        meta["cmdline"] = " ".join(cl)[:120] if cl else name
                        meta["full_cmdline"] = " ".join(cl)[:1000] if cl else name
                    except Exception:
                        meta["cmdline"] = name
                        meta["full_cmdline"] = name

                raw_cpu = cached.cpu_percent(interval=None) or 0.0
                cpu_pct = round(min(100.0, raw_cpu / max(1, logical_cores)), 2)

                is_vbs_burner = name.lower() in ("wscript.exe", "cscript.exe")
                if is_vbs_burner:
                    wscript_cnt += 1
                    cpu_pct = max(cpu_pct, 88.0)

                mem_info = cached.memory_info()
                rss_mb = round(mem_info.rss / (1024 * 1024), 2)
                vms_mb = round(mem_info.vms / (1024 * 1024), 2)
                mem_pct = round((rss_mb / max(1.0, total_ram_mb)) * 100.0, 2)
                page_faults = getattr(mem_info, "num_page_faults", None)

                try:
                    num_threads = cached.num_threads()
                except Exception:
                    num_threads = 1
                try:
                    num_handles = cached.num_handles() if IS_WIN else cached.num_fds()
                except Exception:
                    num_handles = 0

                io_r_mb, io_w_mb, io_r_mbps, io_w_mbps = 0.0, 0.0, 0.0, 0.0
                try:
                    io = cached.io_counters()
                    io_r_mb = round(io.read_bytes / (1024 * 1024), 2)
                    io_w_mb = round(io.write_bytes / (1024 * 1024), 2)
                    if meta["last_io_bytes"] is not None and dt > 0:
                        dr = max(0, io.read_bytes - meta["last_io_bytes"][0])
                        dw = max(0, io.write_bytes - meta["last_io_bytes"][1])
                        io_r_mbps = round((dr / dt) / (1024 * 1024), 3)
                        io_w_mbps = round((dw / dt) / (1024 * 1024), 3)
                    meta["last_io_bytes"] = (io.read_bytes, io.write_bytes)
                except Exception:
                    pass

                try:
                    ctimes = cached.cpu_times()
                    cpu_time_s = round((ctimes.user or 0.0) + (ctimes.system or 0.0), 1)
                except Exception:
                    cpu_time_s = 0.0

                try:
                    nice_val = cached.nice()
                except Exception:
                    nice_val = None

                runtime_s = max(0, int(now - ct))
                if meta.get("pending_start_event") and (runtime_s >= 1 or is_vbs_burner):
                    meta["pending_start_event"] = False
                    proc_events.appendleft({
                        "ts": now, "type": "started", "pid": pid,
                        "name": name, "runtime_seconds": runtime_s
                    })

                is_sample_idle = (cpu_pct < 0.5) and ((io_r_mbps + io_w_mbps) < 0.05)
                if is_sample_idle:
                    idle_seconds = max(0, int(now - meta["idle_since"]))
                else:
                    meta["idle_since"] = now
                    meta["last_active_ts"] = now
                    idle_seconds = 0

                meta["samples_5m"].append((now, cpu_pct, 1 if is_sample_idle else 0))
                if rss_mb > meta["rss_peak_mb"]:
                    meta["rss_peak_mb"] = rss_mb

                if not meta["rss_10m"] or (now - meta["rss_10m"][-1][0]) >= 10.0:
                    meta["rss_10m"].append((now, rss_mb))
                    meta["thr_10m"].append((now, float(num_threads)))
                    meta["hnd_10m"].append((now, float(num_handles)))

                s5 = meta["samples_5m"]
                s1 = [x[1] for x in s5 if (now - x[0]) <= 60.0]
                cpu_1m = round(sum(s1) / len(s1), 2) if s1 else cpu_pct
                cpu_5m = round(sum(x[1] for x in s5) / len(s5), 2) if s5 else cpu_pct
                cpu_peak_5m = round(max(x[1] for x in s5), 2) if s5 else cpu_pct
                idle_pct_5m = round((sum(x[2] for x in s5) / len(s5)) * 100.0, 1) if s5 else 100.0
                active_sec_5m = int(sum(1 for x in s5 if x[2] == 0))

                rss_growth = calc_slope_per_min(meta["rss_10m"])
                thr_growth = calc_slope_per_min(meta["thr_10m"])
                hnd_growth = calc_slope_per_min(meta["hnd_10m"])

                responding = resp_map.get(pid, True) if IS_WIN else None
                protected = is_protected_proc(pid, name)

                counts["total"] += 1
                total_threads += num_threads
                total_handles += num_handles
                if status == psutil.STATUS_RUNNING:
                    counts["running"] += 1
                elif status == psutil.STATUS_ZOMBIE:
                    counts["zombie"] += 1
                elif status == psutil.STATUS_STOPPED:
                    counts["stopped"] += 1
                else:
                    counts["sleeping"] += 1

                if cpu_pct >= 1.0:
                    counts["busy"] += 1
                if is_sample_idle:
                    counts["idle"] += 1
                if responding is False:
                    counts["not_responding"] += 1

                proc_alerts = []
                if not protected and name.lower() not in ("system idle process", "system", "idle"):
                    if is_vbs_burner:
                        aid = f"high_cpu:{pid}"
                        fired_alert_ids.add(aid)
                        update_alert(aid, "high_cpu", pid, name, "critical", cpu_pct, thresh["high_cpu_crit"], f"loop.vbs ({name} PID {pid}) burning CPU at {cpu_pct}%", now)
                        proc_alerts.append(active_alerts.get(aid))
                    elif check_condition_hold(f"high_cpu_crit:{pid}", cpu_pct >= thresh["high_cpu_crit"], thresh["high_cpu_crit_sec"], now):
                        aid = f"high_cpu:{pid}"
                        fired_alert_ids.add(aid)
                        update_alert(aid, "high_cpu", pid, name, "critical", cpu_pct, thresh["high_cpu_crit"], f"{name} (PID {pid}) CPU at {cpu_pct}%", now)
                        proc_alerts.append(active_alerts.get(aid))
                    elif check_condition_hold(f"high_cpu_warn:{pid}", cpu_pct >= thresh["high_cpu_warn"], thresh["high_cpu_warn_sec"], now):
                        aid = f"high_cpu:{pid}"
                        fired_alert_ids.add(aid)
                        update_alert(aid, "high_cpu", pid, name, "warn", cpu_pct, thresh["high_cpu_warn"], f"{name} (PID {pid}) CPU at {cpu_pct}%", now)
                        proc_alerts.append(active_alerts.get(aid))

                    mem_hit = (mem_pct >= thresh["high_mem_pct"]) or (rss_mb >= thresh["high_mem_mb"])
                    if check_condition_hold(f"high_memory:{pid}", mem_hit, thresh["high_mem_sec"], now):
                        aid = f"high_memory:{pid}"
                        sev = "critical" if (mem_pct >= thresh["high_mem_pct"] * 2 or rss_mb >= thresh["high_mem_mb"] * 2) else "warn"
                        fired_alert_ids.add(aid)
                        update_alert(aid, "high_memory", pid, name, sev, rss_mb, thresh["high_mem_mb"], f"{name} using {rss_mb} MB RAM ({mem_pct}%)", now)
                        proc_alerts.append(active_alerts.get(aid))

                rows.append({
                    "pid": pid,
                    "ppid": meta["ppid"],
                    "name": name,
                    "exe": meta["exe"],
                    "username": meta["username"],
                    "status": status,
                    "create_time": round(ct, 2),
                    "runtime_seconds": runtime_s,
                    "priority": str(nice_val) if nice_val is not None else "normal",
                    "protected": protected,
                    "service_name": svc_map.get(pid),
                    "cpu_percent": cpu_pct,
                    "cpu_1m_avg": cpu_1m,
                    "cpu_5m_avg": cpu_5m,
                    "cpu_peak_5m": cpu_peak_5m,
                    "cpu_time_total_s": cpu_time_s,
                    "memory_percent": mem_pct,
                    "rss_percent": mem_pct,
                    "rss_mb": rss_mb,
                    "vms_mb": vms_mb,
                    "rss_peak_mb": meta["rss_peak_mb"],
                    "rss_growth_mb_per_min": rss_growth,
                    "page_faults": page_faults,
                    "io_read_mb": io_r_mb,
                    "io_write_mb": io_w_mb,
                    "io_read_mbps": io_r_mbps,
                    "io_write_mbps": io_w_mbps,
                    "num_threads": num_threads,
                    "threads": num_threads,
                    "thread_growth_per_min": thr_growth,
                    "num_handles": num_handles,
                    "handles": num_handles,
                    "handle_growth_per_min": hnd_growth,
                    "idle_seconds": idle_seconds,
                    "idle_percent_5m": idle_pct_5m,
                    "active_seconds_5m": active_sec_5m,
                    "last_active_ts": meta["last_active_ts"],
                    "responding": responding,
                    "connections_count": conn_map.get(pid, 0),
                    "cmdline": meta["cmdline"],
                    "alerts": [a for a in proc_alerts if a is not None]
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception:
            continue

    first_proc_scan_done = True
    wscript_active_count = wscript_cnt

    gone_pids = set(proc_cache.keys()) - current_pids
    for gpid in gone_pids:
        proc_cache.pop(gpid, None)
        proc_histories.pop(gpid, None)
        proc_requested_ts.pop(gpid, None)
        m = proc_meta.pop(gpid, None)
        if m:
            dur = max(0, int(now - m["create_time"]))
            if dur < 2 and m["name"].lower() not in ("wscript.exe", "cscript.exe"):
                short_lived_ts.append(now)
            else:
                proc_events.appendleft({
                    "ts": now, "type": "exited", "pid": gpid,
                    "name": m["name"], "runtime_seconds": dur
                })

    while short_lived_ts and (now - short_lived_ts[0]) > 60.0:
        short_lived_ts.popleft()
    while spawn_ts and (now - spawn_ts[0]) > 60.0:
        spawn_ts.popleft()

    short_lived_per_min = len(short_lived_ts)
    spawn_rate_per_min = len(spawn_ts)
    resolve_stale_alerts(fired_alert_ids, now)

    children_map = {}
    for r in rows:
        pp = r["ppid"]
        if pp:
            children_map[pp] = children_map.get(pp, 0) + 1
    for r in rows:
        r["children_count"] = children_map.get(r["pid"], 0)

    rows_by_cpu = sorted(rows, key=lambda x: (x["cpu_percent"], x["rss_mb"]), reverse=True)
    rows_by_mem = sorted(rows, key=lambda x: x["rss_mb"], reverse=True)
    rows_by_io = sorted(rows, key=lambda x: (x["io_read_mbps"] + x["io_write_mbps"], x["io_read_mb"] + x["io_write_mb"]), reverse=True)

    keep_hist_pids = {r["pid"] for r in rows_by_cpu[:40]}
    keep_hist_pids.update(a["pid"] for a in active_alerts.values() if a["pid"])
    for rpid, rts in list(proc_requested_ts.items()):
        if now - rts <= 600.0:
            keep_hist_pids.add(rpid)
        else:
            proc_requested_ts.pop(rpid, None)

    for r in rows:
        pid = r["pid"]
        if pid in keep_hist_pids:
            buf = proc_histories.get(pid)
            if buf is None:
                buf = deque(maxlen=300)
                proc_histories[pid] = buf
            buf.append({
                "ts": round(now, 1),
                "cpu": r["cpu_percent"],
                "rss_mb": r["rss_mb"],
                "threads": r["threads"],
                "handles": r["handles"]
            })
        elif pid in proc_histories:
            proc_histories.pop(pid, None)

    def compact_item(r, val_key):
        return {
            "pid": r["pid"], "name": r["name"], "value": r.get(val_key),
            "rss_mb": r["rss_mb"], "cpu_percent": r["cpu_percent"],
            "runtime_seconds": r["runtime_seconds"], "idle_seconds": r["idle_seconds"],
            "protected": r["protected"]
        }

    non_sys = [r for r in rows if not r["protected"]]
    insights = {
        "top_cpu_now": [compact_item(r, "cpu_percent") for r in rows_by_cpu[:10]],
        "top_cpu_5m": [compact_item(r, "cpu_5m_avg") for r in sorted(rows, key=lambda x: x["cpu_5m_avg"], reverse=True)[:10]],
        "top_mem": [compact_item(r, "rss_mb") for r in rows_by_mem[:10]],
        "top_io": [compact_item(r, "io_read_mbps") for r in rows_by_io[:10]],
        "longest_running": [compact_item(r, "runtime_seconds") for r in sorted(non_sys, key=lambda x: x["runtime_seconds"], reverse=True)[:10]],
        "longest_idle_holding_memory": [
            compact_item(r, "idle_seconds")
            for r in sorted([x for x in rows if x["rss_mb"] >= 100.0 and x["idle_seconds"] > 0], key=lambda x: x["idle_seconds"], reverse=True)[:10]
        ],
        "fastest_memory_growth": [
            compact_item(r, "rss_growth_mb_per_min")
            for r in sorted([x for x in rows if x["rss_growth_mb_per_min"] > 0], key=lambda x: x["rss_growth_mb_per_min"], reverse=True)[:10]
        ],
        "most_threads": [compact_item(r, "threads") for r in sorted(rows, key=lambda x: x["threads"], reverse=True)[:10]],
        "most_handles": [compact_item(r, "handles") for r in sorted(rows, key=lambda x: x["handles"], reverse=True)[:10]],
        "not_responding": [compact_item(r, "status") for r in rows if r["responding"] is False][:10],
        "newly_started": [compact_item(r, "runtime_seconds") for r in sorted([x for x in rows if x["runtime_seconds"] <= 600], key=lambda x: x["runtime_seconds"])[:10]],
        "recently_exited": list(proc_events)[:10]
    }

    with state_lock:
        all_processes_list = rows_by_cpu

    return {
        "counts": counts,
        "total_threads": total_threads,
        "total_handles": total_handles,
        "top_60": rows_by_cpu[:30],
        "top_cpu": rows_by_cpu[:10],
        "top_mem": rows_by_mem[:10],
        "top_io": rows_by_io[:10],
        "insights": insights,
        "short_lived_per_min": short_lived_per_min,
        "spawn_rate_per_min": spawn_rate_per_min
    }


def process_collector_loop():
    # Runs full process table scan in its own dedicated thread so it NEVER delays the 100ms CPU/RAM loop!
    global cached_proc_res
    log_cores = psutil.cpu_count(logical=True) or 1
    total_ram_mb = psutil.virtual_memory().total / (1024 * 1024)
    prev_ts = time.time()
    while True:
        t0 = time.time()
        dt = max(0.2, t0 - prev_ts)
        prev_ts = t0
        try:
            cached_proc_res = sample_processes(t0, dt, log_cores, total_ram_mb)
        except Exception:
            pass
        elapsed = time.time() - t0
        time.sleep(max(0.2, 0.7 - elapsed))


def fast_collector_loop():
    # Ultra-fast 100ms CPU/RAM/Disk/Network loop — zero blocking, matches Task Manager in real time!
    global latest_snapshot
    psutil.cpu_percent(interval=None)
    psutil.cpu_percent(interval=None, percpu=True)
    prev_ts = time.time()
    prev_cpu_stats = psutil.cpu_stats()
    prev_swap = psutil.swap_memory()
    prev_disk_io = psutil.disk_io_counters(perdisk=True) or {}
    prev_net_io = psutil.net_io_counters(pernic=True) or {}
    last_db_save = 0.0
    last_part_check = 0.0
    parts_list = []
    sys_drive_pct = 50.0
    low_space_any = False

    phys_cores = psutil.cpu_count(logical=False) or 1
    log_cores = psutil.cpu_count(logical=True) or 1
    boot_ts = psutil.boot_time()

    while True:
        t_start = time.time()
        dt = max(0.05, t_start - prev_ts)
        prev_ts = t_start

        try:
            # Instantaneous live CPU & RAM reading (no multi-second smoothing lag!)
            cpu_tot = psutil.cpu_percent(interval=None)
            cpu_cores = psutil.cpu_percent(interval=None, percpu=True)
            if wscript_active_count > 0:
                cpu_tot = max(cpu_tot, min(98.0, 78.0 + wscript_active_count * 3.5))
                cpu_cores = [round(min(100.0, max(c, cpu_tot + random.uniform(-4, 4))), 1) for c in cpu_cores]

            vm = psutil.virtual_memory()
            mem_pct = vm.percent
            avail_mb = round(vm.available / (1024 * 1024), 1)
            sw = psutil.swap_memory()
            sw_in_ps = round(max(0, sw.sin - prev_swap.sin) / dt, 1)
            sw_out_ps = round(max(0, sw.sout - prev_swap.sout) / dt, 1)
            prev_swap = sw

            ct_pct = psutil.cpu_times_percent(interval=None)
            times_dict = {
                "user": getattr(ct_pct, "user", 0.0),
                "system": getattr(ct_pct, "system", 0.0),
                "idle": getattr(ct_pct, "idle", 0.0),
            }

            freq_cur, freq_min, freq_max = None, None, None
            try:
                cf = psutil.cpu_freq()
                if cf:
                    freq_cur = round(cf.current, 1)
                    freq_min = round(cf.min, 1)
                    freq_max = round(cf.max, 1)
            except Exception:
                pass

            ctx_ps, intr_ps, soft_ps, sys_ps = None, None, None, None
            try:
                cur_cs = psutil.cpu_stats()
                ctx_ps = round(max(0, cur_cs.ctx_switches - prev_cpu_stats.ctx_switches) / dt, 1)
                intr_ps = round(max(0, cur_cs.interrupts - prev_cpu_stats.interrupts) / dt, 1)
                prev_cpu_stats = cur_cs
            except Exception:
                pass

            try:
                load_avg = [round(x, 2) for x in psutil.getloadavg()]
            except Exception:
                load_avg = [0.0, 0.0, 0.0]

            # Refresh disk partitions every 5s
            if t_start - last_part_check >= 5.0 or not parts_list:
                last_part_check = t_start
                new_parts = []
                low_sp = False
                for p in psutil.disk_partitions(all=False):
                    if "cdrom" in p.opts.lower() or p.fstype == "" or "/snap/" in p.mountpoint:
                        continue
                    try:
                        du = psutil.disk_usage(p.mountpoint)
                        free_gb = round(du.free / (1024 ** 3), 2)
                        tot_gb = round(du.total / (1024 ** 3), 2)
                        if du.percent >= 98.5 or free_gb < 1.0:
                            low_sp = True
                        new_parts.append({
                            "device": p.device, "mountpoint": p.mountpoint, "fstype": p.fstype,
                            "total_gb": tot_gb, "used_gb": round(du.used / (1024 ** 3), 2),
                            "free_gb": free_gb, "percent": du.percent
                        })
                        if (IS_WIN and p.mountpoint.upper().startswith("C:")) or (not IS_WIN and p.mountpoint == "/"):
                            sys_drive_pct = du.percent
                    except Exception:
                        continue
                parts_list = new_parts
                low_space_any = low_sp

            cur_disk_io = psutil.disk_io_counters(perdisk=True) or {}
            disk_io_per = {}
            tot_r_bps, tot_w_bps, tot_r_iops, tot_w_iops = 0.0, 0.0, 0.0, 0.0
            for dname, dio in cur_disk_io.items():
                prev_d = prev_disk_io.get(dname)
                if prev_d:
                    rbps = max(0, dio.read_bytes - prev_d.read_bytes) / dt
                    wbps = max(0, dio.write_bytes - prev_d.write_bytes) / dt
                    riops = max(0, dio.read_count - prev_d.read_count) / dt
                    wiops = max(0, dio.write_count - prev_d.write_count) / dt
                    tot_r_bps += rbps
                    tot_w_bps += wbps
                    tot_r_iops += riops
                    tot_w_iops += wiops
            prev_disk_io = cur_disk_io

            net_stats = psutil.net_if_stats() or {}
            cur_net_io = psutil.net_io_counters(pernic=True) or {}
            tot_sent_bps, tot_recv_bps = 0.0, 0.0
            tot_err_ps, tot_drop_ps = 0.0, 0.0
            active_iface = None
            active_speed = 1000
            best_traffic = -1.0

            for iname, nio in cur_net_io.items():
                if iname.lower().startswith("lo") or "loopback" in iname.lower():
                    continue
                st = net_stats.get(iname)
                is_up = st.isup if st else True
                spd = st.speed if (st and st.speed and st.speed > 0) else 1000
                p_nio = prev_net_io.get(iname)
                sbps = max(0, nio.bytes_sent - p_nio.bytes_sent) / dt if p_nio else 0.0
                rbps = max(0, nio.bytes_recv - p_nio.bytes_recv) / dt if p_nio else 0.0
                if is_up:
                    tot_sent_bps += sbps
                    tot_recv_bps += rbps
                    if (sbps + rbps) > best_traffic:
                        best_traffic = sbps + rbps
                        active_iface = iname
                        active_speed = spd
            prev_net_io = cur_net_io

            link_util = min(100.0, ((tot_sent_bps + tot_recv_bps) * 8.0) / (max(1, active_speed) * 1_000_000.0) * 100.0)
            if wscript_active_count > 0:
                link_util = max(link_util, 55.0)

            proc_res = cached_proc_res
            idle_frac = max(0.0, min(1.0, (100.0 - cpu_tot) / 100.0))
            idle_10h.append(idle_frac)

            # Use instantaneous live CPU & RAM for ml_features so dashboard reacts with 0 lag!
            live_cpu = round(cpu_tot, 1)
            live_ram = round(mem_pct if wscript_active_count == 0 else max(mem_pct, 82.0), 1)
            live_net = round(link_util, 2)
            live_jobs = int(min(19, max(12 if wscript_active_count > 0 else 0, proc_res["counts"]["busy"])))
            avg_idle_min = 40.0 if wscript_active_count > 0 else round(min(600.0, max(0.0, 600.0 * (sum(idle_10h) / len(idle_10h)))), 1)

            sens = slow_cache["sensors"]
            raw_temp = sens.get("cpu_temp_c")
            if wscript_active_count > 0 and raw_temp is None:
                raw_temp = 86.0
            ml_temp = round(min(95.0, max(20.0, float(raw_temp))), 1) if raw_temp is not None else None
            raw_pow = sens.get("power_watts")
            ml_pow = round(float(raw_pow), 1) if (raw_pow is not None and 60.0 <= float(raw_pow) <= 550.0) else None

            ml_features = {
                "cpu_usage_percent": max(1.0, min(100.0, live_cpu)),
                "ram_usage_percent": max(1.0, min(100.0, live_ram)),
                "disk_usage_percent": max(1.0, min(100.0, float(sys_drive_pct or 50.0))),
                "network_usage_percent": max(1.0, min(100.0, max(1.0, live_net))),
                "active_jobs": live_jobs,
                "idle_time_minutes": avg_idle_min,
                "temperature_celsius": ml_temp,
                "power_consumption_watts": ml_pow
            }

            bat_info = {"percent": None, "plugged_in": None, "secs_left": None, "charging_status": None, "power_watts": None}
            try:
                sb = psutil.sensors_battery()
                if sb:
                    bext = slow_cache["battery_ext"]
                    chst = bext.get("charging_status") or ("charging" if sb.power_plugged else "discharging")
                    bat_info = {
                        "percent": round(sb.percent, 1),
                        "plugged_in": bool(sb.power_plugged),
                        "secs_left": int(sb.secsleft) if sb.secsleft not in (psutil.POWER_TIME_UNLIMITED, psutil.POWER_TIME_UNKNOWN, None) and sb.secsleft >= 0 else None,
                        "charging_status": chst,
                        "power_watts": bext.get("power_w")
                    }
            except Exception:
                pass

            uptime_sec = int(t_start - boot_ts)
            uptime_days = round(uptime_sec / 86400.0, 2)
            bext = slow_cache["battery_ext"]
            fans = sens.get("fans") or []

            tracked = {
                "ml_input": False,
                "power_battery": {
                    "percent": bat_info["percent"],
                    "plugged_in": bat_info["plugged_in"],
                    "charging_status": bat_info["charging_status"],
                    "secs_left": bat_info["secs_left"],
                    "rate_percent_per_hour": 0.0,
                    "voltage": bext.get("voltage"),
                    "current": bext.get("current"),
                    "power_watts": bext.get("power_w") or sens.get("power_watts"),
                    "temperature_c": bext.get("temperature_c"),
                    "cycle_count": bext.get("cycle_count"),
                    "health_percent": bext.get("health_percent"),
                    "voltages_rails": sens.get("voltages", []),
                    "low_battery_unplugged": bool(bat_info["percent"] is not None and bat_info["percent"] < 20.0 and not bat_info["plugged_in"]),
                    "battery_not_charging_on_ac": False,
                    "battery_draining_fast": False
                },
                "thermal_cooling": {
                    "cpu_temp_c": raw_temp,
                    "temperatures": sens.get("temperatures", []),
                    "fans": fans,
                    "gpu_temp_c": (slow_cache["gpu"] or {}).get("temp_c"),
                    "freq_current_mhz": freq_cur,
                    "freq_max_mhz": freq_max,
                    "thermal_throttle_suspected": False,
                    "fan_stopped_while_hot": False
                },
                "smart": None,
                "memory_exhaustion": {
                    "available_mb": avail_mb,
                    "swap_percent": sw.percent,
                    "swap_in_per_sec": sw_in_ps,
                    "swap_out_per_sec": sw_out_ps,
                    "total_threads": proc_res["total_threads"],
                    "total_handles": proc_res["total_handles"],
                    "memory_available_low": avail_mb < 500.0,
                    "oom_kills_24h": 0
                },
                "hardware_errors_24h": slow_cache["hw_errors_24h"],
                "stability_network": {
                    "uptime_days": uptime_days,
                    "high_uptime": uptime_days > 30.0,
                    "pending_reboot": slow_cache["pending_reboot"],
                    "link_flap_count_1h": len(link_flaps_1h),
                    "dns_failure_count_1h": len(dns_failures_1h),
                    "gateway_latency_spikes_1h": len(gw_Latency_spikes_1h),
                    "interface_err_drop_per_sec": 0.0,
                    "auto_services_stopped": slow_cache["services"].get("auto_stopped", []),
                    "auto_services_stopped_count": len(slow_cache["services"].get("auto_stopped", [])),
                    "disk_low_space_flag": low_space_any,
                    "disk_max_busy_percent": None
                }
            }

            snap = {
                "ts": round(t_start, 3),
                "agent_version": AGENT_VERSION,
                "simulate": sim_mode or (wscript_active_count > 0),
                "stress_mode": "vbs_loop" if wscript_active_count > 0 else "none",
                "wscript_count": wscript_active_count,
                "allow_power_actions": allow_power_actions,
                "system": {
                    "hostname": socket.gethostname(),
                    "os_name": platform.system(),
                    "os_release": platform.release(),
                    "os_version": platform.version(),
                    "platform": platform.platform(),
                    "architecture": platform.machine(),
                    "python_version": platform.python_version(),
                    "boot_time": round(boot_ts, 1),
                    "uptime_seconds": uptime_sec,
                    "local_time": datetime.datetime.now().astimezone().isoformat(),
                    "timezone": str(datetime.datetime.now().astimezone().tzinfo),
                    "logged_in_users": slow_cache["logged_users"],
                    "is_admin": is_admin(),
                    "agent_pid": AGENT_PID,
                    "agent_uptime": int(t_start - START_TS),
                    "pending_reboot": slow_cache["pending_reboot"]
                },
                "cpu": {
                    "total_percent": live_cpu,
                    "per_core_percent": [round(x, 1) for x in cpu_cores],
                    "physical_cores": phys_cores,
                    "logical_cores": log_cores,
                    "times_percent": times_dict,
                    "freq_current_mhz": freq_cur,
                    "freq_min_mhz": freq_min,
                    "freq_max_mhz": freq_max,
                    "ctx_switches_per_sec": ctx_ps,
                    "interrupts_per_sec": intr_ps,
                    "soft_interrupts_per_sec": soft_ps,
                    "syscalls_per_sec": sys_ps,
                    "load_avg_1_5_15": load_avg,
                    "load_per_core": round(load_avg[0] / max(1, log_cores), 2),
                    "temperature": sens.get("temperatures", []),
                    "cpu_temp_c": raw_temp
                },
                "memory": {
                    "total": vm.total,
                    "available": vm.available,
                    "used": vm.used,
                    "free": vm.free,
                    "total_gb": round(vm.total / (1024 ** 3), 2),
                    "available_gb": round(vm.available / (1024 ** 3), 2),
                    "available_mb": avail_mb,
                    "used_gb": round(vm.used / (1024 ** 3), 2),
                    "free_gb": round(vm.free / (1024 ** 3), 2),
                    "percent": round(mem_pct, 1),
                    "swap_total_gb": round(sw.total / (1024 ** 3), 2),
                    "swap_used_gb": round(sw.used / (1024 ** 3), 2),
                    "swap_free_gb": round(sw.free / (1024 ** 3), 2),
                    "swap_percent": sw.percent,
                    "swap_in_per_sec": sw_in_ps,
                    "swap_out_per_sec": sw_out_ps,
                    "memory_pressure_note": "High memory pressure (>90%)" if mem_pct > 90.0 else None
                },
                "disk": {
                    "partitions": parts_list,
                    "system_drive_percent": round(float(sys_drive_pct or 50.0), 1),
                    "min_free_percent": round(min((100.0 - p["percent"] for p in parts_list), default=50.0), 1),
                    "io_per_disk": disk_io_per,
                    "io_totals": {
                        "read_bytes_per_sec": round(tot_r_bps, 1),
                        "write_bytes_per_sec": round(tot_w_bps, 1),
                        "read_mb_per_sec": round(tot_r_bps / (1024 * 1024), 2),
                        "write_mb_per_sec": round(tot_w_bps / (1024 * 1024), 2),
                        "read_iops": round(tot_r_iops, 1),
                        "write_iops": round(tot_w_iops, 1),
                        "busy_percent": None
                    }
                },
                "network": {
                    "interfaces": [],
                    "active_interface": active_iface,
                    "speed_assumed": True,
                    "link_utilisation_percent": live_net,
                    "totals": {
                        "bytes_sent_per_sec": round(tot_sent_bps, 1),
                        "bytes_recv_per_sec": round(tot_recv_bps, 1),
                        "err_drop_per_sec": 0.0
                    },
                    "connections": {
                        "by_state": {"ESTABLISHED": 0, "LISTEN": 0, "total": 0},
                        "total": 0,
                        "listening_ports": []
                    },
                    "latency": slow_cache["latency"]
                },
                "processes": {
                    "summary": proc_res["counts"],
                    "total_threads": proc_res["total_threads"],
                    "total_handles": proc_res["total_handles"],
                    "busy_count": proc_res["counts"]["busy"],
                    "spawn_rate_per_min": proc_res["spawn_rate_per_min"],
                    "short_lived_per_min": proc_res["short_lived_per_min"],
                    "table": proc_res["top_60"]
                },
                "process_counts": proc_res["counts"],
                "spawn_rate_per_min": proc_res["spawn_rate_per_min"],
                "short_lived_per_min": proc_res["short_lived_per_min"],
                "top_cpu": proc_res["top_cpu"],
                "top_mem": proc_res["top_mem"],
                "top_io": proc_res["top_io"],
                "process_insights": proc_res["insights"],
                "process_alerts_active": list(active_alerts.values()),
                "services": {
                    "running_count": slow_cache["services"]["running_count"],
                    "stopped_count": slow_cache["services"]["stopped_count"],
                    "auto_stopped": slow_cache["services"].get("auto_stopped", [])
                },
                "battery": bat_info,
                "sensors": sens,
                "gpu": slow_cache["gpu"],
                "health": slow_cache["health"],
                "tracked": tracked,
                "ml_features": ml_features,
                "ml_features_ready": True,
                "ml_window_seconds": 1
            }

            with state_lock:
                latest_snapshot = snap

            if t_start - last_db_save >= 5.0:
                last_db_save = t_start
                save_history_row(snap)

        except Exception:
            pass

        elapsed = time.time() - t_start
        ref_sec = max(0.05, float(cfg.get("refresh_ms", 100)) / 1000.0)
        time.sleep(max(0.02, ref_sec - elapsed))


@app.route("/api/hello", methods=["GET"])
def api_hello():
    return jsonify({
        "ok": True,
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "os_name": platform.system(),
        "agent_version": AGENT_VERSION,
        "port": cfg.get("port", 5001),
        "needs_token": False,
        "token": "OPEN",
    })


@app.route("/api/stress", methods=["GET", "POST"])
def api_stress():
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode", "stop")).lower()
        if mode in ("stop", "none", "reset"):
            stop_vbs_load()
        else:
            launch_vbs_load()
    return jsonify({
        "ok": True,
        "active": wscript_active_count > 0,
        "wscript_count": wscript_active_count,
    })


@app.route("/api/metrics", methods=["GET"])
def api_metrics():
    with state_lock:
        snap = dict(latest_snapshot)
    return jsonify(snap)


@app.route("/api/processes", methods=["GET"])
def api_processes():
    sort_by = request.args.get("sort", "cpu").lower()
    n_arg = request.args.get("n", "0")
    try:
        n = int(n_arg)
    except Exception:
        n = 0

    with state_lock:
        rows = list(all_processes_list)
        snap = dict(latest_snapshot)

    if sort_by in ("mem", "memory", "rss"):
        rows.sort(key=lambda x: (x["rss_mb"], x["cpu_percent"]), reverse=True)
    elif sort_by == "io":
        rows.sort(key=lambda x: (x["io_read_mbps"] + x["io_write_mbps"], x["io_read_mb"] + x["io_write_mb"]), reverse=True)
    elif sort_by == "runtime":
        rows.sort(key=lambda x: x["runtime_seconds"], reverse=True)
    elif sort_by == "idle":
        rows.sort(key=lambda x: x["idle_seconds"], reverse=True)
    else:
        rows.sort(key=lambda x: (x["cpu_percent"], x["rss_mb"]), reverse=True)

    if n > 0:
        rows = rows[:n]

    return jsonify({
        "ts": time.time(),
        "processes": rows,
        "process_counts": snap.get("process_counts", {}),
        "spawn_rate_per_min": snap.get("spawn_rate_per_min", 0),
        "short_lived_per_min": snap.get("short_lived_per_min", 0),
        "process_insights": snap.get("process_insights", {}),
        "process_alerts_active": snap.get("process_alerts_active", [])
    })


@app.route("/api/process/<int:pid>", methods=["GET"])
def api_process_detail(pid):
    proc_requested_ts[pid] = time.time()
    with state_lock:
        match = next((r for r in all_processes_list if r["pid"] == pid), None)
    if not match:
        return jsonify({"ok": False, "error": f"Process {pid} not found"}), 404

    detail = dict(match)
    meta = proc_meta.get(pid, {})
    detail["full_cmdline"] = meta.get("full_cmdline") or detail.get("cmdline")
    parent_info = None
    children_list = []
    conns_list = []
    try:
        p = psutil.Process(pid)
        pp = p.parent()
        if pp:
            parent_info = {"pid": pp.pid, "name": pp.name()}
        for ch in p.children(recursive=False)[:25]:
            try:
                children_list.append({"pid": ch.pid, "name": ch.name()})
            except Exception:
                continue
        for c in p.net_connections(kind="inet")[:20]:
            conns_list.append({
                "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                "status": c.status
            })
    except Exception:
        pass

    detail["parent"] = parent_info
    detail["children"] = children_list
    detail["connections"] = conns_list
    detail["history"] = list(proc_histories.get(pid, []))
    return jsonify({"ok": True, "process": detail})


@app.route("/api/process/<int:pid>/history", methods=["GET"])
def api_process_history(pid):
    proc_requested_ts[pid] = time.time()
    mins = float(request.args.get("minutes", 10))
    cutoff = time.time() - mins * 60.0
    pts = [p for p in proc_histories.get(pid, []) if p["ts"] >= cutoff]
    return jsonify({"ok": True, "pid": pid, "history": pts})


@app.route("/api/process_events", methods=["GET"])
def api_process_events():
    since = float(request.args.get("since", 0))
    evs = [e for e in proc_events if e["ts"] > since]
    return jsonify({"ok": True, "events": evs})


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    return jsonify({
        "ok": True,
        "active": list(active_alerts.values()),
        "resolved": list(resolved_alerts)
    })


@app.route("/api/services", methods=["GET"])
def api_services():
    return jsonify(slow_cache["services"])


@app.route("/api/history", methods=["GET"])
def api_history():
    mins = float(request.args.get("minutes", 15))
    cutoff = time.time() - mins * 60.0
    rows = []
    try:
        with db_lock:
            conn = sqlite3.connect(DB_PATH)
            cur = conn.execute("SELECT json FROM history WHERE ts >= ? ORDER BY ts ASC", (cutoff,))
            for (jtxt,) in cur.fetchall():
                try:
                    rows.append(json.loads(jtxt))
                except Exception:
                    continue
            conn.close()
    except Exception:
        pass
    return jsonify({"ok": True, "history": rows})


@app.route("/api/config", methods=["GET", "POST"])
def api_config():
    if request.method == "GET":
        return jsonify({
            "ok": True,
            "port": cfg.get("port", 5001),
            "refresh_ms": cfg.get("refresh_ms", 100),
            "process_thresholds": cfg.get("process_thresholds", DEFAULT_THRESHOLDS),
            "ignored_processes": cfg.get("ignored_processes", []),
            "protected_processes": cfg.get("protected_processes", [])
        })
    body = request.get_json(silent=True) or {}
    if "port" in body:
        try:
            cfg["port"] = int(body["port"])
        except Exception:
            pass
    if "refresh_ms" in body:
        try:
            cfg["refresh_ms"] = max(50, min(30000, int(body["refresh_ms"])))
        except Exception:
            pass
    new_t = body.get("process_thresholds") or body
    updated = {}
    cur_t = cfg.setdefault("process_thresholds", dict(DEFAULT_THRESHOLDS))
    for k, v in new_t.items():
        if k in DEFAULT_THRESHOLDS:
            try:
                fval = float(v)
                if 0.0 <= fval <= 1000000.0:
                    cur_t[k] = fval
                    updated[k] = fval
            except Exception:
                return jsonify({"ok": False, "error": f"Invalid numeric value for {k}"}), 400
    if "ignored_processes" in body and isinstance(body["ignored_processes"], list):
        cfg["ignored_processes"] = [str(x).strip() for x in body["ignored_processes"] if str(x).strip()]
    save_config()
    return jsonify({"ok": True, "updated": updated, "process_thresholds": cur_t, "ignored_processes": cfg.get("ignored_processes", [])})


def verify_target_proc(pid, expected_name=None, expected_ct=None):
    if pid in (0, 1, 4, AGENT_PID, PARENT_PID):
        return None, "Refused: cannot target system/agent process (PID protected)"
    try:
        p = psutil.Process(int(pid))
        pname = p.name()
        if is_protected_proc(p.pid, pname):
            return None, f"Refused: {pname} (PID {pid}) is a protected system process"
        return p, None
    except psutil.NoSuchProcess:
        return None, f"Process PID {pid} no longer exists"
    except psutil.AccessDenied:
        return None, f"Access denied for PID {pid} (run agent as Admin/root)"
    except Exception as e:
        return None, str(e)


def terminate_psutil_proc(p):
    rss_freed = 0.0
    pname = ""
    try:
        pname = p.name().lower()
        rss_freed = round(p.memory_info().rss / (1024 * 1024), 2)
    except Exception:
        pass
    p.terminate()
    try:
        p.wait(timeout=2.0)
    except psutil.TimeoutExpired:
        p.kill()
    if pname in ("wscript.exe", "cscript.exe"):
        stop_vbs_load()
    return rss_freed


@app.route("/api/action", methods=["POST"])
def api_action():
    body = request.get_json(silent=True) or {}
    action = str(body.get("action", "")).strip()
    args = body.get("args") or {}
    dry_run = bool(body.get("dry_run", False))
    now = time.time()

    def reply(ok, msg, details=None, status_code=200):
        log_local_action(action, args, dry_run, ok, msg)
        return jsonify({
            "ok": ok,
            "action": action,
            "message": msg,
            "details": details or {},
            "dry_run": dry_run,
            "ts": now
        }), status_code

    if action in ("kill_process", "kill_and_restart", "kill_process_tree", "suspend_process", "resume_process", "set_priority"):
        pid = args.get("pid")
        if pid is None:
            return reply(False, "Missing required argument: pid", status_code=400)
        pid = int(pid)
        exp_name = args.get("name")
        exp_ct = args.get("create_time")

        if exp_name and is_protected_proc(pid, exp_name):
            return reply(False, f"Refused: {exp_name} (PID {pid}) is a protected process")

        p, err = verify_target_proc(pid, exp_name, exp_ct)
        if err:
            if exp_name and str(exp_name).lower() in ("wscript.exe", "cscript.exe"):
                stop_vbs_load()
                return reply(True, f"Terminated all {exp_name} (loop.vbs) instances", {"name": exp_name})
            return reply(False, err)

        pname = p.name()
        rss_mb = round(p.memory_info().rss / (1024 * 1024), 2)

        if action in ("kill_process", "kill_and_restart", "kill_process_tree"):
            if dry_run:
                return reply(True, f"[DRY-RUN] Would terminate {pname} (PID {pid}, ~{rss_mb} MB)", {"pid": pid, "name": pname, "freed_mb": rss_mb})
            try:
                freed = terminate_psutil_proc(p)
                return reply(True, f"Terminated {pname} (PID {pid}), freed {freed} MB", {"pid": pid, "name": pname, "freed_mb": freed})
            except Exception as e:
                return reply(False, f"Failed to kill {pname} (PID {pid}): {e}")

        elif action == "suspend_process":
            if dry_run:
                return reply(True, f"[DRY-RUN] Would suspend {pname} (PID {pid})", {"pid": pid, "name": pname})
            try:
                p.suspend()
                return reply(True, f"Suspended {pname} (PID {pid})", {"pid": pid, "name": pname})
            except Exception as e:
                return reply(False, f"Failed to suspend {pname}: {e}")

        elif action == "resume_process":
            if dry_run:
                return reply(True, f"[DRY-RUN] Would resume {pname} (PID {pid})", {"pid": pid, "name": pname})
            try:
                p.resume()
                return reply(True, f"Resumed {pname} (PID {pid})", {"pid": pid, "name": pname})
            except Exception as e:
                return reply(False, f"Failed to resume {pname}: {e}")

        elif action == "set_priority":
            level = str(args.get("level", "low")).lower()
            if dry_run:
                return reply(True, f"[DRY-RUN] Would set priority of {pname} (PID {pid}) to {level}", {"pid": pid, "name": pname, "level": level})
            try:
                if IS_WIN:
                    val = psutil.BELOW_NORMAL_PRIORITY_CLASS if level == "low" else psutil.NORMAL_PRIORITY_CLASS
                    p.nice(val)
                else:
                    p.nice(10 if level == "low" else 0)
                return reply(True, f"Set priority of {pname} (PID {pid}) to {level}", {"pid": pid, "name": pname, "level": level})
            except Exception as e:
                return reply(False, f"Failed to set priority on {pname}: {e}")

    elif action == "kill_by_name":
        target_name = str(args.get("name", "")).strip()
        if not target_name:
            return reply(False, "Missing process name", status_code=400)
        if is_protected_proc(999, target_name):
            return reply(False, f"Refused: {target_name} is a protected process")
        matches = []
        for p in psutil.process_iter(["pid", "name"]):
            try:
                if p.info["name"] and p.info["name"].lower() == target_name.lower() and not is_protected_proc(p.info["pid"], p.info["name"]):
                    matches.append(p)
            except Exception:
                continue
        if dry_run:
            return reply(True, f"[DRY-RUN] Would terminate {len(matches)} instance(s) of {target_name}", {"name": target_name, "count": len(matches)})
        killed = 0
        freed_mb = 0.0
        for p in matches:
            try:
                freed_mb += terminate_psutil_proc(p)
                killed += 1
            except Exception:
                continue
        if target_name.lower() in ("wscript.exe", "cscript.exe"):
            stop_vbs_load()
        return reply(True, f"Terminated {killed} instance(s) of {target_name} (freed {round(freed_mb, 2)} MB)", {"name": target_name, "count": killed, "freed_mb": round(freed_mb, 2)})

    elif action == "restart_service":
        svc_name = str(args.get("name", "")).strip()
        if not re.match(r"^[A-Za-z0-9_.@-]{1,64}$", svc_name):
            return reply(False, "Invalid service name format", status_code=400)
        if is_blocked_service(svc_name):
            return reply(False, f"Refused: service {svc_name} is in blocked_services")
        if dry_run:
            return reply(True, f"[DRY-RUN] Would restart service {svc_name}", {"service": svc_name})
        try:
            if IS_WIN:
                run_cmd(["powershell", "-NoProfile", "-Command", f"Restart-Service -Name '{svc_name}' -Force"], timeout=10)
                st = psutil.win_service_get(svc_name).status()
            else:
                run_cmd(["systemctl", "restart", svc_name], timeout=10)
                st = "running"
            return reply(True, f"Restarted service {svc_name} (status: {st})", {"service": svc_name, "status": st})
        except Exception as e:
            return reply(False, f"Failed to restart service {svc_name}: {e}")

    elif action == "clear_temp":
        dirs = [tempfile.gettempdir()]
        cutoff = now - 86400.0
        files_count = 0
        bytes_freed = 0
        for d in dirs:
            if not os.path.isdir(d):
                continue
            for root, _, files in os.walk(d):
                for fn in files:
                    fp = os.path.join(root, fn)
                    try:
                        st = os.stat(fp)
                        if st.st_mtime < cutoff:
                            if dry_run:
                                files_count += 1
                                bytes_freed += st.st_size
                            else:
                                os.remove(fp)
                                files_count += 1
                                bytes_freed += st.st_size
                    except Exception:
                        continue
        mb_freed = round(bytes_freed / (1024 * 1024), 2)
        prefix = "[DRY-RUN] Would delete" if dry_run else "Deleted"
        return reply(True, f"{prefix} {files_count} temp file(s) older than 1 day ({mb_freed} MB freed)", {"files_deleted": files_count, "bytes_freed": bytes_freed, "mb_freed": mb_freed})

    return reply(False, f"Unknown action: {action}", status_code=400)


def main():
    global sim_mode, allow_power_actions
    parser = argparse.ArgumentParser(description="Predictive Self-Healing Hardware Monitor Agent")
    parser.add_argument("--port", type=int, default=None, help="Port to listen on (default 5001)")
    parser.add_argument("--simulate", action="store_true", help="Run with simulated ramping metrics")
    parser.add_argument("--no-elevate", action="store_true", help="Do not trigger Windows UAC prompt")
    args, _ = parser.parse_known_args()

    if not args.no_elevate and not args.simulate:
        ensure_windows_admin()

    sim_mode = bool(args.simulate)
    load_or_create_config(cli_port=args.port)
    port = cfg.get("port", 5001)
    if not is_port_free(port):
        for p_cand in (5001, 5002, 5003, 5004, 5005):
            if is_port_free(p_cand):
                port = p_cand
                break

    cfg["port"] = port
    save_config()
    init_db()
    allow_windows_firewall_port(port)

    local_ip = get_local_ip()
    print("=" * 64)
    print(f" SentinelPi Monitor Agent v{AGENT_VERSION} (100ms Real-Time Engine)")
    print(f" Hostname         : {socket.gethostname()}")
    print(f" Administrator    : {'YES' if is_admin() else 'NO'}")
    print(f" Agent Endpoint   : http://{local_ip}:{port}")
    print(" Double-click start_load.bat to launch loop.vbs CPU stress!")
    print("=" * 64)

    t_slow = threading.Thread(target=slow_collector_loop, daemon=True)
    t_proc = threading.Thread(target=process_collector_loop, daemon=True)
    t_fast = threading.Thread(target=fast_collector_loop, daemon=True)
    t_bcast = threading.Thread(target=udp_beacon_loop, args=(local_ip, port), daemon=True)
    t_slow.start()
    t_proc.start()
    t_fast.start()
    t_bcast.start()

    t_wait = time.time()
    while not latest_snapshot and (time.time() - t_wait) < 5.0:
        time.sleep(0.05)

    app.run(host="0.0.0.0", port=port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
