import threading
import time

try:
    import board
    import adafruit_dht
    HAS_DHT_LIB = True
except Exception:
    board = None
    adafruit_dht = None
    HAS_DHT_LIB = False

try:
    from RPLCD.i2c import CharLCD
    HAS_LCD_LIB = True
except Exception:
    CharLCD = None
    HAS_LCD_LIB = False

# In-memory non-blocking state (never blocks Flask or device poller)
_dht_cfg = {
    "pin_name": "D27",
    "sensor_type": "DHT22",
    "simulated": False,
    "sim_temp_c": 28.5,
    "sim_humidity_pct": 52.0,
    "reinit_needed": True,
}
_dht_stats = {
    "temperature_c": None,
    "humidity_percent": None,
    "good_reads": 0,
    "bad_reads": 0,
    "last_error": None,
    "last_ok_ts": None,
    "connected": False,
    "history": [],
}

_lcd_state = {
    "connected": False,
    "address": "0x27",
    "cols": 16,
    "rows": 2,
    "backlight": True,
    "mode": "auto",  # auto | ip | env | risk | custom
    "line1": "SentinelPi Ready",
    "line2": "Starting...     ",
    "step_label": "Booting",
    "last_error": None,
    "blink_requested": False,
}
_lcd_carousel_idx = 0
_lcd_event_override = {"until_ts": 0.0, "line1": "", "line2": "", "step_label": ""}


def _record_dht_history(now, t, h):
    hist = _dht_stats["history"]
    hist.append((now, t, h))
    cutoff = now - 600.0
    while len(hist) > 240 or (hist and hist[0][0] < cutoff):
        hist.pop(0)


def _hardware_worker_loop():
    dht_dev = None
    lcd_dev = None
    last_dht_ts = 0.0
    last_lcd_l1 = None
    last_lcd_l2 = None
    last_lcd_bl = None

    # Initialize LCD once in hardware thread
    if HAS_LCD_LIB:
        for addr in (0x27, 0x3F):
            try:
                lcd_dev = CharLCD(
                    i2c_expander="PCF8574",
                    address=addr,
                    port=1,
                    cols=16,
                    rows=2,
                    dotsize=8,
                    backlight_enabled=True,
                )
                _lcd_state["connected"] = True
                _lcd_state["address"] = hex(addr)
                _lcd_state["last_error"] = None
                break
            except Exception as e:
                _lcd_state["last_error"] = str(e)

    while True:
        now = time.time()
        # 1. Handle DHT22 reading every 2.5s
        if now - last_dht_ts >= 2.5:
            last_dht_ts = now
            if _dht_cfg.get("simulated"):
                t = round(float(_dht_cfg["sim_temp_c"]), 1)
                h = round(float(_dht_cfg["sim_humidity_pct"]), 1)
                _dht_stats["temperature_c"] = t
                _dht_stats["humidity_percent"] = h
                _dht_stats["good_reads"] += 1
                _dht_stats["last_ok_ts"] = now
                _dht_stats["connected"] = True
                _record_dht_history(now, t, h)
            elif HAS_DHT_LIB:
                if _dht_cfg.get("reinit_needed") or dht_dev is None:
                    _dht_cfg["reinit_needed"] = False
                    if dht_dev is not None:
                        try:
                            dht_dev.exit()
                        except Exception:
                            pass
                    try:
                        pin = getattr(board, _dht_cfg["pin_name"])
                        s_cls = adafruit_dht.DHT11 if _dht_cfg["sensor_type"] == "DHT11" else adafruit_dht.DHT22
                        dht_dev = s_cls(pin, use_pulseio=False)
                        _dht_stats["connected"] = True
                    except Exception as e:
                        dht_dev = None
                        _dht_stats["connected"] = False
                        _dht_stats["last_error"] = str(e)

                if dht_dev is not None:
                    try:
                        t = dht_dev.temperature
                        h = dht_dev.humidity
                        if t is not None and h is not None:
                            _dht_stats["temperature_c"] = round(float(t), 1)
                            _dht_stats["humidity_percent"] = round(float(h), 1)
                            _dht_stats["good_reads"] += 1
                            _dht_stats["last_ok_ts"] = now
                            _dht_stats["last_error"] = None
                            _dht_stats["connected"] = True
                            _record_dht_history(now, _dht_stats["temperature_c"], _dht_stats["humidity_percent"])
                    except Exception as e:
                        _dht_stats["bad_reads"] += 1
                        _dht_stats["last_error"] = str(e)

        # 2. Handle 16x2 I2C LCD output every 0.5s
        if lcd_dev is not None:
            try:
                if _lcd_state.get("blink_requested"):
                    _lcd_state["blink_requested"] = False
                    for _ in range(3):
                        lcd_dev.backlight_enabled = False
                        time.sleep(0.35)
                        lcd_dev.backlight_enabled = True
                        time.sleep(0.35)

                bl = bool(_lcd_state.get("backlight", True))
                if bl != last_lcd_bl:
                    lcd_dev.backlight_enabled = bl
                    last_lcd_bl = bl

                l1 = str(_lcd_state.get("line1", ""))[:16].ljust(16)
                l2 = str(_lcd_state.get("line2", ""))[:16].ljust(16)
                if l1 != last_lcd_l1 or l2 != last_lcd_l2:
                    lcd_dev.clear()
                    lcd_dev.write_string(l1)
                    lcd_dev.crlf()
                    lcd_dev.write_string(l2)
                    last_lcd_l1 = l1
                    last_lcd_l2 = l2
                    _lcd_state["connected"] = True
            except Exception as e:
                _lcd_state["last_error"] = str(e)

        time.sleep(0.4)


def read_dht22():
    now = time.time()
    hist = _dht_stats["history"]
    temp_slope = 0.0
    hum_slope = 0.0
    if len(hist) >= 3:
        dt_min = (hist[-1][0] - hist[0][0]) / 60.0
        if dt_min >= 0.1:
            temp_slope = round((hist[-1][1] - hist[0][1]) / dt_min, 2)
            hum_slope = round((hist[-1][2] - hist[0][2]) / dt_min, 2)
    return {
        "ambient_temp_c": _dht_stats["temperature_c"],
        "humidity_percent": _dht_stats["humidity_percent"],
        "pin_name": _dht_cfg["pin_name"],
        "sensor_type": _dht_cfg["sensor_type"],
        "simulated": _dht_cfg["simulated"],
        "connected": _dht_stats["connected"],
        "good_reads": _dht_stats["good_reads"],
        "bad_reads": _dht_stats["bad_reads"],
        "last_error": _dht_stats["last_error"],
        "last_ok_ts": _dht_stats["last_ok_ts"],
        "temp_rate_c_per_min": temp_slope,
        "humidity_rate_per_min": hum_slope,
        "ts": now,
    }


def configure_dht(pin_name=None, sensor_type=None, simulated=None, sim_temp_c=None, sim_humidity_pct=None):
    if simulated is not None:
        _dht_cfg["simulated"] = bool(simulated)
    if sim_temp_c is not None:
        _dht_cfg["sim_temp_c"] = float(sim_temp_c)
    if sim_humidity_pct is not None:
        _dht_cfg["sim_humidity_pct"] = float(sim_humidity_pct)
    if pin_name and pin_name.upper() != _dht_cfg["pin_name"]:
        _dht_cfg["pin_name"] = pin_name.upper()
        _dht_cfg["reinit_needed"] = True
    if sensor_type and sensor_type.upper() != _dht_cfg["sensor_type"]:
        _dht_cfg["sensor_type"] = sensor_type.upper()
        _dht_cfg["reinit_needed"] = True
    if _dht_cfg["simulated"]:
        _dht_stats["temperature_c"] = round(float(_dht_cfg["sim_temp_c"]), 1)
        _dht_stats["humidity_percent"] = round(float(_dht_cfg["sim_humidity_pct"]), 1)
        _dht_stats["connected"] = True
        _record_dht_history(time.time(), _dht_stats["temperature_c"], _dht_stats["humidity_percent"])
    return read_dht22()


def write_lcd(line1, line2="", step_label=None, force=False):
    if step_label:
        _lcd_state["step_label"] = step_label
    _lcd_state["line1"] = str(line1 or "")[:16].ljust(16)
    _lcd_state["line2"] = str(line2 or "")[:16].ljust(16)
    return get_lcd_state()


def show_lcd_step_event(step_label, line1, line2, duration_sec=6.0):
    now = time.time()
    _lcd_event_override["until_ts"] = now + duration_sec
    _lcd_event_override["line1"] = str(line1 or "")[:16]
    _lcd_event_override["line2"] = str(line2 or "")[:16]
    _lcd_event_override["step_label"] = step_label
    return write_lcd(line1, line2, step_label=step_label, force=True)


def update_lcd_auto(summary_info):
    global _lcd_carousel_idx
    now = time.time()
    mode = _lcd_state["mode"]
    if mode != "custom" and now < _lcd_event_override["until_ts"]:
        return write_lcd(
            _lcd_event_override["line1"],
            _lcd_event_override["line2"],
            step_label=_lcd_event_override["step_label"],
        )

    if mode == "custom":
        return get_lcd_state()

    pi_ip = summary_info.get("pi_ip", "127.0.0.1")
    pi_port = summary_info.get("pi_port", 5000)
    t = _dht_stats["temperature_c"]
    h = _dht_stats["humidity_percent"]
    t_str = f"{t:.1f}C" if t is not None else "--C"
    h_str = f"{h:.1f}%" if h is not None else "--%"

    if mode == "ip":
        return write_lcd("Pi Web Dashboard", f"{pi_ip}:{pi_port}"[:16], step_label="Step: Pi LAN IP")

    if mode == "env":
        return write_lcd(f"Temp: {t_str}", f"Humi: {h_str}", step_label="Step: DHT22 Env")

    if mode == "risk":
        if summary_info.get("has_device"):
            dev = summary_info.get("device_name", "PC")[:7]
            lvl = summary_info.get("level", "LOW")[:4].upper()
            risk = int(summary_info.get("risk_score", 0))
            drv = summary_info.get("driver", "Normal")[:16]
            return write_lcd(f"{dev}:{lvl} {risk}%", drv, step_label="Step: ML Risk")
        return write_lcd("No PC Connected", f"{pi_ip}:{pi_port}"[:16], step_label="Step: Waiting")

    if summary_info.get("has_device") and (summary_info.get("level") == "High" or summary_info.get("risk_score", 0) >= 70):
        dev = summary_info.get("device_name", "PC")[:6]
        risk = int(summary_info.get("risk_score", 0))
        drv = summary_info.get("driver", "High Load!")[:16]
        return write_lcd(f"!ALERT {dev}:{risk}%", drv, step_label="Step: High Risk Alert!")

    _lcd_carousel_idx = (_lcd_carousel_idx + 1) % 3
    if _lcd_carousel_idx == 0:
        return write_lcd("1.Dashboard URL:", f"{pi_ip}:{pi_port}"[:16], step_label="Step 1: Dashboard IP")
    elif _lcd_carousel_idx == 1:
        return write_lcd("2.DHT22 Sensor:", f"T:{t_str} H:{h_str}"[:16], step_label="Step 2: DHT22 Env")
    else:
        if summary_info.get("has_device"):
            dev = summary_info.get("device_name", "PC")[:6]
            lvl = summary_info.get("level", "LOW")[:3].upper()
            cpu = int(summary_info.get("cpu", 0))
            ram = int(summary_info.get("ram", 0))
            return write_lcd(f"3.{dev}:{lvl} OK", f"CPU:{cpu}% RAM:{ram}%"[:16], step_label="Step 3: PC Telemetry")
        else:
            return write_lcd("3.Scanning LAN..", "Run agent.py PC", step_label="Step 3: Auto-Scan")


def control_lcd(mode=None, line1=None, line2=None, backlight=None, blink=False):
    if mode in ("auto", "ip", "env", "risk", "custom"):
        _lcd_state["mode"] = mode
        _lcd_event_override["until_ts"] = 0.0
    if backlight is not None:
        _lcd_state["backlight"] = bool(backlight)
    if line1 is not None or line2 is not None:
        _lcd_state["mode"] = "custom"
        write_lcd(
            line1 if line1 is not None else _lcd_state["line1"],
            line2 if line2 is not None else _lcd_state["line2"],
            step_label="Custom User Text",
            force=True,
        )
    if blink:
        _lcd_state["blink_requested"] = True
    return get_lcd_state()


def get_lcd_state():
    return dict(_lcd_state)


def read_all():
    return {
        **read_dht22(),
        "lcd": get_lcd_state(),
    }


_hw_thread = threading.Thread(target=_hardware_worker_loop, daemon=True)
_hw_thread.start()
