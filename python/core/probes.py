# -*- coding: utf-8 -*-
"""
Safe Linux System & Network Probes (Bug-Fix #3 & #5)
- Handles N/A, missing IPv4, down links safely without regex/index crashes
- Always uses `with open(...)` context managers on /sys/class/net
- Uses x86_64 Assembly helper `easyli-sysprobe` when present, with safe Python fallback
License: GNU GPLv3
"""

import concurrent.futures
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.request

_HUD_LOCK = threading.Lock()
_HUD_CACHE = None
_HUD_CACHE_TS = 0.0
_HUD_REFRESHING = False
_HUD_TTL_S = 8.0

_INTERNET_ENDPOINTS = (
    ("1.1.1.1", 443),
    ("8.8.8.8", 443),
    ("9.9.9.9", 443),
    ("1.1.1.1", 53),
    ("8.8.8.8", 53),
    ("208.67.222.222", 443),
)


def invalidate_hud_cache():
    global _HUD_CACHE, _HUD_CACHE_TS
    with _HUD_LOCK:
        _HUD_CACHE = None
        _HUD_CACHE_TS = 0.0


def run_cmd(cmd, capture=False, timeout=15):
    try:
        if capture:
            return subprocess.check_output(
                cmd, text=True, stderr=subprocess.STDOUT, timeout=timeout
            )
        subprocess.run(cmd, check=True, timeout=timeout)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return "" if capture else False


def _default_route_info():
    out = run_cmd(["ip", "route", "show", "default"], capture=True)
    iface = ""
    gw = "N/A"
    if out:
        tokens = out.split()
        if "dev" in tokens:
            idx = tokens.index("dev")
            if idx + 1 < len(tokens):
                iface = tokens[idx + 1]
        m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            gw = m.group(1)
    return iface, gw


def get_active_iface() -> str:
    iface, _ = _default_route_info()
    if iface:
        return iface
    out_br = run_cmd(["ip", "-br", "link"], capture=True)
    if out_br:
        for line in out_br.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] != "lo" and "UP" in parts[1]:
                return parts[0]
        for line in out_br.splitlines():
            parts = line.split()
            if parts and parts[0] != "lo":
                return parts[0]
    return "N/A"


def get_ip(iface: str) -> str:
    if not iface or iface == "N/A":
        return "N/A"
    out = run_cmd(["ip", "-4", "addr", "show", iface], capture=True)
    if not out:
        return "N/A"
    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", out)
    return m.group(1) if m else "N/A"


def get_mac(iface: str) -> str:
    if not iface or iface == "N/A":
        return "N/A"
    sys_addr = f"/sys/class/net/{iface}/address"
    if os.path.exists(sys_addr):
        try:
            with open(sys_addr, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
        except OSError:
            pass
    out = run_cmd(["ip", "link", "show", iface], capture=True)
    if not out:
        return "N/A"
    m = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", out)
    return m.group(1) if m else "N/A"


def get_gateway() -> str:
    _, gw = _default_route_info()
    return gw


def get_hostname() -> str:
    try:
        return socket.gethostname() or "N/A"
    except OSError:
        return "N/A"


def _probe_tcp_endpoint(host: str, port: int, timeout: float = 1.2) -> bool:
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _probe_dns_or_http() -> bool:
    try:
        res = socket.getaddrinfo("deb.kali.org", 443, type=socket.SOCK_STREAM)
        if res:
            return True
    except OSError:
        pass
    try:
        req = urllib.request.Request(
            "http://connectivitycheck.gstatic.com/generate_204",
            method="HEAD",
            headers={"User-Agent": "easyli/26.1.1"},
        )
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if 200 <= getattr(resp, "status", 0) < 400:
                return True
    except Exception:
        pass
    return False


def check_internet() -> bool:
    """Concurrent multi-endpoint TCP probe with DNS/HTTP fallback."""
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(_INTERNET_ENDPOINTS))
    try:
        futures = [
            pool.submit(_probe_tcp_endpoint, host, port, 1.2)
            for host, port in _INTERNET_ENDPOINTS
        ]
        try:
            for fut in concurrent.futures.as_completed(futures, timeout=1.4):
                try:
                    if fut.result():
                        return True
                except Exception:
                    continue
        except concurrent.futures.TimeoutError:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return _probe_dns_or_http()


def read_iface_bytes(iface: str):
    if not iface or iface == "N/A":
        return None
    rx_path = f"/sys/class/net/{iface}/statistics/rx_bytes"
    tx_path = f"/sys/class/net/{iface}/statistics/tx_bytes"
    try:
        with open(rx_path, "r", encoding="utf-8") as frx:
            rx = int(frx.read().strip())
        with open(tx_path, "r", encoding="utf-8") as ftx:
            tx = int(ftx.read().strip())
        return rx, tx
    except (OSError, ValueError):
        return None


def _compute_hud_snapshot(include_internet: bool = True) -> dict:
    iface, gw = _default_route_info()
    if not iface:
        iface = get_active_iface()
    return {
        "iface": iface,
        "ip": get_ip(iface),
        "gateway": gw,
        "mac": get_mac(iface),
        "hostname": get_hostname(),
        "online": check_internet() if include_internet else None,
    }


def _bg_refresh_hud():
    global _HUD_CACHE, _HUD_CACHE_TS, _HUD_REFRESHING
    try:
        snap = _compute_hud_snapshot(include_internet=True)
        with _HUD_LOCK:
            _HUD_CACHE = snap
            _HUD_CACHE_TS = time.monotonic()
    finally:
        with _HUD_LOCK:
            _HUD_REFRESHING = False


def collect_hud_snapshot(force: bool = False) -> dict:
    """Return fast local HUD immediately and refresh internet status asynchronously."""
    global _HUD_CACHE, _HUD_CACHE_TS, _HUD_REFRESHING
    now = time.monotonic()
    with _HUD_LOCK:
        if not force and _HUD_CACHE is not None:
            age = now - _HUD_CACHE_TS
            if age < _HUD_TTL_S:
                return dict(_HUD_CACHE)
            if not _HUD_REFRESHING:
                _HUD_REFRESHING = True
                threading.Thread(target=_bg_refresh_hud, daemon=True).start()
            return dict(_HUD_CACHE)

    if force:
        snap = _compute_hud_snapshot(include_internet=True)
        with _HUD_LOCK:
            _HUD_CACHE = snap
            _HUD_CACHE_TS = time.monotonic()
        return dict(snap)

    # First paint: instant local interface/IP/MAC/hostname (~3ms), internet checked in background
    fast_snap = _compute_hud_snapshot(include_internet=False)
    with _HUD_LOCK:
        _HUD_CACHE = fast_snap
        _HUD_CACHE_TS = 0.0
        if not _HUD_REFRESHING:
            _HUD_REFRESHING = True
            threading.Thread(target=_bg_refresh_hud, daemon=True).start()
    return dict(fast_snap)


def query_asm_sysprobe() -> dict:
    """Invoke compiled x86_64 Assembly sysprobe if available; otherwise parse /proc safely."""
    lib_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    probe_bin = os.path.join(lib_dir, "easyli-sysprobe")
    if os.path.isfile(probe_bin) and os.access(probe_bin, os.X_OK):
        raw = run_cmd([probe_bin], capture=True, timeout=3)
        if raw:
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                pass
    # Safe Python fallback
    mem = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                k, _, rest = line.partition(":")
                parts = rest.strip().split()
                if parts and parts[0].isdigit():
                    mem[k] = int(parts[0]) * 1024
    except OSError:
        pass
    uptime_s = 0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_s = int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    return {
        "arch": os.uname().machine,
        "uptime_s": uptime_s,
        "total_ram_bytes": mem.get("MemTotal", 0),
        "free_ram_bytes": mem.get("MemAvailable", mem.get("MemFree", 0)),
        "source": "procfs-fallback",
    }
