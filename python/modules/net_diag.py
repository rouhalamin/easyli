# -*- coding: utf-8 -*-
"""
Modules 04, 05, 08, 09, 10, 11, 19, 22
- Submenu loop retention across all capabilities (explicit 0 Back or Ctrl+E Exit)
- Enhanced Port Scanner (0-65535 all-ports preset + MAC, Hostname & OS detection)
- Real interactive Telnet client with IAC negotiation
License: GNU GPLv3
"""

import concurrent.futures
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import termios
import time
import tty
import urllib.request
from datetime import datetime

from core.probes import collect_hud_snapshot, get_mac, read_iface_bytes, run_cmd
from core.theme import (
    BLD,
    ExitRequested,
    GH_AMBER,
    GH_BLUE,
    GH_BORDER,
    GH_GRAY,
    GH_GREEN,
    GH_RED,
    GH_TEXT,
    TypingIndicator,
    draw_screen,
    get_input,
    hline,
    pause,
    poll_control_key,
    read_line,
    R,
)


# ── PURE HELPERS (UNIT-TESTABLE) ─────────────────────────────────────────────
def parse_port_spec(spec: str):
    """Parse port strings including 0-65535 (normalized to 1..65535)."""
    seen = set()
    ports = []
    for raw in (spec or "").split(","):
        part = raw.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if a.strip().isdigit() and b.strip().isdigit():
                lo, hi = int(a.strip()), int(b.strip())
                if 0 <= lo <= hi <= 65535:
                    if lo == 0 and hi >= 1:
                        lo = 1
                    if lo >= 1:
                        for p in range(lo, hi + 1):
                            if p not in seen:
                                seen.add(p)
                                ports.append(p)
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535 and p not in seen:
                seen.add(p)
                ports.append(p)
    ports.sort()
    return ports


def guess_os_from_ttl_and_ports(ttl, open_rows: list) -> str:
    """Estimate target OS from ICMP TTL and observed service banners/ports."""
    banners = " ".join(
        f"{r.get('service', '')} {r.get('banner', '')}".lower()
        for r in (open_rows or [])
    )
    ports = {int(r.get("port", 0)) for r in (open_rows or [])}

    if "kali" in banners:
        return "Linux (Kali Linux)"
    if "ubuntu" in banners:
        return "Linux (Ubuntu)"
    if "debian" in banners:
        return "Linux (Debian)"
    if "openssh" in banners and (ttl is None or ttl <= 64):
        return "Linux / Unix (OpenSSH)"
    if "microsoft" in banners or "iis" in banners or 3389 in ports or 445 in ports:
        if ttl is None or ttl > 64:
            return "Windows"

    if ttl is not None:
        if ttl <= 64:
            return f"Linux / Unix / macOS (TTL={ttl})"
        if ttl <= 128:
            return f"Windows (TTL={ttl})"
        return f"Network Appliance / BSD / Cisco (TTL={ttl})"
    return "Unknown (ICMP filtered / no OS signature)"


def parse_arp_mac_for_ip(ip_addr: str, arp_text: str = "", neigh_text: str = "") -> str:
    """Extract MAC address for an IPv4 target from /proc/net/arp or `ip neigh` output."""
    for line in (arp_text or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == ip_addr:
            mac = parts[3].lower()
            if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac) and mac != "00:00:00:00:00:00":
                return mac
    for line in (neigh_text or "").splitlines():
        parts = line.split()
        if parts and parts[0] == ip_addr and "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts):
                mac = parts[idx + 1].lower()
                if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac) and mac != "00:00:00:00:00:00":
                    return mac
    return ""


def process_telnet_iac(data: bytes):
    """
    Separate clean printable text/control bytes from Telnet IAC (0xFF) sequences,
    and generate minimal safe WONT/DONT responses so login prompts appear cleanly.
    Returns (display_bytes, reply_bytes).
    """
    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
    out = bytearray()
    reply = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == IAC:
            if i + 1 >= n:
                break
            cmd = data[i + 1]
            if cmd == IAC:
                out.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= n:
                    break
                opt = data[i + 2]
                if cmd == DO:
                    reply.extend((IAC, WONT, opt))
                elif cmd == WILL:
                    reply.extend((IAC, DONT, opt))
                i += 3
            elif cmd == SB:
                end = data.find(bytes((IAC, SE)), i + 2)
                if end == -1:
                    break
                i = end + 2
            else:
                i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out), bytes(reply)


def _lookup_target_identity(target: str, snap: dict) -> dict:
    """Resolve IP, Hostname, MAC, ICMP TTL, and optional nmap OS info for target."""
    ip_addr = target
    try:
        ip_addr = socket.gethostbyname(target)
    except OSError:
        pass

    hostname = "Unknown"
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_addr)
    except OSError:
        if shutil.which("avahi-resolve"):
            av = run_cmd(["avahi-resolve", "-a", ip_addr], capture=True, timeout=2)
            if av and "\t" in av:
                hostname = av.strip().split("\t")[-1]

    ttl = None
    ping_out = run_cmd(["ping", "-c", "1", "-W", "1", ip_addr], capture=True, timeout=3)
    if ping_out:
        m = re.search(r"ttl=(\d+)", ping_out, re.IGNORECASE)
        if m:
            ttl = int(m.group(1))

    mac = ""
    if ip_addr in ("127.0.0.1", "::1", snap.get("ip")):
        mac = snap.get("mac") or get_mac(snap.get("iface", ""))
    else:
        arp_txt = ""
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as f:
                arp_txt = f.read()
        except OSError:
            pass
        neigh_txt = run_cmd(["ip", "neigh", "show", ip_addr], capture=True, timeout=2) or ""
        mac = parse_arp_mac_for_ip(ip_addr, arp_txt, neigh_txt)
        if not mac and shutil.which("arp-scan") and os.geteuid() == 0:
            iface = snap.get("iface", "")
            if iface and iface != "N/A":
                as_out = run_cmd(["arp-scan", "-I", iface, ip_addr], capture=True, timeout=4)
                m_mac = re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", as_out or "")
                if m_mac:
                    mac = m_mac.group(0).lower()

    os_guess = ""
    if shutil.which("nmap") and os.geteuid() == 0:
        nm = run_cmd(["nmap", "-O", "--osscan-limit", "-T4", "-F", ip_addr], capture=True, timeout=8)
        m_os = re.search(r"OS details:\s*(.+)", nm or "") or re.search(r"Running:\s*(.+)", nm or "")
        if m_os:
            os_guess = m_os.group(1).strip()

    return {
        "ip": ip_addr,
        "hostname": hostname,
        "mac": mac or "N/A (Remote / Routed)",
        "ttl": ttl,
        "os_nmap": os_guess,
    }


# ── [ 04 ] SMART PING ───────────────────────────────────────────────────────
def menu_ping(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 04 ]  Smart Ping", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Ping Host / IP")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        target = get_input("Target host or IP", "1.1.1.1 or github.com")
        if not target or target == "0":
            continue
        cnt_raw = get_input("Ping count (1-20, default 4)", "4")
        cnt = str(min(20, max(1, int(cnt_raw)))) if cnt_raw.isdigit() else "4"
        with TypingIndicator("Loading....."):
            out = run_cmd(["ping", "-c", cnt, "-W", "2", target], capture=True) or "Host unreachable."
        print()
        for line in out.splitlines():
            if "bytes from" in line:
                m = re.search(r"time=([\d.]+)", line)
                rtt = float(m.group(1)) if m else 999.0
                col = GH_GREEN if rtt < 50 else GH_AMBER if rtt < 150 else GH_RED
                print(f"  {col}{line}{R}")
            elif "loss" in line:
                col = GH_GREEN if " 0% packet loss" in line else GH_RED if "100% packet loss" in line else GH_AMBER
                print(f"  {col}{line}{R}")
            else:
                print(f"  {GH_GRAY}{line}{R}")
        pause()


# ── [ 05 ] NETWORK HOST SCANNER ─────────────────────────────────────────────
def menu_host_scan(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 05 ]  Network Host Scanner", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Scan Local Subnet / CIDR")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        ip_addr = snap["ip"]
        guess = ip_addr.rsplit(".", 1)[0] + ".0/24" if ip_addr != "N/A" else "192.168.1.0/24"
        subnet = get_input("Subnet CIDR", guess)
        if not subnet or subnet == "0":
            continue

        if mode == "ROOT" and shutil.which("arp-scan"):
            print(f"\n  {GH_GRAY}Running ARP discovery on {snap['iface']}...{R}\n")
            with TypingIndicator("Loading....."):
                out = run_cmd(["arp-scan", "--localnet", "-I", snap["iface"]], capture=True, timeout=20)
            for line in out.splitlines():
                if re.match(r"^\d+\.\d+\.\d+\.\d+\s+", line):
                    print(f"  {GH_GREEN}●{R} {GH_TEXT}{line}{R}")
        elif shutil.which("nmap"):
            print(f"\n  {GH_GRAY}Running non-intrusive host discovery ({subnet})...{R}\n")
            with TypingIndicator("Loading....."):
                out = run_cmd(["nmap", "-sn", subnet], capture=True, timeout=30)
            for h in re.findall(r"Nmap scan report for (.+)", out):
                print(f"  {GH_GREEN}●{R} {GH_TEXT}{h}{R}")
        else:
            base = ".".join(subnet.split(".")[:3])
            print(f"\n  {GH_GRAY}Running bounded ICMP sweep on {base}.1-254...{R}\n")
            def ping_one(i):
                host = f"{base}.{i}"
                res = subprocess.run(["ping", "-c", "1", "-W", "1", host], capture_output=True)
                return host if res.returncode == 0 else None

            with TypingIndicator("Loading....."):
                with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                    found_hosts = [h for h in pool.map(ping_one, range(1, 255)) if h]
            for found in found_hosts:
                print(f"  {GH_GREEN}●{R} {GH_TEXT}{found}{R}")
        pause()


# ── [ 08 ] DNS TOOLKIT ──────────────────────────────────────────────────────
def menu_dns(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 08 ]  DNS Toolkit", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Forward Record Lookup (A / AAAA / MX / NS / TXT)")
        print(f"  {GH_BLUE}[ 2 ]{R}  Reverse DNS Lookup (IP -> Hostname)")
        print(f"  {GH_BLUE}[ 3 ]{R}  Delegation Trace (dig +trace)")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 2 / 3 / 0")
        if ch in ("0", "00"):
            return
        elif ch == "1":
            domain = get_input("Domain", "github.com")
            if not domain or domain == "0":
                continue
            rtype = (get_input("Record Type", "A") or "A").upper()
            with TypingIndicator("Loading....."):
                if shutil.which("dig"):
                    out = run_cmd(["dig", "+noall", "+answer", domain, rtype], capture=True)
                else:
                    out = run_cmd(["nslookup", f"-type={rtype}", domain], capture=True)
            print(f"\n{out or '  No records found.'}")
            pause()
        elif ch == "2":
            ip = get_input("IPv4 Address", "1.1.1.1")
            if not ip or ip == "0":
                continue
            try:
                with TypingIndicator("Loading....."):
                    host, _, _ = socket.gethostbyaddr(ip)
                print(f"\n  {GH_GREEN}✔ {ip} -> {host}{R}")
            except OSError:
                print(f"\n  {GH_AMBER}! No PTR record found for {ip}.{R}")
            pause()
        elif ch == "3":
            domain = get_input("Domain to trace", "github.com")
            if not domain or domain == "0":
                continue
            if not shutil.which("dig"):
                print(f"  {GH_AMBER}! dig not found (install dnsutils).{R}")
            else:
                with TypingIndicator("Loading....."):
                    out = run_cmd(["dig", "+trace", domain], capture=True, timeout=25)
                print(out or "  Trace timed out.")
            pause()


# ── [ 09 ] PORT SCANNER (All Ports + MAC / Hostname / OS) ───────────────────
def menu_portscan(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 09 ]  TCP Port Scanner & Device Inspector", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Quick Common Ports (FTP, SSH, HTTP, SMB, RDP, DBs)")
        print(f"  {GH_BLUE}[ 2 ]{R}  Standard Ports (1-1024)")
        print(f"  {GH_BLUE}[ 3 ]{R}  All Ports Full Scan (0-65535)")
        print(f"  {GH_BLUE}[ 4 ]{R}  Custom Port / Range (e.g. 22,80,443 or 0-65535)")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose scan mode", "1 / 2 / 3 / 4 / 0")
        if ch in ("0", "00"):
            return
        if ch not in ("1", "2", "3", "4"):
            continue

        target = get_input("Target IP or hostname", "127.0.0.1")
        if not target or target == "0":
            continue

        if ch == "1":
            spec = "21,22,23,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443"
        elif ch == "2":
            spec = "1-1024"
        elif ch == "3":
            spec = "0-65535"
        else:
            spec = get_input("Ports (single, comma, or range)", "22,80,443 or 0-65535")
            if not spec or spec == "0":
                continue

        ports = parse_port_spec(spec)
        if not ports:
            print(f"  {GH_RED}✘ No valid ports specified.{R}")
            pause()
            continue

        print(f"\n  {GH_GRAY}Inspecting target identity & scanning {len(ports)} port(s)...{R}")
        with TypingIndicator("Loading....."):
            ident = _lookup_target_identity(target, snap)

            rows = []
            lib_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            go_bin = os.path.join(lib_dir, "easyli-net")
            go_timeout = 140 if len(ports) > 5000 else 45
            used_go = False

            if os.path.isfile(go_bin) and os.access(go_bin, os.X_OK):
                raw = run_cmd([go_bin, "scan-ports", ident["ip"], spec], capture=True, timeout=go_timeout)
                if raw:
                    try:
                        rows = json.loads(raw) or []
                        used_go = True
                    except json.JSONDecodeError:
                        rows = []

        if not used_go:
            max_w = 256 if len(ports) > 2000 else 64
            conn_to = 0.25 if len(ports) > 2000 else 0.5
            done_cnt = 0

            def probe_port(p: int):
                sock = None
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(conn_to)
                    if sock.connect_ex((ident["ip"], p)) == 0:
                        banner = ""
                        try:
                            sock.settimeout(0.25)
                            banner = sock.recv(96).decode("utf-8", errors="ignore").strip().replace("\r", " ").replace("\n", " ")
                        except OSError:
                            banner = ""
                        try:
                            svc = socket.getservbyport(p, "tcp")
                        except OSError:
                            svc = ""
                        return {"port": p, "service": svc, "banner": banner}
                except OSError:
                    return None
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as executor:
                for res in executor.map(probe_port, ports):
                    done_cnt += 1
                    if len(ports) > 1024 and done_cnt % 500 == 0:
                        pct = int((done_cnt / len(ports)) * 100)
                        sys.stdout.write(f"\r  {GH_GRAY}Progress: {done_cnt}/{len(ports)} ({pct}%){R}")
                        sys.stdout.flush()
                    if res is not None:
                        rows.append(res)
            if len(ports) > 1024:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()

        os_label = ident["os_nmap"] or guess_os_from_ttl_and_ports(ident["ttl"], rows)

        print()
        print(f"  {GH_BLUE}{BLD}Target Profile{R}")
        hline("─", GH_BORDER)
        print(f"  {GH_GRAY}Target IP :{R} {GH_TEXT}{ident['ip']}{R}")
        print(f"  {GH_GRAY}Hostname  :{R} {GH_TEXT}{ident['hostname']}{R}")
        print(f"  {GH_GRAY}MAC Addr  :{R} {GH_TEXT}{ident['mac']}{R}")
        print(f"  {GH_GRAY}OS Detect :{R} {GH_GREEN}{os_label}{R}\n")

        print(f"  {GH_BLUE}{'PORT':<8}{'SERVICE':<14}BANNER{R}")
        hline("─", GH_BORDER)
        for r in rows:
            print(f"  {GH_GREEN}{r['port']:<8}{GH_TEXT}{r.get('service',''):<14}{GH_GRAY}{r.get('banner','')[:48]}{R}")
        if not rows:
            print(f"  {GH_AMBER}No open TCP ports detected in range {spec}.{R}")
        print(f"\n  {GH_GRAY}Scan complete ({len(ports)} port(s) checked). Open ports: {len(rows)}{R}")
        pause()


# ── [ 10 ] TRAFFIC GRAPH (LIVE, IN-PLACE, FLICKER-FREE) ──────────────────────
def _fmt_bps(bps: float) -> str:
    if bps >= 1_000_000:
        return f"{bps / 1_000_000:6.2f} MB/s"
    if bps >= 1_000:
        return f"{bps / 1_000:6.2f} KB/s"
    return f"{bps:6.0f}  B/s"


def menu_traffic_graph(mode: str):
    while True:
        snap = collect_hud_snapshot()
        iface = snap["iface"]
        draw_screen("[ 10 ]  Live Traffic Graph (In-Place)", snap, mode)
        print(f"  {GH_GRAY}Interface: {GH_TEXT}{iface}{GH_GRAY}  |  Press 'q' or Ctrl+C to pause  |  Ctrl+E to exit{R}\n")

        initial = read_iface_bytes(iface)
        if initial is None:
            print(f"  {GH_RED}✘ Cannot read statistics for interface '{iface}'.{R}")
            ch = get_input("Enter 1 to retry or 0 for Back", "0")
            if ch in ("0", "00", ""):
                return
            continue

        prev_rx, prev_tx = initial
        prev_t = time.monotonic()
        rx_hist, tx_hist = [], []
        peak_bps = 100_000.0
        sys.stdout.write("\033[?25l")
        print("\n" * 7)

        try:
            while True:
                key = poll_control_key(1.0)
                if key == "exit":
                    raise ExitRequested()
                if key == "back":
                    break

                now_t = time.monotonic()
                dt = max(now_t - prev_t, 0.05)
                cur = read_iface_bytes(iface)
                if cur is None:
                    sys.stdout.write("\033[8A\r  \033[KInterface down or changed.\n")
                    break
                rx, tx = cur
                drx = max(0.0, (rx - prev_rx) / dt)
                dtx = max(0.0, (tx - prev_tx) / dt)
                prev_rx, prev_tx, prev_t = rx, tx, now_t

                rx_hist = (rx_hist + [drx])[-32:]
                tx_hist = (tx_hist + [dtx])[-32:]
                peak_bps = max(peak_bps * 0.9, max(rx_hist + tx_hist + [1024.0]))

                rx_bar_n = int(min(1.0, drx / peak_bps) * 34)
                tx_bar_n = int(min(1.0, dtx / peak_bps) * 34)
                rx_bar = f"{GH_GREEN}{'█' * rx_bar_n}{GH_BORDER}{'░' * (34 - rx_bar_n)}{R}"
                tx_bar = f"{GH_BLUE}{'█' * tx_bar_n}{GH_BORDER}{'░' * (34 - tx_bar_n)}{R}"

                sparks = " ▁▂▃▄▅▆▇█"
                rx_spark = "".join(sparks[min(8, int((v / peak_bps) * 8))] for v in rx_hist)
                tx_spark = "".join(sparks[min(8, int((v / peak_bps) * 8))] for v in tx_hist)

                sys.stdout.write("\033[8A")
                lines = [
                    f"  {GH_GRAY}Sampled {datetime.now().strftime('%H:%M:%S')}  (dt={dt:.2f}s, scale={_fmt_bps(peak_bps).strip()}){R}",
                    f"  {GH_GREEN}RX{R} [{rx_bar}] {_fmt_bps(drx)}",
                    f"  {GH_BLUE}TX{R} [{tx_bar}] {_fmt_bps(dtx)}",
                    f"  {GH_GRAY}RX History:{R} {GH_GREEN}{rx_spark:<32}{R}",
                    f"  {GH_GRAY}TX History:{R} {GH_BLUE}{tx_spark:<32}{R}",
                    f"  {GH_GRAY}Cumulative:{R} RX {rx / 1048576:.2f} MB  |  TX {tx / 1048576:.2f} MB",
                    "",
                    f"  {GH_GRAY}[q / Ctrl+C] Stop graph   [Ctrl+E] Exit easyli{R}",
                ]
                for l in lines:
                    sys.stdout.write(f"\r\033[K{l}\n")
                sys.stdout.flush()
        finally:
            sys.stdout.write("\033[?25h")
            sys.stdout.flush()

        print()
        ch = get_input("Enter 1 to resume live graph or 0 for Back", "1 / 0")
        if ch in ("0", "00"):
            return


# ── [ 11 ] BANDWIDTH MONITOR ────────────────────────────────────────────────
def menu_bandwidth(mode: str):
    while True:
        snap = collect_hud_snapshot()
        iface = snap["iface"]
        draw_screen("[ 11 ]  Bandwidth Monitor", snap, mode)
        print(f"  {GH_GRAY}Interface: {GH_TEXT}{iface}{GH_GRAY}  |  Press 'q' or Ctrl+C to pause{R}\n")
        print(f"  {GH_BLUE}{'TIME':<10}{'RX SPEED':<15}{'TX SPEED':<15}{'TOTAL RX':<13}{'TOTAL TX'}{R}")
        hline("─", GH_BORDER)

        init = read_iface_bytes(iface)
        if init is None:
            print(f"  {GH_RED}✘ Interface statistics unavailable.{R}")
            ch = get_input("Enter 1 to retry or 0 for Back", "0")
            if ch in ("0", "00", ""):
                return
            continue

        prx, ptx = init
        pt = time.monotonic()
        while True:
            key = poll_control_key(1.0)
            if key == "exit":
                raise ExitRequested()
            if key == "back":
                break
            nt = time.monotonic()
            dt = max(nt - pt, 0.05)
            cur = read_iface_bytes(iface)
            if cur is None:
                print(f"  {GH_AMBER}! Interface unavailable.{R}")
                break
            rx, tx = cur
            drx = max(0.0, (rx - prx) / dt)
            dtx = max(0.0, (tx - ptx) / dt)
            prx, ptx, pt = rx, tx, nt
            print(
                f"  {GH_GRAY}{datetime.now().strftime('%H:%M:%S'):<10}{R}"
                f"{GH_GREEN}{_fmt_bps(drx):<15}{R}"
                f"{GH_BLUE}{_fmt_bps(dtx):<15}{R}"
                f"{GH_TEXT}{rx / 1048576:>7.2f} MB   {tx / 1048576:>7.2f} MB{R}"
            )

        print()
        ch = get_input("Enter 1 to resume monitor or 0 for Back", "1 / 0")
        if ch in ("0", "00"):
            return


# ── [ 19 ] INTERNET SPEED TEST ──────────────────────────────────────────────
def menu_speedtest(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 19 ]  Internet Speed Test", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Run Speed Test (Latency, Download & Upload)")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        print(f"\n  {GH_GRAY}Measuring latency and download/upload throughput...{R}\n")
        lat_ms = None
        dl_mbps = 0.0
        ul_mbps = 0.0
        dl_err = ""
        with TypingIndicator("Loading....."):
            sock = None
            try:
                t0 = time.monotonic()
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3.0)
                sock.connect(("1.1.1.1", 443))
                lat_ms = (time.monotonic() - t0) * 1000.0
            except OSError:
                pass
            finally:
                if sock is not None:
                    sock.close()

            try:
                t0 = time.monotonic()
                req = urllib.request.Request(
                    "https://speed.cloudflare.com/__down?bytes=5000000",
                    headers={"User-Agent": "easyli-speedtest/26.1.1"},
                )
                total = 0
                with urllib.request.urlopen(req, timeout=15) as resp:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                elapsed = max(time.monotonic() - t0, 0.01)
                dl_mbps = (total * 8) / (elapsed * 1_000_000)
            except Exception as exc:
                dl_err = str(exc)

            try:
                payload = b"0" * 1_000_000
                req = urllib.request.Request(
                    "https://speed.cloudflare.com/__up",
                    data=payload,
                    method="POST",
                    headers={"User-Agent": "easyli-speedtest/26.1.1", "Content-Type": "application/octet-stream"},
                )
                t0 = time.monotonic()
                with urllib.request.urlopen(req, timeout=15) as resp:
                    resp.read(256)
                elapsed = max(time.monotonic() - t0, 0.01)
                ul_mbps = (len(payload) * 8) / (elapsed * 1_000_000)
            except Exception:
                pass

        if dl_err:
            print(f"  {GH_AMBER}! Download probe note: {dl_err}{R}")
        print(f"  {GH_GRAY}Latency  :{R} {GH_GREEN}{f'{lat_ms:.1f} ms' if lat_ms else 'N/A'}{R}")
        print(f"  {GH_GRAY}Download :{R} {GH_GREEN}{dl_mbps:.2f} Mbps{R}")
        print(f"  {GH_GRAY}Upload   :{R} {GH_BLUE}{ul_mbps:.2f} Mbps{R}")
        pause()


# ── [ 22 ] EXTRA PROTOCOLS (TELNET / FTP / HTTP) ────────────────────────────
def _run_interactive_telnet(host: str, port: int):
    """Real full-duplex interactive Telnet client with IAC handling."""
    print(f"\n  {GH_BLUE}Connecting to telnet://{host}:{port} ...{R}")
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=5.0)
        sock.setblocking(False)
    except OSError as exc:
        print(f"  {GH_RED}✘ Could not connect to {host}:{port} — {exc}{R}")
        return

    print(f"  {GH_GREEN}✔ Connected.{R} {GH_GRAY}Press Ctrl+] to disconnect back to menu  |  Ctrl+E to exit easyli{R}\n")

    if not sys.stdin.isatty():
        sock.close()
        return

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        while True:
            rlist, _, _ = select.select([sock, sys.stdin], [], [], 0.2)
            if sock in rlist:
                try:
                    raw = sock.recv(4096)
                except BlockingIOError:
                    raw = b""
                except OSError:
                    break
                if not raw:
                    sys.stdout.write(f"\r\n  {GH_GRAY}[Connection closed by remote host]{R}\r\n")
                    sys.stdout.flush()
                    break
                text_bytes, reply = process_telnet_iac(raw)
                if reply:
                    try:
                        sock.sendall(reply)
                    except OSError:
                        break
                if text_bytes:
                    sys.stdout.buffer.write(text_bytes)
                    sys.stdout.buffer.flush()
            if sys.stdin in rlist:
                data = os.read(fd, 64)
                if not data:
                    continue
                if b"\x05" in data:  # Ctrl+E -> immediate authorized app exit
                    raise ExitRequested()
                if b"\x1d" in data:  # Ctrl+] -> disconnect back to submenu
                    sys.stdout.write(f"\r\n  {GH_AMBER}[Telnet disconnected]{R}\r\n")
                    sys.stdout.flush()
                    break
                if b"\x03" in data:  # Ctrl+C -> send BREAK/Ctrl+C to remote without closing easyli
                    pass
                out_bytes = data.replace(b"\r", b"\r\n")
                try:
                    sock.sendall(out_bytes)
                except OSError:
                    break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        try:
            sock.close()
        except OSError:
            pass


def menu_protocols(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 22 ]  Extra Protocols (T / F / H)", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  HTTP / HTTPS Header Check & Security Guide")
        print(f"  {GH_BLUE}[ 2 ]{R}  FTP Security Notes & Banner Check")
        print(f"  {GH_BLUE}[ 3 ]{R}  Telnet Interactive Session (Login & Commands)")
        if mode == "ROOT":
            print(f"  {GH_BLUE}[ 4 ]{R}  Start Quick Local Python HTTP File Server (Port 8080)")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1-4 / 0" if mode == "ROOT" else "1-3 / 0")
        if ch in ("0", "00"):
            return
        elif ch == "1":
            url = get_input("URL to inspect", "https://easyli.netlify.app/")
            if url and url != "0" and url.startswith(("http://", "https://")):
                try:
                    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "easyli/26.1.1"})
                    with urllib.request.urlopen(req, timeout=6) as resp:
                        print(f"\n  {GH_GREEN}HTTP {resp.status}{R}")
                        for k, v in resp.headers.items():
                            print(f"  {GH_GRAY}{k}:{R} {GH_TEXT}{v}{R}")
                except Exception as exc:
                    print(f"  {GH_RED}✘ {exc}{R}")
            print(f"\n  {GH_GRAY}Beginner Tip: Always prefer HTTPS (TLS) over plaintext HTTP for credentials.{R}")
            pause()
        elif ch == "2":
            print(f"\n  {GH_AMBER}Security Note:{R} FTP (port 21) sends passwords in plaintext. Prefer SFTP/SSHFS.")
            host = get_input("Host to probe port 21 (0 / Enter to skip)", "127.0.0.1")
            if host and host != "0":
                _quick_banner(host, 21)
            pause()
        elif ch == "3":
            print(f"\n  {GH_AMBER}Security Note:{R} Telnet sends traffic unencrypted. Prefer SSH (option 06) for production.")
            host = get_input("Telnet host or IP (0 / Enter to cancel)", "192.168.1.1")
            if host and host != "0":
                port_raw = get_input("Telnet port", "23") or "23"
                port = int(port_raw) if port_raw.isdigit() and 1 <= int(port_raw) <= 65535 else 23
                _run_interactive_telnet(host, port)
                pause()
        elif ch == "4" and mode == "ROOT":
            print(f"\n  {GH_GRAY}Serving current directory on http://0.0.0.0:8080 (press 'q' or Ctrl+C to stop)...{R}")
            proc = subprocess.Popen([sys.executable, "-m", "http.server", "8080"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                while proc.poll() is None:
                    k = poll_control_key(0.5)
                    if k in ("back", "exit"):
                        proc.terminate()
                        if k == "exit":
                            raise ExitRequested()
                        break
            finally:
                if proc.poll() is None:
                    proc.terminate()
            pause()


def _quick_banner(host: str, port: int):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        if sock.connect_ex((host, port)) == 0:
            sock.settimeout(0.6)
            banner = sock.recv(128).decode("utf-8", errors="ignore").strip()
            print(f"  {GH_GREEN}✔ Port {port} open{R}: {banner or '(no banner)'}")
        else:
            print(f"  {GH_GRAY}Port {port} closed or filtered.{R}")
    except OSError as exc:
        print(f"  {GH_GRAY}Probe note: {exc}{R}")
    finally:
        if sock is not None:
            sock.close()
