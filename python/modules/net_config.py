# -*- coding: utf-8 -*-
"""
Modules 01, 02, 03, 06, 07 — Network Configuration, MAC, Hostname, SSH Server, Network Services
Includes Bug-Fix #6: nmcli managed check + safe /etc/hostname & /etc/hosts backup/rollback
License: GNU GPLv3
"""

import ipaddress
import json
import os
import random
import re
import shutil
import subprocess
import time

from core.probes import collect_hud_snapshot, get_active_iface, get_hostname, get_ip, get_mac, invalidate_hud_cache, run_cmd
from core.theme import (
    BLD,
    GH_AMBER,
    GH_BLUE,
    GH_BORDER,
    GH_GRAY,
    GH_GREEN,
    GH_RED,
    GH_TEXT,
    confirm,
    draw_screen,
    get_input,
    get_secret,
    hline,
    pause,
    R,
)


def _ssh_cfg_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".config", "easyli", "ssh.json")


def _load_ssh_cfg() -> dict:
    p = _ssh_cfg_path()
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            pass
    return {"users": [], "port": 2222, "enabled": False}


def _save_ssh_cfg(cfg: dict):
    p = _ssh_cfg_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, p)


def _is_ssh_active() -> bool:
    for unit in ("ssh", "sshd", "ssh.socket"):
        res = subprocess.run(["systemctl", "is-active", "--quiet", unit], capture_output=True)
        if res.returncode == 0:
            return True
    return False


def apply_ssh_port_config(port: int, root_dir: str = "/"):
    """
    Update OpenSSH port cleanly across:
    - /etc/ssh/sshd_config (remove conflicting Port directives & enforce single Port)
    - /etc/ssh/sshd_config.d/99-easyli.conf (takes precedence at top Include)
    - /etc/systemd/system/ssh.socket.d/override.conf (handles Kali/Debian socket activation)
    """
    sshd_cfg = os.path.join(root_dir.rstrip("/") or "/", "etc/ssh/sshd_config").replace("//", "/")
    sshd_d = os.path.join(root_dir.rstrip("/") or "/", "etc/ssh/sshd_config.d").replace("//", "/")
    easyli_conf = os.path.join(sshd_d, "99-easyli.conf")
    sock_drop_dir = os.path.join(root_dir.rstrip("/") or "/", "etc/systemd/system/ssh.socket.d").replace("//", "/")
    sock_override = os.path.join(sock_drop_dir, "override.conf")

    if os.path.exists(sshd_cfg):
        with open(sshd_cfg, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        cleaned = []
        port_written = False
        for line in lines:
            if re.match(r"^\s*#?\s*Port\s+\d+", line):
                if not port_written:
                    cleaned.append(f"Port {port}")
                    port_written = True
                continue
            cleaned.append(line)
        if not port_written:
            cleaned.append(f"Port {port}")
        with open(sshd_cfg, "w", encoding="utf-8") as f:
            f.write("\n".join(cleaned) + "\n")

    if os.path.isdir(os.path.dirname(sshd_d)):
        os.makedirs(sshd_d, exist_ok=True)
        # Comment out conflicting Port lines inside any custom drop-ins except ours
        for fname in sorted(os.listdir(sshd_d)):
            if fname.endswith(".conf") and fname != "99-easyli.conf":
                fpath = os.path.join(sshd_d, fname)
                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        txt = f.read()
                    if re.search(r"^\s*Port\s+\d+", txt, flags=re.MULTILINE):
                        txt = re.sub(r"^(\s*Port\s+\d+)", r"# \1 (overridden by easyli)", txt, flags=re.MULTILINE)
                        with open(fpath, "w", encoding="utf-8") as f:
                            f.write(txt)
                except OSError:
                    pass
        with open(easyli_conf, "w", encoding="utf-8") as f:
            f.write(f"# Managed by easyli Virtual Server\nPort {port}\n")

    # Handle systemd ssh.socket activation override if systemd exists or creating drop-in
    sysd_base = os.path.dirname(sock_drop_dir)
    if os.path.isdir(sysd_base) or root_dir != "/":
        os.makedirs(sock_drop_dir, exist_ok=True)
        with open(sock_override, "w", encoding="utf-8") as f:
            f.write(f"[Socket]\nListenStream=\nListenStream={port}\n")


def _restart_ssh_services(port: int) -> tuple:
    """Validate sshd config, reload systemd, restart ssh/ssh.socket, and check listening port."""
    if shutil.which("sshd"):
        chk = subprocess.run(["sshd", "-t"], capture_output=True, text=True)
        if chk.returncode != 0:
            return False, (chk.stderr or chk.stdout or "sshd -t failed").strip()

    run_cmd(["systemctl", "daemon-reload"], capture=True)
    has_socket = subprocess.run(
        ["systemctl", "list-unit-files", "ssh.socket"],
        capture_output=True,
        text=True,
    )
    socket_exists = "ssh.socket" in (has_socket.stdout or "")
    if socket_exists:
        sock_active = subprocess.run(["systemctl", "is-enabled", "--quiet", "ssh.socket"], capture_output=True).returncode == 0
        if sock_active:
            run_cmd(["systemctl", "restart", "ssh.socket"], capture=True)
    ok = run_cmd(["systemctl", "restart", "ssh"], capture=True)
    if ok is False:
        ok2 = run_cmd(["systemctl", "restart", "sshd"], capture=True)
        if ok2 is False:
            return False, "systemctl restart ssh failed"

    ss_out = run_cmd(["ss", "-tln"], capture=True)
    listening = bool(re.search(rf":{port}\b", ss_out or ""))
    return True, f"Listening on :{port}" if listening else f"Restarted (configured :{port})"


def _is_nmcli_managed(iface: str) -> bool:
    if not shutil.which("nmcli"):
        return False
    out = run_cmd(["nmcli", "-t", "-f", "DEVICE,STATE", "device"], capture=True)
    for line in out.splitlines():
        dev, _, state = line.partition(":")
        if dev == iface and "unmanaged" not in state.lower():
            return True
    return False


# ── [ 01 ] IP CONFIGURATION ─────────────────────────────────────────────────
def menu_ip(mode: str):
    while True:
        snap = collect_hud_snapshot()
        iface = snap["iface"]
        draw_screen("[ 01 ]  IP Configuration", snap, mode)
        print(f"  {GH_GRAY}Active interface: {GH_TEXT}{BLD}{iface}{R}  ({snap['ip']})\n")
        if mode == "ROOT":
            print(f"  {GH_BLUE}[ 1 ]{R}  Set Static IP")
            print(f"  {GH_BLUE}[ 2 ]{R}  Switch to DHCP (automatic)")
            print(f"  {GH_BLUE}[ 3 ]{R}  Inspect Interface IP & Routing Table")
        else:
            print(f"  {GH_BLUE}[ 1 ]{R}  Inspect Interface IP & Routing Table  {GH_GRAY}(Read-Only in USER mode){R}")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 2 / 3 / 0" if mode == "ROOT" else "1 / 0")
        if ch in ("0", "00"):
            return
        if mode != "ROOT":
            if ch == "1":
                _show_ip_info(iface, snap, mode)
            continue
        if ch == "1":
            _set_static_ip(iface, snap, mode)
        elif ch == "2":
            _set_dhcp(iface, snap, mode)
        elif ch == "3":
            _show_ip_info(iface, snap, mode)


def _set_static_ip(iface: str, snap: dict, mode: str):
    draw_screen("[ 01.1 ]  Set Static IP", snap, mode)
    if iface == "N/A":
        print(f"  {GH_RED}✘ No active network interface detected.{R}")
        pause()
        return
    if not _is_nmcli_managed(iface):
        print(f"  {GH_AMBER}! Interface '{iface}' is not managed by NetworkManager.{R}")
        print(f"  {GH_GRAY}Aborting safely to avoid breaking active SSH/network sessions.{R}")
        pause()
        return

    ip_addr = get_input("IPv4 Address", "192.168.1.50")
    prefix = get_input("Prefix or Netmask", "24 or 255.255.255.0")
    gateway = get_input("Gateway", "192.168.1.1")
    dns = get_input("DNS Server", "1.1.1.1")

    try:
        ipaddress.IPv4Address(ip_addr)
        ipaddress.IPv4Address(gateway)
        ipaddress.IPv4Address(dns)
        if "." in prefix:
            prefix = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}", strict=False).prefixlen)
        else:
            p_int = int(prefix)
            if not (1 <= p_int <= 32):
                raise ValueError("prefix out of range")
    except Exception:
        print(f"\n  {GH_RED}✘ Invalid IPv4 / prefix / gateway / DNS format.{R}")
        pause()
        return

    if not confirm(f"Apply {ip_addr}/{prefix} (GW {gateway}) to {iface}?"):
        return

    conn = f"easyli-static-{iface}"
    run_cmd(["nmcli", "connection", "delete", conn], capture=True)
    steps = [
        ["nmcli", "connection", "add", "type", "ethernet", "con-name", conn, "ifname", iface, "ip4", f"{ip_addr}/{prefix}", "gw4", gateway],
        ["nmcli", "connection", "modify", conn, "ipv4.dns", dns, "ipv4.method", "manual"],
        ["nmcli", "connection", "up", conn],
    ]
    for cmd in steps:
        if run_cmd(cmd, capture=True) is False:
            print(f"  {GH_RED}✘ NetworkManager failed to apply configuration.{R}")
            pause()
            return
    invalidate_hud_cache()
    print(f"  {GH_GREEN}✔ Static IP {ip_addr}/{prefix} applied to {iface}.{R}")
    pause()


def _set_dhcp(iface: str, snap: dict, mode: str):
    draw_screen("[ 01.2 ]  Switch to DHCP", snap, mode)
    if iface == "N/A" or not _is_nmcli_managed(iface):
        print(f"  {GH_AMBER}! Interface unavailable or unmanaged by NetworkManager.{R}")
        pause()
        return
    conn = f"easyli-dhcp-{iface}"
    run_cmd(["nmcli", "connection", "delete", conn], capture=True)
    run_cmd(["nmcli", "connection", "add", "type", "ethernet", "con-name", conn, "ifname", iface], capture=True)
    run_cmd(["nmcli", "connection", "modify", conn, "ipv4.method", "auto"], capture=True)
    run_cmd(["nmcli", "connection", "up", conn], capture=True)
    time.sleep(2)
    invalidate_hud_cache()
    print(f"  {GH_GREEN}✔ DHCP enabled. Current IP: {get_ip(iface)}{R}")
    pause()


def _show_ip_info(iface: str, snap: dict, mode: str):
    draw_screen("[ 01 ]  Interface & Routing Table", snap, mode)
    for title, cmd in [
        ("Interfaces", ["ip", "-br", "addr"]),
        ("Routing Table", ["ip", "route", "show"]),
    ]:
        print(f"  {GH_BLUE}{BLD}{title}{R}")
        out = run_cmd(cmd, capture=True) or "Unavailable"
        for line in out.splitlines():
            print(f"  {GH_TEXT}{line}{R}")
        print()
    pause()


# ── [ 02 ] MAC SPOOFER ──────────────────────────────────────────────────────
def menu_mac(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        iface = snap["iface"]
        draw_screen("[ 02 ]  MAC Spoofer", snap, mode)
        print(f"  {GH_GRAY}Interface: {GH_TEXT}{iface}{R}  |  {GH_GRAY}Current MAC: {GH_TEXT}{get_mac(iface)}{R}\n")
        print(f"  {GH_BLUE}[ 1 ]{R}  Generate Random Locally-Administered MAC")
        print(f"  {GH_BLUE}[ 2 ]{R}  Set Custom MAC")
        print(f"  {GH_BLUE}[ 3 ]{R}  Restore Factory MAC")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 2 / 3 / 0")
        if ch in ("0", "00"):
            return
        if iface == "N/A":
            print(f"  {GH_RED}✘ No active interface.{R}")
            pause()
            continue
        if ch == "1":
            octets = [random.randint(0, 255) for _ in range(6)]
            octets[0] = (octets[0] & 0xFE) | 0x02  # Unicast + locally administered
            _apply_mac(iface, ":".join(f"{b:02x}" for b in octets))
        elif ch == "2":
            custom = get_input("Enter MAC", "02:AA:BB:CC:DD:EE")
            if not re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", custom):
                print(f"  {GH_RED}✘ Invalid MAC address format.{R}")
                pause()
                continue
            _apply_mac(iface, custom.lower())
        elif ch == "3":
            if shutil.which("macchanger"):
                run_cmd(["ip", "link", "set", iface, "down"])
                out = run_cmd(["macchanger", "-p", iface], capture=True)
                run_cmd(["ip", "link", "set", iface, "up"])
                invalidate_hud_cache()
                print(f"  {GH_GREEN}✔ Factory MAC restored.{R}")
                if out:
                    print(f"  {GH_GRAY}{out.strip()}{R}")
                pause()
            else:
                perm = run_cmd(["ethtool", "-P", iface], capture=True)
                m = re.search(r"([0-9a-fA-F:]{17})", perm)
                if m:
                    _apply_mac(iface, m.group(1))
                else:
                    print(f"  {GH_AMBER}! Install macchanger or ethtool via option [24] first.{R}")
                    pause()


def _apply_mac(iface: str, mac: str):
    run_cmd(["ip", "link", "set", iface, "down"])
    ok = run_cmd(["ip", "link", "set", iface, "address", mac])
    run_cmd(["ip", "link", "set", iface, "up"])
    invalidate_hud_cache()
    if ok:
        print(f"  {GH_GREEN}✔ Applied MAC {mac} to {iface}.{R}")
    else:
        print(f"  {GH_RED}✘ Driver rejected MAC change.{R}")
    pause()


# ── [ 03 ] HOSTNAME CHANGER ─────────────────────────────────────────────────
def menu_hostname(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 03 ]  Hostname Changer", snap, mode)
        old_name = get_hostname()
        print(f"  {GH_GRAY}Current hostname: {GH_TEXT}{BLD}{old_name}{R}\n")
        print(f"  {GH_BLUE}[ 1 ]{R}  Set New Hostname")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        new_name = get_input("New hostname (letters, digits, hyphens)", "kali-workstation")
        if not new_name or new_name == "0":
            continue
        if not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$", new_name):
            print(f"  {GH_RED}✘ Invalid RFC-1123 hostname.{R}")
            pause()
            continue

        ts = time.strftime("%Y%m%d%H%M%S")
        hn_bak = f"/etc/hostname.easyli.{ts}.bak"
        hs_bak = f"/etc/hosts.easyli.{ts}.bak"
        try:
            if os.path.exists("/etc/hostname"):
                shutil.copy2("/etc/hostname", hn_bak)
            if os.path.exists("/etc/hosts"):
                shutil.copy2("/etc/hosts", hs_bak)

            run_cmd(["hostnamectl", "set-hostname", new_name])
            with open("/etc/hostname", "w", encoding="utf-8") as f:
                f.write(new_name + "\n")
            with open("/etc/hosts", "r", encoding="utf-8") as f:
                hosts_txt = f.read()
            if re.search(r"^127\.0\.1\.1\s+", hosts_txt, re.MULTILINE):
                hosts_txt = re.sub(r"^(127\.0\.1\.1\s+)\S+", rf"\g<1>{new_name}", hosts_txt, flags=re.MULTILINE)
            else:
                hosts_txt += f"\n127.0.1.1\t{new_name}\n"
            with open("/etc/hosts", "w", encoding="utf-8") as f:
                f.write(hosts_txt)
            invalidate_hud_cache()
            print(f"  {GH_GREEN}✔ Hostname updated to '{new_name}'. Backups saved ({hn_bak}, {hs_bak}).{R}")
        except Exception as exc:
            print(f"  {GH_RED}✘ Error updating hostname ({exc}); rolling back...{R}")
            if os.path.exists(hn_bak):
                shutil.copy2(hn_bak, "/etc/hostname")
            if os.path.exists(hs_bak):
                shutil.copy2(hs_bak, "/etc/hosts")
        pause()


# ── [ 06 ] VIRTUAL SERVER (SSH) ─────────────────────────────────────────────
def menu_vserver(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        cfg = _load_ssh_cfg()
        live_active = _is_ssh_active()
        draw_screen("[ 06 ]  Virtual Server (SSH)", snap, mode)
        port = cfg.get("port", 2222)
        status = f"{GH_GREEN}RUNNING{R}" if live_active else f"{GH_RED}STOPPED{R}"
        print(f"  {GH_GRAY}IP: {GH_TEXT}{snap['ip']}  {GH_GRAY}Port: {GH_TEXT}{port}  {GH_GRAY}Status: {status}")
        print(f"  {GH_GRAY}Managed Users: {GH_TEXT}{', '.join(cfg.get('users', [])) or 'none'}{R}\n")
        print(f"  {GH_BLUE}[ 1 ]{R}  Create SSH User")
        print(f"  {GH_BLUE}[ 2 ]{R}  Delete SSH User")
        print(f"  {GH_BLUE}[ 3 ]{R}  Start SSH Server")
        print(f"  {GH_BLUE}[ 4 ]{R}  Stop SSH Server")
        print(f"  {GH_BLUE}[ 5 ]{R}  Change SSH Port (Apply & Restart)")
        print(f"  {GH_BLUE}[ 6 ]{R}  Connection & Mount Instructions")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1-6 / 0")
        if ch in ("0", "00"):
            return
        elif ch == "1":
            user = get_input("Username", "operator")
            if not re.match(r"^[a-z_][a-z0-9_-]{1,30}$", user):
                print(f"  {GH_RED}✘ Invalid Linux username.{R}")
                pause()
                continue
            pw1 = get_secret("Password (min 8 chars)")
            pw2 = get_secret("Confirm password")
            if pw1 != pw2 or len(pw1) < 8:
                print(f"  {GH_RED}✘ Passwords must match and be >= 8 characters.{R}")
                pause()
                continue
            run_cmd(["useradd", "-m", "-s", "/bin/bash", user], capture=True)
            proc = subprocess.run(["chpasswd"], input=f"{user}:{pw1}\n", text=True, capture_output=True)
            if proc.returncode == 0:
                if user not in cfg["users"]:
                    cfg["users"].append(user)
                _save_ssh_cfg(cfg)
                print(f"  {GH_GREEN}✔ SSH system user '{user}' ready.{R}")
            else:
                print(f"  {GH_RED}✘ chpasswd failed: {proc.stderr}{R}")
            pause()
        elif ch == "2":
            user = get_input("Username to remove", "operator")
            if user in cfg.get("users", []) and confirm(f"Delete user '{user}' and home directory?"):
                run_cmd(["userdel", "-r", user], capture=True)
                cfg["users"] = [u for u in cfg["users"] if u != user]
                _save_ssh_cfg(cfg)
                print(f"  {GH_GREEN}✔ Removed '{user}'.{R}")
                pause()
        elif ch == "3":
            if not shutil.which("sshd"):
                print(f"  {GH_AMBER}! openssh-server not installed. Use option [24] to install it cleanly.{R}")
                pause()
                continue
            try:
                apply_ssh_port_config(int(port))
            except OSError as exc:
                print(f"  {GH_AMBER}! sshd_config note: {exc}{R}")
            run_cmd(["systemctl", "enable", "ssh"], capture=True)
            ok, msg = _restart_ssh_services(int(port))
            if ok:
                cfg["enabled"] = True
                _save_ssh_cfg(cfg)
                print(f"  {GH_GREEN}✔ SSH server running on {snap['ip']}:{port} ({msg}).{R}")
            else:
                print(f"  {GH_RED}✘ Failed to start SSH on port {port}: {msg}{R}")
            pause()
        elif ch == "4":
            run_cmd(["systemctl", "stop", "ssh"], capture=True)
            run_cmd(["systemctl", "stop", "ssh.socket"], capture=True)
            cfg["enabled"] = False
            _save_ssh_cfg(cfg)
            print(f"  {GH_GREEN}✔ SSH server stopped.{R}")
            pause()
        elif ch == "5":
            np = get_input("New SSH port", "2112")
            if np.isdigit() and 1 <= int(np) <= 65535:
                new_port = int(np)
                cfg["port"] = new_port
                _save_ssh_cfg(cfg)
                try:
                    apply_ssh_port_config(new_port)
                    if live_active or cfg.get("enabled"):
                        ok, msg = _restart_ssh_services(new_port)
                        if ok:
                            print(f"  {GH_GREEN}✔ Port updated & active on {snap['ip']}:{new_port} ({msg}).{R}")
                        else:
                            print(f"  {GH_RED}✘ Config written for {new_port}, restart error: {msg}{R}")
                    else:
                        run_cmd(["systemctl", "daemon-reload"], capture=True)
                        print(f"  {GH_GREEN}✔ Port saved & applied to sshd config ({new_port}). Use option [3] to start SSH.{R}")
                except OSError as exc:
                    print(f"  {GH_RED}✘ Failed writing SSH config: {exc}{R}")
            else:
                print(f"  {GH_RED}✘ Invalid port.{R}")
            pause()
        elif ch == "6":
            print(f"\n  {GH_BLUE}Terminal SSH:{R}  ssh <user>@{snap['ip']} -p {port}")
            print(f"  {GH_BLUE}Mount (sshfs):{R} sshfs <user>@{snap['ip']}:/home/<user> /mnt/remote -p {port}\n")
            pause()


# ── [ 07 ] NETWORK SERVICES MANAGER ─────────────────────────────────────────
def menu_services(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        iface = snap["iface"]
        draw_screen("[ 07 ]  Network Services Manager", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Restart NetworkManager")
        print(f"  {GH_BLUE}[ 2 ]{R}  Restart systemd-resolved (DNS)")
        print(f"  {GH_BLUE}[ 3 ]{R}  Flush DNS Cache")
        print(f"  {GH_BLUE}[ 4 ]{R}  Renew DHCP Lease")
        print(f"  {GH_BLUE}[ 5 ]{R}  Bring {iface} DOWN")
        print(f"  {GH_BLUE}[ 6 ]{R}  Bring {iface} UP")
        print(f"  {GH_BLUE}[ 7 ]{R}  View Active Connections")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1-7 / 0")
        if ch in ("0", "00"):
            return
        elif ch == "1":
            run_cmd(["systemctl", "restart", "NetworkManager"])
            invalidate_hud_cache()
            print(f"  {GH_GREEN}✔ NetworkManager restarted.{R}")
        elif ch == "2":
            run_cmd(["systemctl", "restart", "systemd-resolved"])
            invalidate_hud_cache()
            print(f"  {GH_GREEN}✔ systemd-resolved restarted.{R}")
        elif ch == "3":
            run_cmd(["resolvectl", "flush-caches"])
            print(f"  {GH_GREEN}✔ DNS caches flushed.{R}")
        elif ch == "4" and iface != "N/A":
            run_cmd(["dhclient", "-r", iface], capture=True)
            run_cmd(["dhclient", iface], capture=True)
            invalidate_hud_cache()
            print(f"  {GH_GREEN}✔ DHCP lease renewed ({get_ip(iface)}).{R}")
        elif ch == "5" and iface != "N/A":
            run_cmd(["ip", "link", "set", iface, "down"])
            invalidate_hud_cache()
            print(f"  {GH_AMBER}! {iface} brought DOWN.{R}")
        elif ch == "6" and iface != "N/A":
            run_cmd(["ip", "link", "set", iface, "up"])
            invalidate_hud_cache()
            print(f"  {GH_GREEN}✔ {iface} brought UP.{R}")
        elif ch == "7":
            out = run_cmd(["nmcli", "connection", "show", "--active"], capture=True)
            print(out or "  No active nmcli connections.")
        pause()
