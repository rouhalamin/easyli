# -*- coding: utf-8 -*-
"""
Module 24 — Easyli Firewall (ROOT Only)
Provides a beginner-friendly, zero-jargon stateful firewall presented strictly as "Easyli Firewall".
Note: Internally executes kernel firewall engine rules safely with SSH lockout prevention.
License: GNU GPLv3
"""

import ipaddress
import json
import os
import shutil
import subprocess

from core.probes import collect_hud_snapshot
from core.theme import (
    BLD,
    GH_AMBER,
    GH_BLUE,
    GH_BORDER,
    GH_GRAY,
    GH_GREEN,
    GH_RED,
    GH_TEXT,
    TypingIndicator,
    confirm,
    draw_screen,
    get_input,
    hline,
    pause,
    R,
)

DEFAULT_FIREWALL_CFG = {
    "enabled": False,
    "default_policy": "drop",
    "allow_ssh": True,
    "allow_icmp": True,
    "allowed_ports": [],
    "blocked_ips": [],
    "allowed_ips": [],
}


def _fw_cfg_path(root_dir: str = "/") -> str:
    base = root_dir.rstrip("/") or "/"
    return os.path.join(base, "etc/easyli/firewall.json").replace("//", "/")


def _fw_rules_path(root_dir: str = "/") -> str:
    base = root_dir.rstrip("/") or "/"
    return os.path.join(base, "etc/easyli/easyli-firewall.rules").replace("//", "/")


def _read_active_ssh_port() -> int:
    ssh_cfg = os.path.join(os.path.expanduser("~"), ".config", "easyli", "ssh.json")
    if os.path.exists(ssh_cfg):
        try:
            with open(ssh_cfg, "r", encoding="utf-8") as f:
                data = json.load(f)
                p = int(data.get("port", 2222))
                if 1 <= p <= 65535:
                    return p
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return 22


def load_firewall_cfg(root_dir: str = "/") -> dict:
    p = _fw_cfg_path(root_dir)
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                raw = json.load(f)
                return {
                    "enabled": bool(raw.get("enabled", False)),
                    "default_policy": "accept" if raw.get("default_policy") == "accept" else "drop",
                    "allow_ssh": bool(raw.get("allow_ssh", True)),
                    "allow_icmp": bool(raw.get("allow_icmp", True)),
                    "allowed_ports": list(raw.get("allowed_ports") or []),
                    "blocked_ips": list(raw.get("blocked_ips") or []),
                    "allowed_ips": list(raw.get("allowed_ips") or []),
                }
        except (OSError, json.JSONDecodeError):
            pass
    return json.loads(json.dumps(DEFAULT_FIREWALL_CFG))


def save_firewall_cfg(cfg: dict, root_dir: str = "/"):
    p = _fw_cfg_path(root_dir)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        os.chmod(tmp, 0o600)
        json.dump(cfg, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def _valid_ip_or_cidr(val: str) -> str:
    txt = (val or "").strip()
    if not txt:
        return ""
    try:
        if "/" in txt:
            net = ipaddress.ip_network(txt, strict=False)
            return str(net)
        addr = ipaddress.ip_address(txt)
        return str(addr)
    except ValueError:
        return ""


def render_easyli_firewall_ruleset(cfg: dict, ssh_port: int = 22) -> str:
    """
    Build clean atomic stateful ruleset for Easyli Firewall.
    Isolated under `table inet easyli_firewall` so unrelated OS rules remain untouched.
    """
    policy = "accept" if cfg.get("default_policy") == "accept" else "drop"
    fwd_policy = "drop" if policy == "drop" else "accept"
    lines = [
        "# Managed automatically by Easyli Firewall",
        "add table inet easyli_firewall",
        "flush table inet easyli_firewall",
        "table inet easyli_firewall {",
        "  chain input {",
        f"    type filter hook input priority 0; policy {policy};",
        '    iif "lo" accept',
        "    ct state established,related accept",
        "    ct state invalid drop",
    ]

    for ip in cfg.get("allowed_ips", []):
        ver = "ip6" if ":" in str(ip) else "ip"
        lines.append(f"    {ver} saddr {ip} accept")

    for ip in cfg.get("blocked_ips", []):
        ver = "ip6" if ":" in str(ip) else "ip"
        lines.append(f"    {ver} saddr {ip} drop")

    if cfg.get("allow_icmp", True):
        lines.append("    ip protocol icmp accept")
        lines.append("    meta l4proto icmpv6 accept")

    if cfg.get("allow_ssh", True):
        ports = {22}
        if 1 <= int(ssh_port) <= 65535:
            ports.add(int(ssh_port))
        for p in sorted(ports):
            lines.append(f"    tcp dport {p} accept")

    for item in cfg.get("allowed_ports", []):
        p = int(item.get("port", 0))
        proto = str(item.get("proto", "tcp")).lower()
        if not (1 <= p <= 65535):
            continue
        if proto in ("tcp", "both"):
            lines.append(f"    tcp dport {p} accept")
        if proto in ("udp", "both"):
            lines.append(f"    udp dport {p} accept")

    lines.extend([
        "  }",
        "  chain forward {",
        f"    type filter hook forward priority 0; policy {fwd_policy};",
        "    ct state established,related accept",
        "  }",
        "  chain output {",
        "    type filter hook output priority 0; policy accept;",
        "  }",
        "}",
        "",
    ])
    return "\n".join(lines)


def _ensure_boot_persistence(rules_path: str, root_dir: str = "/"):
    base = root_dir.rstrip("/") or "/"
    conf_path = os.path.join(base, "etc/nftables.conf").replace("//", "/")
    include_line = f'include "{rules_path}"'
    try:
        if os.path.exists(conf_path):
            with open(conf_path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if include_line not in txt:
                with open(conf_path, "a", encoding="utf-8") as af:
                    af.write(f"\n# Easyli Firewall persistence\n{include_line}\n")
        elif root_dir != "/":
            with open(conf_path, "w", encoding="utf-8") as wf:
                wf.write(f"#!/usr/sbin/nft -f\nflush ruleset\n{include_line}\n")
    except OSError:
        pass


def _engine_bin() -> str:
    return shutil.which("nft") or ("/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else "")


def apply_easyli_firewall(cfg: dict, root_dir: str = "/", ssh_port: int = None) -> tuple:
    active_ssh = ssh_port if ssh_port is not None else _read_active_ssh_port()
    rules_text = render_easyli_firewall_ruleset(cfg, ssh_port=active_ssh)
    rules_path = _fw_rules_path(root_dir)
    os.makedirs(os.path.dirname(rules_path), exist_ok=True)
    with open(rules_path, "w", encoding="utf-8") as f:
        os.chmod(rules_path, 0o600)
        f.write(rules_text)

    cfg_copy = dict(cfg)
    cfg_copy["enabled"] = True
    save_firewall_cfg(cfg_copy, root_dir)

    if root_dir != "/":
        _ensure_boot_persistence(rules_path, root_dir)
        return True, "Easyli Firewall rules prepared."

    eng = _engine_bin()
    if not eng:
        return False, "Easyli Firewall engine is not installed yet."

    chk = subprocess.run([eng, "-c", "-f", rules_path], capture_output=True, text=True)
    if chk.returncode != 0:
        return False, "Easyli Firewall rule validation failed."

    app = subprocess.run([eng, "-f", rules_path], capture_output=True, text=True)
    if app.returncode != 0:
        return False, "Failed to load Easyli Firewall policy into kernel."

    _ensure_boot_persistence(rules_path, "/")
    subprocess.run(["systemctl", "enable", "--now", "nftables"], capture_output=True)
    return True, "Easyli Firewall is active and enforced."


def disable_easyli_firewall(cfg: dict, root_dir: str = "/") -> tuple:
    cfg_copy = dict(cfg)
    cfg_copy["enabled"] = False
    save_firewall_cfg(cfg_copy, root_dir)

    if root_dir == "/":
        eng = _engine_bin()
        if eng:
            subprocess.run([eng, "delete", "table", "inet", "easyli_firewall"], capture_output=True)
    return True, "Easyli Firewall protection disabled."


def _is_firewall_loaded(cfg: dict) -> bool:
    eng = _engine_bin()
    if eng:
        res = subprocess.run([eng, "list", "table", "inet", "easyli_firewall"], capture_output=True)
        if res.returncode == 0:
            return True
    return bool(cfg.get("enabled", False))


def _install_firewall_engine() -> bool:
    from modules.ai_and_deps import _stream_apt_process

    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    print()
    _stream_apt_process(
        ["apt-get", "update"],
        "Easyli Firewall Index",
        5,
        25,
        env,
        "Refreshing package index for Easyli Firewall...",
    )
    print()
    ok = _stream_apt_process(
        [
            "apt-get",
            "install",
            "-y",
            "-o",
            "APT::Status-Fd=1",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "nftables",
        ],
        "Easyli Firewall",
        10,
        99,
        env,
        "Installing Easyli Firewall core service...",
    )
    return ok


def menu_firewall(mode: str):
    if mode != "ROOT":
        return
    while True:
        cfg = load_firewall_cfg("/")
        snap = collect_hud_snapshot()
        draw_screen("[ 24 ]  Easyli Firewall", snap, mode)

        engine_ready = bool(_engine_bin())
        loaded = _is_firewall_loaded(cfg) if engine_ready else False
        ssh_port = _read_active_ssh_port()

        status_badge = f"{GH_GREEN}{BLD}● ACTIVE  {R}" if loaded else f"{GH_AMBER}{BLD}○ INACTIVE{R}"
        pol_badge = f"{GH_GREEN}BLOCK UNLISTED (DROP){R}" if cfg["default_policy"] == "drop" else f"{GH_BLUE}ALLOW DEFAULT (FILTER BLOCKED){R}"
        ssh_badge = f"{GH_GREEN}ALLOWED (:22, :{ssh_port}){R}" if cfg["allow_ssh"] else f"{GH_AMBER}CUSTOM{R}"
        icmp_badge = f"{GH_GREEN}ALLOWED{R}" if cfg["allow_icmp"] else f"{GH_RED}BLOCKED{R}"

        print(f"  {GH_GRAY}Engine Status :{R} {status_badge}   {GH_GRAY}Default Incoming:{R} {pol_badge}")
        print(f"  {GH_GRAY}SSH Safety    :{R} {ssh_badge:<32}  {GH_GRAY}ICMP Ping:{R} {icmp_badge}")

        ports_str = ", ".join(f"{x['port']}/{x['proto']}" for x in cfg["allowed_ports"]) or "(none)"
        blocked_str = ", ".join(cfg["blocked_ips"]) or "(none)"
        trusted_str = ", ".join(cfg["allowed_ips"]) or "(none)"
        print(f"  {GH_GRAY}Allowed Ports :{R} {GH_TEXT}{ports_str}{R}")
        print(f"  {GH_GRAY}Trusted IPs   :{R} {GH_GREEN}{trusted_str}{R}")
        print(f"  {GH_GRAY}Blocked IPs   :{R} {GH_RED}{blocked_str}{R}\n")

        if not engine_ready:
            print(f"  {GH_AMBER}! Easyli Firewall service component is not installed on this system yet.{R}\n")

        print(f"  {GH_BLUE}[ 1 ]{R}  Enable / Apply Easyli Firewall Policy")
        print(f"  {GH_BLUE}[ 2 ]{R}  Disable Easyli Firewall")
        print(f"  {GH_BLUE}[ 3 ]{R}  Switch Default Incoming Policy (Block All vs Allow All)")
        print(f"  {GH_BLUE}[ 4 ]{R}  Allow Port (TCP / UDP / Both)")
        print(f"  {GH_BLUE}[ 5 ]{R}  Remove Allowed Port")
        print(f"  {GH_BLUE}[ 6 ]{R}  Block IP Address or Subnet")
        print(f"  {GH_BLUE}[ 7 ]{R}  Unblock IP Address or Subnet")
        print(f"  {GH_BLUE}[ 8 ]{R}  Trust IP Address or Subnet")
        print(f"  {GH_BLUE}[ 9 ]{R}  Toggle ICMP Ping & SSH Safety Rules")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1-9 / 0")
        if ch in ("0", "00"):
            return

        if ch == "1":
            if not _engine_bin():
                if not confirm("Easyli Firewall service needs to be installed first. Install now?"):
                    continue
                if not _install_firewall_engine():
                    print(f"  {GH_RED}✘ Could not install Easyli Firewall service.{R}")
                    pause()
                    continue
            with TypingIndicator("Loading....."):
                ok, msg = apply_easyli_firewall(cfg, "/", ssh_port)
            print(f"  {GH_GREEN}✔ {msg}{R}" if ok else f"  {GH_RED}✘ {msg}{R}")
            pause()

        elif ch == "2":
            if confirm("Disable Easyli Firewall protection?"):
                with TypingIndicator("Loading....."):
                    _, msg = disable_easyli_firewall(cfg, "/")
                print(f"  {GH_AMBER}✔ {msg}{R}")
                pause()

        elif ch == "3":
            cfg["default_policy"] = "accept" if cfg["default_policy"] == "drop" else "drop"
            save_firewall_cfg(cfg, "/")
            if cfg.get("enabled") or loaded:
                with TypingIndicator("Loading....."):
                    ok, msg = apply_easyli_firewall(cfg, "/", ssh_port)
                print(f"  {GH_GREEN}✔ Policy updated: {msg}{R}" if ok else f"  {GH_RED}✘ {msg}{R}")
            else:
                print(f"  {GH_GREEN}✔ Default incoming policy set to {cfg['default_policy'].upper()}.{R}")
            pause()

        elif ch == "4":
            p_raw = get_input("Port number (1-65535)", "443")
            if not p_raw.isdigit() or not (1 <= int(p_raw) <= 65535):
                print(f"  {GH_RED}✘ Invalid port number.{R}")
                pause()
                continue
            proto = (get_input("Protocol (tcp / udp / both)", "tcp") or "tcp").lower()
            if proto not in ("tcp", "udp", "both"):
                proto = "tcp"
            port_n = int(p_raw)
            cfg["allowed_ports"] = [x for x in cfg["allowed_ports"] if int(x.get("port", 0)) != port_n]
            cfg["allowed_ports"].append({"port": port_n, "proto": proto})
            cfg["allowed_ports"].sort(key=lambda x: int(x["port"]))
            save_firewall_cfg(cfg, "/")
            if cfg.get("enabled") or loaded:
                with TypingIndicator("Loading....."):
                    apply_easyli_firewall(cfg, "/", ssh_port)
            print(f"  {GH_GREEN}✔ Port {port_n}/{proto} allowed in Easyli Firewall.{R}")
            pause()

        elif ch == "5":
            p_raw = get_input("Allowed port to remove", "443")
            if p_raw.isdigit():
                port_n = int(p_raw)
                cfg["allowed_ports"] = [x for x in cfg["allowed_ports"] if int(x.get("port", 0)) != port_n]
                save_firewall_cfg(cfg, "/")
                if cfg.get("enabled") or loaded:
                    with TypingIndicator("Loading....."):
                        apply_easyli_firewall(cfg, "/", ssh_port)
                print(f"  {GH_GREEN}✔ Port {port_n} removed.{R}")
                pause()

        elif ch == "6":
            ip_val = _valid_ip_or_cidr(get_input("IPv4/IPv6 or CIDR to block", "203.0.113.10"))
            if not ip_val:
                print(f"  {GH_RED}✘ Invalid IP address or CIDR.{R}")
                pause()
                continue
            if ip_val not in cfg["blocked_ips"]:
                cfg["blocked_ips"].append(ip_val)
            cfg["allowed_ips"] = [x for x in cfg["allowed_ips"] if x != ip_val]
            save_firewall_cfg(cfg, "/")
            if cfg.get("enabled") or loaded:
                with TypingIndicator("Loading....."):
                    apply_easyli_firewall(cfg, "/", ssh_port)
            print(f"  {GH_GREEN}✔ Blocked {ip_val} in Easyli Firewall.{R}")
            pause()

        elif ch == "7":
            ip_val = _valid_ip_or_cidr(get_input("IP or CIDR to unblock", "203.0.113.10"))
            if ip_val:
                cfg["blocked_ips"] = [x for x in cfg["blocked_ips"] if x != ip_val]
                cfg["allowed_ips"] = [x for x in cfg["allowed_ips"] if x != ip_val]
                save_firewall_cfg(cfg, "/")
                if cfg.get("enabled") or loaded:
                    with TypingIndicator("Loading....."):
                        apply_easyli_firewall(cfg, "/", ssh_port)
                print(f"  {GH_GREEN}✔ Removed {ip_val} from filter lists.{R}")
                pause()

        elif ch == "8":
            ip_val = _valid_ip_or_cidr(get_input("Trusted IPv4/IPv6 or CIDR", "192.168.1.50"))
            if not ip_val:
                print(f"  {GH_RED}✘ Invalid IP address or CIDR.{R}")
                pause()
                continue
            if ip_val not in cfg["allowed_ips"]:
                cfg["allowed_ips"].append(ip_val)
            cfg["blocked_ips"] = [x for x in cfg["blocked_ips"] if x != ip_val]
            save_firewall_cfg(cfg, "/")
            if cfg.get("enabled") or loaded:
                with TypingIndicator("Loading....."):
                    apply_easyli_firewall(cfg, "/", ssh_port)
            print(f"  {GH_GREEN}✔ Added {ip_val} to Easyli Firewall trusted list.{R}")
            pause()

        elif ch == "9":
            print(f"\n  {GH_BLUE}[ 1 ]{R} Toggle ICMP Ping ({'Disable' if cfg['allow_icmp'] else 'Enable'})")
            print(f"  {GH_BLUE}[ 2 ]{R} Toggle SSH Safety Auto-Allow ({'Disable' if cfg['allow_ssh'] else 'Enable'})")
            sub = get_input("Select", "1 / 2")
            if sub == "1":
                cfg["allow_icmp"] = not cfg["allow_icmp"]
            elif sub == "2":
                cfg["allow_ssh"] = not cfg["allow_ssh"]
            else:
                continue
            save_firewall_cfg(cfg, "/")
            if cfg.get("enabled") or loaded:
                with TypingIndicator("Loading....."):
                    apply_easyli_firewall(cfg, "/", ssh_port)
            print(f"  {GH_GREEN}✔ Easyli Firewall protection toggles updated.{R}")
            pause()
