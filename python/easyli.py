#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
easyli — Open-Source Modular Linux & Kali Linux Terminal Toolkit
Started: 2024 | Current Version: v26.1.1 | License: GNU GPLv3
Created by Rohulamin Erfani
"""

import os
import shutil
import sys
import threading

if sys.platform == "win32":
    print("easyli is designed exclusively for Linux / Kali Linux environments.")
    sys.exit(1)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.auth_and_update import check_github_update, perform_atomic_update, startup_privilege_flow
from core.probes import collect_hud_snapshot
from core.theme import (
    BLD,
    ElevatedSessionEnded,
    ExitRequested,
    GH_AMBER,
    GH_BLUE,
    GH_BORDER,
    GH_GRAY,
    GH_GREEN,
    GH_RED,
    GH_TEXT,
    clr,
    enter_alt_screen,
    get_input,
    hline,
    install_signal_guards,
    pick_startup_effect,
    print_banner,
    print_hud,
    restore_terminal_state,
    save_terminal_state,
    start_banner_animation,
    stop_banner_animation,
    R,
)
from modules.ai_and_deps import all_tools_installed, menu_ai_studio, menu_install_tools
from modules.firewall import menu_firewall
from modules.help_manual import show_help
from modules.net_config import menu_hostname, menu_ip, menu_mac, menu_services, menu_vserver
from modules.net_diag import (
    menu_bandwidth,
    menu_dns,
    menu_host_scan,
    menu_ping,
    menu_portscan,
    menu_protocols,
    menu_speedtest,
    menu_traffic_graph,
)
from modules.sys_admin import (
    menu_backup_pqc,
    menu_disk_bench,
    menu_grub,
    menu_memory,
    menu_power,
    menu_sys_update,
    menu_sysinfo,
    menu_tool_lock,
    menu_users,
)

# (code, label, desc, root_only, handler)
ALL_MENU_ITEMS = [
    ("01", "IP Configuration", "Static IP, DHCP, or inspect routes", False, menu_ip),
    ("02", "MAC Spoofer", "Random, custom, or factory MAC", True, menu_mac),
    ("03", "Hostname Changer", "Safe hostname & /etc/hosts update", True, menu_hostname),
    ("04", "Smart Ping", "Color-coded latency & packet loss", False, menu_ping),
    ("05", "Network Host Scanner", "Discover live hosts on subnet", False, menu_host_scan),
    ("06", "Virtual Server (SSH)", "Users, port, SSH & SSHFS guide", True, menu_vserver),
    ("07", "Network Services", "Restart NM/DNS, flush cache, DHCP", True, menu_services),
    ("08", "DNS Toolkit", "Forward, reverse, and +trace", False, menu_dns),
    ("09", "Port Scanner", "All-ports, MAC, hostname & OS scan", False, menu_portscan),
    ("10", "Traffic Graph (Live)", "Flicker-free in-place RX/TX graph", False, menu_traffic_graph),
    ("11", "Bandwidth Monitor", "Live RX/TX speeds & totals", False, menu_bandwidth),
    ("12", "System Information", "OS, kernel, CPU, RAM, disk, NICs", False, menu_sysinfo),
    ("13", "System Update & Upgrade", "Safe Kali apt update & upgrade", True, menu_sys_update),
    ("14", "Power & Reboot Control", "Confirmed reboot or shutdown", True, menu_power),
    ("15", "User & Password Mgr", "Manage system user accounts", True, menu_users),
    ("16", "GRUB Security Config", "Bootloader user & PBKDF2 lock", True, menu_grub),
    ("17", "Deep Memory Inspector", "RAM, swap, buffers & asm probe", False, menu_memory),
    ("18", "Disk Speed Benchmark", "Safe read/write speed benchmark", True, menu_disk_bench),
    ("19", "Internet Speed Test", "Latency, download & upload test", False, menu_speedtest),
    ("20", "Tool Lock & Credentials", "Argon2id credential protection", True, menu_tool_lock),
    ("21", "Full System Backup (PQC)", "ML-KEM-1024 + AES-256-GCM backup", True, menu_backup_pqc),
    ("22", "Extra Protocols (T/F/H)", "Interactive Telnet, FTP & HTTP", False, menu_protocols),
    ("23", "AI Chat & Code Studio", "15 AI profiles, AI List & framed code", False, menu_ai_studio),
    ("24", "Easyli Firewall", "Stateful port/IP rules & policy guard", True, menu_firewall),
]


def main_loop(mode: str, update_state: dict):
    startup_effect = pick_startup_effect()
    first_render = True

    while True:
        snap = collect_hud_snapshot()
        clr()
        print_banner()
        print_hud(snap, mode)

        visible = [
            item for item in ALL_MENU_ITEMS
            if mode == "ROOT" or not item[3]
        ]
        show_25 = mode == "ROOT" and not all_tools_installed()
        update_info = update_state.get("info")

        term_size = shutil.get_terminal_size((100, 28))
        two_col = term_size.lines < 48 and term_size.columns >= 88
        lines_printed = 18  # banner(12) + hud(4) + menu header & hline(2)

        print(f"  {GH_TEXT}{BLD}MAIN MENU{R}  {GH_GRAY}({mode} Mode — press Ctrl+E or enter 00 to exit){R}")
        hline("─", GH_BORDER)

        if update_info and update_info.get("available"):
            latest = update_info.get("latest", "27.1.1")
            print(
                f"  {GH_GREEN}[ {latest} ] Update Now                    "
                f"Update Tool as 26.1.1 to {latest} for see type number{R}"
            )
            hline("─", GH_BORDER)
            lines_printed += 2

        rows_data = [
            (GH_BLUE, code, label, desc)
            for code, label, desc, _root_only, _handler in visible
        ]
        if show_25:
            rows_data.append((GH_AMBER, "25", "Install Essential Tools", "Install missing CLI dependencies cleanly"))
        rows_data.append((GH_BLUE, "??", "Help & Reference", "Creator info, links, and plain-text manual"))
        rows_data.append((GH_RED, "00", "Exit", "Restore terminal and exit easyli"))

        if two_col:
            half = (len(rows_data) + 1) // 2
            for idx in range(half):
                lc, lcode, llabel, _ = rows_data[idx]
                left_str = f"  {lc}[ {lcode} ]{R} {GH_TEXT}{BLD}{llabel:<28}{R}"
                r_idx = idx + half
                if r_idx < len(rows_data):
                    rc, rcode, rlabel, _ = rows_data[r_idx]
                    right_str = f"  {rc}[ {rcode} ]{R} {GH_TEXT}{BLD}{rlabel:<28}{R}"
                    print(f"{left_str}  {right_str}")
                else:
                    print(left_str)
            lines_printed += half
        else:
            for col_c, code, label, desc in rows_data:
                print(f"  {col_c}[ {code} ]{R} {GH_TEXT}{BLD}{label:<26}{R} {GH_GRAY}{desc}{R}")
            lines_printed += len(rows_data)

        hline("─", GH_BORDER)
        lines_printed += 3  # hline + Example line + prompt line

        if first_render:
            first_render = False
            if lines_printed <= term_size.lines:
                start_banner_animation(effect=startup_effect, row_start=2)

        choice = get_input("Select option", "01-25 / ?? / 00")
        stop_banner_animation()
        norm = choice.zfill(2) if choice.isdigit() and len(choice) == 1 else choice

        if choice in ("00", "0"):
            raise ExitRequested()
        if choice in ("??", "?", "h", "help"):
            show_help(mode)
            continue
        if update_info and update_info.get("available") and choice == str(update_info.get("latest")):
            perform_atomic_update(update_info, mode)
            continue
        if norm == "25" and show_25:
            menu_install_tools(mode)
            continue

        matched = next((item for item in visible if item[0] == norm), None)
        if matched:
            matched[4](mode)


def main():
    save_terminal_state()
    enter_alt_screen()
    install_signal_guards()
    update_state = {"info": None}

    def _bg_update():
        update_state["info"] = check_github_update()

    try:
        mode = startup_privilege_flow()
        threading.Thread(target=_bg_update, daemon=True).start()
        main_loop(mode, update_state)
    except ElevatedSessionEnded:
        stop_banner_animation()
    except ExitRequested:
        stop_banner_animation()
        clr()
        print(f"\n  {GH_GREEN}easy{GH_GRAY}li{R} — session closed cleanly.\n")
    finally:
        stop_banner_animation()
        restore_terminal_state()


if __name__ == "__main__":
    main()
