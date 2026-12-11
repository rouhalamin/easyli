# -*- coding: utf-8 -*-
"""
[ ?? ] Help & Reference Manual
Displays creator details, beginner-friendly bio, links, build year 2024, v26.1.1, divider, and plain-text guide.
License: GNU GPLv3
"""

from core.probes import collect_hud_snapshot
from core.theme import (
    APP_VERSION,
    BLD,
    BUILD_YEAR,
    COPYRIGHT_LINE,
    GH_BLUE,
    GH_BORDER,
    GH_GRAY,
    GH_GREEN,
    GH_TEXT,
    GITHUB_PROFILE,
    GITHUB_REPO,
    LINKEDIN_URL,
    SITE_URL,
    TELEGRAM_BOT_URL,
    TELEGRAM_CHANNEL_URL,
    draw_screen,
    hline,
    R,
)

FEATURE_GUIDE = [
    ("01", "IP Configuration", "Set a static IPv4, prefix/netmask, gateway, and DNS, switch to DHCP, or view routes (read-only in USER mode)."),
    ("02", "MAC Spoofer", "Generate a random locally-administered MAC, apply a custom MAC, or restore your factory hardware MAC (ROOT)."),
    ("03", "Hostname Changer", "Safely update system hostname across hostnamectl, /etc/hostname, and /etc/hosts with automatic backups (ROOT)."),
    ("04", "Smart Ping", "Ping any host with customizable count, color-coded latency, and packet loss summary."),
    ("05", "Network Host Scanner", "Discover live devices on your subnet via ARP (ROOT), nmap, or bounded ICMP sweep."),
    ("06", "Virtual Server (SSH)", "Create/delete SSH users, start/stop OpenSSH, change port, and view SSH/SSHFS mount commands (ROOT)."),
    ("07", "Network Services", "Restart NetworkManager or DNS resolver, flush DNS cache, renew DHCP lease, and toggle interface link (ROOT)."),
    ("08", "DNS Toolkit", "Query A/AAAA/MX/NS/TXT records, run reverse DNS lookups, and trace full DNS delegation."),
    ("09", "Port Scanner", "Bounded TCP scanner supporting 0-65535 all-ports scan plus target MAC, hostname, and OS detection."),
    ("10", "Traffic Graph (Live)", "Flicker-free, in-place terminal RX/TX bar chart and sparkline history using true elapsed delta time."),
    ("11", "Bandwidth Monitor", "Live tabular RX/TX speed and cumulative transfer counters."),
    ("12", "System Information", "Clean snapshot of OS, kernel, CPU, RAM, disk partitions, and active network interfaces."),
    ("13", "System Update & Upgrade", "Safe, beginner-friendly Kali/Debian package index refresh and system upgrade (ROOT)."),
    ("14", "Power & Reboot Control", "Explicitly confirmed system reboot or shutdown (ROOT)."),
    ("15", "User & Password Mgr", "Create, remove, list users, and update account passwords safely (ROOT)."),
    ("16", "GRUB Security Config", "Protect GRUB bootloader menu edits with a superuser and PBKDF2-SHA512 hash + config backup (ROOT)."),
    ("17", "Deep Memory Inspector", "Detailed breakdown of RAM, swap, buffers, page cache, and low-level system probe metrics."),
    ("18", "Disk Speed Benchmark", "Measure disk read/write throughput with automatic temporary file cleanup (ROOT)."),
    ("19", "Internet Speed Test", "Measure TCP latency, download speed, and upload throughput."),
    ("20", "Tool Lock & Credentials", "Protect tool configuration with salted Argon2id credentials (ROOT)."),
    ("21", "Full System Backup (PQC)", "Archive system (excluding /proc, /sys, /dev, /run, /mnt, /media) with ML-KEM-1024 + AES-256-GCM (ROOT)."),
    ("22", "Extra Protocols (T/F/H)", "HTTP header check, FTP banner check, and interactive Telnet client session."),
    ("23", "AI Chat & Code Studio", "Up to 15 saved AIs, arrow-key AI List selector, scrollable live chat & /copy code export."),
    ("24", "Easyli Firewall", "Stateful traffic firewall: allow/block ports & IPs, SSH lockout shield, and incoming policy toggle (ROOT)."),
    ("25", "Install Essential Tools", "Live non-blocking progress installer for missing CLI dependencies; auto-hides when complete (ROOT)."),
]


def show_help(mode: str):
    from core.theme import get_input
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ ?? ]  Help & Reference Manual", snap, mode)

        print(f"  {GH_TEXT}{BLD}{COPYRIGHT_LINE}{R}\n")
        print(
            f"  {GH_GRAY}easyli makes Linux networking, diagnostics, backups, and security approachable\n"
            f"  for beginners without sacrificing precision for experienced users.{R}\n"
        )
        print(f"  {GH_GRAY}Version          :{R} {GH_GREEN}{BLD}v{APP_VERSION}{R}  {GH_GRAY}(Since {BUILD_YEAR}){R}")
        print(f"  {GH_GRAY}Website          :{R} {GH_GREEN}{SITE_URL}{R}")
        print(f"  {GH_GRAY}GitHub           :{R} {GH_TEXT}{GITHUB_PROFILE}  |  {GITHUB_REPO}{R}")
        print(f"  {GH_GRAY}LinkedIn         :{R} {GH_TEXT}{LINKEDIN_URL}{R}")
        print(f"  {GH_GRAY}Telegram Bot     :{R} {GH_TEXT}@EasyLi_Support_bot ({TELEGRAM_BOT_URL}){R}")
        print(f"  {GH_GRAY}Telegram Channel :{R} {GH_TEXT}{TELEGRAM_CHANNEL_URL}{R}")
        print()
        hline("─", GH_BORDER)
        print()
        for code, name, desc in FEATURE_GUIDE:
            print(f"  {GH_BLUE}[ {code} ]{R} {GH_TEXT}{BLD}{name:<25}{R} {GH_GRAY}{desc}{R}")
        print()
        hline("─", GH_BORDER)
        print(f"  {GH_GRAY}Exit Rules: Ctrl+C is disabled so you never lose work; press Ctrl+E or enter 00 to exit.{R}\n")
        ch = get_input("Enter 0 for Back", "0")
        if ch in ("0", "00"):
            return
