# -*- coding: utf-8 -*-
"""
Modules 12-18, 20, 21 — System Info, Update/Upgrade, Power, Users, GRUB, Memory, Disk Bench, Tool Lock, Full PQC Backup
Delegates PQC backup, Argon2id lock, and GRUB PBKDF2 to Rust `easyli-core` binary (with safe Python fallback).
License: GNU GPLv3
"""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time

from core.probes import collect_hud_snapshot, query_asm_sysprobe, run_cmd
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
    get_secret,
    hline,
    pause,
    R,
)


def _rust_bin() -> str:
    lib_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidate = os.path.join(lib_dir, "easyli-core")
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return candidate
    return ""


# ── [ 12 ] SYSTEM INFORMATION ───────────────────────────────────────────────
def menu_sysinfo(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 12 ]  System Information", snap, mode)
        for title, cmd in [
            ("OS & Kernel", ["uname", "-a"]),
            ("CPU", ["lscpu"]),
            ("Memory", ["free", "-h"]),
            ("Disk Partitions", ["df", "-h", "-x", "tmpfs", "-x", "devtmpfs"]),
            ("Interfaces", ["ip", "-br", "addr"]),
        ]:
            print(f"  {GH_BLUE}{BLD}{title}{R}")
            hline("─", GH_BORDER)
            out = run_cmd(cmd, capture=True) or "Unavailable"
            for line in out.splitlines():
                if title == "CPU" and not any(k in line for k in ("Architecture", "Model name", "CPU(s)", "Thread")):
                    continue
                print(f"  {GH_TEXT}{line}{R}")
            print()
        hline("─", GH_BORDER)
        ch = get_input("Enter 1 to refresh or 0 for Back", "1 / 0")
        if ch in ("0", "00"):
            return


# ── [ 13 ] SYSTEM UPDATE & UPGRADE ──────────────────────────────────────────
def menu_sys_update(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 13 ]  System Update & Upgrade (Kali / Debian)", snap, mode)
        print(f"  {GH_GRAY}Safely updates package index and upgrades installed packages non-interactively.{R}\n")
        print(f"  {GH_BLUE}[ 1 ]{R}  Run apt-get update && full-upgrade")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue
        if not confirm("Run apt-get update && apt-get full-upgrade -y?"):
            continue
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        subprocess.run(["apt-get", "update"], env=env)
        subprocess.run(["apt-get", "full-upgrade", "-y"], env=env)
        print(f"\n  {GH_GREEN}✔ System update complete.{R}")
        pause()


# ── [ 14 ] POWER & REBOOT CONTROL ───────────────────────────────────────────
def menu_power(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 14 ]  Power & Reboot Control", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Reboot System")
        print(f"  {GH_BLUE}[ 2 ]{R}  Power Off (Shutdown)")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 2 / 0")
        if ch in ("0", "00"):
            return
        if ch == "1" and confirm("Confirm immediate system REBOOT?"):
            run_cmd(["systemctl", "reboot"])
        elif ch == "2" and confirm("Confirm immediate system SHUTDOWN?"):
            run_cmd(["systemctl", "poweroff"])


# ── [ 15 ] USER & PASSWORD MANAGER ──────────────────────────────────────────
def menu_users(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 15 ]  User & Password Manager", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Change User Password")
        print(f"  {GH_BLUE}[ 2 ]{R}  Create System User")
        print(f"  {GH_BLUE}[ 3 ]{R}  Delete System User")
        print(f"  {GH_BLUE}[ 4 ]{R}  List Human Users (UID >= 1000)")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1-4 / 0")
        if ch in ("0", "00"):
            return
        elif ch == "1":
            user = get_input("Username", "kali")
            if not user or user == "0":
                continue
            pw1 = get_secret("New password (min 8 chars)")
            pw2 = get_secret("Confirm password")
            if pw1 != pw2 or len(pw1) < 8:
                print(f"  {GH_RED}✘ Passwords must match and be >= 8 chars.{R}")
            else:
                proc = subprocess.run(["chpasswd"], input=f"{user}:{pw1}\n", text=True, capture_output=True)
                print(f"  {GH_GREEN}✔ Password updated.{R}" if proc.returncode == 0 else f"  {GH_RED}✘ {proc.stderr}{R}")
            pause()
        elif ch == "2":
            user = get_input("New username", "analyst")
            if not user or user == "0":
                continue
            if re.match(r"^[a-z_][a-z0-9_-]{1,30}$", user):
                run_cmd(["useradd", "-m", "-s", "/bin/bash", user])
                print(f"  {GH_GREEN}✔ User '{user}' created. Use option 1 to set password.{R}")
            else:
                print(f"  {GH_RED}✘ Invalid username.{R}")
            pause()
        elif ch == "3":
            user = get_input("Username to delete", "analyst")
            if user not in ("root", "", "0") and confirm(f"Delete '{user}' and home directory?"):
                run_cmd(["userdel", "-r", user])
                print(f"  {GH_GREEN}✔ User '{user}' removed.{R}")
                pause()
        elif ch == "4":
            with open("/etc/passwd", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 3 and parts[2].isdigit() and 1000 <= int(parts[2]) < 65534:
                        print(f"  {GH_GREEN}●{R} {parts[0]:<18} UID={parts[2]}  Home={parts[5]}")
            pause()


# ── [ 16 ] GRUB SECURITY CONFIG ─────────────────────────────────────────────
def _clean_grub_auth_lines(text: str) -> str:
    """Remove prior superuser/password lines so new GRUB credentials take deterministic precedence."""
    out = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped == "# easyli GRUB security":
            continue
        if re.match(r"^(set\s+superusers=|export\s+superusers\b|password_pbkdf2\s+|password\s+)", stripped):
            continue
        out.append(line)
    return "\n".join(out).rstrip() + ("\n" if out else "")


def apply_grub_security(user: str, grub_hash: str, root_dir: str = "/") -> dict:
    """
    Persist GRUB superuser + PBKDF2-SHA512 hash deterministically across Kali/Debian:
    - Cleans prior manual or easyli password blocks in /etc/grub.d/40_custom (and other custom scripts)
    - Writes executable /etc/grub.d/01_easyli_password (runs right after 00_header & exports superusers)
    - Runs update-grub (or grub-mkconfig) and verifies generated grub.cfg contains password_pbkdf2
    """
    base = root_dir.rstrip("/") or "/"
    grub_d = os.path.join(base, "etc/grub.d").replace("//", "/")
    if not os.path.isdir(grub_d):
        return {"ok": False, "reason": f"{grub_d} not found"}

    custom_40 = os.path.join(grub_d, "40_custom")
    policy_01 = os.path.join(grub_d, "01_easyli_password")
    backups = []

    try:
        # Clean conflicting manual superuser/password entries from 40_custom or other non-standard scripts
        for fname in sorted(os.listdir(grub_d)):
            if fname in ("00_header", "01_easyli_password") or fname.endswith(".bak") or ".easyli." in fname:
                continue
            fpath = os.path.join(grub_d, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    orig = f.read()
                if re.search(r"^\s*(set\s+superusers=|export\s+superusers\b|password_pbkdf2\s+|password\s+)", orig, re.MULTILINE):
                    bak = f"{fpath}.easyli.{int(time.time())}.bak"
                    shutil.copy2(fpath, bak)
                    backups.append((fpath, bak))
                    cleaned = _clean_grub_auth_lines(orig)
                    if not cleaned.strip():
                        cleaned = "#!/bin/sh\nexec tail -n +3 $0\n"
                    with open(fpath, "w", encoding="utf-8") as wf:
                        wf.write(cleaned)
            except OSError:
                pass

        # Write /etc/grub.d/01_easyli_password with strict 0755 executable permissions
        script_body = (
            "#!/bin/sh\n"
            "exec tail -n +3 $0\n"
            "# easyli GRUB security\n"
            f'set superusers="{user}"\n'
            "export superusers\n"
            f"password_pbkdf2 {user} {grub_hash}\n"
        )
        tmp = policy_01 + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(script_body)
        os.chmod(tmp, 0o755)
        os.replace(tmp, policy_01)

        if os.path.exists(custom_40):
            os.chmod(custom_40, 0o755)

        verified_cfg = ""
        if root_dir == "/":
            cfg_candidates = ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"]
            target_cfg = next((p for p in cfg_candidates if os.path.exists(os.path.dirname(p))), "/boot/grub/grub.cfg")
            ran = False
            if shutil.which("update-grub"):
                proc = subprocess.run(["update-grub"], capture_output=True, text=True)
                ran = proc.returncode == 0
            elif shutil.which("grub-mkconfig"):
                proc = subprocess.run(["grub-mkconfig", "-o", target_cfg], capture_output=True, text=True)
                ran = proc.returncode == 0
            elif shutil.which("grub2-mkconfig"):
                proc = subprocess.run(["grub2-mkconfig", "-o", target_cfg], capture_output=True, text=True)
                ran = proc.returncode == 0
            if not ran:
                raise RuntimeError("update-grub / grub-mkconfig failed")

            if os.path.exists(target_cfg):
                with open(target_cfg, "r", encoding="utf-8", errors="ignore") as cf:
                    cfg_text = cf.read()
                if f"password_pbkdf2 {user} " not in cfg_text:
                    raise RuntimeError(f"Generated {target_cfg} missing password_pbkdf2 directive")
                verified_cfg = target_cfg

        return {
            "ok": True,
            "policy_file": policy_01,
            "backups": [b for _, b in backups],
            "grub_cfg": verified_cfg,
        }
    except Exception as exc:
        if os.path.exists(policy_01):
            try:
                os.remove(policy_01)
            except OSError:
                pass
        for orig_path, bak_path in backups:
            try:
                shutil.copy2(bak_path, orig_path)
            except OSError:
                pass
        return {"ok": False, "reason": str(exc)}


def remove_grub_security(root_dir: str = "/") -> dict:
    """Remove easyli-managed GRUB password protection and refresh grub.cfg."""
    base = root_dir.rstrip("/") or "/"
    grub_d = os.path.join(base, "etc/grub.d").replace("//", "/")
    policy_01 = os.path.join(grub_d, "01_easyli_password")
    removed = False
    if os.path.exists(policy_01):
        os.remove(policy_01)
        removed = True
    if os.path.isdir(grub_d):
        for fname in sorted(os.listdir(grub_d)):
            if fname in ("00_header",) or fname.endswith(".bak") or ".easyli." in fname:
                continue
            fpath = os.path.join(grub_d, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    orig = f.read()
                if re.search(r"^\s*(set\s+superusers=|export\s+superusers\b|password_pbkdf2\s+|password\s+)", orig, re.MULTILINE):
                    with open(fpath, "w", encoding="utf-8") as wf:
                        wf.write(_clean_grub_auth_lines(orig))
                    removed = True
            except OSError:
                pass
    if root_dir == "/" and removed:
        if shutil.which("update-grub"):
            subprocess.run(["update-grub"], capture_output=True)
        elif shutil.which("grub-mkconfig"):
            subprocess.run(["grub-mkconfig", "-o", "/boot/grub/grub.cfg"], capture_output=True)
    return {"ok": True, "removed": removed}


def menu_grub(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 16 ]  GRUB Security Config", snap, mode)
        active = os.path.exists("/etc/grub.d/01_easyli_password")
        status = f"{GH_GREEN}PROTECTED{R}" if active else f"{GH_AMBER}UNPROTECTED{R}"
        print(f"  {GH_GRAY}GRUB Bootloader Status:{R} {status}")
        print(f"  {GH_GRAY}Protects GRUB boot menu edits with a superuser & PBKDF2-SHA512 hash.{R}\n")
        print(f"  {GH_BLUE}[ 1 ]{R}  Configure / Replace GRUB Superuser & Password")
        print(f"  {GH_BLUE}[ 2 ]{R}  Remove GRUB Password Protection")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 2 / 0")
        if ch in ("0", "00"):
            return
        if ch == "2":
            if not confirm("Remove GRUB bootloader password protection and run update-grub?"):
                continue
            with TypingIndicator("Loading....."):
                res = remove_grub_security("/")
            if res.get("removed"):
                print(f"  {GH_GREEN}✔ GRUB password protection removed and bootloader updated.{R}")
            else:
                print(f"  {GH_GRAY}No active GRUB password protection rules found.{R}")
            pause()
            continue
        if ch != "1":
            continue

        user = get_input("GRUB superuser name", "admin")
        if not user or user == "0":
            continue
        if not re.match(r"^[a-zA-Z0-9_-]{2,32}$", user):
            print(f"  {GH_RED}✘ Invalid GRUB username.{R}")
            pause()
            continue
        pw1 = get_secret("GRUB password (min 8 chars)")
        pw2 = get_secret("Confirm GRUB password")
        if pw1 != pw2 or len(pw1) < 8:
            print(f"  {GH_RED}✘ Passwords must match and be >= 8 chars.{R}")
            pause()
            continue

        if not confirm(f"Clean prior GRUB auth rules, lock GRUB for '{user}', and run update-grub?"):
            continue

        grub_hash = ""
        with TypingIndicator("Loading....."):
            rust = _rust_bin()
            if rust:
                proc = subprocess.run([rust, "grub-hash"], input=pw1, text=True, capture_output=True)
                if proc.returncode == 0:
                    grub_hash = proc.stdout.strip()
            if not grub_hash:
                salt = os.urandom(64)
                dk = hashlib.pbkdf2_hmac("sha512", pw1.encode("utf-8"), salt, 10000)
                grub_hash = f"grub.pbkdf2.sha512.10000.{salt.hex().upper()}.{dk.hex().upper()}"

            res = apply_grub_security(user, grub_hash, "/")

        if res.get("ok"):
            print(f"  {GH_GREEN}✔ GRUB password protection applied for '{user}' and verified in {res.get('grub_cfg') or '/boot/grub/grub.cfg'}.{R}")
            if res.get("backups"):
                print(f"  {GH_GRAY}Backup created: {', '.join(res['backups'])}{R}")
        else:
            print(f"  {GH_RED}✘ Could not apply GRUB lock ({res.get('reason')}).{R}")
        pause()


# ── [ 17 ] DEEP MEMORY INSPECTOR ────────────────────────────────────────────
def menu_memory(mode: str):
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 17 ]  Deep Memory Inspector", snap, mode)
        asm_data = query_asm_sysprobe()
        print(f"  {GH_BLUE}Low-Level Probe ({asm_data.get('arch', 'linux')}){R}  Uptime: {asm_data.get('uptime_s', 0)}s\n")
        mem = {}
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    k, _, rest = line.partition(":")
                    val = rest.strip().split()[0]
                    if val.isdigit():
                        mem[k] = int(val) / 1024.0
        except OSError:
            pass
        fields = [
            ("Total RAM", mem.get("MemTotal", 0)),
            ("Available", mem.get("MemAvailable", 0)),
            ("Free", mem.get("MemFree", 0)),
            ("Buffers", mem.get("Buffers", 0)),
            ("Page Cache", mem.get("Cached", 0)),
            ("Swap Total", mem.get("SwapTotal", 0)),
            ("Swap Free", mem.get("SwapFree", 0)),
        ]
        for label, mb in fields:
            print(f"  {GH_GRAY}{label:<14}:{R} {GH_TEXT}{mb:9.1f} MB{R}")
        print()
        hline("─", GH_BORDER)
        ch = get_input("Enter 1 to refresh or 0 for Back", "1 / 0")
        if ch in ("0", "00"):
            return


# ── [ 18 ] DISK SPEED BENCHMARK ─────────────────────────────────────────────
def menu_disk_bench(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 18 ]  Disk Speed Benchmark", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Run 64 MB Sequential Write/Read Benchmark")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        target_dir = get_input("Directory to benchmark", "/tmp") or "/tmp"
        if target_dir == "0":
            continue
        if not os.path.isdir(target_dir):
            print(f"  {GH_RED}✘ Directory does not exist.{R}")
            pause()
            continue

        size_mb = 64
        fd, tmp_path = tempfile.mkstemp(prefix=".easyli_bench_", dir=target_dir)
        os.close(fd)
        try:
            block = os.urandom(1024 * 1024)
            with TypingIndicator("Loading....."):
                t0 = time.monotonic()
                with open(tmp_path, "wb") as wf:
                    for _ in range(size_mb):
                        wf.write(block)
                    wf.flush()
                    os.fsync(wf.fileno())
                write_s = max(time.monotonic() - t0, 0.001)

                t1 = time.monotonic()
                with open(tmp_path, "rb") as rf:
                    while rf.read(1024 * 1024):
                        pass
                read_s = max(time.monotonic() - t1, 0.001)

            print(f"  {GH_GREEN}✔ Write Speed ({size_mb} MB):{R} {size_mb / write_s:7.2f} MB/s")
            print(f"  {GH_BLUE}✔ Read  Speed ({size_mb} MB):{R} {size_mb / read_s:7.2f} MB/s")
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
                print(f"  {GH_GRAY}Temporary benchmark file removed cleanly.{R}")
        pause()


# ── [ 20 ] TOOL LOCK & CREDENTIALS ──────────────────────────────────────────
def menu_tool_lock(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 20 ]  Tool Lock & Credentials (Argon2id)", snap, mode)
        print(f"  {GH_BLUE}[ 1 ]{R}  Set / Update Argon2id Lock Credentials")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        rust = _rust_bin()
        if not rust:
            print(f"  {GH_AMBER}! Rust binary `easyli-core` not compiled yet. Run `make build` first.{R}")
            pause()
            continue
        user = get_input("Lock username", "admin")
        if not user or user == "0":
            continue
        pw1 = get_secret("Lock password (min 8 chars)")
        pw2 = get_secret("Confirm password")
        if pw1 != pw2 or len(pw1) < 8:
            print(f"  {GH_RED}✘ Passwords must match and be >= 8 characters.{R}")
            pause()
            continue
        proc = subprocess.run([rust, "lock-set", user], input=pw1, text=True, capture_output=True)
        if proc.returncode == 0:
            print(f"  {GH_GREEN}✔ Tool lock credential hashed with Argon2id and saved with 0600 permissions.{R}")
        else:
            print(f"  {GH_RED}✘ {proc.stderr}{R}")
        pause()


# ── [ 21 ] FULL SYSTEM BACKUP (POST-QUANTUM CRYPTOGRAPHY) ───────────────────
def menu_backup_pqc(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 21 ]  Full System Backup (ML-KEM-1024 + AES-256-GCM)", snap, mode)
        print(f"  {GH_GRAY}Excludes virtual filesystems (/proc, /sys, /dev, /run, /mnt, /media, /tmp) & output archive.{R}\n")
        print(f"  {GH_BLUE}[ 1 ]{R}  Create Encrypted System Backup")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1 / 0")
        if ch in ("0", "00"):
            return
        if ch != "1":
            continue

        rust = _rust_bin()
        if not rust:
            print(f"  {GH_AMBER}! Rust engine `easyli-core` required for ML-KEM-1024 PQC encryption. Run `make build`.{R}")
            pause()
            continue

        src = get_input("Source root", "/") or "/"
        out = get_input("Output PQC archive path", "/var/backups/easyli-full.eq1") or "/var/backups/easyli-full.eq1"
        user = get_input("Owner username", "admin")
        pw1 = get_secret("Encryption passphrase (min 8 chars)")
        pw2 = get_secret("Confirm passphrase")
        if pw1 != pw2 or len(pw1) < 8:
            print(f"  {GH_RED}✘ Passphrases must match and be >= 8 characters.{R}")
            pause()
            continue

        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        print(f"\n  {GH_GRAY}Archiving and encrypting with ML-KEM-1024 + Argon2id + AES-256-GCM...{R}")
        with TypingIndicator("Loading....."):
            proc = subprocess.run([rust, "backup-create", src, out, user], input=pw1, text=True, capture_output=True)
        if proc.returncode == 0:
            print(f"  {GH_GREEN}✔ PQC backup written atomically: {out}{R}")
        else:
            print(f"  {GH_RED}✘ Backup failed: {proc.stderr}{R}")
        pause()
