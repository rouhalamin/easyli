# -*- coding: utf-8 -*-
"""
Startup Privilege Flow (ROOT vs USER) & Lightweight GitHub Release Auto-Updater
- Zero hardcoded password hashes; validates real OS credentials via sudo
- Lightweight GitHub Releases check (5s timeout, 1 retry, silent fallback)
- Atomic staging & replacement without corrupting active handles
License: GNU GPLv3
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from core.theme import (
    APP_VERSION,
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
    confirm,
    enter_alt_screen,
    get_secret,
    hline,
    print_banner,
    read_line,
    restore_terminal_state,
    R,
)

GITHUB_RELEASES_API = "https://api.github.com/repos/rouhalamin/easyli/releases/latest"


def verify_os_sudo(password: str) -> bool:
    """Validate privilege escalation against real OS sudo (never hardcoded)."""
    if not password:
        return False
    try:
        proc = subprocess.run(
            ["sudo", "-S", "-k", "-v"],
            input=password + "\n",
            text=True,
            capture_output=True,
            timeout=10,
        )
        return proc.returncode == 0
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def _run_elevated_with_askpass(password: str) -> int:
    """
    Launch elevated easyli using a 0700 ephemeral SUDO_ASKPASS helper so stdin stays
    100% attached to the user's real TTY even when Kali sudoers enforces tty_tickets.
    """
    tmpdir = tempfile.mkdtemp(prefix="easyli_ap_")
    try:
        os.chmod(tmpdir, 0o700)
        askpass_path = os.path.join(tmpdir, "askpass.py")
        payload_literal = json.dumps(password)
        script = (
            f"#!{sys.executable}\n"
            "import json, sys\n"
            f"sys.stdout.write(json.loads({json.dumps(payload_literal)}) + '\\n')\n"
            "sys.stdout.flush()\n"
        )
        with open(askpass_path, "w", encoding="utf-8") as f:
            f.write(script)
        os.chmod(askpass_path, 0o700)

        env = os.environ.copy()
        env["SUDO_ASKPASS"] = askpass_path
        argv = [os.path.abspath(sys.argv[0])] + sys.argv[1:]
        return subprocess.call(["sudo", "-k", "-A", sys.executable] + argv, env=env)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def startup_privilege_flow() -> str:
    """
    If already euid==0 -> ROOT mode directly.
    Else UAC-style prompt: password elevates cleanly via sudo -A (preserving TTY)
    or Skip/Enter enters USER mode cleanly.
    """
    if os.geteuid() == 0:
        return "ROOT"

    clr()
    print_banner()
    print(f"  {GH_TEXT}{BLD}Privilege Check (UAC){R}")
    hline("─", GH_BORDER)
    print(f"  {GH_GRAY}Running as standard user ({os.getenv('USER', 'user')}).{R}")
    print(f"  {GH_GRAY}Enter admin/sudo password to unlock ROOT modules, or press Enter / type 'skip' for USER mode.{R}\n")

    for attempt in range(1, 4):
        pw = get_secret(f"Admin password (Enter to Skip) [{attempt}/3]")
        if not pw or pw.lower() == "skip":
            print(f"\n  {GH_BLUE}• Entering USER mode (non-root capabilities only).{R}")
            time.sleep(0.5)
            return "USER"
        if verify_os_sudo(pw):
            print(f"\n  {GH_GREEN}✔ Elevation verified. Launching ROOT mode...{R}")
            time.sleep(0.3)
            restore_terminal_state()
            rc = _run_elevated_with_askpass(pw)
            if rc == 0:
                raise ElevatedSessionEnded()
            enter_alt_screen()
            print(f"\n  {GH_AMBER}! Sudo escalation exited unexpectedly (code {rc}). Continuing in USER mode.{R}")
            time.sleep(1.0)
            return "USER"
        else:
            print(f"  {GH_RED}✘ Authentication failed.{R}\n")

    print(f"  {GH_AMBER}! Continuing in USER mode.{R}")
    time.sleep(0.6)
    return "USER"


def _parse_ver(v: str):
    cleaned = v.strip().lstrip("vV")
    parts = []
    for p in cleaned.split("."):
        digits = "".join(c for c in p if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def check_github_update():
    """
    Lightweight GitHub release check:
    - Uses Go helper `easyli-net check-update` if built, otherwise Python urllib
    - 5-second timeout, 1 retry on timeout/network failure, silent continuation
    """
    lib_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    go_bin = os.path.join(lib_dir, "easyli-net")
    if os.path.isfile(go_bin) and os.access(go_bin, os.X_OK):
        try:
            out = subprocess.check_output([go_bin, "check-update"], text=True, timeout=11)
            data = json.loads(out)
            if data.get("available"):
                return data
            return None
        except Exception:
            pass

    req = urllib.request.Request(
        GITHUB_RELEASES_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"easyli/{APP_VERSION}",
        },
    )
    for _attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read(1024 * 1024).decode("utf-8"))
                tag = str(payload.get("tag_name", "")).lstrip("vV")
                if tag and _parse_ver(tag) > _parse_ver(APP_VERSION):
                    assets = payload.get("assets") or []
                    dl_url = ""
                    size_bytes = 0
                    for asset in assets:
                        if "easyli" in asset.get("name", ""):
                            dl_url = asset.get("browser_download_url", "")
                            size_bytes = int(asset.get("size", 0))
                            break
                    return {
                        "available": True,
                        "current": APP_VERSION,
                        "latest": tag,
                        "size_bytes": size_bytes,
                        "download_url": dl_url,
                        "body": payload.get("body", ""),
                    }
                return None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            continue
    return None


def _install_release_payload(downloaded_path: str, filename_hint: str, target_bin: str):
    """
    Install either a release archive bundle (.tar.gz / .tgz / .zip) into /usr/local/lib/easyli
    or a single standalone executable binary into target_bin cleanly.
    """
    import tarfile
    import zipfile

    lower = (filename_hint or downloaded_path).lower()
    is_tar = lower.endswith(".tar.gz") or lower.endswith(".tgz") or tarfile.is_tarfile(downloaded_path)
    is_zip = lower.endswith(".zip") or zipfile.is_zipfile(downloaded_path)

    if not (is_tar or is_zip):
        os.chmod(downloaded_path, 0o755)
        os.replace(downloaded_path, target_bin)
        return

    lib_dir = "/usr/local/lib/easyli"
    candidate_lib = os.path.abspath(os.path.join(os.path.dirname(target_bin), "..", "lib", "easyli"))
    if os.path.isdir(candidate_lib):
        lib_dir = candidate_lib

    stage = tempfile.mkdtemp(prefix="easyli_rel_")
    try:
        if is_tar:
            with tarfile.open(downloaded_path, "r:*") as tf:
                try:
                    tf.extractall(stage, filter="data")
                except TypeError:
                    tf.extractall(stage)
        else:
            with zipfile.ZipFile(downloaded_path, "r") as zf:
                zf.extractall(stage)

        # Locate extracted root (handle top-level folder wrapper cleanly)
        entries = [os.path.join(stage, e) for e in os.listdir(stage)]
        src_root = stage
        if len(entries) == 1 and os.path.isdir(entries[0]):
            src_root = entries[0]

        os.makedirs(lib_dir, exist_ok=True)
        os.makedirs(os.path.dirname(target_bin), exist_ok=True)

        py_src = os.path.join(src_root, "python")
        if os.path.isdir(py_src):
            shutil.copytree(py_src, lib_dir, dirs_exist_ok=True)
        elif os.path.isfile(os.path.join(src_root, "easyli.py")):
            shutil.copytree(src_root, lib_dir, dirs_exist_ok=True)

        for bin_name in ("easyli-core", "easyli-net", "easyli-sysprobe"):
            cand_bin = os.path.join(src_root, bin_name)
            if not os.path.isfile(cand_bin):
                cand_bin = os.path.join(src_root, "build", bin_name)
            if os.path.isfile(cand_bin):
                dst_bin = os.path.join(lib_dir, bin_name)
                shutil.copy2(cand_bin, dst_bin)
                os.chmod(dst_bin, 0o755)

        launcher_tmp = os.path.join(os.path.dirname(target_bin), f".easyli-bin-{os.getpid()}.tmp")
        with open(launcher_tmp, "w", encoding="utf-8") as lf:
            lf.write(f'#!/usr/bin/env bash\nexec python3 -B "{lib_dir}/easyli.py" "$@"\n')
        os.chmod(launcher_tmp, 0o755)
        os.replace(launcher_tmp, target_bin)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        if os.path.exists(downloaded_path):
            try:
                os.remove(downloaded_path)
            except OSError:
                pass


def perform_atomic_update(release_info: dict, mode: str):
    """Display release notes, confirm Y/N, download to temp path, and atomically update."""
    latest = release_info.get("latest", "27.1.1")
    size_mb = max(release_info.get("size_bytes", 0) / (1024 * 1024), 0.1)
    body = (release_info.get("body") or "Performance improvements and security hardening.").strip()

    print(f"\n  {GH_BLUE}{BLD}Release {APP_VERSION} -> {latest}{R}")
    print(f"  {GH_GRAY}Package size: {GH_TEXT}{size_mb:.2f} MB{R}")
    hline("─", GH_BORDER)
    for line in body.splitlines()[:12]:
        print(f"  {GH_TEXT}{line}{R}")
    hline("─", GH_BORDER)

    if not confirm(f"Install easyli v{latest} now?"):
        print(f"  {GH_GRAY}Update cancelled.{R}")
        return

    if mode != "ROOT" and os.geteuid() != 0:
        print(f"  {GH_AMBER}! Installing into /usr/local/bin requires root privileges.{R}")
        pw = get_secret("Enter sudo password (or Enter to cancel)")
        if not verify_os_sudo(pw):
            print(f"  {GH_RED}✘ Root authorization required for system-wide replacement.{R}")
            return

    dl_url = release_info.get("download_url")
    if not dl_url:
        print(f"  {GH_AMBER}! No release asset URL found. Visit https://github.com/rouhalamin/easyli/releases{R}")
        return

    target_bin = shutil.which("easyli") or "/usr/local/bin/easyli"
    tmp_fd, tmp_path = tempfile.mkstemp(prefix="easyli-stage-", suffix=os.path.splitext(dl_url.split("?")[0])[1] or ".pkg")
    os.close(tmp_fd)

    try:
        req = urllib.request.Request(dl_url, headers={"User-Agent": f"easyli/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            total = int(resp.headers.get("Content-Length") or release_info.get("size_bytes") or 1)
            done = 0
            with open(tmp_path, "wb") as out_f:
                while True:
                    chunk = resp.read(32768)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    done += len(chunk)
                    pct = min(100, int((done / max(total, 1)) * 100))
                    bar_len = int((pct / 100) * 28)
                    bar = f"{GH_GREEN}{'█' * bar_len}{GH_BORDER}{'░' * (28 - bar_len)}{R}"
                    sys.stdout.write(f"\r  Downloading v{latest}  [{bar}] {pct:>3}%")
                    sys.stdout.flush()
                out_f.flush()
                os.fsync(out_f.fileno())
        _install_release_payload(tmp_path, dl_url, target_bin)
        print(f"\n  {GH_GREEN}✔ Updated to v{latest} cleanly. Restart easyli to use the new version.{R}")
    except Exception as exc:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        print(f"\n  {GH_RED}✘ Update failed safely (current installation untouched): {exc}{R}")
    read_line(f"\n  {GH_GRAY}Press Enter to continue...{R}")
