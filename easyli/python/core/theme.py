# -*- coding: utf-8 -*-
"""
easyli GitHub-Dark Terminal Theme, Input Guard & HUD
Copyright (c) 2026 Rohulamin Erfani (Developers of Easyli) - Afghanistan.
"""

import os
import random
import re
import shutil
import signal
import subprocess
import sys
import termios
import threading
import time
import tty
import select
from datetime import datetime

APP_NAME = "easyli"
APP_VERSION = "26.1.1"
BUILD_YEAR = "2024"
AUTHOR = "Rohulamin Erfani"
COPYRIGHT_LINE = "Copyright (c) 2026 Rohulamin Erfani (Developers of Easyli) - Afghanistan."
SITE_URL = "https://easyli.netlify.app/"
GITHUB_PROFILE = "https://github.com/rouhalamin"
GITHUB_REPO = "https://github.com/rouhalamin/easyli"
LINKEDIN_URL = "https://www.linkedin.com/in/rouhalamin/"
TELEGRAM_BOT_URL = "https://t.me/EasyLi_Support_bot"
TELEGRAM_CHANNEL_URL = "https://t.me/easyli_linux"
TELEGRAM_URL = TELEGRAM_BOT_URL

# Restrained GitHub-Dark ANSI Palette (24-bit truecolor with clean 256-color safety)
R = "\033[0m"
BLD = "\033[1m"
DIM = "\033[2m"

# Semantic colors
GH_GREEN = "\033[38;2;63;185;80m"      # Healthy / success / "easy"
GH_GRAY = "\033[38;2;139;148;158m"     # Neutral muted / "li"
GH_BORDER = "\033[38;2;48;54;61m"      # Subtle divider lines
GH_BLUE = "\033[38;2;88;166;255m"      # Selection / info
GH_AMBER = "\033[38;2;210;153;34m"     # Warnings
GH_RED = "\033[38;2;248;81;73m"        # Errors
GH_TEXT = "\033[38;2;230;237;243m"     # Crisp foreground

# Split ASCII Banner: "easy" in GitHub Green, "li" in Neutral Slate Gray
BANNER_ROWS = [
    ("  ███████╗ █████╗ ███████╗██╗   ██╗", " ██╗     ██╗"),
    ("  ██╔════╝██╔══██╗██╔════╝╚██╗ ██╔╝", " ██║     ██║"),
    ("  █████╗  ███████║███████╗ ╚████╔╝ ", " ██║     ██║"),
    ("  ██╔══╝  ██╔══██║╚════██║  ╚██╔╝  ", " ██║     ██║"),
    ("  ███████╗██║  ██║███████║   ██║   ", " ███████╗██║"),
    ("  ╚══════╝╚═╝  ╚═╝╚══════╝   ╚═╝   ", " ╚══════╝╚═╝"),
]
SUBTITLE = "Modular Linux & Kali Linux Toolkit  ·  Rohulamin Erfani"

# All 37 TerminalTextEffects (tte) animation names
TTE_EFFECTS = (
    "beams",
    "binarypath",
    "blackhole",
    "bouncyballs",
    "bubbles",
    "burn",
    "colorshift",
    "crumble",
    "decrypt",
    "errorcorrect",
    "expand",
    "fireworks",
    "highlight",
    "laseretch",
    "matrix",
    "middleout",
    "orbittingvolley",
    "overflow",
    "pour",
    "print",
    "rain",
    "randomsequence",
    "rings",
    "scattered",
    "slice",
    "slide",
    "smoke",
    "spotlights",
    "spray",
    "swarm",
    "sweep",
    "synthgrid",
    "thunderstorm",
    "unstable",
    "vhstape",
    "waves",
    "wipe",
)

_TERM_WRITE_LOCK = threading.RLock()
_BANNER_ANIM_STOP = None
_BANNER_ANIM_THREAD = None
_ACTIVE_EFFECT = None


def pick_startup_effect(rng=None) -> str:
    """Pick a random effect once per session from the 37 supported banner animations."""
    global _ACTIVE_EFFECT
    if rng is not None:
        return rng.choice(TTE_EFFECTS)
    if _ACTIVE_EFFECT is None:
        _ACTIVE_EFFECT = random.choice(TTE_EFFECTS)
    return _ACTIVE_EFFECT


def build_tte_command(effect: str, fast: bool = False) -> list:
    """Build CLI command for terminaltexteffects (tte) preserving full natural animation speed and colors."""
    name = effect if effect in TTE_EFFECTS else "beams"
    cmd = ["tte", name]
    if fast:
        cmd = ["tte", "--frame-rate", "240", name]
    return cmd


class ExitRequested(Exception):
    """Raised ONLY when user presses Ctrl+E or chooses Exit (00 / 0)."""


class ElevatedSessionEnded(Exception):
    """Raised in parent process after an elevated ROOT child session exits cleanly."""


class InterruptBlocked(Exception):
    """Raised internally when Ctrl+C is pressed inside a live monitor to return safely without exiting."""


_ORIG_TERMIOS = None
_ALT_SCREEN_ACTIVE = False


def enter_alt_screen():
    global _ALT_SCREEN_ACTIVE
    if sys.stdout.isatty() and not _ALT_SCREEN_ACTIVE:
        sys.stdout.write("\033[?1049h\033[3J\033[2J\033[H")
        sys.stdout.flush()
        _ALT_SCREEN_ACTIVE = True


def enable_mouse_wheel():
    """Enable SGR mouse wheel tracking while keeping terminal selection clean on exit."""
    if sys.stdout.isatty():
        with _TERM_WRITE_LOCK:
            sys.stdout.write("\033[?1000h\033[?1006h")
            sys.stdout.flush()


def disable_mouse_wheel():
    if sys.stdout.isatty():
        with _TERM_WRITE_LOCK:
            sys.stdout.write("\033[?1006l\033[?1000l")
            sys.stdout.flush()


def save_terminal_state():
    global _ORIG_TERMIOS
    if sys.stdin.isatty():
        try:
            _ORIG_TERMIOS = termios.tcgetattr(sys.stdin.fileno())
        except Exception:
            _ORIG_TERMIOS = None


def restore_terminal_state():
    global _ALT_SCREEN_ACTIVE
    if _ORIG_TERMIOS is not None and sys.stdin.isatty():
        try:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, _ORIG_TERMIOS)
        except Exception:
            pass
    sys.stdout.write("\033[?1006l\033[?1000l\033[?25h" + R)
    if _ALT_SCREEN_ACTIVE and sys.stdout.isatty():
        sys.stdout.write("\033[?1049l")
        _ALT_SCREEN_ACTIVE = False
    sys.stdout.flush()


def install_signal_guards():
    """
    Strict Exit Rule:
    Ctrl+C (SIGINT) NEVER exits the application.
    Only Ctrl+E (\x05) or menu option 00/0 may exit.
    """
    def _handle_sigint(_signum, _frame):
        sys.stdout.write(f"\n  {GH_AMBER}! Ctrl+C blocked — press Ctrl+E or enter 00 to exit.{R}\n")
        sys.stdout.flush()

    signal.signal(signal.SIGINT, _handle_sigint)
    signal.signal(signal.SIGTSTP, signal.SIG_IGN)


def clr():
    stop_banner_animation()
    with _TERM_WRITE_LOCK:
        sys.stdout.write("\033[3J\033[2J\033[H")
        sys.stdout.flush()


def term_width():
    return shutil.get_terminal_size((100, 28)).columns


def strip_ansi(text: str) -> str:
    return re.sub(r"\033\[[0-9;?]*[A-Za-z]", "", text)


def centre(text: str, width=None) -> str:
    w = width or term_width()
    plain = strip_ansi(text)
    pad = max(0, (w - len(plain)) // 2)
    return " " * pad + text


def hline(char="─", color=GH_BORDER, width=None):
    w = width or term_width()
    print(f"{color}{char * min(w, 96)}{R}")


def _read_raw_byte(fd: int, timeout: float = None):
    """Unbuffered single-byte read directly from tty fd (avoids TextIOWrapper buffering bugs)."""
    if timeout is not None:
        rlist, _, _ = select.select([fd], [], [], timeout)
        if not rlist:
            return None
    while True:
        try:
            b = os.read(fd, 1)
            return b if b else None
        except InterruptedError:
            continue


def _read_utf8_char(fd: int, first_byte: int) -> str:
    """Decode single or multi-byte UTF-8 character safely from raw fd."""
    if first_byte < 0x80:
        return chr(first_byte)
    need = 1
    if (first_byte & 0xE0) == 0xC0:
        need = 1
    elif (first_byte & 0xF0) == 0xE0:
        need = 2
    elif (first_byte & 0xF8) == 0xF0:
        need = 3
    buf = bytearray([first_byte])
    for _ in range(need):
        nxt = _read_raw_byte(fd, timeout=0.05)
        if not nxt:
            break
        buf.extend(nxt)
    return bytes(buf).decode("utf-8", errors="ignore")


def decode_escape_sequence(fd: int, read_byte_fn=None) -> str:
    """
    Decode full ANSI escape sequence (CSI, SS3, SGR mouse, X10 mouse) without leaving trailing bytes.
    Returns one of: 'UP', 'DOWN', 'PGUP', 'PGDN', 'HOME', 'END', 'BACK' (bare Esc), or 'IGNORE'.
    """
    reader = read_byte_fn or _read_raw_byte
    b1 = reader(fd, 0.06)
    if not b1:
        return "BACK"

    ch1 = chr(b1[0])
    if ch1 == "O":  # SS3 Application Cursor Mode (\x1bOA, \x1bOB, ...)
        b2 = reader(fd, 0.06)
        if not b2:
            return "IGNORE"
        k = chr(b2[0])
        return {"A": "UP", "B": "DOWN", "H": "HOME", "F": "END"}.get(k, "IGNORE")

    if ch1 != "[":
        return "IGNORE"

    # CSI sequence: collect parameter/private bytes until final byte 0x40..0x7E
    b2 = reader(fd, 0.06)
    if not b2:
        return "IGNORE"

    if b2 == b"M":  # X10/legacy mouse event: \x1b[M <cb> <cx> <cy>
        cb = reader(fd, 0.06)
        reader(fd, 0.06)
        reader(fd, 0.06)
        if cb:
            val = cb[0] - 32
            if (val & 0x43) == 0x40:
                return "UP"
            if (val & 0x43) == 0x41:
                return "DOWN"
        return "IGNORE"

    params = bytearray(b2)
    while not (0x40 <= params[-1] <= 0x7E) and len(params) < 32:
        nxt = reader(fd, 0.06)
        if not nxt:
            return "IGNORE"
        params.extend(nxt)

    seq_str = params.decode("ascii", errors="ignore")
    final = seq_str[-1]
    body = seq_str[:-1]

    # SGR mouse tracking: \x1b[<64;col;rowM or m
    if body.startswith("<") and final in ("M", "m"):
        parts = body[1:].split(";")
        if parts and parts[0].isdigit():
            btn = int(parts[0])
            if (btn & 0x43) == 0x40:
                return "UP"
            if (btn & 0x43) == 0x41:
                return "DOWN"
        return "IGNORE"

    if final == "A":
        return "UP"
    if final == "B":
        return "DOWN"
    if final == "H":
        return "HOME"
    if final == "F":
        return "END"
    if final == "~":
        lead = body.split(";")[0]
        if lead == "5":
            return "PGUP"
        if lead == "6":
            return "PGDN"
        if lead in ("1", "7"):
            return "HOME"
        if lead in ("4", "8"):
            return "END"
    return "IGNORE"


def read_line(prompt_html: str, secret: bool = False) -> str:
    """
    Unbuffered raw-safe line reader that:
    - Ignores Ctrl+C (\x03) without crashing or exiting
    - Raises ExitRequested immediately on Ctrl+E (\x05)
    - Drains full arrow/mouse escape sequences cleanly so [A / [B never leak into input
    - Uses _TERM_WRITE_LOCK so background banner frames never tear prompt echo
    """
    with _TERM_WRITE_LOCK:
        sys.stdout.write(prompt_html)
        sys.stdout.flush()

    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if not line:
            raise ExitRequested()
        return line.rstrip("\r\n")

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    buf = []
    try:
        tty.setraw(fd)
        while True:
            raw = _read_raw_byte(fd)
            if raw is None:
                continue
            code = raw[0]
            if code == 5:  # Ctrl+E -> strict authorized exit
                with _TERM_WRITE_LOCK:
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                raise ExitRequested()
            elif code == 3:  # Ctrl+C -> NEVER exit; clear line & notify
                buf.clear()
                with _TERM_WRITE_LOCK:
                    sys.stdout.write(f"\r\n  {GH_AMBER}! Ctrl+C disabled. Press Ctrl+E or enter 00 to exit.{R}\r\n")
                    sys.stdout.write(prompt_html)
                    sys.stdout.flush()
            elif code in (10, 13):  # Enter
                with _TERM_WRITE_LOCK:
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                return "".join(buf).strip()
            elif code in (127, 8):  # Backspace
                if buf:
                    buf.pop()
                    if not secret:
                        with _TERM_WRITE_LOCK:
                            sys.stdout.write("\b \b")
                            sys.stdout.flush()
            elif code == 27:  # Drain full escape sequence cleanly (arrow / mouse / function keys)
                decode_escape_sequence(fd)
            elif code >= 32:
                ch = _read_utf8_char(fd, code)
                if ch:
                    buf.append(ch)
                    with _TERM_WRITE_LOCK:
                        sys.stdout.write(ch if not secret else "*")
                        sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def read_chat_prompt(render_viewport_fn) -> str:
    """
    Interactive prompt reader for AI Chat that supports live scrolling via Mouse Wheel
    and Arrow Keys (↑ / ↓ / PgUp / PgDn / Home / End) while keeping typed text intact.
    Calls render_viewport_fn(buf_text, nav_action_or_None) whenever UI must refresh.
    """
    if not sys.stdin.isatty():
        render_viewport_fn("", None)
        line = sys.stdin.readline()
        if not line:
            raise ExitRequested()
        return line.rstrip("\r\n")

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    buf = []
    enable_mouse_wheel()
    render_viewport_fn("", None)
    try:
        tty.setraw(fd)
        while True:
            raw = _read_raw_byte(fd)
            if raw is None:
                continue
            code = raw[0]
            if code == 5:  # Ctrl+E -> strict authorized exit
                with _TERM_WRITE_LOCK:
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                raise ExitRequested()
            elif code == 3:  # Ctrl+C -> NEVER exit
                buf.clear()
                render_viewport_fn("", "CTRL_C")
            elif code in (10, 13):  # Enter
                with _TERM_WRITE_LOCK:
                    sys.stdout.write("\r\n")
                    sys.stdout.flush()
                return "".join(buf).strip()
            elif code in (127, 8):  # Backspace
                if buf:
                    buf.pop()
                    with _TERM_WRITE_LOCK:
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
            elif code == 27:  # Arrow / PgUp / PgDn / Mouse Wheel
                action = decode_escape_sequence(fd)
                if action in ("UP", "DOWN", "PGUP", "PGDN", "HOME", "END"):
                    render_viewport_fn("".join(buf), action)
            elif code >= 32:
                ch = _read_utf8_char(fd, code)
                if ch:
                    buf.append(ch)
                    with _TERM_WRITE_LOCK:
                        sys.stdout.write(ch)
                        sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        disable_mouse_wheel()


def poll_control_key(timeout: float = 0.0) -> str:
    """Non-blocking key poll for live monitors: 'exit' on Ctrl+E, 'back' on q/Q/Ctrl+C."""
    if not sys.stdin.isatty():
        time.sleep(timeout)
        return ""
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        raw = _read_raw_byte(fd, timeout=timeout)
        if raw is not None:
            code = raw[0]
            if code == 5:  # Ctrl+E
                return "exit"
            if code == 3 or chr(code) in ("q", "Q"):
                return "back"
            if code == 27:
                decode_escape_sequence(fd)
        return ""
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def read_nav_key() -> str:
    """
    Unbuffered synchronous navigation key reader for interactive lists and pagers:
    Returns 'UP', 'DOWN', 'PGUP', 'PGDN', 'HOME', 'END', 'ENTER', 'BACK', or 'EXIT'.
    Supports Arrow keys, SS3 cursor keys, PgUp/PgDn, Home/End, Mouse Wheel, and W/S/J/K.
    """
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if not line:
            return "EXIT"
        s = line.strip().lower()
        if s in ("0", "q", "back"):
            return "BACK"
        return "ENTER"

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    enable_mouse_wheel()
    try:
        tty.setraw(fd)
        while True:
            raw = _read_raw_byte(fd)
            if raw is None:
                continue
            code = raw[0]
            if code == 5:  # Ctrl+E
                return "EXIT"
            if code == 3:  # Ctrl+C blocked cleanly
                continue
            if code in (10, 13):
                return "ENTER"
            if code == 27:
                action = decode_escape_sequence(fd)
                if action != "IGNORE":
                    return action
                continue
            ch = chr(code)
            if ch in ("q", "Q", "0"):
                return "BACK"
            if ch in ("k", "K", "w", "W"):
                return "UP"
            if ch in ("j", "J", "s", "S"):
                return "DOWN"
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        disable_mouse_wheel()


class TypingIndicator:
    """
    In-place animated typing dots indicator (e.g. 'Loading.....' or 'Thinking....').
    Safely runs as a no-op when stdout is not a TTY.
    """

    def __init__(self, base_label: str = "Loading", max_dots: int = 5, interval: float = 0.22):
        self.base_label = base_label.rstrip(".")
        self.max_dots = max(3, max_dots)
        self.interval = interval
        self._stop = None
        self._thread = None

    def __enter__(self):
        if not sys.stdout.isatty():
            return self

        self._stop = threading.Event()

        def _loop():
            step = 1
            sys.stdout.write("\033[?25l")
            while not self._stop.is_set():
                dots = "." * step + " " * (self.max_dots - step)
                sys.stdout.write(f"\r\033[K  {GH_BLUE}{BLD}{self.base_label}{GH_GREEN}{dots}{R}")
                sys.stdout.flush()
                step = 1 if step >= self.max_dots else step + 1
                self._stop.wait(self.interval)

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._stop is not None:
            self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=0.5)
        if sys.stdout.isatty():
            sys.stdout.write("\r\033[K\033[?25h")
            sys.stdout.flush()
        return False


def get_input(prompt_text: str, example: str = "") -> str:
    if example:
        print(f"  {GH_GRAY}Example: {example}{R}")
    return read_line(f"  {GH_BLUE}{BLD}›{R} {GH_TEXT}{prompt_text}:{R} ")


def get_secret(prompt_text: str) -> str:
    return read_line(f"  {GH_BLUE}{BLD}›{R} {GH_TEXT}{prompt_text}:{R} ", secret=True)


def confirm(msg: str) -> bool:
    ans = read_line(f"\n  {GH_AMBER}! {msg} [y/N]:{R} ").lower()
    return ans == "y"


def pause():
    print()
    read_line(f"  {GH_GRAY}Press Enter to continue (or Ctrl+E to exit)...{R}")


def _canonical_banner_lines() -> list:
    return [f"{GH_GREEN}{BLD}{easy_part}{GH_GRAY}{BLD}{li_part}{R}" for easy_part, li_part in BANNER_ROWS]


def _paint_banner_rows(row_lines: list, row_start: int = 2):
    w = min(term_width(), 96)
    with _TERM_WRITE_LOCK:
        buf = ["\0337"]
        for idx, line in enumerate(row_lines[: len(BANNER_ROWS)]):
            buf.append(f"\033[{row_start + idx};1H\033[2K{centre(line, w)}{R}")
        buf.append("\0338")
        sys.stdout.write("".join(buf))
        sys.stdout.flush()


def _detect_tte_python() -> str:
    tte_bin = shutil.which("tte")
    if not tte_bin:
        return ""
    try:
        with open(tte_bin, "r", encoding="utf-8", errors="ignore") as f:
            first = f.readline().strip()
        if first.startswith("#!"):
            cand = first[2:].strip().split()[0]
            if os.path.exists(cand):
                return cand
    except OSError:
        pass
    return sys.executable


def _iter_tte_frames(effect_name: str, stop_ev):
    """Stream authentic full-duration ANSI frames from terminaltexteffects if installed."""
    py_exe = _detect_tte_python()
    if not py_exe:
        return
    plain_banner = "\n".join(easy + li for easy, li in BANNER_ROWS)
    bridge = r'''
import importlib, pkgutil, sys, time
import terminaltexteffects.effects as eff_pkg
name = sys.argv[1]
text = sys.stdin.read()
target = None
for _, mod_name, _ in pkgutil.iter_modules(eff_pkg.__path__):
    if mod_name == f"effect_{name}":
        mod = importlib.import_module(f"terminaltexteffects.effects.{mod_name}")
        for attr in dir(mod):
            obj = getattr(mod, attr)
            if isinstance(obj, type) and attr.lower() == name:
                target = obj
                break
if target is None:
    sys.exit(2)
eff = target(text)
fps = 100
if hasattr(eff, "terminal_config") and hasattr(eff.terminal_config, "frame_rate"):
    fps = getattr(eff.terminal_config, "frame_rate", 100) or 100
delay = 1.0 / max(float(fps), 1.0)
for frame in eff:
    sys.stdout.write(frame.replace("\r", "") + "\x1e")
    sys.stdout.flush()
    time.sleep(delay)
'''
    proc = None
    try:
        proc = subprocess.Popen(
            [py_exe, "-c", bridge, effect_name],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        proc.stdin.write(plain_banner.encode("utf-8"))
        proc.stdin.close()
        fd = proc.stdout.fileno()
        buf = b""
        while not stop_ev.is_set():
            rlist, _, _ = select.select([fd], [], [], 0.05)
            if not rlist:
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            buf += chunk
            while b"\x1e" in buf:
                raw_frame, buf = buf.split(b"\x1e", 1)
                cleaned = re.sub(r"\033\[(?:\?[0-9;]*[hl]|[0-9;]*[ABCDGHJKfsu])", "", raw_frame.decode("utf-8", errors="ignore"))
                lines = cleaned.split("\n")
                if len(lines) >= len(BANNER_ROWS):
                    yield lines[: len(BANNER_ROWS)]
    except Exception:
        return
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=0.3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


def _gradient_rgb(c_left: tuple, c_right: tuple, t: float) -> str:
    t = max(0.0, min(1.0, t))
    r = int(c_left[0] + (c_right[0] - c_left[0]) * t)
    g = int(c_left[1] + (c_right[1] - c_left[1]) * t)
    b = int(c_left[2] + (c_right[2] - c_left[2]) * t)
    return f"\033[38;2;{r};{g};{b}m"


def _iter_builtin_banner_frames(effect_name: str, stop_ev):
    """
    Pure-Python non-blocking fallback animations covering all 37 effect styles.
    Each effect keeps its own finished color palette (matching tte output styles).
    """
    rows = [easy + li for easy, li in BANNER_ROWS]
    width = max(len(r) for r in rows)
    rows = [r.ljust(width) for r in rows]
    glyphs = "01#@$%&*+=~:;."
    bright_green = "\033[38;2;126;231;135m"
    spark_white = "\033[38;2;240;246;252m"
    steps = 45

    if effect_name in ("matrix", "rain", "binarypath", "overflow", "pour"):
        mode = "matrix"
        pal_left, pal_right = (46, 160, 67), (126, 231, 135)
    elif effect_name in ("decrypt", "errorcorrect", "randomsequence", "unstable", "vhstape"):
        mode = "decrypt"
        pal_left, pal_right = (210, 153, 34), (242, 184, 75)
    elif effect_name in ("slide", "expand", "middleout", "slice", "wipe"):
        mode = "slide"
        pal_left, pal_right = (63, 185, 80), (139, 148, 158)
    elif effect_name in ("fireworks", "bubbles", "burn", "rings", "spray", "swarm", "thunderstorm", "smoke"):
        mode = "fireworks"
        pal_left, pal_right = (88, 166, 255), (163, 113, 247)
    elif effect_name in ("spotlights", "colorshift", "waves", "highlight", "synthgrid"):
        mode = "beams"
        pal_left, pal_right = (232, 196, 154), (199, 130, 194)
    else:
        mode = "beams"
        pal_left, pal_right = (121, 192, 255), (137, 116, 235)

    for step in range(steps + 1):
        if stop_ev.is_set():
            return
        prog = step / float(steps)
        frame_rows = []
        beam_col = int(prog * (width + 6)) - 3
        beam_row = int(prog * (len(rows) + 2)) - 1
        half = width // 2

        for r_i, line in enumerate(rows):
            out = []
            for c_i, ch in enumerate(line):
                t_col = (c_i / float(max(width - 1, 1))) * 0.8 + (r_i / 6.0) * 0.2
                final_col = _gradient_rgb(pal_left, pal_right, t_col)
                if ch == " ":
                    if mode == "matrix" and prog < 0.78 and ((r_i * 7 + c_i * 13 + step) % 29 == 0):
                        out.append(f"{GH_BORDER}{glyphs[(step + c_i) % 2]}{R}")
                    elif mode == "fireworks" and prog < 0.72 and ((r_i * 11 + c_i * 5 + step * 3) % 37 == 0):
                        out.append(f"{GH_BLUE}.{R}")
                    else:
                        out.append(" ")
                    continue

                if mode == "beams":
                    dist = min(abs(c_i - beam_col), abs(r_i - beam_row) * 4)
                    if c_i <= beam_col - 2:
                        out.append(f"{final_col}{BLD}{ch}{R}")
                    elif dist <= 2:
                        out.append(f"{spark_white}{BLD}{ch}{R}")
                    elif dist <= 5:
                        out.append(f"{bright_green}{BLD}{ch}{R}")
                    else:
                        out.append(f"{GH_BORDER}{DIM}{ch}{R}")
                elif mode == "matrix":
                    threshold = ((c_i * 7 + r_i * 3) % width) / float(width)
                    if prog >= threshold + 0.14:
                        out.append(f"{final_col}{BLD}{ch}{R}")
                    elif prog >= threshold:
                        out.append(f"{spark_white}{BLD}{glyphs[(step + r_i + c_i) % len(glyphs)]}{R}")
                    else:
                        out.append(f"{GH_GREEN}{DIM}{glyphs[(step + c_i) % 4]}{R}")
                elif mode == "decrypt":
                    reveal_at = ((c_i * 17 + r_i * 11) % 31) / 35.0
                    if prog >= reveal_at:
                        out.append(f"{final_col}{BLD}{ch}{R}")
                    else:
                        out.append(f"{GH_AMBER}{glyphs[(step * 3 + r_i + c_i) % len(glyphs)]}{R}")
                elif mode == "slide":
                    visible_span = int(prog * (half + 2))
                    from_left = c_i <= visible_span
                    from_right = c_i >= (width - 1 - visible_span)
                    if from_left or from_right:
                        edge = (c_i == visible_span) or (c_i == width - 1 - visible_span)
                        tone = spark_white if edge and prog < 0.96 else final_col
                        out.append(f"{tone}{BLD}{ch}{R}")
                    else:
                        out.append(" ")
                else:  # fireworks
                    dist_center = abs(c_i - half) / float(max(half, 1)) + abs(r_i - 2.5) * 0.18
                    if prog >= dist_center * 0.78:
                        if abs(prog - dist_center * 0.78) < 0.10:
                            out.append(f"{spark_white}{BLD}*{R}")
                        else:
                            out.append(f"{final_col}{BLD}{ch}{R}")
                    else:
                        out.append(" ")
            frame_rows.append("".join(out))
        yield frame_rows
        stop_ev.wait(0.045)


def stop_banner_animation():
    global _BANNER_ANIM_STOP, _BANNER_ANIM_THREAD
    if _BANNER_ANIM_STOP is not None:
        _BANNER_ANIM_STOP.set()
    if _BANNER_ANIM_THREAD is not None and _BANNER_ANIM_THREAD is not threading.current_thread():
        _BANNER_ANIM_THREAD.join(timeout=0.35)
    _BANNER_ANIM_STOP = None
    _BANNER_ANIM_THREAD = None


def start_banner_animation(effect: str = None, row_start: int = 2):
    """
    Start a non-blocking in-place banner animation at rows [row_start .. row_start+5].
    Runs full animation duration in background without overwriting its final colored result.
    """
    global _BANNER_ANIM_STOP, _BANNER_ANIM_THREAD
    stop_banner_animation()
    if not sys.stdout.isatty():
        return
    chosen = effect or pick_startup_effect()
    stop_ev = threading.Event()
    _BANNER_ANIM_STOP = stop_ev

    def _runner():
        got_tte = False
        for frame_lines in _iter_tte_frames(chosen, stop_ev):
            if stop_ev.is_set():
                return
            got_tte = True
            _paint_banner_rows(frame_lines, row_start=row_start)
        if not got_tte:
            for frame_lines in _iter_builtin_banner_frames(chosen, stop_ev):
                if stop_ev.is_set():
                    return
                _paint_banner_rows(frame_lines, row_start=row_start)

    th = threading.Thread(target=_runner, daemon=True)
    _BANNER_ANIM_THREAD = th
    th.start()


def print_banner():
    w = min(term_width(), 96)
    print()
    for line in _canonical_banner_lines():
        print(centre(line, w))
    print()
    print(centre(f"{GH_GRAY}{SUBTITLE}{R}", w))
    hline("═", GH_BORDER)


def print_hud(probes_dict: dict, mode: str):
    iface = probes_dict.get("iface", "N/A")
    ip_addr = probes_dict.get("ip", "N/A")
    gw = probes_dict.get("gateway", "N/A")
    mac = probes_dict.get("mac", "N/A")
    host = probes_dict.get("hostname", "N/A")
    online = probes_dict.get("online", False)
    if online is None:
        inet_lbl = f"{GH_AMBER}{BLD}● CHECKING{R}"
    elif online:
        inet_lbl = f"{GH_GREEN}{BLD}● ONLINE  {R}"
    else:
        inet_lbl = f"{GH_RED}{BLD}● OFFLINE {R}"
    mode_lbl = f"{GH_GREEN}{BLD}ROOT{R}" if mode == "ROOT" else f"{GH_BLUE}{BLD}USER{R}"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(
        f"  {GH_GRAY}IFACE{R}: {GH_TEXT}{iface:<10}{R} "
        f"{GH_GRAY}IP{R}: {GH_TEXT}{ip_addr:<15}{R} "
        f"{GH_GRAY}GW{R}: {GH_TEXT}{gw:<15}{R} "
        f"{GH_GRAY}{now}{R}"
    )
    print(
        f"  {GH_GRAY}MAC{R}:   {GH_TEXT}{mac:<17}{R} "
        f"{GH_GRAY}HOST{R}: {GH_TEXT}{host:<14}{R} "
        f"{GH_GRAY}INTERNET{R}: {inet_lbl}  "
        f"{GH_GRAY}MODE{R}: {mode_lbl}  "
        f"{GH_GRAY}v{APP_VERSION}{R}"
    )
    hline("─", GH_BORDER)
    print()


def draw_screen(title: str, probes_dict: dict, mode: str):
    clr()
    print_banner()
    print_hud(probes_dict, mode)
    if title:
        print(f"  {GH_TEXT}{BLD}{title}{R}")
        hline("─", GH_BORDER)
        print()
