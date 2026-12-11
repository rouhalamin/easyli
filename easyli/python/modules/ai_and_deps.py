# -*- coding: utf-8 -*-
"""
Modules 23 (Universal AI Chat & Code Studio) & 25 (Live Non-Blocking Essential Tools Installer)
- Module 23: Up to 15 saved AI profiles, AI List (arrow-key selection + Enter), Thinking.... indicator,
  framed code blocks separated from explanation prose, /copy clipboard export, and /history scroll viewer
- Module 25: Instant live progress UI (non-blocking select loop for apt-get update & install, includes nftables)
License: GNU GPLv3
"""

import base64
import json
import os
import re
import select
import shutil
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request

from core.probes import collect_hud_snapshot, invalidate_hud_cache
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
    _TERM_WRITE_LOCK,
    clr,
    draw_screen,
    get_input,
    get_secret,
    hline,
    pause,
    print_banner,
    print_hud,
    read_chat_prompt,
    read_nav_key,
    term_width,
    R,
)

MAX_AI_PROFILES = 15

ESSENTIAL_TOOLS = [
    ("nmap", "nmap", "Network discovery and port scanner"),
    ("macchanger", "macchanger", "MAC address spoofer and factory restore"),
    ("arp-scan", "arp-scan", "Fast Layer-2 ARP subnet host discovery"),
    ("dig", "dnsutils", "DNS lookup and delegation trace toolkit"),
    ("ethtool", "ethtool", "Hardware NIC inspection & permanent MAC query"),
    ("sshd", "openssh-server", "SSH server for Virtual Server module"),
    ("sshfs", "sshfs", "Mount remote SSH filesystems cleanly"),
    ("nft", "nftables", "Kernel packet engine for Easyli Firewall"),
    ("curl", "curl", "HTTP diagnostics and release transfers"),
    ("tte", "terminaltexteffects", "37 animated banner text effects (tte)"),
]

PROVIDER_PRESETS = {
    "1": ("openai", "OpenAI (GPT / o-series)", "https://api.openai.com/v1/chat/completions", "openai", "gpt-4o-mini"),
    "2": ("openrouter", "OpenRouter (Any World Model)", "https://openrouter.ai/api/v1/chat/completions", "openai", "openai/gpt-4o-mini"),
    "3": ("gemini", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta", "gemini", "gemini-2.5-flash"),
    "4": ("anthropic", "Anthropic Claude", "https://api.anthropic.com/v1/messages", "anthropic", "claude-3-5-sonnet-latest"),
    "5": ("groq", "Groq (Llama / Mixtral)", "https://api.groq.com/openai/v1/chat/completions", "openai", "llama-3.3-70b-versatile"),
    "6": ("deepseek", "DeepSeek", "https://api.deepseek.com/v1/chat/completions", "openai", "deepseek-chat"),
    "7": ("mistral", "Mistral AI", "https://api.mistral.ai/v1/chat/completions", "openai", "mistral-large-latest"),
    "8": ("xai", "xAI Grok", "https://api.x.ai/v1/chat/completions", "openai", "grok-2-latest"),
    "9": ("ollama", "Ollama / Local Endpoint (No Key Required)", "http://127.0.0.1:11434/v1/chat/completions", "openai", "llama3.2"),
    "10": ("custom", "Custom OpenAI-Compatible API URL", "https://api.openai.com/v1/chat/completions", "openai", "gpt-4o-mini"),
}


def get_missing_tools():
    return [(cmd, pkg, desc) for cmd, pkg, desc in ESSENTIAL_TOOLS if not shutil.which(cmd)]


def all_tools_installed() -> bool:
    return len(get_missing_tools()) == 0


# ── [ 23 ] UNIVERSAL AI CHAT & CODE STUDIO (15 PROFILES + SCROLL + COPY) ────
def _ai_cfg_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".config", "easyli", "ai_config.json")


def _default_profile() -> dict:
    return {
        "name": "OpenAI Default",
        "provider": "openai",
        "format": "openai",
        "base_url": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
        "api_key": "",
    }


def _normalize_profile(raw: dict) -> dict:
    return {
        "name": (raw.get("name") or f"{raw.get('provider', 'openai')} ({raw.get('model', 'model')})").strip(),
        "provider": raw.get("provider", "openai"),
        "format": raw.get("format", "openai"),
        "base_url": raw.get("base_url", "https://api.openai.com/v1/chat/completions"),
        "model": raw.get("model", "gpt-4o-mini"),
        "api_key": raw.get("api_key", ""),
    }


def load_ai_store(cfg_path: str = None) -> dict:
    p = cfg_path or _ai_cfg_path()
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("profiles"), list):
                profiles = [_normalize_profile(x) for x in data["profiles"][:MAX_AI_PROFILES] if isinstance(x, dict)]
                if profiles:
                    idx = int(data.get("active_index", 0))
                    if not (0 <= idx < len(profiles)):
                        idx = 0
                    return {"active_index": idx, "profiles": profiles}
            elif isinstance(data, dict) and data.get("model"):
                # Auto-migrate legacy single-profile config cleanly
                return {"active_index": 0, "profiles": [_normalize_profile(data)]}
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return {"active_index": 0, "profiles": []}


def save_ai_store(store: dict, cfg_path: str = None):
    p = cfg_path or _ai_cfg_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    cleaned = {
        "active_index": max(0, int(store.get("active_index", 0))),
        "profiles": [_normalize_profile(x) for x in (store.get("profiles") or [])[:MAX_AI_PROFILES]],
    }
    if cleaned["profiles"] and cleaned["active_index"] >= len(cleaned["profiles"]):
        cleaned["active_index"] = len(cleaned["profiles"]) - 1
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        os.chmod(tmp, 0o600)
        json.dump(cleaned, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def upsert_ai_profile(store: dict, profile: dict, max_profiles: int = MAX_AI_PROFILES) -> tuple:
    """
    Save or update an AI profile inside store['profiles'] (capped at max_profiles = 15).
    Returns (updated_store, added_or_updated_ok, message).
    """
    profiles = list(store.get("profiles") or [])
    norm = _normalize_profile(profile)
    for i, existing in enumerate(profiles):
        if (
            existing.get("provider") == norm["provider"]
            and existing.get("model") == norm["model"]
            and existing.get("base_url") == norm["base_url"]
        ):
            profiles[i] = norm
            return {"active_index": i, "profiles": profiles}, True, f"Updated saved AI #{i + 1}: {norm['model']}"

    if len(profiles) >= max_profiles:
        return store, False, f"AI List limit reached ({max_profiles} max). Remove one first."

    profiles.append(norm)
    idx = len(profiles) - 1
    return {"active_index": idx, "profiles": profiles}, True, f"Added AI #{idx + 1}/{max_profiles}: {norm['model']}"


def delete_ai_profile(store: dict, index: int) -> dict:
    profiles = list(store.get("profiles") or [])
    if not (0 <= index < len(profiles)):
        return store
    profiles.pop(index)
    active = int(store.get("active_index", 0))
    if not profiles:
        active = 0
    elif active >= len(profiles):
        active = len(profiles) - 1
    return {"active_index": active, "profiles": profiles}


def move_ai_cursor(idx: int, delta: int, total: int) -> int:
    if total <= 0:
        return 0
    return (idx + delta) % total


def parse_ai_response_segments(text: str) -> list:
    """
    Split AI Markdown text into clean segments separating explanatory prose from fenced code blocks:
    Returns list of ('text', str) and ('code', {'lang': str, 'code': str}).
    """
    if not text:
        return []
    pattern = re.compile(r"```([^\n`]*)\r?\n([\s\S]*?)```", re.MULTILINE)
    segments = []
    pos = 0
    for m in pattern.finditer(text):
        before = text[pos:m.start()].strip()
        if before:
            segments.append(("text", before))
        lang = (m.group(1) or "").strip() or "code"
        code = m.group(2).rstrip("\r\n")
        segments.append(("code", {"lang": lang, "code": code}))
        pos = m.end()
    tail = text[pos:].strip()
    if tail:
        segments.append(("text", tail))
    if not segments and text.strip():
        segments.append(("text", text.strip()))
    return segments


def _mask_key(key: str) -> str:
    if not key or len(key) < 8:
        return "(not set)"
    return f"{key[:4]}...{key[-4:]}"


def infer_provider_from_model(model: str) -> tuple:
    """Infer sensible provider preset when user didn't pick one explicitly."""
    m = (model or "").strip().lower()
    if m.startswith("gemini"):
        return ("gemini", "gemini", "https://generativelanguage.googleapis.com/v1beta")
    if m.startswith("claude"):
        return ("anthropic", "anthropic", "https://api.anthropic.com/v1/messages")
    if m.startswith("deepseek"):
        return ("deepseek", "openai", "https://api.deepseek.com/v1/chat/completions")
    if m.startswith("grok"):
        return ("xai", "openai", "https://api.x.ai/v1/chat/completions")
    if m.startswith("mistral") or m.startswith("codestral"):
        return ("mistral", "openai", "https://api.mistral.ai/v1/chat/completions")
    if "/" in m:
        return ("openrouter", "openai", "https://openrouter.ai/api/v1/chat/completions")
    return ("openai", "openai", "https://api.openai.com/v1/chat/completions")


def build_ai_http_request(cfg: dict, history: list) -> tuple:
    """
    Build (url, headers_dict, payload_dict) for Gemini, Anthropic Claude,
    or universal OpenAI-compatible chat completions endpoints.
    """
    fmt = cfg.get("format", "openai")
    model = cfg.get("model", "gpt-4o-mini")
    api_key = cfg.get("api_key", "")
    base_url = (cfg.get("base_url") or "").rstrip("/")
    sys_msg = "You are a concise Linux, networking, and code assistant inside easyli. Wrap all code in triple backticks."

    if fmt == "gemini":
        root = base_url or "https://generativelanguage.googleapis.com/v1beta"
        url = f"{root}/models/{model}:generateContent"
        contents = [
            {
                "role": "model" if msg["role"] == "assistant" else "user",
                "parts": [{"text": msg["content"]}],
            }
            for msg in history
        ]
        headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
        payload = {"contents": contents, "systemInstruction": {"parts": [{"text": sys_msg}]}}
        return url, headers, payload

    if fmt == "anthropic":
        url = base_url or "https://api.anthropic.com/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": model,
            "max_tokens": 2048,
            "system": sys_msg,
            "messages": [{"role": m["role"], "content": m["content"]} for m in history],
        }
        return url, headers, payload

    url = base_url or "https://api.openai.com/v1/chat/completions"
    if url.endswith("/v1"):
        url = url + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": sys_msg}]
        + [{"role": m["role"], "content": m["content"]} for m in history],
    }
    return url, headers, payload


def extract_ai_reply(fmt: str, data: dict) -> str:
    if fmt == "gemini":
        return data["candidates"][0]["content"]["parts"][0]["text"]
    if fmt == "anthropic":
        blocks = data.get("content") or []
        return "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
    return data["choices"][0]["message"]["content"]


def _copy_to_clipboard(text: str) -> tuple:
    """Copy code block to clipboard via Wayland/X11 tools and OSC 52 terminal escape."""
    if not text:
        return False, "Nothing to copy."

    # Emit OSC 52 clipboard sequence when attached to TTY (works across modern terminals & SSH)
    osc_sent = False
    if sys.stdout.isatty():
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        sys.stdout.write(f"\033]52;c;{b64}\a")
        sys.stdout.flush()
        osc_sent = True

    for cmd in (
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--input"],
    ):
        if shutil.which(cmd[0]):
            try:
                proc = subprocess.run(cmd, input=text, text=True, capture_output=True, timeout=3)
                if proc.returncode == 0:
                    return True, f"Copied via {cmd[0]}"
            except Exception:
                pass

    if osc_sent:
        return True, "Sent to terminal clipboard (OSC 52)"
    return False, "Install xclip or wl-copy to enable system clipboard copying."


def _format_ai_response_lines(model: str, reply: str, code_blocks: list) -> list:
    """Render AI reply as clean lines with framed ASCII code boxes and separate prose."""
    w = min(max(term_width(), 64), 92)
    box_inner = w - 6
    lines = [f"  {GH_BLUE}{BLD}AI ({model}):{R}"]
    segments = parse_ai_response_segments(reply)

    for kind, val in segments:
        if kind == "text":
            for para in val.splitlines():
                if not para.strip():
                    lines.append("")
                else:
                    for wrapped in textwrap.wrap(para, width=max(40, w - 6)) or [para]:
                        lines.append(f"  {GH_TEXT}{wrapped}{R}")
            lines.append("")
        elif kind == "code":
            code_blocks.append(val["code"])
            code_idx = len(code_blocks)
            lang = val["lang"]
            hdr = f" Code #{code_idx} [{lang}]  (type: /copy {code_idx}) "
            dash_count = max(4, box_inner - len(hdr))
            lines.append(f"  {GH_BORDER}┌─{GH_GREEN}{BLD}{hdr}{GH_BORDER}{'─' * dash_count}┐{R}")
            for raw_line in (val["code"] or "").splitlines() or [""]:
                expanded = raw_line.replace("\t", "    ")
                # Split overly long code lines cleanly inside the box
                chunks = [expanded[i:i + box_inner - 2] for i in range(0, len(expanded), box_inner - 2)] or [""]
                for chunk in chunks:
                    pad = " " * max(0, (box_inner - 2) - len(chunk))
                    lines.append(f"  {GH_BORDER}│{R} {GH_TEXT}{chunk}{pad} {GH_BORDER}│{R}")
            lines.append(f"  {GH_BORDER}└{'─' * box_inner}┘{R}")
            lines.append("")
    return lines


def _scroll_chat_history(transcript_lines: list, model: str):
    """Interactive alt-screen chat history pager navigated cleanly via arrow keys / PgUp / PgDn."""
    if not transcript_lines:
        print(f"  {GH_GRAY}No messages in history yet.{R}")
        return

    rows = max(12, shutil.get_terminal_size((100, 28)).lines - 7)
    max_offset = max(0, len(transcript_lines) - rows)
    offset = max_offset

    while True:
        clr()
        print(f"  {GH_BLUE}{BLD}Chat History Viewer — {model}{R}  {GH_GRAY}(Line {offset + 1}-{min(len(transcript_lines), offset + rows)} / {len(transcript_lines)}){R}")
        hline("─", GH_BORDER)
        for line in transcript_lines[offset:offset + rows]:
            print(line)
        hline("─", GH_BORDER)
        print(f"  {GH_GRAY}[↑/↓] Scroll   [PgUp/PgDn] Page   [Home/End] Jump   [q / Esc / Enter] Return to Chat{R}")

        nav = read_nav_key()
        if nav == "EXIT":
            raise ExitRequested()
        if nav in ("BACK", "ENTER"):
            return
        if nav == "UP":
            offset = max(0, offset - 1)
        elif nav == "DOWN":
            offset = min(max_offset, offset + 1)
        elif nav == "PGUP":
            offset = max(0, offset - rows)
        elif nav == "PGDN":
            offset = min(max_offset, offset + rows)
        elif nav == "HOME":
            offset = 0
        elif nav == "END":
            offset = max_offset


def _select_ai_from_list(store: dict, snap: dict, mode: str):
    """
    AI List: Navigate saved AIs (up to 15) purely using Up/Down arrow keys and press Enter to select & chat.
    Returns ('chat', selected_index) or ('back', None).
    """
    profiles = store.get("profiles") or []
    if not profiles:
        print(f"\n  {GH_AMBER}! AI List is empty. Save up to {MAX_AI_PROFILES} AI profiles via option [2].{R}")
        pause()
        return "back", None

    cursor = int(store.get("active_index", 0))
    if not (0 <= cursor < len(profiles)):
        cursor = 0

    while True:
        clr()
        print_banner()
        print_hud(snap, mode)
        print(f"  {GH_TEXT}{BLD}[ AI List ]  Saved Models ({len(profiles)}/{MAX_AI_PROFILES}){R}")
        print(f"  {GH_GRAY}Use ↑ / ↓ Arrow Keys to move, Enter to start chat, Esc / q / 0 to Back{R}")
        hline("─", GH_BORDER)
        print()

        for i, p in enumerate(profiles):
            is_cur = i == cursor
            pointer = f"{GH_GREEN}{BLD}▶{R}" if is_cur else " "
            num_lbl = f"[{i + 1:>2}]"
            row_col = f"{GH_GREEN}{BLD}" if is_cur else GH_TEXT
            active_tag = f" {GH_BLUE}(active){R}" if i == store.get("active_index") else ""
            print(
                f"  {pointer} {GH_BLUE}{num_lbl}{R} {row_col}{p['model']:<28}{R} "
                f"{GH_GRAY}{p['provider']:<12} key={_mask_key(p.get('api_key', ''))}{R}{active_tag}"
            )

        print()
        hline("─", GH_BORDER)
        nav = read_nav_key()
        if nav == "EXIT":
            raise ExitRequested()
        if nav == "BACK":
            return "back", None
        if nav == "UP":
            cursor = move_ai_cursor(cursor, -1, len(profiles))
        elif nav == "DOWN":
            cursor = move_ai_cursor(cursor, 1, len(profiles))
        elif nav == "HOME":
            cursor = 0
        elif nav == "END":
            cursor = len(profiles) - 1
        elif nav == "ENTER":
            return "chat", cursor


def menu_ai_studio(mode: str):
    store = load_ai_store()
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 23 ]  Universal AI Chat & Code Studio", snap, mode)
        profiles = store.get("profiles") or []
        active_cfg = profiles[store["active_index"]] if profiles else _default_profile()

        print(f"  {GH_GRAY}Saved AIs :{R} {GH_TEXT}{len(profiles)}/{MAX_AI_PROFILES}{R}")
        print(f"  {GH_GRAY}Active AI :{R} {GH_TEXT}{active_cfg.get('provider')} · {active_cfg.get('model')}{R}")
        print(f"  {GH_GRAY}API Key   :{R} {GH_TEXT}{_mask_key(active_cfg.get('api_key', ''))}{R}  {GH_GRAY}(stored locally 0600){R}\n")

        print(f"  {GH_GREEN}[ 1 ]{R}  AI List {GH_GRAY}(Arrow keys ↑/↓ + Enter to pick & chat from {len(profiles)} saved){R}")
        print(f"  {GH_BLUE}[ 2 ]{R}  Add / Configure AI Model & API Key (up to {MAX_AI_PROFILES})")
        print(f"  {GH_BLUE}[ 3 ]{R}  Remove Saved AI Profile")
        print(f"  {GH_BLUE}[ 4 ]{R}  Start Interactive Chat with Active AI")
        print(f"  {GH_GRAY}[ 0 ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Choose option", "1-4 / 0")
        if ch in ("0", "00"):
            return

        elif ch == "1":
            action, sel_idx = _select_ai_from_list(store, snap, mode)
            if action == "chat" and sel_idx is not None:
                store["active_index"] = sel_idx
                save_ai_store(store)
                chosen = store["profiles"][sel_idx]
                if not chosen.get("api_key") and chosen.get("provider") not in ("ollama", "custom"):
                    print(f"\n  {GH_AMBER}! Selected AI has no API key set. Configure it in option [2].{R}")
                    pause()
                else:
                    _ai_chat_loop(chosen)

        elif ch == "2":
            print(f"\n  {GH_BLUE}{BLD}Select AI Provider ({len(profiles)}/{MAX_AI_PROFILES} slots used){R}")
            for k, (_pid, label, _url, _fmt, _def_m) in PROVIDER_PRESETS.items():
                print(f"  {GH_BLUE}[ {k:>2} ]{R}  {GH_TEXT}{label}{R}")
            print(f"  {GH_GRAY}[  0 ]{R}  Cancel\n")
            p_choice = get_input("Provider number (or Enter to auto-detect from model)", "1-10 / 0")
            if p_choice in ("0", "00"):
                continue

            if p_choice in PROVIDER_PRESETS:
                pid, _label, default_url, fmt, default_model = PROVIDER_PRESETS[p_choice]
                base_url = default_url
                if pid in ("ollama", "custom"):
                    base_url = get_input("API Endpoint URL", default_url) or default_url
                model = get_input("Enter AI model name", default_model) or default_model
            else:
                model = get_input("Enter AI model name", active_cfg.get("model", "gpt-4o-mini")) or active_cfg.get("model", "gpt-4o-mini")
                pid, fmt, base_url = infer_provider_from_model(model)

            label_name = get_input("Display label for AI List", f"{pid} · {model}") or f"{pid} · {model}"
            key_prompt = (
                "API Key (Enter to skip if local / Ollama)"
                if pid in ("ollama", "custom")
                else "API Key"
            )
            key = get_secret(key_prompt)
            new_prof = {
                "name": label_name.strip(),
                "provider": pid,
                "format": fmt,
                "base_url": base_url.strip(),
                "model": model.strip(),
                "api_key": key.strip(),
            }
            store, ok, msg = upsert_ai_profile(store, new_prof, MAX_AI_PROFILES)
            if ok:
                save_ai_store(store)
                print(f"  {GH_GREEN}✔ {msg}{R}")
            else:
                print(f"  {GH_RED}✘ {msg}{R}")
            pause()

        elif ch == "3":
            if not profiles:
                print(f"  {GH_GRAY}No saved AI profiles to remove.{R}")
                pause()
                continue
            print()
            for i, p in enumerate(profiles, start=1):
                print(f"  {GH_BLUE}[ {i:>2} ]{R} {p['model']} ({p['provider']})")
            rm_raw = get_input("Number to remove (0 to cancel)", "1 / 0")
            if rm_raw.isdigit() and 1 <= int(rm_raw) <= len(profiles):
                store = delete_ai_profile(store, int(rm_raw) - 1)
                save_ai_store(store)
                print(f"  {GH_GREEN}✔ AI profile removed.{R}")
                pause()

        elif ch == "4":
            if not profiles:
                print(f"  {GH_AMBER}! Add an AI model first in option [2].{R}")
                pause()
                continue
            if not active_cfg.get("api_key") and active_cfg.get("provider") not in ("ollama", "custom"):
                print(f"  {GH_AMBER}! Configure an API key in option [2] (or switch to Ollama for local AI).{R}")
                pause()
                continue
            _ai_chat_loop(active_cfg)


def _ai_chat_loop(cfg: dict):
    model = cfg["model"]
    fmt = cfg.get("format", "openai")
    history = []
    code_blocks = []
    transcript_lines = []
    scroll_state = {"offset": 0, "follow": True}

    def _render_chat_screen(buf_text: str = "", action=None):
        term_rows = max(16, shutil.get_terminal_size((100, 28)).lines)
        view_rows = max(6, term_rows - 6)
        total = len(transcript_lines)
        max_off = max(0, total - view_rows)

        if action is None:
            if scroll_state["follow"]:
                scroll_state["offset"] = max_off
            else:
                scroll_state["offset"] = min(scroll_state["offset"], max_off)
        elif action == "UP":
            scroll_state["follow"] = False
            scroll_state["offset"] = max(0, scroll_state["offset"] - 2)
        elif action == "DOWN":
            scroll_state["offset"] = min(max_off, scroll_state["offset"] + 2)
            scroll_state["follow"] = scroll_state["offset"] >= max_off
        elif action == "PGUP":
            scroll_state["follow"] = False
            scroll_state["offset"] = max(0, scroll_state["offset"] - view_rows)
        elif action == "PGDN":
            scroll_state["offset"] = min(max_off, scroll_state["offset"] + view_rows)
            scroll_state["follow"] = scroll_state["offset"] >= max_off
        elif action == "HOME":
            scroll_state["follow"] = False
            scroll_state["offset"] = 0
        elif action == "END":
            scroll_state["follow"] = True
            scroll_state["offset"] = max_off

        off = min(max(0, scroll_state["offset"]), max_off)
        win = transcript_lines[off:off + view_rows]
        pad_lines = max(0, view_rows - len(win))
        start_num = off + 1 if total else 0
        end_num = min(total, off + view_rows)

        out = [
            "\033[2J\033[H",
            f"  {GH_GREEN}{BLD}AI Chat — {model}{R} {GH_GRAY}({cfg.get('provider', 'openai')})   "
            f"Lines {start_num}-{end_num}/{total}{R}\r\n",
            f"{GH_BORDER}{'─' * min(term_width(), 96)}{R}\r\n",
        ]
        if not win:
            out.append(f"  {GH_GRAY}Ask a Linux, networking, or coding question below.{R}\r\n")
            pad_lines = max(0, pad_lines - 1)
        else:
            for ln in win:
                out.append(f"{ln}{R}\r\n")
        for _ in range(pad_lines):
            out.append("\r\n")
        out.append(f"{GH_BORDER}{'─' * min(term_width(), 96)}{R}\r\n")
        if action == "CTRL_C":
            out.append(f"  {GH_AMBER}! Ctrl+C disabled. Press Ctrl+E or /back to leave chat.{R}\r\n")
        else:
            out.append(
                f"  {GH_GRAY}[↑/↓ or Mouse Wheel] Scroll · /copy [n] · /clear · /back · Ctrl+E Exit{R}\r\n"
            )
        out.append(f"  {GH_BLUE}{BLD}›{R} {GH_TEXT}You:{R} {buf_text}")
        with _TERM_WRITE_LOCK:
            sys.stdout.write("".join(out))
            sys.stdout.flush()

    while True:
        prompt = read_chat_prompt(_render_chat_screen)
        if not prompt:
            continue
        low = prompt.strip().lower()
        if low in ("/back", "exit", "back", "0"):
            return
        if low in ("/history", "/h", "/scroll"):
            _scroll_chat_history(transcript_lines, model)
            continue
        if low == "/clear":
            history.clear()
            code_blocks.clear()
            transcript_lines.clear()
            scroll_state["offset"] = 0
            scroll_state["follow"] = True
            continue
        if low.startswith("/copy"):
            parts = low.split()
            if not code_blocks:
                transcript_lines.append(f"  {GH_AMBER}! No code blocks received yet in this chat.{R}")
                transcript_lines.append("")
                scroll_state["follow"] = True
                continue
            idx = len(code_blocks)
            if len(parts) > 1 and parts[1].isdigit():
                req_idx = int(parts[1])
                if 1 <= req_idx <= len(code_blocks):
                    idx = req_idx
                else:
                    transcript_lines.append(f"  {GH_AMBER}! Code block #{req_idx} not found (1..{len(code_blocks)}).{R}")
                    transcript_lines.append("")
                    scroll_state["follow"] = True
                    continue
            ok, msg = _copy_to_clipboard(code_blocks[idx - 1])
            transcript_lines.append(
                f"  {GH_GREEN}✔ Code #{idx}: {msg}{R}" if ok else f"  {GH_AMBER}! {msg}{R}"
            )
            transcript_lines.append("")
            scroll_state["follow"] = True
            continue

        transcript_lines.append(f"  {GH_GREEN}{BLD}You:{R} {GH_TEXT}{prompt}{R}")
        transcript_lines.append("")
        scroll_state["follow"] = True
        _render_chat_screen("")
        sys.stdout.write("\r\n")
        sys.stdout.flush()

        history.append({"role": "user", "content": prompt})
        url, headers, body_obj = build_ai_http_request(cfg, history)
        headers["User-Agent"] = "easyli-ai/26.1.1"
        req = urllib.request.Request(
            url,
            data=json.dumps(body_obj).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        try:
            with TypingIndicator("Thinking....", max_dots=4):
                with urllib.request.urlopen(req, timeout=45) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    reply = extract_ai_reply(fmt, data)
            history.append({"role": "assistant", "content": reply})
            rendered = _format_ai_response_lines(model, reply, code_blocks)
            transcript_lines.extend(rendered)
            scroll_state["follow"] = True
        except urllib.error.HTTPError as err:
            err_body = ""
            try:
                err_body = err.read(240).decode("utf-8", errors="ignore")
            except Exception:
                pass
            history.pop()
            transcript_lines.append(
                f"  {GH_RED}✘ API error HTTP {err.code} — verify provider URL, model name, and key. {err_body[:120]}{R}"
            )
            transcript_lines.append("")
        except Exception as exc:
            history.pop()
            transcript_lines.append(f"  {GH_RED}✘ Request failed: {exc}{R}")
            transcript_lines.append("")


# ── [ 25 ] LIVE NON-BLOCKING ESSENTIAL TOOLS INSTALLER (ROOT ONLY) ──────────
def _render_install_box(pkg: str, pct: int, speed: str, dl_str: str, eta: str, logs: list):
    bar_w = 26
    filled = int((max(0, min(100, pct)) / 100.0) * bar_w)
    bar = f"{GH_GREEN}{'█' * filled}{GH_BORDER}{'░' * (bar_w - filled)}{R}"
    sys.stdout.write("\033[7A")
    sys.stdout.write(f"\r\033[K  {GH_TEXT}{BLD}{pkg:<16}{R} [{bar}] {pct:>3}%  {speed:<10} {dl_str:<14} ETA {eta}\n")
    sys.stdout.write(f"\r\033[K  {GH_BORDER}┌─ Package Log {'─' * 56}┐{R}\n")
    padded = (logs[-4:] + [""] * 4)[:4]
    for row in padded:
        sys.stdout.write(f"\r\033[K  {GH_BORDER}│{R} {GH_GRAY}{row:<68}{R} {GH_BORDER}│{R}\n")
    sys.stdout.write(f"\r\033[K  {GH_BORDER}└{'─' * 70}┘{R}\n")
    sys.stdout.flush()


def _stream_apt_process(cmd: list, label: str, base_pct: int, max_pct: int, env: dict, initial_msg: str) -> bool:
    """Run an APT command with non-blocking select I/O and live heartbeat redraws."""
    logs = [initial_msg]
    print("\n" * 6)
    _render_install_box(label, base_pct, "starting", f"{base_pct}%", "--s", logs)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        bufsize=0,
    )
    fd = proc.stdout.fileno()
    buf = b""
    last_pct = base_pct
    start_t = time.monotonic()
    spinners = ("|", "/", "-", "\\")
    tick = 0

    while True:
        rlist, _, _ = select.select([fd], [], [], 0.25)
        if rlist:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line:
                    continue
                if line.startswith("pmstatus:"):
                    parts = line.split(":")
                    if len(parts) >= 4:
                        try:
                            last_pct = max(last_pct, min(max_pct, int(float(parts[2]))))
                        except ValueError:
                            pass
                        msg = parts[3].strip()[:66]
                        if msg and (not logs or logs[-1] != msg):
                            logs.append(msg)
                elif any(k in line for k in ("Hit:", "Get:", "Fetched", "Reading", "Unpacking", "Setting up", "Preparing", "E:", "Unable")):
                    logs.append(line[:66])
        else:
            tick += 1
            if proc.poll() is not None:
                break
            if tick % 4 == 0 and last_pct < max_pct - 2:
                last_pct += 1

        elapsed = max(time.monotonic() - start_t, 0.5)
        eta = f"{max(0, int((100 - max(last_pct, 1)) * elapsed / max(last_pct, 1)))}s"
        spin = spinners[tick % len(spinners)]
        _render_install_box(label, last_pct, f"APT [{spin}]", f"{last_pct}%", eta, logs)

    rc = proc.wait()
    if rc == 0:
        logs.append(f"Completed '{label}'.")
        _render_install_box(label, 100 if max_pct >= 99 else max_pct, "done", "100%", "0s", logs)
    else:
        logs.append(f"APT exited with code {rc} on '{label}'.")
        _render_install_box(label, last_pct, "error", "failed", "--", logs)
    return rc == 0


def menu_install_tools(mode: str):
    if mode != "ROOT":
        return
    while True:
        snap = collect_hud_snapshot()
        draw_screen("[ 25 ]  Install Essential Tools", snap, mode)
        missing = get_missing_tools()
        if not missing:
            print(f"  {GH_GREEN}✔ All essential tools are now installed. Option [25] will auto-hide from the menu.{R}")
            pause()
            return

        for idx, (cmd, pkg, desc) in enumerate(ESSENTIAL_TOOLS, start=1):
            installed = shutil.which(cmd) is not None
            badge = f"{GH_GREEN}INSTALLED{R}" if installed else f"{GH_AMBER}MISSING  {R}"
            print(f"  {GH_BLUE}[ {idx:>2} ]{R}  {pkg:<16} {badge}  {GH_GRAY}{desc}{R}")

        print(f"\n  {GH_GREEN}[ A  ]{R}  Install ALL missing tools ({len(missing)} remaining)")
        print(f"  {GH_GRAY}[ 0  ]{R}  Back\n")
        hline("─", GH_BORDER)
        ch = get_input("Select number(s) e.g. 1,3 or A", "A / 1,2 / 0").upper()
        if ch in ("0", "00") or not ch:
            return

        targets = []
        if ch == "A":
            targets = [pkg for _, pkg, _ in missing]
        else:
            for tok in ch.split(","):
                tok = tok.strip()
                if tok.isdigit():
                    i = int(tok) - 1
                    if 0 <= i < len(ESSENTIAL_TOOLS):
                        targets.append(ESSENTIAL_TOOLS[i][1])

        if not targets:
            continue

        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        env["APT_LISTCHANGES_FRONTEND"] = "none"

        apt_targets = [pkg for pkg in targets if pkg != "terminaltexteffects"]
        has_tte = "terminaltexteffects" in targets

        if apt_targets:
            print()
            upd_ok = _stream_apt_process(
                ["apt-get", "update"],
                "apt-index",
                2,
                18,
                env,
                "Refreshing Kali / Debian APT repository metadata...",
            )
            if not upd_ok:
                print(f"  {GH_AMBER}! apt-get update reported a warning (continuing package install check)...{R}")

            for idx_p, pkg in enumerate(apt_targets, start=1):
                print()
                _stream_apt_process(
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
                        pkg,
                    ],
                    f"{pkg} ({idx_p}/{len(apt_targets)})",
                    5,
                    99,
                    env,
                    f"Resolving & downloading '{pkg}' via APT...",
                )
                time.sleep(0.2)

        if has_tte:
            print()
            apt_tte_avail = subprocess.run(
                ["apt-cache", "show", "python3-terminaltexteffects"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode == 0
            if apt_tte_avail:
                _stream_apt_process(
                    ["apt-get", "install", "-y", "-o", "APT::Status-Fd=1", "python3-terminaltexteffects"],
                    "terminaltexteffects",
                    10,
                    99,
                    env,
                    "Installing python3-terminaltexteffects via APT...",
                )
            elif shutil.which("pipx"):
                _stream_apt_process(
                    ["pipx", "install", "terminaltexteffects"],
                    "terminaltexteffects",
                    15,
                    99,
                    env,
                    "Installing terminaltexteffects via pipx...",
                )
            else:
                _stream_apt_process(
                    [sys.executable, "-m", "pip", "install", "--break-system-packages", "terminaltexteffects"],
                    "terminaltexteffects",
                    15,
                    99,
                    env,
                    "Installing terminaltexteffects via pip...",
                )

        invalidate_hud_cache()
        pause()
