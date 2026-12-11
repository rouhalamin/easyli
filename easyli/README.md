# easyli (v26.1.1)

**Modular Open-Source Linux & Kali Linux Terminal Toolkit**
Created by **Rohulamin Erfani** · Started in **2024** · Licensed under **GNU GPLv3**

- **Official Website:** https://easyli.netlify.app/
- **GitHub Profile:** https://github.com/rouhalamin
- **Repository:** https://github.com/rouhalamin/easyli
- **LinkedIn:** https://www.linkedin.com/in/rouhalamin/
- **Telegram Support Bot:** https://t.me/EasyLi_Support_bot (`@EasyLi_Support_bot`)
- **Telegram Channel:** https://t.me/easyli_linux (`t.me/easyli_linux`)

---

## Overview

`easyli` makes Linux networking, diagnostics, SSH hosting, backups, security hardening, and AI-assisted terminal workflows approachable for beginners while remaining fast and dependable for experienced administrators.

### Multi-Language Architecture

| Layer | Language | Responsibilities |
| :--- | :--- | :--- |
| **Core Security & Backup Engine** | **Rust** (`rust/src/main.rs`) | Tool lock credentials (Argon2id + zero hardcoded secrets), full system backup excluding virtual filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/mnt`, `/media`), hybrid post-quantum encryption (ML-KEM-1024 + AES-256-GCM / ChaCha20-Poly1305), GRUB PBKDF2 hash generation |
| **Fast Networking & Updater** | **Go** (`go/main.go`) | Concurrent host discovery, bounded `0-65535` TCP port scanner with MAC/hostname/OS profile, multi-stream speed test, lightweight GitHub Releases checker (5s timeout + 1 retry) & atomic self-updater |
| **Low-Level System Probe** | **x86_64 Assembly** (`asm/sysprobe.s`) | Direct Linux syscalls (`uname`, `sysinfo`, `clock_gettime`, `cpuid`) for near-zero-overhead hardware/memory inspection with safe Python fallback |
| **Interactive Terminal UI & AI Studio** | **Python 3** (`python/easyli.py`) | Alternate-screen GitHub-Dark ASCII UI, UAC privilege prompt (`ROOT` / `USER`), `Ctrl+C` blocked (`Ctrl+E` or `00` exit), non-blocking APT tool installer, interactive Telnet client, Universal AI Chat & Code Studio (OpenAI, Claude, Gemini, Groq, DeepSeek, Ollama), and Kali desktop `.desktop` launcher |

---

## Build & System-Wide Installation

Clone the repository, compile all native modules locally, and install `easyli` into `/usr/local/bin` so it can be launched from anywhere:

```bash
git clone https://github.com/rouhalamin/easyli.git
cd easyli
make build
sudo make install
```

Or run the one-step installer:

```bash
chmod +x install.sh
sudo ./install.sh
```

After installation, run from any directory:

```bash
easyli
```

---

## Checksum & Release Policy

- `easyli` does **not** perform any in-app checksum gate or require paid digital signatures.
- SHA-256 checksums for compiled binaries and source tarballs are published on the companion website (`https://easyli.netlify.app/`) so users may verify downloads externally using `sha256sum -c` if desired.
- Strictly copyleft under **GNU GPLv3**: any modified or derivative redistribution must retain the GPLv3 license and keep full source code open.

---

## Companion Website Integration Notes

The companion website (`https://easyli.netlify.app/`) is designed with two primary user actions:

1. **Direct GitHub Releases Download:** Points directly to `https://github.com/rouhalamin/easyli/releases` for downloading compiled packages/binaries.
2. **One-Click Clone Command:** Copies `git clone https://github.com/rouhalamin/easyli.git` directly to the user's clipboard.
