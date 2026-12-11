<p align="center">
  <img src="./assets/banner.svg" alt="easyli — Modular Linux &amp; Kali Linux Terminal Toolkit" width="100%" />
</p>

<h1 align="center">easyli</h1>

<p align="center">
  <strong>Modular Open-Source Linux &amp; Kali Linux Terminal Toolkit</strong><br/>
  Built for beginners who want clarity and safety — engineered for administrators who demand speed, native performance, and post-quantum security.
</p>

<p align="center">
  <a href="https://github.com/rouhalamin/easyli/releases/latest">
    <img src="https://img.shields.io/badge/Version-v26.1.1-3FB950?style=for-the-badge&logo=github&logoColor=white" alt="Version v26.1.1" />
  </a>
  <img src="https://img.shields.io/badge/Since-2024-58A6FF?style=for-the-badge" alt="Since 2024" />
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/License-GNU%20GPLv3-D29922?style=for-the-badge&logo=gnu&logoColor=white" alt="GNU GPLv3" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Kali%20%7C%20Debian%20%7C%20Ubuntu-557C94?style=for-the-badge&logo=kalilinux&logoColor=white" alt="Platform Linux and Kali Linux" />
  <a href="https://t.me/EasyLi_Support_bot">
    <img src="https://img.shields.io/badge/Telegram-Support%20Bot-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram Support Bot" />
  </a>
</p>

<p align="center">
  <a href="https://easyli.netlify.app/"><strong>Official Website</strong></a> ·
  <a href="https://github.com/rouhalamin/easyli/releases/latest"><strong>Latest Release</strong></a> ·
  <a href="https://t.me/EasyLi_Support_bot"><strong>Support Bot (@EasyLi_Support_bot)</strong></a> ·
  <a href="https://t.me/easyli_linux"><strong>Telegram Channel</strong></a> ·
  <a href="https://www.linkedin.com/in/rouhalamin/"><strong>LinkedIn</strong></a>
</p>

---

## Table of Contents

- [Overview & Philosophy](#-overview--philosophy)
- [Multi-Language Architecture](#-multi-language-architecture)
- [Complete Feature & Module Matrix](#-complete-feature--module-matrix)
- [Installation](#-installation)
- [Auto-Updater & Release Verification](#-auto-updater--release-verification)
- [Project Structure & AI Context](#-project-structure--ai-context)
- [Support Development (Donate)](#-support-development-donate)
- [Community & Official Links](#-community--official-links)
- [License & Copyright](#-license--copyright)

---

## Overview & Philosophy

**easyli** (started in **2024** by **Rohulamin Erfani**) unifies Linux networking, system hardening, post-quantum encrypted backups, live hardware/traffic diagnostics, and an integrated multi-provider AI terminal studio behind a crisp, GitHub-Dark ASCII terminal interface.

### Why Engineers & Beginners Choose `easyli`

- **True Polyglot Native Speed:** Delegates cryptography to **Rust**, concurrent network scanning and updates to **Go**, low-level kernel probes to **x86_64 Assembly**, and orchestration/UX to **Python 3** — with seamless Python fallbacks on non-x86_64 architectures.
- **Privilege-Aware (`ROOT` / `USER` UAC Flow):** When launched as a standard user, `easyli` offers an OS-verified `sudo` elevation prompt via an ephemeral `0700` `SUDO_ASKPASS` helper (respecting Kali `tty_tickets`) or continues safely in read-only/diagnostic `USER` mode.
- **Beginner-Safe Guardrails:** Explicit `Y/N` confirmations before destructive actions, automatic file backups before hostname/SSH/GRUB edits, SSH anti-lockout firewall guards, and `Ctrl+C` menu protection (`00` or `Ctrl+E` exits cleanly without losing terminal state).
- **Dynamic Startup Visuals:** Supports 37 animated ASCII banner effects via `terminaltexteffects` (`tte`) including `beams`, `matrix`, `decrypt`, `slide`, and `fireworks`, paired with a zero-dependency built-in fallback animator.
- **Zero Hardcoded Secrets & Zero In-App Checksum Gates:** Authentication relies strictly on OS `sudo` and salted Argon2id user hashes; external SHA-256 verification stays transparent on GitHub Releases and the official website.

---

## Multi-Language Architecture

```text
+-------------------------------------------------------------------------+
|                    easyli (/usr/local/bin/easyli)                       |
|            Python 3 Terminal Orchestrator & AI Studio (TUI)             |
|   GitHub-Dark Alternate-Screen UI · Raw PTY/Mouse Wheel · 25+ Modules   |
+--------+-------------------------+--------------------------+-----------+
         |                         |                          |
         v                         v                          v
+------------------+     +-------------------+     +----------------------+
|    easyli-core   |     |    easyli-net     |     |   easyli-sysprobe    |
|    (Rust 2021)   |     |     (Go 1.22)     |     | (x86_64 GAS Assembly)|
+------------------+     +-------------------+     +----------------------+
| - Argon2id Lock  |     | - Concurrent Scan |     | - Direct Syscalls:   |
| - ML-KEM-1024 +  |     |   (0-65535 TCP)   |     |   sysinfo (#99)      |
|   AES-256-GCM /  |     | - OS & Banner     |     |   uname (#63)        |
|   ChaCha20-Poly  |     |   Fingerprinting  |     |   clock_gettime(#228)|
| - Full System    |     | - GitHub Releases |     | - Near-Zero Overhead |
|   PQC Backups    |     |   Check (5s+retry)|     |   Hardware & RAM JSON|
| - GRUB2 PBKDF2   |     | - Atomic Updater  |     |   (w/ /proc Fallback)|
+------------------+     +-------------------+     +----------------------+
```

| Layer | Language | Binary / Entry | Core Responsibilities |
| :--- | :--- | :--- | :--- |
| **Security & PQC Backup Engine** | **Rust** (2021) | `easyli-core` (`rust/src/main.rs`) | Salted **Argon2id** tool lock credentials (`0600` atomic JSON), **GRUB2 PBKDF2-HMAC-SHA512** password hashing, and hybrid **Post-Quantum** full-system backups (`ML-KEM-1024` via `pqcrypto-kyber` + `AES-256-GCM` / `ChaCha20-Poly1305`, excluding virtual filesystems `/proc`, `/sys`, `/dev`, `/run`, `/mnt`, `/media`). |
| **Concurrent Networking & Updater** | **Go** (1.22) | `easyli-net` (`go/main.go`) | High-concurrency bounded TCP scanner (`0–65535` ports) with banner grabbing & OS fingerprinting, lightweight GitHub Releases version check (`check-update`, 5s timeout + 1 retry), and allowlisted HTTPS `atomic-install`. |
| **Low-Level Kernel Telemetry Probe** | **x86_64 Assembly** | `easyli-sysprobe` (`asm/sysprobe.s`) | Direct Linux syscalls emitting instant hardware, uptime, and RAM metrics in JSON with zero runtime allocation; safely bypassed in favor of `/proc` readers on ARM64/non-x86_64 hosts. |
| **Terminal UI & AI Studio** | **Python 3** | `python/easyli.py` | Alternate-screen (`\033[?1049h`) GitHub-Dark ASCII UI, raw unbuffered PTY arrow-key + SGR mouse-wheel input engine, live traffic charts, APT non-blocking installer, and Universal AI Chat & Code Studio. |

---

## Complete Feature & Module Matrix

### Networking & Diagnostics

| Code | Module | Capabilities | Privilege |
| :---: | :--- | :--- | :---: |
| **`01`** | **IP Configuration** | Set static IPv4, prefix/netmask, gateway & DNS, switch to DHCP, or inspect active routes | `ROOT` *(Read-Only in `USER`)* |
| **`02`** | **MAC Spoofer** | Generate random locally-administered MAC, set custom MAC, or restore factory hardware MAC | `ROOT` |
| **`03`** | **Hostname Changer** | Safely update hostname across `hostnamectl`, `/etc/hostname`, and `/etc/hosts` with automatic backup | `ROOT` |
| **`04`** | **Smart Ping** | Customizable packet count, color-coded RTT latency, jitter & packet loss breakdown | `USER` / `ROOT` |
| **`05`** | **Network Host Scanner** | Subnet host discovery via ARP (`ROOT`), `nmap`, or bounded concurrent ICMP sweep | `USER` / `ROOT` |
| **`06`** | **Virtual Server (SSH)** | Create/remove SSH users, start/stop `sshd`, update port cleanly across `sshd_config`, drop-ins & `systemd` `ssh.socket`, and view SSHFS mount commands | `ROOT` |
| **`07`** | **Network Services** | Restart NetworkManager / systemd-resolved, flush DNS cache, renew DHCP lease, toggle interface link | `ROOT` |
| **`08`** | **DNS Toolkit** | Query `A`, `AAAA`, `MX`, `NS`, `TXT` records, reverse DNS PTR lookups, and delegation tracing | `USER` / `ROOT` |
| **`09`** | **Port Scanner** | Bounded Go TCP scanner (`0–65535` all-ports or custom ranges) with MAC, hostname & OS detection | `USER` / `ROOT` |
| **`10`** | **Traffic Graph (Live)** | Flicker-free in-place terminal RX/TX bar chart and sparkline history using true elapsed delta time | `USER` / `ROOT` |
| **`11`** | **Bandwidth Monitor** | Live tabular RX/TX throughput and cumulative interface transfer counters | `USER` / `ROOT` |
| **`19`** | **Internet Speed Test** | Measure TCP latency, multi-stream download speed, and upload throughput | `USER` / `ROOT` |
| **`22`** | **Extra Protocols (T/F/H)** | HTTP response header inspector, FTP banner checker, and interactive raw Telnet client | `USER` / `ROOT` |

### System Administration, Security & Hardening

| Code | Module | Capabilities | Privilege |
| :---: | :--- | :--- | :---: |
| **`12`** | **System Information** | Unified snapshot of distro, kernel, CPU, memory, disk partitions, and active NICs | `USER` / `ROOT` |
| **`13`** | **System Update & Upgrade** | Guided Debian/Kali package index refresh and non-destructive upgrade workflow | `ROOT` |
| **`14`** | **Power & Reboot Control** | Explicitly confirmed system reboot or shutdown guard | `ROOT` |
| **`15`** | **User & Password Mgr** | Create, delete, list Linux accounts and update system passwords safely | `ROOT` |
| **`16`** | **GRUB Security Config** | Lock GRUB bootloader edits with superuser & PBKDF2-SHA512 hash policy + config backup | `ROOT` |
| **`17`** | **Deep Memory Inspector** | Detailed RAM, swap, buffers, page cache & low-level `easyli-sysprobe` kernel telemetry | `USER` / `ROOT` |
| **`18`** | **Disk Speed Benchmark** | Sequential read/write throughput test with automatic temporary test file cleanup | `ROOT` |
| **`20`** | **Tool Lock & Credentials** | Lock tool startup behind salted Rust **Argon2id** credentials (`0600` atomic store) | `ROOT` |
| **`21`** | **Full System Backup (PQC)** | Hybrid **ML-KEM-1024 + AES-256-GCM** encrypted full-system `.easyliq` archive excluding virtual filesystems | `ROOT` |
| **`24`** | **Easyli Firewall** | Stateful traffic firewall (`allow`/`block` ports & IPs, SSH anti-lockout shield, incoming policy toggle) | `ROOT` |
| **`25`** | **Install Essential Tools** | Live non-blocking APT progress installer for missing CLI tools (`tte`, `nftables`, `nmap`, `curl`, etc.); auto-hides once complete | `ROOT` |

### AI Studio, Updates & Reference

| Code | Module | Highlights |
| :---: | :--- | :--- |
| **`23`** | **AI Chat & Code Studio** | Store up to **15 simultaneous AI profiles** (OpenAI, Anthropic Claude, Google Gemini, Groq, DeepSeek, Ollama). Navigate **AI List** with `↑`/`↓` or `W`/`S`, scroll long responses & code blocks seamlessly via **arrow keys, `PgUp`/`PgDn`, or mouse wheel**, switch models inline (`/model`), view history (`/history`), and export code blocks cleanly with `/copy`. |
| **`98`** | **Update Tool** | Dynamically appears when a newer GitHub Release (`vX.Y.Z`) is detected — displays changelog notes and performs an atomic upgrade of `/usr/local/lib/easyli` and `/usr/local/bin/easyli`. |
| **`??`** | **Help & Manual** | Complete in-app feature reference, author metadata, and support channels. |
| **`00`** | **Exit** | Cleanly exits and restores terminal screen state (also triggered via `Ctrl+E`; `Ctrl+C` is safely guarded). |

---

## Installation

### Prerequisites

Install core build tools on Kali Linux, Debian, or Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y git make build-essential binutils python3 golang cargo rustc
```

> **Note:** On non-`x86_64` machines (such as ARM64 / Raspberry Pi), `make build` automatically skips the native x86_64 assembly step and activates the safe Python `/proc` fallback.

### Method 1 — Build & Install from Source *(Recommended)*

```bash
git clone https://github.com/rouhalamin/easyli.git
cd easyli
make build
sudo make install
```

### Method 2 — One-Step Installer Script

```bash
git clone https://github.com/rouhalamin/easyli.git
cd easyli
chmod +x install.sh
sudo ./install.sh
```

`install.sh` checks dependencies, builds all native binaries, installs `easyli` to `/usr/local/bin/easyli` alongside `/usr/local/lib/easyli/`, registers the Kali desktop launcher (`assets/easyli.desktop`), and optionally offers to install `terminaltexteffects` (`tte`) for animated startup banners.

### Method 3 — Precompiled Release Bundle

Download the latest release tarball directly from [**GitHub Releases**](https://github.com/rouhalamin/easyli/releases/latest) (or through [**@EasyLi_Support_bot**](https://t.me/EasyLi_Support_bot)):

```bash
tar -xzf easyli-v26.1.1-linux-amd64.tar.gz
sudo ./install.sh
```

### Launch Anywhere

```bash
easyli
```

<details>
<summary><strong>Uninstall cleanly</strong></summary>

```bash
sudo make uninstall
```

Removes `/usr/local/bin/easyli`, `/usr/local/lib/easyli/`, and desktop launcher assets.

</details>

---

## Auto-Updater & Release Verification

- **Background Update Check:** At startup, a non-blocking daemon invokes `easyli-net check-update` against `https://github.com/rouhalamin/easyli/releases/latest` (5-second timeout + 1 retry). Offline environments launch immediately without delay.
- **Atomic In-Place Upgrades:** Choosing option **`98`** streams the official release `.tar.gz` to an `os.fsync()` staging file and atomically replaces binaries and Python modules.
- **Transparent Checksum Policy:** `easyli` never blocks execution with an in-app checksum gate. All SHA-256 digests (`SHA256SUMS.txt`) are published alongside GitHub Releases and on the companion website so users can verify packages independently with `sha256sum -c`.

---

## Project Structure & AI Context

```text
easyli/
├── AI_CONTEXT.md                   # Complete technical spec, workspace & version sync contract for AI assistants
├── DEPLOYMENT_AND_RELEASE_GUIDE.md # Maintainer guide for builds, Netlify & GitHub Releases
├── Makefile                        # Multi-language build (asm -> rust -> go), install & release packaging
├── install.sh                      # Interactive installer & dependency bootstrapper
├── asm/sysprobe.s                  # x86_64 GAS AT&T direct-syscall probe
├── go/main.go                      # Concurrent TCP scanner & GitHub Releases auto-updater (`easyli-net`)
├── rust/src/main.rs                # Argon2id lock, GRUB PBKDF2 & ML-KEM-1024 backup engine (`easyli-core`)
├── python/
│   ├── easyli.py                   # Entry point, UAC elevation & main router
│   ├── core/                       # GitHub-Dark theme, raw PTY/mouse input, probes & atomic updater
│   ├── modules/                    # 25+ modular networking, firewall, admin & AI Studio tools
│   └── tests/test_easyli.py        # Automated unit test suite
├── assets/                         # Animated README SVG banner, desktop icon & .desktop launcher
└── website/                        # Official companion website (https://easyli.netlify.app/)
```

- **Contributors & AI Assistants:** Read [`AI_CONTEXT.md`](./AI_CONTEXT.md) before modifying any subsystem. It documents the version sync registry, unbuffered PTY input invariants, fragile modules (`[06]`, `[16]`, `[23]`, `[24]`), and the Ubuntu (WSL) maintainer build workspace (`~/easyli-workspace/source/` + `~/easyli-workspace/deploy.py`).

---

## Support Development (Donate)

`easyli` is **100% free and open-source** with zero ads, zero paywalls, and zero tracking.  
If this toolkit saves you time, helps you learn Linux, or secures your workflow, consider supporting ongoing development, testing infrastructure, and new features with crypto below:

<p align="center">
  <img src="https://img.shields.io/badge/Tether-USDT%20(TRC20)-26A17B?style=for-the-badge&logo=tether&logoColor=white" alt="Tether USDT TRC20" />
  <img src="https://img.shields.io/badge/Bitcoin-BTC-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Bitcoin BTC" />
  <img src="https://img.shields.io/badge/Ethereum-ETH%20(ERC20)-627EEA?style=for-the-badge&logo=ethereum&logoColor=white" alt="Ethereum ETH" />
</p>

| Asset | Network | Wallet Address |
| :--- | :--- | :--- |
| **Tether (`USDT`)** | **TRON (`TRC20`)** | `TDcg8aKadKRZx97Fw5p7BfCGXBBgWFy6Vh` |
| **Bitcoin (`BTC`)** | **Bitcoin (`Native SegWit`)** | `bc1qgsxsy5wp6twxhuxhvnujd8pza788ra5j4j67gu` |
| **Ethereum (`ETH`)** | **Ethereum (`ERC20`)** | `0x6E6764da4c477a08318224B992Bb54Cedd4197a0` |

> **Quick 1-Click Copy** — Click the copy icon on the right side of any box below:

**Tether (USDT — TRC20 Network)**
```text
TDcg8aKadKRZx97Fw5p7BfCGXBBgWFy6Vh
```

**Bitcoin (BTC — Bitcoin Network)**
```text
bc1qgsxsy5wp6twxhuxhvnujd8pza788ra5j4j67gu
```

**Ethereum (ETH — ERC20 Network)**
```text
0x6E6764da4c477a08318224B992Bb54Cedd4197a0
```

---

## Community & Official Links

Have a feature request, found a bug, or want release notifications? Reach out through our official channels:

| Platform | Purpose | Link |
| :--- | :--- | :--- |
| **Official Website** | Overview, live interactive features & official links | [easyli.netlify.app](https://easyli.netlify.app/) |
| **GitHub Repository** | Source code, issues, pull requests & releases | [github.com/rouhalamin/easyli](https://github.com/rouhalamin/easyli) |
| **Telegram Support Bot** | Bug reports (`Low`/`Medium`/`High`), direct admin messaging & release downloads | [@EasyLi_Support_bot](https://t.me/EasyLi_Support_bot) |
| **Telegram Linux Channel** | Release announcements, Linux tips & community updates | [t.me/easyli_linux](https://t.me/easyli_linux) |
| **Creator / Maintainer** | Rohulamin Erfani — LinkedIn Profile | [linkedin.com/in/rouhalamin](https://www.linkedin.com/in/rouhalamin/) |

---

## License & Copyright

Licensed under the **GNU General Public License v3.0 ([`LICENSE`](./LICENSE))**.  
Modified distributions must remain open-source under GNU GPLv3 and preserve creator attribution.

```text
Copyright (c) 2026 Rohulamin Erfani (Developers of Easyli) - Afghanistan.
```
