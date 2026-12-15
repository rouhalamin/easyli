# Contributing to easyli

Thank you for your interest in contributing to **easyli**! Whether you are fixing a bug, adding a new networking/security module, optimizing Rust/Go/Assembly performance, or improving documentation, your contributions help make Linux administration safer and faster for everyone.

---

## Ways to Contribute

- **Report Bugs:** Open a bug report if you encounter crashes, terminal rendering glitches, or privilege-elevation issues.
- **Suggest Modules or Features:** Propose new networking, hardening, or AI Studio capabilities.
- **Submit Code Improvements:** Optimize `easyli-core` (Rust), `easyli-net` (Go), `easyli-sysprobe` (x86_64 Assembly), or the Python 3 TUI orchestrator.
- **Improve Documentation:** Help clarify installation steps, module guides, or translations.

---

## Development Environment Setup

To build and test **easyli** locally on Kali Linux, Debian, or Ubuntu:

1. **Fork and Clone the Repository:**
   ```bash
   git clone https://github.com/rouhalamin/easyli.git
   cd easyli
   ```

2. **Install Build Dependencies:**
   ```bash
   sudo apt-get update && sudo apt-get install -y git make build-essential binutils python3 golang cargo rustc
   ```

3. **Build All Multi-Language Components:**
   ```bash
   mkdir build
   make install
   ```

---

## Coding Standards & Architecture Rules

Because **easyli** runs with elevated `ROOT` privileges on production Linux machines, all pull requests must follow strict quality and safety rules:

- **Privilege Separation:** Keep read-only diagnostics compatible with `USER` mode. Only require `ROOT` elevation when modifying system files, network interfaces, or firewall states.
- **Safety Guardrails:** Any destructive action (modifying `/etc/hostname`, `/etc/hosts`, `sshd_config`, GRUB, or firewall rules) **must** create an automatic backup first and prompt the user for explicit `Y/N` confirmation.
- **Zero Hardcoded Secrets:** Never commit API keys, tokens, hardcoded passwords, or telemetry endpoints.
- **Language-Specific Guidelines:**
  - **Python (`python/`):** Keep the TUI responsive inside the alternate screen buffer (`\033[?1049h`) and ensure clean terminal restoration on exit (`00` or `Ctrl+E`).
  - **Rust (`rust/`):** Maintain memory safety, strict `0600` file permissions for credentials, and standard `cargo fmt` / `cargo clippy` compliance.
  - **Go (`go/`):** Enforce strict timeouts and bounded concurrency for network scans and HTTP update checks (`cargo`/`go vet` clean).
  - **Assembly (`asm/`):** Keep `x86_64` GAS syntax clean and always provide a matching Python fallback for ARM64/non-x86_64 systems.

---

## Pull Request Process

1. **Create a Feature Branch:** Always branch off `main` using a descriptive name:
   ```bash
   git checkout -b feat/your-feature-name
   ```
   *(Use `fix/` for bug fixes, `docs/` for documentation, or `perf/` for performance optimizations.)*
2. **Test Your Changes:** Verify both `USER` mode and `ROOT` (`sudo`) mode on a Linux terminal (minimum `80x24` resolution).
3. **Commit Clearly:** Write concise, descriptive commit messages in English (e.g., `feat(net): add IPv6 support to DNS toolkit`).
4. **Open a Pull Request:** Target the `main` branch, clearly explain what problem your change solves, and link any related issues.

---

## Community & Support

- **Telegram Support Bot:** [@EasyLi_Support_bot](https://t.me/EasyLi_Support_bot)
- **Official Telegram Channel:** [t.me/easyli_linux](https://t.me/easyli_linux)
- **License:** By contributing to **easyli**, you agree that your contributions will be licensed under the **GNU General Public License v3.0 ([`LICENSE`](./LICENSE))**.
