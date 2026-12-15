# Security Policy

## Supported Versions

Only the latest major release of **easyli** receives active security updates, cryptographic patches, and vulnerability fixes. Users are strongly encouraged to keep their installation updated via the built-in atomic updater (Option `98`) or from [GitHub Releases](https://github.com/rouhalamin/easyli/releases).

| Version | Supported          | Notes |
| ------- | ------------------ | ----- |
| `v26.1.x` | :white_check_mark: | Active release (ML-KEM-1024, Argon2id, Atomic Updater) |
| `< v26.1` | :x:                | Legacy builds — please upgrade immediately |

---

## Security Architecture & Design Principles

Because **easyli** operates with elevated system privileges (`ROOT` via `SUDO_ASKPASS`) and manages critical Linux subsystems, it enforces strict security boundaries:

- **Privilege Separation (`ROOT` vs. `USER`):** Read-only diagnostics run safely in unprivileged `USER` mode, while destructive or system-level modules require OS-verified `sudo` elevation.
- **Post-Quantum & Modern Cryptography (`easyli-core`):** Tool startup locks use salted **Argon2id** hashes stored with strict `0600` permissions, GRUB2 protection uses **PBKDF2-HMAC-SHA512**, and full-system backups (`.easyliq`) use hybrid **ML-KEM-1024 + AES-256-GCM / ChaCha20-Poly1305**.
- **Anti-Lockout & Rollback Safety:** Automatic backups are created before modifying `/etc/hostname`, `/etc/hosts`, `sshd_config`, or GRUB configurations, alongside SSH anti-lockout rules in the stateful firewall.
- **Supply Chain Integrity:** All official release archives include `SHA256SUMS.txt` digests on GitHub Releases and [official website](https://easyli.netlify.app) for independent verification.

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub Issues.**

Because **easyli** handles root-level operations, firewall rules, and encrypted backups, disclosing an exploit publicly before a patch is released puts all Linux users at risk.

### How to Report Privately

If you discover a security flaw in the Python TUI orchestrator, Rust cryptographic engine (`easyli-core`), Go scanner/updater (`easyli-net`), or x86_64 Assembly syscall probe (`easyli-sysprobe`), please report it privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting:** Use the **"Report a vulnerability"** button under the **Security** tab of this repository.
2. **Official Telegram Support Bot:** Message [Telegram Bot](https://t.me/EasyLi_Support_bot) and select **`High`** severity for direct escalation to the maintainer.
3. **Direct Contact:** Reach out to the maintainer (**Rohulamin Erfani**) via [LinkedIn](https://linkedin.com/in/rouhalamin).

### What to Include in Your Report

- Affected component (`easyli.py`, `easyli-core`, `easyli-net`, `easyli-sysprobe`, or `install.sh`) and version number.
- Target Linux distribution and architecture (e.g., Kali Linux `x86_64`, Ubuntu `ARM64`).
- Step-by-step reproduction instructions or a Proof-of-Concept (PoC).
- Potential security impact (e.g., privilege escalation, command injection, cryptographic weakness, or arbitrary file overwrite).

### Response Timeline

- **Acknowledgment:** Within **48 hours** of receiving your report.
- **Triage & Assessment:** Within **3–5 business days**.
- **Patch & Release:** Critical vulnerabilities are patched and pushed via GitHub Releases as soon as possible, with credit given to the researcher upon coordinated disclosure.
