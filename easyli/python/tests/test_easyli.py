# -*- coding: utf-8 -*-
import os
import sys
import tempfile
import unittest
from unittest import mock

PY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PY_ROOT not in sys.path:
    sys.path.insert(0, PY_ROOT)

from core import auth_and_update, probes, theme
from modules import ai_and_deps, firewall, help_manual, net_config, net_diag, sys_admin


class EasyliToolkitTests(unittest.TestCase):
    def test_startup_privilege_flow_non_root_user_mode(self):
        with mock.patch("os.geteuid", return_value=1000), \
             mock.patch.object(auth_and_update, "clr"), \
             mock.patch.object(auth_and_update, "print_banner"), \
             mock.patch.object(auth_and_update, "get_secret", return_value=""), \
             mock.patch("time.sleep"):
            mode = auth_and_update.startup_privilege_flow()
        self.assertEqual(mode, "USER")

    def test_parse_port_spec_all_ports_and_singletons(self):
        all_ports = net_diag.parse_port_spec("0-65535")
        self.assertEqual(len(all_ports), 65535)
        self.assertEqual(all_ports[0], 1)
        self.assertEqual(all_ports[-1], 65535)

        mixed = net_diag.parse_port_spec("443, 22, 80-82, 22")
        self.assertEqual(mixed, [22, 80, 81, 82, 443])

    def test_guess_os_and_arp_mac_parsing(self):
        self.assertIn("Kali", net_diag.guess_os_from_ttl_and_ports(64, [{"port": 22, "banner": "SSH-2.0-OpenSSH_9.6 Kali-1"}]))
        self.assertIn("Windows", net_diag.guess_os_from_ttl_and_ports(128, [{"port": 3389, "banner": ""}]))

        arp_sample = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.10     0x1         0x2         aa:bb:cc:11:22:33     *        eth0\n"
        self.assertEqual(net_diag.parse_arp_mac_for_ip("192.168.1.10", arp_sample, ""), "aa:bb:cc:11:22:33")
        neigh_sample = "192.168.1.25 dev eth0 lladdr DE:AD:BE:EF:00:01 REACHABLE\n"
        self.assertEqual(net_diag.parse_arp_mac_for_ip("192.168.1.25", "", neigh_sample), "de:ad:be:ef:00:01")

    def test_process_telnet_iac_strips_commands_and_replies(self):
        raw = bytes([255, 253, 24, 255, 251, 1]) + b"Username: "
        text_bytes, reply = net_diag.process_telnet_iac(raw)
        self.assertEqual(text_bytes, b"Username: ")
        self.assertEqual(reply, bytes([255, 252, 24, 255, 254, 1]))

    def test_apply_ssh_port_config_updates_all_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            etc_ssh = os.path.join(tmp, "etc", "ssh")
            sshd_d = os.path.join(etc_ssh, "sshd_config.d")
            sysd = os.path.join(tmp, "etc", "systemd", "system")
            os.makedirs(sshd_d, exist_ok=True)
            os.makedirs(sysd, exist_ok=True)

            sshd_cfg = os.path.join(etc_ssh, "sshd_config")
            with open(sshd_cfg, "w", encoding="utf-8") as f:
                f.write("Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n#Port 2222\nPermitRootLogin no\n")

            other_conf = os.path.join(sshd_d, "50-cloud-init.conf")
            with open(other_conf, "w", encoding="utf-8") as f:
                f.write("Port 2222\nPasswordAuthentication yes\n")

            net_config.apply_ssh_port_config(2112, root_dir=tmp)

            with open(sshd_cfg, "r", encoding="utf-8") as f:
                cfg_txt = f.read()
            self.assertIn("Port 2112", cfg_txt)
            self.assertNotIn("Port 22\n", cfg_txt)

            with open(os.path.join(sshd_d, "99-easyli.conf"), "r", encoding="utf-8") as f:
                self.assertIn("Port 2112", f.read())

            with open(other_conf, "r", encoding="utf-8") as f:
                self.assertIn("# Port 2222", f.read())

            with open(os.path.join(sysd, "ssh.socket.d", "override.conf"), "r", encoding="utf-8") as f:
                ov = f.read()
                self.assertIn("ListenStream=\nListenStream=2112", ov)

    def test_grub_security_replaces_prior_passwords_and_creates_executable_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            grub_d = os.path.join(tmp, "etc", "grub.d")
            os.makedirs(grub_d, exist_ok=True)
            custom_40 = os.path.join(grub_d, "40_custom")
            with open(custom_40, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/sh\nexec tail -n +3 $0\n"
                    "set superusers=\"oldadmin\"\n"
                    "password_pbkdf2 oldadmin grub.pbkdf2.sha512.10000.OLD.OLD\n"
                )

            res = sys_admin.apply_grub_security("kaliadmin", "grub.pbkdf2.sha512.10000.NEW.HASH", root_dir=tmp)
            self.assertTrue(res["ok"])
            policy_01 = os.path.join(grub_d, "01_easyli_password")
            self.assertTrue(os.path.exists(policy_01))
            self.assertTrue(os.access(policy_01, os.X_OK))

            with open(policy_01, "r", encoding="utf-8") as f:
                p_txt = f.read()
            self.assertIn('set superusers="kaliadmin"', p_txt)
            self.assertIn("export superusers", p_txt)
            self.assertIn("password_pbkdf2 kaliadmin grub.pbkdf2.sha512.10000.NEW.HASH", p_txt)

            with open(custom_40, "r", encoding="utf-8") as f:
                c_txt = f.read()
            self.assertNotIn("oldadmin", c_txt)

            rm = sys_admin.remove_grub_security(root_dir=tmp)
            self.assertTrue(rm["removed"])
            self.assertFalse(os.path.exists(policy_01))

    def test_easyli_firewall_ruleset_and_clean_naming(self):
        cfg = {
            "enabled": True,
            "default_policy": "drop",
            "allow_ssh": True,
            "allow_icmp": True,
            "allowed_ports": [{"port": 443, "proto": "tcp"}, {"port": 53, "proto": "both"}],
            "blocked_ips": ["203.0.113.5"],
            "allowed_ips": ["192.168.1.50"],
        }
        rules = firewall.render_easyli_firewall_ruleset(cfg, ssh_port=2112)
        self.assertIn("table inet easyli_firewall", rules)
        self.assertIn("policy drop;", rules)
        self.assertIn("tcp dport 2112 accept", rules)
        self.assertIn("tcp dport 443 accept", rules)
        self.assertIn("udp dport 53 accept", rules)
        self.assertIn("ip saddr 203.0.113.5 drop", rules)
        self.assertIn("ip saddr 192.168.1.50 accept", rules)

        guide_24 = next(row for row in help_manual.FEATURE_GUIDE if row[0] == "24")
        self.assertEqual(guide_24[1], "Easyli Firewall")
        self.assertNotIn("nft", guide_24[1].lower() + guide_24[2].lower())
        self.assertTrue(any(pkg == "nftables" for _, pkg, _ in ai_and_deps.ESSENTIAL_TOOLS))

    def test_ai_store_15_profiles_cursor_and_code_parsing(self):
        store = {"active_index": 0, "profiles": []}
        for i in range(15):
            store, ok, _ = ai_and_deps.upsert_ai_profile(
                store,
                {
                    "provider": "openai",
                    "format": "openai",
                    "base_url": "https://api.openai.com/v1/chat/completions",
                    "model": f"model-{i + 1}",
                    "api_key": f"sk-test-{i + 1}",
                },
            )
            self.assertTrue(ok)
        self.assertEqual(len(store["profiles"]), 15)

        _, ok16, _ = ai_and_deps.upsert_ai_profile(
            store,
            {
                "provider": "openai",
                "format": "openai",
                "base_url": "https://api.openai.com/v1/chat/completions",
                "model": "model-16",
                "api_key": "sk-test-16",
            },
        )
        self.assertFalse(ok16)

        self.assertEqual(ai_and_deps.move_ai_cursor(0, -1, 15), 14)
        self.assertEqual(ai_and_deps.move_ai_cursor(14, 1, 15), 0)

        segs = ai_and_deps.parse_ai_response_segments(
            "Here is your script:\n```python\nprint('hello')\n```\nRun it with python3."
        )
        self.assertEqual(len(segs), 3)
        self.assertEqual(segs[0][0], "text")
        self.assertEqual(segs[1][0], "code")
        self.assertEqual(segs[1][1]["lang"], "python")
        self.assertEqual(segs[1][1]["code"], "print('hello')")
        self.assertEqual(segs[2][0], "text")

    def test_universal_ai_providers_and_typing_indicator_non_tty(self):
        self.assertEqual(ai_and_deps.infer_provider_from_model("claude-3-5-sonnet-latest")[0], "anthropic")
        self.assertEqual(ai_and_deps.infer_provider_from_model("gemini-2.5-flash")[0], "gemini")
        self.assertEqual(ai_and_deps.infer_provider_from_model("deepseek-chat")[0], "deepseek")
        self.assertEqual(ai_and_deps.infer_provider_from_model("gpt-4o")[0], "openai")

        url, hdr, body = ai_and_deps.build_ai_http_request(
            {"format": "openai", "model": "gpt-4o", "api_key": "sk-test", "base_url": "https://api.openai.com/v1/chat/completions"},
            [{"role": "user", "content": "hi"}],
        )
        self.assertEqual(url, "https://api.openai.com/v1/chat/completions")
        self.assertEqual(hdr["Authorization"], "Bearer sk-test")
        self.assertEqual(body["model"], "gpt-4o")
        self.assertEqual(ai_and_deps.extract_ai_reply("openai", {"choices": [{"message": {"content": "ok"}}]}), "ok")

        _, hdr_ant, body_ant = ai_and_deps.build_ai_http_request(
            {"format": "anthropic", "model": "claude-3-5-sonnet-latest", "api_key": "sk-ant"},
            [{"role": "user", "content": "hi"}],
        )
        self.assertEqual(hdr_ant["x-api-key"], "sk-ant")
        self.assertEqual(body_ant["messages"][0]["content"], "hi")
        self.assertEqual(ai_and_deps.extract_ai_reply("anthropic", {"content": [{"type": "text", "text": "hello"}]}), "hello")

        with theme.TypingIndicator("Loading....."):
            pass
        with theme.TypingIndicator("Thinking....", max_dots=4):
            pass

    def test_check_internet_multi_endpoint(self):
        def fake_probe(host, port, timeout=1.2):
            return host == "8.8.8.8" and port == 443

        with mock.patch.object(probes, "_probe_tcp_endpoint", side_effect=fake_probe):
            self.assertTrue(probes.check_internet())

        with mock.patch.object(probes, "_probe_tcp_endpoint", return_value=False), \
             mock.patch.object(probes, "_probe_dns_or_http", return_value=False):
            self.assertFalse(probes.check_internet())

    def test_dns_submenu_stays_inside_until_zero(self):
        inputs = iter(["2", "1.1.1.1", "0"])
        pauses = []
        with mock.patch.object(net_diag, "collect_hud_snapshot", return_value={"iface": "eth0", "ip": "10.0.0.2", "gateway": "10.0.0.1", "mac": "00:11:22:33:44:55", "hostname": "kali", "online": True}), \
             mock.patch.object(net_diag, "draw_screen"), \
             mock.patch.object(net_diag, "get_input", side_effect=lambda *a, **k: next(inputs)), \
             mock.patch.object(net_diag, "pause", side_effect=lambda: pauses.append(1)), \
             mock.patch("socket.gethostbyaddr", return_value=("one.one.one.one", [], ["1.1.1.1"])):
            net_diag.menu_dns("ROOT")
        self.assertEqual(len(pauses), 1)

    def test_banner_37_effects_fast_command_and_non_blocking_fallback(self):
        import random
        import threading

        self.assertEqual(len(set(theme.TTE_EFFECTS)), 37)
        for req in ("matrix", "fireworks", "slide", "beams", "decrypt"):
            self.assertIn(req, theme.TTE_EFFECTS)

        chosen = theme.pick_startup_effect(rng=random.Random(42))
        self.assertIn(chosen, theme.TTE_EFFECTS)

        default_cmd = theme.build_tte_command("beams")
        self.assertEqual(default_cmd, ["tte", "beams"])
        fast_cmd = theme.build_tte_command("beams", fast=True)
        self.assertEqual(fast_cmd, ["tte", "--frame-rate", "240", "beams"])

        stop_ev = threading.Event()
        for eff in ("beams", "matrix", "decrypt", "slide", "fireworks"):
            frames = list(theme._iter_builtin_banner_frames(eff, stop_ev))
            self.assertGreaterEqual(len(frames), 10)
            self.assertEqual(len(frames[0]), len(theme.BANNER_ROWS))

        # Non-blocking & safe in non-TTY tests
        theme.start_banner_animation(effect="beams")
        theme.stop_banner_animation()

        self.assertTrue(any(cmd == "tte" and pkg == "terminaltexteffects" for cmd, pkg, _ in ai_and_deps.ESSENTIAL_TOOLS))

    def test_startup_privilege_flow_non_root_sudo_askpass_and_recovery(self):
        with mock.patch("os.geteuid", return_value=1000), \
             mock.patch.object(auth_and_update, "clr"), \
             mock.patch.object(auth_and_update, "print_banner"), \
             mock.patch.object(auth_and_update, "restore_terminal_state"), \
             mock.patch.object(auth_and_update, "get_secret", return_value="kali"), \
             mock.patch.object(auth_and_update, "verify_os_sudo", return_value=True), \
             mock.patch.object(auth_and_update, "_run_elevated_with_askpass", return_value=0), \
             mock.patch("time.sleep"):
            with self.assertRaises(theme.ElevatedSessionEnded):
                auth_and_update.startup_privilege_flow()

        with mock.patch("os.geteuid", return_value=1000), \
             mock.patch.object(auth_and_update, "clr"), \
             mock.patch.object(auth_and_update, "print_banner"), \
             mock.patch.object(auth_and_update, "restore_terminal_state"), \
             mock.patch.object(auth_and_update, "enter_alt_screen"), \
             mock.patch.object(auth_and_update, "get_secret", return_value="kali"), \
             mock.patch.object(auth_and_update, "verify_os_sudo", return_value=True), \
             mock.patch.object(auth_and_update, "_run_elevated_with_askpass", return_value=1), \
             mock.patch("time.sleep"):
            mode = auth_and_update.startup_privilege_flow()
            self.assertEqual(mode, "USER")

    def test_decode_escape_sequence_arrows_ss3_and_mouse_wheel(self):
        def feed(seq_bytes):
            it = iter(seq_bytes)
            def _reader(_fd, _timeout=None):
                try:
                    return bytes([next(it)])
                except StopIteration:
                    return None
            return theme.decode_escape_sequence(0, read_byte_fn=_reader)

        self.assertEqual(feed(b"[A"), "UP")
        self.assertEqual(feed(b"[B"), "DOWN")
        self.assertEqual(feed(b"[1;5A"), "UP")
        self.assertEqual(feed(b"OA"), "UP")
        self.assertEqual(feed(b"OB"), "DOWN")
        self.assertEqual(feed(b"[5~"), "PGUP")
        self.assertEqual(feed(b"[6~"), "PGDN")
        self.assertEqual(feed(b"[H"), "HOME")
        self.assertEqual(feed(b"[F"), "END")
        self.assertEqual(feed(b"[<64;20;10M"), "UP")
        self.assertEqual(feed(b"[<65;20;10M"), "DOWN")
        self.assertEqual(feed(b"[<0;20;10M"), "IGNORE")
        self.assertEqual(feed(b""), "BACK")

    def test_copyright_license_and_release_bundle_install(self):
        import tarfile

        expected_copy = "Copyright (c) 2026 Rohulamin Erfani (Developers of Easyli) - Afghanistan."
        self.assertEqual(theme.COPYRIGHT_LINE, expected_copy)
        self.assertIn("Rohulamin Erfani", theme.SUBTITLE)
        self.assertNotIn("GPLv3", theme.SUBTITLE)

        license_path = os.path.join(os.path.dirname(PY_ROOT), "LICENSE")
        with open(license_path, "r", encoding="utf-8") as f:
            first_line = f.readline().strip()
        self.assertEqual(first_line, expected_copy)

        with tempfile.TemporaryDirectory() as tmp:
            pkg_src = os.path.join(tmp, "pkg")
            os.makedirs(os.path.join(pkg_src, "python", "core"), exist_ok=True)
            with open(os.path.join(pkg_src, "python", "easyli.py"), "w", encoding="utf-8") as f:
                f.write("# updated v27.1.1\n")
            with open(os.path.join(pkg_src, "easyli-net"), "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho ok\n")
            tar_path = os.path.join(tmp, "easyli-v27.1.1-linux-amd64.tar.gz")
            with tarfile.open(tar_path, "w:gz") as tf:
                tf.add(pkg_src, arcname=".")

            prefix_bin = os.path.join(tmp, "usr", "bin", "easyli")
            prefix_lib = os.path.join(tmp, "usr", "lib", "easyli")
            os.makedirs(os.path.dirname(prefix_bin), exist_ok=True)
            os.makedirs(prefix_lib, exist_ok=True)
            auth_and_update._install_release_payload(tar_path, tar_path, prefix_bin)

            self.assertTrue(os.path.isfile(os.path.join(prefix_lib, "easyli.py")))
            self.assertTrue(os.path.isfile(os.path.join(prefix_lib, "easyli-net")))
            self.assertTrue(os.access(prefix_bin, os.X_OK))


if __name__ == "__main__":
    unittest.main()
