import base64
import json
import os
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import entry


def _make_ec_keypair(tmpdir: str, comment: str) -> tuple[str, str]:
    priv = os.path.join(tmpdir, f"{comment}.pem")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", priv],
        check=True,
        capture_output=True,
    )
    der = subprocess.check_output(["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER"])
    pub_line = entry.spki_der_to_openssh_ecdsa_pub(der, comment)
    return priv, pub_line


class TestEntry(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_file = entry.AUTH_PUBKEYS_FILE
        self._orig_explicit = entry._KEY_AUTH_EXPLICIT
        self._orig_disabled = entry._KEY_AUTH_DISABLED
        self._orig_token = entry.TOKEN
        entry._PUBKEY_CACHE.update({"sig": None, "ever_enabled": False, "keys": [], "last_err": None})
        entry.SESSIONS.clear()
        entry.CHALLENGES.clear()
        entry.VERIFY_FAILS.clear()
        entry.CAPTURE_CACHE.clear()

    def tearDown(self) -> None:
        entry.AUTH_PUBKEYS_FILE = self._orig_file
        entry._KEY_AUTH_EXPLICIT = self._orig_explicit
        entry._KEY_AUTH_DISABLED = self._orig_disabled
        entry.TOKEN = self._orig_token
        entry._PUBKEY_CACHE.update({"sig": None, "ever_enabled": False, "keys": [], "last_err": None})
        entry.SESSIONS.clear()
        entry.CHALLENGES.clear()
        entry.VERIFY_FAILS.clear()
        entry.CAPTURE_CACHE.clear()

    def test_raw_ecdsa_to_der_high_bit_padding(self) -> None:
        r = bytes([0x80]) + b"\x01" * 31
        s = bytes([0x00, 0xFF]) + b"\x02" * 30
        der = entry.raw_ecdsa_to_der(r + s)
        # r needs leading 0x00 (len 33); s strips leading 0x00 then needs 0x00 for 0xFF (len 32)
        self.assertEqual(der[0], 0x30)
        self.assertEqual(der[2], 0x02)
        self.assertEqual(der[3], 33)
        self.assertEqual(der[4], 0x00)
        s_off = 4 + 33
        self.assertEqual(der[s_off], 0x02)
        self.assertEqual(der[s_off + 1], 32)
        self.assertEqual(der[s_off + 2], 0x00)
        self.assertEqual(der[s_off + 3], 0xFF)

    def test_load_pubkeys_missing_default_is_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            entry.AUTH_PUBKEYS_FILE = os.path.join(td, "nonexistent.pub")
            entry._KEY_AUTH_EXPLICIT = False
            entry._KEY_AUTH_DISABLED = False
            enabled, keys = entry.load_pubkeys()
            self.assertFalse(enabled)
            self.assertEqual(keys, [])

    def test_load_pubkeys_mixed_lines_skips_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, good = _make_ec_keypair(td, "good-key")
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write("# comment\n")
                f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbadkey bad\n")
                f.write(good + "\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            enabled, keys = entry.load_pubkeys()
            self.assertTrue(enabled)
            self.assertEqual(len(keys), 1)
            self.assertEqual(keys[0][1], "good-key")

    def test_load_pubkeys_only_invalid_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbadkey bad\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            enabled, keys = entry.load_pubkeys()
            self.assertTrue(enabled)
            self.assertEqual(keys, [])

    def test_revoked_key_invalidates_session_and_deleted_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, pub1 = _make_ec_keypair(td, "k1")
            _, pub2 = _make_ec_keypair(td, "k2")
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write(pub1 + "\n" + pub2 + "\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            enabled, keys = entry.load_pubkeys()
            self.assertTrue(enabled)
            self.assertEqual(len(keys), 2)
            fp1, c1, _ = keys[0]
            sid1 = entry.create_session(fp1, c1)
            self.assertTrue(entry.valid_session(sid1, {k[0] for k in keys}))

            # Remove k1 (change size and mtime_ns)
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write(pub2 + "\n")
            enabled, keys_after = entry.load_pubkeys()
            self.assertTrue(enabled)
            self.assertEqual(len(keys_after), 1)
            self.assertFalse(entry.valid_session(sid1, {k[0] for k in keys_after}))

            # Delete file after it was previously enabled -> must stay fail-closed
            os.unlink(pub_file)
            enabled, keys_deleted = entry.load_pubkeys()
            self.assertTrue(enabled)
            self.assertEqual(len(keys_deleted), 1)

    def test_verify_signature_missing_openssl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, pub1 = _make_ec_keypair(td, "k1")
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write(pub1 + "\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            sig_b64 = base64.b64encode(b"\x01" * 64).decode("ascii")
            with mock.patch("entry.subprocess.run", side_effect=FileNotFoundError("no openssl")):
                with self.assertRaises(entry.VerifyBackendError):
                    entry.verify_signature("nonce", sig_b64)

    def test_non_ascii_token_and_rate_limit_http(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, pub1 = _make_ec_keypair(td, "k1")
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write(pub1 + "\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            entry.TOKEN = "secret-token"
            srv = entry.ThreadingHTTPServer(("127.0.0.1", 0), entry.Handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Non-ASCII token query must return clean 401 instead of TypeError
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sessions?token=%C3%A9", timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                # Rate limiting on /api/auth/verify
                for i in range(entry.VERIFY_FAIL_MAX):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/auth/verify",
                        data=json.dumps({"challenge": "bad", "signature": "AAAA"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(ctx.exception.code, 401, f"attempt {i}")

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/auth/verify",
                    data=json.dumps({"challenge": "bad", "signature": "AAAA"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 429)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_load_pubkeys_non_utf8_line_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, good = _make_ec_keypair(td, "utf8-ok")
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "wb") as f:
                f.write(b"# bad comment \xff\xfe\n")
                f.write((good + "\n").encode("utf-8"))
            entry.AUTH_PUBKEYS_FILE = pub_file
            enabled, keys = entry.load_pubkeys()
            self.assertTrue(enabled)
            self.assertEqual(len(keys), 1)
            self.assertEqual(keys[0][1], "utf8-ok")

    def test_load_pubkeys_disabled_flag(self) -> None:
        entry._KEY_AUTH_DISABLED = True
        enabled, keys = entry.load_pubkeys()
        self.assertFalse(enabled)
        self.assertEqual(keys, [])

    def test_load_pubkeys_missing_error_logged_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, good = _make_ec_keypair(td, "k1")
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write(good + "\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            entry.load_pubkeys()
            os.unlink(pub_file)
            with mock.patch("builtins.print") as mprint:
                entry.load_pubkeys()
                entry.load_pubkeys()
                self.assertEqual(mprint.call_count, 1)

    def test_resolve_client_ip_trusted_proxy(self) -> None:
        import ipaddress
        self.assertEqual(entry.resolve_client_ip("203.0.113.5", "198.51.100.1", []), "203.0.113.5")
        trusted = [ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("127.0.0.1/32")]
        self.assertEqual(
            entry.resolve_client_ip("172.17.0.1", "1.1.1.1, 198.51.100.9, 127.0.0.1", trusted),
            "198.51.100.9",
        )
        self.assertEqual(
            entry.resolve_client_ip("203.0.113.5", "198.51.100.9", trusted),
            "203.0.113.5",
        )

    def test_verify_no_keys_returns_503_and_xff_cannot_bypass_ratelimit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pub_file = os.path.join(td, "authorized_keys.pub")
            with open(pub_file, "w", encoding="utf-8") as f:
                f.write("# empty\n")
            entry.AUTH_PUBKEYS_FILE = pub_file
            srv = entry.ThreadingHTTPServer(("127.0.0.1", 0), entry.Handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Valid challenge with zero loaded keys -> 503 no authorized key loaded
                ch_req = urllib.request.Request(f"http://127.0.0.1:{port}/api/auth/challenge", data=b"{}", method="POST")
                ch = json.loads(urllib.request.urlopen(ch_req, timeout=5).read().decode("utf-8"))["challenge"]
                v_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/auth/verify",
                    data=json.dumps({"challenge": ch, "signature": "AAAA"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(v_req, timeout=5)
                self.assertEqual(ctx.exception.code, 503)
                self.assertIn("no authorized key loaded", ctx.exception.read().decode("utf-8"))

                # Spoofed X-Forwarded-For must not bypass rate limiting when peer is untrusted
                for i in range(entry.VERIFY_FAIL_MAX):
                    r = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/auth/verify",
                        data=json.dumps({"challenge": "bad", "signature": "AAAA"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-Forwarded-For": f"198.51.100.{i}"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(r, timeout=5)
                    self.assertEqual(ctx.exception.code, 401)
                r = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/auth/verify",
                    data=json.dumps({"challenge": "bad", "signature": "AAAA"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-Forwarded-For": "198.51.100.250"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(r, timeout=5)
                self.assertEqual(ctx.exception.code, 429)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_verify_rate_limit_window_expires(self) -> None:
        old = time.time() - entry.VERIFY_FAIL_WINDOW - 5
        entry.VERIFY_FAILS["1.2.3.4"] = [old] * entry.VERIFY_FAIL_MAX
        self.assertFalse(entry.is_verify_rate_limited("1.2.3.4"))
        self.assertNotIn("1.2.3.4", entry.VERIFY_FAILS)

    def test_font_controls_present_in_page(self) -> None:
        self.assertIn("BSpace", entry.ALLOWED_KEYS)
        self.assertIn("C-s", entry.ALLOWED_KEYS)
        bar_start = entry.PAGE.index('<div class="bar">')
        bar_end = entry.PAGE.index("</div>", bar_start)
        bar_html = entry.PAGE[bar_start:bar_end]
        expected_order = [
            "sendKey('Escape')",
            "sendKey('Tab')",
            "sendKey('BSpace')",
            "sendKey('Enter')",
            "sendKey('Up')",
            "sendKey('Down')",
            "sendKey('Left')",
            "sendKey('Right')",
            "scrollHistory('up', 6)",
            "scrollHistory('down', 6)",
            "sendKey('C-c')",
            "sendKey('C-d')",
            "sendKey('C-s')",
            'id="btn-send-history"',
        ]
        positions = [bar_html.index(item) for item in expected_order]
        self.assertEqual(positions, sorted(positions))
        for marker in (
            "sendKey('BSpace')",
            "stepFontSize(-1)",
            "stepFontSize(1)",
            'id="btn-reload-page"',
            "visibilitychange",
            "sendBeacon",
            "overflow-x: hidden;",
            "display: inline-flex;",
            "justify-content: center;",
            "lastFontKey",
            'fit: fitWidthEl.checked ? "1" : "0"',
            "if (!currentSession)",
            "syncViewportHeight",
            "visualViewport",
            "interactive-widget=resizes-content",
            "height: var(--app-h, 100%);",
            "!force && info && info.width === cols",
            "armResumeSync",
            "resumeRetryUntil",
            "scrollHistory('up', 6)",
            "scrollHistory('down', 6)",
            "/api/scroll",
            "followEl.checked = false;",
            "goingUp && !atTop",
            'if (key === "Enter") followEl.checked = true;',
            "touchmove",
            "scrollScreenToBottom",
            "screenEl.scrollHeight > screenEl.clientHeight + 2",
            "function applySgr(",
            "function ansi256(",
            "SEND_HISTORY_KEY",
            "SEND_HISTORY_MAX = 20",
            'id="history-panel"',
            "function recordSendHistory(",
            "EventSource.CLOSED",
            "streamRetryTimer",
        ):
            self.assertIn(marker, entry.PAGE)
        self.assertNotIn("btn-font-size", entry.PAGE)
        self.assertNotIn("pagehide", entry.PAGE)
        self.assertNotIn('visibilityState === "hidden"', entry.PAGE)
        self.assertNotIn('rawParams.replace(/:/g, ";")', entry.PAGE)
        self.assertIn('tokens[i].split(":")', entry.PAGE)

    def test_record_send_history_js(self) -> None:
        import shutil
        if not shutil.which("node"):
            self.skipTest("node not installed")
        fn_src = entry.PAGE[
            entry.PAGE.index("function recordSendHistory(") : entry.PAGE.index("function loadSendHistory(")
        ]
        js = (
            "const SEND_HISTORY_MAX = 20;\n"
            + fn_src
            + r"""
const assert = require("assert");
let h = [];
h = recordSendHistory(h, "first");
h = recordSendHistory(h, "second");
assert.deepStrictEqual(h, ["second", "first"]);

h = recordSendHistory(h, "first");
assert.deepStrictEqual(h, ["first", "second"]);

assert.deepStrictEqual(recordSendHistory(h, ""), ["first", "second"]);
assert.deepStrictEqual(recordSendHistory(h, "   \n\t "), ["first", "second"]);

const multiline = "  line1\nline2  ";
h = recordSendHistory(h, multiline);
assert.strictEqual(h[0], multiline);

let many = [];
for (let i = 1; i <= 25; i++) {
  many = recordSendHistory(many, "msg-" + i);
}
assert.strictEqual(many.length, 20);
assert.strictEqual(many[0], "msg-25");
assert.strictEqual(many[19], "msg-6");
console.log("ok");
"""
        )
        res = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout.strip(), "ok")

    def test_apply_sgr_subparams(self) -> None:
        import shutil
        if not shutil.which("node"):
            self.skipTest("node not installed")
        js = (
            entry.PAGE[entry.PAGE.index("const ANSI_16 =") : entry.PAGE.index("function sgrStyle(")]
            + r"""
const assert = require("assert");
let st = emptySgr();
applySgr(st, "38:2::190:10:20");
assert.strictEqual(st.fg, "rgb(190,10,20)");

st = emptySgr();
applySgr(st, "38:2:0:190:10:20");
assert.strictEqual(st.fg, "rgb(190,10,20)");

st = emptySgr();
applySgr(st, "38:2:190:10:20");
assert.strictEqual(st.fg, "rgb(190,10,20)");

st = emptySgr();
applySgr(st, "38;2;10;20;30;48:5:196");
assert.strictEqual(st.fg, "rgb(10,20,30)");
assert.strictEqual(st.bg, "rgb(255,0,0)");

st = emptySgr();
applySgr(st, "4:3");
assert.strictEqual(st.underline, true);
assert.strictEqual(st.italic, false);

applySgr(st, "4:0");
assert.strictEqual(st.underline, false);
console.log("node applySgr OK");
"""
        )
        res = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
        self.assertIn("node applySgr OK", res.stdout)
        self.assertNotIn("HISTORY_NAV_KEYS", entry.PAGE)

    def test_scroll_pane_dispatch(self) -> None:
        def fake_proc(rc: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess([], rc, out, err)

        # Case 1: mouse_any=1, mouse_sgr=1 -> sends SGR wheel escape sequence
        with mock.patch("entry.subprocess.run", side_effect=[fake_proc(0, "1\t1\t80\t24\t0\t1\n"), fake_proc(0)]) as mrun:
            ok, mode, err = entry.scroll_pane("s1", "up", 3)
        self.assertTrue(ok)
        self.assertEqual(mode, "mouse-sgr")
        self.assertEqual(err, "")
        self.assertEqual(
            mrun.call_args_list[1].args[0],
            ["tmux", "send-keys", "-t", "=s1:", "-l", "--", "\x1b[<64;40;12M" * 3],
        )

        # Case 1b: mouse_any=1, mouse_sgr=0 on wide pane (cols=200) -> sends raw hex X10 bytes
        with mock.patch("entry.subprocess.run", side_effect=[fake_proc(0, "1\t0\t200\t24\t0\t0\n"), fake_proc(0)]) as mrun:
            ok, mode, err = entry.scroll_pane("s1", "up", 2)
        self.assertTrue(ok)
        self.assertEqual(mode, "mouse-x10")
        self.assertEqual(err, "")
        self.assertEqual(
            mrun.call_args_list[1].args[0],
            ["tmux", "send-keys", "-t", "=s1:", "-H", "1b", "5b", "4d", "60", "84", "2c", "1b", "5b", "4d", "60", "84", "2c"],
        )

        # Case 2: already in copy-mode -> sends -X -N scroll-down
        with mock.patch("entry.subprocess.run", side_effect=[fake_proc(0, "0\t0\t80\t24\t1\t0\n"), fake_proc(0)]) as mrun:
            ok, mode, _ = entry.scroll_pane("s1", "down", 5)
        self.assertTrue(ok)
        self.assertEqual(mode, "copy-mode")
        self.assertEqual(
            mrun.call_args_list[1].args[0],
            ["tmux", "send-keys", "-t", "=s1:", "-X", "-N", "5", "scroll-down"],
        )

        # Case 3: alternate screen without mouse -> sends PPage
        with mock.patch("entry.subprocess.run", side_effect=[fake_proc(0, "0\t0\t80\t24\t0\t1\n"), fake_proc(0)]) as mrun:
            ok, mode, _ = entry.scroll_pane("s1", "up", 6)
        self.assertTrue(ok)
        self.assertEqual(mode, "page-key")
        self.assertEqual(mrun.call_args_list[1].args[0], ["tmux", "send-keys", "-t", "=s1:", "PPage"])

        # Case 4: normal shell pane -> enters copy-mode -e and scrolls up
        with mock.patch(
            "entry.subprocess.run",
            side_effect=[fake_proc(0, "0\t0\t80\t24\t0\t0\n"), fake_proc(0), fake_proc(0)],
        ) as mrun:
            ok, mode, _ = entry.scroll_pane("s1", "up", 4)
        self.assertTrue(ok)
        self.assertEqual(mode, "copy-mode")
        self.assertEqual(mrun.call_args_list[1].args[0], ["tmux", "copy-mode", "-e", "-t", "=s1:"])
        self.assertEqual(
            mrun.call_args_list[2].args[0],
            ["tmux", "send-keys", "-t", "=s1:", "-X", "-N", "4", "scroll-up"],
        )

    def test_exit_copy_mode_if_needed(self) -> None:
        def fake_proc(rc: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess([], rc, out, err)

        # Non copy-mode (e.g. choose-tree) must not invoke cancel
        with mock.patch("entry.subprocess.run", return_value=fake_proc(0, "tree-mode\n")) as mrun:
            ok, err = entry.exit_copy_mode_if_needed("=s1:")
        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual(mrun.call_count, 1)

        # copy-mode where cancel fails must return (False, err)
        with mock.patch(
            "entry.subprocess.run",
            side_effect=[fake_proc(0, "copy-mode\n"), fake_proc(1, "", "cancel failed")],
        ) as mrun:
            ok, err = entry.exit_copy_mode_if_needed("=s1:")
        self.assertFalse(ok)
        self.assertEqual(err, "cancel failed")
        self.assertEqual(mrun.call_count, 2)

    def test_release_idle_sessions(self) -> None:
        self.assertEqual(entry.IDLE_RESET_SECONDS, 30)
        entry.ADAPTED_SESSIONS.clear()
        try:
            entry.mark_session_adapted("s1", now=100.0)
            entry.mark_session_adapted("s2", now=120.0)
            entry.touch_session_adapted("s2", now=125.0)
            entry.clear_session_adapted("s3")
            with mock.patch("entry.subprocess.run") as mrun:
                released = entry.release_idle_sessions(now=135.0)
            self.assertEqual(released, ["s1"])
            mrun.assert_called_once_with(
                ["tmux", "set-window-option", "-t", "=s1:", "-u", "window-size"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertIn("s2", entry.ADAPTED_SESSIONS)
            self.assertNotIn("s1", entry.ADAPTED_SESSIONS)

            # Timeout on first expired session must re-queue it and still process second session
            entry.mark_session_adapted("t1", now=100.0)
            entry.mark_session_adapted("t2", now=100.0)
            with mock.patch(
                "entry.subprocess.run",
                side_effect=[subprocess.TimeoutExpired(["tmux"], 5), subprocess.CompletedProcess([], 0, "", "")],
            ) as mrun:
                released = entry.release_idle_sessions(now=140.0)
            self.assertEqual(released, ["t2"])
            self.assertEqual(mrun.call_count, 2)
            self.assertIn("t1", entry.ADAPTED_SESSIONS)
            self.assertNotIn("t2", entry.ADAPTED_SESSIONS)
        finally:
            entry.ADAPTED_SESSIONS.clear()

    def test_capture_pane_fast_parsing_and_missing(self) -> None:
        ok_proc = subprocess.CompletedProcess([], 0, "120\t40\n\nline1\nline2\n", "")
        with mock.patch("entry.subprocess.run", return_value=ok_proc) as mrun:
            status, payload, err = entry.capture_pane_fast("dev")
        self.assertEqual(status, "ok")
        self.assertEqual(err, "")
        self.assertIsNotNone(payload)
        assert payload is not None
        self.assertEqual(payload["session"], "dev")
        self.assertEqual(payload["width"], 120)
        self.assertEqual(payload["height"], 40)
        self.assertEqual(payload["text"], "\nline1\nline2")
        self.assertEqual(len(payload["hash"]), 16)
        self.assertIsInstance(payload["seq"], int)
        cmd = mrun.call_args.args[0]
        self.assertIn(";", cmd)
        self.assertIn("capture-pane", cmd)

        miss_proc = subprocess.CompletedProcess([], 1, "", "can't find session: nope\n")
        with mock.patch("entry.subprocess.run", return_value=miss_proc):
            status, payload, err = entry.capture_pane_fast("nope")
        self.assertEqual(status, "missing")
        self.assertIsNone(payload)
        self.assertIn("nope", err)

        nosrv_proc = subprocess.CompletedProcess([], 1, "", "no server running on /tmp/tmux-1000/default\n")
        with mock.patch("entry.subprocess.run", return_value=nosrv_proc):
            status, payload, _ = entry.capture_pane_fast("nosrv")
        self.assertEqual(status, "missing")
        self.assertIsNone(payload)

        # Shared cache hit avoids spawning tmux again within max_age
        with mock.patch("entry.subprocess.run", return_value=ok_proc) as mrun:
            s1, p1, _ = entry.capture_pane_fast("cached", max_age=0.5)
            s2, p2, _ = entry.capture_pane_fast("cached", max_age=0.5)
        self.assertEqual(s1, "ok")
        self.assertEqual(s2, "ok")
        self.assertEqual(p1, p2)
        self.assertEqual(mrun.call_count, 1)

    def test_http_gzip_and_capture_hash_unchanged(self) -> None:
        import gzip

        entry._KEY_AUTH_DISABLED = True
        entry.TOKEN = ""
        long_text = "\n".join(f"line {i}: hello world from tmuxpage" for i in range(60))
        fake_payload = {
            "session": "s1",
            "text": long_text,
            "hash": "0123456789abcdef",
            "width": 100,
            "height": 40,
            "seq": 42,
        }
        srv = entry.ThreadingHTTPServer(("127.0.0.1", 0), entry.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with mock.patch("entry.capture_pane_fast", return_value=("ok", fake_payload, "")):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/capture?session=s1",
                    headers={"Accept-Encoding": "gzip"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
                    data = json.loads(gzip.decompress(resp.read()).decode("utf-8"))
                self.assertEqual(data["hash"], "0123456789abcdef")
                self.assertEqual(data["text"], long_text)

                req_same = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/capture?session=s1&hash=0123456789abcdef",
                    headers={"Accept-Encoding": "gzip"},
                )
                with urllib.request.urlopen(req_same, timeout=5) as resp:
                    same_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(same_data.get("unchanged"))
                self.assertNotIn("text", same_data)
                self.assertEqual(same_data["hash"], "0123456789abcdef")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sse_stream_and_action_inline_capture(self) -> None:
        entry._KEY_AUTH_DISABLED = True
        entry.TOKEN = ""
        state = {"n": 1}

        def fake_capture(session: str, max_age: float = 0.0):
            n = state["n"]
            return (
                "ok",
                {
                    "session": session,
                    "text": f"frame-{n}",
                    "hash": f"hash-{n:011d}",
                    "width": 80,
                    "height": 24,
                    "seq": n,
                },
                "",
            )

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["tmux", "send-keys"]:
                state["n"] = 2
            return subprocess.CompletedProcess(cmd, 0, "", "")

        srv = entry.ThreadingHTTPServer(("127.0.0.1", 0), entry.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with (
                mock.patch.object(entry, "ACTION_CAPTURE_DELAY", 0),
                mock.patch.object(entry, "STREAM_ACTIVE_POLL", 0.05),
                mock.patch.object(entry, "STREAM_IDLE_POLL", 0.05),
                mock.patch("entry.capture_pane_fast", side_effect=fake_capture),
                mock.patch("entry.subprocess.run", side_effect=fake_run),
            ):
                resp = urllib.request.urlopen(f"http://127.0.0.1:{port}/api/stream?session=s1", timeout=5)
                try:
                    self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
                    self.assertEqual(resp.headers.get("X-Accel-Buffering"), "no")
                    first_ev = resp.readline().decode("utf-8").strip()
                    first_data = resp.readline().decode("utf-8").strip()
                    _ = resp.readline()
                    self.assertEqual(first_ev, "event: frame")
                    self.assertEqual(json.loads(first_data[len("data: "):])["text"], "frame-1")

                    key_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/key",
                        data=json.dumps({"session": "s1", "key": "Enter"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(key_req, timeout=5) as kresp:
                        kdata = json.loads(kresp.read().decode("utf-8"))
                    self.assertTrue(kdata["ok"])
                    self.assertEqual(kdata["capture"]["text"], "frame-2")

                    second_ev = resp.readline().decode("utf-8").strip()
                    second_data = resp.readline().decode("utf-8").strip()
                    self.assertEqual(second_ev, "event: frame")
                    self.assertEqual(json.loads(second_data[len("data: "):])["text"], "frame-2")
                finally:
                    resp.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sse_stream_gzip_error_gone_unauth_and_503(self) -> None:
        import zlib

        entry._KEY_AUTH_DISABLED = True
        entry.TOKEN = ""
        srv = entry.ThreadingHTTPServer(("127.0.0.1", 0), entry.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1) Streaming gzip + error frame emission + gone termination
            seq_iter = iter([
                ("ok", {"session": "s1", "text": "hello", "hash": "h1", "width": 80, "height": 24, "seq": 1}, ""),
                ("error", None, "socket permission denied"),
                ("missing", None, "会话不存在: s1"),
            ])

            def next_cap(session: str, max_age: float = 0.0):
                return next(seq_iter, ("missing", None, "会话不存在: s1"))

            with (
                mock.patch.object(entry, "ACTION_CAPTURE_DELAY", 0),
                mock.patch.object(entry, "STREAM_ACTIVE_POLL", 0.02),
                mock.patch.object(entry, "STREAM_IDLE_POLL", 0.02),
                mock.patch("entry.capture_pane_fast", side_effect=next_cap),
            ):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/stream?session=s1",
                    headers={"Accept-Encoding": "gzip"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
                    self.assertEqual(resp.headers.get("Vary"), "Accept-Encoding")
                    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    raw = dec.decompress(resp.read()) + dec.flush()
                text = raw.decode("utf-8")
                self.assertIn("event: frame", text)
                self.assertIn("hello", text)
                self.assertIn("socket permission denied", text)
                self.assertIn("event: gone", text)

            # 2) Auth revocation emits event: unauthorized and closes stream
            authed_flag = {"ok": True}

            def fake_authed(self_handler):
                return authed_flag["ok"]

            def ok_cap(session: str, max_age: float = 0.0):
                if not authed_flag["ok"]:
                    return ("ok", {"session": session, "text": "ok", "hash": "h1", "width": 80, "height": 24, "seq": 1}, "")
                authed_flag["ok"] = False
                return ("ok", {"session": session, "text": "ok", "hash": "h1", "width": 80, "height": 24, "seq": 1}, "")

            with (
                mock.patch.object(entry, "ACTION_CAPTURE_DELAY", 0),
                mock.patch.object(entry, "STREAM_ACTIVE_POLL", 0.02),
                mock.patch.object(entry, "STREAM_IDLE_POLL", 0.02),
                mock.patch.object(entry, "STREAM_AUTH_RECHECK", 0.0),
                mock.patch.object(entry.Handler, "_authed", fake_authed),
                mock.patch("entry.capture_pane_fast", side_effect=ok_cap),
            ):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/stream?session=s1", timeout=5) as resp:
                    text = resp.read().decode("utf-8")
                self.assertIn("event: frame", text)
                self.assertIn("event: unauthorized", text)

            # 3) MAX_SSE_CLIENTS returns 503 with Retry-After
            with mock.patch.object(entry, "ACTIVE_STREAMS", entry.MAX_SSE_CLIENTS):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/stream?session=s1", timeout=5)
                self.assertEqual(ctx.exception.code, 503)
                self.assertEqual(ctx.exception.headers.get("Retry-After"), "15")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_line_diff_helpers_js(self) -> None:
        import shutil
        if not shutil.which("node"):
            self.skipTest("node not installed")
        js = (
            entry.PAGE[entry.PAGE.index("function emptySgr(") : entry.PAGE.index("function applySgr(")]
            + "\n"
            + entry.PAGE[entry.PAGE.index("function cloneSgr(") : entry.PAGE.index("function setScreenMessage(")]
            + r"""
const assert = require("assert");
const eKey = sgrKey(emptySgr());
const st = emptySgr();
st.fg = "rgb(1,2,3)";
assert.notStrictEqual(sgrKey(st), eKey);
const cp = cloneSgr(st);
cp.fg = "";
assert.strictEqual(st.fg, "rgb(1,2,3)");

const mk = (raw, startKey = eKey) => ({ raw, startKey });
const prev = [mk("a"), mk("b"), mk("c"), mk("d"), mk("e"), mk("f")];
assert.strictEqual(findHeadShift(prev, ["b", "c", "d", "e", "f", "g"], eKey, 20), 1);
assert.strictEqual(findHeadShift(prev, ["d", "e", "f", "g"], eKey, 20), 3);
assert.strictEqual(findHeadShift(prev, ["x", "y", "z"], eKey, 20), 0);

const blanks = [mk(""), mk(""), mk(""), mk(""), mk("z")];
assert.strictEqual(findHeadShift(blanks, ["", "", "", "z"], eKey, 20), 0);

const colored = [mk("a"), mk("b", "DIFF"), mk("c"), mk("d"), mk("e")];
assert.strictEqual(findHeadShift(colored, ["b", "c", "d", "e"], eKey, 20), 0);
console.log("ok");
"""
        )
        res = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
