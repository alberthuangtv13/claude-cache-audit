"""Exercise the optional writer only on synthetic files under a temporary directory."""
import contextlib
import fcntl
import importlib.util
import io
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "host_control", Path(__file__).resolve().parents[1] / "hosts.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)

BASE = b"# private-canary\n127.0.0.1 localhost\n::1 localhost\n"
TARGETS = ("s-cdn.anthropic.com", "a-api.anthropic.com", "a-cdn.anthropic.com")


class HostsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.file = self.folder / "hosts"
        self.file.write_bytes(BASE)
        self.file.chmod(0o640)
        self.out = io.StringIO()
        capture = contextlib.redirect_stdout(self.out)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def change(self, action="block", apply=True):
        return control.change(self.file, action, apply, os.geteuid())

    def cli(self, *args):
        with patch.object(control, "HOSTS", self.file), patch.object(sys, "platform", "darwin"), \
                patch.object(sys, "argv", ["hosts.py", *args]), \
                contextlib.redirect_stderr(self.out):
            return control.main()

    def test_default_and_preview_do_not_write_or_resolve(self):
        original_change = control.change

        def as_test_user(path, action, apply, owner):
            self.assertEqual(owner, 0)
            return original_change(path, action, apply, os.geteuid())

        with patch.object(control, "install") as install, \
                patch.object(control, "change", side_effect=as_test_user), \
                patch.object(subprocess, "run") as command, \
                patch.object(socket, "getaddrinfo") as resolve:
            for args in ((), ("status",), ("block",), ("unblock",)):
                self.assertEqual(self.cli(*args), 0)
            install.assert_not_called()
            command.assert_not_called()
            resolve.assert_not_called()
        self.assertEqual(list(self.folder.iterdir()), [self.file])
        self.assertEqual(self.file.read_bytes(), BASE)
        self.assertNotIn("private-canary", self.out.getvalue())
        self.assertIn("Preview only", self.out.getvalue())

    def test_exact_scope_and_private_backup(self):
        self.assertTrue(self.change())
        new = self.file.read_bytes()
        lines = [line for line in new[len(BASE):].decode().splitlines()
                 if line and not line.startswith("#")]
        self.assertEqual(lines, [f"{ip} {host}" for host in TARGETS for ip in ("0.0.0.0", "::")])
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o640)
        copies = list(self.folder.glob(".claude-cache-audit-*/hosts.before"))
        self.assertEqual(len(copies), 1)
        self.assertEqual(copies[0].read_bytes(), BASE)
        self.assertEqual(stat.S_IMODE(copies[0].stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(copies[0].parent.stat().st_mode), 0o700)
        self.assertFalse(self.change())
        self.assertEqual(self.file.read_bytes(), new)
        self.assertEqual(len(list(self.folder.iterdir())), 2)

    def test_unblock_preserves_later_edits(self):
        self.change()
        addition = b"# unrelated change\n::1 sample.example\n"
        self.file.write_bytes(self.file.read_bytes() + addition)
        self.assertTrue(self.change("unblock"))
        self.assertEqual(self.file.read_bytes(), BASE + addition)
        self.assertFalse(self.change("unblock"))

    def test_undo_never_joins_surrounding_entries(self):
        prefix = b"::1 localhost"
        addition = b"::1 later.example\n"
        for start in (prefix, b"# comment"):
            installed = control.plan(start, True)
            self.assertEqual(control.plan(installed + addition, False),
                             start + b"\n" + addition)
            trimmed = control.plan(start + b"\n", True).replace(b"\n\n#", b"\n#", 1)
            self.assertEqual(control.plan(trimmed + addition, False),
                             start + b"\n" + addition)
            with self.assertRaises(control.Refuse):
                control.plan(installed + b"::1 a-api.anthropic.com\n", False)

    def test_exact_round_trip(self):
        for original in (b"", BASE.rstrip(), BASE, BASE.replace(b"\n", b"\r\n"),
                         b"# \xff\n", b"::1 api.anthropic.com a.claude.ai\n"):
            after = control.plan(original, True)
            self.assertEqual(control.plan(after, False), original)
            self.assertEqual(control.plan(after, True), after)

    def test_aliases_and_similar_names(self):
        for host in TARGETS:
            data = BASE + b"::1 first.example " + host.upper().encode() + b". # test\n"
            with self.assertRaises(control.Refuse):
                control.plan(data, True)
            allowed = BASE + f"::1 other-{host} # {host}\n::1 {host}.example\n".encode()
            self.assertTrue(control.plan(allowed, True).startswith(allowed))

    def test_damaged_or_duplicate_blocks_fail_closed(self):
        for fragment in (control.BEGIN, control.END, control.BLOCK * 2,
                         control.BLOCK.replace(b":: ", b"::1 ", 1),
                         control.BLOCK + b"::1 a-api.anthropic.com\n", b"\0"):
            for action in ("block", "unblock"):
                self.file.write_bytes(BASE + fragment)
                with self.assertRaises(control.Refuse):
                    self.change(action)
                self.assertEqual(self.file.read_bytes(), BASE + fragment)
        self.assertEqual(list(self.folder.iterdir()), [self.file])

    def test_safety_checks(self):
        for kind in ("symlink", "hardlink", "fifo", "world-writable"):
            path = self.folder / kind
            if kind == "symlink":
                path.symlink_to(self.file)
            elif kind == "hardlink":
                os.link(self.file, path)
            elif kind == "fifo":
                os.mkfifo(path)
            else:
                path.write_bytes(BASE)
                path.chmod(0o666)
            with self.assertRaises((control.Refuse, OSError)):
                control.change(path, "block", True, os.geteuid())
        self.assertEqual(self.file.read_bytes(), BASE)

    def test_unsafe_parent(self):
        self.folder.chmod(0o777)
        with self.assertRaises(control.Refuse):
            self.change()
        self.assertEqual(self.file.read_bytes(), BASE)

    def test_existing_lock(self):
        with self.file.open("rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.change()
        self.assertEqual(self.file.read_bytes(), BASE)

    def test_failed_backup_prevents_replacement(self):
        with patch.object(os, "fsync", side_effect=OSError), \
                patch.object(os, "replace") as replace:
            with self.assertRaises(OSError):
                self.change()
            replace.assert_not_called()
        self.assertEqual(self.file.read_bytes(), BASE)
        self.assertEqual(list(self.folder.iterdir()), [self.file])

    def test_damaged_copy_never_installed(self):
        def damaged(command, **kwargs):
            Path(command[-1]).write_bytes(b"truncated")

        with patch.object(subprocess, "run", side_effect=damaged):
            with self.assertRaises(control.Refuse):
                self.change()
        self.assertEqual(self.file.read_bytes(), BASE)
        self.assertFalse(list(self.folder.glob("*/hosts.new")))

    def test_concurrent_edit(self):
        original_run = subprocess.run
        replacement = b"# external edit\n"

        def edit_during_copy(*args, **kwargs):
            result = original_run(*args, **kwargs)
            self.file.write_bytes(replacement)
            return result

        with patch.object(subprocess, "run", side_effect=edit_during_copy):
            with self.assertRaises(control.Refuse):
                self.change()
        self.assertEqual(self.file.read_bytes(), replacement)

    def test_write_failure_preserves_original(self):
        with patch.object(os, "replace", side_effect=OSError):
            with self.assertRaises(OSError):
                self.change()
        self.assertEqual(self.file.read_bytes(), BASE)
        self.assertEqual(list(self.folder.iterdir()), [self.file])

    def test_new_file_locked_during_replacement(self):
        replace = os.replace

        def verify_lock(src, dest):
            replace(src, dest)
            with self.assertRaises(BlockingIOError):
                self.change("unblock")

        with patch.object(os, "replace", side_effect=verify_lock):
            self.assertTrue(self.change())
        self.assertTrue(self.change("unblock"))

    def test_cleanup_failure_preserves_original_error(self):
        with patch.object(os, "replace", side_effect=OSError("initial")), \
                patch.object(Path, "rmdir", side_effect=OSError("cleanup")), \
                contextlib.redirect_stderr(self.out):
            with self.assertRaisesRegex(OSError, "initial"):
                self.change()
        self.assertEqual(self.file.read_bytes(), BASE)
        self.assertIn("cleanup", self.out.getvalue())

    def test_interruption_after_replace_keeps_backup(self):
        replace = os.replace

        def interrupted(src, dest):
            replace(src, dest)
            raise KeyboardInterrupt

        with patch.object(os, "replace", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.change()
        self.assertEqual(self.file.read_bytes(), BASE + control.BLOCK)
        copies = list(self.folder.glob("*/hosts.before"))
        self.assertEqual(len(copies), 1)
        self.assertEqual(copies[0].read_bytes(), BASE)

    def test_size_limit_and_wrong_owner(self):
        with patch.object(control, "LIMIT", len(BASE)):
            with self.assertRaises(control.Refuse):
                self.change()
            with self.assertRaises(control.Refuse):
                control.plan(BASE + b"\n", False)
        with self.assertRaises(control.Refuse):
            control.read_source(self.file, os.geteuid() + 1)
        self.assertEqual(self.file.read_bytes(), BASE)

    def test_unblock_preview_and_absent_status(self):
        self.change("status", False)
        self.assertNotIn("verify", self.out.getvalue())
        self.change()
        self.assertFalse(self.change("unblock", False))
        self.assertIn("Would remove", self.out.getvalue())
        self.assertEqual(self.file.read_bytes(), BASE + control.BLOCK)

    def test_verify_only_resolves_targets(self):
        def addresses(host, port, **kwargs):
            return [(None, None, None, None, (ip, port)) for ip in ("0.0.0.0", "::")]

        with patch.object(socket, "getaddrinfo", side_effect=addresses) as resolve:
            self.assertEqual(self.cli("verify"), 0)
            self.assertEqual([c.args[0] for c in resolve.call_args_list], list(TARGETS))
        with patch.object(socket, "getaddrinfo", side_effect=socket.gaierror):
            self.assertEqual(self.cli("verify"), 1)
            self.assertIn("lookup failed", self.out.getvalue())
        with patch.object(socket, "getaddrinfo", return_value=addresses("", 443)[:1]):
            self.assertEqual(self.cli("verify"), 1)
            self.assertIn("IPv4 override only", self.out.getvalue())
        with patch.object(socket, "getaddrinfo", return_value=addresses("", 443)[1:]):
            self.assertEqual(self.cli("verify"), 1)
            self.assertIn("IPv6 override only", self.out.getvalue())
        mixed = addresses("", 443) + [(None, None, None, None, ("private-canary", 443))]
        with patch.object(socket, "getaddrinfo", return_value=mixed):
            self.assertEqual(self.cli("verify"), 1)
            self.assertIn("unexpected addresses", self.out.getvalue())
            self.assertNotIn("private-canary", self.out.getvalue())

    def test_apply_requires_explicit_action_and_privileges(self):
        flags = type("Flags", (), dict(isolated=1, no_site=1))
        with patch.object(sys, "flags", flags), patch.object(sys, "dont_write_bytecode", True), \
                patch.object(os, "geteuid", return_value=501):
            for args in (("--apply",), ("status", "--apply"), ("verify", "--apply"),
                         ("block", "--apply"), ("unblock", "--apply"),
                         ("block", "--file", "private-canary")):
                with self.assertRaises(SystemExit) as ex:
                    self.cli(*args)
                self.assertEqual(ex.exception.code, 2)
        self.assertIn("administrator command", self.out.getvalue())
        self.assertEqual(list(self.folder.iterdir()), [self.file])
        self.assertEqual(self.file.read_bytes(), BASE)
        self.assertNotIn("private-canary", self.out.getvalue())

    def test_privileged_mode_requires_isolation(self):
        flags = type("Flags", (), dict(isolated=0, no_site=0))
        with patch.object(sys, "flags", flags), patch.object(os, "geteuid", return_value=0), \
                patch.object(control, "change") as change:
            with self.assertRaises(SystemExit) as ex:
                self.cli("block", "--apply")
            self.assertEqual(ex.exception.code, 2)
            change.assert_not_called()

    def test_flush_only_after_completed_write(self):
        flags = type("Flags", (), dict(isolated=1, no_site=1))
        with patch.object(sys, "flags", flags), patch.object(sys, "dont_write_bytecode", True), \
                patch.object(os, "geteuid", return_value=0), \
                patch.object(control, "change") as change, patch.object(subprocess, "run") as run:
            change.return_value = False
            self.assertEqual(self.cli("block", "--apply"), 0)
            run.assert_not_called()
            change.return_value = True
            self.assertEqual(self.cli("unblock", "--apply"), 0)
            self.assertEqual(run.call_args.args[0], ["/usr/bin/dscacheutil", "-flushcache"])
            self.assertIn("hosts.py status", self.out.getvalue())
            self.assertNotIn("hosts.py verify", self.out.getvalue())
            run.side_effect = OSError
            self.assertEqual(self.cli("block", "--apply"), 1)
            self.assertIn("cache refresh failed", self.out.getvalue())


if __name__ == "__main__":
    unittest.main()
