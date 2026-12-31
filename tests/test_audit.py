"""All samples are generated locally. No access to a real profile is needed."""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
import zlib

spec = importlib.util.spec_from_file_location(
    "audit", Path(__file__).resolve().parents[1] / "audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

# Hand-built, single-pixel GIF and synthetic v3 response metadata.
PIXEL = (b"GIF89a\x01\0\x01\0\x80\0\0" + b"\0" * 6
         + b",\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;")
SITE = "https://claude.ai/"
TARGET = "https://s-cdn.anthropic.com/"
KEY = "1/0/"
PRIVATE = "synthetic-private-canary"


def url(host=TARGET, page=SITE, title="Claude", user=PRIVATE):
    return host + "pixel?" + urlencode(dict(
        t=title, u=page, ui=user, uu="example", S="session", ua="client", bk="key"))


def record(address, body=PIXEL, status=b"200 OK", extended=True, prefix=KEY):
    key = (prefix + address).encode()
    headers = b"HTTP/1.1 " + status + b"\0Content-Type: image/gif\0\0"
    flags = struct.pack("<II", 0x80000003, 4) if extended else struct.pack("<I", 3)
    payload = (flags + bytes(24 if extended else 16)
               + struct.pack("<I", len(headers)) + headers + bytes(-len(headers) % 4))
    meta = struct.pack("<I", len(payload)) + payload
    start = struct.pack("<QII8x", 0xfcfb6d1ba7725c30, 5, len(key))
    end = 0xf4fa6f45970d41d8
    return (start + key + body + struct.pack("<QIII4x", end, 1, zlib.crc32(body), 0)
            + meta + hashlib.sha256(key).digest()
            + struct.pack("<QIII4x", end, 3, zlib.crc32(meta), len(meta)))


def run_cli(*args):
    output = io.StringIO()
    with patch.object(sys, "argv", ["audit.py", *args]), \
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        try:
            code = audit.main()
        except SystemExit as exc:
            code = exc.code
    return code, output.getvalue()


class CacheTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / PRIVATE
        self.directory.mkdir()
        self.serial = 0

    def add(self, blob, folder=None):
        self.serial += 1
        path = (folder or self.directory) / f"{self.serial:016x}_0"
        path.write_bytes(blob)
        return path

    def check(self, **values):
        report = audit.scan(self.directory)
        for name, expected in values.items():
            self.assertEqual(report[name], expected, name)

    def test_script_only(self):
        for suffix in ("s.js", "js/s-123.js?x=1"):
            self.add(record(TARGET + suffix, body=b"unused"))
        self.add(record("https://s-cdn.anthropic.com.example.org/s.js"))
        self.check(host_keys=2, scripts=2, candidates=0, matched=0, coverage="read")

    def test_partition_and_secondary_host(self):
        self.add(record(url(), extended=False))
        self.add(record(url(host="https://other.example/", title=PRIVATE,
                            page=SITE + "chat/sample"),
                        prefix="1/0/_dk_https://example.org https://example.org "))
        self.check(candidates=2, matched=2, chat_paths=1, other_hosts=1, matched_other_hosts=1,
                   other_titles=1, repeated_ui=0)

    def test_partitioned_key_boundaries(self):
        for prefix in ("_dk_https://example.org ",
                       "_dk_https://example.org https://example.org https://outer.example/?q=x ",
                       "_dk_https://example.org/bad https://example.org "):
            self.add(record(url(), prefix=KEY + prefix))
        self.add(record(url(), prefix="0/12/_dk_s_https://example.org https://example.org 2 "))
        self.check(matched=1, candidates=1, host_keys=1, unreadable=3)

    def test_query_backslash_and_route_boundaries(self):
        self.add(record(url(page=SITE + r"docs/chat/overview?q=a\b")))
        self.add(record(url() + r"&extra=a\b"))
        self.add(record(url(page=r"https://claude.ai\@example.org/")))
        self.add(record(url().replace("pixel?", "s.js?")))
        self.check(unreadable=1, matched=2, chat_paths=0, scripts=1)

    def test_code_sessions_are_conversations_even_before_login(self):
        for path in ("code/session_01Demo-z?view=1", "code/session_test_2/#details"):
            address = url(page=SITE + path, user="").replace("&ui=", "")
            self.add(record(address))
        self.add(record(url(page=SITE + "chat/demo")))
        self.add(record(url(page=SITE + "conversations/demo")))
        self.check(matched=4, chat_paths=4, code_paths=2, without_ui=2, other_titles=0)

    def test_code_session_boundaries(self):
        for path in ("code", "code/new", "code/session_", "code/session_/demo",
                     "code/session_a.fake", "docs/code/session_a", "?next=/code/session_a",
                     "#/code/session_a", "code/session_a%2Fmore"):
            self.add(record(url(page=SITE + path)))
        self.add(record(url(page=SITE + "code/session_fake"), status=b"404"))
        self.check(matched=9, chat_paths=0, code_paths=0, unverified=1)

    def test_unknown_path_and_changed_fields(self):
        self.add(record(TARGET + "new-format?newField=example"))
        self.add(record("https://example.org/?ref=" + TARGET))
        self.check(host_keys=1, scripts=0, candidates=0, matched=0)

    def test_pages_and_nested_urls(self):
        self.add(record(url(page="https://claude.ai.example.org/chat/1")))
        self.add(record(url(page="https://notclaude.ai/")))
        self.add(record("https://example.org/redirect/" + TARGET + "s.js"))
        self.add(record("https://assets-proxy.anthropic.com/s.js"))
        self.add(record(url(page="https://app.claude.ai/conversations/demo", title="")))
        self.check(candidates=1, matched=1, chat_paths=1, other_titles=1, scripts=0)

    def test_userinfo_and_duplicate_fields(self):
        self.add(record(url(host=TARGET.rstrip("/") + "@example.org/")))
        self.add(record(url() + "&u=more"))
        self.add(record(url() + "&ui=more"))
        self.check(matched=0, unreadable=3, coverage="partial")

    def test_empty_and_distinct_ids(self):
        for user in ("", "", "one", "two", "two", "two"):
            self.add(record(url(user=user)))
        self.check(matched=6, repeated_ui=3)

    def test_login_before_ui_is_set(self):
        address = url(page=SITE + "login", user="").replace("&ui=", "")
        self.add(record(address))
        self.add(record(url()))
        self.check(matched=2, without_ui=1, repeated_ui=0, coverage="read")

    def test_device_count_is_unique_and_separate_from_repeated_accounts(self):
        for device, users in (("a", ("1", "1", "2", "3")), ("b", ("2", "1")),
                              ("c", ("3", "3")), ("", ("4", "5"))):
            for user in users:
                self.add(record(url(user=user).replace("uu=example", "uu=" + device)))
        self.check(matched=10, shared_devices=2, repeated_ui=8)

    def test_no_link_from_blank_ids_other_hosts_or_unverified_responses(self):
        self.add(record(url(user="1")))
        self.add(record(url(user="")))
        self.add(record(url(user="").replace("&ui=", "")))
        self.add(record(url(user="2", host="https://other.example/")))
        self.add(record(url(user="3"), status=b"403"))
        self.check(matched=4, shared_devices=0, repeated_ui=0, without_ui=2)

    def test_less_specific_queries(self):
        for key in ("u", "t", "S", "uu", "ua", "bk"):
            self.add(record(url().replace(key + "=", key + "_missing=", 1)))
        self.check(matched=0, candidates=0)

    def test_corruption(self):
        raw = record(url())
        for position in (raw.index(b"GIF89a") + 12, raw.index(b"Content-Type"),
                         raw.index(PRIVATE.encode()), len(raw) - 30, len(raw) - 24,
                         raw.index(b"GIF89a") + len(PIXEL), len(raw) - 8):
            broken = bytearray(raw)
            broken[position] ^= 1
            self.add(broken)
        self.add(raw[:-1])
        self.check(candidates=8, matched=0, unverified=8, coverage="partial")

    def test_wrong_response(self):
        for status in (b"403 No\0X-Decoy: HTTP/1.1 200 OK", b"2000", b"503"):
            self.add(record(url(), status=status))
        self.add(record(url(), body=PIXEL.replace(b"\x01", b"\x04")))
        self.add(record(url(), body=b"short"))
        self.check(candidates=5, matched=0, unverified=5)

    def test_reasonless_and_compressed_responses(self):
        self.add(record(url(), status=b"200"))
        self.add(record(url(), body=gzip.compress(PIXEL)))
        self.check(candidates=2, matched=1, unverified=1, coverage="partial")

    def test_missing_and_broken_inputs(self):
        self.check(entries=0, coverage="missing")
        raw = record(url())
        for broken in (b"", raw[:15], raw[:12] + b"\xff" * 4 + raw[16:],
                       raw[:8] + b"\x06" + raw[9:], record("https://[")):
            self.add(broken)
        self.check(unreadable=5, matched=0, coverage="partial")

    def test_links_and_pipes(self):
        original = self.add(record(url()), self.root)
        (self.directory / f"{2:016x}_0").symlink_to(original)
        os.mkfifo(self.directory / f"{3:016x}_0")
        os.link(original, self.directory / f"{4:016x}_0")
        self.check(unreadable=3, matched=0)
        link = self.root / "link"
        link.symlink_to(self.directory)
        report = audit.scan(link)
        self.assertEqual(report["directory_errors"], 1)
        self.assertEqual(report["coverage"], "partial")

    def test_missing_vs_denied(self):
        absent = audit.scan(self.directory / "absent")
        self.assertEqual(absent["coverage"], "missing")
        self.assertEqual(absent["directory_errors"], 0)
        for error in (PermissionError, NotADirectoryError):
            with patch.object(os, "open", side_effect=error):
                report = audit.scan(self.directory)
                self.assertEqual(report["directory_errors"], 1)
                self.assertEqual(report["coverage"], "partial")
        with patch.object(audit, "cache_files", side_effect=FileNotFoundError):
            self.assertEqual(audit.scan(self.directory)["coverage"], "partial")

    def test_unsupported_systems(self):
        import subprocess
        for script in ("audit.py", "hosts.py"):
            path = Path(audit.__file__).with_name(script)
            for platform in ("linux", "win32"):
                result = subprocess.run([sys.executable, "-IB", "-c",
                    "import runpy, sys; sys.platform=sys.argv[1]; runpy.run_path(sys.argv[2])",
                    platform, str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn("macOS", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse(result.stdout)

    def test_profile_scope(self):
        desktop = self.directory / "Cache.noindex" / "Cache_Data"
        desktop.mkdir(parents=True)
        self.add(record(url()), desktop)
        (self.directory / "Cache").symlink_to("Cache.noindex")
        chrome = self.directory / "Profile 1/Storage/ext/demo/def/Cache/Cache_Data"
        chrome.mkdir(parents=True)
        self.add(record(url()), chrome)
        chrome2 = self.directory / "Default/Cache/Cache_Data"
        chrome2.mkdir(parents=True)
        self.add(record(url()), chrome2)
        self.assertEqual(audit.scan(self.directory, "Claude Desktop")["entries"], 1)
        self.assertEqual(audit.scan(self.directory, "Claude Desktop")["coverage"], "read")
        self.assertEqual(audit.scan(self.directory, "Chrome")["entries"], 2)

    def test_browser_opt_in_and_isolation(self):
        browsers = {"Chrome": "Google/Chrome", "Helium": "net.imput.helium",
                    "Edge": "Microsoft Edge", "Brave": "BraveSoftware/Brave-Browser",
                    "Chromium": "Chromium"}
        desktop = self.root / "Library/Application Support/Claude/Cache"
        desktop.mkdir(parents=True)
        self.add(record(url()), desktop)
        for browser, path in browsers.items():
            for profile in ("Default", "Profile 2", "Other"):
                folder = self.root / "Library/Caches" / path / profile / "Cache/Cache_Data"
                folder.mkdir(parents=True)
                self.add(record(url(user=browser)), folder)
        with patch.object(audit.Path, "home", return_value=self.root):
            code, output = run_cli("--json")
            self.assertEqual(code, 0)
            self.assertEqual(list(json.loads(output)), ["Claude Desktop"])
            code, output = run_cli("--json", "--helium", "--edge", "--brave",
                                   "--chrome", "--chromium", "--helium")
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertEqual(set(report), {"Claude Desktop", *browsers})
        for browser in browsers:
            self.assertEqual(report[browser]["matched"], 2)
            self.assertEqual(report[browser]["shared_devices"], 0)
            self.assertEqual(report[browser]["repeated_ui"], 2)

    def test_compare_names_only_for_checked_sift_entries(self):
        older = self.root / "earlier"
        older.mkdir()
        self.add(record(url(user="a") + "&removed=1&same=1"), older)
        self.add(record(url(user="b") + "&same=2&" + PRIVATE + "=3"))
        self.add(record(url(user="b") + "&same=4"))
        self.add(record(url(host="https://example.org/") + "&ignored=1"))
        args = ("--cache-dir", str(self.directory), "--compare-fields", str(older))
        for flags in ((), ("--json",)):
            code, output = run_cli(*args, *flags)
            self.assertEqual(code, 0)
            self.assertNotIn(PRIVATE, output)
            self.assertNotIn(str(self.root), output)
            self.assertNotIn(hashlib.sha256(PRIVATE.encode()).hexdigest(), output)
            if flags:
                result = json.loads(output)
                self.assertEqual(result["Field comparison"],
                                 {"added": 1, "removed": 1, "common": 8})
                self.assertEqual(result["Selected directory"]["shared_devices"], 0)
            else:
                self.assertIn("added 1   removed 1   common 8", output)

    def test_comparison_requires_both_sources_and_verified_evidence(self):
        earlier = self.root / "before"
        self.add(record(url()))
        args = ("--compare-fields", str(earlier), "--cache-dir", str(self.directory))
        for state in ("missing", "empty", "script", "partial"):
            if state == "empty":
                earlier.mkdir()
            if state == "script":
                self.add(record(TARGET + "js/s-122.js"), earlier)
            if state == "partial":
                self.add(record(url()), earlier)
                self.add(record(url(), status=b"404"), earlier)
            code, output = run_cli(*args, "--json")
            self.assertEqual(code, 2)
            self.assertNotIn("Field comparison", json.loads(output))
            self.assertNotIn(str(earlier), output)

    def test_invalid_source_combinations_never_scan(self):
        for args in (("--helium", "--cache-dir", PRIVATE), ("--compare-fields", PRIVATE),
                     ("--cache-dir", PRIVATE, "--compare-fields", " ")):
            with patch.object(audit, "scan") as mocked:
                code, output = run_cli(*args)
                self.assertEqual(code, 2)
                self.assertNotIn(PRIVATE, output)
                mocked.assert_not_called()

    def test_mixed_cache_formats(self):
        cache = self.directory / "Cache"
        cache.mkdir()
        self.add(record(url()), cache)
        for name in ("data_0", "f_123456", "cache.sqlite", f"{6:016x}_s"):
            (cache / name).touch()
        report = audit.scan(self.directory, "Claude Desktop")
        self.assertEqual(report["matched"], 1)
        self.assertEqual(report["skipped"], 4)
        self.assertEqual(report["coverage"], "partial")

    def test_partial_and_unsupported_sources(self):
        (self.directory / "cache.db").touch()
        self.check(entries=0, skipped=1, coverage="partial")
        cache = self.directory / "Default/Cache"
        cache.mkdir(parents=True)
        self.add(record(url()), cache)
        (self.directory / "Profile 3").symlink_to(self.root)
        report = audit.scan(self.directory, "Chrome")
        self.assertEqual(report["matched"], 1)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["coverage"], "partial")

    def test_invalid_blank_selection(self):
        with patch.object(audit, "scan") as mocked:
            code, output = run_cli("--cache-dir", "")
            self.assertEqual(code, 2)
            mocked.assert_not_called()

    def test_read_only_output(self):
        raw = record(url(host="https://" + PRIVATE + ".example/",
                         page=SITE + "chat/" + PRIVATE, title=PRIVATE))
        path = self.add(raw)
        for args in ((), ("--json",)):
            code, output = run_cli("--cache-dir", str(self.directory), *args)
            self.assertEqual(code, 0)
            self.assertNotIn(PRIVATE, output)
            self.assertNotIn(str(self.root), output)
            if args:
                self.assertEqual(json.loads(output)["Selected directory"]["matched"], 1)
        self.assertEqual(list(self.directory.iterdir()), [path])
        self.assertEqual(path.read_bytes(), raw)

    def test_no_paths_on_failure(self):
        for args in (("--cache-dir", str(self.directory / PRIVATE)), ("--" + PRIVATE,)):
            code, output = run_cli(*args)
            self.assertEqual(code, 2)
            self.assertNotIn(PRIVATE, output)
            self.assertNotIn(str(self.root), output)


if __name__ == "__main__":
    unittest.main()
