"""Read macOS Chromium HTTP caches and return aggregate counts only. Python 3.9.2+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from urllib.parse import parse_qs, urlsplit
import zlib

if os.name != "posix" or sys.version_info < (3, 9, 2):
    sys.exit("This tool requires macOS with Python 3.9.2 or newer.")

HOST = "s-cdn.anthropic.com"
FIELDS = frozenset(("t", "u", "uu", "S", "ua", "bk"))
SITE = re.compile(rb"(?:null|file://|[a-z][a-z0-9+.-]*://"
                  rb"(?:[a-z0-9_.-]+|\[[0-9a-f:]+\])(?::\d+)?)", re.I)
CACHES = frozenset(("Cache", "Cache.noindex"))
SKIP = frozenset(("Local Storage", "IndexedDB", "Session Storage", "File System",
                  "Code Cache", "GPUCache", "Service Worker", "WebStorage"))
TITLES = frozenset((
    "Claude", "Scheduled tasks - Claude", "New session - Claude",
    "New project - Claude", "Projects - Claude", "Artifacts - Claude",
    "Sign in or create an account | Claude.ai",
))
HEADER = struct.Struct("<QII8x")
TRAILER = struct.Struct("<QIII4x")
START = 0xfcfb6d1ba7725c30
END = 0xf4fa6f45970d41d8
MAX_KEY = 1024 * 1024
MAX_RECORD = 16 * 1024 * 1024
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
LABELS = {
    "directories": "Cache directories read",
    "entries": "Cache files examined",
    "unreadable": "Unreadable or unsupported entries",
    "directory_errors": "Directory errors",
    "skipped": "Unsupported cache files or skipped directory links",
    "host_keys": "All keys naming s-cdn.anthropic.com",
    "scripts": "  Known script paths on that host",
    "candidates": "Page-view candidates",
    "other_hosts": "  Candidates on a different host",
    "unverified": "  Candidates without a matching response",
    "matched": "  Candidates with a checked 200 and 1x1 GIF signature",
    "matched_other_hosts": "    On a different host, attribution uncertain",
    "chat_paths": "    With a conversation path",
    "other_titles": "    With an unfamiliar or blank title",
    "without_ui": "    With a missing or empty ui field",
    "repeated_ui": "    Sharing a nonempty ui value with another match",
}


def status_200(meta):
    """Read the first response header in HttpResponseInfo v3's Pickle."""
    size, flags = struct.unpack_from("<II", meta)
    if size != len(meta) - 4 or flags & 255 != 3:
        return False
    offset = 8
    extra = 0
    if flags & (1 << 31):
        extra, = struct.unpack_from("<I", meta, offset)
        offset += 4
    offset += 16  # request time and response time
    if extra & 4:
        offset += 8  # original response time
    length, = struct.unpack_from("<I", meta, offset)
    offset += 4
    if not 0 < length <= len(meta) - offset:
        return False
    raw = meta[offset:offset + length]
    return bool(b"\0" in raw and re.match(rb"HTTP/\d+(?:\.\d+)? 200[ \x00]", raw))


def checked_response(stream, key):
    """Check the two stream CRCs, key digest, status and GIF markers."""
    size = stream.seek(0, os.SEEK_END)
    if not 104 + len(key) <= size <= MAX_RECORD:
        return False
    stream.seek(-24, os.SEEK_END)
    marker, flags, crc, length = TRAILER.unpack(stream.read(24))
    if marker != END or flags != 3:
        return False
    # header | key | body | body trailer | metadata | key SHA-256 | metadata trailer
    body_size = size - 104 - length - len(key)
    if body_size < 14:
        return False
    stream.seek(24 + len(key))
    body = stream.read(body_size)
    marker, flags, body_crc, _ = TRAILER.unpack(stream.read(24))
    meta = stream.read(length)
    return (marker == END and flags == 1 and len(body) == body_size
            and len(meta) == length and zlib.crc32(body) == body_crc
            and zlib.crc32(meta) == crc and stream.read(32) == hashlib.sha256(key).digest()
            and body[:6] in (b"GIF87a", b"GIF89a")
            and body[6:10] == b"\x01\x00\x01\x00" and body.endswith(b";")
            and status_200(meta))


def parse_url(raw):
    if re.search(r"[\x00-\x20\x7f]", raw) or "\\" in re.split("[?#]", raw, maxsplit=1)[0]:
        raise ValueError
    url = urlsplit(raw)
    if (url.scheme not in ("http", "https") or not url.hostname
            or url.username is not None or url.port == 0):
        raise ValueError
    return url, url.hostname.lower().removesuffix(".")


def request_url(key):
    # Chromium HttpCache::GenerateCacheKey puts the upload ID second.
    if not re.match(rb"^[01]/-?\d{1,20}/", key):
        raise ValueError
    raw = key.split(b"/", 2)[2]
    if raw.startswith(b"_dk_"):
        # Top site, frame site, optional network partition number, request URL.
        # A stray space in a nested URL must never promote it to the target.
        parts = raw[4:].split(b" ", 4)
        if len(parts) not in (3, 4) or (len(parts) == 4 and not parts[2].isdigit()):
            raise ValueError
        top = parts[0].removeprefix(b"s_").removeprefix(b"cn_")
        if not SITE.fullmatch(top) or not SITE.fullmatch(parts[1]):
            raise ValueError
        raw = parts[-1]
    return parse_url(raw.decode("ascii"))


def inspect(stream, counts, seen):
    header = stream.read(HEADER.size)
    magic, version, length = HEADER.unpack(header)
    if magic != START or version != 5 or not 0 < length <= MAX_KEY:
        raise ValueError
    key = stream.read(length)
    if len(key) != length:
        raise ValueError
    target, host = request_url(key)
    if host == HOST:
        counts["host_keys"] += 1
        if re.fullmatch(r"/(?:s\.js|js/s-\d+\.js)", target.path):
            counts["scripts"] += 1
            return
    if not target.query:
        return
    q = parse_qs(target.query, keep_blank_values=True, max_num_fields=1024)
    if not FIELDS.issubset(q):
        return
    if any(len(q[k]) != 1 for k in FIELDS) or len(q.get("ui", ())) > 1:
        raise ValueError
    page, site = parse_url(q["u"][0])
    if not any(site == d or site.endswith("." + d)
               for d in ("claude.ai", "claude.com", "anthropic.com")):
        return
    counts["candidates"] += 1
    counts["other_hosts"] += int(host != HOST)
    try:
        valid = checked_response(stream, key)
    except (OSError, struct.error, ValueError):
        valid = False
    if not valid:
        counts["unverified"] += 1
        return
    counts["matched"] += 1
    counts["matched_other_hosts"] += int(host != HOST)
    counts["chat_paths"] += int(bool(re.match(
        r"^/(?:chats?|conversations?)/[^/]+", page.path)))
    counts["other_titles"] += int(q["t"][0] not in TITLES)
    # Ephemeral equality check only. Never read account files or print identifiers.
    user = q.get("ui", [""])[0]
    if user:
        digest = hashlib.sha256(host.encode() + b"\0" + user.encode()).digest()
        prior = seen.get(digest, 0)
        counts["repeated_ui"] += 2 if prior == 1 else int(prior > 1)
        seen[digest] = prior + 1
    else:
        counts["without_ui"] += 1


def paired(fd, name):
    """A sparse or secondary stream has its request key in its _0 sibling."""
    try:
        info = os.stat(name[:-1] + "0", dir_fd=fd, follow_symlinks=False)
        return stat.S_ISREG(info.st_mode)
    except OSError:
        return False


def cache_files(fd, counts, seen, parent=False):
    with os.scandir(fd) as entries:
        counted = not parent
        counts["directories"] += int(counted)
        for item in entries:
            if parent and item.name == "Cache_Data":
                try:
                    child = os.open(item.name, DIRECTORY, dir_fd=fd)
                    try:
                        cache_files(child, counts, seen)
                    finally:
                        os.close(child)
                except OSError:
                    counts["directory_errors"] += 1
                continue
            if re.fullmatch(r"(?:data_[0-3]|f_[0-9a-f]{6,8}|.*\.(?:db|sqlite3?))", item.name):
                counts["skipped"] += 1
            if re.fullmatch(r"[0-9a-f]{16}_[1s]", item.name) and not paired(fd, item.name):
                counts["skipped"] += 1
            if not re.fullmatch(r"[0-9a-f]{16}_0", item.name):
                continue
            if not counted:
                counts["directories"] += 1
                counted = True
            counts["entries"] += 1
            try:
                if not item.is_file(follow_symlinks=False):
                    raise ValueError
                with os.fdopen(os.open(item.name, FILE, dir_fd=fd), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError
                    inspect(stream, counts, seen)
            except (ValueError, OSError, struct.error, OverflowError):
                counts["unreadable"] += 1


def cache_alias(fd, name):
    # A common macOS alias has a real sibling that we already scan separately.
    if name == "Cache" and os.readlink(name, dir_fd=fd) == "Cache.noindex":
        return stat.S_ISDIR(os.stat("Cache.noindex", dir_fd=fd, follow_symlinks=False).st_mode)
    return False


def descend(fd, scope, counts, seen, depth=0):
    """Walk only profile and storage locations. Do not follow symlinks."""
    if depth >= 12:
        counts["directory_errors"] += 1
        return
    with os.scandir(fd) as entries:
        for item in entries:
            name = item.name
            if name in SKIP:
                continue
            if scope == "Chrome" and depth == 0:
                if not re.fullmatch(r"Default|Profile \d+", name):
                    continue
            elif depth == (1 if scope == "Chrome" else 0):
                if name not in ("Cache", "Cache.noindex", "Partitions", "Storage"):
                    continue
            try:
                if item.is_symlink():
                    if not cache_alias(fd, name):
                        counts["skipped"] += 1
                    continue
                if not item.is_dir(follow_symlinks=False):
                    continue
                child = os.open(name, DIRECTORY, dir_fd=fd)
                try:
                    if name in CACHES or name == "Cache_Data":
                        cache_files(child, counts, seen, parent=name in CACHES)
                    else:
                        descend(child, scope, counts, seen, depth + 1)
                finally:
                    os.close(child)
            except OSError:
                counts["directory_errors"] += 1


def scan(root, scope="Selected directory"):
    counts = dict.fromkeys(LABELS, 0)
    seen = {}
    try:
        fd = os.open(root, DIRECTORY)
        try:
            if scope == "Selected directory":
                cache_files(fd, counts, seen)
            else:
                descend(fd, scope, counts, seen)
        finally:
            os.close(fd)
    except OSError:
        counts["directory_errors"] += 1
    if counts["skipped"]:
        counts["coverage"] = "partial"
    elif not counts["entries"]:
        counts["coverage"] = "missing"
    elif counts["unreadable"] or counts["directory_errors"] or counts["unverified"]:
        counts["coverage"] = "partial"
    else:
        counts["coverage"] = "read"
    return counts


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See --help.\n")


def main():
    cli = QuietParser(prog="audit.py", description=__doc__, allow_abbrev=False)
    choices = cli.add_mutually_exclusive_group()
    choices.add_argument("--chrome", action="store_true",
                         help="also scan local Google Chrome HTTP caches on macOS")
    choices.add_argument("--cache-dir", metavar="DIR",
                         help="only scan one directory containing Chromium *_0 entries")
    cli.add_argument("--json", action="store_true", help="print aggregate counts as JSON")
    args = cli.parse_args()
    if args.cache_dir is not None:
        if not args.cache_dir.strip():
            cli.error("Empty directory")
        sources = {"Selected directory": Path(args.cache_dir)}
    else:
        library = Path.home() / "Library"
        sources = {"Claude Desktop": library / "Application Support/Claude"}
        if args.chrome:
            sources["Chrome"] = library / "Caches/Google/Chrome"
    report = {label: scan(path, label) for label, path in sources.items()}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for label, row in report.items():
            print(f"{label}   |   coverage {row['coverage']}")
            for key, caption in LABELS.items():
                print(f"{row[key]:6}  {caption}")
        print("Counts describe stored entries only. Zero matches cannot rule out transmission.")
    return 2 if any(row["coverage"] != "read" for row in report.values()) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception:
        sys.exit("Scan stopped. No reliable result.")
