"""Optional macOS hosts-file control. Separate from the read-only HTTP cache scanner."""
import sys

if sys.platform != "darwin":
    print("This tool supports macOS only.", file=sys.stderr)
    sys.exit(2)

import argparse
import fcntl
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile

HOSTS = Path("/private/etc/hosts")
DOMAINS = ("s-cdn.anthropic.com", "a-api.anthropic.com", "a-cdn.anthropic.com")
BEGIN = b"# BEGIN Claude privacy - exact hosts"
END = b"# END Claude privacy - exact hosts"
ROWS = b"".join(f"0.0.0.0 {host}\n:: {host}\n".encode("ascii") for host in DOMAINS)
# Include our separator so rollback works even when the original lacks a newline.
BLOCK = b"\n" + BEGIN + b"\n" + ROWS + END + b"\n"
LIMIT = 16 * 1024 * 1024
SYSTEM_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


class Refuse(Exception):
    """Only fixed, non-sensitive messages may be used here."""


def without_block(data):
    """Return the untouched surrounding data, rejecting conflicting aliases and markers."""
    if b"\0" in data or len(data) > LIMIT:
        raise Refuse("Unsupported hosts file. No changes made.")
    prefix, marker, suffix = data.partition(BLOCK)
    # If the original lacked a newline, our first newline now also separates
    # the previous record from anything added after the block. Keep it then.
    if marker and prefix and suffix and not prefix.endswith(b"\n"):
        prefix += b"\n"
    other = prefix + suffix
    targets = {s.encode("ascii") for s in DOMAINS}
    for line in other.splitlines():
        if b"claude privacy - exact hosts" in line.lower():
            raise Refuse("Duplicate or modified block. Review the hosts file manually.")
        fields = line.split(b"#", 1)[0].lower().split()
        if any(token.rstrip(b".") in targets for token in fields):
            raise Refuse("A target already has an unmanaged entry. Resolve it manually.")
    return other


def plan(data, enable):
    original = without_block(data)
    if (original != data) == enable:
        return data
    changed = data + BLOCK if enable else original
    if len(changed) > LIMIT:
        raise Refuse("The change would exceed the size limit.")
    return changed


def read_source(path, owner):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise Refuse("Expected a regular hosts file. No changes made.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or info.st_mode & 0o7022 or getattr(info, "st_flags", 0)):
            raise Refuse("Unsafe or nonstandard hosts file. Review it manually.")
        return stream
    except BaseException:
        stream.close()
        raise


def signature(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)


def sync_directory(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install(path, source, before, after):
    """Called under lock. Keep the original in a private, same-volume directory."""
    info = os.fstat(source.fileno())
    snapshot = signature(info)
    folder = Path(tempfile.mkdtemp(prefix=".claude-cache-audit-", dir=path.parent))
    backup = folder / "hosts.before"
    staged = folder / "hosts.new"
    replaced = False
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(backup, flags, 0o600), "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(before)
            out.flush()
            os.fsync(out.fileno())
        if backup.read_bytes() != before:
            raise Refuse("Backup verification failed. No changes made.")
        sync_directory(folder)
        sync_directory(path.parent)
        if signature(path.lstat()) != snapshot:
            raise Refuse("Hosts file changed during backup. Retry after review.")
        # Request macOS metadata preservation and independently check owner and mode.
        subprocess.run(["/bin/cp", "-p", str(path), str(staged)], check=True,
                       env=SYSTEM_ENV, stdin=subprocess.DEVNULL, capture_output=True)
        with staged.open("r+b") as out:
            if out.read(LIMIT + 1) != before:
                raise Refuse("File changed while copying. Retry after review.")
            out.seek(0)
            out.write(after)
            out.truncate()
            out.flush()
            os.fsync(out.fileno())
        if (signature(staged.lstat())[2:5] != snapshot[2:5]
                or staged.read_bytes() != after):
            raise Refuse("Staged file verification failed. No changes made.")
        source.seek(0)
        if source.read(LIMIT + 1) != before or signature(path.lstat()) != snapshot:
            raise Refuse("Hosts file changed during preparation. Retry after review.")
        # Keep both inodes locked until the new contents have been checked.
        with staged.open("rb") as replacement:
            fcntl.flock(replacement, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.replace(staged, path)
            replaced = True
            sync_directory(path.parent)
            with read_source(path, info.st_uid) as current:
                if current.read(LIMIT + 1) != after:
                    raise Refuse("The file changed after replacement. Check the backup and current file.")
    finally:
        try:
            staged.unlink(missing_ok=True)
            # An interrupted rename may have succeeded before replaced was set.
            if not replaced and os.path.samestat(path.lstat(), info):
                backup.unlink(missing_ok=True)
                folder.rmdir()
            else:
                print("Private backup:", backup, flush=True)
        except OSError:
            print("Private cleanup incomplete. Check backup location:", backup, file=sys.stderr)


def change(path, action, apply, owner):
    if action not in ("block", "unblock", "status"):
        raise Refuse("Unknown action. No changes made.")
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner or parent.st_mode & 0o022:
        raise Refuse("Unsafe parent directory. No changes made.")
    with read_source(path, owner) as source:
        if apply:
            fcntl.flock(source, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = source.read(LIMIT + 1)
        if action == "status":
            if without_block(before) == before:
                print("Managed hosts block is absent.")
            else:
                print("Managed hosts block is present. Use verify to check resolution.")
            return False
        after = plan(before, action == "block")
        if after == before:
            print("Already in the requested state. No changes made.")
            return False
        if not apply:
            print("Preview only. Would", "add" if action == "block" else "remove",
                  "these exact entries for all users of this Mac.")
            print(BLOCK.decode("ascii").strip())
            return False
        install(path, source, before, after)
        return True


def verify():
    """Ask the local resolver. No application connections or cache access."""
    ok = True
    for host in DOMAINS:
        try:
            answers = {row[4][0] for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        except socket.gaierror:
            answers = set()
        if answers == {"0.0.0.0", "::"}:
            print(host, "both overrides confirmed")
            continue
        ok = False
        if not answers:
            print(host, "lookup failed")
        elif answers == {"0.0.0.0"}:
            print(host, "IPv4 override only")
        elif answers == {"::"}:
            print(host, "IPv6 override only")
        else:
            print(host, "unexpected addresses returned")
    return 0 if ok else 1


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See hosts.py --help.\n")


def main():
    parser = QuietParser(prog="hosts.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("action", nargs="?", default="status",
                        choices=("status", "verify", "block", "unblock"),
                        help="status reads the file, verify performs lookups, block/unblock preview")
    parser.add_argument("--apply", action="store_true",
                        help="write the exact block or remove it, with an administrator backup")
    args = parser.parse_args()
    if args.apply:
        if args.action not in ("block", "unblock"):
            parser.exit(2, "--apply requires block or unblock.\n")
        if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
            parser.exit(2, "Use /usr/bin/python3 -I -B -S as described in the README.\n")
        if os.geteuid() != 0:
            parser.exit(2, "Use the administrator command in the README after reviewing the preview.\n")
    if args.action == "verify":
        return verify()
    if change(HOSTS, args.action, args.apply, 0):
        print("Hosts file updated and verified.")
        try:
            subprocess.run(["/usr/bin/dscacheutil", "-flushcache"], check=True,
                           env=SYSTEM_ENV, stdin=subprocess.DEVNULL, capture_output=True)
        except (OSError, subprocess.CalledProcessError):
            print("File changed, but cache refresh failed. Check resolution.", file=sys.stderr)
            return 1
        check = "verify" if args.action == "block" else "status"
        print(f"Cache flush requested. Check the result with hosts.py {check}.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refuse as error:
        sys.exit(str(error))
    except BlockingIOError:
        sys.exit("The hosts file is busy. Wait for the other editor to finish.")
    except (OSError, subprocess.CalledProcessError):
        sys.exit("Operation failed. Review the hosts file and its permissions before retrying.")
    except KeyboardInterrupt:
        sys.exit(130)
