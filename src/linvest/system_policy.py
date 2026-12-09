"""Installed M09-C source inventory and binary filesystem observation grammar."""

from __future__ import annotations

import itertools
import re
import stat
import struct
from collections.abc import Iterator
from dataclasses import dataclass

from . import live_sources as live
from .contract import Document, Rejected, require
from .live_framing import Span, spans

PROFILE_ID = "linux-system"
MAGIC = b"LINVSYS\x01"
SCAN_LIMIT = 128
NESTED_ENTRIES = 2
FILE_BYTES = 64 << 10
ENTRY_BYTES = 4 << 10
LOG_BYTES = 64 << 10
LOG_RECORDS = 256
JOURNAL_BYTES = 96 << 10
DIAGNOSTIC_BYTES = 4096
JOURNAL_SECONDS = 1.5
JOURNAL_PATH = "/usr/bin/journalctl"
JOURNAL_ARGS = (
    "--system",
    "--no-pager",
    "--since=-1h",
    "--until=now",
    "--lines=257",
    "--reverse",
    "--output=json",
    "--output-fields=MESSAGE,_COMM,SYSLOG_IDENTIFIER,_UID",
    "SYSLOG_FACILITY=4",
    "SYSLOG_FACILITY=10",
    "+",
    "_COMM=sshd",
    "+",
    "_COMM=sudo",
)
SOURCE_FORMAT = "linvest.linux-system-observations"
INCLUDE = re.compile(rb"(?im)^[ \t]*(?:[\#@]include(?:dir)?|include)[ \t]+")
MARKER = re.compile(rb"(?:x|NP|[!*]*)")
ACCESS = (*live.ACCESS_FAILURES, "field_unknown")


@dataclass(frozen=True)
class Source:
    path: str
    kind: str
    entries: int = 0

    def selector(self) -> Document:
        result: Document = {"path": self.path, "selection": self.kind}
        if self.entries:
            result.update(entry_limit=self.entries, scan_limit=SCAN_LIMIT)
        if self.kind in ("account", "config"):
            result.update(bytes=FILE_BYTES)
        elif self.kind == "auth-tail":
            result.update(
                bytes=LOG_BYTES, records=LOG_RECORDS, window="size-at-open suffix"
            )
        elif self.kind == "journal":
            result.update(
                arguments=list(JOURNAL_ARGS),
                stdout_bytes=JOURNAL_BYTES,
                stderr_bytes=DIAGNOSTIC_BYTES,
                records=LOG_RECORDS,
                deadline_ms=int(JOURNAL_SECONDS * 1000),
            )
        elif self.kind in (
            "sudoers.d",
            "cron.d",
            "unit",
            "drop-in",
            "sshd.d",
            "legacy",
        ):
            result.update(member_bytes=ENTRY_BYTES)
        if self.kind in ("legacy", "unit"):
            result.update(nested_entries=NESTED_ENTRIES, link_bytes=live.LINK_BYTES)
        return result


INVENTORY = {
    "accounts": (
        Source("/etc/passwd", "account"),
        Source("/etc/group", "account"),
        Source("/etc/nsswitch.conf", "config"),
    ),
    "privilege": (
        Source("/etc/sudoers", "config"),
        Source("/etc/sudoers.d", "sudoers.d", 16),
    ),
    "cron": (
        Source("/etc/crontab", "config"),
        Source("/etc/anacrontab", "config"),
        Source("/etc/cron.d", "cron.d", 16),
        *(
            Source("/etc/cron." + suffix, "membership", 12)
            for suffix in ("hourly", "daily", "weekly", "monthly")
        ),
        Source("/var/spool/cron/crontabs", "cron.d", 16),
        Source("/var/spool/cron", "cron.d", 16),
    ),
    "units": (
        Source("/etc/systemd/system", "unit", 10),
        Source("/run/systemd/system", "unit", 10),
        Source("/usr/lib/systemd/system", "unit", 12),
        Source("/lib", "legacy", 12),
    ),
    "ssh": (
        Source("/etc/ssh/sshd_config", "config"),
        Source("/etc/ssh/sshd_config.d", "sshd.d", 16),
        Source("/home", "own-homes", 8),
    ),
    "auth-files": (
        Source("/var/log/auth.log", "auth-tail"),
        Source("/var/log/secure", "auth-tail"),
    ),
    "auth-journal": (Source(JOURNAL_PATH, "journal"),),
}

SLOTS = {
    "system-accounts": ("accounts",),
    "system-privilege": ("privilege",),
    "system-cron": ("cron",),
    "system-units": ("units",),
    "system-ssh": ("ssh",),
    "system-auth": ("auth-files", "auth-journal"),
}
STOPS = (*live.ACCESS_FAILURES, "byte_limit", "record_limit", "resource_limit")
MAX_NEW_RECORDS = 295  # Installed inventory bound, also checked by the coordinator.
METADATA = struct.Struct("!H Q Q")  # relative path length, source offset, open size
STAMP = struct.Struct(
    "!QQIIIIQqq"
)  # dev, inode, mode, nlink, uid, gid, size, mtime, ctime
COUNT = struct.Struct("!H")
RESULT = struct.Struct("!iB")  # return code, flags
JOURNAL_TIMEOUT = 1
JOURNAL_STDOUT_LIMIT = 2
JOURNAL_STDERR_LIMIT = 4
JOURNAL_RECORD_LIMIT = 8
NO_STAMP = bytes(STAMP.size)


def component(name: bytes) -> bool:
    return (
        0 < len(name) <= 255
        and name not in (b".", b"..")
        and not re.search(rb"[/\x00]", name)
    )


def selected(source: Source, name: bytes) -> Source | None:
    if source.kind in ("sudoers.d", "cron.d", "sshd.d", "drop-in"):
        if source.kind in ("sshd.d", "drop-in"):
            return Source("", "member") if name.endswith(b".conf") else None
        # Keep directory membership for ignored names. Only conventional config
        # names are eligible for content. The spool's crontabs directory is a separate source.
        return Source(
            "",
            "member"
            if re.fullmatch(rb"[A-Za-z0-9_-]+", name) and name != b"crontabs"
            else "metadata",
        )
    if source.kind == "unit":
        if name.endswith((b".service", b".timer")):
            return Source("", "unit-member")
        if name in (b"service.d", b"timer.d") or name.endswith(
            (b".service.d", b".timer.d")
        ):
            return Source("", "drop-in", NESTED_ENTRIES)
        if name.endswith((b".wants", b".requires")):
            return Source("", "enablement", NESTED_ENTRIES)
        return None
    if source.kind == "enablement":
        return (
            Source("", "unit-link") if name.endswith((b".service", b".timer")) else None
        )
    if source.kind == "membership":
        return Source("", "metadata")
    if source.kind == "own-homes" and re.fullmatch(
        rb"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", name
    ):
        return Source("", "authorized-key-stat")
    return None


def account_issue(data: bytes, fields: int, *, incomplete: bool) -> str:
    """Minimal shape and legacy credential-field gate before framing."""
    lines = data.split(b"\n")
    for line in lines:
        if not line:
            continue
        parts = line.split(b":", 3)
        if len(parts) > 1 and MARKER.fullmatch(parts[1]) is None:
            return "field_unknown"
    # An unterminated final password field can be the prefix of a longer
    # credential, including when the initially pinned extent ends there.
    tail = lines[-1].split(b":", 2)
    if len(tail) == 2 and tail[1]:
        return "field_unknown"
    if incomplete:
        return ""
    return (
        "malformed_input"
        if any(
            b"\0" in line
            or len(parts := line.split(b":")) != fields
            or any(
                not re.fullmatch(rb"[0-9]{1,10}", field) or int(field) >= 2**32
                for field in parts[2 : 4 if fields == 7 else 3]
            )
            for line in lines
            if line
        )
        else ""
    )


def line_count(data: bytes) -> int:
    return data.count(b"\n") + bool(data and not data.endswith(b"\n"))


def members(raw: memoryview, source: Source) -> list[bytes]:
    names: list[bytes] = []
    pos = 0
    while pos < len(raw):
        require(
            pos + COUNT.size <= len(raw) and len(names) < source.entries,
            "system.members",
        )
        (size,) = COUNT.unpack_from(raw, pos)
        pos += COUNT.size
        name = bytes(raw[pos : pos + size])
        require(
            len(name) == size
            and component(name)
            and selected(source, name) is not None
            and (not names or names[-1] < name),
            "system.members",
        )
        names.append(name)
        pos += size
    return names


def file_extent(
    source: Source,
    start: int,
    size: int,
    data: bytes,
    reason: str,
    fixed: str,
) -> set[str]:
    kind = source.kind
    limit = (
        LOG_BYTES
        if kind == "auth-tail"
        else (FILE_BYTES if kind in ("account", "config") else ENTRY_BYTES)
    )
    require(len(data) <= limit and start + len(data) <= size, "system.extent")
    read_fail = reason in ("source_changed", "read_error")
    blocked = reason in ("permission_denied", "unsupported_source", "field_unknown")
    if blocked:
        require(
            start == 0
            and not data
            and (reason != "field_unknown" or kind == "account" and size >= 2),
            "system.extent",
        )
        return {reason}
    initial = max(0, size - limit) if kind == "auth-tail" else 0
    reasons = {reason} if reason else set()
    if kind == "auth-tail":
        require(
            (start == 0 and not data and read_fail)
            or start >= initial
            and line_count(data) <= LOG_RECORDS,
            "system.log",
        )
        if start > initial:
            require(line_count(data) == LOG_RECORDS, "system.log")
            reasons.add("record_limit")
        if initial:
            reasons.add("byte_limit")
    else:
        require(start == 0, "system.extent")
        if size > limit:
            reasons.add("byte_limit")
    if not read_fail:
        require(
            start + len(data) == (size if kind == "auth-tail" else min(size, limit)),
            "system.extent",
        )
    if kind == "account":
        basic = account_issue(
            data,
            7 if fixed == "/etc/passwd" else 4,
            incomplete=len(data) < size,
        )
        require(
            basic != "field_unknown"
            and (read_fail or (reason == "malformed_input") == bool(basic)),
            "system.account",
        )
    if (
        kind in ("config", "member")
        and fixed.startswith(("/etc/sudoers", "/etc/ssh/"))
        and INCLUDE.search(data)
    ):
        reasons.add("field_unknown")
    require(
        reason in ("", "source_changed", "read_error", "malformed_input")
        and (reason != "malformed_input" or kind == "account"),
        "system.reason",
    )
    return reasons


def file_observation(
    rows: Iterator[Span],
    source: Source,
    path: bytes,
    fixed: str,
    issues: set[str],
    parent: Span | None = None,
) -> bool:
    row = next(rows, None)
    if row is None:
        raise Rejected("system.missing")
    require(
        row.name == "source"
        and len(row.data) >= METADATA.size + 2 * STAMP.size
        and (parent is None or parent.mono <= row.mono <= row.until <= parent.until),
        "system.frame",
    )
    path_size, offset, size = METADATA.unpack_from(row.data)
    p = METADATA.size + 2 * STAMP.size
    before = STAMP.unpack_from(row.data, METADATA.size)
    after = STAMP.unpack_from(row.data, METADATA.size + STAMP.size)
    require(
        path_size == len(path)
        and bytes(row.data[p : p + path_size]) == path
        and p + path_size <= len(row.data),
        "system.path",
    )
    raw = row.data[p + path_size :]
    reason = row.reason
    if reason:
        issues.add(reason)
    mode = before[2]
    if not mode:
        require(
            not any(before)
            and not any(after)
            and not (offset or size or raw)
            and reason in live.ACCESS_FAILURES,
            "system.stat",
        )
        return False
    kind = source.kind
    require(
        size == before[6]
        and mode <= 0xFFFF
        and stat.S_IFMT(mode)
        in (
            stat.S_IFREG,
            stat.S_IFDIR,
            stat.S_IFLNK,
            stat.S_IFIFO,
            stat.S_IFSOCK,
            stat.S_IFCHR,
            stat.S_IFBLK,
        )
        and (
            not any(after)
            or after[:2] == before[:2]
            and after[2] <= 0xFFFF
            and stat.S_IFMT(after[2]) == stat.S_IFMT(mode)
        )
        and (before == after or reason in ("source_changed", "field_unknown")),
        "system.stat",
    )
    if stat.S_ISLNK(mode):
        link = source.kind in (
            "unit",
            "unit-member",
            "unit-link",
            "drop-in",
            "enablement",
            "legacy",
        )
        if raw:
            valid = (
                link
                and 0 not in raw
                and len(raw) == size <= live.LINK_BYTES
                and reason in ("", "source_changed")
            )
        elif link:
            valid = reason in live.ACCESS_FAILURES
        elif kind == "metadata":
            valid = reason in ("", "source_changed")
        else:
            valid = reason in ("unsupported_source", "source_changed")
        require(offset == 0 and valid, "system.link")
        if source.kind == "legacy" and bytes(raw) not in (b"usr/lib", b"/usr/lib"):
            issues.add("unsupported_source")
    elif source.kind == "legacy" and stat.S_ISDIR(mode):
        require(
            not (offset or raw) and reason in ("", "source_changed"), "system.legacy"
        )
        file_observation(
            rows,
            Source("", "unit", source.entries),
            b"systemd/system",
            "/lib/systemd/system",
            issues,
            row,
        )
    elif source.entries and stat.S_ISDIR(mode):
        require(
            offset == 0 and reason in ("", "record_limit", *live.ACCESS_FAILURES),
            "system.directory",
        )
        names = members(raw, source)
        require(
            reason not in ("permission_denied", "unsupported_source", "source_absent")
            or not names,
            "system.directory",
        )
        for name in names:
            child = selected(source, name)
            if child is None:
                raise Rejected("system.members")
            file_observation(
                rows,
                child,
                name,
                fixed + "/" + name.decode("utf8", "replace"),
                issues,
                row,
            )
    elif source.kind in ("metadata", "authorized-key-stat", "unit-link"):
        require(
            offset == 0
            and not raw
            and reason
            in (
                ("", "source_changed")
                if kind == "metadata"
                or kind == "authorized-key-stat"
                and stat.S_ISREG(mode)
                else ("unsupported_source", "source_changed")
            ),
            "system.metadata",
        )
    elif not source.entries and stat.S_ISREG(mode) and source.kind != "legacy":
        if before[3] != 1:
            require(
                not (offset or raw)
                and reason in ("unsupported_source", "source_changed"),
                "system.links",
            )
        else:
            require(reason != "unsupported_source", "system.reason")
            issues.update(file_extent(source, offset, size, bytes(raw), reason, fixed))
            if before != after:
                issues.add("source_changed")
    else:
        require(
            offset == 0
            and not raw
            and reason in ("unsupported_source", "source_changed"),
            "system.type",
        )
    return True


def source_claim(scope: str, data: bytes | bytearray) -> Document:
    rows = list(spans(data, magic=MAGIC))
    require(bool(rows) and scope in INVENTORY, "system.scope")
    issues: set[str] = set()
    usable = False
    if scope == "auth-journal":
        require(
            len(rows) == 3
            and [r.name for r in rows] == ["result", "stdout", "stderr"]
            and all(
                (r.start, r.end, r.mono, r.until)
                == (rows[0].start, rows[0].end, rows[0].mono, rows[0].until)
                for r in rows
            )
            and all(not r.reason for r in rows[1:]),
            "system.journal",
        )
        result, stdout, stderr = rows
        require(
            len(stdout.data) <= JOURNAL_BYTES and len(stderr.data) <= DIAGNOSTIC_BYTES,
            "system.journal",
        )
        if result.reason:
            require(
                result.reason in live.ACCESS_FAILURES
                and not (result.data or stdout.data or stderr.data),
                "system.journal",
            )
            issues.add(result.reason)
        else:
            require(len(result.data) == RESULT.size, "system.journal")
            code, flags = RESULT.unpack(result.data)
            output = bytes(stdout.data)
            count = line_count(output)
            require(
                -64 <= code <= 255
                and flags < 16
                and count <= LOG_RECORDS
                and (
                    not flags & JOURNAL_RECORD_LIMIT
                    or count == LOG_RECORDS
                    and output.endswith(b"\n")
                )
                and (
                    not flags & JOURNAL_STDERR_LIMIT
                    or len(stderr.data) == DIAGNOSTIC_BYTES
                )
                and (
                    not flags & JOURNAL_STDOUT_LIMIT
                    or len(output) == JOURNAL_BYTES
                    or bool(flags & JOURNAL_RECORD_LIMIT)
                ),
                "system.journal",
            )
            if flags & (JOURNAL_STDOUT_LIMIT | JOURNAL_STDERR_LIMIT):
                issues.add("byte_limit")
            if flags & JOURNAL_RECORD_LIMIT:
                issues.add("record_limit")
            # journalctl can return an empty view when the worker cannot read the
            # system journal. The command cannot attest complete visibility.
            issues.add("field_unknown")
            if code or stderr.data:
                issues.add("read_error")
            if flags & JOURNAL_TIMEOUT:
                issues.add("time_limit")
            usable = True
    else:
        it = iter(rows)
        for source in INVENTORY[scope]:
            usable |= file_observation(it, source, b"", source.path, issues)
        roots = [r for r in rows if METADATA.unpack_from(r.data)[0] == 0]
        require(
            next(it, None) is None
            and all(a.until <= b.mono for a, b in itertools.pairwise(roots)),
            "system.order",
        )
    return {
        "scope": scope,
        "batch": 0,
        "length": len(data),
        "records": len(rows),
        "usable": usable,
        "issues": sorted(issues),
        "started_utc": live.utc(rows[0].start),
        "ended_utc": live.utc(max(rows, key=lambda r: r.until).end),
    }
