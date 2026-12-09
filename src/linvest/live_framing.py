"""Version 1 live observation envelopes. Raw spans are relative to the artifact."""

from __future__ import annotations

import hashlib
import itertools
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from . import live_sources as src
from .contract import Document, require

HOST = (
    *src.HOST_FILES,
    "kernel.arch",
    "os-release",
    "worker.pid",
    "worker.euid",
    "worker.status",
    "proc.pid1.ns.pid",
    "proc.self",
    "proc.mountinfo",
    "proc.flags",
    "worker.ns.pid",
    "worker.ns.net",
    "worker.ns.mnt",
)
PROCESS = (
    "stat.before",
    "ns.pid",
    "ns.net",
    "ns.mnt",
    "comm",
    "status",
    "exe",
    "fd.entries",
)
MAX_RECORDS = 1 + src.BATCH_PIDS * (len(PROCESS) + src.FD_LIMIT + 3)


@dataclass(frozen=True)
class Span:
    name: str
    offset: int
    data: memoryview
    reason: str
    start: int
    end: int
    mono: int
    until: int


def spans(data: bytes | bytearray, *, magic: bytes = src.MAGIC) -> Iterator[Span]:
    require(len(data) <= src.MAX_BATCH and data.startswith(magic), "live.envelope")
    view = memoryview(data)
    pos = len(magic)
    count = 0
    while pos < len(view):
        count += 1
        require(
            count <= MAX_RECORDS and pos + src.HEADER.size <= len(view), "live.frame"
        )
        n, r, size, t0, t1, m0, m1 = src.HEADER.unpack_from(view, pos)
        pos += src.HEADER.size
        require(
            0 < n <= 64
            and size <= src.TABLE_BYTES
            and pos + n + size <= len(view)
            and r < len(src.REASONS)
            and m0 <= m1 <= 2**63 - 1
            and max(t0, t1) <= 2**63 - 1,
            "live.frame",
        )
        name = bytes(view[pos : pos + n])
        require(re.fullmatch(rb"[a-z0-9./-]+", name) is not None, "live.source")
        pos += n
        yield Span(
            name.decode("ascii"),
            pos,
            view[pos : pos + size],
            src.REASONS[r],
            t0,
            t1,
            m0,
            m1,
        )
        pos += size


def entries(value: Span, *, pid: bool) -> list[str]:
    maximum = src.PID_LIMIT if pid else src.FD_LIMIT
    require(len(value.data) <= maximum * 11, "live.enumeration")
    raw = bytes(value.data)
    numbers = raw.split(b"\n") if raw else []
    pattern = rb"[1-9][0-9]{0,9}" if pid else rb"(?:0|[1-9][0-9]{0,9})"
    require(
        value.reason in ("", "record_limit", *src.ACCESS_FAILURES)
        and len(numbers) <= maximum
        and len(set(numbers)) == len(numbers)
        and all(re.fullmatch(pattern, x) for x in numbers),
        "live.enumeration",
    )
    return [x.decode("ascii") for x in numbers]


def unobserved(data: bytes | memoryview, reason: str) -> bool:
    return not data and reason in src.ACCESS_FAILURES


BOOT = rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
NUMERIC = {
    "worker.pid": (rb"[1-9][0-9]{0,9}", 2**31 - 1),
    "worker.euid": (rb"(?:0|[1-9][0-9]{0,9})", 2**32 - 1),
    "proc.flags": (rb"(?:0|[1-9][0-9]{0,19})", 2**64 - 1),
}


def observation(row: Span, reasons: set[str]) -> None:
    pid, sep, key = row.name.partition("/")
    if not sep:
        key = pid
    raw, reason = row.data, row.reason
    if key in ("pid.entries", "fd.entries"):
        return  # Validated with the selector-specific enumeration grammar.
    if key == "directory":
        require(unobserved(raw, reason), "live.directory")
        return
    if key in NUMERIC:
        pattern, maximum = NUMERIC[key]
        require(
            (key == "proc.flags" and unobserved(raw, reason))
            or (
                not reason
                and re.fullmatch(pattern, raw) is not None
                and int(bytes(raw)) <= maximum
            ),
            "live.scalar",
        )
        return

    ns_kind = (
        "net" if key == "net.after" else key.rsplit(".ns.", 1)[-1].removeprefix("ns.")
    )
    is_ns = ns_kind in ("pid", "net", "mnt")
    is_socket = key.startswith("fd.")
    is_link = is_ns or is_socket or key in ("exe", "exe.after", "proc.self")
    is_table = key in src.PROTOCOLS
    is_stat = key in ("stat.before", "stat.after")
    limit = {
        "comm": src.COMM_BYTES,
        "kernel.arch": 64,
    }.get(
        key,
        src.NS_BYTES
        if is_ns
        else src.LINK_BYTES
        if is_link
        else src.TABLE_BYTES
        if is_table
        else src.SMALL,
    )
    require(len(raw) <= limit, "live.length")
    if is_socket:
        require(not raw or bytes(raw[:7]) == b"socket:", "live.descriptor")

    allowed: tuple[str, ...] = ("", *src.ACCESS_FAILURES)
    if is_stat or is_ns or is_socket or is_table:
        allowed += ("malformed_input",)
    if not is_link and key != "kernel.arch":
        allowed += ("byte_limit",)
    if key == "proc.mountinfo":
        allowed += ("field_unknown",)
    require(reason in allowed, "live.reason")
    if reason == "byte_limit" and key != "proc.mountinfo":
        require(len(raw) == limit, "live.reason")
    if key == "proc.mountinfo":
        lines = bytes(raw).splitlines(keepends=True)
        if (
            len(raw) == limit
            and reason == "byte_limit"
            and lines
            and not lines[-1].endswith(b"\n")
        ):
            lines.pop()  # The bounded selected output may end mid-line.
        require(
            (reason != "field_unknown" or not raw)
            and all(
                line.endswith(b"\n") and line.split(None, 5)[4:5] == [b"/proc"]
                for line in lines
            ),
            "live.mount_selection",
        )
    if key == "kernel.arch":
        require(not reason, "live.reason")
    if reason in src.ACCESS_FAILURES and is_link:
        require(not raw, "live.reason")

    if reason and reason != "malformed_input":
        return
    valid = bool(raw)
    if is_ns:
        valid = src.link_identity(raw, ns_kind) is not None
    elif is_socket:
        valid = not raw or src.link_identity(raw, "socket") is not None
    elif is_table:
        valid = src.table_header(raw, key)
    elif is_stat:
        valid = src.start_ticks(bytes(raw), pid) is not None
    elif key == "proc.self":
        valid = re.fullmatch(rb"[1-9][0-9]{0,9}", raw) is not None
    if reason == "malformed_input":
        require(not valid, "live.reason")
    elif not valid:
        reasons.add(
            "malformed_input" if is_stat or is_table or is_socket else "field_unknown"
        )


def host_view(rows: list[Span], reasons: set[str]) -> Document:
    by_name = {r.name: r for r in rows}

    def token(name: str, pattern: bytes) -> str | None:
        row = by_name[name]
        if row.reason:
            return None
        match = re.fullmatch(pattern, row.data)
        if match is None:
            reasons.add("malformed_input")
            return None
        return match[1].decode("ascii")

    def ns(kind: str) -> str | None:
        row = by_name["worker.ns." + kind]
        return None if row.reason else src.link_identity(row.data, kind)

    mask = None
    status = by_name["worker.status"]
    if not status.reason:
        masks = re.findall(rb"^CapEff:[ \t]*([a-f0-9]{16})$", status.data, re.MULTILINE)
        if len(masks) == 1:
            mask = masks[0].decode("ascii")
        else:
            reasons.add("field_unknown")
    return {
        "boot_id": token("boot.id", b"(" + BOOT + rb")\n?"),
        "pid_ns": ns("pid"),
        "net_ns": ns("net"),
        "mount_ns": ns("mnt"),
        "cap_mask": mask,
        "uid": token("worker.euid", rb"([0-9]{1,10})"),
    }


def source_claim(scope: str, batch: int, data: bytes | bytearray) -> Document:
    rows = list(spans(data))
    require(bool(rows), "live.empty")
    keys = [r.name for r in rows]
    reasons = {r.reason for r in rows if r.reason}
    require(all(a.until <= b.mono for a, b in itertools.pairwise(rows)), "live.clock")
    view = None
    total = selected = 0
    if scope == "visible":
        require(keys[0] == "pid.entries", "live.source")
        require(not unobserved(rows[0].data, rows[0].reason), "live.unavailable")
        pids = entries(rows[0], pid=True)
        total = len(pids)
        require(
            0 <= batch < max(1, (total + src.BATCH_PIDS - 1) // src.BATCH_PIDS),
            "live.batch",
        )
        selected_pids = pids[batch * src.BATCH_PIDS : (batch + 1) * src.BATCH_PIDS]
        selected = len(selected_pids)
        pos = 1
        for pid in selected_pids:
            prefix = pid + "/"
            require(pos < len(rows), "live.process")
            if keys[pos] == prefix + "directory":
                pos += 1
                continue
            require(
                keys[pos : pos + len(PROCESS)] == [prefix + k for k in PROCESS],
                "live.process",
            )
            first = rows[pos]
            net, exe = rows[pos + 2], rows[pos + 6]
            pos += len(PROCESS)
            fds = entries(rows[pos - 1], pid=False)
            expected = [prefix + "fd." + fd for fd in fds] + [
                prefix + k for k in ("net.after", "exe.after", "stat.after")
            ]
            require(keys[pos : pos + len(expected)] == expected, "live.process")
            net_after, exe_after, last = rows[pos + len(fds) : pos + len(expected)]
            if any(
                not a.reason and not b.reason and a.data != b.data
                for a, b in ((net, net_after), (exe, exe_after))
            ):
                reasons.add("source_changed")
            ticks = [
                src.start_ticks(bytes(r.data), pid)
                if not r.reason or (r is last and r.reason == "source_changed")
                else None
                for r in (first, last)
            ]
            if last.reason == "source_changed" and last.data:
                require(None not in ticks and ticks[0] != ticks[1], "live.identity")
            if None in ticks:
                reasons.add("field_unknown")
            elif ticks[0] != ticks[1]:
                reasons.add("source_changed")
            pos += len(expected)
        require(pos == len(rows), "live.process")
    elif scope == "context":
        require(batch == 0 and keys == list(HOST), "live.host")
        view = host_view(rows, reasons)
    else:
        require(
            scope in src.PROTOCOLS and batch == 0 and keys == ["ns.net", scope],
            "live.table",
        )
        require(not unobserved(rows[1].data, rows[1].reason), "live.unavailable")
    for row in rows:
        observation(row, reasons)
    return {
        "host_view": view,
        "enumeration_sha256": hashlib.sha256(rows[0].data).hexdigest()
        if scope == "visible"
        else None,
        "scope": scope,
        "batch": batch,
        "length": len(data),
        "records": len(rows),
        "selected": selected,
        "enumerated": total,
        "issues": sorted(reasons),
        "started_utc": src.utc(rows[0].start),
        "ended_utc": src.utc(rows[-1].end),
    }


def encode(rows: Sequence[src.Record], *, magic: bytes = src.MAGIC) -> bytes:
    if len(rows) > MAX_RECORDS:
        raise src.SourceError("record_limit")
    if len(magic) + sum(row.encoded_size for row in rows) > src.MAX_BATCH:
        raise src.SourceError("byte_limit")
    return b"".join(itertools.chain((magic,), (row.encode() for row in rows)))
