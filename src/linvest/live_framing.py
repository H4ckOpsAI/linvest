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


def spans(data: bytes | bytearray) -> Iterator[Span]:
    require(len(data) <= src.MAX_BATCH and data.startswith(src.MAGIC), "live.envelope")
    view = memoryview(data)
    pos = len(src.MAGIC)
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
        len(numbers) <= (src.PID_LIMIT if pid else src.FD_LIMIT)
        and len(set(numbers)) == len(numbers)
        and all(re.fullmatch(pattern, x) for x in numbers),
        "live.enumeration",
    )
    return [x.decode("ascii") for x in numbers]


def unobserved(data: bytes | memoryview, reason: str) -> bool:
    return not data and reason in (
        "source_absent",
        "permission_denied",
        "read_error",
        "source_changed",
        "unsupported_source",
    )


BOOT = rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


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
        "pid_ns": token("worker.ns.pid", rb"pid:\[([0-9]{1,20})\]"),
        "net_ns": token("worker.ns.net", rb"net:\[([0-9]{1,20})\]"),
        "mount_ns": token("worker.ns.mnt", rb"mnt:\[([0-9]{1,20})\]"),
        "cap_mask": mask,
        "uid": token("worker.euid", rb"([0-9]{1,10})"),
    }


def source_claim(scope: str, batch: int, data: bytes | bytearray) -> Document:
    rows = list(spans(data))
    require(bool(rows), "live.empty")
    keys = [r.name for r in rows]
    reasons = {r.reason for r in rows if r.reason}
    for row in rows:
        require(
            len(row.data)
            <= (src.TABLE_BYTES if row.name in src.PROTOCOLS else src.SMALL),
            "live.length",
        )
    require(all(a.until <= b.mono for a, b in itertools.pairwise(rows)), "live.clock")
    for row in rows:
        if row.reason:
            continue
        data_view = row.data
        if ".ns." in row.name or row.name.startswith("ns.") or "/ns." in row.name:
            kind = row.name.rsplit(".", 1)[1]
            if not re.fullmatch(kind.encode() + rb":\[[0-9]{1,20}\]", data_view):
                reasons.add("field_unknown")
        if row.name in src.PROTOCOLS and bytes(data_view[:32]).split(None, 1)[:1] != [
            b"Num" if row.name == "unix" else b"sl"
        ]:
            reasons.add("malformed_input")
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
                require(bool(rows[pos].reason) and not rows[pos].data, "live.process")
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
            for fdrow in rows[pos : pos + len(fds)]:
                require(
                    not fdrow.data or bytes(fdrow.data).startswith(b"socket:"),
                    "live.descriptor",
                )
            net_after, exe_after, last = rows[pos + len(fds) : pos + len(expected)]
            if any(
                not a.reason and not b.reason and a.data != b.data
                for a, b in ((net, net_after), (exe, exe_after))
            ):
                reasons.add("source_changed")
            ticks = [src.start_ticks(bytes(r.data), pid) for r in (first, last)]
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


def encode(rows: Sequence[src.Record]) -> bytes:
    return src.MAGIC + b"".join(r.encode() for r in rows)
