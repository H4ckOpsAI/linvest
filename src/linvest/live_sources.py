"""Fixed Linux source definitions, bounded reads and worker-side observations."""

from __future__ import annotations

import errno
import os
import re
import stat
import struct
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import partial

from .filesystem import _open, check_platform, filesystem_type

PROTOCOLS = ("tcp", "tcp6", "udp", "udp6", "unix")
HOST_FILES = {
    "kernel.release": "sys/kernel/osrelease",
    "boot.id": "sys/kernel/random/boot_id",
    "uptime": "uptime",
}
PID_LIMIT = 32
BATCH_PIDS = 8
FD_LIMIT = 16
ENTRY_LIMIT = 512
MAX_BATCH = 512 << 10
TABLE_BYTES = 128 << 10
SMALL = 8192
MAGIC = b"LINVOBS\x01"
# name length, reason index, payload length, UTC ns endpoints, monotonic ns endpoints
HEADER = struct.Struct("!HB I QQQQ")
REASONS = (
    "",
    "permission_denied",
    "source_absent",
    "unsupported_source",
    "read_error",
    "source_changed",
    "byte_limit",
    "record_limit",
    "malformed_input",
    "field_unknown",
)
SCOPES = {
    "live-host": ("context",),
    "live-process": ("visible",),
    "live-net": PROTOCOLS,
}


def utc(ns: int) -> str:
    sec, frac = divmod(ns, 10**9)
    return (
        datetime.fromtimestamp(sec, UTC).strftime("%Y-%m-%dT%H:%M:%S") + f".{frac:09d}Z"
    )


class SourceError(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


def cause(exc: OSError | SourceError, *, volatile: bool = False) -> str:
    if isinstance(exc, SourceError):
        return exc.reason
    if exc.errno in (errno.EPERM, errno.EACCES):
        return "permission_denied"
    if exc.errno in (errno.ENOENT, errno.ESRCH):
        return "source_changed" if volatile else "source_absent"
    if exc.errno in (errno.ELOOP, errno.EXDEV, errno.ENOTDIR, errno.ENOSYS):
        return "unsupported_source"
    return "read_error"


@contextmanager
def opened(fd: int) -> Iterator[int]:
    try:
        yield fd
    finally:
        os.close(fd)


def directory(parent: int, name: str) -> int:
    return _open(parent, name, os.O_DIRECTORY | os.O_RDONLY)


def target(parent: int, name: str) -> bytes:
    with opened(_open(parent, name, os.O_PATH | os.O_NOFOLLOW)) as pin:
        if not stat.S_ISLNK(os.fstat(pin).st_mode):
            raise SourceError("unsupported_source")
        return os.readlink(b"", dir_fd=pin)


@contextmanager
def proc_root() -> Iterator[int]:
    check_platform()
    with opened(os.open("/proc", os.O_DIRECTORY | os.O_NOFOLLOW)) as root:
        if filesystem_type(root) != 0x9FA0:
            raise SourceError("unsupported_source")
        yield root


def self_name(root: int) -> str:
    value = target(root, "self")
    if not re.fullmatch(rb"[1-9][0-9]{0,9}", value):
        raise SourceError("malformed_input")
    return value.decode("ascii")


@dataclass(frozen=True)
class Value:
    data: bytes = b""
    reason: str = ""


def read_bytes(parent: int, name: str, limit: int, fd_dir: int) -> Value:
    if not 0 <= limit <= TABLE_BYTES:
        raise SourceError("byte_limit")
    # Pin and type-check before activating anything. Only reopen our own pinned FD.
    with opened(_open(parent, name, os.O_PATH)) as pin:
        stamp = os.fstat(pin)
        if not stat.S_ISREG(stamp.st_mode):
            raise SourceError("unsupported_source")
        with opened(
            os.open(str(pin), os.O_RDONLY | os.O_NONBLOCK, dir_fd=fd_dir)
        ) as fd:
            if not os.path.samestat(stamp, os.fstat(fd)):
                raise SourceError("source_changed")
            data = bytearray()
            interruptions = 0
            while len(data) <= limit:
                try:
                    chunk = os.read(fd, min(16384, limit + 1 - len(data)))
                except InterruptedError:
                    interruptions += 1
                    if interruptions > 8:
                        return Value(bytes(data), "read_error")
                    continue
                except OSError as exc:
                    return Value(bytes(data), cause(exc))
                if not chunk:
                    return Value(bytes(data))
                data.extend(chunk)
            return Value(bytes(data[:limit]), "byte_limit")


@dataclass(frozen=True)
class Record:
    name: str
    value: Value
    start: int
    end: int
    mono: int
    until: int

    def encode(self) -> bytes:
        name, data = self.name.encode("ascii"), self.value.data
        return (
            HEADER.pack(
                len(name),
                REASONS.index(self.value.reason),
                len(data),
                self.start,
                self.end,
                self.mono,
                self.until,
            )
            + name
            + data
        )


def sample(name: str, fn: Callable[[], Value], *, volatile: bool = False) -> Record:
    start, mono = time.time_ns(), time.monotonic_ns()
    try:
        value = fn()
    except (OSError, SourceError) as exc:
        value = Value(reason=cause(exc, volatile=volatile))
    return Record(name, value, start, time.time_ns(), mono, time.monotonic_ns())


def namespace(parent: int, kind: str) -> Value:
    if kind not in ("pid", "mnt", "net"):
        raise SourceError("unsupported_source")
    data = target(parent, "ns/" + kind)
    valid = re.fullmatch(kind.encode() + rb":\[[0-9]{1,20}\]", data)
    return Value(data, "" if valid else "malformed_input")


def start_ticks(data: bytes, pid: str) -> bytes | None:
    # comm may contain parentheses, spaces and newlines.
    prefix, sep, tail = data.rpartition(b") ")
    fields = tail.split()
    if (
        sep
        and prefix.startswith(pid.encode() + b" (")
        and len(fields) >= 20
        and re.fullmatch(rb"[0-9]{1,20}", fields[19])
    ):
        return fields[19]
    return None


def names(parent: int, maximum: int, *, pid: bool) -> Value:
    found: list[bytes] = []
    with os.scandir(parent) as entries:
        try:
            for i, entry in enumerate(entries):
                if i >= ENTRY_LIMIT:
                    return Value(b"\n".join(found), "record_limit")
                if re.fullmatch(
                    r"[1-9][0-9]{0,9}" if pid else r"(?:0|[1-9][0-9]{0,9})", entry.name
                ):
                    if len(found) == maximum:
                        return Value(b"\n".join(found), "record_limit")
                    number = entry.name.encode("ascii")
                    if number in found:
                        return Value(b"\n".join(found), "source_changed")
                    found.append(number)
        except OSError as exc:
            return Value(b"\n".join(found), cause(exc))
    return Value(b"\n".join(found))


def _distribution(fd_dir: int) -> Value:
    with opened(os.open("/", os.O_DIRECTORY)) as root:
        if filesystem_type(root) != 0xEF53:
            raise SourceError("unsupported_source")
        return read_bytes(root, "usr/lib/os-release", SMALL, fd_dir)


def proc_mount(own: int, fd_dir: int) -> Value:
    view = read_bytes(own, "mountinfo", TABLE_BYTES, fd_dir)
    # Retain exact complete records for /proc, including mount and superblock options.
    parts = []
    for line in view.data.splitlines(keepends=True):
        fields = line.split(None, 5)
        if len(fields) >= 5 and fields[4] == b"/proc" and line.endswith(b"\n"):
            parts.append(line)
    raw = b"".join(parts)
    return Value(
        raw[:SMALL],
        "byte_limit"
        if len(raw) > SMALL
        else view.reason or ("" if raw else "field_unknown"),
    )


def pid_view(root: int) -> Value:
    with opened(directory(root, "1")) as init:
        return namespace(init, "pid")


def host(root: int, own: int, fd_dir: int) -> list[Record]:
    rows = [
        sample(k, partial(read_bytes, root, v, SMALL, fd_dir))
        for k, v in HOST_FILES.items()
    ]
    rows += [
        sample("kernel.arch", lambda: Value(os.fsencode(os.uname().machine))),
        sample("os-release", lambda: _distribution(fd_dir)),
        sample("worker.pid", lambda: Value(str(os.getpid()).encode())),
        sample("worker.euid", lambda: Value(str(os.geteuid()).encode())),
        sample("worker.status", lambda: read_bytes(own, "status", SMALL, fd_dir)),
        sample("proc.pid1.ns.pid", lambda: pid_view(root)),
        sample("proc.self", lambda: Value(target(root, "self"))),
        sample("proc.mountinfo", lambda: proc_mount(own, fd_dir)),
        sample("proc.flags", lambda: Value(str(os.fstatvfs(root).f_flag).encode())),
    ]
    rows.extend(
        sample("worker.ns." + k, partial(namespace, own, k))
        for k in ("pid", "net", "mnt")
    )
    return rows


def process(root: int, pid: str, fd_dir: int) -> list[Record]:
    rows: list[Record] = []

    def take(key: str, fn: Callable[[], Value]) -> Value:
        rec = sample(pid + "/" + key, fn, volatile=True)
        rows.append(rec)
        return rec.value

    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid):
        raise SourceError("unsupported_source")
    start, mono = time.time_ns(), time.monotonic_ns()
    try:
        proc = directory(root, pid)
    except OSError as exc:
        rows.append(
            Record(
                pid + "/directory",
                Value(reason=cause(exc, volatile=True)),
                start,
                time.time_ns(),
                mono,
                time.monotonic_ns(),
            )
        )
        return rows
    with opened(proc):

        def identity() -> Value:
            v = read_bytes(proc, "stat", SMALL, fd_dir)
            if not v.reason and start_ticks(v.data, pid) is None:
                return Value(v.data, "malformed_input")
            return v

        before = take("stat.before", identity)
        for k in ("pid", "net", "mnt"):
            take("ns." + k, partial(namespace, proc, k))
        take("comm", lambda: read_bytes(proc, "comm", 256, fd_dir))
        take("status", lambda: read_bytes(proc, "status", SMALL, fd_dir))
        take("exe", lambda: Value(target(proc, "exe")))
        start, mono = time.time_ns(), time.monotonic_ns()
        try:
            descriptors = directory(proc, "fd")
        except OSError as exc:
            rows.append(
                Record(
                    pid + "/fd.entries",
                    Value(reason=cause(exc, volatile=True)),
                    start,
                    time.time_ns(),
                    mono,
                    time.monotonic_ns(),
                )
            )
        else:
            with opened(descriptors):
                selected = take(
                    "fd.entries", lambda: names(descriptors, FD_LIMIT, pid=False)
                )
                for number in selected.data.splitlines():
                    name = number.decode("ascii")

                    def socket_link(number: str = name) -> Value:
                        link = target(descriptors, number)
                        if link.startswith(b"socket:"):
                            return Value(
                                link,
                                ""
                                if re.fullmatch(rb"socket:\[[0-9]{1,20}\]", link)
                                else "malformed_input",
                            )
                        # Retain only the descriptor number for a non-socket target.
                        return Value()

                    take("fd." + name, socket_link)
        take("net.after", lambda: namespace(proc, "net"))
        take("exe.after", lambda: Value(target(proc, "exe")))
        after = take("stat.after", identity)
        if (
            not before.reason
            and not after.reason
            and start_ticks(before.data, pid) != start_ticks(after.data, pid)
        ):
            rows[-1] = replace(rows[-1], value=Value(after.data, "source_changed"))
    return rows


def network(own: int, protocol: str, fd_dir: int) -> list[Record]:
    if protocol not in PROTOCOLS:
        raise SourceError("unsupported_source")

    def table() -> Value:
        value = read_bytes(own, "net/" + protocol, TABLE_BYTES, fd_dir)
        marker = b"Num" if protocol == "unix" else b"sl"
        if not value.reason and value.data.split(None, 1)[:1] != [marker]:
            return Value(value.data, "malformed_input")
        return value

    return [sample("ns.net", lambda: namespace(own, "net")), sample(protocol, table)]


def batches(
    slot: str, scope: str, root: int, own: int, fd_dir: int
) -> Iterator[list[Record]]:
    if slot not in SCOPES or scope not in SCOPES[slot]:
        raise SourceError("unsupported_source")
    if slot == "live-host":
        yield host(root, own, fd_dir)
    elif slot == "live-net":
        yield network(own, scope, fd_dir)
    else:
        enumeration = sample("pid.entries", lambda: names(root, PID_LIMIT, pid=True))
        pids = enumeration.value.data.splitlines()
        for i in range(0, max(len(pids), 1), BATCH_PIDS):
            selected = pids[i : i + BATCH_PIDS]
            rows = [enumeration]
            for name in selected:
                rows.extend(process(root, name.decode("ascii"), fd_dir))
            yield rows


@contextmanager
def worker_view() -> Iterator[tuple[int, int, int]]:
    with (
        proc_root() as root,
        opened(directory(root, self_name(root))) as own,
        opened(directory(own, "fd")) as fds,
    ):
        yield root, own, fds
