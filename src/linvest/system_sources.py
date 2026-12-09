"""Worker-only acquisition of fixed persistent filesystem sources."""

from __future__ import annotations

import errno
import os
import stat
import time
from dataclasses import dataclass
from functools import partial
from typing import NamedTuple

from . import live_sources as live
from . import system_policy as policy
from .contract import Rejected
from .filesystem import _open, filesystem_type

FILESYSTEMS = (0xEF53, 0x01021994)  # ext family, tmpfs
PIN = os.O_PATH | os.O_NOFOLLOW


class Stamp(NamedTuple):
    dev: int
    inode: int
    mode: int
    links: int
    uid: int
    gid: int
    size: int
    mtime: int
    ctime: int


def stamp(fd: int) -> Stamp:
    s = os.fstat(fd)
    return Stamp(
        s.st_dev,
        s.st_ino,
        s.st_mode,
        s.st_nlink,
        s.st_uid,
        s.st_gid,
        s.st_size,
        s.st_mtime_ns,
        s.st_ctime_ns,
    )


def cause(exc: OSError | live.SourceError | Rejected) -> str:
    if isinstance(exc, Rejected):
        if exc.diagnostic.code != "filesystem.unsupported":
            raise exc
        return "unsupported_source"
    if isinstance(exc, OSError) and exc.errno in (
        errno.EMFILE,
        errno.ENFILE,
        errno.ENOMEM,
    ):
        raise exc
    return live.cause(exc)


def reopen(fd_dir: int, pin: int, flags: int) -> int:
    # The process-specific procfs FD directory was pinned by worker_view().
    return os.open(str(pin), flags | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd_dir)


def regular(
    fd_dir: int, pin: int, before: Stamp, source: policy.Source, fixed: str
) -> tuple[int, bytes, str]:
    if not stat.S_ISREG(before.mode) or before.links != 1:
        return 0, b"", "unsupported_source"
    kind = source.kind
    limit = (
        policy.LOG_BYTES
        if kind == "auth-tail"
        else (
            policy.FILE_BYTES if kind in ("config", "account") else policy.ENTRY_BYTES
        )
    )
    offset = max(0, before.size - limit) if kind == "auth-tail" else 0
    data = bytearray()
    reason = ""
    try:
        with live.opened(reopen(fd_dir, pin, os.O_RDONLY)) as fd:
            if stamp(fd) != before:
                return offset, b"", "source_changed"
            remaining = min(limit, before.size - offset)
            while remaining:
                block = os.pread(fd, min(remaining, 16384), offset + len(data))
                if not block:
                    reason = "source_changed"
                    break
                data.extend(block)
                remaining -= len(block)
    except OSError as exc:
        reason = cause(exc)
        if reason == "permission_denied" and not data:
            return 0, b"", reason
        reason = "read_error"
    raw = bytes(data)
    if kind == "auth-tail" and policy.line_count(raw) > policy.LOG_RECORDS:
        lines = raw.split(b"\n")
        keep = policy.LOG_RECORDS + int(raw.endswith(b"\n"))
        tail = b"\n".join(lines[-keep:])
        offset += len(raw) - len(tail)
        raw = tail
    if kind == "account":
        issue = policy.account_issue(
            raw,
            7 if fixed == "/etc/passwd" else 4,
            incomplete=len(raw) < before.size,
        )
        if issue == "field_unknown":
            return 0, b"", issue
        reason = reason or issue
    return offset, raw, reason


@dataclass
class Observation:
    before: Stamp | None = None
    after: Stamp | None = None
    offset: int = 0
    data: bytes = b""
    reason: str = ""

    def pack(self, name: bytes) -> bytes:
        return (
            policy.METADATA.pack(
                len(name), self.offset, self.before.size if self.before else 0
            )
            + (policy.STAMP.pack(*self.before) if self.before else policy.NO_STAMP)
            + (policy.STAMP.pack(*self.after) if self.after else policy.NO_STAMP)
            + name
            + self.data
        )


def enumerate_names(fd: int, source: policy.Source) -> tuple[list[bytes], str]:
    names: set[bytes] = set()
    reason = ""
    try:
        with os.scandir(fd) as entries:
            for index, entry in enumerate(entries):
                if index >= policy.SCAN_LIMIT:
                    reason = "record_limit"
                    break
                name = os.fsencode(entry.name)
                if not policy.component(name) or policy.selected(source, name) is None:
                    continue
                if source.kind == "own-homes":
                    try:
                        with live.opened(_open(fd, entry.name, PIN)) as home:
                            info = stamp(home)
                            if not (
                                stat.S_ISDIR(info.mode) and info.uid == os.geteuid()
                            ):
                                continue
                    except (OSError, Rejected) as exc:
                        reason = cause(exc)
                        continue
                if name in names:
                    reason = "source_changed"
                    break
                if len(names) == source.entries:
                    reason = "record_limit"
                    break
                names.add(name)
    except OSError as exc:
        reason = cause(exc)
    if names and reason in ("permission_denied", "source_absent", "unsupported_source"):
        reason = "read_error"
    return sorted(names), reason


def children(
    fd: int, source: policy.Source, fixed: str, fd_dir: int, obs: Observation
) -> list[live.Record]:
    names, obs.reason = enumerate_names(fd, source)
    obs.data = b"".join(policy.COUNT.pack(len(name)) + name for name in names)
    rows = []
    for name in names:
        spec = policy.selected(source, name)
        if spec is None:
            raise live.SourceError("unsupported_source")
        locator = os.fsdecode(name)
        rows.extend(observe(fd, locator, name, spec, fixed + "/" + locator, fd_dir))
    return rows


def inspect(
    pin: int, source: policy.Source, fixed: str, fd_dir: int, obs: Observation
) -> list[live.Record]:
    before = obs.before
    if before is None:
        raise RuntimeError("source must be pinned before inspection")
    mode = before.mode
    if stat.S_ISLNK(mode):
        if source.kind in (
            "unit",
            "unit-member",
            "unit-link",
            "drop-in",
            "enablement",
            "legacy",
        ):
            obs.data = os.readlink(b"", dir_fd=pin)
        elif source.kind != "metadata":
            obs.reason = "unsupported_source"
    elif stat.S_ISDIR(mode) and source.kind == "legacy":
        return observe(
            pin,
            "systemd/system",
            b"systemd/system",
            policy.Source("", "unit", source.entries),
            "/lib/systemd/system",
            fd_dir,
        )
    elif stat.S_ISDIR(mode) and source.entries:
        fd = reopen(fd_dir, pin, os.O_RDONLY | os.O_DIRECTORY)
        nested = []
        try:
            with live.opened(fd):
                nested = children(fd, source, fixed, fd_dir, obs)
        except OSError as exc:
            cause(exc)
            obs.reason = "read_error"
        return nested
    elif source.kind in ("metadata", "ssh-key-metadata"):
        if source.kind == "ssh-key-metadata" and not stat.S_ISREG(mode):
            obs.reason = "unsupported_source"
    elif (
        not source.entries
        and stat.S_ISREG(mode)
        and source.kind not in ("legacy", "unit-link")
    ):
        obs.offset, obs.data, obs.reason = regular(fd_dir, pin, before, source, fixed)
    else:
        obs.reason = "unsupported_source"
    return []


def observe(
    parent: int,
    locator: str,
    name: bytes,
    source: policy.Source,
    fixed: str,
    fd_dir: int,
    *,
    mount_anchor: bool = False,
) -> list[live.Record]:
    utc, start = time.time_ns(), time.monotonic_ns()
    obs = Observation()
    nested: list[live.Record] = []
    try:
        # Home membership is only a hint. Pin the selected directory again and
        # recheck ownership before walking the two fixed metadata components.
        if source.kind == "authorized-key-stat":
            with live.opened(_open(parent, locator, PIN)) as home:
                info = stamp(home)
                if not stat.S_ISDIR(info.mode) or info.uid != os.geteuid():
                    raise live.SourceError("source_changed")
                rows = observe(
                    home,
                    ".ssh/authorized_keys",
                    name,
                    policy.Source("", "ssh-key-metadata"),
                    fixed,
                    fd_dir,
                )
                with live.opened(_open(parent, locator, PIN)) as current:
                    if stamp(current) != info:
                        raise live.SourceError("source_changed")
                return rows
        with live.opened(_open(parent, locator, PIN, mount_anchor=mount_anchor)) as pin:
            if filesystem_type(pin) not in FILESYSTEMS:
                raise live.SourceError("unsupported_source")
            obs.before = stamp(pin)
            try:
                nested = inspect(pin, source, fixed, fd_dir, obs)
            except (OSError, live.SourceError, Rejected) as exc:
                obs.reason = cause(exc)
            try:
                obs.after = stamp(pin)
            except OSError as exc:
                cause(exc)  # Resource failures still abort the worker.
            try:
                with live.opened(
                    _open(parent, locator, PIN, mount_anchor=mount_anchor)
                ) as current:
                    changed = stamp(current) != obs.before
            except (OSError, Rejected) as exc:
                cause(exc)
                changed = True
            if (changed or obs.before != obs.after) and obs.reason != "field_unknown":
                obs.reason = "source_changed"
    except (OSError, live.SourceError, Rejected) as exc:
        obs.reason = cause(exc)
    record = live.Record(
        "source",
        live.Value(obs.pack(name), obs.reason),
        utc,
        time.time_ns(),
        start,
        time.monotonic_ns(),
    )
    return [record, *nested]


def files(root: int, fd_dir: int, scope: str) -> list[live.Record]:
    rows = []
    for source in policy.INVENTORY[scope]:
        if source.path.startswith("/run/"):
            try:
                # /run is an explicitly permitted mount boundary. All traversal
                # after this anchor again uses RESOLVE_NO_XDEV.
                with live.opened(
                    _open(root, "run", os.O_PATH | os.O_DIRECTORY, mount_anchor=True)
                ) as run:
                    if filesystem_type(run) not in FILESYSTEMS:
                        raise live.SourceError("unsupported_source")
                    rows.extend(
                        observe(
                            run,
                            source.path.removeprefix("/run/"),
                            b"",
                            source,
                            source.path,
                            fd_dir,
                        )
                    )
            except (OSError, live.SourceError, Rejected) as exc:
                reason = cause(exc)
                rows.append(
                    live.sample(
                        "source",
                        partial(live.Value, Observation().pack(b""), reason),
                    )
                )
        else:
            rows.extend(
                observe(root, source.path[1:], b"", source, source.path, fd_dir)
            )
    return rows
