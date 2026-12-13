"""Read-only Linux opening relative to a caller-owned trusted parent descriptor."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import platform
import stat
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import NamedTuple

from .contract import Budget, Rejected, require


class _OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


def check_platform() -> None:
    if (
        sys.platform != "linux"
        or platform.machine() != "x86_64"
        or ctypes.sizeof(ctypes.c_void_p) != 8
    ):
        raise Rejected("filesystem.unsupported")


def check_parent(parent: int, *, persistent: bool = False) -> None:
    check_platform()
    require(parent >= 0 and stat.S_ISDIR(os.fstat(parent).st_mode), "filesystem.parent")
    magic = filesystem_type(parent)
    admitted = (0xEF53,) if persistent else (0xEF53, 0x01021994)
    require(magic in admitted, "filesystem.unsupported")


def filesystem_type(parent: int) -> int:
    # Linux x86-64 struct statfs begins with a native long f_type.
    # Reserve more than its ABI size (120 bytes) and keep native alignment.
    buf = (ctypes.c_long * 32)()
    if ctypes.CDLL(None, use_errno=True).fstatfs(parent, ctypes.byref(buf)) < 0:
        raise Rejected("filesystem.unsupported")
    return int(buf[0])


def _open(parent: int, name: str, flags: int, *, mount_anchor: bool = False) -> int:
    # Linux x86-64 openat2(2), RESOLVE_NO_XDEV | NO_SYMLINKS | BENEATH.
    how = _OpenHow(flags | os.O_CLOEXEC, 0, (0 if mount_anchor else 0x01) | 0x04 | 0x08)
    fd = ctypes.CDLL(None, use_errno=True).syscall(
        437, parent, os.fsencode(name), ctypes.byref(how), ctypes.sizeof(how)
    )
    if fd < 0:
        error = ctypes.get_errno()
        if error in (errno.ENOSYS, errno.EINVAL):
            raise Rejected("filesystem.unsupported")
        raise OSError(error, os.strerror(error))
    return int(fd)


class _Stamp(NamedTuple):
    device: int
    inode: int
    mode: int
    links: int
    size: int
    mtime_ns: int
    ctime_ns: int


def _stamp(fd: int) -> _Stamp:
    s = os.fstat(fd)
    return _Stamp(
        s.st_dev,
        s.st_ino,
        s.st_mode,
        s.st_nlink,
        s.st_size,
        s.st_mtime_ns,
        s.st_ctime_ns,
    )


@contextmanager
def directory(parent: int, name: str) -> Iterator[int]:
    fd = _open(parent, name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOATIME)
    try:
        before = _stamp(fd)
        yield fd
        require(_stamp(fd) == before, "filesystem.changed")
    finally:
        os.close(fd)


@dataclass
class Entries:
    remaining: int

    def check(self, fd: int, expected: set[str], budget: Budget) -> None:
        """Enumerate the pinned parent used for subsequent child opens."""
        found: set[str] = set()
        with os.scandir(fd) as entries:
            for item in entries:
                budget.tick()
                self.remaining -= 1
                require(self.remaining >= 0, "limit.entries")
                require(item.name in expected, "filesystem.unexpected")
                found.add(item.name)
        require(found == expected, "filesystem.missing")


def read_regular(
    parent: int,
    name: str,
    budget: Budget,
    *,
    length: int | None = None,
    retain: bool = True,
    private: bool = False,
    consume: Callable[[bytes], None] | None = None,
) -> tuple[bytes, str]:
    """Pin type without activating a device. Reopen only that pinned inode."""
    pin = _open(parent, name, os.O_PATH)
    try:
        before = _stamp(pin)
        require(stat.S_ISREG(before.mode) and before.links == 1, "filesystem.file_type")
        if private:
            require(
                before.mode == stat.S_IFREG | 0o600
                and os.fstat(pin).st_uid == os.geteuid(),
                "storage.private",
            )
        size = before.size
        if length is None:
            require(size <= budget.limits.metadata_bytes, "limit.metadata")
        else:
            require(size <= budget.limits.artifact_bytes, "limit.artifact")
            require(size == length, "integrity.length")
        # This trusted procfs path is composed solely of our still-open FD.
        fd = os.open(
            f"/proc/self/fd/{pin}",
            os.O_RDONLY | os.O_NONBLOCK | os.O_NOATIME | os.O_CLOEXEC,
        )
        try:
            require(_stamp(fd) == before, "filesystem.changed")
            remaining = size
            chunks: list[bytes] = []
            digest = hashlib.sha256()
            while remaining:
                budget.tick()
                chunk = os.read(fd, min(remaining, 65536))
                require(bool(chunk), "integrity.length")
                if consume is not None:
                    consume(chunk)
                if retain:
                    chunks.append(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            require(not os.read(fd, 1), "integrity.length")
            require(_stamp(fd) == before, "filesystem.changed")
            budget.tick()
            return b"".join(chunks), digest.hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(pin)
