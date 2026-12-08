"""Private, descriptor-relative operations for the coordinator on Linux x86-64."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

from .contract import Budget, Rejected, require
from .filesystem import _open, check_parent


def token() -> str:
    return uuid4().hex


def private(fd: int, *, folder: bool) -> os.stat_result:
    s = os.fstat(fd)
    expected = stat.S_IFDIR | 0o700 if folder else stat.S_IFREG | 0o600
    require(s.st_mode == expected and s.st_uid == os.geteuid(), "storage.private")
    require(folder or s.st_nlink == 1, "filesystem.file_type")
    return s


@contextmanager
def folder(parent: int, name: str) -> Iterator[int]:
    fd = _open(parent, name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOATIME)
    try:
        private(fd, folder=True)
        yield fd
    finally:
        os.close(fd)


def mkdir(parent: int, name: str, *, shared: bool = False) -> None:
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        if not shared:
            raise
    # Includes a racing creator whose mkdir has returned before its fsync.
    os.fsync(parent)


def check_case(fd: int) -> None:
    check_parent(fd, persistent=True)
    private(fd, folder=True)
    # A v1 original has exactly three directory levels. Refuse an operator
    # selection at any of them before creating the first staging entry.
    ancestor = os.dup(fd)
    try:
        for level in range(3):
            for marker in ("manifest.json", "checkpoint.json"):
                try:
                    os.stat(marker, dir_fd=ancestor, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                try:
                    raw = os.stat("raw", dir_fd=ancestor, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                require(not stat.S_ISDIR(raw.st_mode), "storage.case_overlaps_evidence")
            if level < 2:
                parent = os.open("..", os.O_DIRECTORY | os.O_PATH, dir_fd=ancestor)
                os.close(ancestor)
                ancestor = parent
    finally:
        os.close(ancestor)


@contextmanager
def case_directory(parent: int, name: str) -> Iterator[int]:
    # Operator selects the case as the final ancestor; it may itself be a mount.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def new_file(parent: int, name: str) -> Iterator[int]:
    fd = os.open(
        name,
        os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
        0o600,
        dir_fd=parent,
    )
    try:
        private(fd, folder=False)
        yield fd
    finally:
        os.close(fd)


def write_all(fd: int, data: bytes, budget: Budget) -> None:
    remaining = memoryview(data)
    while remaining:
        budget.tick()
        n = os.write(fd, remaining)
        if n <= 0:
            raise OSError(errno.EIO, "write stalled")
        remaining = remaining[n:]


def store_file(parent: int, name: str, data: bytes, budget: Budget) -> None:
    with new_file(parent, name) as fd:
        write_all(fd, data, budget)
        os.fsync(fd)


def rename_new(src: int, name: str, dst: int, target: str) -> None:
    # x86-64 renameat2(RENAME_NOREPLACE). All callers admit the platform first.
    rc = ctypes.CDLL(None, use_errno=True).syscall(
        316, src, os.fsencode(name), dst, os.fsencode(target), 1
    )
    if rc < 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EXDEV):
            raise Rejected("filesystem.unsupported")
        raise OSError(err, os.strerror(err))


def private_size(parent: int, name: str) -> int:
    fd = _open(parent, name, os.O_PATH)
    try:
        return private(fd, folder=False).st_size
    finally:
        os.close(fd)


def members(parent: int, budget: Budget) -> Iterator[str]:
    with os.scandir(parent) as entries:
        for i, entry in enumerate(entries, 1):
            budget.tick()
            require(i <= budget.limits.directory_entries, "limit.entries")
            yield entry.name


def sync_private_file(parent: int, name: str) -> None:
    """Sync the pinned regular inode when re-establishing an existing publication."""
    pin = _open(parent, name, os.O_PATH)
    try:
        private(pin, folder=False)
        fd = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_NOATIME | os.O_NONBLOCK)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        os.close(pin)
