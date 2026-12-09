"""Single installed, local journal query. Runs in the collector's process group."""

from __future__ import annotations

import ctypes
import os
import selectors
import stat
import subprocess
import time

from . import live_sources as live
from . import system_policy as policy
from .contract import Rejected
from .filesystem import _open, filesystem_type
from .system_sources import FILESYSTEMS, cause

SECONDS = policy.JOURNAL_SECONDS
REAP_SECONDS = 0.1


def streams(child: subprocess.Popen[bytes]) -> tuple[bytes, bytes, int]:
    if child.stdout is None or child.stderr is None:
        raise RuntimeError("journal pipes missing")
    buffers = [bytearray(), bytearray()]
    bounds = (policy.JOURNAL_BYTES, policy.DIAGNOSTIC_BYTES)
    flags = (policy.JOURNAL_STDOUT_LIMIT, policy.JOURNAL_STDERR_LIMIT)
    result = 0
    newlines = 0
    until = time.monotonic() + SECONDS
    with selectors.DefaultSelector() as ready:
        for i, stream in enumerate((child.stdout, child.stderr)):
            os.set_blocking(stream.fileno(), False)
            ready.register(stream, selectors.EVENT_READ, i)
        while ready.get_map() and not result:
            left = until - time.monotonic()
            if left <= 0:
                result |= policy.JOURNAL_TIMEOUT
                break
            for key, _ in ready.select(left):
                i = key.data
                data = buffers[i]
                try:
                    chunk = os.read(key.fd, min(bounds[i] - len(data) + 1, 16384))
                except BlockingIOError:
                    continue
                if not chunk:
                    ready.unregister(key.fileobj)
                else:
                    remaining = bounds[i] - len(data)
                    prefix = chunk[:remaining]
                    data.extend(prefix)
                    if len(chunk) > remaining:
                        result |= flags[i]
                    if i == 0:
                        newlines += prefix.count(b"\n")
                        if (
                            newlines + bool(data and not data.endswith(b"\n"))
                            > policy.LOG_RECORDS
                        ):
                            result |= policy.JOURNAL_RECORD_LIMIT
                    if result:
                        break
    if not result:
        try:
            child.wait(timeout=max(0, until - time.monotonic()))
        except subprocess.TimeoutExpired:
            result |= policy.JOURNAL_TIMEOUT
    if result:
        child.kill()
        child.wait(timeout=REAP_SECONDS)
    raw = bytes(buffers[0])
    if result & policy.JOURNAL_RECORD_LIMIT:
        raw = (
            b"\n".join(raw.split(b"\n", policy.LOG_RECORDS)[: policy.LOG_RECORDS])
            + b"\n"
        )
    return raw, bytes(buffers[1]), result


def query(root: int) -> list[live.Record]:
    start, mono = time.time_ns(), time.monotonic_ns()
    stdout = stderr = b""
    try:
        with live.opened(_open(root, policy.JOURNAL_PATH[1:], os.O_PATH)) as binary:
            info = os.fstat(binary)
            if (
                filesystem_type(binary) not in FILESYSTEMS
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o7022
                or info.st_nlink != 1
            ):
                raise live.SourceError("unsupported_source")
            # Prevent file capabilities or executable metadata from granting privilege.
            if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
                raise live.SourceError("unsupported_source")
            child = subprocess.Popen(
                (policy.JOURNAL_PATH, *policy.JOURNAL_ARGS),
                executable=f"/proc/self/fd/{binary}",
                pass_fds=(binary,),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd="/",
                env={"LC_ALL": "C", "TZ": "UTC"},
            )
            if child.stdout is None or child.stderr is None:
                raise RuntimeError("journal pipes missing")
            # Popen.__exit__ uses an unbounded wait. Close only the pipes here.
            # Any lifecycle failure aborts this worker and leaves the whole
            # group to its supervisor, including descendants holding pipe FDs.
            try:
                with child.stdout, child.stderr:
                    stdout, stderr, flags = streams(child)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError("journal utility lifecycle failed") from exc
            result = live.Value(policy.RESULT.pack(child.returncode, flags))
    except (OSError, live.SourceError, Rejected) as exc:
        result = live.Value(reason=cause(exc))
    end, until = time.time_ns(), time.monotonic_ns()
    return [
        live.Record(name, value, start, end, mono, until)
        for name, value in (
            ("result", result),
            ("stdout", live.Value(stdout)),
            ("stderr", live.Value(stderr)),
        )
    ]
