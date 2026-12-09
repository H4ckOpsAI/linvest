"""Bounded parent-side reader and lifecycle owner for a single Linux worker."""

import errno
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

from .contract import Budget, Document, Rejected, decode, deterministic_bytes, require
from .registry import Collector
from .worker import FRAME, HEADER, REFERENCE_ARTIFACT_BYTES


class WorkerFailure(Exception):
    """Stable v1 cause, never child-controlled diagnostic text."""


def _os_failure(error: OSError) -> WorkerFailure:
    if error.errno in (errno.ENOMEM, errno.EMFILE, errno.ENFILE, errno.EAGAIN):
        return WorkerFailure("resource_limit")
    return WorkerFailure("worker_failed")


@dataclass(frozen=True)
class Assignment:
    collector: Collector
    attempt: str
    profile_id: str = field(default="", kw_only=True)


@dataclass(frozen=True)
class Invocation(Assignment):
    scope: str
    observed: list[Document]
    length: int


def _launch(inv: Assignment) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-B",
            "-m",
            "linvest.worker",
            inv.collector.slot,
            inv.attempt,
            *([inv.profile_id] if inv.profile_id == "linux-system" else []),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd="/",
        env={},
        close_fds=True,
        start_new_session=True,
        bufsize=0,
        pipesize=4096,
    )


def _signal_group(pid: int, sig: signal.Signals) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass


def _exited(pid: int) -> os.waitid_result | None:
    return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)


def _stop(child: subprocess.Popen[bytes]) -> None:
    # WNOWAIT keeps the leader's PID reserved until our final group signal.
    # A missing waitable child invalidates ownership; never signal that number.
    try:
        exited = _exited(child.pid)
        _signal_group(child.pid, signal.SIGTERM)
        if exited is None:
            time.sleep(0.1)
        _signal_group(child.pid, signal.SIGKILL)
    except OSError:
        raise Rejected("supervisor.unresolved") from None
    finally:
        if child.stdout is not None:
            child.stdout.close()
        try:
            child.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            raise Rejected("supervisor.unresolved") from None


@contextmanager
def _session(inv: Assignment) -> Iterator[subprocess.Popen[bytes]]:
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise Rejected("supervisor.child_ownership")
    # The CLI owns SIGINT and waitpid. Defer Ctrl-C over creation and cleanup,
    # including the interval between exec and installing the parent's finally.
    original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    child = None
    try:
        try:
            child = _launch(inv)
        except OSError as exc:
            raise _os_failure(exc) from None
        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
        yield child
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
        try:
            if child is not None:
                _stop(child)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)


class _Reader:
    def __init__(
        self,
        fd: int,
        selector: selectors.BaseSelector,
        budget: Budget,
        check: Callable[[], float],
    ) -> None:
        self.fd = fd
        self.selector = selector
        self.budget = budget
        self.check = check

    def read(self, n: int) -> bytes:
        value = bytearray()
        while len(value) < n:
            try:
                ready = self.selector.select(self.check())
            except OSError as exc:
                raise _os_failure(exc) from None
            if ready:
                try:
                    chunk = os.read(self.fd, n - len(value))
                except BlockingIOError:
                    continue
                except OSError as exc:
                    raise _os_failure(exc) from None
                if not chunk:
                    break
                value.extend(chunk)
        return bytes(value)

    def receive(self, kind: bytes, maximum: int) -> bytes:
        _, payload = self.message({kind: maximum}, allow_failure=kind != b"H")
        return payload

    def message(
        self, allowed: dict[bytes, int], *, allow_failure: bool = True
    ) -> tuple[bytes, bytes]:
        head = self.read(HEADER.size)
        if len(head) != HEADER.size:
            raise WorkerFailure("worker_failed" if not head else "malformed_input")
        tag, size = HEADER.unpack(head)
        if allow_failure and tag == b"F" and size == 0:
            raise WorkerFailure("resource_limit")
        if tag not in allowed or size > allowed[tag]:
            raise WorkerFailure("malformed_input")
        payload = self.read(size)
        if len(payload) != size:
            raise WorkerFailure("malformed_input")
        return tag, payload

    def document(self, raw: bytes) -> Document:
        try:
            doc = decode(raw, self.budget.phase())
        except Rejected as exc:
            if exc.diagnostic.code in ("limit.work", "limit.time"):
                raise
            raise WorkerFailure("malformed_input") from None
        return doc

    def expect(self, kind: bytes, expected: Document) -> None:
        doc = self.document(
            self.receive(kind, min(FRAME, self.budget.limits.metadata_bytes))
        )
        if deterministic_bytes(doc) != deterministic_bytes(expected):
            raise WorkerFailure("malformed_input")


def supervise(
    inv: Invocation,
    budget: Budget,
    deadline: float,
    admit: Callable[[bytes], None],
    cancelled: Callable[[], bool] = lambda: False,
) -> None:
    if type(inv.length) is not int or not 0 <= inv.length <= min(
        REFERENCE_ARTIFACT_BYTES, budget.limits.artifact_bytes
    ):
        raise Rejected("limit.artifact")

    def exchange(reader: _Reader) -> None:
        reader.expect(
            b"H",
            {
                "protocol": "linvest/1",
                "attempt": inv.attempt,
                "collector": inv.collector.identifier,
                "version": inv.collector.version,
            },
        )
        reader.expect(
            b"A",
            {"scope": inv.scope, "length": inv.length, "observed": inv.observed},
        )
        data = bytearray()
        while len(data) < inv.length:
            part = reader.receive(b"D", inv.length - len(data))
            if not part:
                raise WorkerFailure("malformed_input")
            data.extend(part)
        reader.receive(b"E", 0)
        reader.check()
        admit(bytes(data))
        reader.expect(b"T", {"status": "success"})

    _run(inv, budget, deadline, exchange, cancelled)


def supervise_stream(
    inv: Assignment,
    budget: Budget,
    deadline: float,
    admit: Callable[[Document, Iterator[bytes]], None],
    observation: Callable[[Document], None],
    cancelled: Callable[[], bool],
    *,
    frame_bytes: int,
    profile_id: str,
    profile_version: str,
) -> Document:
    require(type(frame_bytes) is int and 0 < frame_bytes <= 16384, "limit.frame")
    terminal: Document = {}

    def exchange(reader: _Reader) -> None:
        reader.expect(
            b"H",
            {
                "protocol": "linvest/2",
                "profile": profile_id,
                "profile_version": profile_version,
                "collector": inv.collector.identifier,
                "version": inv.collector.version,
                "attempt": inv.attempt,
            },
        )
        maximum = min(FRAME, budget.limits.metadata_bytes)

        def chunks() -> Iterator[bytes]:
            while True:
                tag, data = reader.message({b"D": frame_bytes, b"E": 0})
                if tag == b"E":
                    reader.check()
                    return
                if not data:
                    raise WorkerFailure("malformed_input")
                yield data

        while True:
            tag, raw = reader.message({b"A": maximum, b"S": maximum, b"T": maximum})
            doc = reader.document(raw)
            reader.check()
            if tag == b"T":
                terminal.update(doc)
                return
            if tag == b"S":
                observation(doc)
            else:
                admit(doc, chunks())

    _run(inv, budget, deadline, exchange, cancelled)
    return terminal


def _run(
    inv: Assignment,
    budget: Budget,
    deadline: float,
    exchange: Callable[[_Reader], None],
    cancelled: Callable[[], bool],
) -> None:
    def check_run() -> None:
        if cancelled():
            raise KeyboardInterrupt
        budget.tick()

    def check() -> float:
        check_run()
        left = deadline - time.monotonic()
        if left <= 0:
            raise WorkerFailure("time_limit")
        return min(left, max(0.0, budget.deadline - time.monotonic()), 0.05)

    check()
    with _session(inv) as child:
        if child.stdout is None:
            raise RuntimeError("worker pipe missing")
        fd = child.stdout.fileno()
        try:
            selector = selectors.DefaultSelector()
        except OSError as exc:
            raise _os_failure(exc) from None
        with selector:
            try:
                os.set_blocking(fd, False)
                selector.register(fd, selectors.EVENT_READ)
            except OSError as exc:
                raise _os_failure(exc) from None
            reader = _Reader(fd, selector, budget, check)
            exchange(reader)
            if reader.read(1):
                raise WorkerFailure("malformed_input")
            while True:
                delay = check()
                try:
                    status = _exited(child.pid)
                except OSError:
                    raise Rejected("supervisor.unresolved") from None
                if status is not None:
                    check()
                    if status.si_code != os.CLD_EXITED or status.si_status != 0:
                        raise WorkerFailure("worker_failed")
                    break
                time.sleep(delay)
    check_run()
