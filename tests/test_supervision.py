import os
import signal
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from linvest import contract, registry, synthetic
from linvest import supervision as s
from linvest.contract import DEFAULT_LIMITS, Budget, Rejected


def test_order_and_prerequisites():
    first, second, third, auth = registry.BUNDLED
    second = replace(second, required=(first.identifier,), volatility=90)
    third = replace(third, optional=(first.identifier,))
    assert registry.schedule((third, auth, second, first)) == [
        first,
        second,
        third,
        auth,
    ]
    assert auth.withheld({}) == "permission_denied"
    assert second.withheld({first.identifier: "failed"}) == "dependency_unavailable"
    assert third.withheld({first.identifier: "failed"}) is None


@pytest.mark.parametrize("damage", ["duplicate", "unknown", "cycle", "large"])
def test_invalid_registry(damage):
    a, b = registry.BUNDLED[:2]
    entries = {
        "duplicate": (a, a),
        "unknown": (replace(a, optional=("unknown",)),),
        "cycle": (
            replace(a, required=(b.identifier,)),
            replace(b, optional=(a.identifier,)),
        ),
        "large": (a,) * 65,
    }[damage]
    with pytest.raises(Rejected, match="plan."):
        registry.schedule(entries)


def peer(monkeypatch, profile, extra=()):
    children = []
    original = s.subprocess.Popen

    def launch(args, **kw):
        assert args[1:5] == ["-I", "-B", "-m", "linvest.worker"]
        child = original(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).with_name("worker_faults.py").resolve()),
                profile,
                *args[-2:],
                *extra,
            ],
            **kw,
        )
        children.append(child)
        return child

    monkeypatch.setattr(s.subprocess, "Popen", launch)
    return children


@pytest.mark.parametrize(
    "profile,reason,committed",
    [
        ("delayed", None, True),
        ("fragmented", None, True),
        ("inspect", None, True),
        ("signal_policy", None, True),
        ("limits", "resource_limit", False),
        ("descriptors", "resource_limit", False),
        *(
            (p, "malformed_input", False)
            for p in (
                "oversize",
                "malformed",
                "duplicate_key",
                "depth",
                "order",
                "identity",
                "collector",
                "version",
                "empty_frame",
                "interrupted",
                "excess",
            )
        ),
        *((p, "worker_failed", False) for p in ("early", "signal")),
        ("nonzero", "worker_failed", True),
        ("duplicate_terminal", "malformed_input", True),
        ("trailing", "malformed_input", True),
        ("late", "time_limit", True),
        *((p, "time_limit", False) for p in ("ignore", "stall", "partial")),
        ("cancel", "cancel", False),
    ],
)
def test_peer(monkeypatch, profile, reason, committed, tmp_path):
    inv = invocation()
    data = []
    started = time.monotonic()
    deadline = started + (1.25 if reason == "time_limit" else 4)
    monkeypatch.setenv("LINVEST_PRIVATE_TEST", "must not reach worker")
    with (tmp_path / "store").open("wb") as store:
        os.set_inheritable(store.fileno(), True)
        info = os.fstat(store.fileno())
        children = peer(monkeypatch, profile, (str(info.st_dev), str(info.st_ino)))
        count = len(os.listdir("/proc/self/fd"))

        def run():
            s.supervise(
                inv,
                Budget(DEFAULT_LIMITS),
                deadline,
                data.append,
                lambda: profile == "cancel" and time.monotonic() - started > 0.5,
            )

        if reason == "cancel":
            with pytest.raises(KeyboardInterrupt):
                run()
        elif reason:
            with pytest.raises(s.WorkerFailure, match=reason):
                run()
        else:
            run()
        assert len(os.listdir("/proc/self/fd")) == count
    assert data == ([synthetic.STREAMS["process"]] if committed else [])
    assert time.monotonic() < deadline + 2
    assert children[0].returncode is not None
    if profile == "ignore":
        assert children[0].returncode == -signal.SIGKILL
    with pytest.raises(ChildProcessError):
        os.waitpid(children[0].pid, os.WNOHANG)


def invocation():
    return s.Invocation(
        registry.BUNDLED[0],
        "b" * 32,
        "selected",
        synthetic.terminal("process", "b" * 32, None)["scopes"][0]["observed"],
        31,
    )


@pytest.mark.parametrize(
    "length,ceiling,accepted",
    [
        (-1, 1024, False),
        (True, 1024, False),
        (1.0, 1024, False),
        (0, 1024, True),
        (128, 1024, True),
        (129, 1024, False),
        (64, 64, True),
        (65, 64, False),
    ],
)
def test_reference_transfer_bound(monkeypatch, length, ceiling, accepted):
    inv = replace(invocation(), length=length)
    budget = Budget(replace(DEFAULT_LIMITS, artifact_bytes=ceiling))
    deadline = time.monotonic() + 4
    if accepted:
        peer(monkeypatch, "transfer_bound", (str(length),))
        data = []
        s.supervise(inv, budget, deadline, data.append)
        assert data == [b"x" * length]
    else:
        monkeypatch.setattr(s, "_launch", pytest.fail)
        with pytest.raises(Rejected, match="limit.artifact"):
            s.supervise(inv, budget, deadline, pytest.fail)


@pytest.mark.parametrize(
    "outcome", ["near_deadline", "slow_cleanup", "run_expired", "cleanup_failed"]
)
def test_completion_and_cleanup_deadlines(monkeypatch, outcome):
    children = peer(monkeypatch, "delayed")
    # Real protocol and process lifecycle with deterministic deadline boundaries.
    started = time.monotonic()
    now = None

    def monotonic():
        return time.monotonic() if now is None else now

    clock = SimpleNamespace(monotonic=monotonic, sleep=time.sleep)
    monkeypatch.setattr(s, "time", clock)
    monkeypatch.setattr(contract, "time", clock)
    budget = Budget(replace(DEFAULT_LIMITS, seconds=2))
    deadline = started + 1
    exited = s._exited
    stop = s._stop

    def observe_exit(pid):
        nonlocal now
        status = exited(pid)
        if status is not None:
            now = deadline - 0.001
        return status

    def cleanup(child):
        nonlocal now
        stop(child)
        if outcome == "slow_cleanup":
            now = deadline + 0.25
        elif outcome == "run_expired":
            now = budget.deadline + 0.25

    def signal_group(pid, sig):
        raise PermissionError

    monkeypatch.setattr(s, "_exited", observe_exit)
    monkeypatch.setattr(s, "_stop", cleanup)
    if outcome == "cleanup_failed":
        monkeypatch.setattr(s, "_signal_group", signal_group)
    data = []
    if outcome in ("run_expired", "cleanup_failed"):
        code = "limit.time" if outcome == "run_expired" else "supervisor.unresolved"
        with pytest.raises(Rejected, match=code):
            s.supervise(invocation(), budget, deadline, data.append)
    else:
        s.supervise(invocation(), budget, deadline, data.append)
    assert data == [synthetic.STREAMS["process"]]
    assert children[0].returncode == 0 and children[0].stdout.closed
    with pytest.raises(ChildProcessError):
        os.waitpid(children[0].pid, os.WNOHANG)


def test_launch_failure(monkeypatch):
    def denied(inv):
        raise PermissionError

    monkeypatch.setattr(s, "_launch", denied)
    with pytest.raises(s.WorkerFailure, match="worker_failed"):
        s.supervise(
            invocation(), Budget(DEFAULT_LIMITS), time.monotonic() + 3, pytest.fail
        )


def test_retained_descriptor(monkeypatch):
    # This test temporarily adopts orphaned grandchildren so it can wait for
    # the actual process and verify its exit signal. Production never does so.
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    old = ctypes.c_int()
    assert libc.prctl(37, ctypes.byref(old), 0, 0, 0) == 0
    assert libc.prctl(36, 1, 0, 0, 0) == 0
    try:
        children = peer(monkeypatch, "descendant")
        data = []
        with pytest.raises(s.WorkerFailure, match="time_limit"):
            s.supervise(
                invocation(),
                Budget(DEFAULT_LIMITS),
                time.monotonic() + 1.25,
                data.append,
            )
        assert data == [synthetic.STREAMS["process"]] and children[0].returncode == 0
        end = time.monotonic() + 2
        while time.monotonic() < end:
            pid, status = os.waitpid(-children[0].pid, os.WNOHANG)
            if pid:
                assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
                break
            time.sleep(0.02)
        else:
            pytest.fail("descendant still running")
    finally:
        assert libc.prctl(36, old.value, 0, 0, 0) == 0


def test_interrupt_during_launch(monkeypatch):
    children = peer(monkeypatch, "ignore")
    launch = s._launch

    def interrupt(inv):
        child = launch(inv)
        os.kill(os.getpid(), signal.SIGINT)
        return child

    monkeypatch.setattr(s, "_launch", interrupt)
    with pytest.raises(KeyboardInterrupt):
        s.supervise(
            invocation(), Budget(DEFAULT_LIMITS), time.monotonic() + 4, pytest.fail
        )
    assert children[0].returncode in (-signal.SIGKILL, -signal.SIGTERM)


def test_auto_reaping_rejected(monkeypatch):
    monkeypatch.setattr(signal, "getsignal", lambda sig: signal.SIG_IGN)
    monkeypatch.setattr(s, "_launch", pytest.fail)
    with pytest.raises(Rejected, match="supervisor.child_ownership"):
        s.supervise(
            invocation(), Budget(DEFAULT_LIMITS), time.monotonic() + 4, pytest.fail
        )


def test_ipc_exhaustion_reaps_child(monkeypatch):
    import errno

    children = peer(monkeypatch, "stall")

    def exhausted():
        raise OSError(errno.EMFILE, "test")

    monkeypatch.setattr(s.selectors, "DefaultSelector", exhausted)
    with pytest.raises(s.WorkerFailure, match="resource_limit"):
        s.supervise(
            invocation(), Budget(DEFAULT_LIMITS), time.monotonic() + 4, pytest.fail
        )
    assert children[0].returncode is not None
