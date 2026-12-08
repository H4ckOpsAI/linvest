import errno
import hashlib
import json
import os
import sys
import time
import tracemalloc
from pathlib import Path

import pytest
from test_persistence import STAGE, admitted, checkpoint, opened, stage

from linvest import persistence as p
from linvest import profiles, storage, supervision
from linvest.contract import Limits, Rejected, deterministic_bytes

PROFILE = profiles.GENERATED
META = {"scope": "primary", "member": 0, "length": None, "method": "synthetic"}


def begin(fd, **kw):
    return p.transaction(fd, STAGE, create=True, profile=PROFILE, **kw)


def capture(fd, **kw):
    return p.capture_stream(fd, STAGE, profile=PROFILE, **kw)


def test_stream_capture_and_recovery(workspace):
    with opened(workspace) as fd:
        pub = capture(fd)
        verified = admitted(workspace, pub)
        digest = hashlib.sha256(bytes(range(256)) * 4096).hexdigest()
        assert verified.snapshot.objects == {digest: bytes(range(256)) * 4096}
        doc = json.loads(verified.snapshot.manifest_bytes)
        assert [r["sha256"] for r in doc["artifacts"]] == [digest] * 3
        assert len({r["artifact_id"] for r in doc["artifacts"]}) == 3
        assert [s["coverage"] for s in doc["attempts"][0]["scopes"]] == [
            "complete",
            "partial",
        ]
        assert doc["attempts"][1]["status"] == "skipped"
        assert (
            pub.logical_bytes == 3 << 20
            and pub.physical_bytes == pub.pending_peak_bytes == 1 << 20
        )
        assert p.recover(fd, STAGE).manifest_sha256 == pub.manifest_sha256
        assert (
            workspace / "bundles" / pub.bundle_id / "manifest.json"
        ).read_bytes() == verified.snapshot.manifest_bytes


def peer(monkeypatch, scenario):
    original = supervision.subprocess.Popen

    def launch(args, **kw):
        return original(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).with_name("stream_peer.py")),
                scenario,
                args[-1],
            ],
            **kw,
        )

    monkeypatch.setattr(supervision.subprocess, "Popen", launch)


@pytest.mark.parametrize(
    "scenario",
    [
        "binding",
        "closed",
        "duplicate_scope",
        "scope",
        "metadata",
        "short",
        "negative",
        "illegal",
        "oversize",
        "unsolicited",
        "malformed",
        "empty_frame",
        "truncated",
        "eof",
        "failed",
        "status",
        "trailing",
        "exit",
        "stall",
    ],
)
def test_worker_failure_preserves_progress(workspace, monkeypatch, scenario):
    peer(monkeypatch, scenario)
    if scenario == "stall":
        original = supervision.supervise_stream

        def timed(inv, budget, deadline, *args, **kwargs):
            return original(
                inv, budget, min(deadline, time.monotonic() + 1), *args, **kwargs
            )

        monkeypatch.setattr(supervision, "supervise_stream", timed)
    with opened(workspace) as fd:
        before = len(os.listdir("/proc/self/fd"))
        pub = capture(fd)
        assert len(os.listdir("/proc/self/fd")) == before
        doc = json.loads(admitted(workspace, pub).snapshot.manifest_bytes)
        row = doc["attempts"][0]
        assert row["reasons"] == [
            {
                "binding": "malformed_input",
                "stall": "time_limit",
                "eof": "worker_failed",
                "failed": "read_error",
                "exit": "worker_failed",
            }.get(scenario, "malformed_input")
        ]
        assert row["status"] == ("timed_out" if scenario == "stall" else "failed")
        assert doc["attempts"][1]["reasons"] == ["dependency_unavailable"]
        assert len(doc["artifacts"]) == (
            0 if scenario == "binding" else 2 if scenario in ("trailing", "exit") else 1
        )
        if scenario != "binding":
            assert row["scopes"][0]["observed"] == [{"source": "primary", "member": 0}]
            assert row["scopes"][0]["reasons"] == ["source_absent"]
        assert not list((stage(workspace) / "tmp").iterdir())


@pytest.mark.parametrize("fault", ["cancel", "write", "commit", "publication"])
def test_interruption_reopens_committed_progress(workspace, monkeypatch, fault):
    original = storage.write_all

    def fail(fd, data, budget):
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        recorded = (
            json.loads(checkpoint(workspace).read_bytes())["body"]["manifest"]
            if checkpoint(workspace).exists()
            else {}
        )
        if len(recorded.get("artifacts", [])) == 1:
            if fault == "write" and path.name.startswith("object-"):
                raise OSError(errno.ENOSPC, "injected")
            if fault == "commit" and path.name.startswith("checkpoint-"):
                raise OSError(errno.EIO, "injected")
        if fault == "publication" and "bundle-" + STAGE in path.parts:
            raise OSError(errno.EDQUOT, "injected")
        return original(fd, data, budget)

    def cancelled():
        return (
            fault == "cancel"
            and bool(list((stage(workspace) / "tmp").glob("object-*")))
            and bool(
                json.loads(checkpoint(workspace).read_bytes())["body"]["manifest"][
                    "artifacts"
                ]
            )
        )

    with opened(workspace) as fd:
        with monkeypatch.context() as m:
            m.setattr(storage, "write_all", fail)
            with pytest.raises(KeyboardInterrupt if fault == "cancel" else OSError):
                capture(fd, cancelled=cancelled)
        assert list((workspace / "bundles").iterdir()) == []
        pub = p.recover(fd, STAGE)
        doc = json.loads(admitted(workspace, pub).snapshot.manifest_bytes)
        assert len(doc["artifacts"]) == (3 if fault == "publication" else 1)
        assert pub.capture_state == "incomplete" and pub.physical_bytes == 1 << 20
        assert doc["reasons"] == (
            ["storage_full"] if fault == "write" else ["interrupted"]
        )
        assert not list((stage(workspace) / "tmp").iterdir())


@pytest.mark.parametrize(
    "limit,value,retained",
    [
        ("artifact_bytes", 20000, 0),
        ("logical_bytes", (1 << 20) + 8192, 1),
        ("physical_bytes", (2 << 20) - 1, 1),
    ],
)
def test_incremental_limits(workspace, limit, value, retained):
    with opened(workspace) as fd:
        with pytest.raises(Rejected, match="limit."):
            capture(fd, limits=Limits(**{limit: value}))
        pub = p.recover(fd, STAGE)
        doc = json.loads(admitted(workspace, pub).snapshot.manifest_bytes)
        assert len(doc["artifacts"]) == retained
        assert doc["reasons"] == ["byte_limit"]


@pytest.mark.parametrize(
    "field",
    [
        "profile_id",
        "profile_version",
        "capture_id",
        "version",
        "collector_version",
        "selector",
        "extent",
        "sha256",
        "attempt_id",
        "active",
        "physical",
        "attempt_duration_ns",
    ],
)
def test_profile_bound_recovery(workspace, field):
    with opened(workspace) as fd:
        with begin(fd) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"x"]))
        cp = checkpoint(workspace)
        data = json.loads(cp.read_bytes())
        body = data["body"]
        doc = body["manifest"]
        if field.startswith("profile"):
            doc["context"][field] = "foreign"
        elif field == "capture_id":
            doc["capture_id"] = "cap-" + "0" * 32
        elif field == "version":
            data["version"] = 1
        elif field == "collector_version":
            doc["plan"][0][field] = "0"
        elif field == "selector":
            doc["plan"][0]["requested"][0]["selector"] = {"other": True}
        elif field == "extent":
            doc["attempts"][0]["scopes"][0]["observed"][0]["member"] = 1
        elif field == "sha256":
            doc["artifacts"][0].update(sha256="1" * 64, path="raw/sha256/" + "1" * 64)
        elif field == "attempt_id":
            doc["artifacts"][0][field] = "0" * 32
        elif field == "active":
            body["active"] = None
        elif field == "physical":
            body["limits"]["artifact_bytes"] = 2
        else:
            doc["context"]["limits"][field] = 7
        data["sha256"] = p.sha(deterministic_bytes(body))
        cp.write_bytes(deterministic_bytes(data))
        with pytest.raises(FileNotFoundError if field == "sha256" else Rejected):
            p.recover(fd, STAGE)
        assert cp.read_bytes() == deterministic_bytes(data)
        assert not list((workspace / "bundles").iterdir())


def test_stream_count_and_empty(workspace):
    with opened(workspace) as fd, begin(fd) as tx:
        tx.start("generated")
        for scope, member in (("primary", 0), ("primary", 1), ("secondary", 0)):
            tx.admit_stream(dict(META, scope=scope, member=member, length=0), iter(()))
        with pytest.raises(Rejected, match="limit.records"):
            tx.admit_stream(dict(META, scope="secondary", member=1), iter(()))
        assert (
            len(tx.state.manifest["artifacts"]) == 3 and len(os.listdir(tx.blobs)) == 1
        )


def test_admission_heap(workspace):
    peaks = []
    data = b"x" * 16384
    with opened(workspace) as fd, begin(fd) as tx:
        tx.start("generated")
        for member, frames in enumerate((8, 256)):
            tracemalloc.start()
            try:
                tx.admit_stream(
                    dict(META, member=member), (data for _ in range(frames))
                )
                peaks.append(tracemalloc.get_traced_memory()[1])
            finally:
                tracemalloc.stop()
        print("admission peak bytes at 128 KiB and 4 MiB", peaks)
        assert max(peaks) < 1 << 20 and peaks[1] - peaks[0] < 256 << 10


def test_unregistered_policy_rejected_before_creation(workspace):
    from dataclasses import replace

    with opened(workspace) as fd, pytest.raises(Rejected, match="unsupported.profile"):
        p.capture_stream(fd, STAGE, profile=replace(PROFILE, method="file_read"))
    assert not list(workspace.iterdir())


@pytest.mark.parametrize("fault", ["run_work", "attempt_work", "run_time"])
def test_stream_budgets(workspace, monkeypatch, fault):
    if fault == "run_work":
        # Lower the investigation work budget through its ordinary interface.
        limits = Limits(work=4000)
    else:
        limits = Limits()
    original = storage.write_all

    def consume(fd, data, budget):
        if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith("object-"):
            if fault == "attempt_work":
                budget.tick(32768)
            elif fault == "run_time":
                budget.parent.deadline = time.monotonic() - 1
        return original(fd, data, budget)

    with opened(workspace) as fd:
        with monkeypatch.context() as m:
            m.setattr(storage, "write_all", consume)
            with pytest.raises(
                Rejected, match="limit.time" if fault == "run_time" else "limit.work"
            ):
                capture(fd, limits=limits)
        pub = p.recover(fd, STAGE)
        assert pub.capture_state == "incomplete"
        assert admitted(workspace, pub).snapshot is not None


def test_recovery_refuses_corrupt_duplicate(workspace):
    with opened(workspace) as fd, begin(fd) as tx:
        tx.start("generated")
        tx.admit_stream(META, iter([b"first"]))
        key = tx.state.manifest["artifacts"][0]["sha256"]
        (stage(workspace) / "raw" / "sha256" / key).write_bytes(b"other")
        with pytest.raises(Rejected, match="integrity.digest"):
            tx.admit_stream(dict(META, member=1), iter([b"first"]))
    with opened(workspace) as fd, pytest.raises(Rejected, match="integrity.digest"):
        p.recover(fd, STAGE)
    assert len(list((stage(workspace) / "tmp").iterdir())) == 1
    assert not list((workspace / "bundles").iterdir())


@pytest.mark.parametrize("count", [8, 256])
def test_supervised_stream_memory(workspace, monkeypatch, count):
    peer(monkeypatch, "measure" + str(count))
    with opened(workspace) as fd, begin(fd) as tx:
        attempt = tx.start("generated")
        collector = PROFILE.collectors[0]
        tracemalloc.start()
        try:
            terminal = supervision.supervise_stream(
                supervision.Assignment(collector, attempt),
                tx.budget,
                tx.started + 5,
                tx.admit_stream,
                tx.observe_scope,
                lambda: False,
                frame_bytes=16384,
                profile_id=PROFILE.identifier,
                profile_version=PROFILE.version,
            )
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        row = PROFILE.terminal(tx.state.manifest["attempts"][-1], terminal)
        tx.commit_attempt(row, active=None)
        assert tx.pending_peak == 16384 * count
        print("supervised coordinator bytes, traced peak", tx.pending_peak, peak)
        assert peak < 1 << 20


def test_general_checkpoint_after_process_death(workspace):
    import subprocess

    code = """
import os,sys
from linvest.persistence import transaction
from linvest.profiles import GENERATED
fd=os.open(sys.argv[1],os.O_DIRECTORY)
with transaction(fd,sys.argv[2],create=True,profile=GENERATED) as tx:
    tx.start("generated")
    meta={"scope":"primary","member":0,"method":"synthetic","length":None}
    tx.admit_stream(meta,iter([b"committed"]))
    def stopped():
        yield b"uncommitted"
        os._exit(39)
    tx.admit_stream(dict(meta,member=1),stopped())
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code, str(workspace), STAGE], check=False
    )
    assert proc.returncode == 39
    assert [f.read_bytes() for f in (stage(workspace) / "tmp").iterdir()] == [
        b"uncommitted"
    ]
    with opened(workspace) as fd:
        pub = p.recover(fd, STAGE)
        doc = json.loads(admitted(workspace, pub).snapshot.manifest_bytes)
        assert [a["sha256"] for a in doc["artifacts"]] == [
            hashlib.sha256(b"committed").hexdigest()
        ]
        assert doc["attempts"][0]["scopes"][0]["coverage"] == "partial"
        assert not list((stage(workspace) / "tmp").iterdir())


def test_deadline_during_object_install(workspace, monkeypatch):
    install = p.Transaction.install_object

    def late(tx, temp, key, size):
        install(tx, temp, key, size)
        tx.started -= 6

    with opened(workspace) as fd:
        with monkeypatch.context() as m:
            m.setattr(p.Transaction, "install_object", late)
            with pytest.raises(Rejected, match="limit.time"):
                capture(fd)
        assert len(list((stage(workspace) / "raw" / "sha256").iterdir())) == 1
        doc = json.loads(
            admitted(workspace, p.recover(fd, STAGE)).snapshot.manifest_bytes
        )
        assert doc["artifacts"] == [] and doc["reasons"] == ["time_limit"]
        assert doc["attempts"][0]["status"] == "timed_out"
