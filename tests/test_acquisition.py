import errno
import hashlib
import json
import os
import stat
import sys
import time
import tracemalloc
from dataclasses import replace
from pathlib import Path

import pytest
from test_persistence import STAGE, admitted, checkpoint, opened, stage

from linvest import cli, profiles, storage, supervision
from linvest import persistence as p
from linvest.contract import Budget, FramedArray, Limits, Rejected, deterministic_bytes
from linvest.system_profile import SYSTEM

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


def test_general_checkpoint_after_process_death(workspace, monkeypatch, capfd):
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
        [sys.executable, "-I", "-c", code, str(workspace), STAGE],
        check=False,
        timeout=15,
    )
    assert proc.returncode == 39
    temporary = stage(workspace) / "tmp"
    assert [f.read_bytes() for f in temporary.iterdir()] == [b"uncommitted"]
    assert not list((workspace / "bundles").iterdir())
    before = json.loads(checkpoint(workspace).read_bytes())
    body = before["body"]
    manifest = body["manifest"]
    assert before["version"] == 2 and not body["sealed"]
    (attempt,) = manifest["attempts"]
    (artifact,) = manifest["artifacts"]
    assert body["active"] == attempt["attempt_id"] == artifact["attempt_id"]
    data = b"committed"
    key = hashlib.sha256(data).hexdigest()
    assert (artifact["source"], artifact["length"], artifact["sha256"]) == (
        "primary/0",
        len(data),
        key,
    )
    assert (stage(workspace) / "raw/sha256" / key).read_bytes() == data

    def forbidden(*args, **kwargs):
        pytest.fail("recovery dispatched acquisition")

    monkeypatch.setattr(supervision, "supervise_stream", forbidden)
    monkeypatch.setattr(supervision, "supervise", forbidden)

    def invoke(*args):
        assert cli.main([*map(str, args), "--format", "json"]) == 1
        output, error = capfd.readouterr()
        assert not error
        return json.loads(output)

    recover = ("recover", "--case", workspace, STAGE)
    recovered = invoke(*recover)
    assert recovered["disposition"] == "published_synced"
    root = workspace / "bundles" / ("bundle-" + STAGE)
    manifest_file = root / "manifest.json"
    contents = manifest_file.read_bytes()
    digest = hashlib.sha256(contents).hexdigest()
    assert (
        recovered["bundle_id"] == root.name and recovered["manifest_sha256"] == digest
    )
    assert json.loads(contents) == manifest
    after = json.loads(checkpoint(workspace).read_bytes())
    assert after["body"] == dict(body, active=None, sealed=True)
    assert {f.name: f.read_bytes() for f in (root / "raw/sha256").iterdir()} == {
        key: data
    }
    assert not list(temporary.iterdir())

    verified = invoke("verify", root, "--manifest-sha256", digest)
    assert (verified["disposition"], verified["authenticity_reference"]) == (
        "valid_incomplete",
        "matched",
    )
    assert verified["logical_bytes"] == verified["physical_bytes"] == len(data)
    assert attempt["status"] == "failed" and attempt["reasons"] == ["interrupted"]
    assert [
        (s["scope_id"], s["coverage"], s["observed"]) for s in attempt["scopes"]
    ] == [
        ("primary", "partial", [{"source": "primary", "member": 0}]),
        ("secondary", "unknown", []),
    ]
    coverage = {
        (row["slot_id"], row["scope_id"]): (
            row["attempt_id"],
            row["attempt_status"],
            row["coverage"],
            row["reasons"],
        )
        for row in verified["coverage"]
    }
    assert len(coverage) == len(verified["coverage"])
    aid = attempt["attempt_id"]
    assert coverage == {
        ("generated", "primary"): (aid, "failed", "partial", ["interrupted"]),
        ("generated", "secondary"): (aid, "failed", "unknown", ["interrupted"]),
        ("restricted", "primary"): (None, None, "unknown", ["interrupted"]),
        ("restricted", "secondary"): (None, None, "unknown", ["interrupted"]),
    }

    blobs = root / "raw/sha256"
    object_file = blobs / key

    def publication_snapshot():
        assert set(root.parent.iterdir()) == {root}
        assert set(root.rglob("*")) == {manifest_file, blobs.parent, blobs, object_file}
        files = {}
        for path in (manifest_file, object_file):
            with os.fdopen(
                os.open(path, os.O_RDONLY | os.O_NOATIME | os.O_NOFOLLOW), "rb"
            ) as file:
                info = os.fstat(file.fileno())
                assert stat.S_ISREG(info.st_mode)
                files[path] = (
                    file.read(),
                    info.st_ino,
                    info.st_mode,
                    info.st_atime_ns,
                    info.st_mtime_ns,
                )
        return files

    published = publication_snapshot()
    assert published[manifest_file][0] == contents
    assert published[object_file][0] == data
    inode = root.stat().st_ino
    repeated = invoke(*recover)
    assert repeated["disposition"] == "existing_synced"
    assert repeated["bundle_id"] == root.name and repeated["manifest_sha256"] == digest
    assert root.stat().st_ino == inode
    assert publication_snapshot() == published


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


@pytest.mark.parametrize("phase", ["prepare", "store", "replace", "sync"])
@pytest.mark.parametrize("clock", ["attempt", "run"])
def test_admission_checkpoint_deadlines(workspace, monkeypatch, phase, clock):
    now = 100.0
    monkeypatch.setattr(p.time, "monotonic", lambda: now)

    def expire():
        nonlocal now
        now += 6 if clock == "attempt" else 11

    with opened(workspace) as fd:
        with begin(fd) as tx:
            tx.start("generated")
            before = checkpoint(workspace).read_bytes()
            if phase == "prepare":
                encode = p.Checkpoint.encode

                def late(state):
                    data = encode(state)
                    expire()
                    return data

                monkeypatch.setattr(p.Checkpoint, "encode", late)
            elif phase == "store":
                store = storage.store_file

                def late(*args):
                    store(*args)
                    expire()

                monkeypatch.setattr(storage, "store_file", late)
            elif phase == "replace":
                replace = os.replace

                def late(*args, **kwargs):
                    result = replace(*args, **kwargs)
                    expire()
                    return result

                monkeypatch.setattr(os, "replace", late)
            else:
                sync = os.fsync
                synced = []

                def late(fd):
                    sync(fd)
                    if (
                        fd in (tx.root, tx.tmp)
                        and checkpoint(workspace).read_bytes() != before
                    ):
                        synced.append(fd)
                        if fd == tx.root:
                            expire()

                monkeypatch.setattr(os, "fsync", late)
            if clock == "run":
                with pytest.raises(Rejected, match="limit.time"):
                    tx.admit_stream(META, iter([b"original"]))
            else:
                tx.admit_stream(META, iter([b"original"]))
            visible = clock == "attempt" or phase in ("replace", "sync")
            assert (checkpoint(workspace).read_bytes() != before) == visible
            assert bool(tx.state.manifest["artifacts"]) == visible
            assert tx.checkpoint_failed == (clock == "run" and phase == "store")
            if phase == "sync":
                assert synced == [tx.root, tx.tmp]
        monkeypatch.undo()
        verified = admitted(workspace, p.recover(fd, STAGE)).snapshot
        assert list(verified.objects.values()) == ([b"original"] if visible else [])


def test_expiry_at_stream_end_discards_prefix(workspace, monkeypatch):
    now = 100.0
    monkeypatch.setattr(p.time, "monotonic", lambda: now)

    def late_end():
        nonlocal now
        yield b"prefix"
        now += 5

    with opened(workspace) as fd, begin(fd) as tx:
        tx.start("generated")
        with pytest.raises(supervision.WorkerFailure, match="time_limit"):
            tx.admit_stream(META, late_end())
        assert not tx.transfer_open
        assert not os.listdir(tx.tmp) and not os.listdir(tx.blobs)
        assert not tx.state.manifest["artifacts"]


@pytest.mark.parametrize("phase", ["claim", "checkpoint"])
def test_scope_deadline_preserves_admitted_evidence(workspace, monkeypatch, phase):
    peer(monkeypatch, "failed")
    now = 100.0
    monkeypatch.setattr(p.time, "monotonic", lambda: now)
    if phase == "claim":
        observe = type(PROFILE).observation

        def late(self, row, claim):
            nonlocal now
            progress = observe(self, row, claim)
            now += 5
            return progress

        monkeypatch.setattr(type(PROFILE), "observation", late)
    else:
        commit = p.Transaction.commit

        def late(tx, state):
            nonlocal now
            if state.active and state.manifest["attempts"][-1]["scopes"][0][
                "reasons"
            ] == ["source_absent"]:
                now += 5
            commit(tx, state)

        monkeypatch.setattr(p.Transaction, "commit", late)
    with opened(workspace) as fd:
        pub = capture(fd)
        snapshot = admitted(workspace, pub).snapshot
    row = json.loads(snapshot.manifest_bytes)["attempts"][0]
    assert row["status"] == "timed_out" and row["reasons"] == ["time_limit"]
    assert row["scopes"][0]["coverage"] == "partial"
    assert row["scopes"][0]["reasons"] == [
        "time_limit" if phase == "claim" else "source_absent"
    ]
    assert list(snapshot.objects.values()) == [b"saved"]


def test_exact_stream_stage_entry_limits(workspace):
    with opened(workspace) as fd:
        with (
            pytest.raises(Rejected, match="limit.entries"),
            begin(fd, limits=Limits(directory_entries=3)),
        ):
            pytest.fail("an unrecoverable transaction was created")
        assert not list(workspace.iterdir())
        with begin(fd, limits=Limits(directory_entries=5)) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"same"]))
            tx.admit_stream(dict(META, member=1), iter([b"same"]))
            with pytest.raises(Rejected, match="limit.entries"):
                tx.admit_stream(dict(META, scope="secondary"), iter([b"different"]))
            assert not tx.transfer_open and not os.listdir(tx.tmp)
            assert len(os.listdir(tx.blobs)) == 1
            assert len(tx.state.manifest["artifacts"]) == 2
        with pytest.raises(Rejected, match="limit.entries"):
            p.recover(fd, STAGE, Limits(directory_entries=4))
        pub = p.recover(fd, STAGE, Limits(directory_entries=5))
        assert pub.logical_bytes == 8
        assert list(admitted(workspace, pub).snapshot.objects.values()) == [b"same"]


@pytest.mark.parametrize(
    "phase,entries", [("prefix", 6), ("install", 6), ("replace", 7)]
)
def test_stream_stage_residue_exact_entries(workspace, monkeypatch, phase, entries):
    def interrupted():
        yield b"excluded"
        raise KeyboardInterrupt

    with opened(workspace) as fd:
        with begin(fd, limits=Limits(directory_entries=6)) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"committed"]))
            before = checkpoint(workspace).read_bytes()
            with monkeypatch.context() as m:
                if phase == "install":
                    install = tx.install_object

                    def stop(*args):
                        install(*args)
                        raise KeyboardInterrupt

                    m.setattr(tx, "install_object", stop)
                elif phase == "replace":

                    def stop(*args, **kwargs):
                        raise OSError(errno.EIO, "checkpoint replacement failed")

                    m.setattr(os, "replace", stop)
                with pytest.raises(
                    OSError if phase == "replace" else KeyboardInterrupt
                ):
                    tx.admit_stream(
                        dict(META, member=1),
                        interrupted() if phase == "prefix" else iter([b"excluded"]),
                    )
        residue = set(stage(workspace).rglob("*"))
        assert len(residue) == entries
        with pytest.raises(Rejected, match="limit.entries"):
            p.recover(fd, STAGE, Limits(directory_entries=entries - 1))
        assert set(stage(workspace).rglob("*")) == residue
        assert checkpoint(workspace).read_bytes() == before
        pub = p.recover(fd, STAGE, Limits(directory_entries=entries))
        assert list(admitted(workspace, pub).snapshot.objects.values()) == [
            b"committed"
        ]
        assert not list((stage(workspace) / "tmp").iterdir())


def test_stream_candidate_exact_operational_entry_boundary(workspace, monkeypatch):
    with opened(workspace) as fd:
        with begin(fd, limits=Limits(directory_entries=5)) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"committed"]))
            tx.seal("interrupted")
            with monkeypatch.context() as m:

                def stop(*args):
                    raise KeyboardInterrupt

                m.setattr(storage, "rename_new", stop)
                with pytest.raises(Rejected, match="publication.rename_failed"):
                    tx.publish()
        before = checkpoint(workspace).read_bytes()
        candidate = stage(workspace) / "tmp" / ("bundle-" + STAGE)
        contents = {
            path: path.read_bytes() for path in candidate.rglob("*") if path.is_file()
        }
        with pytest.raises(Rejected, match="limit.entries"):
            p.recover(fd, STAGE, Limits(directory_entries=9))
        assert checkpoint(workspace).read_bytes() == before
        assert all(path.read_bytes() == data for path, data in contents.items())
        pub = p.recover(fd, STAGE, Limits(directory_entries=10))
        assert not candidate.exists()
        assert list(admitted(workspace, pub).snapshot.objects.values()) == [
            b"committed"
        ]


def test_recovery_stream_residue_uses_current_byte_limits(workspace):
    historical = Limits(
        artifact_bytes=5, physical_bytes=10, logical_bytes=20, work=7000, seconds=2
    )
    with opened(workspace) as fd:
        with begin(fd, limits=historical) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"exact"]))
            tx.admit_stream(dict(META, member=1), iter([b"exact"]))
        root = stage(workspace)
        orphan = root / "raw/sha256" / p.sha(b"orphan")
        pending = root / "tmp" / ("object-" + "b" * 32)
        for path, data in ((orphan, b"orphan"), (pending, b"pending")):
            path.touch(mode=0o600)
            path.write_bytes(data)
        before = checkpoint(workspace).read_bytes()
        for limits, error in (
            (Limits(artifact_bytes=6), "limit.artifact"),
            (Limits(physical_bytes=17), "limit.physical"),
            (Limits(work=10), "limit.work"),
            (Limits(metadata_bytes=len(before) - 1), "limit.metadata"),
        ):
            with pytest.raises(Rejected, match=error):
                p.recover(fd, STAGE, limits)
            assert checkpoint(workspace).read_bytes() == before
            assert (
                pending.read_bytes() == b"pending" and orphan.read_bytes() == b"orphan"
            )
        current = Limits(artifact_bytes=7, physical_bytes=18)
        pub = p.recover(fd, STAGE, current)
        assert pub.logical_bytes == 10
        assert p.recover(fd, STAGE, current).disposition == "existing_synced"
        assert list(admitted(workspace, pub).snapshot.objects.values()) == [b"exact"]
        recovered = json.loads(checkpoint(workspace).read_bytes())["body"]
        assert recovered["limits"] == json.loads(before)["body"]["limits"]
        assert orphan.read_bytes() == b"orphan" and not pending.exists()


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("physical_bytes", 9, "checkpoint.acquisition_physical"),
        ("directory_entries", 4, "checkpoint.acquisition_entries"),
        ("depth", 2, "limit.depth"),
        ("references", 1, "limit.references"),
        ("work", 1, "limit.work"),
    ],
)
def test_recovery_does_not_relax_historical_limits(workspace, field, value, error):
    with opened(workspace) as fd:
        with begin(fd) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"exact"]))
            tx.admit_stream(dict(META, member=1), iter([b"exact"]))
        cp = checkpoint(workspace)
        doc = json.loads(cp.read_bytes())
        body = doc["body"]
        body["limits"][field] = value
        if field == "work":
            body["manifest"]["context"]["limits"]["attempt_work"] = value
        doc["sha256"] = p.sha(deterministic_bytes(body))
        data = deterministic_bytes(doc)
        cp.write_bytes(data)
        with pytest.raises(Rejected, match=error):
            p.recover(fd, STAGE)
        assert cp.read_bytes() == data
        assert not list((workspace / "bundles").iterdir())


@pytest.mark.parametrize(
    "match", ["exact", "different_bytes", "different_limits", "absent"]
)
def test_checkpoint_cached_historical_work_boundary(match):
    case = "case-" + "1" * 32
    current = Limits()

    def snapshot(work):
        limits = Limits(work=work)
        manifest = SYSTEM.plan(
            STAGE, case, SYSTEM.capture_identity(STAGE, case), limits
        )
        return p.Checkpoint(manifest, limits)

    budget = Budget(current)
    state = p.Checkpoint.parse(snapshot(current.work).encode(), STAGE, budget)
    full = current.work - budget.remaining
    rows = state.manifest["plan"] if match != "absent" else [{"unrelated": True}]
    cache_limits = (
        replace(current, depth=current.depth - 1)
        if match == "different_limits"
        else current
    )
    cache = FramedArray.validate(rows, Budget(cache_limits))

    def wire(work):
        data = snapshot(work).encode()
        if match == "different_bytes":
            assert cache.data in data
            return data.replace(cache.data, b"[ " + cache.data[1:], 1)
        return data

    boundary = full + int(match == "different_bytes")
    budget = Budget(current)
    assert (
        p.Checkpoint.parse(wire(boundary), STAGE, budget, cache).limits.work == boundary
    )
    saved = cache.work - 1 if match == "exact" else 0
    assert current.work - budget.remaining == boundary - saved
    with pytest.raises(Rejected, match="limit.work"):
        p.Checkpoint.parse(wire(boundary - 1), STAGE, Budget(current), cache)


def test_changed_limits_share_recovery_work_and_time(workspace, monkeypatch):
    from linvest.contract import Budget

    now = 100.0
    monkeypatch.setattr(p.time, "monotonic", lambda: now)
    with opened(workspace) as fd:
        with begin(fd, limits=Limits(depth=16, seconds=1, work=7000)) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"exact"]))
        data = checkpoint(workspace).read_bytes()
        current = Budget(Limits())
        p.Checkpoint.parse(data, STAGE, current)
        used = current.limits.work - current.remaining
        with pytest.raises(Rejected, match="limit.work"):
            p.Checkpoint.parse(data, STAGE, Budget(Limits(work=used - 1)))
        validate = type(PROFILE).validate

        def late(*args):
            nonlocal now
            validate(*args)
            now += 2

        monkeypatch.setattr(type(PROFILE), "validate", late)
        # A completed validation can exceed the recorded acquisition time
        # while remaining within the current invocation's deadline.
        p.Checkpoint.parse(data, STAGE, Budget(Limits(seconds=3)))
        with pytest.raises(Rejected, match="limit.time"):
            p.recover(fd, STAGE, Limits(seconds=1))
        assert checkpoint(workspace).read_bytes() == data
        assert not list((workspace / "bundles").iterdir())


def test_recovery_accepts_legacy_empty_stream_checkpoint(workspace):
    with opened(workspace) as fd:
        with begin(fd, limits=Limits(directory_entries=4)):
            pass
        cp = checkpoint(workspace)
        doc = json.loads(cp.read_bytes())
        doc["body"]["limits"]["directory_entries"] = 3
        doc["sha256"] = p.sha(deterministic_bytes(doc["body"]))
        cp.write_bytes(deterministic_bytes(doc))
        pub = p.recover(fd, STAGE, Limits(directory_entries=4))
        assert pub.capture_state == "incomplete"
        assert not admitted(workspace, pub).snapshot.objects


def test_current_physical_limit_covers_closure_after_historical_dedup(workspace):
    with opened(workspace) as fd:
        with begin(fd, limits=Limits(physical_bytes=10)) as tx:
            tx.start("generated")
            tx.admit_stream(META, iter([b"exact"]))
            tx.admit_stream(dict(META, member=1), iter([b"exact"]))
        pub = p.recover(fd, STAGE, Limits(physical_bytes=5))
        assert pub.logical_bytes == 10 and pub.physical_bytes == 5
        assert list(admitted(workspace, pub).snapshot.objects.values()) == [b"exact"]
