"""Synthetic coordinator tests. Select a persistent ext-family test parent for writer I/O."""

import errno
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace

import pytest

from linvest import contract, storage, supervision, synthetic, verify_bundle
from linvest import persistence as p
from linvest.contract import Limits, Rejected, deterministic_bytes
from linvest.filesystem import check_parent
from linvest.replay import replay

FIXTURES = Path(__file__).parent / "fixtures"
STAGE = "a" * 32


@pytest.fixture
def workspace(tmp_path):
    parent = Path(os.environ.get("LINVEST_TEST_EXT_PARENT", tmp_path))
    fd = os.open(parent, os.O_DIRECTORY)
    try:
        try:
            check_parent(fd, persistent=True)
        except Rejected:
            pytest.skip("select persistent test storage with LINVEST_TEST_EXT_PARENT")
    finally:
        os.close(fd)
    with tempfile.TemporaryDirectory(dir=parent) as path:
        yield Path(path)


@contextmanager
def opened(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def begin(case, **kwargs):
    return p.transaction(case, STAGE, create=True, **kwargs)


def emit(tx, aid, *, chunks=None, slot="process", retry=False):
    meta = synthetic.descriptor(slot, aid, retry)
    observed = synthetic.terminal(slot, aid, None)["scopes"][0]["observed"]
    tx.accept(
        meta, [synthetic.STREAMS[slot]] if chunks is None else chunks, observed=observed
    )


def stage(workspace):
    return workspace / (".stage-" + STAGE)


def checkpoint(workspace):
    return stage(workspace) / "checkpoint.json"


def admitted(workspace, pub):
    with opened(workspace / "bundles") as fd:
        result = verify_bundle(
            fd, pub.bundle_id, expected_manifest_sha256=pub.manifest_sha256
        )
    assert result.snapshot and result.authenticity_reference == "matched"
    return result


def test_full_publication_and_independent_oracles(workspace):
    with opened(workspace) as case:
        pub = p.capture(case, STAGE)
        result = admitted(workspace, pub)
        assert p.recover(case, STAGE).disposition == "existing_synced"
    assert result.disposition == "valid_complete"
    assert (pub.objects, pub.logical_bytes, pub.physical_bytes) == (3, 82, 82)
    assert result.snapshot.objects == {
        f.name: f.read_bytes() for f in (FIXTURES / "bundle-demo/raw/sha256").iterdir()
    }
    frozen = json.loads((FIXTURES / "bundle-demo/manifest.json").read_bytes())
    produced = json.loads(result.snapshot.manifest_bytes)
    for key in ("capture_id", "bundle_id", "investigation_id"):
        assert frozen[key] != produced[key]
        produced[key] = frozen[key]
    mapping = {}
    for actual, expected in zip(produced["attempts"], frozen["attempts"], strict=True):
        mapping[actual["attempt_id"]] = expected["attempt_id"]
        actual["attempt_id"] = expected["attempt_id"]
    for row in produced["artifacts"]:
        row["attempt_id"] = mapping[row["attempt_id"]]
    assert produced == frozen
    for f in workspace.rglob("*"):
        assert stat.S_IMODE(f.stat().st_mode) == (0o700 if f.is_dir() else 0o600)
        if f.is_file():
            assert f.stat().st_nlink == 1
    for key in result.snapshot.objects:
        original = workspace / "bundles" / pub.bundle_id / "raw/sha256" / key
        staged = stage(workspace) / "raw/sha256" / key
        assert not original.samefile(staged)
    assert list((stage(workspace) / "tmp").iterdir()) == []


@pytest.fixture
def advance_clock(monkeypatch):
    offset = 0.0
    clock = SimpleNamespace(
        monotonic=lambda: time.monotonic() + offset,
        monotonic_ns=lambda: time.monotonic_ns() + int(offset * 1e9),
        sleep=time.sleep,
    )
    for module in (contract, p, supervision):
        monkeypatch.setattr(module, "time", clock)

    def advance(seconds):
        nonlocal offset
        offset += seconds

    return advance


def test_slow_worker_cleanup_preserves_capture_and_replay(
    workspace, monkeypatch, advance_clock
):
    stop = supervision._stop
    cleanup_calls = 0

    def delayed_cleanup(child):
        nonlocal cleanup_calls
        stop(child)
        if cleanup_calls == 0:
            advance_clock(1.25)
        cleanup_calls += 1

    monkeypatch.setattr(supervision, "_stop", delayed_cleanup)
    with opened(workspace) as case:
        pub = p.capture(case, STAGE)
        result = admitted(workspace, pub)
        analysis = replay(case, pub.bundle_id)
    assert cleanup_calls == 3
    assert result.disposition == "valid_complete"
    assert pub.logical_bytes == 82
    assert analysis.analysis_id


def test_replay_golden_and_original_preservation(workspace):
    with opened(workspace) as case:
        pub = p.capture(case, STAGE)
        before = admitted(workspace, pub).snapshot
        first = replay(case, pub.bundle_id)
        second = replay(case, pub.bundle_id)
    after = admitted(workspace, pub).snapshot
    assert before == after and first.analysis_id != second.analysis_id

    def analysis(result):
        return json.loads(
            (workspace / "analyses" / result.analysis_id / "analysis.json").read_bytes()
        )

    a, b = analysis(first), analysis(second)
    assert a["manifest_sha256"] == pub.manifest_sha256
    assert a["payload"] == b["payload"]
    payload = a["payload"]
    for entity in payload["entities"]:
        entity["identity"]["capture_id"] = "cap-demo"
    for evaluation in payload["evaluations"]:
        for item in evaluation["requirements"]:
            ref = item["scope_ref"]
            ref["attempt_id"] = {"process": "ap", "socket": "an", "auth": "aa"}[
                ref["slot_id"]
            ]
    assert (
        deterministic_bytes(payload) == (FIXTURES / "payload.golden.json").read_bytes()
    )
    assert (
        a["engine"]["sha256"]
        == hashlib.sha256((FIXTURES / "components.txt").read_bytes()).hexdigest()
    )


def test_retry_provenance_and_dedup(workspace):
    with opened(workspace) as case:
        pub = p.capture(case, STAGE, retry_static=True)
        with pytest.raises(Rejected, match="replay_profile"):
            replay(case, pub.bundle_id)
    assert (pub.objects, pub.physical_bytes, pub.logical_bytes) == (3, 82, 99)
    doc = json.loads(admitted(workspace, pub).snapshot.manifest_bytes)
    a, b = doc["artifacts"][-2:]
    assert a["sha256"] == b["sha256"] and a["artifact_id"] != b["artifact_id"]
    assert a["attempt_id"] != b["attempt_id"]
    assert doc["attempts"][3]["retry_of"] == a["attempt_id"]


@pytest.mark.parametrize(
    "limit,value,code,accepted",
    [
        ("logical_bytes", 98, "limit.logical", 82),
        ("physical_bytes", 98, "limit.physical", 82),
        ("artifact_bytes", 31, "limit.artifact", 31),
        ("records", 1, "limit.records", None),
        ("metadata_bytes", 120, "limit.metadata", None),
        ("work", 1, "limit.work", None),
    ],
)
def test_limits(workspace, limit, value, code, accepted):
    with opened(workspace) as case:
        with pytest.raises(Rejected, match=code):
            p.capture(case, STAGE, Limits(**{limit: value}), retry_static=True)
        assert not list((workspace / "bundles").iterdir())
        if accepted is not None:
            pub = p.recover(case, STAGE)
            assert pub.logical_bytes == accepted and pub.capture_state == "incomplete"
            assert json.loads(admitted(workspace, pub).snapshot.manifest_bytes)[
                "reasons"
            ] == ["byte_limit"]


@pytest.mark.parametrize("committed", [True, False])
def test_recovery_only_checkpointed_progress(workspace, committed):
    with opened(workspace) as case:
        with begin(case) as tx:
            aid = tx.start("process")
            body = json.loads(checkpoint(workspace).read_bytes())["body"]
            assert body["active"] == aid and body["manifest"]["artifacts"] == []
            assert len(body["manifest"]["plan"]) == 4
            if committed:
                emit(tx, aid)
        orphan = stage(workspace) / "raw/sha256" / ("0" * 64)
        orphan.touch(mode=0o600)
        temp = stage(workspace) / "tmp" / ("object-" + "b" * 32)
        temp.touch(mode=0o600)
        pub = p.recover(case, STAGE)
    result = admitted(workspace, pub)
    assert result.disposition == "valid_incomplete" and pub.objects == int(committed)
    assert orphan.name not in result.snapshot.objects
    row = next(r for r in result.coverage if r.slot_id == "process")
    assert (row.attempt_status, row.coverage, row.reasons) == (
        "failed",
        "partial" if committed else "unknown",
        ("interrupted",),
    )
    assert all(
        r.attempt_id is None and r.coverage == "unknown"
        for r in result.coverage
        if r != row
    )


@pytest.mark.parametrize(
    "damage",
    [
        "version",
        "hash",
        "duplicate",
        "truncated",
        "active",
        "path",
        "copied",
        "non_object",
    ],
)
def test_hostile_checkpoint_preserved(workspace, damage):
    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
        cp = checkpoint(workspace)
        parsed = json.loads(cp.read_bytes())
        body = parsed["body"]
        if damage == "duplicate":
            data = b'{"version":1,"version":1}'
        elif damage == "truncated":
            data = cp.read_bytes()[:-19]
        else:
            if damage == "version":
                parsed["version"] = 2
            if damage == "hash":
                parsed["sha256"] = "0" * 64
            if damage == "active":
                body["active"] = "0" * 32
            if damage == "path":
                body["manifest"]["artifacts"][0]["path"] = "../other"
            if damage == "copied":
                body["manifest"]["bundle_id"] = "bundle-" + ("1" * 32)
            if damage == "non_object":
                body["manifest"] = []
            if damage != "hash":
                parsed["sha256"] = p.sha(deterministic_bytes(body))
            data = deterministic_bytes(parsed)
        cp.write_bytes(data)
        with pytest.raises(Rejected):
            p.recover(case, STAGE)
        assert cp.read_bytes() == data and list((workspace / "bundles").iterdir()) == []


@pytest.mark.parametrize(
    "kind",
    [
        "unexpected",
        "tmp_name",
        "tmp_link",
        "blob_link",
        "hardlink",
        "fifo",
        "mode",
        "raw_extra",
        "directory_link",
        "changed",
    ],
)
def test_unsafe_stage(workspace, kind):
    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
        root = stage(workspace)
        blob = next((root / "raw/sha256").iterdir())
        cp = checkpoint(workspace).read_bytes()
        if kind == "unexpected":
            (root / "foreign").touch()
        if kind == "tmp_name":
            (root / "tmp/notes").touch()
        if kind == "tmp_link":
            (root / "tmp" / ("object-" + "0" * 32)).symlink_to(blob)
        if kind == "blob_link":
            (blob.parent / ("0" * 64)).symlink_to(blob)
        if kind == "hardlink":
            os.link(blob, workspace / "alias")
        if kind == "fifo":
            os.mkfifo(blob.parent / ("0" * 64))
        if kind == "mode":
            blob.chmod(0o644)
        if kind == "raw_extra":
            (root / "raw/new").touch()
        if kind == "directory_link":
            (root / "tmp").rmdir()
            (root / "tmp").symlink_to(blob.parent)
        if kind == "changed":
            blob.write_bytes(b"x" * blob.stat().st_size)
        with pytest.raises((Rejected, OSError)):
            p.recover(case, STAGE)
        assert checkpoint(workspace).read_bytes() == cp


@pytest.mark.parametrize(
    "chunks,code",
    [
        ([], "transfer.length"),
        ([b""], "transfer.frame"),
        ([b"x" * 32], "transfer.length"),
        ([b"x" * 31], "integrity.digest"),
        ([b"x" * 1025], "transfer.frame"),
    ],
)
def test_transfer_boundaries(workspace, chunks, code):
    with opened(workspace) as case, begin(case) as tx:
        aid = tx.start("process")
        with pytest.raises(Rejected, match=code):
            emit(tx, aid, chunks=chunks)
        assert not tx.state.manifest["artifacts"]


def test_exclusive_ownership_and_traversal(workspace):
    with opened(workspace) as case, begin(case):
        with pytest.raises(BlockingIOError):
            p.recover(case, STAGE)
        with pytest.raises(FileExistsError):
            p.capture(case, STAGE)
        for name in ("", "../other", "/x", "A" * 32):
            with pytest.raises(Rejected):
                p.recover(case, name)


def test_concurrent_atomic_no_replace(workspace):
    with opened(workspace) as fd:
        for name in ("one", "two"):
            (workspace / name).mkdir(mode=0o700)
            (workspace / name / "identity").write_text(name)
        gate = Barrier(2)

        def compete(name):
            gate.wait()
            try:
                storage.rename_new(fd, name, fd, "winner")
            except FileExistsError:
                return None
            return name

        with ThreadPoolExecutor(2) as pool:
            wins = list(pool.map(compete, ("one", "two")))
        assert wins.count(None) == 1
        assert (workspace / "winner/identity").read_text() in wins


@pytest.mark.parametrize("sealed", [True, False])
def test_collision_preserves_original(workspace, sealed):
    with opened(workspace) as case:
        with begin(case) as tx:
            if sealed:
                tx.seal("interrupted")
        dest = workspace / "bundles" / ("bundle-" + STAGE)
        dest.mkdir(mode=0o700)
        (dest / "sentinel").write_text("retain")
        before = checkpoint(workspace).read_bytes()
        with pytest.raises(Rejected, match="publication."):
            p.recover(case, STAGE)
        assert (dest / "sentinel").read_text() == "retain"
        assert checkpoint(workspace).read_bytes() == before


def test_short_writes(workspace, monkeypatch):
    real = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, data[:13]))
    with opened(workspace) as case:
        assert p.capture(case, STAGE).logical_bytes == 82


@pytest.mark.parametrize(
    "fault",
    [
        "zero_write",
        "enospc",
        "quota",
        "object_sync",
        "object_rename",
        "blob_dir_sync",
        "checkpoint_file",
        "checkpoint_replace",
        "checkpoint_parent",
    ],
)
def test_faults_before_committed_ownership(workspace, monkeypatch, fault):
    with opened(workspace) as case:
        with begin(case) as tx:
            aid = tx.start("process")
            before = checkpoint(workspace).read_bytes()

            def path(fd):
                return Path(os.readlink(f"/proc/self/fd/{fd}"))

            with monkeypatch.context() as m:
                write, fsync, rename, replace = (
                    os.write,
                    os.fsync,
                    storage.rename_new,
                    os.replace,
                )

                def failed_write(fd, data):
                    if path(fd).name.startswith("object-"):
                        if fault == "zero_write":
                            return 0
                        if fault in ("enospc", "quota"):
                            raise OSError(
                                errno.ENOSPC if fault == "enospc" else errno.EDQUOT,
                                "injected",
                            )
                    return write(fd, data)

                def failed_sync(fd):
                    target = path(fd)
                    if (
                        (fault == "object_sync" and target.name.startswith("object-"))
                        or (fault == "blob_dir_sync" and fd == tx.blobs)
                        or (
                            fault == "checkpoint_file"
                            and target.name.startswith("checkpoint-")
                        )
                        or (fault == "checkpoint_parent" and fd == tx.root)
                    ):
                        raise OSError(errno.EIO, "injected")
                    return fsync(fd)

                def failed_rename(*args):
                    if fault == "object_rename":
                        raise OSError(errno.ENOSPC, "injected")
                    return rename(*args)

                def failed_replace(*args, **kwargs):
                    if fault == "checkpoint_replace":
                        raise OSError(errno.ENOSPC, "injected")
                    return replace(*args, **kwargs)

                m.setattr(os, "write", failed_write)
                m.setattr(os, "fsync", failed_sync)
                m.setattr(storage, "rename_new", failed_rename)
                m.setattr(os, "replace", failed_replace)
                with pytest.raises(OSError):
                    emit(tx, aid)
            if fault != "checkpoint_parent":
                assert checkpoint(workspace).read_bytes() == before
        pub = p.recover(case, STAGE)
        assert pub.objects == int(fault == "checkpoint_parent")
        assert admitted(workspace, pub).disposition == "valid_incomplete"


@pytest.mark.parametrize(
    "fault",
    [
        "candidate_write",
        "candidate_verify",
        "before_rename",
        "after_rename",
        "dest_sync",
        "source_sync",
    ],
)
def test_publication_faults_and_idempotent_recovery(workspace, monkeypatch, fault):
    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
            tx.seal("interrupted")
            dest = workspace / "bundles" / ("bundle-" + STAGE)
            sealed = checkpoint(workspace).read_bytes()
            renamed = False
            rename, fsync, store, verify = (
                storage.rename_new,
                os.fsync,
                storage.store_file,
                p.verified,
            )
            with monkeypatch.context() as m:

                def move(*args):
                    nonlocal renamed
                    assert not dest.exists()
                    if fault == "before_rename":
                        raise OSError(errno.EIO, "injected")
                    rename(*args)
                    renamed = True
                    if fault == "after_rename":
                        raise OSError(errno.EIO, "injected")

                def sync(fd):
                    if renamed and (
                        (fault == "dest_sync" and fd == tx.bundles)
                        or (fault == "source_sync" and fd == tx.tmp)
                    ):
                        raise OSError(errno.EIO, "injected")
                    fsync(fd)

                def store_file(*args):
                    if fault == "candidate_write":
                        raise OSError(errno.EDQUOT, "injected")
                    store(*args)

                def check(*args):
                    if fault == "candidate_verify":
                        raise Rejected("injected.verify")
                    return verify(*args)

                m.setattr(storage, "rename_new", move)
                m.setattr(storage, "store_file", store_file)
                m.setattr(p, "verified", check)
                m.setattr(os, "fsync", sync)
                with pytest.raises((Rejected, OSError)) as error:
                    tx.publish()
                visible = fault in ("after_rename", "dest_sync", "source_sync")
                assert dest.exists() == visible
                if visible:
                    assert "visible_sync_unconfirmed" in str(error.value)
        assert checkpoint(workspace).read_bytes() == sealed
        pub = p.recover(case, STAGE)
        assert admitted(workspace, pub).disposition == "valid_incomplete"
        assert p.recover(case, STAGE).disposition == "existing_synced"


def test_recovery_interruption_preserves_closure(workspace, monkeypatch):
    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
        with monkeypatch.context() as m:

            def stop(*args):
                raise KeyboardInterrupt

            m.setattr(storage, "rename_new", stop)
            with pytest.raises(Rejected, match="rename_failed"):
                p.recover(case, STAGE)
        assert p.recover(case, STAGE).objects == 1


def test_process_death_after_object_and_before_checkpoint(workspace):
    # os._exit bypasses Python finally blocks, closing the real flock in the kernel.
    code = """
import os, sys
from linvest import persistence as p, synthetic as s
from linvest import storage
fd=os.open(sys.argv[1],os.O_DIRECTORY)
with p.transaction(fd,sys.argv[2],create=True) as tx:
    aid=tx.start('process')
    os.replace=lambda *a, **kw: os._exit(79)
    tx.accept(s.descriptor('process',aid,False),[s.STREAMS['process']],
              observed=s.terminal('process',aid,None)['scopes'][0]['observed'])
"""
    proc = subprocess.run(
        [sys.executable, "-c", code, str(workspace), STAGE], check=False
    )
    assert proc.returncode == 79
    assert len(list((stage(workspace) / "raw/sha256").iterdir())) == 1
    with opened(workspace) as case:
        assert p.recover(case, STAGE).objects == 0


def test_descriptor_cleanup_and_recovery_reader_limits(workspace):
    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(6):
            with pytest.raises(Rejected, match="limit."):
                p.recover(case, STAGE, Limits(logical_bytes=1))
        assert len(os.listdir("/proc/self/fd")) == before
        assert p.recover(case, STAGE).objects == 1
        assert len(os.listdir("/proc/self/fd")) == before


def test_cli_offline_lifecycle(workspace):
    def cli(*args, expected=0):
        # The hook applies to the entire CLI, including acquisition and replay.
        code = """
import sys
def deny(event,args):
    if event == 'subprocess.Popen' and sys.argv[1] == 'collect':
        exe, argv, cwd, env = args
        if (exe == sys.executable and argv[:5] == [exe,'-I','-B','-m','linvest.worker']
                and len(argv) == 7 and argv[5] in ('process','socket','static')
                and cwd == '/' and env == {}):
            return
    if event.startswith(('socket.','subprocess.','os.exec','os.spawn','os.system')):
        raise RuntimeError(event)
sys.addaudithook(deny)
from linvest.cli import main
raise SystemExit(main())
"""
        proc = subprocess.run(
            [sys.executable, "-c", code, *args, "--format", "json"],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == expected, proc.stderr
        if expected in (0, 1):
            assert proc.stderr == b""
        result = json.loads(proc.stdout)
        assert b"/tmp/demo-agent" not in proc.stdout
        return result

    case = ["--case", str(workspace)]
    pub = cli("collect", "--synthetic", *case)
    bundle = workspace / "bundles" / pub["bundle_id"]
    assert (
        cli("verify", str(bundle), "--manifest-sha256", pub["manifest_sha256"])[
            "authenticity_reference"
        ]
        == "matched"
    )
    a = cli("replay", *case, pub["bundle_id"])
    assert (
        cli(
            "analyze",
            str(bundle),
            "--analysis",
            str(workspace / "analyses" / a["analysis_id"] / "analysis.json"),
        )["analysis"]["disposition"]
        == "valid"
    )
    stop = cli(
        "collect", "--synthetic", *case, "--interrupt-at", "socket", expected=130
    )
    recovered = cli("recover", *case, stop["transaction"], expected=1)
    result = cli(
        "verify", str(workspace / "bundles" / recovered["bundle_id"]), expected=1
    )
    assert result["disposition"] == "valid_incomplete"
    assert (
        cli("recover", *case, stop["transaction"], expected=1)["disposition"]
        == "existing_synced"
    )


def test_unattempted_auth_replay(workspace):
    with opened(workspace) as fd:
        with pytest.raises(KeyboardInterrupt):
            p.capture(fd, STAGE, interrupt_at="before-auth")
        pub = p.recover(fd, STAGE)
        result = replay(fd, pub.bundle_id)
    assert result.capture_state == "incomplete"
    analysis = json.loads(
        (workspace / "analyses" / result.analysis_id / "analysis.json").read_bytes()
    )
    match, gap = analysis["payload"]["evaluations"]
    assert match["outcome"] == "matched" and gap["outcome"] == "not_evaluated"
    assert gap["requirements"][0]["scope_ref"]["attempt_id"] is None
    assert gap["reasons"] == ["insufficient_coverage", "interrupted"]


def test_interrupted_complete_seal_is_recovered_incomplete(workspace, monkeypatch):
    with opened(workspace) as fd:
        with monkeypatch.context() as m:

            def stop(*args, **kwargs):
                raise KeyboardInterrupt

            m.setattr(p.Transaction, "publish", stop)
            with pytest.raises(KeyboardInterrupt):
                p.capture(fd, STAGE)
        assert (
            json.loads(checkpoint(workspace).read_bytes())["body"]["manifest"]["state"]
            == "complete"
        )
        pub = p.recover(fd, STAGE)
        assert pub.objects == 3 and pub.capture_state == "incomplete"
        assert json.loads(admitted(workspace, pub).snapshot.manifest_bytes)[
            "reasons"
        ] == ["interrupted"]


@pytest.mark.parametrize("err", [errno.ENOSPC, errno.EDQUOT, errno.EIO])
def test_out_of_band_failure_with_error_record_when_possible(
    workspace, monkeypatch, err
):
    rename = storage.rename_new
    with opened(workspace) as case:
        with monkeypatch.context() as m:

            def fail(src, name, dst, target):
                if name.startswith("object-"):
                    raise OSError(err, "injected")
                rename(src, name, dst, target)

            m.setattr(storage, "rename_new", fail)
            with pytest.raises(OSError):
                p.capture(case, STAGE)
        result = admitted(workspace, p.recover(case, STAGE))
        reason = "write_error" if err == errno.EIO else "storage_full"
        assert result.coverage[-1].reasons == (reason,)
        assert json.loads(result.snapshot.manifest_bytes)["reasons"] == [reason]


def test_corrupt_dedup_source_refused(workspace):
    with opened(workspace) as fd, begin(fd) as tx:
        for slot in ("process", "socket", "static"):
            aid = tx.start(slot)
            emit(tx, aid, slot=slot)
            tx.finish(synthetic.terminal(slot, aid, None))
        new = tx.start("static", aid)
        key = synthetic.descriptor("static", new, True)["sha256"]
        (stage(workspace) / "raw/sha256" / key).write_bytes(b"X" * 17)
        with pytest.raises(Rejected, match="integrity.digest"):
            emit(tx, new, slot="static", retry=True)


def test_tmpfs_fails_closed(tmp_path):
    with opened(tmp_path) as fd:
        try:
            check_parent(fd, persistent=True)
        except Rejected:
            with pytest.raises(Rejected, match="filesystem.unsupported"):
                p.capture(fd, STAGE)
            assert not list(tmp_path.iterdir())
        else:
            pytest.skip("requires a volatile or unsupported temporary filesystem")


@pytest.mark.parametrize("relative", [".", "raw", "raw/sha256"])
def test_case_selection_preserves_original(workspace, relative):
    with opened(workspace) as case:
        pub = p.capture(case, STAGE)
    bundle = workspace / "bundles" / pub.bundle_id
    with (
        opened(bundle / relative) as fd,
        pytest.raises(Rejected, match="overlaps_evidence"),
    ):
        p.capture(fd, storage.token())
    assert admitted(workspace, pub).disposition == "valid_complete"


def test_process_death_with_final_name_visible(workspace):
    code = """
import os, sys
from linvest import persistence as p, storage
fd=os.open(sys.argv[1],os.O_DIRECTORY)
rename=storage.rename_new
def die_after_rename(src,name,dst,target):
    rename(src,name,dst,target)
    if target.startswith("bundle-"): os._exit(81)
storage.rename_new=die_after_rename
p.capture(fd,sys.argv[2])
"""
    proc = subprocess.run(
        [sys.executable, "-c", code, str(workspace), STAGE], check=False
    )
    assert proc.returncode == 81
    root = workspace / "bundles" / ("bundle-" + STAGE)
    before = root.stat().st_ino
    with opened(workspace) as case:
        pub = p.recover(case, STAGE)
    assert pub.disposition == "existing_synced" and root.stat().st_ino == before
    assert admitted(workspace, pub).disposition == "valid_complete"


def test_unsupported_rename_has_no_fallback(workspace, monkeypatch):
    with opened(workspace) as fd:
        with begin(fd) as tx:
            tx.seal("interrupted")

            def unavailable(*args):
                import ctypes

                ctypes.set_errno(errno.ENOSYS)
                return -1

            with monkeypatch.context() as m:

                def no_rename(src, name, dst, target):
                    from types import SimpleNamespace

                    original = storage.ctypes.CDLL
                    with monkeypatch.context() as call:
                        call.setattr(
                            storage.ctypes,
                            "CDLL",
                            lambda *a, **kw: SimpleNamespace(syscall=unavailable),
                        )
                        real(src, name, dst, target)
                    assert original is storage.ctypes.CDLL

                real = storage.rename_new
                m.setattr(storage, "rename_new", no_rename)
                with pytest.raises(Rejected, match="filesystem.unsupported"):
                    tx.publish()
            assert list((workspace / "bundles").iterdir()) == []
        assert p.recover(fd, STAGE).capture_state == "incomplete"


def test_attempt_deadline_and_hostile_metadata(workspace):
    with opened(workspace) as fd, begin(fd) as tx:
        aid = tx.start("process")
        row = synthetic.descriptor("process", aid, False)
        with pytest.raises(Rejected, match="synthetic.metadata"):
            tx.accept(dict(row, path="../elsewhere"), [], observed=[])
        with pytest.raises(Rejected, match="synthetic.observed"):
            tx.accept(row, [], observed=[])
        tx.started -= 2
        with pytest.raises(Rejected, match="limit.time"):
            emit(tx, aid)
        assert not list((stage(workspace) / "raw/sha256").iterdir())


def test_late_attempt_records_timeout_separately_from_coverage(
    workspace, monkeypatch, advance_clock
):
    accept = p.Transaction.accept
    first = True

    def late(self, metadata, chunks, *, observed):
        nonlocal first
        accept(self, metadata, chunks, observed=observed)
        if first:
            first = False
            advance_clock(1.25)

    with opened(workspace) as case:
        monkeypatch.setattr(p.Transaction, "accept", late)
        pub = p.capture(case, STAGE)
        assert p.recover(case, STAGE).disposition == "existing_synced"
        result = admitted(workspace, pub)
        row = next(r for r in result.coverage if r.slot_id == "process")
        assert (row.attempt_status, row.coverage, row.reasons) == (
            "timed_out",
            "partial",
            ("time_limit",),
        )


def test_no_space_to_record_error_retains_last_checkpoint(workspace, monkeypatch):
    with opened(workspace) as case:
        write = os.write
        full = False
        with monkeypatch.context() as m:

            def exhaust(fd, data):
                nonlocal full
                if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith("object-"):
                    full = True
                if full:
                    raise OSError(errno.ENOSPC, "injected")
                return write(fd, data)

            m.setattr(os, "write", exhaust)
            with pytest.raises(OSError) as failure:
                p.capture(case, STAGE)
            assert failure.value.errno == errno.ENOSPC
        body = json.loads(checkpoint(workspace).read_bytes())["body"]
        assert (
            not body["sealed"] and body["active"] and not body["manifest"]["artifacts"]
        )
        assert p.recover(case, STAGE).objects == 0


def test_publication_bytes_are_separate_from_dedup_admission(workspace):
    with opened(workspace) as case:
        pub = p.capture(case, STAGE, Limits(physical_bytes=99), retry_static=True)
        # Recovery admits the present closure, not the historical retry reservation.
        recovered = p.recover(case, STAGE, Limits(physical_bytes=82))
    assert recovered.disposition == "existing_synced"
    final = workspace / "bundles" / pub.bundle_id
    staged_bytes = sum(
        f.stat().st_size for f in (stage(workspace) / "raw/sha256").iterdir()
    )
    copy_bytes = sum(f.stat().st_size for f in (final / "raw/sha256").iterdir())
    metadata = (
        checkpoint(workspace).stat().st_size + (final / "manifest.json").stat().st_size
    )
    assert staged_bytes == copy_bytes == pub.physical_bytes == 82
    assert pub.pending_peak_bytes == 34 and pub.logical_bytes == 99
    assert metadata == pub.checkpoint_bytes + pub.manifest_bytes
    assert staged_bytes + copy_bytes + metadata == sum(
        f.stat().st_size for f in workspace.rglob("*") if f.is_file()
    )
    with opened(final.parent) as bundles:
        assert verify_bundle(
            bundles, final.name, limits=Limits(physical_bytes=82)
        ).snapshot


def test_recovery_current_residue_limit_and_historical_policy(workspace):
    root = stage(workspace)
    with opened(workspace) as case:
        historical = Limits(physical_bytes=31, logical_bytes=31, seconds=1)
        with begin(case, limits=historical) as tx:
            emit(tx, tx.start("process"))
        orphan = root / "raw/sha256" / ("0" * 64)
        pending = root / "tmp" / ("object-" + "b" * 32)
        for path, data in ((orphan, b"abcde"), (pending, b"12")):
            path.touch(mode=0o600)
            path.write_bytes(data)
        before = checkpoint(workspace).read_bytes()
        with pytest.raises(Rejected, match="limit.physical"):
            p.recover(case, STAGE, Limits(physical_bytes=37))
        assert checkpoint(workspace).read_bytes() == before and pending.exists()
        pub = p.recover(case, STAGE, Limits(physical_bytes=38))
    original = json.loads(before)["body"]
    recovered = json.loads(checkpoint(workspace).read_bytes())["body"]
    assert recovered["limits"] == original["limits"]
    assert (
        recovered["manifest"]["context"]["limits"]
        == original["manifest"]["context"]["limits"]
    )
    assert pub.physical_bytes == 31
    assert orphan.read_bytes() == b"abcde" and not pending.exists()
    assert orphan.name not in admitted(workspace, pub).snapshot.objects


def test_checkpoint_cannot_claim_impossible_historical_dedup_admission(workspace):
    with opened(workspace) as case:
        p.capture(case, STAGE, retry_static=True)
        doc = json.loads(checkpoint(workspace).read_bytes())
        doc["body"]["limits"]["physical_bytes"] = 82
        doc["sha256"] = p.sha(deterministic_bytes(doc["body"]))
        data = deterministic_bytes(doc)
        checkpoint(workspace).write_bytes(data)
        with pytest.raises(Rejected, match="checkpoint.acquisition_physical"):
            p.recover(case, STAGE)
    assert checkpoint(workspace).read_bytes() == data


@pytest.mark.parametrize("err", [errno.ENOSPC, errno.EDQUOT])
def test_candidate_write_exhaustion_preserves_committed_evidence(
    workspace, monkeypatch, err
):
    write = os.write
    with opened(workspace) as case, begin(case, limits=Limits(physical_bytes=31)) as tx:
        emit(tx, tx.start("process"))
        tx.seal("interrupted")
        cp = checkpoint(workspace).read_bytes()

        def exhaust(fd, data):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            if "bundle-" + STAGE in path.parts:
                raise OSError(err, "injected candidate exhaustion")
            return write(fd, data)

        with monkeypatch.context() as m:
            m.setattr(os, "write", exhaust)
            with pytest.raises(OSError) as failure:
                tx.publish()
        assert failure.value.errno == err
        assert checkpoint(workspace).read_bytes() == cp
        assert not list((workspace / "bundles").iterdir())
    with opened(workspace) as case:
        pub = p.recover(case, STAGE, Limits(physical_bytes=31))
    assert admitted(workspace, pub).snapshot.objects == {
        p.sha(synthetic.STREAMS["process"]): synthetic.STREAMS["process"],
    }


@pytest.mark.parametrize(
    "fault,exit_code,disposition,diagnostic",
    [
        ("before_rename", 130, "unconfirmed", "interrupted"),
        ("candidate_late", 3, "unconfirmed", "limit.time"),
        (
            "after_rename_interrupt",
            7,
            "visible_sync_unconfirmed",
            "publication.visible_sync_unconfirmed",
        ),
        (
            "after_rename_io",
            7,
            "visible_sync_unconfirmed",
            "publication.visible_sync_unconfirmed",
        ),
        (
            "sync_interrupt",
            7,
            "visible_sync_unconfirmed",
            "publication.visible_sync_unconfirmed",
        ),
        (
            "sync_io",
            7,
            "visible_sync_unconfirmed",
            "publication.visible_sync_unconfirmed",
        ),
        ("sync_late", 7, "published_synced", "publication.synced_deadline"),
    ],
)
def test_replay_publication_boundary(
    workspace, monkeypatch, capfd, fault, exit_code, disposition, diagnostic
):
    from linvest.cli import main

    with opened(workspace) as case:
        pub = p.capture(case, STAGE)
    before = admitted(workspace, pub).snapshot
    renamed = False
    rename, sync, store = storage.rename_new, os.fsync, storage.store_file
    replay_budget = None

    def save(parent, name, data, budget):
        nonlocal replay_budget
        replay_budget = budget
        store(parent, name, data, budget)

    def move(*args):
        nonlocal renamed
        if fault == "before_rename":
            raise KeyboardInterrupt
        rename(*args)
        renamed = True
        if fault == "after_rename_interrupt":
            raise KeyboardInterrupt
        if fault == "after_rename_io":
            raise OSError(errno.EIO, "injected")

    def flush(fd):
        if renamed and fault == "sync_interrupt":
            raise KeyboardInterrupt
        if renamed and fault == "sync_io":
            raise OSError(errno.EIO, "injected")
        sync(fd)
        if (renamed and fault == "sync_late") or (
            fault == "candidate_late"
            and Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(".replay-")
        ):
            replay_budget.deadline = -1

    with monkeypatch.context() as m:
        m.setattr(storage, "store_file", save)
        m.setattr(storage, "rename_new", move)
        m.setattr(os, "fsync", flush)
        assert (
            main(
                ["replay", "--case", str(workspace), pub.bundle_id, "--format", "json"]
            )
            == exit_code
        )
    result = json.loads(capfd.readouterr().out)
    assert (result["disposition"], result["diagnostic"]) == (disposition, diagnostic)
    published = list((workspace / "analyses").iterdir())
    if renamed:
        assert [path.name for path in published] == [result["analysis_id"]]
        assert (
            json.loads((published[0] / "analysis.json").read_bytes())["manifest_sha256"]
            == before.manifest_sha256
        )
        assert result["manifest_sha256"] == before.manifest_sha256
    else:
        assert not published
    assert admitted(workspace, pub).snapshot == before


def test_recovery_candidate_validation_charges_cumulative_work(workspace, monkeypatch):
    verify = p.verified
    work_before_verification = 0

    def observe(parent, name, budget, digest):
        nonlocal work_before_verification
        work_before_verification = budget.limits.work - budget.remaining
        return verify(parent, name, budget, digest)

    for subcase in ("measure", "limited"):
        path = workspace / subcase
        path.mkdir(mode=0o700)
        with opened(path) as case, begin(case) as tx:
            emit(tx, tx.start("process"))
            tx.seal("interrupted")
    with monkeypatch.context() as m, opened(workspace / "measure") as case:
        m.setattr(p, "verified", observe)
        pub = p.recover(case, STAGE)
        assert pub.coordinator_work_units > work_before_verification
    with (
        opened(workspace / "limited") as case,
        pytest.raises(Rejected, match="limit.work"),
    ):
        p.recover(case, STAGE, Limits(work=work_before_verification + 1))
    assert (stage(workspace / "limited") / "tmp" / pub.bundle_id).is_dir()
    assert not list((workspace / "limited" / "bundles").iterdir())


def test_recovery_late_directory_sync_stops_before_cleanup(workspace, monkeypatch):
    sync, inspect = os.fsync, p.Transaction.inspect_stage
    recovery_tx = None

    def inspect_stage(self):
        nonlocal recovery_tx
        inspect(self)
        recovery_tx = self

    def flush(fd):
        sync(fd)
        if recovery_tx is not None and fd == recovery_tx.root:
            recovery_tx.budget.deadline = -1

    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
        pending = stage(workspace) / "tmp" / ("object-" + "b" * 32)
        pending.touch(mode=0o600)
        before = checkpoint(workspace).read_bytes()
        with monkeypatch.context() as m:
            m.setattr(p.Transaction, "inspect_stage", inspect_stage)
            m.setattr(os, "fsync", flush)
            with pytest.raises(Rejected, match="limit.time"):
                p.recover(case, STAGE)
    assert checkpoint(workspace).read_bytes() == before and pending.exists()
    assert not list((workspace / "bundles").iterdir())


@pytest.mark.parametrize(
    "damage",
    ["unexpected", "symlink", "hardlink", "large_object", "large_manifest", "entries"],
)
def test_malformed_candidate_preserves_pending_and_committed_files(workspace, damage):
    with opened(workspace) as case:
        with begin(case) as tx:
            emit(tx, tx.start("process"))
            tx.seal("interrupted")
        cp = checkpoint(workspace).read_bytes()
        tmp = stage(workspace) / "tmp"
        pending = tmp / ("checkpoint-" + "b" * 32)
        pending.touch(mode=0o600)
        pending.write_bytes(b"pending")
        candidate = tmp / ("bundle-" + STAGE)
        blobs = candidate / "raw/sha256"
        for directory in (candidate, blobs.parent, blobs):
            directory.mkdir(mode=0o700)
        staged = next((stage(workspace) / "raw/sha256").iterdir())
        copied = blobs / staged.name
        sentinel = workspace / "sentinel"
        sentinel.touch(mode=0o600)
        sentinel.write_bytes(b"retain")
        limits = Limits()
        if damage == "unexpected":
            (blobs / "unexpected").touch(mode=0o600)
        elif damage == "symlink":
            copied.symlink_to(sentinel)
        elif damage == "hardlink":
            os.link(sentinel, copied)
        elif damage == "large_object":
            copied.touch(mode=0o600)
            copied.write_bytes(b"x" * 32)
        elif damage == "large_manifest":
            limits = Limits(metadata_bytes=len(cp))
            manifest = candidate / "manifest.json"
            manifest.touch(mode=0o600)
            manifest.write_bytes(b"x" * (len(cp) + 1))
        else:
            limits = Limits(directory_entries=10)
            for index in range(5):
                (blobs / str(index)).touch(mode=0o600)
        contents = set(candidate.rglob("*"))
        with pytest.raises((Rejected, OSError)):
            p.recover(case, STAGE, limits)
        assert set(candidate.rglob("*")) == contents
        assert pending.read_bytes() == b"pending"
        assert checkpoint(workspace).read_bytes() == cp
        assert staged.read_bytes() == synthetic.STREAMS["process"]
        assert sentinel.read_bytes() == b"retain"
        assert not list((workspace / "bundles").iterdir())


def test_replay_validation_charges_original_verification_and_analysis(
    workspace, monkeypatch
):
    import linvest.replay as replay_module

    validate = replay_module._validate_analysis
    work_before_analysis = 0

    def observe(snapshot, data, budget):
        nonlocal work_before_analysis
        work_before_analysis = budget.limits.work - budget.parent.remaining
        return validate(snapshot, data, budget)

    with opened(workspace) as case:
        pub = p.capture(case, STAGE)
        with monkeypatch.context() as m:
            m.setattr(replay_module, "_validate_analysis", observe)
            first = replay(case, pub.bundle_id)
        assert work_before_analysis > 0
        with pytest.raises(Rejected, match="limit.work"):
            replay(case, pub.bundle_id, Limits(work=work_before_analysis + 1))
    assert [path.name for path in (workspace / "analyses").iterdir()] == [
        first.analysis_id
    ]


@pytest.mark.parametrize("profile,observed", [("late", True), ("interrupted", False)])
def test_worker_failure_continues_independent_capture(
    workspace, monkeypatch, profile, observed
):
    from dataclasses import replace

    from linvest import registry, supervision

    launch = supervision._launch
    children = []

    def selected(inv):
        if inv.collector.slot != "process":
            return launch(inv)
        child = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).with_name("worker_faults.py").resolve()),
                profile,
                "process",
                inv.attempt,
            ],
            cwd="/",
            env={},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        children.append(child)
        return child

    monkeypatch.setattr(supervision, "_launch", selected)
    process, socket, static, auth = registry.BUNDLED
    monkeypatch.setattr(
        registry,
        "BUNDLED",
        (process, replace(socket, required=(process.identifier,)), static, auth),
    )
    with opened(workspace) as fd:
        pub = p.capture(fd, STAGE)
        result = admitted(workspace, pub)
        assert p.recover(fd, STAGE).disposition == "existing_synced"
    coverage = {r.slot_id: r for r in result.coverage}
    first, dep, independent, skipped = (coverage[slot] for slot in synthetic.SLOTS)
    assert (first.attempt_status, first.coverage, first.reasons) == (
        ("timed_out", "partial", ("time_limit",))
        if observed
        else ("failed", "unknown", ("malformed_input",))
    )
    assert dep.attempt_status == "skipped" and dep.reasons == (
        "dependency_unavailable",
    )
    assert (
        independent.attempt_status == "success" and skipped.attempt_status == "skipped"
    )
    assert pub.logical_bytes == 17 + 31 * observed
    assert children[0].returncode is not None
