"""Synthetic Linux sources and checkpoint faults, plus one disposable real PID."""

import errno
import hashlib
import json
import os
import socket
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import replace

import pytest
from test_persistence import STAGE, admitted, checkpoint, opened, stage

from linvest import cli, profiles, supervision, worker
from linvest import live_framing as framing
from linvest import live_sources as src
from linvest import persistence as p
from linvest.contract import Limits, Rejected, deterministic_bytes
from linvest.live_profile import LIVE

STAT = b"42 (x)\n ) S " + b"0 " * 18 + b"9876 0 0\n"
TABLE = b"  sl  local_address rem_address st\n"


@pytest.fixture
def tree(tmp_path, monkeypatch):
    root = tmp_path / "proc"
    own = root / "42"
    for directory in ("ns", "fd", "net"):
        (own / directory).mkdir(parents=True)
    (root / "self").symlink_to("42")
    (own / "stat").write_bytes(STAT)
    (own / "status").write_bytes(
        b"State:\tS\nUid:\t1000\nGid:\t1000\nCapEff:\t0000000000000002\n"
    )
    (own / "comm").write_bytes(b"benign\xff\n")
    (own / "exe").symlink_to("/never/open/this/file")
    (own / "fd/7").symlink_to("socket:[9001]")
    (own / "fd/8").symlink_to("sensitive-nonsocket-spelling")
    for i, ns in enumerate(("pid", "net", "mnt"), 10):
        (own / "ns" / ns).symlink_to(f"{ns}:[{i}]")
    for name, value in zip(
        src.HOST_FILES.values(),
        (
            b"example\n",
            b"a" * 8 + b"-aaaa-aaaa-aaaa-" + b"a" * 12 + b"\n",
            b"10.0 20.0\n",
        ),
        strict=True,
    ):
        path = root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(value)
    for proto in src.PROTOCOLS:
        (own / "net" / proto).write_bytes(
            b"Num RefCount\n" if proto == "unix" else TABLE
        )
    (own / "mountinfo").write_bytes(
        b"2 1 0:2 / /proc rw - proc proc rw,hidepid=2\n3 1 0:3 / /private rw - ext4 /secret rw\n"
    )
    (root / "1/ns").mkdir(parents=True)
    (root / "1/ns/pid").symlink_to("pid:[10]")
    monkeypatch.setattr(src, "_distribution", lambda fd: src.Value(b"ID=example\n"))
    monkeypatch.setattr(src, "proc_root", lambda: opened(root))
    yield root


@contextmanager
def handles(root):
    with (
        opened(root) as proc,
        opened(root / "42") as own,
        opened("/proc/self/fd") as fds,
    ):
        yield proc, own, fds


def process_bytes(root):
    with handles(root) as (proc, _, fds):
        enumeration = src.sample("pid.entries", lambda: src.Value(b"42"))
        return framing.encode([enumeration, *src.process(proc, "42", fds)])


def test_exact_spans_and_scoped_identity(tree):
    data = process_bytes(tree)
    meta = framing.source_claim("visible", 0, data)
    assert meta["issues"] == [] and meta["enumerated"] == meta["selected"] == 1
    records = {r.name: r for r in framing.spans(data)}
    for r in records.values():
        assert data[r.offset : r.offset + len(r.data)] == r.data
    assert records["42/stat.before"].data == records["42/stat.after"].data == STAT
    assert src.start_ticks(STAT, "42") == b"9876"
    assert records["42/fd.7"].data == b"socket:[9001]"
    assert records["42/fd.8"].data == b"" and not records["42/fd.8"].reason
    assert b"sensitive-nonsocket-spelling" not in data and b"benign\xff\n" in data


@pytest.mark.parametrize(
    "fault,reason",
    [
        ("reuse", "source_changed"),
        ("exec", "source_changed"),
        ("net_move", "source_changed"),
        ("stat", "malformed_input"),
        ("namespace", "malformed_input"),
        ("denied", "permission_denied"),
        ("vanish", "source_changed"),
        ("fd_denied", "permission_denied"),
    ],
)
def test_identity_and_descriptor_races(tree, monkeypatch, fault, reason):
    real_read, real_target, real_dir = src.read_bytes, src.target, src.directory
    stats = 0
    exes = nets = 0

    def read(fd, name, limit, fds):
        nonlocal stats
        if name == "stat":
            stats += 1
            if fault == "reuse" and stats == 2:
                return src.Value(STAT.replace(b"9876", b"9877"))
            if fault == "stat":
                return src.Value(b"broken\0")
        return real_read(fd, name, limit, fds)

    def link(fd, name):
        nonlocal exes, nets
        if name == "exe":
            exes += 1
            if fault == "exec" and exes == 2:
                return b"/replacement"
        if name == "ns/net":
            nets += 1
            if fault == "net_move" and nets == 2:
                return b"net:[900]"
            if fault == "namespace":
                return b"??"
        if name == "7" and fault == "denied":
            raise PermissionError(errno.EACCES, "injected")
        return real_target(fd, name)

    def directory(fd, name):
        if fault == "vanish" and name == "42":
            raise FileNotFoundError(errno.ENOENT, "injected")
        if fault == "fd_denied" and name == "fd":
            raise PermissionError(errno.EACCES, "injected")
        return real_dir(fd, name)

    monkeypatch.setattr(src, "read_bytes", read)
    monkeypatch.setattr(src, "target", link)
    monkeypatch.setattr(src, "directory", directory)
    data = process_bytes(tree)
    assert reason in framing.source_claim("visible", 0, data)["issues"]
    if fault == "stat":
        assert b"broken\0" in data
    if fault == "reuse":
        assert b"9876" in data and b"9877" in data


@pytest.mark.parametrize("protocol", src.PROTOCOLS)
def test_tables_and_namespace(tree, protocol):
    with handles(tree) as (_, own, fds):
        rows = src.network(own, protocol, fds)
        data = framing.encode(rows)
        assert framing.source_claim(protocol, 0, data)["issues"] == []
        assert rows[0].value.data == b"net:[11]"
        assert rows[1].value.data == (tree / "42/net" / protocol).read_bytes()
        (tree / "42/net" / protocol).write_bytes(b"invalid\xff")
        rows = src.network(own, protocol, fds)
        assert rows[1].value == src.Value(b"invalid\xff", "malformed_input")
        (tree / "42/net" / protocol).unlink()
        assert src.network(own, protocol, fds)[-1].value == src.Value(
            reason="source_absent"
        )


def test_host_mount_selection_and_missing_identity(tree, monkeypatch):
    with handles(tree) as (proc, own, fds):
        rows = src.host(proc, own, fds)
        data = framing.encode(rows)
        assert framing.source_claim("context", 0, data)["issues"] == []
        assert b"hidepid=2" in data and b"/private" not in data
        (tree / src.HOST_FILES["boot.id"]).write_bytes(b"invalid\n")
        (tree / "42/ns/net").unlink()
        rows = src.host(proc, own, fds)
        assert framing.source_claim("context", 0, framing.encode(rows))["issues"] == [
            "malformed_input",
            "source_absent",
        ]

    def absent():
        raise FileNotFoundError(errno.ENOENT, "injected")

    monkeypatch.setattr(src, "proc_root", absent)
    ctx = LIVE.plan(STAGE, "case-" + "0" * 32, "cap-" + "1" * 32, Limits())["context"]
    assert ctx["boot_id"] is ctx["net_ns"] is None
    assert ctx["access"] == {"effective_uid": os.geteuid(), "capabilities": None}


@pytest.mark.parametrize("kind", ["fifo", "link", "socket", "escape", "cross_mount"])
def test_inert_pin_and_source_scope(tree, kind):
    path = tree / "bad"
    with socket.socket(socket.AF_UNIX) as sock, handles(tree) as (proc, _, fds):
        if kind == "fifo":
            os.mkfifo(path)
        elif kind == "link":
            path.symlink_to(tree / "42/status")
        elif kind == "socket":
            sock.bind(str(path))
        if kind == "cross_mount":
            with opened("/") as root, pytest.raises(OSError, match="cross-device"):
                src.read_bytes(root, "proc/uptime", 10, fds)
        else:
            with pytest.raises((OSError, src.SourceError)):
                src.read_bytes(
                    proc, "../outside" if kind == "escape" else "bad", 12, fds
                )
        with pytest.raises(src.SourceError):
            src.process(proc, "../42", fds)
        with pytest.raises(src.SourceError):
            list(src.batches("uninstalled", "visible", proc, proc, fds))
        with pytest.raises(src.SourceError):
            src.network(proc, "../../mem", fds)


def test_reads_include_short_chunks_prefix_and_interrupted_io(tree, monkeypatch):
    with handles(tree) as (_, own, fds):
        values = iter([InterruptedError(), b"abc", b"d", b""])

        def read(fd, n):
            part = next(values)
            if isinstance(part, Exception):
                raise part
            return part

        monkeypatch.setattr(src.os, "read", read)
        assert src.read_bytes(own, "stat", 8, fds) == src.Value(b"abcd")
        values = iter([b"abc", OSError(errno.EIO, "injected")])
        assert src.read_bytes(own, "stat", 8, fds) == src.Value(b"abc", "read_error")
        values = iter([b"12345"])
        assert src.read_bytes(own, "stat", 4, fds) == src.Value(b"1234", "byte_limit")
        values = iter([InterruptedError()] * 9)
        assert src.read_bytes(own, "stat", 8, fds).reason == "read_error"


def test_empty_and_limited_directory(tmp_path):
    with opened(tmp_path) as fd:
        assert src.names(fd, 2, pid=True) == src.Value()
        for name in ("1", "2", "3", "x"):
            (tmp_path / name).touch()
        result = src.names(fd, 2, pid=True)
        assert result.reason == "record_limit" and len(result.data.splitlines()) == 2
    row = src.sample("pid.entries", lambda: src.Value())
    assert framing.source_claim("visible", 0, framing.encode([row]))["enumerated"] == 0


@pytest.mark.parametrize(
    "damage", ["magic", "short", "source", "length", "enum", "record_bound", "trailing"]
)
def test_invalid_framing_rejected(damage):
    row = src.sample("pid.entries", lambda: src.Value())
    data = framing.encode([row])
    if damage == "magic":
        data = b"other" + data
    elif damage == "short":
        data = data[:-1]
    elif damage == "source":
        data = data.replace(b"pid.entries", b"../cmdlines")
    elif damage == "length":
        data = src.MAGIC + src.HEADER.pack(1, 0, src.TABLE_BYTES + 1, 1, 1, 1, 1) + b"x"
    elif damage == "enum":
        data = framing.encode([replace(row, value=src.Value(b"1\n1"))])
    elif damage == "record_bound":
        data = framing.encode([row] * (framing.MAX_RECORDS + 1))
    else:
        data += b"x"
    with pytest.raises(Rejected):
        framing.source_claim("visible", 0, data)


def test_actual_size_zero_and_disposable_pid():
    program = "import socket, sys; s=socket.socket(socket.AF_UNIX); print('ready',flush=True); sys.stdin.buffer.read(1)"
    with subprocess.Popen(
        [sys.executable, "-I", "-c", program],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as child:
        try:
            assert child.stdout.readline() == b"ready\n"
            with src.proc_root() as proc, opened("/proc/self/fd") as fds:
                # The proc mount and test caller use the same PID numbering on this platform.
                pid = str(child.pid)
                assert os.stat(pid + "/stat", dir_fd=proc).st_size == 0
                rows = src.process(proc, pid, fds)
                assert src.start_ticks(rows[0].value.data, pid) is not None
                assert any(r.value.data.startswith(b"socket:[") for r in rows)
                assert not any(
                    r.name.split("/")[-1] in ("mem", "environ", "cmdline") for r in rows
                )
                child.stdin.close()
                child.wait(timeout=5)
                assert src.process(proc, pid, fds)[0].value.reason == "source_changed"
        finally:
            child.stdin.close()
            if child.poll() is None:
                child.terminate()


@pytest.fixture
def fixture_worker(tree, monkeypatch):
    # Execute installed collector and protocol code on fixture sources. Feed its
    # framed messages into the actual coordinator callbacks without a subprocess.
    @contextmanager
    def context():
        with handles(tree) as (root, own, fds):
            yield root, own, fds

    monkeypatch.setattr(src, "worker_view", context)

    def supervise(inv, budget, deadline, admit, observe, cancelled, **kw):
        frames = []
        monkeypatch.setattr(worker, "frame", lambda k, data: frames.append((k, data)))
        worker.live(inv.collector.slot, inv.attempt)
        stream = iter(frames)
        tag, data = next(stream)
        assert tag == b"H" and json.loads(data)["attempt"] == inv.attempt
        for tag, data in stream:
            if tag == b"A":

                def chunks():
                    for kind, payload in stream:
                        if kind == b"E":
                            return
                        assert kind == b"D"
                        yield payload

                admit(json.loads(data), chunks())
            elif tag == b"S":
                observe(json.loads(data))
            else:
                assert tag == b"T"
                return json.loads(data)
        pytest.fail("missing terminal")

    monkeypatch.setattr(supervision, "supervise_stream", supervise)
    return tree


def test_public_capture_verify_exact_reference_and_analysis(
    workspace, fixture_worker, capfd, monkeypatch
):
    (fixture_worker / "42/net/udp6").unlink()
    assert profiles.resolve(LIVE.identifier, LIVE.version) is LIVE
    with pytest.raises(Rejected):
        profiles.resolve(LIVE.identifier, "2")
    before = src.time.time_ns()
    assert (
        cli.main(["collect", "--live", "--case", str(workspace), "--format", "json"])
        == 0
    )
    output = capfd.readouterr().out
    assert "never/open" not in output and "9001" not in output
    report = json.loads(output)
    bundle = workspace / "bundles" / report["bundle_id"]
    doc = json.loads((bundle / "manifest.json").read_bytes())
    ctx = doc["context"]
    assert (
        ctx["host_id"] != doc["capture_id"]
        and ctx["boot_id"] == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    )
    assert ctx["net_ns"] == "11" and ctx["access"]["capabilities"] == ["cap-1"]
    assert (
        src.utc(before)
        <= ctx["started_utc"]
        <= ctx["ended_utc"]
        <= src.utc(src.time.time_ns())
    )
    assert ctx["duration_ns"] > 0
    scopes = doc["attempts"][-1]["scopes"]
    assert [s["coverage"] for s in scopes] == [
        "complete",
        "complete",
        "complete",
        "unavailable",
        "complete",
    ]
    assert scopes[3]["observed"] == [] and scopes[3]["reasons"] == ["source_absent"]
    assert doc["attempts"][-1]["status"] == "success"
    from linvest import verify_bundle

    with opened(bundle.parent) as fd:
        result = verify_bundle(
            fd, bundle.name, expected_manifest_sha256=report["manifest_sha256"]
        )
        assert result.snapshot and result.authenticity_reference == "matched"
        for a in doc["artifacts"]:
            raw = bytes(result.snapshot.resolve(a["artifact_id"], 0, a["length"]))
            for rec in framing.spans(raw):
                assert (
                    result.snapshot.resolve(a["artifact_id"], rec.offset, len(rec.data))
                    == rec.data
                )
    monkeypatch.setattr(
        src, "worker_view", lambda: pytest.fail("live context during recovery")
    )
    monkeypatch.setattr(
        worker, "live", lambda *args: pytest.fail("worker during recovery")
    )
    assert cli.main(["recover", "--case", str(workspace), report["transaction"]]) == 0
    assert cli.main(["replay", "--case", str(workspace), bundle.name]) == 4
    assert cli.main(["analyze", str(bundle), "--analysis", "unused"]) == 4
    assert cli.main(["collect", "--live"]) == 2 and cli.main(["collect"]) == 6
    assert (
        cli.main(
            ["collect", "--live", "--interrupt-at", "static", "--case", str(workspace)]
        )
        == 2
    )
    assert not (workspace / "analyses").exists()


@pytest.mark.parametrize(
    "fault", ["interrupt", "timeout", "limit", "publish", "cancel"]
)
def test_scope_survival_and_recovery(workspace, fixture_worker, monkeypatch, fault):
    normal = supervision.supervise_stream
    with opened(workspace) as fd:
        if fault == "publish":

            def fail(*args):
                raise OSError(errno.ENOSPC, "injected")

            with monkeypatch.context() as m:
                m.setattr(p.Transaction, "publish", fail)
                with pytest.raises(OSError):
                    p.capture_stream(fd, STAGE, profile=LIVE)
        elif fault == "limit":
            with pytest.raises(Rejected, match="limit.artifact"):
                p.capture_stream(
                    fd, STAGE, profile=LIVE, limits=Limits(artifact_bytes=100)
                )
        else:

            def supervisor(inv, budget, deadline, admit, observe, cancelled, **kw):
                if inv.collector.slot == "live-net":

                    def cut(meta, chunks):
                        if meta["scope"] == "tcp6":

                            def broken():
                                yield next(chunks)[:8]
                                if fault == "timeout":
                                    raise supervision.WorkerFailure("time_limit")
                                raise KeyboardInterrupt

                            return admit(meta, broken())
                        return admit(meta, chunks)

                    return normal(inv, budget, deadline, cut, observe, cancelled, **kw)
                return normal(inv, budget, deadline, admit, observe, cancelled, **kw)

            monkeypatch.setattr(supervision, "supervise_stream", supervisor)
            if fault == "timeout":
                p.capture_stream(fd, STAGE, profile=LIVE)
            else:
                with pytest.raises(KeyboardInterrupt):
                    p.capture_stream(
                        fd, STAGE, profile=LIVE, cancelled=lambda: fault == "cancel"
                    )
        monkeypatch.setattr(
            src, "worker_view", lambda: pytest.fail("historical acquisition")
        )
        pub = p.recover(fd, STAGE)
        doc = json.loads(admitted(workspace, pub).snapshot.manifest_bytes)
        if fault in ("interrupt", "timeout"):
            row = doc["attempts"][-1]
            assert row["status"] == ("timed_out" if fault == "timeout" else "failed")
            assert [s["coverage"] for s in row["scopes"]] == ["complete"] + [
                "unknown"
            ] * 4
            assert [a["scope_id"] for a in doc["artifacts"]][-1] == "tcp"
        elif fault == "limit":
            assert doc["artifacts"] == [] and doc["reasons"] == ["byte_limit"]
        elif fault == "publish":
            assert pub.objects > 0 and doc["state"] == "incomplete"
        else:
            assert doc["attempts"] == [] and doc["artifacts"] == []
        assert not list((stage(workspace) / "tmp").iterdir())


@pytest.mark.parametrize(
    "fault", ["clock", "mode", "method", "selector", "extent", "content", "clock_back"]
)
def test_historical_reconstruction_before_cleanup(
    workspace, fixture_worker, monkeypatch, fault
):
    with opened(workspace) as fd:
        with pytest.raises(KeyboardInterrupt):
            p.capture_stream(fd, STAGE, profile=LIVE, interrupt_at="live-process")
        pending = stage(workspace) / "tmp" / ("object-" + "b" * 32)
        pending.touch(mode=0o600)
        cp = json.loads(checkpoint(workspace).read_bytes())
        doc = cp["body"]["manifest"]
        artifact = doc["artifacts"][0]
        if fault == "clock":
            doc["context"]["started_utc"] = "2026-02-31T01:02:03.000000000Z"
        elif fault == "clock_back":
            doc["attempts"][0]["ended_utc"] = "2001-01-01T00:00:00.000000000Z"
        elif fault == "mode":
            doc["context"]["mode"] = "synthetic"
        elif fault == "method":
            artifact["method"] = "synthetic"
        elif fault == "selector":
            doc["plan"][1]["requested"][0]["selector"]["pid_limit"] = 10000
        elif fault == "extent":
            doc["attempts"][0]["scopes"][0]["observed"][0]["selected"] = True
        elif fault == "content":
            blob = stage(workspace) / artifact["path"]
            data = b"X" + blob.read_bytes()[1:]
            key = hashlib.sha256(data).hexdigest()
            blob.write_bytes(data)
            blob.rename(blob.parent / key)
            artifact.update(path="raw/sha256/" + key, sha256=key)
        cp["sha256"] = p.sha(deterministic_bytes(cp["body"]))
        checkpoint(workspace).write_bytes(deterministic_bytes(cp))
        monkeypatch.setattr(
            src, "worker_view", lambda: pytest.fail("historical access")
        )
        if fault == "clock_back":
            assert p.recover(fd, STAGE).capture_state == "incomplete"
        else:
            with pytest.raises(Rejected):
                p.recover(fd, STAGE)
            assert pending.exists()


def test_limit_on_framed_source_records(workspace, fixture_worker):
    with opened(workspace) as fd:
        with pytest.raises(Rejected, match="limit.records"):
            p.capture_stream(fd, STAGE, profile=LIVE, limits=Limits(records=32))
        recovered = p.recover(fd, STAGE)
        doc = json.loads(admitted(workspace, recovered).snapshot.manifest_bytes)
        assert doc["context"]["limits"]["source_records"] == 32
        assert doc["reasons"] == ["record_limit"]
        assert (
            sum(
                c["records"]
                for r in doc["attempts"]
                for s in r["scopes"]
                for c in s["observed"]
            )
            <= 32
        )


def test_scope_order_and_unavailable_table():
    slot = {
        "slot_id": "live-net",
        "requested": [{"scope_id": s} for s in src.PROTOCOLS],
    }
    row = LIVE.begin(slot, "a" * 32)
    with pytest.raises(Rejected, match="scope_order"):
        LIVE.observation(row, {"scope": "udp", "reasons": ["permission_denied"]})
    rows = [
        src.sample("ns.net", lambda: src.Value(b"net:[10]")),
        src.sample("tcp", lambda: src.Value(reason="permission_denied")),
    ]
    with pytest.raises(Rejected, match="unavailable"):
        framing.source_claim("tcp", 0, framing.encode(rows))


def test_wrong_digest_of_enumeration_rejected(tree):
    data = process_bytes(tree)
    meta = framing.source_claim("visible", 0, data)
    with pytest.raises(Rejected, match="live.claim"):
        LIVE.check_payload(dict(meta, enumeration_sha256="f" * 64), bytearray(data))


def test_wrong_proc_filesystem(monkeypatch):
    monkeypatch.setattr(src, "filesystem_type", lambda fd: 0xEF53)
    with pytest.raises(src.SourceError) as failure, src.proc_root():
        pytest.fail("foreign filesystem admitted")
    assert failure.value.reason == "unsupported_source"


def test_multiple_batches_preserve_enumeration_and_interrupt_extent(tree):
    for i in range(50, 70):
        (tree / str(i)).mkdir()
    with handles(tree) as (root, own, fds):
        batches = list(src.batches("live-process", "visible", root, own, fds))
    assert len(batches) == 3
    row = LIVE.begin(
        {"slot_id": "live-process", "requested": [{"scope_id": "visible"}]}, "a" * 32
    )
    for i, records in enumerate(batches):
        claim = framing.source_claim("visible", i, framing.encode(records))
        assert claim["enumerated"] == 22 and claim["selected"] == min(8, 22 - i * 8)
        _, row, _ = LIVE.admission(row, claim)
        if i == 0:
            partial = LIVE.failure(row, "time_limit")
            assert (
                partial["scopes"][0]["coverage"] == "partial"
                and partial["status"] == "timed_out"
            )
            with pytest.raises(Rejected, match="coverage"):
                LIVE.observation(row, {"scope": "visible", "reasons": claim["issues"]})
        assert (
            row["scopes"][0]["observed"][0]["enumeration_sha256"]
            == claim["enumeration_sha256"]
        )
    assert (
        LIVE.observation(
            row,
            {
                "scope": "visible",
                "reasons": sorted(
                    {r for c in row["scopes"][0]["observed"] for r in c["issues"]}
                ),
            },
        )["scopes"][0]["coverage"]
        == "partial"
    )


def test_unavailable_view_keeps_context_unknown(workspace, fixture_worker, monkeypatch):
    def denied():
        raise PermissionError(errno.EACCES, "injected")

    monkeypatch.setattr(src, "worker_view", denied)
    with opened(workspace) as fd:
        pub = p.capture_stream(fd, STAGE, profile=LIVE)
        result = admitted(workspace, pub)
        assert all(
            s.coverage == "unavailable" and s.attempt_status == "success"
            for s in result.coverage
        )
        ctx = json.loads(result.snapshot.manifest_bytes)["context"]
        assert ctx["boot_id"] is ctx["net_ns"] is ctx["access"]["capabilities"] is None
        assert (
            pub.objects == 0
            and p.recover(fd, STAGE).manifest_sha256 == pub.manifest_sha256
        )


@pytest.mark.parametrize(
    "boundary", ["before_admission", "after_admission", "forged_claim"]
)
def test_host_context_changes_only_at_authorized_checkpoint(
    workspace, fixture_worker, monkeypatch, boundary
):
    """Drive the actual admission callbacks and inspect the durable host attempt."""

    def state():
        return json.loads(checkpoint(workspace).read_bytes())["body"]["manifest"]

    def unknown(ctx):
        assert (
            ctx["boot_id"] is ctx["pid_ns"] is ctx["net_ns"] is ctx["mount_ns"] is None
        )
        assert ctx["access"] == {"effective_uid": os.geteuid(), "capabilities": None}

    installed = worker.live
    in_worker = False

    def dispatch(slot, aid):
        nonlocal in_worker
        recorded = state()
        assert slot == "live-host" and recorded["attempts"][-1]["attempt_id"] == aid
        unknown(recorded["context"])
        in_worker = True
        try:
            return installed(slot, aid)
        finally:
            in_worker = False

    view = src.worker_view

    def guarded_view():
        assert in_worker, "live source opened outside supervised dispatch"
        return view()

    monkeypatch.setattr(worker, "live", dispatch)
    monkeypatch.setattr(src, "worker_view", guarded_view)
    peer = supervision.supervise_stream

    def supervisor(inv, budget, deadline, admit, observe, cancelled, **kw):
        def transfer(claim, chunks):
            assert not in_worker
            unknown(state()["context"])
            if boundary == "before_admission":

                def abandon():
                    yield next(chunks)[:8]
                    raise KeyboardInterrupt

                admit(claim, abandon())
            elif boundary == "forged_claim":
                forged = dict(claim, host_view=dict(claim["host_view"], net_ns="123"))
                with pytest.raises(supervision.WorkerFailure, match="malformed_input"):
                    admit(forged, chunks)
            else:
                admit(claim, chunks)
                committed = state()
                assert len(committed["artifacts"]) == 1
                assert committed["context"]["net_ns"] == "11"
                assert committed["artifacts"][0]["started_utc"] == claim["started_utc"]
            raise KeyboardInterrupt

        return peer(inv, budget, deadline, transfer, observe, cancelled, **kw)

    monkeypatch.setattr(supervision, "supervise_stream", supervisor)
    with opened(workspace) as fd:
        with pytest.raises(KeyboardInterrupt):
            p.capture_stream(fd, STAGE, profile=LIVE)
        # Historical bytes remain sufficient after the original source disappears.
        (fixture_worker / "42/ns/net").unlink()
        monkeypatch.setattr(
            supervision,
            "supervise_stream",
            lambda *a, **kw: pytest.fail("recovery dispatched a worker"),
        )
        recovered = p.recover(fd, STAGE)
        doc = json.loads(admitted(workspace, recovered).snapshot.manifest_bytes)
        ctx = doc["context"]
        if boundary == "after_admission":
            assert ctx["net_ns"] == "11" and ctx["access"]["capabilities"] == ["cap-1"]
            assert doc["attempts"][0]["scopes"][0]["coverage"] == "partial"
        else:
            unknown(ctx)
            assert not doc["artifacts"]
        assert (
            doc["state"] == "incomplete"
            and ctx["ended_utc"] is ctx["duration_ns"] is None
        )
        assert not list((stage(workspace) / "tmp").iterdir())
