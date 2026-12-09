"""Synthetic Linux sources and checkpoint faults, plus one disposable real PID."""

import errno
import hashlib
import json
import os
import socket
import subprocess
import sys
from contextlib import closing, contextmanager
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
        data = src.MAGIC + row.encode() * (framing.MAX_RECORDS + 1)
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
        assert result.profile_consistency == "verified"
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


def test_unavailable_table_retains_namespace_failure(tree, monkeypatch):
    def denied(*args):
        raise PermissionError(errno.EACCES, "namespace link denied")

    (tree / "42/net/tcp").unlink()
    monkeypatch.setattr(src, "namespace", denied)
    monkeypatch.setattr(src, "worker_view", lambda: handles(tree))
    messages = []
    monkeypatch.setattr(
        worker, "metadata", lambda tag, doc: messages.append((tag, doc))
    )
    monkeypatch.setattr(worker, "frame", lambda *args: None)
    assert worker.live("live-net", "a" * 32) == 0
    assert messages[1] == (
        b"S",
        {"scope": "tcp", "reasons": ["permission_denied", "source_absent"]},
    )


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


def largest_process(pid):
    fds = [str(2_000_000_000 + i) for i in range(src.FD_LIMIT)]
    identity = STAT.replace(b"42", pid.encode(), 1).ljust(src.SMALL)
    values = [
        ("stat.before", src.Value(identity)),
        *(
            ("ns." + kind, src.Value(b"!" * src.NS_BYTES, "malformed_input"))
            for kind in ("pid", "net", "mnt")
        ),
        ("comm", src.Value(b"x" * src.COMM_BYTES)),
        ("status", src.Value(b"x" * src.SMALL)),
        ("exe", src.Value(b"/" * src.LINK_BYTES)),
        ("fd.entries", src.Value("\n".join(fds).encode())),
        *(
            ("fd." + fd, src.Value(b"socket:".ljust(src.LINK_BYTES), "malformed_input"))
            for fd in fds
        ),
        ("net.after", src.Value(b"!" * src.NS_BYTES, "malformed_input")),
        ("exe.after", src.Value(b"/" * src.LINK_BYTES)),
        ("stat.after", src.Value(identity)),
    ]
    return [src.sample(pid + "/" + name, lambda v=v: v) for name, v in values]


@pytest.mark.parametrize("over", [0, 1])
def test_process_batch_exact_capacity(tree, monkeypatch, over):
    pids = [str(1_000_000_000 + i) for i in range(src.PID_LIMIT)]
    selected = src.Value("\n".join(pids).encode())
    enum = src.sample("pid.entries", lambda: selected)
    rows = [largest_process(pid) for pid in pids[: src.BATCH_PIDS]]
    flat = [enum, *(row for block in rows for row in block)]
    maximum = len(src.MAGIC) + sum(r.encoded_size for r in flat)
    assert len(flat) == framing.MAX_RECORDS == 217
    assert maximum == len(src.MAGIC) + sum(len(r.encode()) for r in flat)
    assert maximum == 804_817 > src.MAX_BATCH
    with pytest.raises(src.SourceError) as rejected:
        framing.encode(flat)
    assert rejected.value.reason == "byte_limit"
    with pytest.raises(Rejected, match="live.envelope"):
        list(framing.spans(src.MAGIC + b"".join(r.encode() for r in flat)))

    remaining = maximum - src.MAX_BATCH - over
    observed = []
    for block in rows:
        for i, row in enumerate(block):
            if "/fd." in row.name and not row.name.endswith("entries"):
                amount = min(remaining, len(row.value.data) - len(b"socket:"))
                block[i] = replace(
                    row,
                    value=replace(
                        row.value,
                        data=row.value.data[:-amount] if amount else row.value.data,
                    ),
                )
                remaining -= amount
    assert remaining == 0

    def process(root, pid, fds):
        observed.append(pid)
        return [
            replace(
                r, mono=10 + i + 27 * len(observed), until=10 + i + 27 * len(observed)
            )
            for i, r in enumerate(rows[pids.index(pid)])
        ]

    def sample(name, fn, **kwargs):
        return replace(enum, mono=1, until=2)

    monkeypatch.setattr(src, "sample", sample)
    monkeypatch.setattr(src, "process", process)
    with handles(tree) as (root, own, fds):
        stream = src.batches("live-process", "visible", root, own, fds)
        if over:
            with pytest.raises(src.SourceError) as rejected:
                next(stream)
            assert rejected.value.reason == "byte_limit"
        else:
            data = framing.encode(next(stream))
            assert len(data) == src.MAX_BATCH
            claim = framing.source_claim("visible", 0, data)
            assert claim["selected"] == 8 and claim["records"] == 217
            assert claim["issues"] == ["malformed_input"]
        stream.close()
    assert observed == pids[:8]


@pytest.mark.parametrize(
    "identity", ["stable", "changed_between_workers", "unavailable"]
)
def test_network_selector_uses_its_own_pinned_view(tree, identity):
    with handles(tree) as (proc, own, fds):
        host = framing.source_claim(
            "context", 0, framing.encode(src.host(proc, own, fds))
        )
        link = tree / "42/ns/net"
        if identity != "stable":
            link.unlink()
            if identity == "changed_between_workers":
                link.symlink_to("net:[99]")
        rows = src.network(own, "tcp", fds)
    assert host["host_view"]["net_ns"] == "11"
    assert rows[0].until <= rows[1].mono
    assert rows[1].value.data == TABLE
    data = framing.encode(rows)
    claim = framing.source_claim("tcp", 0, data)
    row = LIVE.begin(
        {"slot_id": "live-net", "requested": [{"scope_id": "tcp"}]}, "e" * 32
    )
    _, row, _ = LIVE.admission(row, claim)
    scope = LIVE.observation(row, {"scope": "tcp", "reasons": claim["issues"]})[
        "scopes"
    ][0]
    if identity == "unavailable":
        assert rows[0].value == src.Value(reason="source_absent")
        assert scope["coverage"] == "partial" and scope["reasons"] == ["source_absent"]
    else:
        assert rows[0].value.data == (
            b"net:[11]" if identity == "stable" else b"net:[99]"
        )
        assert scope["coverage"] == "complete"


@pytest.mark.parametrize(
    "key,value,diagnostic",
    [
        ("comm", src.Value(b"x" * 257), "live.length"),
        ("comm", src.Value(b"prefix", "byte_limit"), "live.reason"),
        ("fd.7", src.Value(b"/private", "malformed_input"), "live.descriptor"),
        ("fd.7", src.Value(b"socket:[9001]", "permission_denied"), "live.reason"),
        ("ns.net", src.Value(b"?" * 50, "malformed_input"), "live.length"),
        ("stat.after", src.Value(STAT, "source_changed"), "live.identity"),
        ("pid.entries", src.Value(b"42", "malformed_input"), "live.enumeration"),
    ],
)
def test_invalid_source_metadata_is_rejected(tree, key, value, diagnostic):
    with handles(tree) as (proc, _, fds):
        rows = [
            src.sample("pid.entries", lambda: src.Value(b"42")),
            *src.process(proc, "42", fds),
        ]
    name = key if key == "pid.entries" else "42/" + key
    changed = [replace(r, value=value) if r.name == name else r for r in rows]
    with pytest.raises(Rejected, match=diagnostic):
        framing.source_claim("visible", 0, framing.encode(changed))


@pytest.mark.parametrize(
    "key,value,reason",
    [
        ("comm", src.Value(), "field_unknown"),
        ("comm", src.Value(b"prefix\0\xff", "read_error"), "read_error"),
        ("fd.7", src.Value(b"socket:[18446744073709551616]"), "malformed_input"),
        ("net.after", src.Value(b"net:[4294967296]"), "field_unknown"),
        (
            "stat.before",
            src.Value(STAT.replace(b" S 0", b" S z", 1)),
            "malformed_input",
        ),
    ],
)
def test_original_bytes_and_derived_source_limitations(tree, key, value, reason):
    with handles(tree) as (proc, _, fds):
        rows = [
            src.sample("pid.entries", lambda: src.Value(b"42")),
            *src.process(proc, "42", fds),
        ]
    changed = [replace(r, value=value) if r.name == "42/" + key else r for r in rows]
    data = framing.encode(changed)
    claim = framing.source_claim("visible", 0, data)
    row = LIVE.begin(
        {"slot_id": "live-process", "requested": [{"scope_id": "visible"}]}, "f" * 32
    )
    _, row, _ = LIVE.admission(row, claim)
    with pytest.raises(Rejected, match="live.coverage"):
        LIVE.observation(row, {"scope": "visible", "reasons": []})
    assert reason in claim["issues"]
    source = next(r for r in framing.spans(data) if r.name == "42/" + key)
    assert source.data == value.data and source.reason == value.reason


def test_wall_clock_can_reverse_but_monotonic_intervals_cannot_overlap(tree):
    with handles(tree) as (_, own, fds):
        ns, table = src.network(own, "tcp", fds)
    first = replace(ns, start=5, end=4, mono=1, until=2)
    second = replace(table, start=3, end=2, mono=2, until=3)
    claim = framing.source_claim("tcp", 0, framing.encode([first, second]))
    assert claim["started_utc"] == src.utc(5) and claim["ended_utc"] == src.utc(2)
    with pytest.raises(Rejected, match="live.clock"):
        framing.source_claim("tcp", 0, framing.encode([first, replace(second, mono=1)]))


@pytest.mark.parametrize(
    "fault", ["source", "aggregate", "first_aggregate", "resource"]
)
def test_worker_reports_source_stop_with_exact_process_extent(
    workspace, fixture_worker, monkeypatch, fault
):
    for i in range(50, 66 if fault == "aggregate" else 58):
        (fixture_worker / str(i)).mkdir()
    if fault in ("aggregate", "first_aggregate"):
        with opened(fixture_worker) as root:
            selected = (
                src.names(root, src.PID_LIMIT, pid=True).data.decode().splitlines()
            )
        original = src.process
        heavy = selected[8:16] if fault == "aggregate" else selected[:8]

        def process(root, pid, fds):
            return largest_process(pid) if pid in heavy else original(root, pid, fds)

        monkeypatch.setattr(src, "process", process)
    normal_batches = src.batches
    sent = []

    def batches(slot, scope, root, own, fds):
        stream = normal_batches(slot, scope, root, own, fds)
        if scope != "visible":
            yield from stream
            return
        with closing(stream):
            rows = next(stream)
            sent.append(framing.encode(rows))
            yield rows
            if fault == "source":
                raise PermissionError(errno.EACCES, "injected between batches")
            if fault == "resource":
                raise OSError(errno.EMFILE, "injected between batches")
            yield from stream

    monkeypatch.setattr(src, "batches", batches)
    reason = {
        "source": "permission_denied",
        "aggregate": "byte_limit",
        "first_aggregate": "byte_limit",
        "resource": "resource_limit",
    }[fault]
    with opened(workspace) as fd:
        pub = p.capture_stream(fd, STAGE, profile=LIVE)
        result = admitted(workspace, pub)
        assert p.recover(fd, STAGE).disposition == "existing_synced"
    doc = json.loads(result.snapshot.manifest_bytes)
    row = doc["attempts"][1]
    assert row["status"] == "failed" and row["reasons"] == [reason]
    assert doc["attempts"][2]["status"] == "success"
    (scope,) = row["scopes"]
    artifacts = [a for a in doc["artifacts"] if a["scope_id"] == "visible"]
    if fault == "first_aggregate":
        assert scope["coverage"] == "unknown" and scope["reasons"] == [reason]
        assert scope["observed"] == sent == artifacts == []
        return
    assert scope["coverage"] == "partial" and reason in scope["reasons"]
    assert [c["selected"] for c in scope["observed"]] == [8]
    assert scope["observed"][0]["enumerated"] == (18 if fault == "aggregate" else 10)
    (artifact,) = artifacts
    assert (
        bytes(result.snapshot.resolve(artifact["artifact_id"], 0, artifact["length"]))
        == sent[0]
    )


@pytest.mark.parametrize("fault", ["timeout", "cancel", "malformed", "resource"])
def test_supervised_peer_stops_between_process_batches(
    workspace, tree, monkeypatch, fault
):
    for i in range(50, 58):
        (tree / str(i)).mkdir()
    with handles(tree) as (root, own, fds):
        data = framing.encode(
            next(src.batches("live-process", "visible", root, own, fds))
        )
    claim = framing.source_claim("visible", 0, data)
    frames = workspace / "peer-frames"
    frames.write_bytes(data)
    admitted_batch = False
    command = """
import json, sys, time
from linvest import worker
with open(sys.argv[2], 'rb') as source:
    data = source.read()
worker.metadata(b'H', json.loads(sys.argv[3]))
worker.metadata(b'A', json.loads(sys.argv[4]))
for start in range(0, len(data), 16384):
    worker.frame(b'D', data[start:start+16384])
worker.frame(b'E', b'')
if sys.argv[1] == 'malformed':
    worker.metadata(b'S', {'scope':'visible', 'reasons':json.loads(sys.argv[4])['issues']})
elif sys.argv[1] == 'resource':
    worker.frame(b'F', b'')
else:
    time.sleep(8)
"""

    def launch(inv):
        assert inv.collector.slot == "live-process"
        header = {
            "protocol": "linvest/2",
            "profile": LIVE.identifier,
            "profile_version": LIVE.version,
            "collector": inv.collector.identifier,
            "version": inv.collector.version,
            "attempt": inv.attempt,
        }
        return subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-c",
                command,
                fault,
                str(frames),
                json.dumps(header),
                json.dumps(claim),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )

    original = p.Transaction.admit_stream

    def tracked(tx, meta, chunks):
        nonlocal admitted_batch
        original(tx, meta, chunks)
        admitted_batch = True

    monkeypatch.setattr(supervision, "_launch", launch)
    monkeypatch.setattr(p.Transaction, "admit_stream", tracked)
    reason = {
        "timeout": "time_limit",
        "cancel": "interrupted",
        "malformed": "malformed_input",
        "resource": "resource_limit",
    }[fault]
    with opened(workspace) as fd:
        with p.transaction(fd, STAGE, create=True, profile=LIVE) as tx:
            host = tx.start("live-host")
            tx.observe_scope({"scope": "context", "reasons": ["source_absent"]})
            tx.commit_attempt(
                dict(
                    LIVE.terminal(
                        tx.state.manifest["attempts"][0], {"status": "success"}
                    ),
                    ended_utc=src.utc(src.time.time_ns()),
                    duration_ns=0,
                ),
                active=None,
            )
            aid = tx.start("live-process")
            assert aid != host
            error = (
                KeyboardInterrupt if fault == "cancel" else supervision.WorkerFailure
            )
            with pytest.raises(error, match=None if fault == "cancel" else reason):
                supervision.supervise_stream(
                    supervision.Assignment(LIVE.collectors[1], aid),
                    tx.budget,
                    tx.started + (1 if fault == "timeout" else 5),
                    tx.admit_stream,
                    tx.observe_scope,
                    lambda: fault == "cancel" and admitted_batch,
                    frame_bytes=16384,
                    profile_id=LIVE.identifier,
                    profile_version=LIVE.version,
                )
            assert admitted_batch
            if fault != "cancel":
                stopped = LIVE.failure(tx.state.manifest["attempts"][-1], reason)
                tx.commit_attempt(
                    dict(stopped, ended_utc=src.utc(src.time.time_ns()), duration_ns=0),
                    active=None,
                )
        pub = p.recover(fd, STAGE)
    result = admitted(workspace, pub)
    doc = json.loads(result.snapshot.manifest_bytes)
    row = doc["attempts"][-1]
    assert row["status"] == ("timed_out" if fault == "timeout" else "failed")
    assert row["reasons"] == [reason] and doc["state"] == "incomplete"
    (scope,) = row["scopes"]
    assert scope["coverage"] == "partial" and scope["observed"] == [claim]
    (artifact,) = doc["artifacts"]
    assert (
        bytes(result.snapshot.resolve(artifact["artifact_id"], 0, artifact["length"]))
        == data
    )
    assert not list((stage(workspace) / "tmp").iterdir())


@pytest.mark.parametrize("fault", ["claim", "payload"])
def test_public_verifier_rejects_live_inconsistency_with_matching_hashes(
    workspace, fixture_worker, monkeypatch, capfd, fault
):
    from linvest import verify_bundle

    with opened(workspace) as fd:
        pub = p.capture_stream(fd, STAGE, profile=LIVE)
    bundle = workspace / "bundles" / pub.bundle_id
    manifest = bundle / "manifest.json"
    doc = json.loads(manifest.read_bytes())
    claim = doc["attempts"][0]["scopes"][0]["observed"][0]
    if fault == "claim":
        claim["host_view"]["net_ns"] = doc["context"]["net_ns"] = "99"
    else:
        artifact = doc["artifacts"][0]
        blob = bundle / artifact["path"]
        original = blob.read_bytes()
        altered = original.replace(b"net:[11]", b"net:[99]")
        assert altered != original and len(altered) == len(original)
        key = hashlib.sha256(altered).hexdigest()
        blob.write_bytes(altered)
        blob.rename(blob.with_name(key))
        artifact.update(sha256=key, path="raw/sha256/" + key)
    manifest.write_bytes(deterministic_bytes(doc))
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    monkeypatch.setattr(
        src, "worker_view", lambda: pytest.fail("verify reopened live sources")
    )
    with opened(bundle.parent) as fd:
        result = verify_bundle(fd, bundle.name, expected_manifest_sha256=digest)
    assert result.structure == "valid" and result.integrity == "verified"
    assert (
        result.authenticity_reference == "matched"
        and result.profile_consistency == "failed"
    )
    assert result.snapshot is None and result.coverage == ()
    assert result.diagnostics[0].code == "live.claim"
    assert (
        cli.main(
            ["verify", str(bundle), "--manifest-sha256", digest, "--format", "json"]
        )
        == cli.Exit.INVALID
    )
    assert json.loads(capfd.readouterr().out)["profile_consistency"] == "failed"


def test_process_enumeration_interval_must_repeat(tree):
    for i in range(50, 58):
        (tree / str(i)).mkdir()
    with handles(tree) as (root, own, fds):
        first, second = src.batches("live-process", "visible", root, own, fds)
    data = framing.encode(first)
    fingerprint = LIVE.check_payload(framing.source_claim("visible", 0, data), data)
    assert fingerprint is not None
    changed = framing.encode(
        [replace(second[0], start=second[0].start - 1), *second[1:]]
    )
    claim = framing.source_claim("visible", 1, changed)
    assert (
        claim["enumeration_sha256"]
        == framing.source_claim("visible", 0, data)["enumeration_sha256"]
    )
    with pytest.raises(Rejected, match="live.enumeration"):
        LIVE.check_payload(claim, changed, fingerprint)
