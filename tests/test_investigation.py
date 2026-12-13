"""Independent public-entry vectors for the restricted investigation index."""

import hashlib
import json
import os
import resource
import socket
import subprocess
import time
from dataclasses import replace

import pytest
from test_normal_linux import host_samples, process_samples, status_bytes
from test_normal_network import (
    HEADERS,
    UNIX_ROW,
    capture,
    dense_tables,
    process_links,
    tables,
)
from test_normal_system import golden_system, valid_system  # noqa: F401
from test_normalize import forbid, original_bytes
from test_persistence import opened
from test_system import system_tree  # noqa: F401

from linvest import investigation, normalize, storage
from linvest.contract import Normalization13Limits, Rejected
from linvest.investigation import (
    InvestigationLimits,
    Policy,
    investigate,
    validate_investigation,
)
from linvest.normal_parsers import C_PARSERS, registry
from linvest.replay import ReplayPublicationError


def encode(value):
    return (
        json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        + "\n"
    ).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def product(workspace, handle):
    return workspace / "analyses" / handle / (handle.split("-")[0] + ".json")


def consistent_host():
    host = host_samples()
    # Local getpid is 7 and procfs numbers this nested worker as 42.
    return host | {
        "worker.status": status_bytes(42),
        "proc.mountinfo": host["proc.mountinfo"].splitlines(keepends=True)[0],
    }


def inputs(case, monkeypatch, system=None):
    procs = {
        42: process_links(
            42,
            b"0\n1\n2\n3",
            {
                "fd.0": b"socket:[12345]",
                "fd.1": b"",
                "fd.2": (b"", "permission_denied"),
                "fd.3": (b"socket:[01]", "malformed_input"),
            },
        ),
        43: process_samples(43, changed=False),
        44: process_samples(44, changed=False)
        | {"stat.before": (b"", "permission_denied")},
        45: process_samples(45, changed=False)
        | {"stat.after": (b"", "source_changed")},
        46: process_samples(46, changed=False) | {"status": status_bytes(47)},
        47: {"directory": (b"", "source_changed")},
    }
    pub = capture(
        case,
        monkeypatch,
        tables(unix=(b"net:[421]", HEADERS["unix"] + (UNIX_ROW + b"\n") * 2)),
        procs,
        system=system,
        host=consistent_host(),
        omit=("udp6",),
    )
    return pub, normalize.normalize(case, pub.bundle_id, version="1.3").analysis_id


def test_samples(workspace, monkeypatch, golden_system):  # noqa: F811
    with opened(workspace) as case:
        pub, handle = inputs(case, monkeypatch, golden_system)
        before = original_bytes(workspace, pub)
        path = product(workspace, handle)
        raw = path.read_bytes()
        doc = json.loads(raw)
        assert raw == encode(doc) and digest(doc["payload"]) == doc["payload_sha256"]
        for obj, name in ((socket, "socket"), (subprocess, "Popen"), (os, "system")):
            monkeypatch.setattr(obj, name, forbid)
        args = case, pub.bundle_id, handle
        first, second = (
            investigate(*args, expected_manifest_sha256=pub.manifest_sha256)
            for _ in range(2)
        )
        out = product(workspace, first.analysis_id)
        wire = out.read_bytes()
        assert out.stat().st_mode & 0o777 == 0o600
        assert (
            first != second
            and product(workspace, second.analysis_id).read_bytes() == wire
        )
        result = json.loads(wire)
        payload = result["payload"]
        assert wire == encode(result) and digest(payload) == result["analysis_id"]
        assert payload["normalized_sha256"] == doc["payload_sha256"]
        assert (
            payload["manifest_sha256"]
            == hashlib.sha256(
                before[next(k for k in before if k.name == "manifest.json")]
            ).hexdigest()
        )
        index = validate_investigation(*args, first.analysis_id)
        assert path.read_bytes() == raw and original_bytes(workspace, pub) == before
    procs = {p.directory_pid: p for p in index.processes}
    assert procs[42].resolution == "conflicting"
    assert procs[42].reasons == (
        "start_ticks_changed",
        "source_changed",
    )
    assert procs[42].network_namespace == procs[42].executable == "changed"
    assert procs[43].resolution == "sampled"
    assert [procs[i].resolution for i in (44, 45, 46, 47)] == [
        "unresolved",
        "unresolved",
        "conflicting",
        "unresolved",
    ]
    assert "status_pid_conflict" in procs[46].reasons
    proc = procs[42]
    assert [index.sources[proc.samples[f"fd.{n}"]].disposition for n in range(4)] == [
        "socket",
        "filtered",
        "unavailable",
        "malformed",
    ]
    for key, ticks in (("stat.before", "18446744073709551615"), ("stat.after", "0")):
        i = proc.samples[key]
        (row,) = index.samples(i)
        assert row.component("start_ticks").value == ticks
        assert (
            bytes(
                index.snapshot.resolve(
                    **row.component("start_ticks").support.document()
                )
            )
            == ticks.encode()
        )
        expected = {
            "manifest": pub.manifest_sha256,
            "parser": "linux.stat_sample",
            "version": "1.0",
            "kind": "process.stat",
            "ref": row.raw_ref.document(),
        }
        assert row.observation_id == digest(expected)

    def rows(kind):
        return [o for o in index.observations if o.kind == kind]

    unix = rows("socket.unix")
    assert len({o.observation_id for o in unix}) == 2
    assert all(o.socket.inode == "12345" and o.socket.origin == "table" for o in unix)
    worker = index.sources[unix[0].source_index].worker_net
    assert index.samples(worker)[0].component("namespace_id").value == 421
    assert (
        index.samples(proc.samples["ns.net"])[0].component("namespace_id").value
        == 4294967295
    )
    assert any(s.record.name == "tcp" and s.status == "empty" for s in index.sources)
    assert any(
        s.acquisition.scope_id == "udp6" and not s.has_artifact for s in index.scopes
    )
    assert index.scope_for(proc.enumeration).acquisition.attempt_status == "success"
    assert index.scope_for(proc.enumeration).acquisition.coverage == "partial"
    accounts = rows("account.declaration")
    assert [(o.declaration.name.value, o.declaration.uid.value) for o in accounts] == [
        ("alice", 12),
        ("alice", 12),
        ("bob", None),
    ]
    assert len({o.observation_id for o in accounts + rows("group.declaration")}) == 6
    child = next(
        s
        for s in index.sources
        if s.parent is not None and s.record.filesystem.parent_member
    )
    assert (
        child.record.parent_metadata_offset
        == index.sources[child.parent].record.metadata_offset
    )
    assert child.record.filesystem.before
    assert any(o.context_ref for o in rows("ssh.declaration"))
    clocks = [o.clock for o in rows("authentication.file")]
    assert any(
        c.basis == "local_unknown_year_zone" and c.timestamp == "Feb 29 12:34:56"
        for c in clocks
    )
    assert any(
        c.basis == "declared_offset" and c.timestamp.endswith("+05:30") for c in clocks
    )
    first, last = rows("journal.entry")
    assert (
        first.clock.realtime_usec == "000123"
        and first.clock.boot_id
        and first.clock.monotonic_usec is None
    )
    assert last.clock.monotonic_usec == "222" and last.clock.boot_id is None
    assert not any(
        payload[k]
        for k in ("relationships", "contradictions", "evaluations", "findings")
    )


def test_dense(workspace, tmp_path, monkeypatch):
    system = valid_system(tmp_path / "valid", saturated=False)
    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            dense_tables(160),
            {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)},
            system=system,
        )
        start = time.perf_counter()
        normal = normalize.normalize(case, pub.bundle_id, version="1.3")
        elapsed = time.perf_counter() - start
        metrics = {}

        def track(limits):
            budget = original(limits)
            metrics[type(limits).__name__] = budget
            return budget

        original = investigation.Budget
        monkeypatch.setattr(investigation, "Budget", track)
        start = time.perf_counter()
        result = investigate(case, pub.bundle_id, normal.analysis_id)
        total = time.perf_counter() - start
        wire = product(workspace, result.analysis_id).read_bytes()
        produced = metrics.copy()
        start = time.perf_counter()
        index = validate_investigation(
            case, pub.bundle_id, normal.analysis_id, result.analysis_id
        )
        validated = time.perf_counter() - start
        print(
            json.dumps(
                {
                    "normal_seconds": elapsed,
                    "investigation_seconds": total,
                    "validation_seconds": validated,
                    "normal_bytes": product(workspace, normal.analysis_id)
                    .stat()
                    .st_size,
                    "output_bytes": len(wire),
                    "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "budgets": {
                        k: [v.limits.work - v.remaining, v.records, v.references]
                        for k, v in produced.items()
                    },
                    "validation_budgets": {
                        k: [v.limits.work - v.remaining, v.records, v.references]
                        for k, v in metrics.items()
                    },
                }
            )
        )
        assert len(json.loads(wire)["payload"]["processes"]) == 32
        assert len(index.processes) == 32


def test_normalized_rehash_is_insufficient(workspace, monkeypatch, golden_system):  # noqa: F811
    with opened(workspace) as case:
        pub, handle = inputs(case, monkeypatch, golden_system)
        path = product(workspace, handle)
        raw = path.read_bytes()
        for damage in (
            "digest",
            "version",
            "registry",
            "config",
            "parser",
            "manifest",
            "capture",
            "coverage",
            "status",
            "reference",
            "index",
            "observation",
            "runtime",
            "stamp",
            "member",
            "parent",
            "interval",
            "clock",
            "namespace",
        ):
            doc = json.loads(raw)
            body = doc["payload"]
            row = body["observations"][0]
            fs = next(
                s["filesystem"]
                for s in body["sources"]
                if s.get("filesystem", {}).get("parent_member_ref")
                and s["filesystem"]["before"]
                and s["filesystem"]["after"]
            )
            if damage == "digest":
                doc["payload_sha256"] = "0" * 64
            elif damage == "version":
                body["version"] = "1.2"
            elif damage == "registry":
                body["registry_version"] = "2.0"
            elif damage == "config":
                body["config"]["work"] -= 1
            elif damage == "parser":
                body["parsers"][0]["component"]["version"] = "2.0"
            elif damage == "manifest":
                body["manifest_sha256"] = "1" * 64
            elif damage == "capture":
                body["capture_id"] = "other"
            elif damage == "coverage":
                body["coverage"].clear()
            elif damage == "status":
                body["sources"][row["source_index"]]["status"] = "empty"
            elif damage == "reference":
                row["raw_ref"]["offset"] += 1
            elif damage == "index":
                row["source_index"] += 1
            elif damage == "observation":
                row["observation_id"] = "0" * 64
            elif damage == "runtime":
                body["diagnostics"].append(
                    {
                        "source_index": row["source_index"],
                        "reason": "parser_failed",
                        "raw_ref": row["raw_ref"],
                    }
                )
                del body["observations"][0]
            elif damage == "stamp":
                fs["before"]["raw_ref"] = fs["after"]["raw_ref"]
            elif damage == "member":
                fs["member"]["value"] = "substitution"
            elif damage == "parent":
                fs["parent_member_ref"] = fs["member"]["raw_ref"]
            elif damage == "interval":
                body["sources"][0]["interval"][0] += 1
            elif damage == "clock":
                next(r for r in body["observations"] if r["kind"] == "journal.entry")[
                    "fields"
                ]["boot_id"]["value"] = "a" * 32
            else:
                next(r for r in body["observations"] if r["kind"] == "namespace.link")[
                    "fields"
                ]["namespace_id"]["value"] = 19
            if damage != "digest":
                doc["payload_sha256"] = digest(body)
            assert encode(doc) != raw
            path.write_bytes(encode(doc))
            with pytest.raises(Rejected, match="normalized_mismatch"):
                investigate(case, pub.bundle_id, handle)
        assert list((workspace / "analyses").iterdir()) == [path.parent]


def test_revalidate_each_product(workspace, monkeypatch):
    with opened(workspace) as case:
        pub, handle = inputs(case, monkeypatch)
        other = capture(
            case,
            monkeypatch,
            tables(),
            {43: process_samples(43, changed=False)},
            stage="b" * 32,
        )
        with pytest.raises(Rejected, match="digest_mismatch"):
            investigate(
                case,
                other.bundle_id,
                handle,
                expected_manifest_sha256=pub.manifest_sha256,
            )
        with pytest.raises(Rejected, match="normalized_mismatch"):
            investigate(case, other.bundle_id, handle)
        args = case, pub.bundle_id, handle
        result = investigate(*args)
        path = product(workspace, result.analysis_id)
        raw = path.read_bytes()
        for damage in (
            "version",
            "engine",
            "digest",
            "manifest",
            "identity",
            "missing",
            "namespace",
            "duplicate",
            "scope",
            "eligibility",
            "process",
            "relationship",
            "clock",
            "pid_view",
            "evidence",
            "findings",
        ):
            doc = json.loads(raw)
            payload = doc["payload"]
            obs = payload["observations"]
            process = payload["processes"][0]
            if damage == "version":
                payload["version"] = "1.1"
            elif damage == "engine":
                payload["engine"] = "linvest.identity.1.0"
            elif damage == "digest":
                payload["normalized_sha256"] = "0" * 64
            elif damage == "manifest":
                payload["manifest_sha256"] = other.manifest_sha256
            elif damage == "identity":
                obs[0]["observation_id"] = "0" * 64
            elif damage == "missing":
                obs.pop()
            elif damage == "namespace":
                next(s for s in payload["sources"] if s["worker_net"] is not None)[
                    "worker_net"
                ] = process["samples"]["ns.net"]
            elif damage == "duplicate":
                obs.append(obs[0])
            elif damage == "scope":
                obs[0]["source_index"] += 1
            elif damage == "eligibility":
                payload["eligibility"] = "eligible"
            elif damage == "process":
                process["reasons"] = []
                process["resolution"] = "sampled"
            elif damage == "relationship":
                payload["relationships"] = [{"status": "definitive"}]
            elif damage == "clock":
                obs[0]["clock"] = "declared_offset"
            elif damage == "pid_view":
                payload["pid_view"]["process_worker_binding"] = "matched"
            elif damage == "evidence":
                payload["sources"][0]["frame"]["length"] -= 1
            else:
                payload["findings"] = [{}]
            doc["analysis_id"] = digest(payload)
            path.write_bytes(encode(doc))
            with pytest.raises(Rejected, match="product_mismatch"):
                validate_investigation(*args, result.analysis_id)


def test_runtime_failure(workspace, monkeypatch):
    def fail(*args):
        raise RuntimeError

    with opened(workspace) as case:
        pub, normal = inputs(case, monkeypatch)
        with monkeypatch.context() as patch:
            patch.setattr(
                normalize,
                "C_PARSERS",
                registry(
                    replace(p, parse=fail) if p.kind == "process.stat" else p
                    for p in set(C_PARSERS.values())
                ),
            )
            failed = normalize.normalize(case, pub.bundle_id, version="1.3").analysis_id
            for supplied in (failed, normal):
                with pytest.raises(Rejected, match="runtime_failure"):
                    investigate(case, pub.bundle_id, supplied)
        with pytest.raises(Rejected, match="normalized_mismatch"):
            investigate(case, pub.bundle_id, failed)


@pytest.mark.parametrize(
    "limit", ["metadata_bytes", "records", "references", "nodes", "work"]
)
def test_bounded(workspace, monkeypatch, limit):
    with opened(workspace) as case:
        pub, handle = inputs(case, monkeypatch)
        with pytest.raises(Rejected, match="limit." + limit.split("_")[0]):
            investigate(
                case,
                pub.bundle_id,
                handle,
                policy=Policy(investigation=InvestigationLimits(**{limit: 1})),
            )
        assert len(list((workspace / "analyses").iterdir())) == 1


def test_configuration_and_private_input(workspace, monkeypatch):
    with opened(workspace) as case:
        pub, handle = inputs(case, monkeypatch)
        lower = Normalization13Limits(work=400000)
        lowered = normalize.normalize(
            case, pub.bundle_id, lower, version="1.3"
        ).analysis_id
        with pytest.raises(Rejected, match="normalized_mismatch"):
            investigate(case, pub.bundle_id, lowered)
        investigate(case, pub.bundle_id, lowered, policy=Policy(normalization=lower))
        with pytest.raises(Rejected, match="handle"):
            investigate(case, pub.bundle_id, "../" + handle)
        path = product(workspace, handle)
        path.chmod(0o644)
        with pytest.raises(Rejected, match="private"):
            investigate(case, pub.bundle_id, handle)
        path.chmod(0o600)
        with path.open("wb") as stream:
            stream.truncate((4 << 20) + 1)
        with pytest.raises(Rejected, match="metadata"):
            investigate(case, pub.bundle_id, handle)
        path.unlink()
        path.symlink_to(product(workspace, lowered))
        with pytest.raises(OSError):
            investigate(case, pub.bundle_id, handle)


def test_publication_interruption_and_retry(workspace, monkeypatch):
    with opened(workspace) as case:
        pub, handle = inputs(case, monkeypatch)
        args = case, pub.bundle_id, handle
        baseline = product(workspace, handle).read_bytes()
        store = storage.store_file
        for error in (OSError(), KeyboardInterrupt(), Rejected("limit.time")):

            def interrupt(*args, error=error):
                store(*args)
                raise error

            with monkeypatch.context() as patch:
                patch.setattr(storage, "store_file", interrupt)
                with pytest.raises(type(error)):
                    investigate(*args)
            assert len(list((workspace / "analyses").iterdir())) == 1
        rename = storage.rename_new

        def after(*args):
            rename(*args)
            raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(storage, "rename_new", after)
            with pytest.raises(
                ReplayPublicationError, match="visible_sync_unconfirmed"
            ) as failure:
                investigate(*args)
        retry = investigate(*args)
        assert (
            product(workspace, retry.analysis_id).read_bytes()
            == product(workspace, failure.value.result.analysis_id).read_bytes()
        )
        assert product(workspace, handle).read_bytes() == baseline


@pytest.mark.parametrize(
    "updates,state,reason",
    [
        ({}, "sampled", None),
        (
            {"proc.self": (b"", "permission_denied")},
            "unresolved",
            "proc.self_unresolved",
        ),
        (
            {"proc.pid1.ns.pid": (b"", "source_absent")},
            "unresolved",
            "proc.pid1.ns.pid_unresolved",
        ),
        (
            {"worker.ns.pid": (b"", "permission_denied")},
            "unresolved",
            "worker.ns.pid_unresolved",
        ),
        (
            {"proc.flags": (b"", "unsupported_source")},
            "unresolved",
            "proc.flags_unresolved",
        ),
        (
            {"proc.mountinfo": host_samples()["proc.mountinfo"]},
            "unresolved",
            "proc.mountinfo_ambiguous",
        ),
        (
            {"worker.status": (status_bytes(42), "read_error")},
            "unresolved",
            "worker.status_unresolved",
        ),
        (
            {
                "worker.status": status_bytes(42).replace(
                    b"NSpid:\t42\t7", b"NSpid:\t42\t8"
                )
            },
            "conflicting",
            "namespace_pids_conflict",
        ),
        ({"proc.self": b"999"}, "conflicting", "worker.status.pid_conflict"),
        ({"worker.pid": b"6"}, "conflicting", "namespace_thread_group_ids_conflict"),
        (None, "unresolved", "pid_view_unobserved"),
    ],
)
def test_host_pid_view(workspace, monkeypatch, updates, state, reason):
    target = process_samples(43, changed=False) | {"ns.pid": b"pid:[900]"}
    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            tables(),
            {43: target},
            host=consistent_host() | (updates or {}),
            omit=("context",) if updates is None else (),
        )
        norm = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, norm.analysis_id
        result = investigate(*args)
        index = validate_investigation(*args, result.analysis_id)
    (proc,) = index.processes
    assert index.pid_view.resolution == state
    assert index.pid_view.process_worker_binding == "unobserved"
    if reason is not None:
        assert reason in index.pid_view.reasons
        assert "pid_view_" + state in proc.reasons
    else:
        assert not index.pid_view.reasons and not proc.reasons
    assert proc.resolution == state
    assert (
        index.samples(proc.samples["ns.pid"])[0].component("namespace_id").value == 900
    )
    assert len(index.pid_view_sources) == (0 if updates is None else 7)
    assert proc.executable == proc.network_namespace == "compatible"
    for selector in ("stat.before", "stat.after"):
        assert index.samples(proc.samples[selector])[0].component("start_ticks").value
    # Positive host samples remain scoped to their own artifact.
    assert all(
        index.sources[i].frame.artifact_id != proc.artifact_id
        for i in index.pid_view_sources
    )


def test_context_change_and_target_hierarchy(workspace, monkeypatch):
    procs = {
        42: process_samples(42, changed=False)
        | {"net.after": b"net:[701]", "exe.after": b"/other"},
        43: process_samples(43, changed=False)
        | {
            "net.after": (b"", "source_changed"),
            "exe.after": (b"", "permission_denied"),
        },
        44: process_samples(44, changed=False)
        | {"status": status_bytes(44).replace(b"NStgid:\t44\t7", b"NStgid:\t44\t8")},
    }
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), procs, host=consistent_host())
        norm = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, norm.analysis_id
        result = investigate(*args)
        index = validate_investigation(*args, result.analysis_id)
    a, b, c = index.processes
    assert (a.directory_pid, b.directory_pid, c.directory_pid) == (42, 43, 44)
    assert a.resolution == b.resolution == "sampled"
    assert a.network_namespace == a.executable == "changed"
    assert b.network_namespace == b.executable == "unresolved"
    assert c.resolution == "conflicting" and c.reasons == ("pid_hierarchies_conflict",)
