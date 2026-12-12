"""Independent Linux grammar vectors and public normalization qualification."""

import hashlib
import json
import os
import resource
import time
import tracemalloc
from collections import Counter
from dataclasses import replace

import pytest
from test_normalize import forbid, original_bytes, read_dataset
from test_persistence import FIXTURES, STAGE, admitted, opened
from test_system import maximum_system  # noqa: F401 (fixture dependency)

from linvest import cli, live_framing, live_sources, normalize, persistence, supervision
from linvest.contract import (
    Budget,
    Limits,
    NormalizationLimits,
    Rejected,
    check_canonical_values,
    validator,
)
from linvest.live_profile import LIVE
from linvest.normal_linux import Malformed
from linvest.normal_parsers import B2_PARSERS, PARSERS, registry
from linvest.system_profile import SYSTEM

VOLATILE = "linvest.linux-observations"
WALL = 1_770_000_000_000_000_000
NS = b"4294967295"
TICKS = b"18446744073709551615"
BOOT = b"01234567-89ab-cdef-0123-456789abcdef"
DISTRIBUTION = rb"""# vendor sample
ID=test-linux
NAME='Test Linux'
VERSION_ID="12.3"
PRETTY_NAME="Test \"Tier\" \$12"
ID_LIKE="debian linux"
BUILD_ID='new image'
"""


def stat_bytes(pid, ticks=TICKS, state=b"S"):
    return (
        f"{pid} ( (demo)\n job) ".encode()
        + state
        + b" 0 0042 0001 0 -1 4194304 12 0 0 0 1 2 0 0 20 0 1 0 "
        + ticks
        + b" 4096 1 18446744073709551615"
        + b" 0" * 27
        + b"\n"
    )


def status_bytes(pid):
    return (
        f"Name:\t   test\\nworker\nState:\tR (running)\nTgid:\t{pid}\nPid:\t{pid}\n".encode()
        + b"PPid:\t0\nUid:\t0001\t2\t3\t4294967295\nGid:\t4\t5\t6\t0007\n"
        + f"NStgid:\t{pid}\t7\nNSpid:\t{pid}\t7\nNSpgid:\t0\t8\nNSsid:\t0\t9\n".encode()
        + b"Threads:\t2\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000040\n"
        + b"CapEff:\t0000000000000000\nCapBnd:\t0000000000000040\n"
        + b"CapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
        + b"VmRSS:\t450 kB\n"
    )


def host_samples():
    return {
        "kernel.release": b"7.2.15-fixture\n",
        "boot.id": BOOT + b"\n",
        "uptime": b"12.30 45678.99\n",
        "kernel.arch": b"x86_64",
        "os-release": DISTRIBUTION,
        "worker.pid": b"7",
        "worker.euid": b"4294967295",
        "worker.status": status_bytes(7),
        "proc.pid1.ns.pid": b"pid:[500]",
        "proc.self": b"42",
        "proc.mountinfo": (
            b"36 35 0:8 / /proc rw,nosuid master:1 - proc proc rw,hidepid=2,gid=0017,subset=pid\n"
            b"37 36 0:8 /sub\\040view /proc ro - proc proc rw,hidepid=invisible\n"
        ),
        "proc.flags": TICKS,
        "worker.ns.pid": b"pid:[600]",
        "worker.ns.net": b"net:[" + NS + b"]",
        "worker.ns.mnt": b"mnt:[800]",
    }


def process_samples(pid, *, changed):
    exit_ticks = b"0" if changed else TICKS
    return {
        "stat.before": stat_bytes(pid),
        "ns.pid": b"pid:[500]",
        "ns.net": b"net:[" + NS + b"]",
        "ns.mnt": b"mnt:[800]",
        "comm": b" comm )\xff\n\n",
        "status": status_bytes(pid),
        "exe": b"/old path/a\xff (deleted)",
        "fd.entries": b"\n".join(str(i).encode() for i in range(16)),
        **{f"fd.{i}": b"socket:[12345]" for i in range(16)},
        "net.after": b"net:[700]" if changed else b"net:[" + NS + b"]",
        "exe.after": b"/new path" if changed else b"/old path/a\xff (deleted)",
        "stat.after": (stat_bytes(pid, exit_ticks, b"Z"), "source_changed")
        if changed
        else stat_bytes(pid, exit_ticks),
    }


def frame(name, value, i):
    data, reason = value if isinstance(value, tuple) else (value, "")
    return live_sources.Record(
        name, live_sources.Value(data, reason), WALL + i, WALL + i + 1, i, i + 1
    )


def dispatcher(pids, host, processes, *, reason="", system=None, omit=(), tables=None):
    def batches(scope):
        if scope == "context":
            assert tuple(host) == live_framing.HOST
            yield [frame(key, value, i) for i, (key, value) in enumerate(host.items())]
        elif scope == "visible":
            entries = frame(
                "pid.entries", (b"\n".join(str(p).encode() for p in pids), reason), 0
            )
            for start in range(0, max(len(pids), 1), live_sources.BATCH_PIDS):
                samples = (
                    (f"{pid}/{key}", value)
                    for pid in pids[start : start + live_sources.BATCH_PIDS]
                    for key, value in processes[pid].items()
                )
                yield [
                    entries,
                    *(
                        frame(key, value, i)
                        for i, (key, value) in enumerate(samples, 1)
                    ),
                ]
        else:
            header = b"Num RefCount\n" if scope == "unix" else b"  sl  fixture\n"
            namespace, table = (
                tables[scope] if tables is not None else (b"net:[" + NS + b"]", header)
            )
            yield [frame("ns.net", namespace, 0), frame(scope, table, 1)]

    def dispatch(inv, budget, deadline, admit, observe, cancelled, **settings):
        for scope in live_sources.SCOPES.get(inv.collector.slot, ()):
            if scope in omit:
                observe({"scope": scope, "reasons": ["source_absent"]})
                continue
            issues = set()
            for batch, rows in enumerate(batches(scope)):
                data = live_framing.encode(rows)
                claim = live_framing.source_claim(scope, batch, data)
                admit(claim, (data[i : i + 16384] for i in range(0, len(data), 16384)))
                issues.update(claim["issues"])
            observe({"scope": scope, "reasons": sorted(issues)})
        if system is not None:
            from linvest import system_policy

            for scope in system_policy.SLOTS.get(inv.collector.slot, ()):
                data, claim = system[scope]
                admit(claim, (data[i : i + 16384] for i in range(0, len(data), 16384)))
                observe({"scope": scope, "reasons": claim["issues"]})
        return {"status": "success"}

    return dispatch


def lookup(payload):
    rows = {}
    for row in payload["observations"]:
        source = payload["sources"][row["source_index"]]
        rows.setdefault(source["name"], []).append(row)
    return rows


def resolved_fields(row, snapshot):
    return {
        name: [
            field["value"],
            bytes(snapshot.resolve(**field["raw_ref"])).hex()
            if field["raw_ref"]
            else None,
            field["reason"],
            field.get("encoding"),
        ]
        for name, field in row["fields"].items()
    }


def test_public_b2_golden_and_distinct_captures(workspace, monkeypatch, capfd):
    processes = {42: process_samples(42, changed=True)}
    monkeypatch.setattr(
        supervision, "supervise_stream", dispatcher([42], host_samples(), processes)
    )
    with opened(workspace) as case:
        originals = [
            persistence.capture_stream(case, stage * 32, profile=LIVE) for stage in "ab"
        ]
    snapshots = [admitted(workspace, pub).snapshot for pub in originals]
    before = original_bytes(workspace, originals[0])
    # A normalization invocation has no network or subprocess entry point.
    monkeypatch.setattr("socket.socket", forbid)
    monkeypatch.setattr("subprocess.Popen", forbid)
    outputs = []
    for index in (0, 0, 1):
        pub = originals[index]
        assert (
            cli.main(
                [
                    "normalize",
                    "--case",
                    str(workspace),
                    pub.bundle_id,
                    "--format",
                    "json",
                    "--manifest-sha256",
                    snapshots[index].manifest_sha256,
                ]
            )
            == 0
        )
        summary = json.loads(capfd.readouterr().out)
        product = workspace / "analyses" / summary["analysis_id"] / "normalized.json"
        assert product.parent.stat().st_mode & 0o777 == 0o700
        assert product.stat().st_mode & 0o777 == 0o600
        outputs.append(product.read_bytes())
    assert outputs[0] == outputs[1] != outputs[2]
    assert original_bytes(workspace, originals[0]) == before
    documents = [json.loads(outputs[i]) for i in (0, 2)]
    for document in documents:
        validator("normalized-1.1").validate(document)
        body = document["payload"]
        assert body["version"] == body["registry_version"] == "1.1"
        encoded = (
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n"
        ).encode()
        assert hashlib.sha256(encoded).hexdigest() == document["payload_sha256"]
        assert not ({"entities", "relationships", "findings"} & body.keys())
    subjects = [lookup(doc["payload"]) for doc in documents]
    assert set(snapshots[0].objects) == set(snapshots[1].objects)
    assert (
        subjects[0]["42/stat.before"][0]["observation_id"]
        != subjects[1]["42/stat.before"][0]["observation_id"]
    )

    snapshot = snapshots[0]
    payload = documents[0]["payload"]
    golden = json.loads((FIXTURES / "normalized-b2-fields.golden.json").read_text())
    for name, by_record in golden.items():
        assert [
            [r["kind"], resolved_fields(r, snapshot)] for r in subjects[0][name]
        ] == by_record
    # These offsets distinguish identical lexical values in different columns.
    for source_name, field_name, offset, size in (
        ("42/stat.before", "pid", 0, 2),
        ("42/stat.before", "comm", 4, 12),
        ("42/stat.before", "process_group_id", 22, 4),
        ("42/status", "thread_group_id", 47, 2),
        ("42/status", "pid", 55, 2),
    ):
        row = subjects[0][source_name][0]
        source = payload["sources"][row["source_index"]]["payload"]
        ref = row["fields"][field_name]["raw_ref"]
        assert ref["offset"] - source["offset"] == offset
        assert ref["length"] == size
    for source in payload["sources"]:
        if source["name_bytes"] and source["source_type"] in (
            "volatile",
            "unavailable",
        ):
            ref = source["payload"]
            start = ref["offset"] - source["name_bytes"]
            assert start - live_sources.HEADER.size == source["metadata_offset"]
            assert (
                bytes(snapshot.resolve(ref["artifact_id"], start, source["name_bytes"]))
                == source["name"].encode()
            )
            assert source["interval"][0] == WALL + source["interval"][2]
    indices = {s["name"]: s for s in payload["sources"]}
    assert indices["42/stat.before"]["status"] == "parsed"
    assert indices["42/stat.after"]["status"] == "partial"
    assert indices["42/stat.after"]["reason"] == "source_changed"
    assert indices["42/stat.before"]["interval"] != indices["42/stat.after"]["interval"]
    assert subjects[0]["42/status"][0]["fields"]["state"]["value"] == "R"
    assert subjects[0]["42/stat.before"][0]["fields"]["state"]["value"] == "S"
    assert subjects[0]["42/stat.after"][0]["fields"]["state"]["value"] == "Z"
    assert len({r["observation_id"] for r in subjects[0]["ns.net"]}) == 5
    assert all(
        s["status"] == "unsupported"
        for s in payload["sources"]
        if s["selector"].startswith("fd.") or s["selector"] in live_sources.PROTOCOLS
    )
    process_scope = next(c for c in payload["coverage"] if c["scope_id"] == "visible")
    assert (
        process_scope["coverage"] == "partial"
        and "source_changed" in process_scope["reasons"]
    )


def test_partial_b2_visibility_and_failures(workspace, monkeypatch):
    host = host_samples()
    host["kernel.release"] = (b"7.2\n", "read_error")
    host["uptime"] = b""
    host["os-release"] = (b'ID="fixture"\nVERSION_ID="unclosed', "read_error")
    host["proc.flags"] = (b"", "unsupported_source")
    host["worker.status"] = status_bytes(7) + b"Seccomp:\t0"
    host["worker.ns.mnt"] = (b"mnt:[4294967296]", "malformed_input")
    host["proc.mountinfo"] = (host["proc.mountinfo"], "read_error")
    samples = process_samples(42, changed=False)
    samples["status"] = (
        status_bytes(42) + b"Pid:\t43\nUid:\t42\t0\t9\t8\nUnstructured\nSeccomp:\t0",
        "read_error",
    )
    samples["exe.after"] = (b"", "permission_denied")
    samples["net.after"] = (b"", "source_changed")
    samples["stat.after"] = (b"42 (bad) R 3", "malformed_input")
    samples["comm"] = b"unclosed"
    samples["ns.pid"] = (b"", "permission_denied")
    monkeypatch.setattr(
        supervision,
        "supervise_stream",
        dispatcher(
            [42, 43],
            host,
            {42: samples, 43: {"directory": (b"", "source_changed")}},
            reason="record_limit",
            omit=("udp6",),
        ),
    )
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        out = normalize.normalize(case, pub.bundle_id)
    _, body = read_dataset(workspace, out)
    snapshot = admitted(workspace, pub).snapshot
    rows = lookup(body)
    indices = {s["name"]: (i, s) for i, s in enumerate(body["sources"])}
    for name, status in (
        ("kernel.release", "partial"),
        ("uptime", "malformed"),
        ("os-release", "partial"),
        ("proc.mountinfo", "partial"),
        ("proc.flags", "unavailable"),
        ("worker.ns.mnt", "malformed"),
        ("worker.status", "partial"),
        ("pid.entries", "partial"),
        ("42/status", "partial"),
        ("42/exe.after", "unavailable"),
        ("42/net.after", "unavailable"),
        ("42/ns.pid", "unavailable"),
        ("42/stat.after", "malformed"),
        ("42/comm", "malformed"),
        ("43/directory", "unavailable"),
    ):
        assert indices[name][1]["status"] == status
    assert all(
        name not in rows
        for name in (
            "42/exe.after",
            "42/ns.pid",
            "42/net.after",
            "43/directory",
            "kernel.release",
        )
    )
    assert rows["pid.entries"][0]["fields"]["selected_pids"]["value"] == [42, 43]
    assert rows["proc.mountinfo"][0]["fields"]["hidepid"]["value"] == "2"
    assert list(rows["os-release"][0]["fields"]) == ["os_id"]
    status = rows["42/status"][0]["fields"]
    assert (
        status["pid"]["value"] is None and status["pid"]["reason"] == "duplicate_field"
    )
    assert bytes(snapshot.resolve(**status["pid"]["raw_ref"])) == b"Pid:\t43"
    assert status["uid_effective"]["reason"] == "duplicate_field"
    assert status["gid_effective"]["value"] == 5
    assert status["seccomp"]["value"] == 2
    diagnostics = [
        r for r in body["diagnostics"] if r["source_index"] == indices["42/status"][0]
    ]
    assert any(
        bytes(snapshot.resolve(**r["raw_ref"])) == b"Unstructured" for r in diagnostics
    )
    assert any(
        r["reason"] == "incomplete_line"
        and bytes(snapshot.resolve(**r["raw_ref"])) == b"Seccomp:\t0"
        for r in diagnostics
    )
    worker_index, worker = indices["worker.status"]
    assert worker["reason"] == ""
    assert rows["worker.status"][0]["fields"]["seccomp"]["value"] == 2
    (diagnostic,) = [
        r for r in body["diagnostics"] if r["source_index"] == worker_index
    ]
    assert diagnostic["reason"] == "incomplete_line"
    assert bytes(snapshot.resolve(**diagnostic["raw_ref"])) == b"Seccomp:\t0"
    coverage = {r["scope_id"]: r for r in body["coverage"]}
    assert (
        coverage["udp6"]["coverage"] == "unavailable"
        and not coverage["udp6"]["has_artifact"]
    )
    assert coverage["visible"]["coverage"] == "partial"
    assert "record_limit" in coverage["visible"]["reasons"]


@pytest.mark.parametrize(
    "selector,raw,name",
    [
        ("kernel.release", b"test\nextra\n", "kernel.release"),
        ("kernel.arch", b"", "kernel.arch"),
        ("uptime", b"1e9 30.2\n", "uptime"),
        ("uptime", b"12.00 -30.2\n", "uptime"),
        ("proc.self", b"2147483648", "proc.self"),
        ("worker.euid", b"4294967296", "worker.euid"),
        ("worker.pid", b"0", "worker.pid"),
        ("proc.flags", b"18446744073709551616", "proc.flags"),
        ("pid.entries", b"12\n12", "pid.entries"),
        ("pid.entries", b"12\n", "pid.entries"),
        ("ns.pid", b"net:[2]", "42/ns.pid"),
        ("net.after", b"net:[4294967296]", "42/net.after"),
        ("proc.pid1.ns.pid", b"pid:[0]", "proc.pid1.ns.pid"),
        ("stat.before", b"42 (truncated) S 1", "42/stat.before"),
        ("stat.before", stat_bytes(43), "42/stat.before"),
        ("comm", b"unfinished", "42/comm"),
        ("proc.mountinfo", b"1 2 0:1 / /proc rw oops proc proc rw", "proc.mountinfo"),
    ],
)
def test_invalid_linux_lexemes(selector, raw, name):
    with pytest.raises(Malformed):
        B2_PARSERS[VOLATILE, "1", selector].parse(raw, name)


@pytest.mark.parametrize(
    "selector,raw,name,field,expected",
    [
        (
            "stat.after",
            stat_bytes(42, b"18446744073709551616"),
            "42/stat.after",
            "start_ticks",
            "invalid_integer",
        ),
        (
            "stat.before",
            stat_bytes(42, b"0", b"J"),
            "42/stat.before",
            "state",
            "unsupported_value",
        ),
        ("os-release", b"ID=one\nID=two\n", "os-release", "os_id", "duplicate_field"),
        ("os-release", b'ID="$TEST"\n', "os-release", "os_id", "malformed_value"),
        ("os-release", b"NAME='one'\"two\"\n", "os-release", "name", "malformed_value"),
        ("os-release", b"NAME=\xff\n", "os-release", "name", "malformed_value"),
        (
            "status",
            b"Uid:\t0\t4294967296\t2\t3\n",
            "42/status",
            "uid_effective",
            "invalid_integer",
        ),
        ("status", b"Uid:\t1\n", "42/status", "uid_real", "malformed_value"),
        ("status", b"Threads:\t0\n", "42/status", "threads", "invalid_integer"),
        ("status", b"Name:\ta\n", "42/status", "parent_pid", "absent"),
        ("status", b"Seccomp:\t3\n", "42/status", "seccomp", "invalid_integer"),
        ("status", b"NSpid:\t0\n", "42/status", "namespace_pids", "invalid_integer"),
        ("status", b"CapEff:\t-1\n", "42/status", "cap_effective", "malformed_value"),
        ("exe", b"/proc\x00value", "42/exe", "target", "malformed_value"),
    ],
)
def test_partial_linux_lexemes(selector, raw, name, field, expected):
    value = B2_PARSERS[VOLATILE, "1", selector].parse(raw, name)
    parsed = next(f for f in value.fields if f.name == field)
    assert parsed.value is None and parsed.issue == expected
    assert bool(parsed.length) == (expected != "absent")


@pytest.mark.parametrize(
    "damage,code",
    [
        ("encoding", "normalization.field"),
        ("field_offset", "normalization.field"),
        ("bounds", "reference.range"),
        ("missing", "schema.invalid"),
        ("value", "normalization.field"),
        ("status", "normalization.source_status"),
    ],
)
def test_b2_runtime_validation(workspace, monkeypatch, damage, code):
    monkeypatch.setattr(
        supervision,
        "supervise_stream",
        dispatcher([42], host_samples(), {42: process_samples(42, changed=True)}),
    )
    build = normalize._payload

    def broken(*args):
        body = build(*args)
        row = lookup(body)["42/comm"][0]
        field = row["fields"]["comm"]
        if damage == "encoding":
            del field["encoding"]
        elif damage == "field_offset":
            field["raw_ref"]["offset"] += 1
        elif damage == "bounds":
            row["raw_ref"]["offset"] -= 1
        elif damage == "missing":
            row["fields"].clear()
        elif damage == "status":
            after = lookup(body)["42/stat.after"][0]
            body["sources"][after["source_index"]]["status"] = "parsed"
        else:
            field["value"] = "changed"
        return body

    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        before = original_bytes(workspace, pub)
        monkeypatch.setattr(normalize, "_payload", broken)
        with pytest.raises(Rejected, match=code):
            normalize.normalize(case, pub.bundle_id)
    assert not (workspace / "analyses").exists()
    assert original_bytes(workspace, pub) == before


def test_b2_parser_failure_and_empty_selection(workspace, monkeypatch):
    monkeypatch.setattr(
        supervision, "supervise_stream", dispatcher([], host_samples(), {})
    )

    def fail(*args):
        raise RuntimeError("private fixture exception")

    parser = B2_PARSERS[VOLATILE, "1", "uptime"]
    release = B2_PARSERS[VOLATILE, "1", "kernel.release"]

    def wrong_value(raw, name):
        value = release.parse(raw, name)
        return replace(value, fields=(replace(value.fields[0], value="wrong"),))

    parsers = set(B2_PARSERS.values()) - {parser, release}
    monkeypatch.setattr(
        normalize,
        "B2_PARSERS",
        registry(
            (*parsers, replace(parser, parse=fail), replace(release, parse=wrong_value))
        ),
    )
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        out = normalize.normalize(case, pub.bundle_id)
    wire, body = read_dataset(workspace, out)
    assert b"private fixture exception" not in wire
    status = {s["name"]: s["status"] for s in body["sources"]}
    assert status["pid.entries"] == "empty"
    assert status["kernel.release"] == status["uptime"] == "failed"
    assert {d["reason"] for d in body["diagnostics"]} == {
        "parser_failed",
        "parser_contract",
    }


def measure_b2(case, pub, monkeypatch, *, label):
    limits = NormalizationLimits()
    timer = {}
    budget = Budget(limits)
    measuring = os.environ.get("LINVEST_MEASURE_B2") == "1"
    with monkeypatch.context() as patch:
        patch.setattr(normalize, "Budget", lambda _: budget)
        for name in ("validate_schema", "validate_payload"):
            method = getattr(normalize, name)

            def measured(*args, name=name, method=method):
                started = time.perf_counter()
                try:
                    return method(*args)
                finally:
                    timer[name] = time.perf_counter() - started

            patch.setattr(normalize, name, measured)
        if measuring:
            tracemalloc.start()
        start = time.perf_counter()
        try:
            out = normalize.normalize(case, pub.bundle_id, limits)
        finally:
            elapsed = time.perf_counter() - start
            peak = tracemalloc.get_traced_memory()[1] if measuring else None
            if measuring:
                tracemalloc.stop()
    return out, {
        "workload": label,
        "work": limits.work - budget.remaining,
        "seconds": elapsed,
        "peak_traced_bytes": peak,
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "schema_seconds": timer["validate_schema"],
        "semantic_seconds": timer["validate_payload"],
    }


def report_capacity(workspace, out, measurements):
    wire, body = read_dataset(workspace, out)
    rows = body["observations"]
    fields = [f for row in rows for f in row["fields"].values()]
    print(
        json.dumps(
            {
                **measurements,
                "bytes": len(wire),
                "sources": len(body["sources"]),
                "results": Counter(s["status"] for s in body["sources"]),
                "kinds": Counter(r["kind"] for r in rows),
                "nodes": check_canonical_values(
                    json.loads(wire), Budget(NormalizationLimits())
                ),
                "rows": len(body["sources"]) + len(rows) + len(body["diagnostics"]),
                "fields": len(fields),
                "references": len(body["sources"])
                + len(rows)
                + sum(bool(f["raw_ref"]) for f in fields)
                + sum(bool(d["raw_ref"]) for d in body["diagnostics"]),
            },
            sort_keys=True,
        )
    )
    return wire, body


@pytest.mark.parametrize("combined", [False, True])
def test_maximum_valid_process_population(
    workspace,
    monkeypatch,
    maximum_system,  # noqa: F811
    combined,
):
    pids = list(range(1200, 1200 + live_sources.PID_LIMIT))
    processes = {pid: process_samples(pid, changed=False) for pid in pids}
    monkeypatch.setattr(
        supervision,
        "supervise_stream",
        dispatcher(
            pids,
            host_samples(),
            processes,
            reason="record_limit",
            system=maximum_system if combined else None,
        ),
    )
    with opened(workspace) as case:
        pub = persistence.capture_stream(
            case, STAGE, profile=SYSTEM if combined else LIVE
        )
        before = original_bytes(workspace, pub)
        out, stats = measure_b2(
            case,
            pub,
            monkeypatch,
            label="dense-combined" if combined else "dense-volatile",
        )
        wire, body = report_capacity(
            workspace, out, stats | {"original_bytes": pub.logical_bytes}
        )
        if combined:
            # The independently qualified original ceilings still govern verification.
            for limits, reason in (
                (Limits(work=131_072), "limit.nodes"),
                (NormalizationLimits(work=131_072), "limit.work"),
                (NormalizationLimits(references=1_200), "limit.references"),
                (NormalizationLimits(records=1_200), "limit.records"),
            ):
                with pytest.raises(Rejected, match=reason):
                    normalize.normalize(case, pub.bundle_id, limits)
    assert original_bytes(workspace, pub) == before
    assert read_dataset(workspace, out)[0] == wire
    assert len(list((workspace / "analyses").iterdir())) == 1
    assert len(body["sources"]) == (1188 if combined else 893)
    counts = Counter(r["kind"] for r in body["observations"])
    assert counts["process.stat"] == 64
    assert counts["process.status"] == 33
    assert counts["process.comm"] == 32
    assert counts["process.executable_link"] == 64
    assert counts["namespace.link"] == 137
    assert counts["process.enumeration"] == 4
    assert all(
        source["status"] == "parsed"
        for source in body["sources"]
        if source["selector"]
        in (
            "stat.before",
            "stat.after",
            "status",
            "exe",
            "exe.after",
            "comm",
            "net.after",
        )
    )
    enumerations = lookup(body)["pid.entries"]
    assert all(r["fields"]["selected_pids"]["value"] == pids for r in enumerations)
    assert len({r["observation_id"] for r in enumerations}) == 4
    assert "linux.stat" in {p.identifier for p in PARSERS.values()}


def test_installed_b2_selector_inventory():
    selectors = {
        key for fmt, version, key in B2_PARSERS if (fmt, version) == (VOLATILE, "1")
    }
    expected = (
        set(live_framing.HOST)
        | set(live_framing.PROCESS)
        | {
            "pid.entries",
            "net.after",
            "exe.after",
            "stat.after",
        }
    )
    assert selectors == expected - {"fd.entries"}
    assert not selectors.intersection(live_sources.PROTOCOLS)
    assert NormalizationLimits().for_original() == Limits()
    assert NormalizationLimits(work=100_000, nodes=80_000).for_original() == Limits(
        work=100_000
    )


def test_empty_task_names_are_observed():
    # Field 22 ending at EOF has no lexical token boundary in a proc sample.
    raw = stat_bytes(42).split(TICKS, 1)[0] + b"12"
    truncated = B2_PARSERS[VOLATILE, "1", "stat.before"].parse(raw, "42/stat.before")
    ticks = next(field for field in truncated.fields if field.name == "start_ticks")
    assert ticks.value is None and ticks.issue == "malformed_value"
    assert raw[ticks.offset : ticks.offset + ticks.length] == b"12"

    for selector, raw, name, source_ref in (
        ("comm", b"\n", "comm", b"\n"),
        ("status", b"Name:\t\n", "name", b"\t"),
        ("stat.before", stat_bytes(42).replace(b" (demo)\n job", b""), "comm", b"()"),
    ):
        parsed = B2_PARSERS[VOLATILE, "1", selector].parse(raw, "42/" + selector)
        field = next(field for field in parsed.fields if field.name == name)
        assert field.value == "" and field.issue is None
        assert raw[field.offset : field.offset + field.length] == source_ref


@pytest.mark.parametrize(
    "damage",
    [
        "parsed_observation",
        "partial_observation",
        "malformed_diagnostic",
        "incomplete_diagnostic",
        "field_diagnostic",
        "diagnostic_reason",
        "diagnostic_extent",
        "duplicate_diagnostic",
        "invented_callback_failure",
    ],
)
def test_b2_projection_rejects_mutated_candidate(workspace, monkeypatch, damage):
    host = host_samples()
    if damage != "parsed_observation":
        host["proc.mountinfo"] = (
            host["proc.mountinfo"] + b"38 36 0:8 / /proc rw nope proc proc rw\n",
            "read_error",
        )
        host["worker.status"] += b"Threads:\t3\nUnstructured\nSeccomp:\t0"
    monkeypatch.setattr(supervision, "supervise_stream", dispatcher([], host, {}))
    build = normalize._payload

    def broken(*args):
        body = build(*args)
        mounts = lookup(body)["proc.mountinfo"]
        assert len(mounts) == 2
        (mount, other) = mounts
        source = body["sources"][mount["source_index"]]
        if damage in (
            "parsed_observation",
            "partial_observation",
            "invented_callback_failure",
        ):
            assert source["status"] == (
                "parsed" if damage == "parsed_observation" else "partial"
            )
            body["observations"].remove(mount)
            if damage == "invented_callback_failure":
                body["diagnostics"].append(
                    {
                        "source_index": mount["source_index"],
                        "reason": "parser_failed",
                        "raw_ref": mount["raw_ref"],
                    }
                )
            return body
        status_index = next(
            i for i, s in enumerate(body["sources"]) if s["name"] == "worker.status"
        )
        index = (
            mount["source_index"]
            if damage
            in (
                "malformed_diagnostic",
                "diagnostic_reason",
                "diagnostic_extent",
                "duplicate_diagnostic",
            )
            else status_index
        )
        reason = {
            "incomplete_diagnostic": "incomplete_line",
            "field_diagnostic": "invalid_field",
        }.get(damage, "malformed_input")
        (diagnostic,) = [
            d
            for d in body["diagnostics"]
            if d["source_index"] == index and d["reason"] == reason
        ]
        if damage == "diagnostic_reason":
            diagnostic["reason"] = "invalid_field"
        elif damage == "diagnostic_extent":
            diagnostic["raw_ref"] = other["raw_ref"]
        elif damage == "duplicate_diagnostic":
            body["diagnostics"].append(diagnostic.copy())
        else:
            body["diagnostics"].remove(diagnostic)
        return body

    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        prior = normalize.normalize(case, pub.bundle_id)
        wire, _ = read_dataset(workspace, prior)
        original = original_bytes(workspace, pub)
        monkeypatch.setattr(normalize, "_payload", broken)
        with pytest.raises(Rejected, match="normalization.projection"):
            normalize.normalize(case, pub.bundle_id)
    assert [path.name for path in (workspace / "analyses").iterdir()] == [
        prior.analysis_id
    ]
    assert read_dataset(workspace, prior)[0] == wire
    assert original_bytes(workspace, pub) == original


@pytest.mark.parametrize("damage", ["none", "drop_failure", "substitute_failure"])
def test_b2_mixed_recoverable_mount_records(workspace, monkeypatch, damage):
    host = host_samples()
    host["proc.mountinfo"] += (
        b"38 36 0:8 / /proc ro - proc proc rw\n39 36 0:8 / /proc ro - proc proc rw\n"
    )
    monkeypatch.setattr(supervision, "supervise_stream", dispatcher([], host, {}))
    parser = B2_PARSERS[VOLATILE, "1", "proc.mountinfo"]
    calls = []

    def parse(raw, name):
        calls.append(raw[:2])
        if raw.startswith(b"37 "):
            raise RuntimeError("private fixture exception")
        if raw.startswith(b"38 "):
            return ()
        return parser.parse(raw, name)

    monkeypatch.setattr(
        normalize,
        "B2_PARSERS",
        registry(
            (set(B2_PARSERS.values()) - {parser}) | {replace(parser, parse=parse)}
        ),
    )
    build = normalize._payload

    def broken(*args):
        body = build(*args)
        row = next(r for r in body["diagnostics"] if r["reason"] == "parser_failed")
        if damage == "drop_failure":
            body["diagnostics"].remove(row)
        else:
            row["reason"] = "parser_contract"
        return body

    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        if damage != "none":
            monkeypatch.setattr(normalize, "_payload", broken)
            with pytest.raises(Rejected, match="normalization.projection"):
                normalize.normalize(case, pub.bundle_id)
            assert not (workspace / "analyses").exists()
        else:
            out = normalize.normalize(case, pub.bundle_id)
    assert calls == [b"36", b"37", b"38", b"39"]
    if damage == "none":
        wire, body = read_dataset(workspace, out)
        snapshot = admitted(workspace, pub).snapshot
        mounts = lookup(body)["proc.mountinfo"]
        assert [r["fields"]["mount_id"]["value"] for r in mounts] == [36, 39]
        index = mounts[0]["source_index"]
        assert body["sources"][index]["status"] == "partial"
        assert b"private fixture exception" not in wire
        assert [
            (d["reason"], bytes(snapshot.resolve(**d["raw_ref"]))[:2])
            for d in body["diagnostics"]
            if d["source_index"] == index
        ] == [("parser_failed", b"37"), ("parser_contract", b"38")]


@pytest.mark.parametrize("stage", ["callback", "projection"])
def test_b2_shared_exhaustion_preserves_prior_product(workspace, monkeypatch, stage):
    from linvest import normal_contract

    monkeypatch.setattr(
        supervision, "supervise_stream", dispatcher([], host_samples(), {})
    )
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        before = original_bytes(workspace, pub)
        prior = normalize.normalize(case, pub.bundle_id)
        wire, _ = read_dataset(workspace, prior)
        with monkeypatch.context() as patch:
            if stage == "callback":
                parser = B2_PARSERS[VOLATILE, "1", "proc.mountinfo"]

                def exhaust(*args):
                    raise Rejected("limit.work", "private location")

                patch.setattr(
                    normalize,
                    "B2_PARSERS",
                    registry(
                        (set(B2_PARSERS.values()) - {parser})
                        | {replace(parser, parse=exhaust)}
                    ),
                )
            else:
                replay = normal_contract._projection

                def exhaust(*args):
                    args[-1].remaining = 0
                    return replay(*args)

                patch.setattr(normal_contract, "_projection", exhaust)
            with pytest.raises(Rejected, match="limit.work"):
                normalize.normalize(case, pub.bundle_id)
        assert [path.name for path in (workspace / "analyses").iterdir()] == [
            prior.analysis_id
        ]
        assert read_dataset(workspace, prior)[0] == wire
        retry = normalize.normalize(case, pub.bundle_id)
    assert original_bytes(workspace, pub) == before
    assert read_dataset(workspace, retry)[0] == wire
