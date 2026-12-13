"""Public M11-B vectors. The oracle separately encodes and resolves evidence."""

import hashlib
import json
import os
import resource
import socket
import subprocess
import time
from collections import Counter
from dataclasses import replace

import pytest
from test_investigation import consistent_host, inputs, product
from test_normal_linux import process_samples
from test_normal_network import (
    HEADERS,
    ROW4,
    UNIX_CORE,
    capture,
    dense_tables,
    process_links,
    tables,
)
from test_normal_system import golden_system, valid_system  # noqa: F401
from test_normalize import forbid, original_bytes
from test_persistence import opened
from test_system import system_tree  # noqa: F401

from linvest import correlation, investigation, normalize, storage
from linvest.contract import Rejected, validator
from linvest.correlation import (
    CorrelationLimits,
    CorrelationPolicy,
    correlate,
    validate_correlation,
)
from linvest.relationship_model import RelationshipLimits
from linvest.replay import ReplayPublicationError


def encode(value):
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode()


def sha(value):
    return hashlib.sha256(encode(value)).hexdigest()


def read(workspace, result):
    return json.loads(product(workspace, result.analysis_id).read_bytes())["payload"]


def proof(payload, support):
    return [payload["evidence"][i] for i in payload["supports"][support]]


def reasons(payload, relation):
    return {
        reason
        for pos in relation["eligibility"]
        for reason in payload["eligibility"][pos]["reasons"]
    }


def test_public_golden(workspace, monkeypatch, golden_system):  # noqa: F811
    with opened(workspace) as case:
        pub, normal = inputs(case, monkeypatch, golden_system)
        args = case, pub.bundle_id, normal
        identity = investigation.investigate(*args)
        identity_path = product(workspace, identity.analysis_id)
        before = original_bytes(workspace, pub)
        normal_path = product(workspace, normal)
        preserved = [(p.stat(), p.read_bytes()) for p in (normal_path, identity_path)]
        original_regenerate = investigation._regenerate
        replays = []

        def track(*args):
            replays.append(1)
            return original_regenerate(*args)

        monkeypatch.setattr(investigation, "_regenerate", track)
        for obj, name in ((socket, "socket"), (subprocess, "Popen"), (os, "system")):
            monkeypatch.setattr(obj, name, forbid)
        result = correlate(
            *args,
            investigation=identity.analysis_id,
            expected_manifest_sha256=pub.manifest_sha256,
        )
        parsed = validate_correlation(
            *args, result.analysis_id, investigation=identity.analysis_id
        )
        second = correlate(*args)
        assert len(replays) == 3
        path = product(workspace, result.analysis_id)
        doc = json.loads(parsed.wire)
        payload = doc["payload"]
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.read_bytes() == parsed.wire == encode(doc)
        assert product(workspace, second.analysis_id).read_bytes() == parsed.wire
        assert doc["analysis_id"] == parsed.analysis_id == sha(payload)
        assert (
            payload["identity_analysis_id"]
            == json.loads(identity_path.read_bytes())["analysis_id"]
        )
        assert (
            payload["normalized_sha256"]
            == json.loads(normal_path.read_bytes())["payload_sha256"]
        )
        assert payload["manifest_sha256"] == pub.manifest_sha256
        assert original_bytes(workspace, pub) == before
        for file, (stamp, raw) in zip(
            (normal_path, identity_path), preserved, strict=True
        ):
            current = file.stat()
            assert (current.st_ino, current.st_mtime_ns, current.st_mode) == (
                stamp.st_ino,
                stamp.st_mtime_ns,
                stamp.st_mode,
            )
            assert file.read_bytes() == raw

    for kind, id_field, rows in (
        ("relationship", "relationship_id", payload["relationships"]),
        ("contradiction", "contradiction_id", payload["contradictions"]),
    ):
        for record in rows:
            expected = {
                "manifest_sha256": pub.manifest_sha256,
                "normalized_sha256": payload["normalized_sha256"],
                "policy": "scoped-samples.1.0",
                "kind": kind,
                "row": {key: value for key, value in record.items() if key != id_field},
            }
            assert record[id_field] == sha(expected)

    rows = payload["relationships"]
    descriptors = {
        e["context"]["descriptor"]: e
        for e in rows
        if e["kind"] == "process_descriptor" and e["context"]["directory_pid"] == 42
    }
    assert [descriptors[i]["context"]["descriptor_state"] for i in range(4)] == [
        "socket_link_observed",
        "non_socket_target_filtered",
        "descriptor_unavailable",
        "descriptor_malformed",
    ]
    first = descriptors[0]
    assert first["disposition"] == "supported_sampled"
    assert first["left"]["type"] == "process_directory"
    assert first["right"]["type"] == "numbered_descriptor_frame"
    refs = proof(payload, first["predicate_support"][0])
    assert [r["role"] for r in refs] == [
        "selected_pids",
        "selected_descriptors",
        "frame",
        "observation",
    ]

    def raw(cite):
        return bytes(parsed.index.snapshot.resolve(**cite["raw_ref"]))

    assert raw(refs[0]).split(b"\n")[0] == b"42"
    assert raw(refs[1]) == b"0\n1\n2\n3"
    assert raw(refs[2]).endswith(b"42/fd.0socket:[12345]")
    assert raw(refs[3]) == b"socket:[12345]"
    assert raw(proof(payload, first["left"]["support"])[0]) != raw(refs[2])
    assert raw(proof(payload, first["right"]["support"])[0]) == raw(refs[2])
    contradictions = payload["contradictions"]
    ticks = next(
        c for c in contradictions if c["claim"] == "same_start_ticks_across_bracket"
    )
    assert ticks["kind"] == "acquisition_inconsistency"
    assert [raw(payload["evidence"][ticks[k]]) for k in ("left", "right")] == [
        b"18446744073709551615",
        b"0",
    ]
    assert any(
        c["reason"] == "pid_component_disagrees_with_directory" for c in contradictions
    )
    assert any(
        e["kind"] == "process_identity"
        and e["disposition"] == "supported_sampled"
        and e["context"]["directory_pid"] == 43
        for e in rows
    )
    assert all(
        "namespace" not in c["claim"] or c["kind"] == "identity_conflict"
        for c in contradictions
    )
    assert not any("executable" in c["claim"] for c in contradictions)
    assert any(c["kind"] == "declaration_conflict" for c in contradictions)
    assert any(
        e["kind"] == "filesystem_membership"
        and e["disposition"] == "supported_sampled"
        and [r["role"] for r in proof(payload, e["predicate_support"][0])]
        == ["parent_inventory_member", "filesystem_member"]
        for e in rows
    )
    assert {e["kind"] for e in rows} >= {
        "group_member_account",
        "cron_spool_account",
        "cron_user_account",
        "authorized_key_metadata",
        "privilege_source",
        "systemd_drop_in",
        "systemd_link_source",
        "ssh_conditional_context",
    }
    assert any(
        e["kind"] == "authentication_account"
        and e["right"]
        and "multiple_local_declarations" in reasons(payload, e)
        for e in rows
    )
    assert {
        e["context"]["clock_basis"] for e in rows if "clock_basis" in e["context"]
    } == {
        "local_unknown_year_zone",
        "declared_offset",
        "journal",
    }
    assert all(
        e["disposition"] in ("ambiguous_candidate", "insufficient_evidence")
        and "event_process_binding_unestablished" in reasons(payload, e)
        for e in rows
        if e["kind"] in ("authentication_account", "journal_local_number")
    )
    validator("correlation").check_schema(validator("correlation").schema)


def test_namespaces_shared_and_clock_scoped(workspace, monkeypatch):
    samples = {
        42: process_links(
            42,
            b"0\n1",
            {"fd.0": b"socket:[12345]", "fd.1": b"socket:[12345]"},
            **{"ns.net": b"net:[421]", "net.after": b"net:[421]"},
        ),
        43: process_links(
            43,
            b"0",
            {"fd.0": b"socket:[12345]"},
            **{"ns.net": (b"", "permission_denied"), "net.after": b"net:[421]"},
        ),
        44: process_links(
            44,
            b"8",
            {"fd.8": b"socket:[12345]"},
            **{"ns.net": b"net:[11]", "net.after": b"net:[421]"},
        ),
        45: process_links(45, b"2", {"fd.2": b"socket:[99999]"}),
    }
    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            tables(
                tcp=(
                    b"net:[421]",
                    HEADERS["tcp"]
                    + ROW4.replace(b"18446744073709551615", b"12345")
                    + b"\n"
                    + ROW4.replace(b"18446744073709551615", b"0")
                    + b"\n",
                ),
                unix=(b"net:[5]", HEADERS["unix"] + UNIX_CORE + b"\n"),
            ),
            samples,
            host=consistent_host(),
            omit=("udp6",),
        )
        normal = normalize.normalize(case, pub.bundle_id, version="1.3")
        payload = read(workspace, correlate(case, pub.bundle_id, normal.analysis_id))
    candidates = [
        r for r in payload["relationships"] if r["kind"] == "descriptor_socket_table"
    ]
    assert len(candidates) == 7
    groups = {
        (e["context"]["directory_pid"], e["context"].get("protocol")): e
        for e in candidates
    }
    assert groups[42, "tcp"]["context"]["pair_count"] == 2
    assert "worker_target_namespace_disagreement" in reasons(
        payload, groups[42, "unix"]
    )
    assert "target_network_namespace_changed" in reasons(payload, groups[44, "tcp"])
    assert "network_namespace_sample_missing" in reasons(payload, groups[43, "tcp"])
    assert "no_matching_nonzero_inode_in_admitted_tables" in reasons(
        payload, groups[45, None]
    )
    assert {e["context"]["inode"] for e in candidates} == {"12345", "99999"}
    assert all(
        "process_worker_pid_view_unobserved" in reasons(payload, e) for e in candidates
    )
    assert all(e["disposition"] != "supported_sampled" for e in candidates)


def test_rehashed_mutations_and_cross_capture(workspace, monkeypatch):
    with opened(workspace) as case:
        pub, normal = inputs(case, monkeypatch)
        args = case, pub.bundle_id, normal
        identity = investigation.investigate(*args)
        result = correlate(*args, investigation=identity.analysis_id)
        path = product(workspace, result.analysis_id)
        wire = path.read_bytes()
        for change in (
            lambda p: p["relationships"].pop(),
            lambda p: p["relationships"].append(p["relationships"][0]),
            lambda p: p["relationships"][0]["left"].update(type="socket_table_samples"),
            lambda p: p["relationships"][0]["left"].update(support=1),
            lambda p: p["contradictions"][0].update(right=0),
            lambda p: p["eligibility"][0].update(state="unknown"),
            lambda p: p["evidence"][0]["raw_ref"].update(length=1),
            lambda p: p.update(identity_analysis_id="0" * 64),
        ):
            doc = json.loads(wire)
            change(doc["payload"])
            doc["analysis_id"] = sha(doc["payload"])
            path.write_bytes(encode(doc))
            with pytest.raises(Rejected, match="correlation.product_mismatch"):
                validate_correlation(
                    *args, result.analysis_id, investigation=identity.analysis_id
                )
        path.write_bytes(wire)
        other = capture(case, monkeypatch, tables(), stage="b" * 32)
        other_normal = normalize.normalize(
            case, other.bundle_id, version="1.3"
        ).analysis_id
        with pytest.raises(Rejected, match="investigation.product_mismatch"):
            correlate(
                case, other.bundle_id, other_normal, investigation=identity.analysis_id
            )
        with pytest.raises(Rejected, match="correlation.product_mismatch"):
            validate_correlation(
                case, other.bundle_id, other_normal, result.analysis_id
            )


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("candidates", "candidate_limit"),
        ("per_endpoint", "endpoint_fanout"),
        ("per_key", "key_fanout"),
        ("relationships", "relationship_limit"),
        ("eligibility", "eligibility_limit"),
        ("contradictions", "contradiction_limit"),
    ],
)
def test_relationship_exhaustion(workspace, monkeypatch, field, code):
    with opened(workspace) as case:
        pub, normal = inputs(case, monkeypatch)
        visible = set((workspace / "analyses").iterdir())
        policy = CorrelationPolicy(
            relationships=replace(RelationshipLimits(), **{field: 1})
        )
        with pytest.raises(Rejected, match="correlation." + code):
            correlate(case, pub.bundle_id, normal, policy=policy)
        assert set((workspace / "analyses").iterdir()) == visible


@pytest.mark.parametrize(
    "field", ["records", "references", "work", "nodes", "metadata_bytes"]
)
def test_aggregate_exhaustion(workspace, monkeypatch, field):
    with opened(workspace) as case:
        pub, normal = inputs(case, monkeypatch)
        policy = CorrelationPolicy(
            processing=replace(CorrelationLimits(), **{field: 1})
        )
        with pytest.raises(Rejected, match=r"limit\."):
            correlate(case, pub.bundle_id, normal, policy=policy)


def test_publication_interruption_and_retry(workspace, monkeypatch):
    with opened(workspace) as case:
        pub, normal = inputs(case, monkeypatch)
        args = case, pub.bundle_id, normal
        before = set((workspace / "analyses").iterdir())
        rename = storage.rename_new

        def stop(*args):
            raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(storage, "rename_new", stop)
            with pytest.raises(KeyboardInterrupt):
                correlate(*args)
        assert set((workspace / "analyses").iterdir()) == before

        def visible(*args):
            rename(*args)
            raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(storage, "rename_new", visible)
            with pytest.raises(
                ReplayPublicationError, match="visible_sync_unconfirmed"
            ) as caught:
                correlate(*args)
        partial = caught.value.result
        retry = correlate(*args)
        assert (
            product(workspace, partial.analysis_id).read_bytes()
            == product(workspace, retry.analysis_id).read_bytes()
        )
        validate_correlation(*args, partial.analysis_id)


@pytest.mark.parametrize("repeat_inet", [False, True], ids=["approved", "matched"])
def test_dense_and_high_collision(workspace, tmp_path, monkeypatch, repeat_inet):
    system = valid_system(tmp_path / "valid", saturated=False)
    procs = {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)}
    net = dense_tables(160)
    for name, (ns, table) in net.copy().items():
        if repeat_inet and name in ("tcp", "udp"):
            net[name] = ns, table.replace(b" 18446744073709551615 ", b" 12345 ")
        if repeat_inet and name in ("tcp6", "udp6"):
            net[name] = ns, table.replace(b" 5 0 0\n", b" 5 0 12345\n")
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, net, procs, system=system)
        normal = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, normal.analysis_id
        metrics = {}
        admitted = correlation._prepare
        constructed = correlation._construct

        def admission(*args):
            start = time.perf_counter()
            index, aid, budget = admitted(*args)
            metrics["admission_seconds"] = time.perf_counter() - start
            metrics["admitted"] = (
                budget.records,
                budget.references,
                budget.limits.work - budget.remaining,
            )
            return index, aid, budget

        def build(index, aid, policy, budget):
            start = time.perf_counter()
            result = constructed(index, aid, policy, budget)
            metrics["construction_seconds"] = time.perf_counter() - start
            metrics["combined"] = (
                budget.records,
                budget.references,
                budget.limits.work - budget.remaining,
            )
            return result

        monkeypatch.setattr(correlation, "_prepare", admission)
        monkeypatch.setattr(correlation, "_construct", build)
        start = time.perf_counter()
        result = correlate(*args)
        produced = metrics.copy()
        production_seconds = time.perf_counter() - start
        start = time.perf_counter()
        validated = validate_correlation(*args, result.analysis_id)
        payload = json.loads(validated.wire)["payload"]
        sockets = [
            e
            for e in payload["relationships"]
            if e["kind"] == "descriptor_socket_table"
        ]
        assert len(sockets) == (128 if repeat_inet else 32)
        pair_count = 327680 if repeat_inet else 0
        assert sum(e["context"].get("pair_count", 0) for e in sockets) == pair_count
        assert payload["attempted_candidates"] == pair_count + 320
        evidence = payload["evidence"]
        index = validated.index
        descriptors = [
            e for e in payload["relationships"] if e["kind"] == "process_descriptor"
        ]
        assert len(descriptors) == 512
        assert (
            len(
                [
                    e
                    for e in payload["relationships"]
                    if e["kind"] == "descriptor_enumeration"
                ]
            )
            == 32
        )
        numbered = set()
        for edge in descriptors:
            assert edge["disposition"] == "supported_sampled"
            (endpoint,) = payload["supports"][edge["right"]["support"]]
            src = index.sources[evidence[endpoint]["source"]]
            position = edge["context"]["descriptor"]
            pid = edge["context"]["directory_pid"]
            assert src.record.name == f"{pid}/fd.{position}"
            numbered.add((pid, position))
        assert numbered == {(pid, fd) for pid in procs for fd in range(16)}
        if repeat_inet:
            seen = set()
            for edge in sockets:
                ctx = edge["context"]
                pid, table = ctx["directory_pid"], ctx["table_source"]
                assert (pid, table) not in seen
                seen.add((pid, table))
                left, right = (
                    [evidence[i] for i in payload["supports"][edge[side]["support"]]]
                    for side in ("left", "right")
                )
                assert {index.sources[r["source"]].record.name for r in left} == {
                    f"{pid}/fd.{fd}" for fd in range(16)
                }
                assert len(left) == 16
                assert {r["source"] for r in right} == {table}
                assert len(right) == 160
                assert {r["observation_id"] for r in right} == {
                    row.observation_id
                    for row in index.samples(table)
                    if row.scalar("socket_inode") == "12345"
                }
                assert ctx["pair_count"] == len(left) * len(right)
            assert seen == {
                (pid, src.index)
                for pid in procs
                for src in index.sources
                if src.record.name in ("tcp", "tcp6", "udp", "udp6")
            }
        counts = Counter(
            (e["kind"], e["disposition"]) for e in payload["relationships"]
        )
        print(
            json.dumps(
                {
                    "production_seconds": production_seconds,
                    "validation_seconds": time.perf_counter() - start,
                    "production": produced,
                    "validation": metrics,
                    "pairs": payload["attempted_candidates"],
                    "eligibility": Counter(r["state"] for r in payload["eligibility"]),
                    "contradictions": len(payload["contradictions"]),
                    "bytes": len(validated.wire),
                    "relationships": {
                        "/".join(key): count for key, count in sorted(counts.items())
                    },
                    "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                },
                sort_keys=True,
            )
        )
        if not repeat_inet:
            return
        repeated_unix = net["unix"][1]
        for i in range(160):
            repeated_unix = repeated_unix.replace(b" %d\n" % (10000 + i), b" 12345\n")
        bad_net = net | {"unix": (net["unix"][0], repeated_unix)}
        bad = capture(case, monkeypatch, bad_net, procs, system=system, stage="b" * 32)
        bad_normal = normalize.normalize(case, bad.bundle_id, version="1.3")
        before = set((workspace / "analyses").iterdir())
        start = time.perf_counter()
        with pytest.raises(Rejected, match="correlation.key_fanout"):
            correlate(case, bad.bundle_id, bad_normal.analysis_id)
        print(
            json.dumps(
                {
                    "collision_pairs": 409600,
                    "collision_seconds": time.perf_counter() - start,
                }
            )
        )
        assert set((workspace / "analyses").iterdir()) == before


def test_config_and_independent_acquisition_gaps(workspace, monkeypatch, system_tree):  # noqa: F811
    import struct

    from test_normal_system import collect_all, journal_stream, write

    write(
        system_tree, "etc/passwd", b"alice:x:1:4::/:/bin/sh\nother:x:1:4::/:/bin/sh\n"
    )
    write(system_tree, "etc/group", b"local:x:4:alice\nlocal:x:5:alice\n")
    write(
        system_tree, "etc/ssh/sshd_config", b"Match unknown value\nAllowUsers alice\n"
    )
    system = collect_all(system_tree, journal_stream(struct.pack("!iB", 0, 0), b""))
    stable = process_samples(43, changed=False)
    context_change = stable | {"net.after": b"net:[700]", "exe.after": b"/other"}
    unresolvable = process_links(44, b"4294967295", {"fd.4294967295": b"socket:[42]"})
    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            tables(),
            {43: context_change, 44: unresolvable},
            system=system,
            host=consistent_host(),
            omit=("udp6",),
        )
        normal = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, normal.analysis_id
        result = correlate(*args)
        validated = validate_correlation(*args, result.analysis_id)
    p = json.loads(validated.wire)["payload"]
    by_kind = {}
    for row in p["relationships"]:
        by_kind.setdefault(row["kind"], []).append(row)
    assert any(
        e["disposition"] == "ambiguous_candidate" and e["right"] is not None
        for e in by_kind["systemd_link_unit"]
    )
    assert any(
        e["disposition"] == "ambiguous_candidate" and e["right"] is not None
        for e in by_kind["systemd_drop_in"]
    )
    assert any(
        e["context"].get("descriptor_state") == "outside_defensible_selection"
        and e["right"] is not None
        and not e["predicate_support"]
        for e in by_kind["process_descriptor"]
    )
    assert not any(c["context"].get("directory_pid") == 43 for c in p["contradictions"])
    assert any(
        e["context"]["directory_pid"] == 43
        and e["context"]["executable_context"] == "changed"
        and e["context"]["target_network_context"] == "changed"
        for e in by_kind["descriptor_socket_table"]
    )
    real_uid = [
        e
        for e in by_kind["process_local_number"]
        if e["context"]["component"] == "uid_real"
        and e["context"]["directory_pid"] == 43
    ]
    assert len(real_uid) == 2 and all(
        e["disposition"] == "ambiguous_candidate" and e["contradictions"]
        for e in real_uid
    )
    scopes = validated.index.scopes
    sources = validated.index.sources
    eligibility = p["eligibility"]
    assert any(
        r["axis"] == "artifact_presence"
        and r["state"] == "unsatisfied"
        and r["support"] is None
        and scopes[r["scope"]].acquisition.scope_id == "udp6"
        for r in eligibility
    )
    assert any(
        r["axis"] == "source_interpretation"
        and r["state"] == "satisfied"
        and r["source"] is not None
        and sources[r["source"]].status == "empty"
        and sources[r["source"]].record.name == "tcp"
        for r in eligibility
    )
    assert any(
        r["axis"] == "source_interpretation"
        and r["state"] == "unsatisfied"
        and "unsupported_syntax" in r["reasons"]
        for r in eligibility
    )
    assert any(
        r["axis"] == "acquisition_coverage" and "coverage_partial" in r["reasons"]
        for r in eligibility
    )


def test_numbered_descriptor_selection(workspace, monkeypatch):
    processes = {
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
        43: process_links(43, b"4294967295", {"fd.4294967295": b"socket:[42]"}),
        44: {"directory": (b"", "source_changed")},
        45: process_links(45, (b"", "permission_denied"), {}),
    }
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), processes, host=consistent_host())
        normal = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, normal.analysis_id
        result = correlate(*args)
        checked = validate_correlation(*args, result.analysis_id)
    payload = json.loads(checked.wire)["payload"]
    selections = [
        r for r in payload["relationships"] if r["kind"] == "process_descriptor"
    ]
    enumerations = [
        r for r in payload["relationships"] if r["kind"] == "descriptor_enumeration"
    ]
    assert len(enumerations) == 3
    observed = []
    gaps = []
    for relationship in selections:
        endpoint = relationship["right"]
        context = relationship["context"]
        pid = context["directory_pid"]
        if endpoint is None:
            gaps.append(pid)
            assert "descriptor_enumeration_unavailable" in reasons(
                payload, relationship
            )
            continue
        (reference,) = proof(payload, endpoint["support"])
        record = checked.index.sources[reference["source"]].record
        observed.append(
            (pid, record.selector, context["descriptor"], context["descriptor_state"])
        )
        assert endpoint["type"] == "numbered_descriptor_frame"
    assert observed == [
        (42, "fd.0", 0, "socket_link_observed"),
        (42, "fd.1", 1, "non_socket_target_filtered"),
        (42, "fd.2", 2, "descriptor_unavailable"),
        (42, "fd.3", 3, "descriptor_malformed"),
        (43, "fd.4294967295", None, "outside_defensible_selection"),
    ]
    assert gaps == [44]


@pytest.mark.parametrize(
    "vector,host_state,process_state,disposition,expected",
    [
        ("restricted_worker", "unresolved", "unresolved", "insufficient_evidence", {}),
        (
            "partial_worker_conflict",
            "unresolved",
            "unresolved",
            "insufficient_evidence",
            {"pid:thread_group_id": ("acquisition_inconsistency", b"42", b"41")},
        ),
        ("missing_self", "unresolved", "unresolved", "insufficient_evidence", {}),
        (
            "missing_worker_namespace",
            "unresolved",
            "unresolved",
            "insufficient_evidence",
            {},
        ),
        ("restricted_target", "sampled", "unresolved", "insufficient_evidence", {}),
        (
            "partial_target_conflict",
            "sampled",
            "conflicting",
            "contradicted_claim",
            {
                "pid:directory_pid": ("acquisition_inconsistency", b"43", b"46"),
            },
        ),
        (
            "changed_target",
            "sampled",
            "conflicting",
            "contradicted_claim",
            {
                "pid:directory_pid": ("acquisition_inconsistency", b"43", b"46"),
            },
        ),
        (
            "hierarchy_conflict",
            "conflicting",
            "conflicting",
            "contradicted_claim",
            {
                "namespace_pids:pid": ("identity_conflict", b"42\t8", b"7"),
                "namespace_pids:namespace_thread_group_ids": (
                    "identity_conflict",
                    b"42\t8",
                    b"42\t7",
                ),
            },
        ),
    ],
)
def test_pid_contradiction_context(
    workspace, monkeypatch, vector, host_state, process_state, disposition, expected
):
    from test_normal_linux import status_bytes

    target = process_samples(43, changed=False)
    host = consistent_host()
    if vector == "restricted_worker":
        host["worker.status"] = (status_bytes(41), "read_error")
    elif vector == "partial_worker_conflict":
        host["worker.status"] = (
            status_bytes(42).replace(b"Tgid:\t42", b"Tgid:\t41"),
            "read_error",
        )
    elif vector == "missing_self":
        host["proc.self"] = b"", "permission_denied"
    elif vector == "missing_worker_namespace":
        host["worker.ns.pid"] = b"", "permission_denied"
    elif vector == "restricted_target":
        target["status"] = status_bytes(43), "read_error"
    elif vector in ("partial_target_conflict", "changed_target"):
        target["status"] = (
            status_bytes(43).replace(b"\nPid:\t43", b"\nPid:\t46"),
            "source_changed" if vector == "changed_target" else "read_error",
        )
    elif vector == "hierarchy_conflict":
        host["worker.status"] = status_bytes(42).replace(
            b"NSpid:\t42\t7", b"NSpid:\t42\t8"
        )
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), {43: target}, host=host)
        normal = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, normal.analysis_id
        result = correlate(*args)
        checked = validate_correlation(*args, result.analysis_id)
    payload = json.loads(checked.wire)["payload"]
    assert checked.index.pid_view.resolution == host_state
    assert checked.index.pid_view.process_worker_binding == "unobserved"
    (proc,) = checked.index.processes
    assert proc.resolution == process_state
    (identity,) = (
        r for r in payload["relationships"] if r["kind"] == "process_identity"
    )
    assert identity["disposition"] == disposition
    contradictions = payload["contradictions"]

    def raw(position):
        return bytes(
            checked.index.snapshot.resolve(**payload["evidence"][position]["raw_ref"])
        )

    claims = {
        c["claim"]: (c["kind"], raw(c["left"]), raw(c["right"])) for c in contradictions
    }
    assert all(claims.get(key) == value for key, value in expected.items()), claims
    if vector in ("partial_target_conflict", "changed_target"):
        assert set(claims) == {"pid:directory_pid", "pid:thread_group_id"}
        assert all(claim[0] == "acquisition_inconsistency" for claim in claims.values())
    else:
        assert claims == expected
    assert len(claims) == len(contradictions)
    assert len(identity["contradictions"]) == (
        len(contradictions) if disposition == "contradicted_claim" else 0
    )
