"""Offline normalization from original fixtures through the private case interface."""

import hashlib
import json
import os
import shutil
import socket
import subprocess
import time
import tracemalloc
from dataclasses import replace

import pytest
from test_live import fixture_worker, tree  # noqa: F401 (fixture dependencies)
from test_persistence import FIXTURES, STAGE, admitted, opened
from test_system import synthetic_dispatch, system_tree  # noqa: F401

from linvest import cli, normalize, persistence
from linvest.contract import (
    DEFAULT_LIMITS,
    Budget,
    Limits,
    Rejected,
    deterministic_bytes,
)
from linvest.normal_parsers import PARSERS, Malformed, registry
from linvest.normal_sources import Extent
from linvest.system_profile import SYSTEM


def read_dataset(workspace, pub):
    path = workspace / "analyses" / pub.analysis_id / "normalized.json"
    assert path.stat().st_mode & 0o777 == 0o600
    raw = path.read_bytes()
    wire = json.loads(raw)
    from linvest.contract import validator

    validator("normalized").validate(wire)
    assert (
        hashlib.sha256(deterministic_bytes(wire["payload"])).hexdigest()
        == wire["payload_sha256"]
    )
    return raw, wire["payload"]


def check_linux_fields(snapshot, row):
    golden = json.loads((FIXTURES / "normalized-fields.golden.json").read_bytes())
    assert {
        key: [
            field["value"],
            bytes(snapshot.resolve(**field["raw_ref"])).decode("ascii")
            if field["raw_ref"]
            else None,
            field["reason"],
        ]
        for key, field in row["fields"].items()
    } == golden[row["kind"]]


def forbid(*args, **kwargs):
    pytest.fail("unexpected external execution or network")


def test_golden_cli(workspace, capfd, monkeypatch):
    parent = workspace / "bundles"
    parent.mkdir(mode=0o700)
    shutil.copytree(FIXTURES / "bundle-demo", parent / "bundle-demo")
    manifest = parent / "bundle-demo/manifest.json"
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(subprocess, "Popen", forbid)
    outputs = []
    for _ in range(2):
        assert (
            cli.main(
                [
                    "normalize",
                    "--case",
                    str(workspace),
                    "bundle-demo",
                    "--manifest-sha256",
                    digest,
                    "--format",
                    "json",
                ]
            )
            == 0
        )
        summary = capfd.readouterr().out
        assert "fixture-linux" not in summary
        path = (
            workspace
            / "analyses"
            / json.loads(summary)["analysis_id"]
            / "normalized.json"
        )
        outputs.append(path)
        assert path.read_bytes() == (FIXTURES / "normalized.golden.json").read_bytes()
    assert outputs[0] != outputs[1]
    assert hashlib.sha256(manifest.read_bytes()).hexdigest() == digest
    assert (
        cli.main(
            [
                "normalize",
                "--case",
                str(workspace),
                "bundle-demo",
                "--manifest-sha256",
                "0" * 64,
            ]
        )
        == 5
    )
    blob = next((manifest.parent / "raw/sha256").iterdir())
    blob.write_bytes(bytes(blob.stat().st_size))
    assert cli.main(["normalize", "--case", str(workspace), "bundle-demo"]) == 3
    assert len(list((workspace / "analyses").iterdir())) == 2


def payload(case, limits=DEFAULT_LIMITS):
    snap = case.verify().snapshot
    assert snap
    return normalize._payload(snap, Budget(limits))


def test_retries_and_version_binding(case, monkeypatch):
    m = case.manifest
    m["attempts"].append(dict(m["attempts"][2], attempt_id="as2", retry_of="as"))
    m["artifacts"].append(dict(m["artifacts"][2], artifact_id="s2", attempt_id="as2"))
    case.save()
    original = payload(case)
    obs = original["observations"]
    assert [r["raw_ref"]["artifact_id"] for r in obs] == ["s", "s2"]
    assert len({r["observation_id"] for r in obs}) == 2
    assert payload(case, Limits(work=100000))["config"] != original["config"]
    descriptors = set(PARSERS.values())
    monkeypatch.setattr(
        normalize, "PARSERS", registry(replace(p, version="2") for p in descriptors)
    )
    assert (
        payload(case)["observations"][0]["observation_id"] != obs[0]["observation_id"]
    )


def test_registry_extension(case, monkeypatch):
    parser = PARSERS["fixture.static", "1.0", "fixture-static"]
    with pytest.raises(ValueError, match="duplicate"):
        registry((parser, parser))
    with pytest.raises(ValueError, match="ambiguous"):
        registry((parser, replace(parser, identifier="other")))

    def fail(raw, name):
        raise RuntimeError("sensitive message")

    extra = replace(
        parser,
        identifier="other",
        format="fixture.socket",
        selectors=("fixture-socket",),
        parse=fail,
    )
    monkeypatch.setattr(normalize, "PARSERS", registry((*set(PARSERS.values()), extra)))
    result = payload(case)
    assert result["sources"][0]["status"] == "failed"
    assert result["diagnostics"][0]["reason"] == "parser_failed"
    assert len(result["observations"]) == 1


@pytest.mark.parametrize(
    "ref",
    [
        Extent("p", 3, 1),
        Extent("s", 0, 0),
        Extent("s", 2, 1),
        Extent("s", 5, 10),
        Extent("s", True, 1),
    ],
)
def test_bound_reference(snapshot, ref):
    with pytest.raises(Rejected):
        ref.validate(snapshot, Extent("s", 3, 8))


def test_unknown_profile_and_source_version(case):
    case.manifest["artifacts"][2]["source_format_version"] = "2"
    case.save()
    assert all(r["status"] == "unsupported" for r in payload(case)["sources"])
    case.manifest["context"]["profile_id"] = "other"
    case.save()
    with pytest.raises(Rejected, match="unsupported.normalization_profile"):
        payload(case)


def test_incomplete_and_limits(workspace):
    with opened(workspace) as case:
        with pytest.raises(KeyboardInterrupt):
            persistence.capture(case, STAGE, interrupt_at="before-auth")
        pub = persistence.recover(case, STAGE)
        with pytest.raises(Rejected, match="limit.work"):
            normalize.normalize(case, pub.bundle_id, Limits(work=1))
        out = normalize.normalize(case, pub.bundle_id)
    _, result = read_dataset(workspace, out)
    assert out.capture_state == "incomplete"
    assert result["observations"]
    assert (
        result["coverage"][0]["coverage"] == "unknown"
        and not result["coverage"][0]["has_artifact"]
    )


def test_volatile_spans(workspace, fixture_worker):  # noqa: F811
    from linvest.live_profile import LIVE

    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        out = normalize.normalize(case, pub.bundle_id)
    snap = admitted(workspace, pub).snapshot
    _, dataset = read_dataset(workspace, out)
    obs = dataset["observations"]
    assert [r["kind"] for r in obs].count("process.identity_candidate") == 2
    assert len({r["observation_id"] for r in obs}) == 3
    for row in obs:
        check_linux_fields(snap, row)
        for key, field in row["fields"].items():
            if key == "pid_namespace":
                assert field["value"] is None
            else:
                assert bytes(snap.resolve(**field["raw_ref"])).decode() == str(
                    field["value"]
                )
        assert dataset["sources"][row["source_index"]]["interval"]


@pytest.mark.parametrize("count", [1, 96])
def test_system_offline(workspace, synthetic_dispatch, system_tree, monkeypatch, count):  # noqa: F811
    account = b"demo:x:0000:17::/:/bin/sh"
    bad = b"missing:x::oops::/:/bin/sh"
    (system_tree / "etc/passwd").write_bytes(
        (account + b"\n") * count + bad + b"\nbad\n" + b"q" * 4097 + b"\n"
    )
    (system_tree / "var/log/auth.log").write_bytes(b"Dec  9 12:34:56 synthetic\n")
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        snap = admitted(workspace, pub).snapshot
        monkeypatch.setattr(socket, "socket", forbid)
        monkeypatch.setattr(subprocess, "Popen", forbid)
        budget = Budget(DEFAULT_LIMITS)
        monkeypatch.setattr(normalize, "Budget", lambda limits: budget)
        measure = os.environ.get("LINVEST_MEASURE_NORMALIZE") == "1"
        if measure:
            tracemalloc.start()
        started = time.monotonic()
        try:
            out = normalize.normalize(case, pub.bundle_id)
        finally:
            elapsed = time.monotonic() - started
            if measure:
                peak = tracemalloc.get_traced_memory()[1]
                tracemalloc.stop()
    raw, data = read_dataset(workspace, out)
    rows = data["observations"]
    accounts = [r for r in rows if r["kind"] == "account.local"]
    assert (
        len(accounts) == count + 1
        and len({r["observation_id"] for r in accounts}) == count + 1
    )
    assert bytes(snap.resolve(**accounts[0]["raw_ref"])) == account
    uid = accounts[0]["fields"]["uid"]
    assert uid["value"] == 0 and bytes(snap.resolve(**uid["raw_ref"])) == b"0000"
    assert accounts[-1]["fields"]["uid"]["reason"] == "absent"
    assert accounts[-1]["fields"]["gid"]["reason"] == "invalid_integer"
    assert {d["reason"] for d in data["diagnostics"]} == {
        "malformed_input",
        "record_byte_limit",
        "invalid_field",
    }
    event = next(r for r in rows if r["kind"] == "authentication.local_time")
    assert (
        bytes(snap.resolve(**event["fields"]["local_month_day_time"]["raw_ref"]))
        == b"Dec  9 12:34:56"
    )
    assert event["fields"]["timezone"]["value"] is None
    status = {s["name"]: s["status"] for s in data["sources"]}
    assert status["/etc/passwd"] == "partial" and status["/var/log/secure"] == "empty"
    check_linux_fields(snap, accounts[0])
    check_linux_fields(snap, event)
    assert data["sensitivity"] == "restricted"
    if measure:
        from collections import Counter

        print(
            "normalization",
            count,
            sum(a.length for a in snap.artifacts.values()),
            Counter(s["status"] for s in data["sources"]),
            len(rows),
            sum(
                1 + sum(f["raw_ref"] is not None for f in r["fields"].values())
                for r in rows
            )
            + len(data["diagnostics"]),
            len(raw),
            DEFAULT_LIMITS.work - budget.remaining,
            elapsed,
            peak,
        )


@pytest.mark.parametrize(
    "key,raw,name",
    [
        (("linvest.linux-observations", "1", "boot.id"), b"wrong", "boot.id"),
        (
            ("linvest.linux-observations", "1", "stat.before"),
            b"42 (bad",
            "42/stat.before",
        ),
        (
            ("linvest.linux-system-observations", "1", "/var/log/secure"),
            b"Feb 31 00:00:00 x",
            "/var/log/secure",
        ),
        (("fixture.static", "1.0", "fixture-static"), b"ID=", "fixture-static"),
    ],
)
def test_malformed_grammars(key, raw, name):
    with pytest.raises(Malformed):
        PARSERS[key].parse(raw, name)


def test_retry_publication_failure_and_retry(workspace, monkeypatch):
    from linvest import storage

    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE, retry_static=True)
        with monkeypatch.context() as patch:
            patch.setattr(
                storage,
                "rename_new",
                lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()),
            )
            with pytest.raises(KeyboardInterrupt):
                normalize.normalize(case, pub.bundle_id)
        assert not list((workspace / "analyses").iterdir())
        out = normalize.normalize(case, pub.bundle_id)
    _, result = read_dataset(workspace, out)
    assert {r["raw_ref"]["artifact_id"] for r in result["observations"]} == {"s", "s2"}


@pytest.mark.parametrize(
    "reason,expected", [("permission_denied", "unavailable"), ("", "empty")]
)
def test_zero_byte_source_has_no_fabricated_support(snapshot, reason, expected):
    from linvest.normal_sources import SourceRecord

    ds = normalize._Dataset(snapshot, Budget(DEFAULT_LIMITS))
    for parser in set(PARSERS.values()):
        assert ds.parse(
            SourceRecord("example", "example", Extent("s", 0, 0), reason), parser, 0
        ) == ("malformed" if not reason and not parser.lines else expected)
    assert ds.observations == []
    assert len(ds.diagnostics) == (0 if reason else 3)
    assert all(
        d["reason"] == "empty_record" and d["raw_ref"] is None for d in ds.diagnostics
    )


@pytest.mark.parametrize(
    "limits,code",
    [
        (Limits(references=1), "limit.references"),
        (Limits(records=1), "limit.records"),
        (Limits(metadata_bytes=128), "limit.metadata"),
    ],
)
def test_analysis_limits(snapshot, limits, code):
    ds = normalize._Dataset(snapshot, Budget(limits))
    art = json.loads(snapshot.manifest_bytes)["artifacts"][2]
    with pytest.raises(Rejected, match=code):
        ds.consume(art)
