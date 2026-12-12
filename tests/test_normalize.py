"""Offline normalization from original fixtures through the private case interface."""

import errno
import hashlib
import json
import os
import shutil
import socket
import subprocess
import time
import tracemalloc
from collections import Counter
from dataclasses import asdict, replace
from types import SimpleNamespace

import pytest
from test_live import fixture_worker, tree  # noqa: F401 (fixture dependencies)
from test_persistence import FIXTURES, STAGE, admitted, opened
from test_system import maximum_system, synthetic_dispatch, system_tree  # noqa: F401

from linvest import cli, normalize, persistence
from linvest.contract import (
    DEFAULT_LIMITS,
    Budget,
    Limits,
    Normalization12Limits,
    NormalizationLimits,
    Rejected,
    check_canonical_values,
    check_framing,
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

    version = wire["payload"]["version"]
    validator("normalized" if version == "1.0" else f"normalized-{version}").validate(
        wire
    )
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


def test_verified_sources_reused_per_acquisition(case, workspace, monkeypatch):
    from linvest.reader import Snapshot

    manifest = case.manifest
    manifest["attempts"].append(
        dict(manifest["attempts"][2], attempt_id="as2", retry_of="as")
    )
    manifest["artifacts"].append(
        dict(manifest["artifacts"][2], artifact_id="s2", attempt_id="as2")
    )
    case.save()
    (workspace / "bundles").mkdir(mode=0o700)
    shutil.copytree(case.root, workspace / "bundles" / case.root.name)
    enumerated = []
    resolved = []
    records = normalize.records
    resolve = Snapshot.resolve

    def track_records(snapshot, artifact):
        enumerated.append(artifact["artifact_id"])
        yield from records(snapshot, artifact)

    def track_resolve(snapshot, artifact_id, offset, length):
        resolved.append(artifact_id)
        return resolve(snapshot, artifact_id, offset, length)

    monkeypatch.setattr(normalize, "records", track_records)
    monkeypatch.setattr(Snapshot, "resolve", track_resolve)
    with opened(workspace) as fd:
        out = normalize.normalize(fd, case.root.name)
    wire, data = read_dataset(workspace, out)
    assert enumerated == sorted(row["artifact_id"] for row in manifest["artifacts"])
    assert resolved == ["s", "s2"]
    assert [r["raw_ref"]["artifact_id"] for r in data["observations"]] == resolved
    assert len({r["observation_id"] for r in data["observations"]}) == 2
    doc = json.loads(wire)
    assert check_canonical_values(doc, Budget(DEFAULT_LIMITS)) == check_framing(
        wire, Budget(DEFAULT_LIMITS)
    )


@pytest.mark.parametrize(
    "doc,limits,code",
    [
        ({"x": [{"y": 1}]}, Limits(depth=2), "limit.depth"),
        ({"x": [1, 2]}, Limits(records=1), "limit.records"),
        ({"x": 1}, Limits(nodes=2), "limit.nodes"),
        ({"long": None}, Limits(string_chars=3), "limit.string"),
        ({"x": "\ud800"}, DEFAULT_LIMITS, "json.unicode"),
        ({"x": 2**63}, DEFAULT_LIMITS, "json.integer_range"),
        ({"x": 1.0}, DEFAULT_LIMITS, "json.syntax"),
    ],
)
def test_canonical_value_limits(doc, limits, code):
    with pytest.raises(Rejected, match=code):
        check_canonical_values(doc, Budget(limits))


def test_canonical_value_admission_matches_wire_and_charges_shared_work():
    doc = {"e\u0301": [-(2**63), 2**63 - 1, None, True, "\\\n\x00é🌐", {}, []]}
    limits = Limits(depth=3, records=7, nodes=10, work=10)
    budget = Budget(limits)
    phase = budget.phase()
    assert check_canonical_values(doc, phase) == 10
    assert budget.remaining == phase.remaining == 0
    assert check_framing(deterministic_bytes(doc), Budget(DEFAULT_LIMITS)) == 10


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


def test_normalize_cli_limit_is_bounded_and_bound_to_payload(workspace, capfd):
    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
    command = ["normalize", "--case", str(workspace), pub.bundle_id, "--format", "json"]
    command.extend(("--normalized-version", "1.0"))
    assert cli.main([*command, "--limit-work", "131073"]) == cli.Exit.USAGE
    assert "config.limit_value" in capfd.readouterr().err
    assert cli.main([*command, "--limit-work", "1"]) == cli.Exit.INVALID
    assert json.loads(capfd.readouterr().out)["diagnostic"] == "limit.work"
    assert not (workspace / "analyses").exists()
    assert cli.main([*command, "--limit-work", "11000"]) == cli.Exit.COMPLETE
    output = SimpleNamespace(**json.loads(capfd.readouterr().out))
    assert read_dataset(workspace, output)[1]["config"]["work"] == 11000


@pytest.mark.parametrize(
    ("version", "policy", "field"),
    [
        ("1.0", NormalizationLimits(), "nodes"),
        ("1.0", Normalization12Limits(), "metadata_bytes"),
        ("1.1", Normalization12Limits(), "metadata_bytes"),
        (
            "1.1",
            Normalization12Limits(
                **(asdict(NormalizationLimits()) | {"work": 196_609})
            ),
            "work",
        ),
        (None, Normalization12Limits(), "metadata_bytes"),
    ],
)
def test_cross_version_policy_rejected_before_opening_original(
    monkeypatch, version, policy, field
):
    monkeypatch.setattr(normalize.storage, "check_case", forbid)
    with pytest.raises(Rejected, match="config.limit_value") as error:
        normalize.normalize(-1, "unopened", policy, version=version)
    assert error.value.diagnostic.location == field


@pytest.mark.parametrize(
    ("version", "policy", "effective_version", "effective"),
    [
        (
            "1.0",
            Normalization12Limits(**asdict(Limits(work=30_000))),
            "1.0",
            Limits(work=30_000),
        ),
        ("1.1", Limits(work=30_000), "1.1", Limits(work=30_000)),
        (
            "1.2",
            Normalization12Limits(work=410_000, seconds=8),
            "1.2",
            Normalization12Limits(work=410_000, seconds=8),
        ),
        (
            "1.2",
            NormalizationLimits(work=30_000, nodes=90_000),
            "1.2",
            NormalizationLimits(work=30_000, nodes=90_000),
        ),
        (None, NormalizationLimits(nodes=90_000), "1.0", Limits()),
    ],
)
def test_policy_binding_and_original_share_one_ledger(
    workspace, monkeypatch, version, policy, effective_version, effective
):
    verify = normalize.verified
    build = normalize._payload
    admission = []

    def inspect_verification(bundles, bundle, budget, digest):
        assert asdict(budget.limits) == asdict(policy.for_original())
        before = budget.remaining
        snapshot = verify(bundles, bundle, budget, digest)
        assert budget.remaining < before
        admission.append(budget)
        return snapshot

    def inspect_candidate(snapshot, budget, *args):
        (original,) = admission
        assert asdict(budget.limits) == asdict(effective)
        assert budget.deadline == original.deadline
        if effective_version == "1.0":
            assert budget is original
        else:
            assert budget is original.parent
            assert (
                budget.limits.work - budget.remaining
                >= original.limits.work - original.remaining
            )
        return build(snapshot, budget, *args)

    monkeypatch.setattr(normalize, "verified", inspect_verification)
    monkeypatch.setattr(normalize, "_payload", inspect_candidate)
    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
        out = normalize.normalize(case, pub.bundle_id, policy, version=version)
    _, body = read_dataset(workspace, out)
    assert body["version"] == effective_version
    assert body["config"] == asdict(effective)


@pytest.mark.parametrize(
    ("version", "ceiling"),
    [
        ("1.0", Limits()),
        ("1.1", NormalizationLimits()),
        ("1.2", Normalization12Limits()),
    ],
)
def test_cli_and_api_policy_boundaries_and_regeneration(
    workspace, capfd, version, ceiling
):
    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
        api = normalize.normalize(
            case,
            pub.bundle_id,
            Normalization12Limits(**asdict(ceiling)),
            version=version,
        )
        default = normalize.normalize(case, pub.bundle_id, version=version)
    original = original_bytes(workspace, pub)
    command = [
        "normalize",
        "--case",
        str(workspace),
        pub.bundle_id,
        "--format",
        "json",
        "--normalized-version",
        version,
    ]
    assert cli.main([*command, "--limit-work", str(ceiling.work + 1)]) == cli.Exit.USAGE
    assert "config.limit_value" in capfd.readouterr().err
    assert cli.main([*command, "--limit-work", str(ceiling.work)]) == cli.Exit.COMPLETE
    published = SimpleNamespace(**json.loads(capfd.readouterr().out))
    assert (
        read_dataset(workspace, api)[0]
        == read_dataset(workspace, default)[0]
        == read_dataset(workspace, published)[0]
    )
    assert original_bytes(workspace, pub) == original


def test_volatile_spans(workspace, fixture_worker):  # noqa: F811
    from linvest.live_profile import LIVE

    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        out = normalize.normalize(case, pub.bundle_id, version="1.0")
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


def test_normalized_post_rename_failure_keeps_complete_visible_product(
    workspace, monkeypatch
):
    from linvest import storage
    from linvest.replay import ReplayPublicationError

    rename = storage.rename_new

    def move(*args):
        rename(*args)
        raise OSError(errno.EIO, "injected after rename")

    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
        originals = original_bytes(workspace, pub)
        prior = normalize.normalize(case, pub.bundle_id)
        before, _ = read_dataset(workspace, prior)
        with monkeypatch.context() as patch:
            patch.setattr(storage, "rename_new", move)
            with pytest.raises(
                ReplayPublicationError, match="publication.visible_sync_unconfirmed"
            ) as caught:
                normalize.normalize(case, pub.bundle_id)
        visible = caught.value.result
        assert visible.disposition == "visible_sync_unconfirmed"
        assert {p.name for p in (workspace / "analyses").iterdir()} == {
            prior.analysis_id,
            visible.analysis_id,
        }
        retry = normalize.normalize(case, pub.bundle_id)
    assert read_dataset(workspace, visible)[0] == before
    assert read_dataset(workspace, prior)[0] == before
    assert read_dataset(workspace, retry)[0] == before
    assert original_bytes(workspace, pub) == originals


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("permission_denied", "unavailable"),
        ("", "empty"),
        ("malformed_input", "malformed"),
    ],
)
def test_zero_byte_source_has_no_fabricated_support(snapshot, reason, expected):
    from linvest.normal_sources import SourceRecord

    ds = normalize._Dataset(snapshot, Budget(DEFAULT_LIMITS))
    for parser in set(PARSERS.values()):
        assert ds.parse(
            SourceRecord("example", "example", Extent("s", 0, 0), reason), parser, 0
        ) == ("malformed" if not reason and not parser.lines else expected)
    assert ds.observations == []
    assert (
        len(ds.diagnostics)
        == {"permission_denied": 0, "": 3, "malformed_input": 5}[reason]
    )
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
    (record,) = normalize.records(snapshot, art)
    parser = normalize.selected_parser(art, record, PARSERS)
    with pytest.raises(Rejected, match=code):
        ds.consume(record, parser)


def original_bytes(workspace, pub):
    bundle = workspace / "bundles" / pub.bundle_id
    return {
        p.relative_to(bundle): p.read_bytes() for p in bundle.rglob("*") if p.is_file()
    }


@pytest.mark.parametrize(
    "damage,code",
    [
        ("kind", "normalization.kind"),
        ("extra_field", "schema.invalid"),
        ("missing_ref", "schema.invalid"),
        ("source_index", "normalization.source_index"),
        ("duplicate", "normalization.observation_id"),
        ("observation_id", "normalization.observation_id"),
        ("source_ref", "normalization.source"),
        ("source_missing", "normalization.source"),
        ("row_ref", "reference.range"),
        ("field_ref", "reference.range"),
        ("field_value", "normalization.field"),
        ("parser", "normalization.source"),
        ("parser_digest", "normalization.binding"),
        ("artifact_id", "normalization.binding"),
        ("artifact_sensitivity", "normalization.binding"),
        ("sensitivity", "schema.invalid"),
        ("manifest", "normalization.binding"),
    ],
)
def test_runtime_contract_blocks_publication(workspace, monkeypatch, damage, code):
    build = normalize._payload

    def broken(*args):
        result = build(*args)
        row = result["observations"][0]
        field = row["fields"]["os_id"]
        source = result["sources"][row["source_index"]]
        match damage:
            case "kind":
                row.update(kind="host.boot", fields={"boot_id": field})
            case "extra_field":
                row["fields"]["other"] = field
            case "missing_ref":
                field["raw_ref"] = None
            case "source_index":
                row["source_index"] = len(result["sources"])
            case "duplicate":
                result["observations"].append(row)
            case "observation_id":
                row["observation_id"] = "0" * 64
            case "source_ref":
                source["payload"]["offset"] += 1
            case "source_missing":
                result["sources"].pop()
            case "row_ref":
                row["raw_ref"]["length"] += 1
            case "field_ref":
                field["raw_ref"]["artifact_id"] = "n"
            case "field_value":
                field["value"] = "unsubstantiated"
            case "parser":
                source["parser_id"] = "linux.boot"
            case "parser_digest":
                result["parsers"][0]["component"]["sha256"] = "0" * 64
            case "artifact_id":
                result["artifacts"][0]["artifact_id"] = "other"
            case "artifact_sensitivity":
                result["artifacts"][0]["sensitivity"] = "restricted"
            case "sensitivity":
                result["sensitivity"] = "synthetic"
            case "manifest":
                result["manifest_sha256"] = "0" * 64
        return result

    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
        first = normalize.normalize(case, pub.bundle_id)
        before = original_bytes(workspace, pub)
        output, _ = read_dataset(workspace, first)
        monkeypatch.setattr(normalize, "_payload", broken)
        with pytest.raises(Rejected, match=code):
            normalize.normalize(case, pub.bundle_id)
    assert [p.name for p in (workspace / "analyses").iterdir()] == [first.analysis_id]
    assert read_dataset(workspace, first)[0] == output
    assert original_bytes(workspace, pub) == before


@pytest.mark.parametrize(
    "damage",
    [
        "duplicate",
        "unexpected",
        "missing",
        "wrong_type",
        "bool_value",
        "bool_offset",
        "negative_offset",
        "negative_length",
        "out_of_range",
        "no_bytes",
        "value_reason",
        "false_invalid",
        "wrong_kind",
        "wrong_value",
        "not_a_tuple",
    ],
)
def test_parser_contract_isolates_invalid_rows(
    workspace,
    synthetic_dispatch,  # noqa: F811
    system_tree,  # noqa: F811
    monkeypatch,
    damage,
):
    from linvest.normal_parsers import Field

    parser = PARSERS["linvest.linux-system-observations", "1", "/etc/passwd"]

    def callback(raw, name):
        good = parser.parse(raw, name)
        if not raw.startswith(b"bad:"):
            return good
        field, uid, gid = good
        match damage:
            case "duplicate":
                return field, uid, uid
            case "unexpected":
                return field, uid, replace(gid, name="other")
            case "missing":
                return field, uid
            case "wrong_type":
                gid = replace(gid, value="17")
            case "bool_value":
                gid = replace(gid, value=True)
            case "bool_offset":
                gid = replace(gid, offset=True)
            case "negative_offset":
                gid = replace(gid, offset=-1)
            case "negative_length":
                gid = replace(gid, length=-1)
            case "out_of_range":
                gid = replace(gid, length=len(raw))
            case "no_bytes":
                gid = replace(gid, length=0)
            case "value_reason":
                gid = replace(gid, issue="absent")
            case "false_invalid":
                gid = replace(gid, value=None, issue="invalid_integer")
            case "wrong_kind":
                return (Field("os_id", "bad", 0, 3),)
            case "wrong_value":
                gid = replace(gid, value=99)
            case "not_a_tuple":
                return list(good)
        return field, uid, gid

    (system_tree / "etc/passwd").write_bytes(
        b"good:x:1:17::/:/bin/sh\nbad:x:1:17::/:/bin/sh\n"
    )
    monkeypatch.setattr(
        normalize,
        "PARSERS",
        registry(
            (set(PARSERS.values()) - {parser}) | {replace(parser, parse=callback)}
        ),
    )
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = normalize.normalize(case, pub.bundle_id, version="1.0")
    snapshot = admitted(workspace, pub).snapshot
    _, result = read_dataset(workspace, out)
    obs = result["observations"]
    assert len(obs) == 1 and obs[0]["fields"]["name"]["value"] == "good"
    diag = [
        d for d in result["diagnostics"] if d["source_index"] == obs[0]["source_index"]
    ]
    assert len(diag) == 1 and diag[0]["reason"] == "parser_contract"
    assert bytes(snapshot.resolve(**diag[0]["raw_ref"])) == b"bad:x:1:17::/:/bin/sh"
    assert result["sources"][diag[0]["source_index"]]["status"] == "partial"


@pytest.mark.parametrize(
    "failure,expected",
    [
        (ValueError("private error"), "parser_failed"),
        (Rejected("private.error", "private location"), "parser_failed"),
        (Rejected("limit.work", "private location"), "limit.work"),
        (Rejected("limit.time", "private location"), "limit.time"),
        (MemoryError("private memory"), "limit.memory"),
    ],
)
def test_parser_failure_codes_in_cli(workspace, monkeypatch, capfd, failure, expected):
    parser = PARSERS["fixture.static", "1.0", "fixture-static"]

    def fail(raw, name):
        raise failure

    monkeypatch.setattr(
        normalize,
        "PARSERS",
        registry((set(PARSERS.values()) - {parser}) | {replace(parser, parse=fail)}),
    )
    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
    code = cli.main(
        ["normalize", "--case", str(workspace), pub.bundle_id, "--format", "json"]
    )
    output = capfd.readouterr().out
    assert "private" not in output
    if expected == "parser_failed":
        assert code == 0
        _, result = read_dataset(workspace, SimpleNamespace(**json.loads(output)))
        assert [d["reason"] for d in result["diagnostics"]] == [expected]
        assert result["sources"][-1]["status"] == "failed"
    else:
        assert code == 3 and expected in output
        assert not (workspace / "analyses").exists()


@pytest.mark.parametrize(
    "fault",
    ["none", "short_lf", "short_unterminated", "growth", "truncation", "replacement"],
)
def test_passwd_record_boundaries(
    workspace,
    system_tree,  # noqa: F811
    synthetic_dispatch,  # noqa: F811
    monkeypatch,
    fault,
):
    import errno

    path = system_tree / "etc/passwd"
    line = b"demo:x:1:2::/:/bin/sh"
    tail = b"more:x:3:4::/:/bin/sh"
    content = line if fault == "none" else line + b"\n" + tail
    path.write_bytes(content)
    inode = path.stat().st_ino
    pread = os.pread
    calls = 0

    def read(fd, length, offset):
        nonlocal calls
        if os.fstat(fd).st_ino == inode:
            calls += 1
            if fault.startswith("short"):
                if calls > 1:
                    raise OSError(errno.EIO, "synthetic short read")
                length = (
                    len(line)
                    + 1
                    + (len(tail) - 2 if fault == "short_unterminated" else 0)
                )
            elif calls == 1 and fault == "growth":
                with path.open("ab") as file:
                    file.write(b"extra")
            elif calls == 1 and fault == "truncation":
                path.write_bytes(line + b"\n")
            elif calls == 1 and fault == "replacement":
                path.rename(path.with_suffix(".old"))
                path.write_bytes(b"replacement:x:3:4::/:/bin/zsh\n")
        return pread(fd, length, offset)

    monkeypatch.setattr(os, "pread", read)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = normalize.normalize(case, pub.bundle_id)
    snapshot = admitted(workspace, pub).snapshot
    _, result = read_dataset(workspace, out)
    rows = [row for row in result["observations"] if row["kind"] == "account.local"]
    assert [bytes(snapshot.resolve(**row["raw_ref"])) for row in rows] == [line]
    index = rows[0]["source_index"]
    source = result["sources"][index]
    assert source["file_offset"] == 0 and source["open_size"] == len(content)
    assert source["status"] == ("parsed" if fault == "none" else "partial")
    assert source["reason"] == (
        ""
        if fault == "none"
        else "read_error"
        if fault.startswith("short")
        else "source_changed"
    )
    diagnostics = [d for d in result["diagnostics"] if d["source_index"] == index]
    if fault in ("short_unterminated", "growth", "replacement"):
        expected = tail[:-2] if fault == "short_unterminated" else tail
        assert len(diagnostics) == 1 and diagnostics[0]["reason"] == "incomplete_line"
        assert bytes(snapshot.resolve(**diagnostics[0]["raw_ref"])) == expected
    else:
        assert not diagnostics


@pytest.mark.parametrize("partial", [False, True])
def test_suffix_timestamp_evidence(
    workspace,
    system_tree,  # noqa: F811
    synthetic_dispatch,  # noqa: F811
    monkeypatch,
    partial,
):
    import errno

    from linvest.system_policy import LOG_BYTES

    path = system_tree / "var/log/auth.log"
    first = b"Dec  9 00:00:00 ambiguous\n"
    body = b"Dec  9 01:02:03 observed"
    prefix = b"cut"
    content = prefix + first + body + b"x" * (LOG_BYTES - len(first) - len(body))
    if not partial:
        # Use the record ceiling to start after an available LF outside the retained suffix.
        content = first * 4 + body + b"\n" + (body + b"\n") * 254 + body
    path.write_bytes(content)
    inode = path.stat().st_ino
    pread = os.pread
    calls = 0

    def read(fd, length, offset):
        nonlocal calls
        if os.fstat(fd).st_ino == inode and partial:
            calls += 1
            if calls > 1:
                raise OSError(errno.EIO, "synthetic short read")
            length = len(first + body)
        return pread(fd, length, offset)

    monkeypatch.setattr(os, "pread", read)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = normalize.normalize(case, pub.bundle_id)
    snapshot = admitted(workspace, pub).snapshot
    _, result = read_dataset(workspace, out)
    index = next(
        i for i, s in enumerate(result["sources"]) if s["name"] == "/var/log/auth.log"
    )
    source = result["sources"][index]
    assert source["file_offset"] == (len(prefix) if partial else len(first) * 4)
    assert source["status"] == "partial"
    assert source["reason"] == ("read_error" if partial else "")
    rows = [r for r in result["observations"] if r["source_index"] == index]
    assert len(rows) == (1 if partial else 255)
    for row in rows:
        assert bytes(snapshot.resolve(**row["raw_ref"])) == body
        claim = row["fields"]["local_month_day_time"]
        assert bytes(snapshot.resolve(**claim["raw_ref"])) == b"Dec  9 01:02:03"
    diagnostics = [d for d in result["diagnostics"] if d["source_index"] == index]
    assert [d["reason"] for d in diagnostics] == ["incomplete_line"] * (
        2 if partial else 1
    )
    assert bytes(snapshot.resolve(**diagnostics[0]["raw_ref"])) == (
        first[:-1] if partial else body
    )
    if partial:
        assert bytes(snapshot.resolve(**diagnostics[1]["raw_ref"])) == body


@pytest.mark.parametrize("key", ["boot.id", "stat.before"])
def test_volatile_scalar_with_acquisition_failure(
    workspace,
    fixture_worker,  # noqa: F811
    monkeypatch,
    key,
):
    from linvest import supervision
    from linvest.live_framing import encode, source_claim
    from linvest.live_profile import LIVE
    from linvest.live_sources import Record, Value

    dispatch = supervision.supervise_stream

    def inject(inv, budget, deadline, admit, observe, cancelled, **settings):
        from linvest.live_framing import spans

        reasons = set()

        def limited(claim, chunks):
            frames = list(spans(b"".join(chunks)))
            modified = [
                Record(
                    f.name,
                    Value(
                        bytes(f.data),
                        "read_error" if f.name.rsplit("/", 1)[-1] == key else f.reason,
                    ),
                    f.start,
                    f.end,
                    f.mono,
                    f.until,
                )
                for f in frames
            ]
            data = encode(modified)
            claim = source_claim(claim["scope"], claim["batch"], data)
            reasons.update(claim["issues"])
            admit(claim, (data,))

        def scope(row):
            if reasons:
                row["reasons"] = sorted(set(row["reasons"]) | reasons)
                reasons.clear()
            observe(row)

        return dispatch(inv, budget, deadline, limited, scope, cancelled, **settings)

    monkeypatch.setattr(supervision, "supervise_stream", inject)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=LIVE)
        out = normalize.normalize(case, pub.bundle_id)
    snapshot = admitted(workspace, pub).snapshot
    _, result = read_dataset(workspace, out)
    index = next(
        i
        for i, source in enumerate(result["sources"])
        if source["selector"] == key and source["payload"]["length"]
    )
    source = result["sources"][index]
    assert source["reason"] == "read_error" and source["status"] == "partial"
    assert not any(r["source_index"] == index for r in result["observations"])
    diagnostic = next(r for r in result["diagnostics"] if r["source_index"] == index)
    assert diagnostic["reason"] == "incomplete_record"
    assert bytes(snapshot.resolve(**diagnostic["raw_ref"])) == bytes(
        snapshot.resolve(**source["payload"])
    )


@pytest.mark.parametrize("journal_available", [True, False])
def test_system_source_types_and_dispatch(
    workspace,
    system_tree,  # noqa: F811
    synthetic_dispatch,  # noqa: F811
    monkeypatch,
    journal_available,
):
    from linvest import supervision
    from linvest import system_policy as policy
    from linvest.live_framing import encode
    from linvest.live_sources import Record, Value

    # A directory at a configured file path must remain a type mismatch.
    passwd = system_tree / "etc/passwd"
    passwd.unlink()
    passwd.mkdir()
    (system_tree / "var/log/auth.log").unlink()
    (system_tree / "etc/systemd/system/example.service.d/other.conf").write_bytes(
        b"Other=1"
    )
    stat_parser = PARSERS["fixture.static", "1.0", "fixture-static"]
    guard = replace(
        stat_parser,
        identifier="guard",
        format=policy.SOURCE_FORMAT,
        format_version="1",
        selectors=(
            "/etc/cron.hourly",
            "/etc/cron.hourly::metadata",
            "/lib",
            "/etc/systemd/system::unit-link",
        ),
        source_type="regular_file",
        parse=forbid,
    )
    monkeypatch.setattr(normalize, "PARSERS", registry((*set(PARSERS.values()), guard)))

    values = (
        (Value(policy.RESULT.pack(1, 0)), Value(b"stdout\n"), Value(b"stderr\n"))
        if journal_available
        else (Value(b"", "permission_denied"), Value(b""), Value(b""))
    )

    def dispatch(inv, budget, deadline, admit, observe, cancelled, **settings):
        if inv.collector.slot != "system-auth":
            return synthetic_dispatch(
                inv, budget, deadline, admit, observe, cancelled, **settings
            )
        from test_system import collect

        data, claim = collect(system_tree, "auth-files")
        admit(claim, (data,))
        observe({"scope": "auth-files", "reasons": claim["issues"]})
        data = encode(
            [
                Record(name, value, 1, 2, 1, 2)
                for name, value in zip(
                    ("result", "stdout", "stderr"), values, strict=True
                )
            ],
            magic=policy.MAGIC,
        )
        claim = policy.source_claim("auth-journal", data)
        if claim["usable"]:
            admit(claim, (data,))
        observe({"scope": "auth-journal", "reasons": claim["issues"]})
        return {"status": "success"}

    monkeypatch.setattr(supervision, "supervise_stream", dispatch)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = normalize.normalize(case, pub.bundle_id, version="1.0")
    snapshot = admitted(workspace, pub).snapshot
    _, dataset = read_dataset(workspace, out)
    assert dataset["observations"] == []
    sources = dataset["sources"]
    indexed = {(s["payload"]["artifact_id"], s["metadata_offset"]): s for s in sources}
    by_selector = {s["selector"]: s for s in sources}
    for selector, source_type, status in (
        ("/etc/passwd", "unavailable", "unavailable"),
        ("/var/log/auth.log", "unavailable", "unavailable"),
        ("/var/log/secure", "regular_file", "empty"),
        ("/etc/cron.hourly", "directory_membership", "unsupported"),
        ("/etc/cron.hourly::metadata", "metadata_only", "unsupported"),
        ("/etc/systemd/system::unit-link", "symlink_target", "unsupported"),
        ("/lib", "symlink_target", "unsupported"),
    ):
        row = by_selector[selector]
        assert (row["source_type"], row["status"]) == (source_type, status)
        assert row["parser_id"] is None or selector == "/var/log/secure"
    if journal_available:
        for name, value in zip(("result", "stdout", "stderr"), values, strict=True):
            row = by_selector[name]
            assert row["source_type"] == "journal_" + name
            assert not row["reason"]
            assert bytes(snapshot.resolve(**row["payload"])) == value.data
    else:
        assert by_selector.keys().isdisjoint(("result", "stdout", "stderr"))
        journal = next(
            row for row in dataset["coverage"] if row["scope_id"] == "auth-journal"
        )
        assert journal["coverage"] == "unavailable" and not journal["has_artifact"]
        assert "permission_denied" in journal["reasons"]
    nested = []
    for row in sources:
        aid = row["payload"]["artifact_id"]
        if row["selection"] != "member" or row["name"] != "/etc/systemd/system":
            continue
        assert row["source_type"] == "regular_file" and row["status"] == "unsupported"
        assert row["selector"] == "/etc/systemd/system::member"
        parent = indexed[aid, row["parent_metadata_offset"]]
        assert parent["selection"] == "drop-in"
        root = indexed[aid, parent["parent_metadata_offset"]]
        assert root["name"] == "/etc/systemd/system" and root["name_bytes"] == 0

        def name_bytes(record, artifact_id=aid):
            return bytes(
                snapshot.resolve(
                    artifact_id,
                    record["payload"]["offset"] - record["name_bytes"],
                    record["name_bytes"],
                )
            )

        nested.append(
            (
                name_bytes(parent),
                name_bytes(row),
                bytes(snapshot.resolve(**row["payload"])),
            )
        )
    assert sorted(nested) == [
        (b"example.service.d", b"other.conf", b"Other=1"),
        (b"example.service.d", b"override.conf", b"[Service]\nNice=1\n"),
    ]


def measured_normalize(case, pub, monkeypatch, limits=DEFAULT_LIMITS, *, trace=True):
    budget = Budget(limits)
    measure = os.environ.get("LINVEST_MEASURE_NORMALIZE") == "1"
    costs = {}
    with monkeypatch.context() as patch:
        patch.setattr(normalize, "Budget", lambda _: budget)
        if measure:
            for name in (
                "check_canonical_values",
                "validate_schema",
                "validate_payload",
            ):
                function = getattr(normalize, name)

                def inspect(*args, name=name, function=function):
                    before = budget.remaining
                    try:
                        value = function(*args)
                        if name == "check_canonical_values":
                            costs["schema_nodes"] = value
                        return value
                    finally:
                        costs[name] = before - budget.remaining

                patch.setattr(normalize, name, inspect)
            if trace:
                tracemalloc.start()
        started = time.monotonic()
        try:
            result = normalize.normalize(case, pub.bundle_id, limits)
        finally:
            if measure:
                elapsed = time.monotonic() - started
                peak = tracemalloc.get_traced_memory()[1] if trace else None
                if trace:
                    tracemalloc.stop()
                print(
                    "normalization cost",
                    limits.work - budget.remaining,
                    costs,
                    elapsed,
                    peak,
                )
    return result


def test_normalization_capacity(
    workspace,
    system_tree,  # noqa: F811
    synthetic_dispatch,  # noqa: F811
    monkeypatch,
):
    path = system_tree / "etc/passwd"
    # Output-heavy in bytes, small in nodes. The second line individually fits.
    long_line = b"\xc3\xa9" * 1600 + b":x:1:2::/:/bin/sh\n"
    with opened(workspace) as case:
        path.write_bytes(long_line * 19)
        heavy = persistence.capture_stream(case, "b" * 32, profile=SYSTEM)
        with pytest.raises(Rejected, match="limit.metadata"):
            measured_normalize(case, heavy, monkeypatch, Limits(metadata_bytes=65_536))

        path.write_bytes(b"a:x:1:2::/:/x\n" * 400)
        valid = persistence.capture_stream(case, "c" * 32, profile=SYSTEM)
        out = measured_normalize(case, valid, monkeypatch)
        wire, result = read_dataset(workspace, out)
        assert len(result["observations"]) == 400
        assert 150_000 < len(wire) < DEFAULT_LIMITS.metadata_bytes
        print("400 accounts", valid.logical_bytes, len(result["sources"]), len(wire))
        before = original_bytes(workspace, valid)
        for limits, reason in (
            (Limits(metadata_bytes=96_000), "limit.metadata"),
            (Limits(nodes=5_000), "limit.nodes"),
            (Limits(records=438), "limit.records"),
            (Limits(references=1_638), "limit.references"),
            (Limits(work=36_000), "limit.work"),
        ):
            with pytest.raises(Rejected, match=reason):
                measured_normalize(case, valid, monkeypatch, limits)

        later = set()
        for count, stage in ((640, "e"), (700, "f")):
            path.write_bytes(b"a:x:1:2::/:/x\n" * count)
            sized = persistence.capture_stream(case, stage * 32, profile=SYSTEM)
            print("account count", count, sized.logical_bytes)
            sized_out = measured_normalize(case, sized, monkeypatch, trace=False)
            later.add(sized_out.analysis_id)
            sized_wire, sized_payload = read_dataset(workspace, sized_out)
            assert len(sized_payload["observations"]) == count
            print("account output", len(sized_wire))
            if count == 700:
                with pytest.raises(Rejected, match="limit.work"):
                    measured_normalize(
                        case, sized, monkeypatch, Limits(work=75_000), trace=False
                    )

        path.write_bytes(b"a:x:1:2::/:/x\n" * 2008)
        large = persistence.capture_stream(case, "d" * 32, profile=SYSTEM)
        large_before = original_bytes(workspace, large)
        with pytest.raises(Rejected, match="limit.metadata"):
            measured_normalize(case, large, monkeypatch)

    assert {p.name for p in (workspace / "analyses").iterdir()} == later | {
        out.analysis_id
    }
    assert read_dataset(workspace, out)[0] == wire
    assert original_bytes(workspace, valid) == before
    assert original_bytes(workspace, large) == large_before


def test_high_density_normalization(workspace, system_tree, synthetic_dispatch):  # noqa: F811
    account = b"dense:x:0001:2::/:/x"
    auth = b"Dec  9 12:34:56"
    (system_tree / "etc/passwd").write_bytes((account + b"\n") * 960)
    (system_tree / "var/log/auth.log").write_bytes((auth + b" synthetic\n") * 16)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = normalize.normalize(case, pub.bundle_id)
    _, data = read_dataset(workspace, out)
    snapshot = admitted(workspace, pub).snapshot
    assert Counter(row["kind"] for row in data["observations"]) == {
        "account.local": 960,
        "authentication.local_time": 16,
    }
    expected = {
        "name": b"dense",
        "uid": b"0001",
        "gid": b"2",
        "local_month_day_time": auth,
    }
    for row in data["observations"]:
        ref = row["raw_ref"]
        assert bytes(snapshot.resolve(**ref)) in (account, auth + b" synthetic")
        assert (
            data["sources"][row["source_index"]]["payload"]["artifact_id"]
            == ref["artifact_id"]
        )
        for name, field in row["fields"].items():
            if field["raw_ref"] is not None:
                assert bytes(snapshot.resolve(**field["raw_ref"])) == expected[name]


def test_maximum_system_frames(workspace, maximum_system, monkeypatch):  # noqa: F811
    from linvest import supervision
    from linvest import system_policy as policy

    def dispatch(inv, budget, deadline, admit, observe, cancelled, **settings):
        for scope in policy.SLOTS.get(inv.collector.slot, ()):
            data, claim = maximum_system[scope]
            admit(claim, (data[i : i + 16384] for i in range(0, len(data), 16384)))
            observe({"scope": scope, "reasons": claim["issues"]})
        if inv.collector.slot not in policy.SLOTS:
            raise supervision.WorkerFailure("worker_failed")
        return {"status": "success"}

    monkeypatch.setattr(supervision, "supervise_stream", dispatch)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = measured_normalize(case, pub, monkeypatch)
    wire, result = read_dataset(workspace, out)
    assert len(result["sources"]) == policy.MAX_NEW_RECORDS
    assert not result["observations"]
    print("maximum system frames", pub.logical_bytes, len(wire))


def test_empty_original_capacity(workspace, monkeypatch):
    from linvest import live_sources, supervision
    from linvest import system_policy as policy

    def dispatch(inv, budget, deadline, admit, observe, cancelled, **settings):
        scopes = (
            policy.SLOTS.get(inv.collector.slot)
            or live_sources.SCOPES[inv.collector.slot]
        )
        for scope in scopes:
            observe({"scope": scope, "reasons": ["source_absent"]})
        return {"status": "success"}

    monkeypatch.setattr(supervision, "supervise_stream", dispatch)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = measured_normalize(case, pub, monkeypatch)
    wire, result = read_dataset(workspace, out)
    assert pub.logical_bytes == 0 and result["sources"] == result["observations"] == []
    assert all(row["coverage"] == "unavailable" for row in result["coverage"])
    print("empty original", len(wire))


def test_schema_validation_deadline_prevents_publication(workspace, monkeypatch):
    from linvest import contract

    original_validator = contract.validator

    def expire(kind):
        if kind == "normalized":
            budget.deadline = 0
        return original_validator(kind)

    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
        prior = normalize.normalize(case, pub.bundle_id)
        original = original_bytes(workspace, pub)
        previous, _ = read_dataset(workspace, prior)
        budget = Budget(DEFAULT_LIMITS)
        monkeypatch.setattr(normalize, "Budget", lambda _: budget)
        monkeypatch.setattr(contract, "validator", expire)
        with pytest.raises(Rejected, match="limit.time"):
            normalize.normalize(case, pub.bundle_id)
    assert [p.name for p in (workspace / "analyses").iterdir()] == [prior.analysis_id]
    assert read_dataset(workspace, prior)[0] == previous
    assert original_bytes(workspace, pub) == original


@pytest.mark.parametrize(
    "stage",
    [
        "verified",
        "_sources",
        "parse",
        "append",
        "_wire",
        "validate_payload",
        "write_all",
    ],
)
def test_shared_exhaustion_preserves_outputs_and_allows_retry(
    workspace, monkeypatch, stage
):
    from linvest import storage

    owner = (
        normalize._Dataset
        if stage in ("parse", "append")
        else storage
        if stage == "write_all"
        else normalize
    )
    phase = getattr(owner, stage)
    reached = False

    def exhaust(*args, **kwargs):
        nonlocal reached
        reached = True
        if stage == "write_all":
            # Persist a prefix in the private candidate before the next write exhausts.
            os.write(args[0], args[1][:17])
        budget.remaining = 0
        return phase(*args, **kwargs)

    with opened(workspace) as case:
        pub = persistence.capture(case, STAGE)
        original = original_bytes(workspace, pub)
        prior = normalize.normalize(case, pub.bundle_id)
        previous, _ = read_dataset(workspace, prior)
        budget = Budget(DEFAULT_LIMITS)
        with monkeypatch.context() as patch:
            patch.setattr(normalize, "Budget", lambda _: budget)
            patch.setattr(owner, stage, exhaust)
            with pytest.raises(Rejected, match="limit.work"):
                normalize.normalize(case, pub.bundle_id)
        assert reached
        assert [p.name for p in (workspace / "analyses").iterdir()] == [
            prior.analysis_id
        ]
        retry = normalize.normalize(case, pub.bundle_id)
    assert original_bytes(workspace, pub) == original
    assert (
        read_dataset(workspace, prior)[0]
        == read_dataset(workspace, retry)[0]
        == previous
    )
