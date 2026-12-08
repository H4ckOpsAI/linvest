import copy
import hashlib
import json

import pytest
from conftest import FIXTURES

from linvest import Limits, deterministic_bytes, validate_analysis

MANIFEST = "3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1"


def test_reference_capture_and_golden_replay(case):
    result = case.verify(expected_manifest_sha256=MANIFEST)
    assert (
        result.disposition,
        result.structure,
        result.integrity,
        result.capture_state,
        result.authenticity_reference,
        result.manifest_sha256,
    ) == ("valid_complete", "valid", "verified", "complete", "matched", MANIFEST)
    assert result.coverage[0].attempt_status == "skipped"
    assert result.physical_bytes == result.logical_bytes == 82
    assert [
        (s.slot_id, s.attempt_id, s.coverage, s.reasons) for s in result.coverage
    ] == [
        ("auth", "aa", "unavailable", ("permission_denied",)),
        ("process", "ap", "complete", ()),
        ("socket", "an", "complete", ()),
        ("static", "as", "complete", ()),
    ]
    snap = result.snapshot
    assert snap.resolve("p", 0, 31) == b"41 900 77 6001 /tmp/demo-agent\n"
    assert snap.resolve("n", 0, 34) == b"77 6001 tcp 127.0.0.1 4444 LISTEN\n"
    assert snap.resolve("s", 0, 17) == b"ID=fixture-linux\n"
    assert (
        validate_analysis(snap, (FIXTURES / "analysis.json").read_bytes()).disposition
        == "valid"
    )
    p = case.analysis["payload"]
    assert [
        (r["record_id"], r["raw_refs"][0]["artifact_id"]) for r in p["records"]
    ] == [("rp", "p"), ("rn", "n"), ("rs", "s")]
    assert [e["entity_id"] for e in p["entities"]] == ["ep", "en", "eh"]
    assert [e["relationship_id"] for e in p["relationships"]] == ["e1"]
    assert [(r["evaluation_id"], r["outcome"]) for r in p["evaluations"]] == [
        ("ev1", "matched"),
        ("ev2", "not_evaluated"),
    ]
    assert [(f["finding_id"], f["severity"], f["strength"]) for f in p["findings"]] == [
        ("f1", "medium", "direct")
    ]
    assert deterministic_bytes(p) == (FIXTURES / "payload.golden.json").read_bytes()
    assert (
        hashlib.sha256(deterministic_bytes(p)).hexdigest()
        == "feecb37c4bad4c41bdd8c07ad623620c761decc6b968b6f4024c2b186539970a"
    )


def test_incomplete_replay(case):
    case.manifest["attempts"].pop()
    case.manifest.update(state="incomplete", reasons=["interrupted"])
    case.save()
    result = case.verify()
    assert result.disposition == "valid_incomplete"
    auth = result.coverage[0]
    assert (auth.slot_id, auth.attempt_id, auth.coverage, auth.reasons) == (
        "auth",
        None,
        "unknown",
        ("interrupted",),
    )
    case.analysis["manifest_sha256"] = result.manifest_sha256
    gap = case.analysis["payload"]["evaluations"][1]
    gap["requirements"][0]["scope_ref"]["attempt_id"] = None
    gap["reasons"] = ["insufficient_coverage", "interrupted"]
    assert (
        validate_analysis(
            result.snapshot, json.dumps(case.analysis).encode()
        ).disposition
        == "valid"
    )


def test_shared_objects_separate_provenance(case):
    m = case.manifest
    original = m["attempts"][2]
    m["attempts"].append(dict(copy.deepcopy(original), attempt_id="as2", retry_of="as"))
    m["artifacts"].append(
        dict(
            m["artifacts"][2],
            artifact_id="s2",
            attempt_id="as2",
            source="other-locator",
        )
    )
    case.save()
    result = case.verify()
    assert result.disposition == "valid_complete"
    assert (result.physical_bytes, result.logical_bytes) == (82, 99)
    assert len(result.snapshot.objects) == 3
    assert result.snapshot.resolve("s2", 0, 17) == result.snapshot.resolve("s", 0, 17)
    a = case.analysis
    a["manifest_sha256"] = result.manifest_sha256
    second = copy.deepcopy(a["payload"]["records"][-1])
    second.update(
        record_id="rs2", raw_refs=[{"artifact_id": "s2", "offset": 0, "length": 17}]
    )
    a["payload"]["records"].append(second)
    assert (
        validate_analysis(result.snapshot, json.dumps(a).encode()).disposition
        == "valid"
    )
    assert (
        case.verify(limits=Limits(logical_bytes=98)).diagnostics[0].code
        == "limit.logical"
    )
    m["artifacts"][-1]["length"] += 1
    case.save()
    assert case.verify().diagnostics[0].code == "integrity.shared_length"


def test_successful_empty(case):
    old = case.blob(2)
    empty = hashlib.sha256(b"").hexdigest()
    (old.parent / empty).write_bytes(b"")
    old.unlink()
    case.manifest["artifacts"][2].update(
        length=0, path="raw/sha256/" + empty, sha256=empty
    )
    case.manifest["attempts"][2]["scopes"][0]["observed"][0]["count"] = 0
    case.save()
    result = case.verify()
    assert result.disposition == "valid_complete"
    assert result.snapshot.resolve("s", 0, 0) == b""
    assert result.coverage[3].coverage == "complete"

    case.analysis["manifest_sha256"] = result.manifest_sha256
    payload = case.analysis["payload"]
    raw_refs = [{"artifact_id": "s", "offset": 0, "length": 0}]
    payload["records"][2].update(fields={"members": []}, raw_refs=raw_refs)
    payload["entities"][2]["attributes"] = {}
    payload["diagnostics"].append(
        {
            "code": "field_unknown",
            "scope_ref": {
                "slot_id": "static",
                "attempt_id": "as",
                "scope_id": "selected",
            },
            "raw_refs": raw_refs,
        }
    )
    assert (
        validate_analysis(
            result.snapshot, json.dumps(case.analysis).encode()
        ).disposition
        == "valid"
    )


@pytest.mark.parametrize(
    ("status", "coverage", "completeness", "expected"),
    [
        ("success", "partial", "complete", "valid_complete"),
        ("success", "complete", "truncated", "valid_complete"),
        ("failed", "complete", "complete", "valid_complete"),
        ("timed_out", "unknown", "complete", "valid_complete"),
        ("failed", "unknown", "unknown", "valid_complete"),
        ("failed", "unavailable", "complete", "semantic.unavailable_artifact"),
    ],
)
def test_scope_and_artifact_completeness_are_independent(
    case, status, coverage, completeness, expected
):
    attempt = case.manifest["attempts"][0]
    attempt.update(
        status=status,
        reasons={"failed": ["read_error"], "timed_out": ["time_limit"]}.get(status, []),
    )
    scope = attempt["scopes"][0]
    scope.update(
        coverage=coverage,
        reasons={
            "partial": ["byte_limit"],
            "unknown": ["source_changed"],
            "unavailable": ["read_error"],
        }.get(coverage, []),
    )
    if coverage == "unavailable":
        scope["observed"].clear()
    artifact = case.manifest["artifacts"][0]
    artifact.update(completeness=completeness)
    if completeness == "truncated":
        artifact.update(source_offset=0, reasons=["byte_limit"])
    elif completeness == "unknown":
        artifact.update(reasons=["source_changed"])
        scope["observed"].clear()
    case.save()
    result = case.verify()
    if expected == "valid_complete":
        assert result.disposition == expected
        assert (result.coverage[1].attempt_status, result.coverage[1].coverage) == (
            status,
            coverage,
        )
    else:
        assert result.diagnostics[0].code == expected


def test_unavailable_scope_can_retain_attempted_stderr(case):
    attempt = case.manifest["attempts"][0]
    attempt.update(status="failed", reasons=["permission_denied"])
    scope = attempt["scopes"][0]
    observed = scope["observed"]
    scope.update(coverage="unavailable", observed=[], reasons=["permission_denied"])
    data = b"fixture permission denied\n"
    digest = hashlib.sha256(data).hexdigest()
    old = case.blob()
    old.unlink()
    old.with_name(digest).write_bytes(data)
    case.manifest["artifacts"][0].update(
        sha256=digest,
        length=len(data),
        path="raw/sha256/" + digest,
        method="binary_stderr",
        method_metadata={
            "executable": "fixture",
            "arguments": [],
            "exit_disposition": "failed",
            "stream": "stderr",
        },
    )
    case.save()
    result = case.verify()
    assert result.disposition == "valid_complete"
    assert result.coverage[1].coverage == "unavailable"
    assert result.snapshot.resolve("p", 0, len(data)) == data
    case.analysis["manifest_sha256"] = result.manifest_sha256
    case.analysis["payload"]["records"][0]["raw_refs"][0]["length"] = len(data)
    case.analysis["payload"]["relationships"][0]["raw_refs"][0]["length"] = len(data)
    assert (
        validate_analysis(result.snapshot, json.dumps(case.analysis).encode())
        .diagnostics[0]
        .code
        == "analysis.coverage"
    )

    scope["observed"] = observed
    case.save()
    assert case.verify().diagnostics[0].code == "semantic.unavailable_extent"

    scope["observed"] = []
    attempt["status"] = "skipped"
    case.save()
    assert case.verify().diagnostics[0].code == "semantic.skipped_artifact"


def test_partial_retained_on_timeout(case):
    attempt = case.manifest["attempts"][0]
    attempt.update(status="timed_out", reasons=["time_limit"])
    attempt["scopes"][0].update(coverage="partial", reasons=["time_limit"])
    case.manifest["artifacts"][0].update(
        completeness="truncated", source_offset=0, reasons=["time_limit"]
    )
    case.save()
    result = case.verify()
    assert result.disposition == "valid_complete"
    assert result.coverage[1].coverage == "partial"
    a = case.analysis
    a["manifest_sha256"] = result.manifest_sha256
    assert (
        validate_analysis(result.snapshot, json.dumps(a).encode()).diagnostics[0].code
        == "analysis.coverage"
    )
    a["payload"]["evaluations"][0]["requirements"][0]["minimum"] = "partial"
    assert (
        validate_analysis(result.snapshot, json.dumps(a).encode()).disposition
        == "valid"
    )


@pytest.mark.parametrize(
    ("path", "value", "code"),
    [
        (("state",), "incomplete", "semantic.reason_missing"),
        (("attempts", 0, "slot_id"), "absent", "semantic.slot"),
        (("attempts", 0, "retry_of"), "ap", "semantic.retry"),
        (("attempts", 0, "retry_of"), "an", "semantic.retry"),
        (("attempts", 1, "retry_of"), "ap", "semantic.retry"),
        (
            ("attempts", 3, "scopes", 0, "scope_id"),
            "missing",
            "semantic.scope_membership",
        ),
        (("attempts", 3, "scopes", 0, "reasons"), [], "semantic.reason_missing"),
        (
            ("attempts", 3, "scopes", 0, "observed"),
            [{"count": 0}],
            "semantic.skipped_scope",
        ),
        (("attempts", 0, "scopes", 0, "observed"), [], "semantic.observed_extent"),
        (
            ("attempts", 0, "scopes", 0, "observed"),
            [{"count": 0}],
            "semantic.observed_extent",
        ),
        (
            ("attempts", 0, "scopes", 0, "coverage"),
            "partial",
            "semantic.reason_missing",
        ),
        (("attempts", 0, "scopes", 0, "observed", 0, "count"), -1, "schema.invalid"),
        (
            ("attempts", 3, "reasons"),
            ["tool_missing", "permission_denied"],
            "semantic.reason_order",
        ),
        (("attempts", 3, "reasons"), ["source_absent"] * 2, "semantic.reason_order"),
        (("artifacts", 0, "attempt_id"), "x", "semantic.attempt"),
        (("artifacts", 0, "attempt_id"), "aa", "semantic.skipped_artifact"),
        (("artifacts", 0, "scope_id"), "wrong", "semantic.artifact_scope"),
        (("artifacts", 0, "artifact_id"), "n", "semantic.duplicate_id"),
        (("artifacts", 0, "completeness"), "truncated", "semantic.reason_missing"),
        (("artifacts", 0, "length"), 30, "integrity.length"),
        (("artifacts", 0, "length"), True, "schema.invalid"),
        (("artifacts", 0, "method"), "binary_stdout", "semantic.stream"),
        (("plan", 0, "slot_id"), "auth", "semantic.duplicate_id"),
        (("attempts", 0, "attempt_id"), "an", "semantic.duplicate_id"),
        (("context", "limitations"), [], "semantic.context_limitation"),
        (("context", "ended_utc"), "2025-02-29T00:00:00Z", "schema.invalid"),
        (("context", "ended_utc"), "2000-01-01T00:00:00+00:00", "schema.invalid"),
        (("context", "duration_ns"), -1, "schema.invalid"),
        (("context", "duration_ns"), 2**63, "json.integer_range"),
        (("schema_version",), "2.0", "unsupported.version"),
        (("format_version",), "1.1", "unsupported.version"),
        (("required_features",), ["new"], "unsupported.feature"),
        (("artifacts", 0, "sensitivity"), "public", "schema.invalid"),
        (("bundle_id",), "alias", "semantic.bundle_name"),
        (("attempts", 3, "reasons"), ["made_up"], "schema.invalid"),
    ],
)
def test_manifest_rejection(case, path, value, code):
    target = case.manifest
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    case.save()
    out = case.verify()
    assert out.diagnostics[0].code == code
    assert out.disposition == (
        "unsupported" if code.startswith("unsupported.") else "invalid"
    )
    assert out.snapshot is None


def test_omitted_disposition(case):
    case.manifest["attempts"].pop()
    case.save()
    assert case.verify().diagnostics[0].code == "semantic.unattempted"


def test_manifest_reference_independent_of_consistency(case):
    case.manifest_path.write_bytes(case.manifest_path.read_bytes() + b"\n")
    result = case.verify(expected_manifest_sha256=MANIFEST)
    assert (result.disposition, result.integrity, result.authenticity_reference) == (
        "invalid",
        "verified",
        "mismatch",
    )
    assert result.snapshot is None
    assert case.verify().authenticity_reference == "not_supplied"


def test_documented_zero_artifact_example(case):
    from pathlib import Path

    spec = (Path(__file__).parents[1] / "docs/05_Evidence_Model.md").read_text()
    doc = json.loads(spec.split("```json\n", 1)[1].split("\n```", 1)[0])
    for blob in (case.root / "raw/sha256").iterdir():
        blob.unlink()
    case.manifest_path.write_text(json.dumps(doc))
    renamed = case.root.with_name(doc["bundle_id"])
    case.root.rename(renamed)
    case.root = renamed
    result = case.verify()
    assert result.disposition == "valid_complete"
    assert result.coverage[0].coverage == "unavailable"


def test_report_conformance_vector(snapshot):
    import re

    text = (FIXTURES / "report.golden.md").read_text(encoding="utf-8")
    refs = re.findall(r"([pns])\[(\d+),(\d+)\)", text)
    assert {aid for aid, _, _ in refs} == {"p", "n", "s"}
    for aid, start, end in refs:
        assert snapshot.resolve(aid, int(start), int(end) - int(start))
    assert all(
        value in text
        for value in [
            "f1",
            "ev1",
            "e1",
            "ev2",
            "fixture-linux",
            "127.0.0.1:4444",
            "permission_denied",
            "not_evaluated",
        ]
    )


def test_fixture_checksums_and_component_bindings(case):
    for line in (FIXTURES / "SHA256SUMS").read_text().splitlines():
        digest, path = line.split("  ")
        assert hashlib.sha256((FIXTURES / path).read_bytes()).hexdigest() == digest
    digest = hashlib.sha256((FIXTURES / "components.txt").read_bytes()).hexdigest()
    a = case.analysis
    assert all(
        c["sha256"] == digest
        for c in [
            a["engine"],
            a["normalizer"],
            a["correlator"],
            a["ruleset"],
            *a["parsers"],
        ]
    )
