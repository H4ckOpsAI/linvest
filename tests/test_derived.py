import copy
import hashlib
import json

import pytest

from linvest import Limits, deterministic_bytes, validate_analysis


@pytest.mark.parametrize(
    ("path", "value", "code"),
    [
        (("manifest_sha256",), "0" * 64, "analysis.binding"),
        (("bundle_id",), "alias", "analysis.binding"),
        (("derived_schema_version",), "2.0", "unsupported.version"),
        (("evidence_schema_version",), "1.1", "unsupported.version"),
        (("required_features",), ["new"], "unsupported.feature"),
        (("payload", "records", 0, "record_id"), "rn", "semantic.duplicate_id"),
        (("payload", "records", 0, "parser_id"), "no", "reference.parser"),
        (("payload", "records", 0, "raw_refs", 0, "offset"), 32, "reference.range"),
        (("payload", "findings", 0, "raw_refs", 0, "length"), 32, "reference.range"),
        (
            ("payload", "findings", 0, "raw_refs", 0, "artifact_id"),
            "x",
            "reference.artifact",
        ),
        (("payload", "entities", 0, "record_refs"), ["absent"], "reference.lineage"),
        (
            ("payload", "entities", 0, "identity", "capture_id"),
            "cap-other",
            "analysis.identity",
        ),
        (("payload", "entities", 0, "identity", "pid"), "41", "schema.invalid"),
        (
            ("payload", "entities", 0, "attributes", "path"),
            None,
            "analysis.field_reason",
        ),
        (("payload", "observables", 0, "subject"), "missing", "reference.subject"),
        (
            ("payload", "observables", 0, "record_refs"),
            ["rn"],
            "reference.subject_lineage",
        ),
        (("payload", "relationships", 0, "target_entity"), "eh", "reference.endpoint"),
        (
            ("payload", "relationships", 0, "raw_refs", 0),
            {"artifact_id": "s", "offset": 0, "length": 17},
            "reference.unsupported_extent",
        ),
        (
            ("payload", "evaluations", 0, "relationship_refs"),
            ["x"],
            "reference.lineage",
        ),
        (
            ("payload", "evaluations", 1, "requirements", 0, "scope_ref", "attempt_id"),
            None,
            "reference.scope",
        ),
        (("payload", "evaluations", 1, "outcome"), "not_matched", "analysis.coverage"),
        (
            ("payload", "evaluations", 1, "reasons"),
            ["insufficient_coverage"],
            "analysis.coverage",
        ),
        (("payload", "evaluations", 0, "predicates"), [], "analysis.match_support"),
        (
            ("payload", "findings", 0, "evaluation_id"),
            "ev2",
            "analysis.finding_evaluation",
        ),
        (
            ("payload", "findings", 0, "rule_version"),
            "2.0",
            "analysis.finding_identity",
        ),
        (("payload", "findings", 0, "subject"), "en", "analysis.finding_identity"),
        (("payload", "findings", 0, "relationship_refs"), ["x"], "reference.lineage"),
        (
            ("payload", "findings", 0, "guidance", 0, "finding_id"),
            "f2",
            "reference.guidance",
        ),
        (
            ("payload", "findings", 0, "guidance", 0, "raw_refs"),
            [{"artifact_id": "p", "offset": 0, "length": 1}],
            "reference.guidance",
        ),
        (("payload", "findings"), [], "analysis.missing_finding"),
    ],
)
def test_bad_analysis(case, snapshot, path, value, code):
    node = case.analysis
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    result = validate_analysis(snapshot, json.dumps(case.analysis).encode())
    assert result.diagnostics[0].code == code
    assert result.disposition == (
        "unsupported" if code.startswith("unsupported.") else "invalid"
    )
    assert case.verify().snapshot is not None


def test_aggregate_reference_and_byte_limits(case, snapshot):
    data = json.dumps(case.analysis).encode()
    # 82 parsed + 65 edge + 65 finding + 65 guidance bytes.
    assert (
        validate_analysis(snapshot, data, limits=Limits(logical_bytes=277)).disposition
        == "valid"
    )
    assert (
        validate_analysis(snapshot, data, limits=Limits(logical_bytes=276))
        .diagnostics[0]
        .code
        == "limit.logical"
    )
    assert (
        validate_analysis(snapshot, data, limits=Limits(references=1))
        .diagnostics[0]
        .code
        == "limit.references"
    )


def test_scope_diagnostic_and_field_reason(case, snapshot):
    p = case.analysis["payload"]
    p["entities"][0]["attributes"]["path"] = None
    p["entities"][0]["field_reasons"] = {"/attributes/path": "field_unknown"}
    diag = {
        "code": "field_unknown",
        "scope_ref": {"slot_id": "process", "attempt_id": "ap", "scope_id": "selected"},
        "raw_refs": p["records"][0]["raw_refs"],
    }
    p["diagnostics"].append(diag)
    assert (
        validate_analysis(snapshot, json.dumps(case.analysis).encode()).disposition
        == "valid"
    )
    diag["scope_ref"].update(slot_id="socket", attempt_id="an")
    assert (
        validate_analysis(snapshot, json.dumps(case.analysis).encode())
        .diagnostics[0]
        .code
        == "reference.scope"
    )


def test_sensitivity(case):
    case.manifest["artifacts"][0]["sensitivity"] = "restricted"
    case.save()
    result = case.verify()
    case.analysis["manifest_sha256"] = result.manifest_sha256
    assert (
        validate_analysis(result.snapshot, json.dumps(case.analysis).encode())
        .diagnostics[0]
        .code
        == "analysis.sensitivity"
    )


def test_serialization_vector():
    assert (
        deterministic_bytes({"z": 0, "a": ["é", "𝄞", "\n", None, True]})
        == '{"a":["é","𝄞","\\n",null,true],"z":0}\n'.encode()
    )


@pytest.mark.parametrize(
    ("offset", "size"), [(-1, 1), (0, -1), (31, 1), (32, 0), (True, 1), (0, 3.0)]
)
def test_snapshot_range(snapshot, offset, size):
    with pytest.raises(ValueError, match="reference.range"):
        snapshot.resolve("p", offset, size)


def test_empty_range_at_eof(snapshot):
    assert snapshot.resolve("p", 31, 0) == b""
    with pytest.raises(KeyError):
        snapshot.resolve("x", 0, 0)


@pytest.mark.parametrize("provenance", ["different_slots", "identical", "retry_alias"])
def test_strength_requires_established_independence(case, provenance):
    payload = case.analysis["payload"]
    finding = payload["findings"][0]
    if provenance != "different_slots":
        # Model two acquisitions of one process source under different locator names.
        # A changed byte sequence on retry still does not establish independence.
        attempt = copy.deepcopy(case.manifest["attempts"][0])
        attempt.update(attempt_id="ap2", retry_of="ap")
        case.manifest["attempts"].append(attempt)
        artifact = dict(
            case.manifest["artifacts"][0],
            artifact_id="p2",
            attempt_id="ap2",
            source="fixture-process-alias",
        )
        if provenance == "retry_alias":
            data = case.blob().read_bytes() + b"\n"
            digest = hashlib.sha256(data).hexdigest()
            artifact.update(
                length=len(data), sha256=digest, path="raw/sha256/" + digest
            )
            case.blob().with_name(digest).write_bytes(data)
        case.manifest["artifacts"].append(artifact)
        case.save()

        first = payload["records"][0]
        second_ref = {"artifact_id": "p2", "offset": 0, "length": artifact["length"]}
        payload["records"].append(dict(first, record_id="rp2", raw_refs=[second_ref]))
        ev = payload["evaluations"][0]
        ev.update(
            record_refs=["rp", "rp2"],
            relationship_refs=[],
            predicates=ev["predicates"][:1],
        )
        ev["requirements"][1]["scope_ref"].update(slot_id="process", attempt_id="ap2")
        finding.update(
            claim="The observed process executable is under /tmp.",
            relationship_refs=[],
            raw_refs=[*first["raw_refs"], second_ref],
        )
        finding["guidance"][0]["raw_refs"] = finding["raw_refs"]

    result = case.verify()
    assert result.disposition == "valid_complete"
    case.analysis["manifest_sha256"] = result.manifest_sha256
    for strength in ("direct", "limited", "corroborated"):
        finding["strength"] = strength
        analysis = validate_analysis(
            result.snapshot, json.dumps(case.analysis).encode()
        )
        if strength == "corroborated":
            assert analysis.disposition == "invalid"
            assert analysis.diagnostics[0].code == "analysis.corroboration"
        else:
            assert analysis.disposition == "valid"


@pytest.mark.parametrize("empty_endpoints", [(0,), (1,), (0, 1)])
def test_relationship_requires_bytes_for_each_endpoint(case, snapshot, empty_endpoints):
    edge = case.analysis["payload"]["relationships"][0]
    for index in empty_endpoints:
        edge["raw_refs"][index]["length"] = 0
    result = validate_analysis(snapshot, json.dumps(case.analysis).encode())
    assert result.diagnostics[0].code == "reference.endpoint"


@pytest.mark.parametrize("with_edge", [False, True])
def test_finding_cannot_use_empty_ranges_for_positive_support(
    case, snapshot, with_edge
):
    payload = case.analysis["payload"]
    finding = payload["findings"][0]
    for ref in finding["raw_refs"]:
        ref["offset"], ref["length"] = ref["length"], 0
    if with_edge:
        # The finding has byte support from the evaluation, but its only citations
        # for the claimed relationship are empty.
        ev = payload["evaluations"][0]
        ev["record_refs"].append("rs")
        ev["requirements"].append(
            {
                "minimum": "complete",
                "scope_ref": {
                    "slot_id": "static",
                    "attempt_id": "as",
                    "scope_id": "selected",
                },
            }
        )
        finding["raw_refs"].extend(payload["records"][2]["raw_refs"])
    else:
        finding["relationship_refs"].clear()
    finding["guidance"][0]["raw_refs"] = finding["raw_refs"]
    result = validate_analysis(snapshot, json.dumps(case.analysis).encode())
    assert result.diagnostics[0].code == "reference.finding_support"


def test_empty_range_can_accompany_positive_citations(case, snapshot):
    payload = case.analysis["payload"]
    finding = payload["findings"][0]
    empty = {"artifact_id": "p", "offset": 31, "length": 0}
    for row in (payload["relationships"][0], finding, finding["guidance"][0]):
        row["raw_refs"].append(empty)
    assert (
        validate_analysis(snapshot, json.dumps(case.analysis).encode()).disposition
        == "valid"
    )


def test_nested_unknown_identity_blocks_definitive_relationship(case, snapshot):
    payload = case.analysis["payload"]
    entity = payload["entities"][0]
    entity["identity"]["source_key"] = {"instance": None}
    entity["field_reasons"] = {"/identity/source_key/instance": "field_unknown"}
    data = json.dumps(case.analysis).encode()
    assert validate_analysis(snapshot, data).diagnostics[0].code == "reference.endpoint"

    # Unknown values in attributes alone are allowed on relationship endpoints.
    entity["attributes"]["source_key"] = entity["identity"].pop("source_key")
    entity["field_reasons"] = {"/attributes/source_key/instance": "field_unknown"}
    assert (
        validate_analysis(snapshot, json.dumps(case.analysis).encode()).disposition
        == "valid"
    )


def test_parse_loss_prevents_negative_assertion(case, snapshot):
    p = case.analysis["payload"]
    ev = p["evaluations"][0]
    ev.update(outcome="not_matched", predicates=[])
    p["findings"].clear()

    def validate():
        return validate_analysis(snapshot, json.dumps(case.analysis).encode())

    assert validate().disposition == "valid"
    diag = {
        "code": "malformed_input",
        "scope_ref": ev["requirements"][0]["scope_ref"],
        "raw_refs": p["records"][0]["raw_refs"],
    }
    p["diagnostics"].append(diag)
    assert validate().diagnostics[0].code == "schema.invalid"
    diag["usable_coverage"] = "partial"
    assert validate().diagnostics[0].code == "analysis.coverage"
    ev.update(
        outcome="not_evaluated", reasons=["insufficient_coverage", "malformed_input"]
    )
    assert validate().disposition == "valid"
