"""Fixed-input compatibility and evidence checks across installed engines."""

import hashlib
import json
import os
import shutil
from collections import Counter
from struct import Struct

import pytest
from conftest import FIXTURES
from test_investigation import product
from test_persistence import opened
from test_report import encode, stamps

from linvest import cli, correlation, detection, investigation

CORPUS = FIXTURES / "m14a-mixed"
REFERENCE = FIXTURES / "bundle-demo"
BUNDLE = "bundle-" + "a" * 32
MIXED_MANIFEST = "af5b0bc41a81e3f5e2e552afa90839849805ba541484eeb87a7c3cfc04cb5de0"
REFERENCE_MANIFEST = "3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def command(capfd):
    def invoke(*args, status=0):
        code = cli.main([*map(str, args), "--format", "json"])
        output, error = capfd.readouterr()
        assert (code, error) == (status, ""), output
        return json.loads(output)

    return invoke


def copy_bundle(workspace, source, name):
    root = workspace / "bundles" / name
    root.parent.mkdir(mode=0o700, exist_ok=True)
    shutil.copytree(source, root)
    root.chmod(0o700)
    for path in root.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    return root


@pytest.fixture(autouse=True)
def installed_defaults(monkeypatch):
    for key in tuple(os.environ):
        if key.startswith("LINVEST_LIMIT_") or key == "LINVEST_OUTPUT":
            monkeypatch.delenv(key)


def mixed_products(workspace, command):
    """Publish via each public interface, checking prior file state at each step."""
    root = copy_bundle(workspace, CORPUS, BUNDLE)
    reference = ("--manifest-sha256", MIXED_MANIFEST)
    case_args = ("--case", workspace, BUNDLE, *reference)
    bound = {"expected_manifest_sha256": MIXED_MANIFEST}
    before = stamps(workspace)
    verified = command("verify", root, *reference)
    assert verified["disposition"] == "valid_complete"
    assert verified["profile_consistency"] == "verified"
    assert verified["authenticity_reference"] == "matched"
    assert verified["physical_bytes"] == verified["logical_bytes"] == 13811
    outputs = {}
    analyses = workspace / "analyses"

    def validate_only(operation):
        names = set(analyses.iterdir())
        result = operation()
        assert stamps(workspace) == before
        assert set(analyses.iterdir()) == names
        return result

    def remember(label, path):
        current = stamps(workspace)
        assert {key: current[key] for key in before} == before
        outputs[label] = path
        before.update(current)

    for version in ("1.0", "1.1", "1.2", "1.3"):
        normalized = command("normalize", *case_args, "--normalized-version", version)[
            "analysis_id"
        ]
        remember(f"normalized-{version}", product(workspace, normalized))

    with opened(workspace) as case:
        args = (case, BUNDLE, normalized)
        identity = investigation.investigate(*args, **bound).analysis_id
        remember("investigation-1.0", product(workspace, identity))
        validate_only(
            lambda: investigation.validate_investigation(*args, identity, **bound)
        )
        relations = correlation.correlate(*args, investigation=identity, **bound)
        remember("correlation-1.0", product(workspace, relations.analysis_id))
        validate_only(
            lambda: correlation.validate_correlation(
                *args, relations.analysis_id, investigation=identity, **bound
            )
        )
        detect_args = (
            *case_args,
            "--normalized",
            normalized,
            "--tcp-review-port",
            31337,
        )
        detected = command("detect", *detect_args)["analysis_id"]
        remember("detection-1.0", product(workspace, detected))
        validation = validate_only(
            lambda: command("detect", *detect_args, "--validate", detected)
        )
        assert validation["disposition"] == "detection_valid"
        admitted = validate_only(
            lambda: detection.validate_detection(*args, detected, **bound)
        )
        assert admitted.wire == before[outputs["detection-1.0"]][0]

    report_args = (*detect_args, "--detection", detected, "--report-formats", "both")
    result = command("report", *report_args)
    report_path = product(workspace, result["analysis_id"])
    remember("report-1.0-json", report_path)
    remember("report-1.0-markdown", report_path.with_suffix(".md"))
    validation = validate_only(
        lambda: command("report", *report_args, "--validate", result["analysis_id"])
    )
    assert validation["report_sha256"] == result["report_sha256"]
    return root, {label: before[path][0] for label, path in outputs.items()}


@pytest.mark.parametrize("incomplete", [False, True], ids=["complete", "incomplete"])
def test_reference_replay(workspace, command, incomplete):
    root = copy_bundle(workspace, REFERENCE, REFERENCE.name)
    supplied = json.loads((FIXTURES / "analysis.json").read_bytes())
    digest = REFERENCE_MANIFEST
    payload_digest = "feecb37c4bad4c41bdd8c07ad623620c761decc6b968b6f4024c2b186539970a"
    if incomplete:
        # Apply the independently specified unattempted-auth variant to the
        # existing fixture. No derived expectation comes from a replay run.
        path = root / "manifest.json"
        manifest = json.loads(path.read_bytes())
        assert manifest["attempts"].pop()["slot_id"] == "auth"
        manifest.update(state="incomplete", reasons=["interrupted"])
        manifest["context"].update(ended_utc=None, duration_ns=None)
        path.write_bytes(encode(manifest))
        digest = "ec0e229fb73958d0d53a9f1b8cba9e2c2a672756fedb28d9292626df2654fd20"
        payload_digest = (
            "a2ba9f6ebd7c74884d2745277701297f6e3702f521b0d345ecfe143165757d2f"
        )
        supplied["manifest_sha256"] = digest
        gap = supplied["payload"]["evaluations"][1]
        gap["requirements"][0]["scope_ref"]["attempt_id"] = None
        gap["reasons"] = ["insufficient_coverage", "interrupted"]
    else:
        assert (
            encode(supplied["payload"])
            == (FIXTURES / "payload.golden.json").read_bytes()
        )

    expected = workspace / "supplied.json"
    expected.write_bytes(encode(supplied))
    expected.chmod(0o600)
    before = stamps(workspace)
    verify_args = (root, "--manifest-sha256", digest)
    verified = command("verify", *verify_args, status=int(incomplete))
    assert verified["disposition"] == (
        "valid_incomplete" if incomplete else "valid_complete"
    )
    assert verified["authenticity_reference"] == "matched"
    assert verified["physical_bytes"] == verified["logical_bytes"] == 82
    auth = next(row for row in verified["coverage"] if row["slot_id"] == "auth")
    assert (auth["attempt_id"], auth["coverage"], auth["reasons"]) == (
        (None, "unknown", ["interrupted"])
        if incomplete
        else ("aa", "unavailable", ["permission_denied"])
    )

    result = command("replay", "--case", workspace, root.name, status=int(incomplete))
    path = product(workspace, result["analysis_id"])
    _, replay_stamp = next(iter(stamps(path.parent).items()))
    replayed = json.loads(replay_stamp[0])
    assert replayed == dict(supplied, analysis_id=result["analysis_id"])
    assert sha(encode(replayed["payload"])) == payload_digest
    for analysis in (expected, path):
        result = command(
            "analyze", *verify_args, "--analysis", analysis, status=int(incomplete)
        )
        assert result["analysis"]["disposition"] == "valid"
    current = stamps(workspace)
    assert {key: current[key] for key in before} == before
    assert current[path] == replay_stamp


def raw_refs(value):
    """Walk plain JSON, independent of the production resolver and schemas."""
    if isinstance(value, dict):
        if value.keys() == {"artifact_id", "offset", "length"}:
            yield value
        else:
            for child in value.values():
                yield from raw_refs(child)
    elif isinstance(value, list):
        for child in value:
            yield from raw_refs(child)


def audit_evidence(root, documents):
    inputs = stamps(root)
    manifest = json.loads(inputs[root / "manifest.json"][0])
    artifacts = {item["artifact_id"]: item for item in manifest["artifacts"]}
    assert len(artifacts) == 14
    assert {root / item["path"] for item in artifacts.values()} == inputs.keys() - {
        root / "manifest.json"
    }
    blobs = {}
    for key, item in artifacts.items():
        raw = inputs[root / item["path"]][0]
        assert (len(raw), sha(raw)) == (item["length"], item["sha256"])
        blobs[key] = raw

    def raw_slice(ref, *, frame=None):
        blob = blobs[ref["artifact_id"]]
        start, size = ref["offset"], ref["length"]
        assert 0 <= start <= start + size <= len(blob)
        if frame is not None:
            assert ref["artifact_id"] == frame["artifact_id"]
            assert (
                frame["offset"]
                <= start
                <= start + size
                <= frame["offset"] + frame["length"]
            )
        return blob[start : start + size]

    counts = Counter()
    for label, document in documents.items():
        for ref in raw_refs(document):
            raw_slice(ref)
            counts[label] += 1

    normal = documents["normalized-1.3"]["payload"]
    identity = documents["investigation-1.0"]
    correlation_doc = documents["correlation-1.0"]
    detection_doc = documents["detection-1.0"]
    relationship = correlation_doc["payload"]
    detected = detection_doc["payload"]
    report = documents["report-1.0-json"]["payload"]
    indexes = report["indexes"]
    bound = report["bindings"]
    assert bound["manifest_sha256"] == MIXED_MANIFEST
    assert bound["normalized_sha256"] == documents["normalized-1.3"]["payload_sha256"]
    assert (
        bound["identity_analysis_id"]
        == relationship["identity_analysis_id"]
        == identity["analysis_id"]
    )
    assert (
        bound["correlation_analysis_id"]
        == detected["correlation_analysis_id"]
        == correlation_doc["analysis_id"]
    )
    assert bound["detection_analysis_id"] == detection_doc["analysis_id"]
    assert report["configuration"]["detection"] == detected["config"]
    assert report["investigation"]["capture_id"] == manifest["capture_id"]
    assert report["investigation"]["bundle_id"] == manifest["bundle_id"] == BUNDLE
    assert normal["artifacts"] == [
        artifacts[row["artifact_id"]] for row in normal["artifacts"]
    ]
    assert {row["artifact_id"]: row for row in report["inventory"]["artifacts"]} == {
        key: {k: v for k, v in item.items() if k != "path"}
        for key, item in artifacts.items()
    }

    scopes = {(row["slot_id"], row["scope_id"]): row for row in indexes["scopes"]}
    for slot in manifest["plan"]:
        (attempt,) = (
            a for a in manifest["attempts"] if a["slot_id"] == slot["slot_id"]
        )
        for requested in slot["requested"]:
            scope = scopes[slot["slot_id"], requested["scope_id"]]
            (observed,) = (
                s for s in attempt["scopes"] if s["scope_id"] == requested["scope_id"]
            )
            assert (scope["requested"], scope["observed"]) == (requested, observed)
            assert (scope["coverage"], scope["reasons"]) == (
                observed["coverage"],
                observed["reasons"],
            )
            assert (scope["attempt_id"], scope["attempt_status"]) == (
                attempt["attempt_id"],
                attempt["status"],
            )
            assert scope["has_artifact"] == any(
                a["attempt_id"] == attempt["attempt_id"]
                and a["scope_id"] == scope["scope_id"]
                for a in artifacts.values()
            )
    assert (
        report["summary"]["coverage"]
        == Counter(s["coverage"] for s in scopes.values())
        == {"complete": 8, "partial": 6}
    )

    observations = {row["observation_id"]: row for row in normal["observations"]}
    # M09-B and M09-C specify the same 39-byte frame header for both magics.
    # Walk the frozen objects independently of Linvest framing and resolution.
    header = Struct(">HBI4Q")
    frame_lengths = {}
    for artifact_id, blob in blobs.items():
        assert blob[:8] in (b"LINVOBS\x01", b"LINVSYS\x01")
        offset = 8
        while offset < len(blob):
            name_bytes, _, payload_bytes, *_ = header.unpack_from(blob, offset)
            size = header.size + name_bytes + payload_bytes
            frame_lengths[artifact_id, offset] = size
            offset += size
        assert offset == len(blob)
    frames = [row["frame_ref"] for row in indexes["sources"]]
    for source, frame in zip(normal["sources"], frames, strict=True):
        assert frame["length"] == frame_lengths[frame["artifact_id"], frame["offset"]]
        if "frame_ref" in source:
            assert source["frame_ref"] == frame
        else:
            assert source["metadata_offset"] == frame["offset"]
        raw_slice(source["payload"], frame=frame)
    for row in normal["observations"]:
        frame = frames[row["source_index"]]
        assert raw_slice(row["raw_ref"], frame=frame)
        for field in row["fields"].values():
            if field["raw_ref"] is not None:
                raw_slice(field["raw_ref"], frame=frame)

    extents = {}
    for family, original in (("detection", detected), ("correlation", relationship)):
        extents[family] = []
        for got, row in zip(
            indexes[family + "_evidence"], original["evidence"], strict=True
        ):
            assert {k: v for k, v in got.items() if k != "excerpt"} == row
            raw = raw_slice(row["raw_ref"], frame=frames[row["source"]])
            assert raw and row["role"]
            obs = row["observation_id"]
            if obs is not None:
                assert observations[obs]["source_index"] == row["source"]
            assert got["excerpt"] == (
                None
                if obs is None
                else {"hex": raw[:32].hex(), "truncated": len(raw) > 32}
            )
            extents[family].append((row["role"], raw))

    for key, parent in (
        ("correlation_supports", "supports"),
        ("correlation_eligibility", "eligibility"),
        ("relationships", "relationships"),
        ("contradictions", "contradictions"),
    ):
        assert indexes[key] == relationship[parent]
    for key in ("findings", "evaluations", "registry", "summary"):
        assert report[key] == detected[key]
    assert indexes["detection_dependencies"] == detected["dependencies"]

    corr = extents["correlation"]
    det = extents["detection"]
    supports = indexes["correlation_supports"]
    for group in supports:
        assert group and len(set(group)) == len(group)
        assert all(0 <= i < len(corr) for i in group)
    for row in indexes["relationships"]:
        for side in ("left", "right"):
            endpoint = row[side]
            if endpoint is not None:
                assert 0 <= endpoint["support"] < len(supports)
        assert all(0 <= i < len(supports) for i in row["predicate_support"])
    pairs = [
        (corr[row["left"]], corr[row["right"]]) for row in indexes["contradictions"]
    ]
    assert pairs == [
        (("selected_pids", b"42"), ("pid", b"43")),
        (("selected_pids", b"42"), ("thread_group_id", b"43")),
        (("selected_pids", b"42"), ("namespace_pids", b"43\t7")),
        (("selected_pids", b"42"), ("namespace_thread_group_ids", b"43\t7")),
        (("uid", b"0"), ("uid", b"1000")),
        (("gid", b"1000"), ("gid", b"1001")),
        (("name", b"root"), ("name", b"review")),
    ]

    evaluations = {row["evaluation_id"]: row for row in report["evaluations"]}
    for finding in report["findings"]:
        row = evaluations[finding["evaluation_id"]]
        assert row["status"] == "matched" and row["scopes"]
        assert (
            row["support"]
            or row["correlation_support"]
            or row["correlation_predicate_support"]
        )
        assert all(0 <= i < len(det) for i in row["support"])
        assert all(
            0 <= i < len(supports)
            for i in row["correlation_support"] + row["correlation_predicate_support"]
        )
    matched = [row for row in evaluations.values() if row["status"] == "matched"]
    for rule, role, literal in (
        ("account.additional_uid_zero", "uid", b"0"),
        ("process.deleted_executable", "deleted_marker", b" (deleted)"),
        ("network.review_tcp_port", "local_port", b"7A69"),
        ("authentication.ssh_root_acceptance", "user", b"root"),
    ):
        rows = [row for row in matched if row["rule_id"] == rule]
        assert rows
        assert all((role, literal) in [det[i] for i in row["support"]] for row in rows)

    (group,) = (
        row for row in matched if row["rule_id"] == "network.shared_inode_candidate"
    )
    (pos,) = group["relationships"]
    candidates = indexes["relationships"][pos]
    assert candidates["kind"] == "descriptor_socket_table"
    assert candidates["disposition"] == "ambiguous_candidate"
    left, right = (supports[candidates[side]["support"]] for side in ("left", "right"))
    left_members = [corr[i] for i in left if corr[i][0] == "socket_inode"]
    right_members = [corr[i] for i in right if corr[i][0] == "socket_inode"]
    assert left_members == [("socket_inode", b"12345")] * 16
    assert right_members == [("socket_inode", b"12345")]
    assert candidates["context"]["pair_count"] == len(left_members) * len(right_members)
    assert group["correlation_predicate_support"] == candidates["predicate_support"]
    assert report["presentation"]["expanded_socket_pairs"] == 0
    print(f"M14-A raw references by product: {dict(counts)}")


def test_mixed_historical_products(workspace, command):
    root, outputs = mixed_products(workspace, command)
    expected = json.loads((FIXTURES / "m14a-expected.json").read_bytes())
    assert outputs.keys() == expected.keys()
    documents = {}
    for name, wire in outputs.items():
        assert (len(wire), sha(wire)) == (
            expected[name]["bytes"],
            expected[name]["sha256"],
        ), name
        if name.endswith("markdown"):
            continue
        doc = json.loads(wire)
        assert encode(doc) == wire
        (id_key,) = doc.keys() - {"payload"}
        assert sha(encode(doc["payload"])) == doc[id_key]
        documents[name] = doc
    audit_evidence(root, documents)

    golden = json.loads((FIXTURES / "report-m13-golden.json").read_bytes())
    report = documents["report-1.0-json"]["payload"]
    assert report["summary"]["outcomes"] == golden["seeded"]["outcomes"]
    assert sorted(report["summary"]["by_rule"]) == golden["rules"]
    markdown = outputs["report-1.0-markdown"].decode("ascii")
    assert [line for line in markdown.splitlines() if line.startswith("## ")] == golden[
        "headings"
    ]
    assert all(line in markdown for line in golden["seeded"]["markdown"])
    for pos, row in enumerate(report["indexes"]["contradictions"]):
        assert f"**X{pos}**" in markdown
        assert f"Left C{row['left']}" in markdown
        assert f"Right C{row['right']}" in markdown
