"""Independent report vectors over acquired fixtures and opaque replay admission."""

import hashlib
import json
import os
import resource
import socket
import subprocess
import time
from collections import Counter
from copy import deepcopy
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from test_detection import publish_input, scenario
from test_investigation import consistent_host, product
from test_normal_linux import dispatcher, process_samples, status_bytes
from test_normal_network import HEADERS, ROW4, dense_tables, tables
from test_normal_system import valid_system
from test_normalize import forbid
from test_persistence import opened
from test_system import system_tree  # noqa: F401

from linvest import (
    cli,
    detection,
    investigation,
    normalize,
    persistence,
    storage,
    supervision,
    verify_bundle,
)
from linvest.contract import Rejected, validator
from linvest.live_profile import LIVE
from linvest.replay import ReplayPublicationError
from linvest.report import ReportLimits, ReportPolicy, report, validate_report
from linvest.report_markdown import _positions, literal

FIXTURES = Path(__file__).parent / "fixtures"


def encode(value):
    return (
        json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        + "\n"
    ).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def stamps(root):
    result = {}
    for path in root.rglob("*"):
        if path.is_file():
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOATIME), "rb") as file:
                info = os.fstat(file.fileno())
                result[path] = (
                    file.read(),
                    info.st_ino,
                    info.st_mode,
                    info.st_atime_ns,
                    info.st_mtime_ns,
                )
    return result


def render_paths(workspace, publication):
    root = workspace / "analyses" / publication.analysis_id
    assert root.stat().st_mode & 0o777 == 0o700
    assert {p.name for p in root.iterdir()} == set(publication.formats)
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in root.iterdir())
    return root / "report.json", root / "report.md"


def resolve_all(root, model, upstream):
    indexes = model["indexes"]
    artifacts = {s["artifact_id"]: s for s in model["inventory"]["artifacts"]}
    blobs = {}
    for key, artifact in artifacts.items():
        blob = (root / "raw" / "sha256" / artifact["sha256"]).read_bytes()
        assert len(blob) == artifact["length"]
        assert hashlib.sha256(blob).hexdigest() == artifact["sha256"]
        blobs[key] = blob
    for family, source in (
        ("detection", json.loads(upstream.wire)["payload"]),
        ("correlation", json.loads(upstream.upstream.wire)["payload"]),
    ):
        for row, original in zip(
            indexes[family + "_evidence"], source["evidence"], strict=True
        ):
            assert {k: v for k, v in row.items() if k != "excerpt"} == original
            ref = row["raw_ref"]
            frame = indexes["sources"][row["source"]]["frame_ref"]
            assert frame["artifact_id"] == ref["artifact_id"]
            assert frame["offset"] <= ref["offset"]
            assert ref["offset"] + ref["length"] <= frame["offset"] + frame["length"]
            raw = blobs[ref["artifact_id"]][
                ref["offset"] : ref["offset"] + ref["length"]
            ]
            assert len(raw) == ref["length"] > 0
            if row["observation_id"] is not None:
                assert row["excerpt"] == {
                    "hex": raw[:32].hex(),
                    "truncated": len(raw) > 32,
                }
            else:
                assert row["excerpt"] is None


def test_empty_markdown_positions_use_ascii():
    assert _positions("Q", []).encode("ascii") == b"(none)"


@pytest.mark.parametrize("interrupted", [False, True], ids=["complete", "interrupted"])
def test_empty_report_inventory_budget(workspace, monkeypatch, interrupted):
    monkeypatch.setattr(
        supervision,
        "supervise_stream",
        dispatcher([], consistent_host(), {}, tables=tables()),
    )
    state = "incomplete" if interrupted else "complete"
    with opened(workspace) as case:
        stage = "d" * 32
        if interrupted:
            with pytest.raises(KeyboardInterrupt):
                persistence.capture_stream(
                    case, stage, profile=LIVE, interrupt_at="live-process"
                )
            original = persistence.recover(case, stage)
        else:
            original = persistence.capture_stream(case, stage, profile=LIVE)
        with storage.folder(case, "bundles") as bundles:
            verified = verify_bundle(
                bundles,
                original.bundle_id,
                expected_manifest_sha256=original.manifest_sha256,
            )
        assert verified.disposition == f"valid_{state}"
        manifest = json.loads(verified.snapshot.manifest_bytes)
        planned = [row["slot_id"] for row in manifest["plan"]]
        attempted = [row["slot_id"] for row in manifest["attempts"]]
        assert planned == ["live-host", "live-process", "live-net"]
        assert attempted == (planned[:-1] if interrupted else planned)

        normal = normalize.normalize(case, original.bundle_id, version="1.3")
        supplied, upstream = detection.detect(
            case, original.bundle_id, normal.analysis_id
        )
        args = (case, original.bundle_id, normal.analysis_id, supplied.analysis_id)
        publication = report(*args)
        json_path, md_path = render_paths(workspace, publication)
        payload = json.loads(json_path.read_bytes())["payload"]
        detection_payload = json.loads(upstream.wire)["payload"]
        assert (
            publication.capture_state
            == payload["investigation"]["capture_state"]
            == state
        )
        assert payload["findings"] == detection_payload["findings"] == []
        assert payload["evaluations"] == detection_payload["evaluations"]
        assert payload["summary"] == detection_payload["summary"]
        assert any(
            row["status"] == "not_evaluated"
            and row["subject"]["kind"] == "scope_population"
            and row["subject"]["position"] is None
            and not row["scopes"]
            and not row["support"]
            for row in payload["evaluations"]
        )
        markdown = md_path.read_bytes().decode("ascii")
        assert (
            "The installed rules produced zero findings for the evaluated evidence."
            in markdown
        )
        assert [row["slot_id"] for row in payload["inventory"]["collectors"]] == planned
        assert {row["attempt_id"] for row in payload["inventory"]["artifacts"]} <= {
            row["attempt_id"] for row in manifest["attempts"]
        }
        net_scopes = [
            row for row in payload["indexes"]["scopes"] if row["slot_id"] == "live-net"
        ]
        assert len(net_scopes) == 5
        if interrupted:
            assert all(
                row["coverage"] == "unknown"
                and row["requested"]
                and row["observed"] is None
                and row["attempt_id"] is None
                and row["attempt_status"] is None
                and not row["has_artifact"]
                for row in net_scopes
            )
        else:
            assert all(
                row["coverage"] == "complete" and row["has_artifact"]
                for row in net_scopes
            )
            empty_sources = {
                position
                for position, source in enumerate(payload["indexes"]["sources"])
                if source["interpretation"] == "empty"
            }
            assert any(
                row["status"] == "not_matched"
                and row["subject"]["kind"] == "source_population"
                and row["subject"]["position"] in empty_sources
                for row in payload["evaluations"]
            )

        records = (
            sum(map(len, payload["inventory"].values()))
            + sum(map(len, payload["indexes"].values()))
            + len(payload["registry"]["rules"])
            + len(payload["evaluations"])
            + len(payload["findings"])
        )
        analyses = json_path.parent.parent
        before = set(analyses.iterdir())
        with pytest.raises(Rejected, match=r"limit\.records"):
            report(
                *args, policy=ReportPolicy(processing=ReportLimits(records=records - 1))
            )
        assert set(analyses.iterdir()) == before
        policy = ReportPolicy(processing=ReportLimits(records=records))
        bounded = report(*args, policy=policy)
        assert (
            validate_report(*args, bounded.analysis_id, policy=policy).report_sha256
            == bounded.report_sha256
        )


@pytest.mark.parametrize("seeded", [False, True], ids=["benign", "seeded"])
def test_controlled_report(workspace, monkeypatch, system_tree, seeded):  # noqa: F811
    system = scenario(system_tree, seeded)
    process = process_samples(42, changed=False) | {
        "exe": b"/tmp/staged (deleted)" if seeded else b"/tmp/legitimate-build",
        "exe.after": b"/usr/bin/fixture",
        "status": status_bytes(43 if seeded else 42),
    }
    row = ROW4.replace(b":FFFF", b":7A69" if seeded else b":7A68").replace(
        b" 01 ", b" 0A "
    )
    row = row.replace(b" 18446744073709551615 ", b" 12345 ")
    network = tables(tcp=(b"net:[421]", HEADERS["tcp"] + row + b"\n"))
    with opened(workspace) as case:
        original, _, args = publish_input(
            case,
            monkeypatch,
            network,
            {42: process},
            system=system,
            host=consistent_host(),
        )
        supplied, upstream = detection.detect(*args)
        original_root = workspace / "bundles" / original.bundle_id
        before = stamps(workspace)
        regenerations = []
        regenerate = investigation._regenerate

        def count(*args, **kwargs):
            regenerations.append(True)
            return regenerate(*args, **kwargs)

        monkeypatch.setattr(investigation, "_regenerate", count)
        monkeypatch.setattr(socket, "socket", forbid)
        monkeypatch.setattr(subprocess, "Popen", forbid)
        publication = report(*args, supplied.analysis_id)
        assert len(regenerations) == 1
        assert {
            path: stamp for path, stamp in stamps(workspace).items() if path in before
        } == before
        json_path, md_path = render_paths(workspace, publication)
        content = json_path.read_bytes()
        model = json.loads(content)
        payload = model["payload"]
        markup = md_path.read_text()
        golden = json.loads((FIXTURES / "report-m13-golden.json").read_text())
        vector = golden["seeded" if seeded else "benign"]
        assert model["report_id"] == publication.report_sha256 == digest(payload)
        assert encode(model) == content
        Draft202012Validator.check_schema(validator("report").schema)
        checked = json.loads(upstream.wire)["payload"]
        for key in ("summary", "findings", "evaluations", "registry"):
            assert payload[key] == checked[key]
        assert payload["summary"]["outcomes"] == vector["outcomes"]
        assert sorted(payload["summary"]["by_rule"]) == golden["rules"]
        if not seeded:
            assert (
                sorted([f["rule_id"], f["severity"]] for f in payload["findings"])
                == vector["findings"]
            )
        headings = [line for line in markup.splitlines() if line.startswith("## ")]
        assert headings == golden["headings"]
        assert [line for line in vector["markdown"] if line not in markup] == []
        cor = json.loads(upstream.upstream.wire)["payload"]
        for key in ("relationships", "contradictions"):
            assert payload["indexes"][key] == cor[key]
        for number, conflict in enumerate(cor["contradictions"]):
            assert f"**X{number}**" in markup
            assert f"Left C{conflict['left']}" in markup
            assert f"Right C{conflict['right']}" in markup
        resolve_all(original_root, payload, upstream)
        assert (
            validate_report(
                *args, supplied.analysis_id, publication.analysis_id
            ).report_sha256
            == publication.report_sha256
        )
        assert len(regenerations) == 2
        if seeded:
            changes = [
                lambda d: d["findings"].pop(),
                lambda d: d["findings"].append(deepcopy(d["findings"][0])),
                lambda d: d["findings"][0].update(severity="informational"),
                lambda d: d["findings"][0]["guidance"].update(verify="forged"),
                lambda d: d["indexes"]["detection_evidence"][0].update(
                    raw_ref=d["indexes"]["detection_evidence"][1]["raw_ref"]
                ),
                lambda d: d["summary"]["coverage"].update(complete=0),
                lambda d: d["evaluations"].remove(
                    next(e for e in d["evaluations"] if e["status"] == "not_evaluated")
                ),
                lambda d: d["indexes"]["contradictions"].pop(),
                lambda d: d["bindings"].update(detection_analysis_id="0" * 64),
            ]
            for change in changes:
                mutated = deepcopy(model)
                change(mutated["payload"])
                assert mutated["payload"] != payload
                mutated["report_id"] = digest(mutated["payload"])
                json_path.write_bytes(encode(mutated))
                with pytest.raises(Rejected, match="report.product_mismatch"):
                    validate_report(
                        *args, supplied.analysis_id, publication.analysis_id
                    )
            json_path.write_bytes(content)
            md_path.write_text(markup.replace("# Linux", "# Altered Linux"))
            with pytest.raises(Rejected, match="report.product_mismatch"):
                validate_report(*args, supplied.analysis_id, publication.analysis_id)


def test_formats_gaps_and_untrusted_evidence(workspace, monkeypatch, capfd):
    hostile = (
        b"/tmp/\x1b\n\xe2\x80\xae\xff<svg>|![hello](http://example.invalid)"
        + b"a" * 96
        + b" (deleted)"
    )
    processes = {
        42: process_samples(42, changed=False) | {"exe": hostile},
        43: {"directory": (b"", "source_changed")},
        44: process_samples(44, changed=False) | {"exe": (b"", "permission_denied")},
    }
    # Independent golden display for raw punctuation, terminal controls and bidi bytes.
    assert literal("`|<>&\\\n\x1b\u202e") == (
        r"`\u{0060}\u{007c}\u{003c}\u{003e}\u{0026}\u{005c}\u{000a}\u{001b}\u{202e}`"
    )
    assert literal("abcdefghijkl", 4) == "`abcd [display shortened]`"
    with opened(workspace) as case:
        original, normal, args = publish_input(
            case, monkeypatch, tables(), processes, omit=("udp6",)
        )
        detection_pub, upstream = detection.detect(*args)
        base = [
            "report",
            "--case",
            str(workspace),
            original.bundle_id,
            "--normalized",
            normal.analysis_id,
            "--detection",
            detection_pub.analysis_id,
            "--format",
            "json",
        ]
        reports = {}
        for formats in ("json", "markdown", "both"):
            argv = [*base, "--report-formats", formats]
            assert cli.main(argv) == 0
            result = json.loads(capfd.readouterr().out)
            assert set(result) == {
                "schema_version",
                "command",
                "synthetic",
                "analysis_id",
                "capture_state",
                "disposition",
                "formats",
                "report_sha256",
                "manifest_sha256",
            }
            reports[formats] = result
            assert cli.main([*argv, "--validate", result["analysis_id"]]) == 0
            assert json.loads(capfd.readouterr().out)["disposition"] == "report_valid"
        assert len({r["report_sha256"] for r in reports.values()}) == 1
        root = workspace / "analyses"
        json_path = root / reports["json"]["analysis_id"] / "report.json"
        md_path = root / reports["markdown"]["analysis_id"] / "report.md"
        for name, path in (("report.json", json_path), ("report.md", md_path)):
            assert list(path.parent.iterdir()) == [path]
            assert (
                path.read_bytes()
                == (root / reports["both"]["analysis_id"] / name).read_bytes()
            )
        payload = json.loads(json_path.read_bytes())["payload"]
        assert payload["summary"]["coverage"]["partial"] > 0
        assert payload["summary"]["coverage"]["unavailable"] > 0
        idx = payload["indexes"]
        directory = next(
            i for i, row in enumerate(idx["sources"]) if row["name"] == "43/directory"
        )
        scopes = [
            e
            for e in payload["evaluations"]
            if e["subject"]
            == {
                "kind": "source_population",
                "position": directory,
                "selector": None,
            }
        ]
        assert len(scopes) == 2
        for row in scopes:
            assert row["status"] == "not_evaluated" and not row["support"]
            assert any(
                "selected_directory_executable_sources_missing"
                in idx["detection_dependencies"][i]["reasons"]
                for i in row["blocking_dependencies"]
            )
        process = idx["processes"][idx["sources"][directory]["process"]]
        assert process["directory_pid"] == 43
        assert idx["sources"][process["enumeration"]]["name"] == "pid.entries"
        markup = md_path.read_bytes()
        assert (
            b"Selected process directories with unavailable executable evidence"
            in markup
        )
        assert markup.count(b"`43/directory`") == 2
        assert all(
            x not in markup for x in (b"<svg>", b"\x1b", b"\xe2\x80\xae", b"\xff")
        )
        assert any(
            row["excerpt"] and row["excerpt"]["truncated"]
            for row in idx["correlation_evidence"] + idx["detection_evidence"]
        )
        python_target = {
            row["excerpt"]["hex"]
            for row in idx["detection_evidence"]
            if row["role"] == "target" and row["excerpt"]
        }
        assert hostile[:32].hex() in python_target
        assert b"\\u{001b}" in markup and b"\\u{202e}" in markup
        resolve_all(workspace / "bundles" / original.bundle_id, payload, upstream)
        with pytest.raises(Rejected, match="filesystem."):
            validate_report(
                *args, detection_pub.analysis_id, reports["json"]["analysis_id"]
            )


def test_invalid_input_and_atomic_publication(workspace, monkeypatch):
    with opened(workspace) as case:
        _, _, args = publish_input(case, monkeypatch, tables())
        supplied, upstream = detection.detect(*args)
        path = product(workspace, supplied.analysis_id)
        analyses = path.parent.parent
        before = set(analyses.iterdir())
        wrong = json.loads(upstream.wire)
        wrong["payload"]["manifest_sha256"] = "0" * 64
        wrong["analysis_id"] = digest(wrong["payload"])
        for wire in (b"invalid\n", encode(wrong)):
            path.write_bytes(wire)
            with pytest.raises(Rejected, match="detection.product_mismatch"):
                report(*args, supplied.analysis_id)
        path.write_bytes(upstream.wire)
        for limits in (
            ReportLimits(work=1),
            ReportLimits(records=1),
            ReportLimits(references=1),
            ReportLimits(nodes=5),
            ReportLimits(metadata_bytes=4096),
            ReportLimits(markdown_lines=1),
        ):
            with pytest.raises(Rejected, match=r"limit\.|report.markdown_lines"):
                report(
                    *args, supplied.analysis_id, policy=ReportPolicy(processing=limits)
                )
        assert set(analyses.iterdir()) == before

        def bad_renderer(*args):
            raise Rejected("report.fixture_renderer_failed")

        with monkeypatch.context() as patch:
            patch.setattr("linvest.report.markdown", bad_renderer)
            with pytest.raises(Rejected, match="report.fixture_renderer_failed"):
                report(*args, supplied.analysis_id)
        assert set(analyses.iterdir()) == before
        store = storage.store_file

        def interrupt(parent, filename, data, budget):
            store(parent, filename, data, budget)
            if filename == "report.md":
                raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(storage, "store_file", interrupt)
            with pytest.raises(KeyboardInterrupt):
                report(*args, supplied.analysis_id)
        assert set(analyses.iterdir()) == before

        rename = storage.rename_new

        def interrupt_visible(*args):
            rename(*args)
            raise KeyboardInterrupt

        with monkeypatch.context() as patch:
            patch.setattr(storage, "rename_new", interrupt_visible)
            with pytest.raises(
                ReplayPublicationError, match="publication.visible_sync_unconfirmed"
            ) as interrupted:
                report(*args, supplied.analysis_id)
        complete = interrupted.value.result
        retry = report(*args, supplied.analysis_id)
        assert complete.analysis_id != retry.analysis_id
        assert complete.report_sha256 == retry.report_sha256
        assert [p.read_bytes() for p in render_paths(workspace, complete)] == [
            p.read_bytes() for p in render_paths(workspace, retry)
        ]


@pytest.mark.parametrize("matching", [False, True], ids=["approved", "matching"])
def test_dense_reporting(workspace, tmp_path, monkeypatch, matching):
    system = valid_system(tmp_path / "valid-report", saturated=False)
    processes = {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)}
    network = dense_tables(160)
    if matching:
        for name in ("tcp", "udp", "tcp6", "udp6"):
            ns, table = network[name]
            network[name] = (
                ns,
                table.replace(b" 18446744073709551615 ", b" 12345 ").replace(
                    b" 5 0 0\n", b" 5 0 12345\n"
                ),
            )
    with opened(workspace) as case:
        original, _, args = publish_input(
            case, monkeypatch, network, processes, system=system
        )
        supplied, upstream = detection.detect(*args)
        charges = []
        from linvest.report import _construct

        def measure(*args):
            start = time.perf_counter()
            result = _construct(*args)
            budget = args[-1]
            charges.append((time.perf_counter() - start, budget))
            return result

        monkeypatch.setattr("linvest.report._construct", measure)
        start = time.perf_counter()
        publication = report(*args, supplied.analysis_id)
        elapsed = time.perf_counter() - start
        json_path, md_path = render_paths(workspace, publication)
        model = json.loads(json_path.read_bytes())["payload"]
        data = model["indexes"]
        groups = [r for r in data["relationships"] if "pair_count" in r["context"]]
        assert len(groups) == (128 if matching else 0)
        assert len(model["evaluations"]) == (1368 if matching else 1272)
        pairs = 0
        for row in groups:
            left, right = (
                data["correlation_supports"][row[side]["support"]]
                for side in ("left", "right")
            )
            assert (len(left), len(right)) == (16, 160)
            assert row["predicate_support"] == [
                row["left"]["support"],
                row["right"]["support"],
            ]
            pairs += len(left) * len(right)
        assert pairs == (327680 if matching else 0)
        assert model["presentation"]["expanded_socket_pairs"] == 0
        assert b"record_limit" in md_path.read_bytes()
        assert (
            Counter(e["status"] for e in model["evaluations"])
            == model["summary"]["outcomes"]
        )
        resolve_all(workspace / "bundles" / original.bundle_id, model, upstream)
        start = time.perf_counter()
        assert (
            validate_report(
                *args, supplied.analysis_id, publication.analysis_id
            ).report_sha256
            == publication.report_sha256
        )
        print(
            json.dumps(
                {
                    "m13_dense": "matching" if matching else "approved",
                    "production_seconds": elapsed,
                    "validation_seconds": time.perf_counter() - start,
                    "report_model_seconds": charges[0][0],
                    "work": [
                        budget.limits.work - budget.remaining for _, budget in charges
                    ],
                    "records": charges[0][1].records,
                    "references": charges[0][1].references,
                    "json_bytes": json_path.stat().st_size,
                    "markdown_bytes": md_path.stat().st_size,
                    "pairs": pairs,
                    "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                },
                sort_keys=True,
            )
        )
