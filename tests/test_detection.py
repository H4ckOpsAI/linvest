"""Independent detection oracles over acquired synthetic evidence."""

import json
import os
import resource
import socket
import subprocess
import time
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from test_correlation import encode, sha
from test_investigation import consistent_host, product
from test_normal_linux import process_samples, status_bytes
from test_normal_network import HEADERS, ROW4, capture, dense_tables, tables
from test_normal_system import (
    ACCEPTED,
    FAILED,
    ISO,
    LOCAL,
    collect_all,
    journal_stream,
    valid_system,
    write,
)
from test_normalize import forbid, original_bytes
from test_persistence import opened
from test_system import system_tree  # noqa: F401

from linvest import cli, correlation, detection, investigation, normalize, storage
from linvest.contract import Rejected, validator
from linvest.detection import DetectionLimits, DetectionPolicy, EvaluationLimits
from linvest.detection_rules import RULES, installed_registry
from linvest.replay import ReplayPublicationError


def publish_input(case, patch, network, procs=None, **options):
    original = capture(case, patch, network, procs, **options)
    normal = normalize.normalize(case, original.bundle_id, version="1.3")
    return original, normal, (case, original.bundle_id, normal.analysis_id)


def index_findings(payload):
    return {f["evaluation_id"]: f for f in payload["findings"]}


def raw_evidence(product, payload, evaluation):
    return {
        r["role"]: bytes(product.upstream.index.snapshot.resolve(**r["raw_ref"]))
        for pos in evaluation["support"]
        for r in (payload["evidence"][pos],)
    }


def test_registry_gate():
    Draft202012Validator.check_schema(validator("detection").schema)
    descriptors = installed_registry()
    assert len(descriptors) == len({r["rule_id"] for r in descriptors}) == 13
    for row in descriptors:
        assert row["descriptor_sha256"] == sha(
            {key: value for key, value in row.items() if key != "descriptor_sha256"}
        )
    one = RULES[0]
    with pytest.raises(Rejected, match="detection.registry"):
        installed_registry((one, one))
    with pytest.raises(Rejected, match="detection.registry"):
        installed_registry((replace(one, version="v1"),))
    with pytest.raises(Rejected, match="detection.registry_dependency"):
        installed_registry((replace(one, fields=("unknown",)),))
    with pytest.raises(Rejected, match="detection.registry"):
        installed_registry((replace(one, relationships=("untrusted",)),))
    for malformed in (False, 0, 65536, "31337", [31337]):
        with pytest.raises(Rejected, match="config.limit_value"):
            DetectionPolicy(tcp_review_port=malformed)


def scenario(tree, seeded):
    entries = {
        "etc/passwd": (
            b"root:x:0:0:root:/root:/bin/bash\n"
            b"review:x:"
            + (b"0" if seeded else b"1000")
            + b":1000::/home/review:/bin/sh\n"
            b"review:x:1000:1000::/home/review:/bin/sh\n"
            b"malformed:x:invalid:1002::/nonexistent:/bin/false\n"
        ),
        "etc/group": b"root:x:0:\nreview:x:1000:\n"
        + (b"review:x:1001:\n" if seeded else b""),
        "etc/sudoers": (
            b"@include /outside/fixture\nUser_Alias OPERATORS = review\n"
            b"OPERATORS ALL=(root) "
            + (b"NOPASSWD" if seeded else b"PASSWD")
            + b": ALL\n"
        ),
        "etc/crontab": (
            b"0 * * * * root "
            + (b"/tmp/probe" if seeded else b"/tmp-test/probe")
            + b" --once\n"
        ),
        "etc/systemd/system/example.service": (
            b"[Service]\nExecStart="
            + (b"/dev/shm/helper" if seeded else b"/dev/shm-archive/helper")
            + b"\n"
        ),
        "etc/ssh/sshd_config": (
            b"Include /outside/*\nMatch User review\n PermitEmptyPasswords "
            + (b"YES" if seeded else b"no")
            + b"\n"
        ),
        "var/log/auth.log": (
            ISO
            + ACCEPTED.replace(b"for bob", b"for root" if seeded else b"for review")
            + b"\n"
            + LOCAL
            + ACCEPTED.replace(b"for bob", b"for root" if seeded else b"for review")
            + b"\n"
            + LOCAL
            + FAILED
            + b"\n"
        ),
    }
    for name, content in entries.items():
        write(tree, name, content)
    (tree / "home/example/.ssh/authorized_keys").chmod(0o662 if seeded else 0o640)
    return collect_all(tree, journal_stream(b"\0" * 5, b""))


@pytest.mark.parametrize("seeded", [False, True], ids=["benign", "seeded"])
def test_controlled_findings(workspace, monkeypatch, system_tree, seeded):  # noqa: F811
    system = scenario(system_tree, seeded)
    approved_path = b"/tmp/legitimate-build"
    executable = b"/tmp/staged (deleted)" if seeded else approved_path
    process = process_samples(42, changed=False) | {
        "exe": executable,
        "exe.after": b"/usr/bin/fixture",
        "status": status_bytes(43 if seeded else 42),
    }
    row = ROW4.replace(b":FFFF", b":7A69" if seeded else b":7A68").replace(
        b" 01 ", b" 0A "
    )
    row = row.replace(b" 18446744073709551615 ", b" 12345 ")
    network = tables(tcp=(b"net:[421]", HEADERS["tcp"] + row + b"\n"))
    with opened(workspace) as case:
        original, normal, args = publish_input(
            case,
            monkeypatch,
            network,
            {42: process},
            system=system,
            host=consistent_host(),
        )
        old = original_bytes(workspace, original)
        normal_path = product(workspace, normal.analysis_id)
        prior = (normal_path.read_bytes(), normal_path.stat())
        replays = []
        regenerate = investigation._regenerate

        def track(*args):
            replays.append(1)
            return regenerate(*args)

        monkeypatch.setattr(investigation, "_regenerate", track)
        for owner, name in ((socket, "socket"), (subprocess, "Popen"), (os, "system")):
            monkeypatch.setattr(owner, name, forbid)
        pub, result = detection.detect(
            *args, expected_manifest_sha256=original.manifest_sha256
        )
        checked = detection.validate_detection(*args, pub.analysis_id)
        assert replays == [1, 1]
        assert (
            checked.wire
            == result.wire
            == product(workspace, pub.analysis_id).read_bytes()
        )
        assert product(workspace, pub.analysis_id).stat().st_mode & 0o777 == 0o600
        assert original_bytes(workspace, original) == old
        assert normal_path.read_bytes() == prior[0]
        assert normal_path.stat() == prior[1]

    doc = json.loads(result.wire)
    payload = doc["payload"]
    assert encode(doc) == result.wire and sha(payload) == doc["analysis_id"]
    assert sha(payload["registry"]) == payload["ruleset_sha256"]
    upstream = json.loads(result.upstream.wire)
    assert sha(upstream["payload"]) == payload["correlation_analysis_id"]
    assert payload["manifest_sha256"] == original.manifest_sha256
    assert payload["normalized_sha256"] == json.loads(prior[0])["payload_sha256"]
    findings = index_findings(payload)
    assert len(findings) == len(payload["findings"])
    assert len({e["evaluation_id"] for e in payload["evaluations"]}) == len(
        payload["evaluations"]
    )
    literal_support = {
        "account.additional_uid_zero": ("uid", b"0", "medium"),
        "process.temporary_executable": ("target", executable, "low"),
        "process.deleted_executable": ("deleted_marker", b" (deleted)", "low"),
        "network.review_tcp_port": ("local_port", b"7A69", "low"),
        "cron.temporary_command": ("command", b"/tmp/probe --once", "medium"),
        "systemd.temporary_exec": ("value", b"/dev/shm/helper", "medium"),
        "sudo.nopasswd_all": ("modifiers", b"NOPASSWD:", "medium"),
        "ssh.empty_password_declaration": ("value", b"YES", "medium"),
        "authentication.ssh_root_acceptance": ("user", b"root", "low"),
    }
    matched = Counter()
    blockers = set()
    for row in payload["evaluations"]:
        finding = findings.get(row["evaluation_id"])
        rid = row["rule_id"]
        deps = [payload["dependencies"][i] for i in row["dependencies"]]
        assert (finding is not None) == (row["status"] == "matched")
        if row["status"] == "not_evaluated":
            assert row["blocking_dependencies"]
            for i in row["blocking_dependencies"]:
                dep = payload["dependencies"][i]
                assert dep["required"] and dep["state"] != "satisfied"
                blockers.update(dep["reasons"])
        if finding is None:
            continue
        matched[rid] += 1
        assert finding["finding_id"] == sha(
            {"evaluation_id": row["evaluation_id"], "template": "1.0"}
        )
        assert finding["guidance"]["support_from"] == row["evaluation_id"]
        assert (
            finding["alternatives"]
            and finding["uncertainty"]
            and finding["severity_rationale"]
        )
        if rid in literal_support:
            role, lexical, severity = literal_support[rid]
            refs = raw_evidence(result, payload, row)
            assert refs[role] == lexical and finding["severity"] == severity
        if rid == "ssh.empty_password_declaration":
            assert b"Match User review" in refs["declaration_context"]
            assert row["relationships"]
        if rid == "authentication.ssh_root_acceptance":
            assert any(
                d["axis"] == "clock" and d["state"] == "unknown" and not d["required"]
                for d in deps
            )
            assert {"local_timestamp", "offset_timestamp"} & refs.keys()
        if rid == "ssh.authorized_keys_writable":
            assert raw_evidence(result, payload, row)["sampled_mode"] == (
                0o100662
            ).to_bytes(4, "big")
        if row["subject"]["kind"] == "contradiction":
            conflict = upstream["payload"]["contradictions"][row["subject"]["position"]]
            assert row["correlation_support"] == [conflict["left"], conflict["right"]]
            for i in row["correlation_support"]:
                assert result.upstream.index.snapshot.resolve(
                    **upstream["payload"]["evidence"][i]["raw_ref"]
                )
        if rid == "network.shared_inode_candidate":
            edge = upstream["payload"]["relationships"][row["relationships"][0]]
            assert row["correlation_predicate_support"] == edge["predicate_support"]
            assert edge["context"]["pair_count"] == 16
            assert edge["disposition"] == "ambiguous_candidate"
            assert {
                "process_worker_pid_view_unobserved",
                "cross_worker_temporal_binding_unestablished",
            } <= {
                reason
                for i in row["correlation_dependencies"]
                for reason in upstream["payload"]["eligibility"][i]["reasons"]
            }

    assert "invalid_integer" in blockers
    assert "unsupported_syntax" in blockers
    assert "source_population_partial" in blockers
    assert matched["network.shared_inode_candidate"] == 1
    assert matched["process.temporary_executable"] == 1
    if seeded:
        assert set(matched) == {rule.rule_id for rule in RULES}
        assert matched["account.conflicting_declarations"] == 2
        assert matched["authentication.ssh_root_acceptance"] == 2
        assert payload["summary"]["findings"]["medium"] == 6
    else:
        assert set(matched) == {
            "network.shared_inode_candidate",
            "process.temporary_executable",
        }
        assert payload["summary"]["findings"] == {
            "informational": 1,
            "low": 1,
            "medium": 0,
        }
    assert payload["summary"]["expanded_pairs"] == 0
    print(
        json.dumps(
            {
                "seeded": seeded,
                "outcomes": payload["summary"]["outcomes"],
                "findings": matched,
                "blocking_reasons": payload["summary"]["blocking_reasons"],
            },
            sort_keys=True,
        )
    )


def test_empty_unavailable_parameter_and_mutations(workspace, monkeypatch):
    with opened(workspace) as case:
        original, normal, args = publish_input(
            case,
            monkeypatch,
            tables(tcp=(b"net:[421]", b"unexpected format\n")),
            host=consistent_host(),
            omit=("udp6",),
        )
        pub, result = detection.detect(*args)
        path = product(workspace, pub.analysis_id)
        doc = json.loads(result.wire)
        payload = doc["payload"]
        tcp = [
            e
            for e in payload["evaluations"]
            if e["rule_id"] == "network.review_tcp_port"
        ]
        assert [e["status"] for e in tcp] == ["not_evaluated", "not_matched"]
        unavailable = next(
            e
            for e in payload["evaluations"]
            if e["rule_id"] == "account.additional_uid_zero"
        )
        assert unavailable["status"] == "not_evaluated"
        assert unavailable["scopes"] == [] and unavailable["support"] == []
        assert "requested_scope" in {
            payload["dependencies"][i]["axis"]
            for i in unavailable["blocking_dependencies"]
        }
        changed = DetectionPolicy(tcp_review_port=42)
        other_pub, other = detection.detect(*args, policy=changed)
        assert other.analysis_id != result.analysis_id
        with pytest.raises(Rejected, match="detection.product_mismatch"):
            detection.validate_detection(*args, other_pub.analysis_id)
        assert (
            detection.validate_detection(
                *args, other_pub.analysis_id, policy=changed
            ).wire
            == other.wire
        )

        def mutate(change):
            modified = deepcopy(doc)
            change(modified["payload"])
            modified["analysis_id"] = sha(modified["payload"])
            path.write_bytes(encode(modified))
            with pytest.raises(Rejected, match="detection.product_mismatch"):
                detection.validate_detection(*args, pub.analysis_id)

        for change in (
            lambda p: p["evaluations"].pop(),
            lambda p: p["evaluations"].append(p["evaluations"][0]),
            lambda p: p["evaluations"].reverse(),
            lambda p: p["evaluations"][0].update(status="matched"),
            lambda p: p["evaluations"][0].update(
                status="not_matched", blocking_dependencies=[]
            ),
            lambda p: p["evaluations"][0].update(rule_version="1.1"),
            lambda p: p["dependencies"][0].update(state="satisfied"),
            lambda p: p["registry"]["effective_parameters"].update(tcp_review_port=42),
            lambda p: p.update(correlation_analysis_id="f" * 64),
            lambda p: p.update(manifest_sha256="f" * 64),
            lambda p: p["findings"].append({"severity": "medium"}),
        ):
            mutate(change)
        path.write_bytes(result.wire)
        # Another original manifest with otherwise equivalent selected bytes.
        new, second_normal, _ = publish_input(
            case, monkeypatch, tables(), stage="f" * 32, host=consistent_host()
        )
        with pytest.raises(Rejected, match="detection.product_mismatch"):
            detection.validate_detection(
                case, new.bundle_id, second_normal.analysis_id, pub.analysis_id
            )
        with pytest.raises(Rejected, match="reference.digest_mismatch"):
            detection.detect(*args, expected_manifest_sha256=new.manifest_sha256)
        normalized_path = product(workspace, normal.analysis_id)
        fake = json.loads(normalized_path.read_bytes())
        assert fake["payload"]["diagnostics"]
        fake["payload"]["diagnostics"].clear()
        fake["payload_sha256"] = sha(fake["payload"])
        normalized_path.write_bytes(encode(fake))
        with pytest.raises(Rejected, match="investigation.normalized_mismatch"):
            detection.detect(*args)
        assert (
            original.bundle_id != new.bundle_id
            and normal.analysis_id != second_normal.analysis_id
        )


def test_finding_lineage_mutations(workspace, monkeypatch):
    procs = {42: process_samples(42, changed=False)}
    with opened(workspace) as case:
        _, _, args = publish_input(
            case, monkeypatch, tables(), procs, host=consistent_host()
        )
        pub, result = detection.detect(*args)
        path = product(workspace, pub.analysis_id)
        original = json.loads(result.wire)
        for change in (
            lambda p: p["findings"].pop(),
            lambda p: p["findings"][0].update(evaluation_id="f" * 64),
            lambda p: p["findings"][0].update(severity="medium"),
            lambda p: p["findings"][0].update(severity_rationale="fabrication"),
            lambda p: p["findings"][0]["guidance"].update(verify="fabrication"),
            lambda p: p["findings"][0].update(uncertainty=[]),
            lambda p: p["evidence"][0]["raw_ref"].update(offset=0),
            lambda p: p["evidence"][0]["raw_ref"].update(artifact_id="another-capture"),
            lambda p: p["evaluations"][0].update(support=[0]),
        ):
            document = deepcopy(original)
            change(document["payload"])
            document["analysis_id"] = sha(document["payload"])
            path.write_bytes(encode(document))
            with pytest.raises(Rejected, match="detection.product_mismatch"):
                detection.validate_detection(*args, pub.analysis_id)


def test_cli_and_publication(workspace, monkeypatch, capfd):
    with opened(workspace) as case:
        original, normal, args = publish_input(case, monkeypatch, tables())
        argv = [
            "detect",
            "--case",
            str(workspace),
            original.bundle_id,
            "--normalized",
            normal.analysis_id,
            "--format",
            "json",
        ]
        assert cli.main(argv) == 0
        printed = capfd.readouterr()
        assert printed.err == ""
        summary = json.loads(printed.out)
        assert summary["disposition"] == "detected" and "evidence" not in summary
        assert cli.main([*argv, "--validate", summary["analysis_id"]]) == 0
        assert json.loads(capfd.readouterr().out)["disposition"] == "detection_valid"
        assert cli.main([*argv, "--tcp-review-port", "0"]) == 2
        assert not capfd.readouterr().out
        assert cli.main([*argv, "--detection-work", "1"]) == 3
        assert json.loads(capfd.readouterr().out)["diagnostic"] == "limit.work"
        assert cli.main([*argv, "--manifest-sha256", "a" * 64]) == 5
        assert (
            json.loads(capfd.readouterr().out)["diagnostic"]
            == "reference.digest_mismatch"
        )
        analyses = Path(workspace) / "analyses"
        before = set(analyses.iterdir())
        for limits in (
            DetectionLimits(records=1),
            DetectionLimits(references=4),
            DetectionLimits(metadata_bytes=4096),
            DetectionLimits(nodes=50),
        ):
            with pytest.raises(Rejected, match="limit."):
                detection.detect(*args, policy=DetectionPolicy(processing=limits))
        with pytest.raises(Rejected, match="detection.evaluation_limit"):
            detection.detect(
                *args,
                policy=DetectionPolicy(evaluation=EvaluationLimits(evaluations=1)),
            )
        assert set(analyses.iterdir()) == before

        with monkeypatch.context() as patch:

            def truncate(parent, name, data, budget):
                fd = os.open(
                    name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent
                )
                os.close(fd)
                raise KeyboardInterrupt

            patch.setattr(storage, "store_file", truncate)
            with pytest.raises(KeyboardInterrupt):
                detection.detect(*args)
        assert set(analyses.iterdir()) == before

        for after_rename in (False, True):
            with monkeypatch.context() as patch:
                sync = os.fsync
                parent_syncs = 0

                def unsynced(fd, sync=sync, fail_at=2 if after_rename else 1):
                    nonlocal parent_syncs
                    if os.readlink(f"/proc/self/fd/{fd}") == str(analyses):
                        parent_syncs += 1
                        if parent_syncs == fail_at:
                            raise OSError("simulated sync error")
                    sync(fd)

                patch.setattr(os, "fsync", unsynced)
                if after_rename:
                    with pytest.raises(
                        ReplayPublicationError,
                        match="publication.visible_sync_unconfirmed",
                    ) as caught:
                        detection.detect(*args)
                else:
                    with pytest.raises(OSError, match="simulated sync error"):
                        detection.detect(*args)
                    assert set(analyses.iterdir()) == before
        retried, result = detection.detect(*args)
        assert (
            result.wire
            == product(workspace, caught.value.result.analysis_id).read_bytes()
        )
        assert result.wire == product(workspace, retried.analysis_id).read_bytes()


@pytest.mark.parametrize("matching", [False, True], ids=["approved", "matching"])
def test_detection_dense(workspace, tmp_path, monkeypatch, matching):
    system = valid_system(tmp_path / "valid", saturated=False)
    procs = {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)}
    net = dense_tables(160)
    for name, (ns, table) in net.copy().items():
        if matching and name in ("tcp", "udp"):
            net[name] = ns, table.replace(b" 18446744073709551615 ", b" 12345 ")
        if matching and name in ("tcp6", "udp6"):
            net[name] = ns, table.replace(b" 5 0 0\n", b" 5 0 12345\n")
    with opened(workspace) as case:
        _, _, args = publish_input(case, monkeypatch, net, procs, system=system)
        metrics = {}
        phases = (
            (investigation, "_regenerate", "replay", 1),
            (correlation, "_prepare", "admission", None),
            (correlation, "_construct_products", "correlation", 3),
            (detection, "_evaluate", "detection", 3),
        )

        def track(operation, label, budget_index):
            def measured(*args, **kwargs):
                start = time.perf_counter()
                value = operation(*args, **kwargs)
                metrics[label + "_seconds"] = time.perf_counter() - start
                if budget_index is not None:
                    b = args[budget_index]
                    metrics[label + "_charge"] = [
                        b.limits.work - b.remaining,
                        b.records,
                        b.references,
                    ]
                return value

            return measured

        for module, name, label, budget_index in phases:
            monkeypatch.setattr(
                module, name, track(getattr(module, name), label, budget_index)
            )
        start = time.perf_counter()
        pub, result = detection.detect(*args)
        metrics["production_seconds"] = time.perf_counter() - start
        production = metrics.copy()
        start = time.perf_counter()
        assert detection.validate_detection(*args, pub.analysis_id).wire == result.wire
        metrics["validation_seconds"] = time.perf_counter() - start
        payload = json.loads(result.wire)["payload"]
        wire = json.loads(result.upstream.wire)["payload"]
        assert payload["summary"]["expanded_pairs"] == 0
        assert payload["summary"]["candidate_groups"] == (128 if matching else 0)
        temporary = [
            e
            for e in payload["evaluations"]
            if e["rule_id"] == "process.temporary_executable"
        ]
        assert len(temporary) == 64
        for row in temporary:
            assert row["status"] == "not_evaluated"
            assert any(
                "record_limit" in payload["dependencies"][i]["reasons"]
                for i in row["blocking_dependencies"]
            )
        assert wire["attempted_candidates"] == (328000 if matching else 320)
        grouped = [
            e
            for e in payload["evaluations"]
            if e["rule_id"] == "network.shared_inode_candidate"
            and e["status"] == "matched"
        ]
        pair_count = 0
        for e in grouped:
            (position,) = e["relationships"]
            edge = wire["relationships"][position]
            assert e["correlation_predicate_support"] == edge["predicate_support"]
            left, right = (
                wire["supports"][edge[s]["support"]] for s in ("left", "right")
            )
            assert len(left) == 16 and len(right) == 160
            pair_count += len(left) * len(right)
        assert pair_count == (327680 if matching else 0)
        if matching:
            before = set((workspace / "analyses").iterdir())
            with pytest.raises(Rejected, match="detection.group_limit"):
                detection.detect(
                    *args,
                    policy=DetectionPolicy(
                        evaluation=EvaluationLimits(candidate_groups=127)
                    ),
                )
            assert set((workspace / "analyses").iterdir()) == before
        print(
            json.dumps(
                {
                    "m11c_dense": "matching" if matching else "approved",
                    "production": production,
                    "validation": metrics,
                    "summary": payload["summary"],
                    "bytes": len(result.wire),
                    "pairs": pair_count,
                    "rules": len(payload["registry"]["rules"]),
                    "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                },
                sort_keys=True,
            )
        )


def test_systemd_execution_boundaries(workspace, monkeypatch, system_tree):  # noqa: F811
    directives = (
        "ExecStart",
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
        "ExecStop",
        "ExecStopPost",
        "ExecCondition",
    )
    positives = {f"{key}=/tmp/literal-{i}".encode() for i, key in enumerate(directives)}
    negatives = (
        b'ExecStart="/tmp/quoted"',
        b"ExecStart=/tmp/escaped\\ name",
        b"ExecStart=-/tmp/prefixed",
        b"ExecStart=/tmp/%i",
        b"ExecStart=/tmp/${NAME}",
        b"ExecStart=/tmp-archive/near",
        b"ExecStart=",
        b"ExecStart= \t",
    )
    unsupported = (
        b"ExecStart=/tmp/no-section",
        b"ExecStart=/tmp/wrong-section",
        b"ExecUnrecognized=/tmp/unknown",
    )
    write(
        system_tree,
        "etc/systemd/system/example.service",
        b"\n".join(
            (
                unsupported[0],
                b"[Unit]",
                unsupported[1],
                b"[Service]",
                unsupported[2],
                *sorted(positives),
                b"",
            )
        ),
    )
    write(
        system_tree,
        "run/systemd/system/transient.service",
        b"\n".join(
            (
                b"[Service]",
                *negatives,
                b"",
            )
        ),
    )
    system = collect_all(system_tree, journal_stream(b"\0" * 5, b""))
    with opened(workspace) as case:
        _, _, args = publish_input(case, monkeypatch, tables(), system=system)
        published, result = detection.detect(*args)
        assert (
            detection.validate_detection(*args, published.analysis_id).wire
            == result.wire
        )
        payload = json.loads(result.wire)["payload"]
        findings = index_findings(payload)
        evaluated = {}
        for ev in payload["evaluations"]:
            if (
                ev["rule_id"] != "systemd.temporary_exec"
                or ev["subject"]["kind"] != "observation"
            ):
                continue
            raw = raw_evidence(result, payload, ev)
            evaluated[raw["observation"]] = (ev, raw)
        assert {
            line for line, (ev, _) in evaluated.items() if ev["status"] == "matched"
        } == positives
        for line in positives:
            ev, raw = evaluated[line]
            assert raw["declaration_context"] == b"[Service]"
            assert raw["value"] == line.split(b"=", 1)[1]
            assert findings[ev["evaluation_id"]]["severity"] == "medium"
        for line in unsupported:
            ev, raw = evaluated[line]
            assert ev["status"] == "not_evaluated" and "value" not in raw
            assert any(
                payload["dependencies"][i]["field"] == "value"
                for i in ev["blocking_dependencies"]
            )
        for line in negatives:
            ev, _ = evaluated[line]
            assert ev["status"] == "not_matched"


def test_process_executable_population_boundaries(workspace, monkeypatch):
    plain = {key: b"/usr/bin/fixture" for key in ("exe", "exe.after")}
    matching = dict.fromkeys(plain, b"/tmp/literal (deleted)")
    unavailable = dict.fromkeys(plain, (b"", "permission_denied"))
    ids = ("process.temporary_executable", "process.deleted_executable")
    with opened(workspace) as case:
        _, _, clean_args = publish_input(
            case,
            monkeypatch,
            tables(),
            {42: process_samples(42, changed=False) | plain},
            host=consistent_host(),
            stage="f" * 32,
        )
        _, clean = detection.detect(*clean_args)
        clean_rows = json.loads(clean.wire)["payload"]["evaluations"]
        for rule_id in ids:
            assert [e["status"] for e in clean_rows if e["rule_id"] == rule_id] == [
                "not_matched",
                "not_matched",
            ]
        processes = {
            41: process_samples(41, changed=False) | matching,
            42: process_samples(42, changed=False) | plain,
            43: {"directory": (b"", "source_changed")},
            44: process_samples(44, changed=False) | unavailable,
            45: process_samples(45, changed=False)
            | {
                "exe": b"/tmp/bad\0 (deleted)",
                "exe.after": b"/tmp/usable (deleted)",
            },
        }
        _, _, args = publish_input(
            case, monkeypatch, tables(), processes, host=consistent_host()
        )
        published, result = detection.detect(*args)
        checked = detection.validate_detection(*args, published.analysis_id)
        assert checked.wire == result.wire
        doc = json.loads(result.wire)
        payload = doc["payload"]
        index = checked.upstream.index
        by_pid = {p.directory_pid: p for p in index.processes}
        directory = by_pid[43].samples["directory"]
        missing = []
        for rule_id in ids:
            rows = [e for e in payload["evaluations"] if e["rule_id"] == rule_id]
            by_source = Counter()
            for ev in rows:
                subject = ev["subject"]
                source = index.sources[
                    subject["source"]
                    if subject["kind"] == "observation"
                    else subject["position"]
                ]
                by_source[source.record.name, ev["status"]] += 1
                assert index.scopes[source.scope].acquisition.coverage == "partial"
                if source.record.name in ("43/directory", "44/exe", "44/exe.after"):
                    assert subject["kind"] == "source_population"
                    assert ev["status"] == "not_evaluated" and ev["support"] == []
                if source.index == directory:
                    missing.append(ev)
                    assert ev["scopes"] == [source.scope]
                    assert any(
                        "selected_directory_executable_sources_missing"
                        in payload["dependencies"][i]["reasons"]
                        for i in ev["blocking_dependencies"]
                    )
            assert by_source == Counter(
                {
                    ("41/exe", "matched"): 1,
                    ("41/exe.after", "matched"): 1,
                    ("42/exe", "not_evaluated"): 1,
                    ("42/exe.after", "not_evaluated"): 1,
                    ("43/directory", "not_evaluated"): 1,
                    ("44/exe", "not_evaluated"): 1,
                    ("44/exe.after", "not_evaluated"): 1,
                    ("45/exe", "not_evaluated"): 2,
                    ("45/exe.after", "matched"): 1,
                }
            )
        assert len(missing) == 2
        assert index.sources[by_pid[45].samples["exe"]].status == "partial"
        selection = index.samples(by_pid[43].enumeration)[0].component("selected_pids")
        assert selection.value == (41, 42, 43, 44, 45) and selection.support is not None
        path = product(workspace, published.analysis_id)
        for substitute in (False, True):
            mutated = deepcopy(doc)
            rows = mutated["payload"]["evaluations"]
            ev = next(
                row
                for row in rows
                if row["evaluation_id"] == missing[0]["evaluation_id"]
            )
            if substitute:
                ev["subject"]["position"] = by_pid[44].samples["exe"]
            else:
                rows.remove(ev)
            mutated["analysis_id"] = sha(mutated["payload"])
            path.write_bytes(encode(mutated))
            with pytest.raises(Rejected, match="detection.product_mismatch"):
                detection.validate_detection(*args, published.analysis_id)
