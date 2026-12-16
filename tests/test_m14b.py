"""Public workflow qualification on private copies of synthetic evidence."""

import json
import os
import stat
import sys

import pytest
from conftest import FIXTURES
from test_m14a import (
    BUNDLE,
    MIXED_MANIFEST,
    REFERENCE,
    REFERENCE_MANIFEST,
    copy_bundle,
    installed_defaults,  # noqa: F401
    mixed_products,
    qualification_import,  # noqa: F401
    sha,
)
from test_m14a import (
    command as command,  # noqa: PLC0414 - re-export pytest fixture
)
from test_m14a import (
    test_reference_replay as reference_replay,
)
from test_report import (
    encode,
    stamps,
)
from test_report import (
    test_formats_gaps_and_untrusted_evidence as untrusted_report,
)

from linvest import Limits, cli, storage


@pytest.fixture(scope="module")
def audit_offline():
    """Extend the CLI regressions' CPython audit denial to the offline pipeline."""
    attempts = []
    events = (
        "socket.",
        "subprocess.",
        "os.exec",
        "os.system",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.startfile",
        "pty.spawn",
    )

    def deny(event, args):
        if attempts is not None and event.startswith(events):
            attempts.append(event)
            raise AssertionError(event)

    try:
        sys.addaudithook(deny)
        # Check denial without opening a socket or launching a process.
        for event in ("socket.__new__", "os.exec"):
            with pytest.raises(AssertionError, match=event):
                sys.audit(event)
        assert attempts == ["socket.__new__", "os.exec"]
        attempts.clear()
        yield
        assert attempts == []
        print("M14-B offline audit: zero network or process events")
    finally:
        attempts = None


def case_state(workspace):
    return stamps(workspace), set(workspace.rglob("*"))


@pytest.fixture
def rejected_case_command(capfd):
    def invoke(*args, code, status=3, disposition="unconfirmed"):
        assert cli.main([*map(str, args), "--format", "json"]) == status
        output, error = capfd.readouterr()
        assert error == f"linvest: {code}\n"
        result = json.loads(output)
        assert (result["disposition"], result["diagnostic"]) == (disposition, code)
        if disposition == "unconfirmed":
            assert "analysis_id" not in result
        return result

    return invoke


@pytest.mark.parametrize("incomplete", [False, True], ids=["complete", "incomplete"])
def test_legacy_offline(workspace, command, incomplete, audit_offline):
    reference_replay(workspace, command, incomplete)


@pytest.mark.parametrize(
    ("damage", "code", "status"),
    [
        ("digest", "integrity.digest", 3),
        ("binding", "semantic.attempt", 3),
        ("version", "unsupported.version", 4),
        ("malformed", "json.syntax", 3),
        ("oversized", "limit.metadata", 3),
        ("symlink", "filesystem.link", 3),
        ("fifo", "filesystem.file_type", 3),
    ],
)
def test_original_admission(
    workspace,
    command,
    rejected_case_command,
    damage,
    code,
    status,
    audit_offline,
):
    root = copy_bundle(workspace, REFERENCE, REFERENCE.name)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    blob = root / manifest["artifacts"][0]["path"]
    if damage == "digest":
        data = blob.read_bytes()
        blob.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    elif damage == "binding":
        manifest["artifacts"][0]["attempt_id"] = "missing"
        manifest_path.write_bytes(encode(manifest))
    elif damage == "version":
        manifest["schema_version"] = "2.0"
        manifest_path.write_bytes(encode(manifest))
    elif damage == "malformed":
        manifest_path.write_bytes(b'{"schema_version":}')
    elif damage == "oversized":
        manifest_path.write_bytes(b" " * (Limits().metadata_bytes + 1))
    elif damage == "symlink":
        blob.unlink()
        blob.symlink_to(workspace / "absent")
    else:
        assert damage == "fifo"
        blob.unlink()
        os.mkfifo(blob, 0o600)

    before = case_state(workspace)
    verified = command("verify", root, status=status)
    assert verified["disposition"] == ("unsupported" if status == 4 else "invalid")
    assert verified["diagnostics"][0]["code"] == code
    assert case_state(workspace) == before
    for stage in ("replay", "normalize"):
        rejected_case_command(
            stage, "--case", workspace, root.name, code=code, status=status
        )
        assert case_state(workspace) == before


def test_supplied_analysis_extent(workspace, command, audit_offline):
    root = copy_bundle(workspace, REFERENCE, REFERENCE.name)
    analysis = json.loads((FIXTURES / "analysis.json").read_bytes())
    analysis["payload"]["records"][0]["raw_refs"][0]["offset"] = 32
    candidate = workspace / "supplied.json"
    candidate.write_bytes(encode(analysis))
    candidate.chmod(0o600)
    before = case_state(workspace)
    result = command(
        "analyze",
        root,
        "--manifest-sha256",
        REFERENCE_MANIFEST,
        "--analysis",
        candidate,
        status=3,
    )
    assert result["integrity"] == "verified"
    assert result["analysis"]["disposition"] == "invalid"
    assert result["analysis"]["diagnostics"][0]["code"] == "reference.range"
    assert case_state(workspace) == before


def test_untrusted_report_offline(workspace, monkeypatch, capfd, audit_offline):
    untrusted_report(workspace, monkeypatch, capfd)


def test_mixed_admission_and_publication(
    workspace,
    command,
    rejected_case_command,
    monkeypatch,
    audit_offline,
):
    _, outputs = mixed_products(workspace, command)
    pins = json.loads((FIXTURES / "m14a-expected.json").read_bytes())
    assert {key: (len(data), sha(data)) for key, data in outputs.items()} == {
        key: (pin["bytes"], pin["sha256"]) for key, pin in pins.items()
    }
    prior = stamps(workspace)
    analyses = workspace / "analyses"
    (normalized,) = (
        path.parent.name
        for path, stamp in prior.items()
        if stamp[0] == outputs["normalized-1.3"]
    )
    (detected,) = analyses.glob("detection-*")

    def candidate(kind, files):
        handle = f"{kind}-{'1' * 32}"
        directory = analyses / handle
        directory.mkdir(mode=0o700)
        for name, data in files.items():
            path = directory / name
            path.write_bytes(data)
            path.chmod(0o600)
        return handle

    detection = json.loads(outputs["detection-1.0"])
    detection["payload"]["manifest_sha256"] = "0" * 64
    detection["analysis_id"] = sha(encode(detection["payload"]))
    wrong_detection = candidate("detection", {"detection.json": encode(detection)})
    changed_report = candidate(
        "report",
        {
            "report.json": outputs["report-1.0-json"],
            "report.md": outputs["report-1.0-markdown"]
            + b"\nUntrusted fixture text.\n",
        },
    )
    before = case_state(workspace)
    args = (
        "--case",
        workspace,
        BUNDLE,
        "--manifest-sha256",
        MIXED_MANIFEST,
        "--normalized",
        normalized,
        "--tcp-review-port",
        31337,
    )
    rejected_case_command(
        "detect",
        *args,
        "--validate",
        wrong_detection,
        code="detection.product_mismatch",
    )
    assert case_state(workspace) == before
    rejected_case_command(
        "report",
        *args,
        "--detection",
        wrong_detection,
        code="detection.product_mismatch",
    )
    assert case_state(workspace) == before
    report = ("report", *args, "--detection", detected.name, "--report-formats", "both")
    rejected_case_command(
        *report, "--validate", changed_report, code="report.product_mismatch"
    )
    assert case_state(workspace) == before

    store = storage.store_file

    def interrupt_store(parent, name, data, budget):
        store(parent, name, data, budget)
        if name == "report.md":
            raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(storage, "store_file", interrupt_store)
        rejected_case_command(*report, code="interrupted", status=130)
    assert case_state(workspace) == before

    rename = storage.rename_new

    def interrupt_rename(*args):
        rename(*args)
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(storage, "rename_new", interrupt_rename)
        visible = rejected_case_command(
            *report,
            code="publication.visible_sync_unconfirmed",
            status=7,
            disposition="visible_sync_unconfirmed",
        )

    expected_report = {
        "report.json": outputs["report-1.0-json"],
        "report.md": outputs["report-1.0-markdown"],
    }

    def check_report(path, files):
        directory_mode = path.lstat().st_mode
        assert stat.S_ISDIR(directory_mode) and stat.S_IMODE(directory_mode) == 0o700
        members = {path / name for name in expected_report}
        assert set(path.iterdir()) == members
        for member in members:
            data, _, mode, _, _ = files[member]
            assert stat.S_ISREG(member.lstat().st_mode)
            assert stat.S_IMODE(mode) == 0o600
            assert data == expected_report[member.name]
        return {path, *members}

    visible_path = analyses / visible["analysis_id"]
    visible_files, visible_members = case_state(workspace)
    published_members = check_report(visible_path, visible_files)
    before_files, before_members = before
    assert visible_members == before_members | published_members
    assert {path: visible_files[path] for path in before_files} == before_files

    retry = command(*report)
    retry_path = analyses / retry["analysis_id"]
    assert visible_path != retry_path
    retry_files, retry_members = case_state(workspace)
    check_report(visible_path, retry_files)
    assert retry_members == visible_members | check_report(retry_path, retry_files)
    assert {path: retry_files[path] for path in visible_files} == visible_files
