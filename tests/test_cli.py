"""Exercise the public entry points with synthetic evidence only."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from linvest.cli import main
from linvest.config import Config

FIXTURES = Path(__file__).resolve().parent / "fixtures"
DIGEST = "3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1"


def run(*args, python_args=(), settings=None):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("LINVEST_")
    }
    env.pop("PYTHONPATH", None)
    env.update(settings or {})
    return subprocess.run(
        [sys.executable, *python_args, *map(str, args)],
        cwd=FIXTURES,
        env=env,
        capture_output=True,
        check=False,
        timeout=15,
    )


def cli(*args, **kwargs):
    return run("-m", "linvest", *args, **kwargs)


def verify(bundle, *args, **kwargs):
    return cli("verify", bundle, "--format", "json", *args, **kwargs)


def result(process, code, *, operational=False):
    assert process.returncode == code, process
    assert bool(process.stderr) is operational
    assert b"\x1b" not in process.stdout + process.stderr
    return json.loads(process.stdout.decode("utf-8"))


def test_installed_entry_point():
    launcher = Path(sys.executable).with_name("linvest")
    proc = cli("--version")
    assert proc.returncode == 0
    assert proc.stdout == b"linvest 0.1.0\n"
    installed = subprocess.run(
        [str(launcher), "verify", "bundle-demo", "--format", "json"],
        cwd=FIXTURES,
        capture_output=True,
        check=False,
        env={
            key: value
            for key, value in os.environ.items()
            if key != "PYTHONPATH" and not key.startswith("LINVEST_")
        },
        timeout=15,
    )
    assert result(installed, 0) == result(verify("bundle-demo"), 0)


@pytest.mark.parametrize("command", [(), ("verify",), ("analyze",), ("collect",)])
def test_help(command):
    proc = cli(*command, "--help", settings={"FORCE_COLOR": "1"})
    assert proc.returncode == 0
    assert b"usage: linvest" in proc.stdout and not proc.stderr
    assert b"\x1b" not in proc.stdout


def test_complete_and_independent_match(case):
    proc = verify(case.root, "--manifest-sha256", DIGEST)
    doc = result(proc, 0)
    assert doc == result(verify(case.root, "--manifest-sha256", DIGEST), 0)
    assert doc["schema_version"] == "1.0" and doc["command"] == "verify"
    assert doc["disposition"] == "valid_complete"
    assert doc["structure"] == "valid" and doc["integrity"] == "verified"
    assert doc["capture_state"] == "complete"
    assert (
        doc["authenticity_reference"] == "matched" and doc["manifest_sha256"] == DIGEST
    )
    assert doc["physical_bytes"] == doc["logical_bytes"] == 82
    assert doc["diagnostics"] == [] and doc["analysis"] is None
    assert doc["coverage"][0] == {
        "slot_id": "auth",
        "attempt_id": "aa",
        "scope_id": "selected",
        "coverage": "unavailable",
        "attempt_status": "skipped",
        "reasons": ["permission_denied"],
        "limitation_count": 1,
    }
    assert b"host_id" not in proc.stdout and b"/proc/" not in proc.stdout


def test_incomplete(case):
    case.manifest["attempts"].pop()
    case.manifest.update(state="incomplete", reasons=["interrupted"])
    case.save()
    doc = result(verify(case.root), 1)
    assert doc["disposition"] == "valid_incomplete" and doc["integrity"] == "verified"
    assert doc["capture_state"] == "incomplete"
    row = doc["coverage"][0]
    assert row["coverage"] == "unknown" and row["attempt_id"] is None
    assert row["reasons"] == ["interrupted"]


def test_tampered(case):
    blob = case.blob()
    blob.write_bytes(b"x" + blob.read_bytes()[1:])
    doc = result(verify(case.root), 3)
    assert doc["integrity"] == "failed" and doc["structure"] == "valid"
    assert doc["capture_state"] is None and doc["physical_bytes"] is None
    assert doc["diagnostics"][0]["code"] == "integrity.digest"
    mismatch = result(verify(case.root, "--manifest-sha256", "0" * 64), 3)
    assert mismatch["authenticity_reference"] == "mismatch"


@pytest.mark.parametrize(
    ("contents", "status", "diagnostic"),
    [
        (b"{", 3, "json.syntax"),
        (b'{"schema_version":"2.0"}', 4, "unsupported.version"),
        (b'{"required_features":["future"]}', 4, "unsupported.feature"),
    ],
)
def test_invalid_or_unsupported_manifest(case, contents, status, diagnostic):
    case.manifest_path.write_bytes(contents)
    doc = result(verify(case.root), status)
    assert doc["diagnostics"][0]["code"] == diagnostic


def test_digest_mismatch(case):
    doc = result(verify(case.root, "--manifest-sha256", "0" * 64), 5)
    assert doc["authenticity_reference"] == "mismatch"
    assert doc["integrity"] == "verified" and doc["capture_state"] == "complete"
    assert doc["diagnostics"][0]["code"] == "reference.digest_mismatch"


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("verify",),
        ("verify", "bundle-demo", "--manifest-sha256", "BAD\x1b"),
        ("verify", "bundle-demo", "--forma", "json"),
        ("verify", "bundle-demo", "--format", "\x1b[2J"),
        ("analyze", "bundle-demo"),
        ("\x1b[2J",),
    ],
)
def test_usage(args):
    proc = cli(*args)
    assert proc.returncode == 2 and not proc.stdout and proc.stderr
    assert b"Traceback" not in proc.stderr and b"\x1b" not in proc.stderr


def test_collect_unavailable():
    proc = cli("collect", settings={"LINVEST_OUTPUT": "invalid"})
    assert proc.returncode == 6 and not proc.stdout
    assert b"collection is unavailable" in proc.stderr


def test_human_defaults_and_hostile_evidence_text(case):
    limitations = case.manifest["attempts"][-1]["scopes"][0]["limitations"]
    limitations.append("\x1b[2J\nPRIVATE_LOCATOR\u202e")
    case.save()
    proc = cli("verify", case.root)
    assert Config().limits.metadata_bytes == 1 << 20
    assert proc.returncode == 0 and not proc.stderr
    assert b"disposition: valid_complete" in proc.stdout
    assert b"permission_denied" in proc.stdout
    assert b"limitations 2" in proc.stdout
    assert b"PRIVATE_LOCATOR" not in proc.stdout and b"\x1b" not in proc.stdout
    doc = result(verify(case.root), 0)
    assert doc["coverage"][0]["limitation_count"] == 2


def test_config_precedence(case):
    config = case.root.parent / "config.json"
    config.write_text(
        '{"version":1,"output":"human","limits":{"metadata_bytes":65536}}'
    )
    env = {"LINVEST_OUTPUT": "json", "LINVEST_LIMIT_METADATA_BYTES": "1"}
    assert (
        result(cli("verify", case.root, settings=env), 3)["diagnostics"][0]["code"]
        == "limit.metadata"
    )
    proc = cli("verify", case.root, "--config", config, settings=env)
    assert proc.returncode == 0 and proc.stdout.startswith(b"disposition:")
    assert (
        result(verify(case.root, "--config", config, settings=env), 0)["integrity"]
        == "verified"
    )
    doc = result(
        verify(
            case.root, "--config", config, "--limit-metadata-bytes", "1", settings=env
        ),
        3,
    )
    assert doc["diagnostics"][0]["code"] == "limit.metadata"


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b'{"version":2}', "config.version"),
        (b'{"version":true}', "config.version"),
        (b'{"output":"json"}', "config.version"),
        (b'{"version":1,"plugin":"bad"}', "config.unknown_field"),
        (b'{"version":1,"output":"${LINVEST_OUTPUT}"}', "config.output"),
        (b'{"version":1,"output":true}', "config.output"),
        (b'{"version":1,"limits":[]}', "config.limits"),
        (b'{"version":1,"limits":{"disable":1}}', "config.unknown_limit"),
        (b'{"version":1,"limits":{"records":true}}', "config.limit_value"),
        (b'{"version":1,"limits":{"records":"2"}}', "config.limit_value"),
        (b'{"version":1,"limits":{"records":0}}', "config.limit_value"),
        (b'{"version":1,"limits":{"records":2049}}', "config.limit_value"),
        (b'{"version":1,"limits":{"records":1,"records":2}}', "json.duplicate_key"),
        (b'{"version":1,"version":1}', "json.duplicate_key"),
        (b'{"version":1,"limits":{"records":{"deep":1}}}', "limit.depth"),
        (b'{"version":1,"output":"' + b"x" * 65 + b'"}', "limit.string"),
        (
            b'{"version":1,"limits":{'
            + b",".join(f'"x{i}":1'.encode() for i in range(45))
            + b"}}",
            "limit.nodes",
        ),
        (b" " * 4097, "limit.metadata"),
        (b'{"version":1,"output":"\xff"}', "json.utf8"),
        (b'{"version":1,}', "json.syntax"),
    ],
)
def test_invalid_config(tmp_path, data, code):
    config = tmp_path / "config.json"
    config.write_bytes(data)
    proc = verify("bundle-demo", "--config", config)
    assert proc.returncode == 2 and not proc.stdout and code.encode() in proc.stderr
    assert b"Traceback" not in proc.stderr


def test_cli_env_reader_ceiling_and_no_config_discovery(tmp_path, case):
    proc = verify(case.root, "--limit-metadata-bytes", "1048577")
    assert proc.returncode == 2 and b"config.limit_value" in proc.stderr
    proc = verify(case.root, settings={"LINVEST_LIMIT_SECONDS": "11"})
    assert proc.returncode == 2 and b"config.limit_value" in proc.stderr
    (tmp_path / "linvest.json").write_text("invalid")
    assert (
        result(verify(case.root, settings={"LINVEST_CONFIG": "linvest.json"}), 0)[
            "integrity"
        ]
        == "verified"
    )


def test_unsafe_bundle_arguments(case):
    link = case.root.parent / "linked-parent"
    link.symlink_to(case.root.parent, target_is_directory=True)
    assert (
        result(verify(link / case.root.name), 3)["diagnostics"][0]["code"]
        == "path.unsafe_component"
    )
    assert (
        result(verify(str(link) + "/../bundle-demo"), 2)["diagnostics"][0]["code"]
        == "path.syntax"
    )
    leaf = case.root.parent / "alias"
    leaf.symlink_to(case.root, target_is_directory=True)
    assert result(verify(leaf), 3)["diagnostics"][0]["code"] == "filesystem.link"
    assert (
        result(verify(case.root.parent / "Uncanonical"), 3)["diagnostics"][0]["code"]
        == "filesystem.bundle_name"
    )
    doc = result(
        verify(case.root.parent / "absent" / case.root.name), 7, operational=True
    )
    assert doc["diagnostics"][0]["code"] == "path.missing"


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory"])
def test_auxiliary_files_are_safely_pinned(case, kind):
    path = case.root.parent / "aux"
    original = case.root.parent / "regular"
    original.write_text('{"version":1}')
    if kind == "symlink":
        path.symlink_to(original)
    elif kind == "hardlink":
        os.link(original, path)
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.mkdir()
    proc = verify(case.root, "--config", path)
    assert proc.returncode == 2 and not proc.stdout and b"filesystem." in proc.stderr
    doc = result(cli("analyze", case.root, "--analysis", path, "--format", "json"), 3)
    assert doc["integrity"] == "verified"
    assert doc["analysis"]["disposition"] == "unchecked"


def test_analyze_validation(case):
    path = case.root.parent / "analysis.json"
    path.write_bytes((FIXTURES / "analysis.json").read_bytes())
    args = ("analyze", case.root, "--analysis", path, "--format", "json")
    doc = result(cli(*args), 0)
    assert doc["analysis"] == {
        "disposition": "valid",
        "structure": "valid",
        "diagnostics": [],
    }
    case.analysis["manifest_sha256"] = "0" * 64
    path.write_text(json.dumps(case.analysis))
    assert result(cli(*args), 3)["analysis"]["disposition"] == "invalid"
    path.write_bytes(b" " * ((1 << 20) + 1))
    doc = result(cli(*args), 3)
    assert doc["analysis"]["diagnostics"][0]["code"] == "limit.metadata"


def test_read_only_with_socket_and_child_process_audit_denial(case):
    files = [case.root, *case.root.rglob("*")]
    before = [timestamps(path) for path in files]
    script = """
import runpy, sys
def deny(event, args):
    if event.startswith(('socket.', 'subprocess.', 'os.exec', 'os.system', 'os.posix_spawn')):
        raise AssertionError(event)
sys.addaudithook(deny)
sys.argv = ['linvest', 'verify', sys.argv[1], '--format', 'json']
runpy.run_module('linvest', run_name='__main__')
"""
    assert (
        result(run("-c", script, case.root, python_args=("-I",)), 0)["integrity"]
        == "verified"
    )
    assert [timestamps(path) for path in files] == before


def timestamps(path):
    st = path.stat()
    return st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns


def test_interrupt_in_subprocess(case):
    script = """
import runpy, signal, sys
def interrupt(event, args):
    if event == 'open' and str(args[0]).startswith('/proc/self/fd/'):
        signal.raise_signal(signal.SIGINT)
sys.addaudithook(interrupt)
sys.argv = ['linvest', 'verify', sys.argv[1]]
runpy.run_module('linvest', run_name='__main__')
"""
    proc = run("-c", script, case.root)
    assert proc.returncode == 130 and not proc.stdout
    assert proc.stderr == b"linvest: interrupted\n"


def test_descriptor_cleanup_and_retry(case, monkeypatch, capfd):
    before = sorted(os.listdir("/proc/self/fd"))
    real_open = os.open

    def open_file(path, flags, *args, **kwargs):
        if str(path).startswith("/proc/self/fd/"):
            raise KeyboardInterrupt
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", open_file)
        assert main(["verify", str(case.root)]) == 130
    assert sorted(os.listdir("/proc/self/fd")) == before
    assert capfd.readouterr().err == "linvest: interrupted\n"
    assert main(["verify", str(case.root)]) == 0
    assert sorted(os.listdir("/proc/self/fd")) == before
