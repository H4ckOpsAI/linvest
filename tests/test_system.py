"""M09-C fixtures contain only synthetic filesystem and journal bytes."""

import errno
import hashlib
import json
import os
import stat
import subprocess
import sys

import pytest
from test_persistence import STAGE, admitted, checkpoint, opened, stage

from linvest import persistence as p
from linvest import profiles, supervision, verify_bundle, worker
from linvest import system_journal as journal
from linvest import system_policy as policy
from linvest import system_sources as src
from linvest.contract import Limits, Rejected, deterministic_bytes
from linvest.live_framing import encode, spans
from linvest.live_profile import LIVE
from linvest.system_profile import SYSTEM

PASSWD = b"example:x:1000:1000:Example:/home/elsewhere:/bin/sh\n"
GROUP = b"example:x:1000:example\n"


@pytest.fixture
def system_tree(tmp_path):
    def write(name, data):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    write("etc/passwd", PASSWD)
    write("etc/group", GROUP)
    write("etc/nsswitch.conf", b"passwd: files sss\n")
    write("etc/shadow", b"excluded-shadow-marker")
    write("etc/gshadow", b"excluded-gshadow-marker")
    write("etc/sudoers", b"@include /outside/example\n")
    write("etc/sudoers.d/regular", b"synthetic sudo config\n")
    write("etc/crontab", b"0 1 * * * root /not/collected\n")
    write("etc/anacrontab", b"SHELL=/bin/sh\n")
    write("etc/cron.d/schedule", b"0 * * * * root /outside\n")
    write("etc/cron.d/README.txt", b"excluded-non-schedule")
    write("etc/cron.hourly/script", b"excluded-periodic-body")
    write("var/spool/cron/crontabs/example", b"0 0 * * * echo fixture\n")
    write("var/spool/cron/example", b"0 2 * * * echo flat-fixture\n")
    write("etc/systemd/system/example.service", b"[Service]\nExecStart=/synthetic\n")
    write("etc/systemd/system/example.service.d/override.conf", b"[Service]\nNice=1\n")
    write("usr/lib/systemd/system/example.timer", b"[Timer]\nOnBootSec=1h\n")
    write("run/systemd/system/transient.service", b"[Service]\n")
    units = tmp_path / "etc/systemd/system"
    (units / "timers.target.wants").mkdir()
    (units / "timers.target.wants/example.timer").symlink_to("../example.timer")
    (units / "masked.service").symlink_to("/dev/null")
    (units / "alias.service").symlink_to("example.service")
    (tmp_path / "lib").symlink_to("usr/lib")
    write(
        "etc/ssh/sshd_config", b"Include /outside/*\nAuthorizedKeysFile /outside/key\n"
    )
    write("etc/ssh/sshd_config.d/one.conf", b"PasswordAuthentication no\n")
    write("etc/ssh/ssh_host_ed25519_key", b"excluded-host-key")
    write("home/example/.ssh/authorized_keys", b"excluded-key-content")
    write("home/example/.ssh/id_ed25519", b"excluded-private-key")
    write("var/log/auth.log", b"example original\xff\n")
    write("var/log/secure", b"")
    write("var/log/auth.log.1", b"excluded-rotation")
    return tmp_path


def collect(tree, scope):
    with opened(tree) as root, opened("/proc/self/fd") as fd_dir:
        rows = src.files(root, fd_dir, scope)
    envelope = encode(rows, magic=policy.MAGIC)
    return envelope, policy.source_claim(scope, envelope)


def payloads(data):
    """Decode exact embedded spans independently of the source validator."""
    for frame in spans(data, magic=policy.MAGIC):
        namesize, offset, size = policy.METADATA.unpack_from(frame.data)
        path_at = policy.METADATA.size + 2 * policy.STAMP.size
        body_at = path_at + namesize
        yield (
            bytes(frame.data[path_at:body_at]),
            offset,
            size,
            frame.reason,
            bytes(frame.data[body_at:]),
            frame.offset + body_at,
        )


@pytest.mark.parametrize(
    "scope,allowed,excluded",
    (
        ("accounts", b"example:x:1000", b"excluded-shadow-marker"),
        ("privilege", b"@include /outside/example", b"excluded-shadow-marker"),
        ("cron", b"echo flat-fixture", b"excluded-periodic-body"),
        ("units", b"Nice=1", b"excluded-private-key"),
        ("ssh", b"PasswordAuthentication no", b"excluded-key-content"),
        ("auth-files", b"example original\xff", b"excluded-rotation"),
    ),
)
def test_scope_selectors_keep_exact_bytes(system_tree, scope, allowed, excluded):
    data, claim = collect(system_tree, scope)
    assert claim["usable"]
    assert allowed in data and excluded not in data
    for _, _, _, _, raw, artifact_offset in payloads(data):
        assert data[artifact_offset : artifact_offset + len(raw)] == raw
    if scope == "cron":
        assert b"excluded-non-schedule" not in data and b"script" in data
    if scope == "ssh":
        assert b"excluded-private-key" not in data and b"excluded-host-key" not in data
        assert b"example" in data and "field_unknown" in claim["issues"]
    if scope == "units":
        assert all(
            marker in data for marker in (b"/dev/null", b"usr/lib", b"../example.timer")
        )
        assert b"transient.service" in data
        assert b"[Service]\n" in data
        assert claim["issues"] == []


@pytest.mark.parametrize("kind,source", (("passwd", PASSWD), ("group", GROUP)))
def test_account_malformed_is_original_legacy_credentials_withheld(
    system_tree, kind, source
):
    path = system_tree / "etc" / kind
    path.write_bytes(b"broken\x00\xff\n")
    data, claim = collect(system_tree, "accounts")
    assert b"broken\x00\xff\n" in data and "malformed_input" in claim["issues"]
    path.write_bytes(source.replace(b":x:", b":fixture-legacy-private-field:"))
    data, claim = collect(system_tree, "accounts")
    assert b"fixture-legacy-private-field" not in data
    assert "field_unknown" in claim["issues"]


@pytest.mark.parametrize("scope", tuple(policy.INVENTORY)[:-1])
def test_missing_scope_is_unavailable(system_tree, tmp_path, scope):
    empty = tmp_path / "empty"
    empty.mkdir()
    _, claim = collect(empty, scope)
    assert not claim["usable"] and claim["issues"] == ["source_absent"]


@pytest.mark.parametrize(
    "scope,path",
    (("privilege", "sudoers"), ("auth-files", "auth.log")),
)
def test_invoking_user_permission_denial(system_tree, monkeypatch, scope, path):
    # Inject an access failure after pinning because the fixture owner can chmod it.
    reopen = src.reopen
    inode = (
        (system_tree / ("etc" if scope == "privilege" else "var/log") / path)
        .stat()
        .st_ino
    )

    def denied(fd_dir, pin, flags):
        if os.fstat(pin).st_ino == inode:
            raise PermissionError(errno.EACCES, "fixture")
        return reopen(fd_dir, pin, flags)

    monkeypatch.setattr(src, "reopen", denied)
    data, claim = collect(system_tree, scope)
    assert claim["usable"] and "permission_denied" in claim["issues"]
    assert any(
        reason == "permission_denied" and not raw
        for _, _, _, reason, raw, _ in payloads(data)
    )


@pytest.mark.parametrize(
    "kind", ["fifo", "socket", "device", "symlink", "hardlink", "mount"]
)
def test_non_regular_and_escape_rejected_before_content_io(
    system_tree, monkeypatch, kind
):
    file = system_tree / "var/log/auth.log"
    target = system_tree / "outside"
    target.write_bytes(b"outside-fixture")
    file.unlink()
    if kind == "mount":
        # Fault-inject openat2's mount-boundary response.
        open_at = src._open

        def cross_mount(parent, name, flags, **kwargs):
            if name == "var/log/auth.log":
                raise OSError(errno.EXDEV, "fixture")
            return open_at(parent, name, flags, **kwargs)

        monkeypatch.setattr(src, "_open", cross_mount)
    try:
        match kind:
            case "fifo":
                os.mkfifo(file)
            case "socket" | "device":
                file.write_bytes(b"outside-fixture")
                stamp = src.stamp
                inode = file.stat().st_ino

                def special(fd):
                    current = stamp(fd)
                    if current.inode == inode:
                        return current._replace(
                            mode=stat.S_IFSOCK if kind == "socket" else stat.S_IFCHR
                        )
                    return current

                monkeypatch.setattr(src, "stamp", special)
            case "symlink":
                file.symlink_to(target)
            case "hardlink":
                os.link(target, file)
        data, claim = collect(system_tree, "auth-files")
        assert (
            "unsupported_source" in claim["issues"] and b"outside-fixture" not in data
        )
    finally:
        if file.exists():
            file.unlink()


@pytest.mark.parametrize("fault", ["growth", "truncation", "rotation"])
def test_auth_snapshot_window_with_mutation(system_tree, monkeypatch, fault):
    file = system_tree / "var/log/auth.log"
    original = b"line\n" * 500
    file.write_bytes(original)
    ino = file.stat().st_ino
    old_pread = os.pread
    happened = False

    def mutate(fd, n, at):
        nonlocal happened
        if os.fstat(fd).st_ino == ino and not happened:
            happened = True
            if fault == "growth":
                with file.open("ab") as writer:
                    writer.write(b"added")
            elif fault == "truncation":
                file.write_bytes(b"")
            else:
                file.rename(file.with_suffix(".old"))
                file.write_bytes(b"replacement")
        return old_pread(fd, n, at)

    monkeypatch.setattr(src.os, "pread", mutate)
    data, claim = collect(system_tree, "auth-files")
    _, offset, size, reason, raw, _ = next(payloads(data))
    assert reason == "source_changed" and "source_changed" in claim["issues"]
    assert size == len(original) and raw == original[offset : offset + len(raw)]
    assert bool(raw) == (fault != "truncation")
    assert b"added" not in data and b"replacement" not in data


@pytest.mark.parametrize("mode", ["bytes", "records", "both"])
def test_auth_suffix_ceilings_and_source_offsets(system_tree, mode):
    raw = {
        "bytes": b"Z" * (policy.LOG_BYTES + 10),
        "records": b"line\n" * 260,
        "both": b"q" * (policy.LOG_BYTES // 257) + b"\n",
    }[mode]
    if mode == "both":
        raw *= 300
        raw += b"last fragment"
    (system_tree / "var/log/auth.log").write_bytes(raw)
    data, claim = collect(system_tree, "auth-files")
    _, offset, size, _, tail, at = next(payloads(data))
    assert offset > 0 and size == len(raw)
    assert tail == raw[offset:] == data[at : at + len(tail)]
    assert ("byte_limit" in claim["issues"]) == (mode != "records")
    assert ("record_limit" in claim["issues"]) == (mode != "bytes")


def test_systemd_directory_ceiling_and_empty_directory(system_tree):
    root = system_tree / "etc/systemd/system"
    for i in range(50):
        (root / f"synthetic{i}.service").write_bytes(b"# fixture")
    data, claim = collect(system_tree, "units")
    assert "record_limit" in claim["issues"] and claim["records"] < 3 * 12 + 13
    snip = [x for x in payloads(data) if x[0].startswith(b"synthetic")]
    assert 0 < len(snip) <= 12
    (system_tree / "etc/sudoers.d/regular").unlink()
    (system_tree / "etc/sudoers").write_bytes(b"")
    data, claim = collect(system_tree, "privilege")
    assert claim["issues"] == [] and claim["usable"] and len(list(payloads(data))) == 2


def test_journal_absent(system_tree):
    with opened(system_tree) as root:
        data = encode(journal.query(root), magic=policy.MAGIC)
    assert policy.source_claim("auth-journal", data)["issues"] == ["source_absent"]
    assert not policy.source_claim("auth-journal", data)["usable"]


@pytest.mark.parametrize("fault", ["stdout", "stderr", "count", "timeout"])
def test_journal_dual_stream_supervision(monkeypatch, fault):
    scripts = {
        "stdout": "import os; os.write(1, b'x' * 150000)",
        "stderr": "import os; os.write(2, b'e' * 7000)",
        "count": "import os; os.write(1, b'{}\\n' * 257)",
        "timeout": "import os,time; os.write(1,b'{}\\n'); time.sleep(2)",
    }
    if fault == "timeout":
        monkeypatch.setattr(journal, "SECONDS", 0.12)
    with subprocess.Popen(
        [sys.executable, "-I", "-c", scripts[fault]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        out, err, flags = journal.streams(child)
        assert child.returncode is not None
    result = {
        "stdout": (policy.JOURNAL_BYTES, 0, policy.JOURNAL_STDOUT_LIMIT),
        "stderr": (0, policy.DIAGNOSTIC_BYTES, policy.JOURNAL_STDERR_LIMIT),
        "count": (3 * policy.LOG_RECORDS, 0, policy.JOURNAL_RECORD_LIMIT),
        "timeout": (3, 0, policy.JOURNAL_TIMEOUT),
    }
    assert (len(out), len(err), flags) == result[fault]


@pytest.fixture
def synthetic_dispatch(system_tree, monkeypatch):
    def dispatch(inv, budget, deadline, admit, observe, cancelled, **settings):
        assert settings["profile_id"] == SYSTEM.identifier
        if inv.collector.slot in policy.SLOTS:
            if inv.collector.slot == "system-privilege":
                raise supervision.WorkerFailure("worker_failed")
            for scope in policy.SLOTS[inv.collector.slot]:
                if scope == "auth-journal":
                    observe({"scope": scope, "reasons": ["source_absent"]})
                    continue
                data, claim = collect(system_tree, scope)
                admit(claim, (data[i : i + 16384] for i in range(0, len(data), 16384)))
                observe({"scope": scope, "reasons": claim["issues"]})
            return {"status": "success"}
        raise supervision.WorkerFailure("worker_failed")

    monkeypatch.setattr(supervision, "supervise_stream", dispatch)
    return dispatch


def test_expanded_profile_and_public_forged_rehashed_claim(
    workspace, synthetic_dispatch
):
    with opened(workspace) as case:
        pub = p.capture_stream(case, STAGE, profile=SYSTEM)
    result = admitted(workspace, pub)
    assert (
        result.capture_state == "complete" and result.profile_consistency == "verified"
    )
    assert any(
        s.slot_id == "system-privilege" and s.attempt_status == "failed"
        for s in result.coverage
    )
    assert any(
        s.scope_id == "ssh" and s.attempt_status == "success" for s in result.coverage
    )
    assert profiles.resolve("linux-system", "1.0") is SYSTEM
    assert profiles.resolve("linux-volatile", "1.0") is LIVE
    with pytest.raises(Rejected, match="unsupported.profile"):
        profiles.resolve("linux-system", "1.1")
    bundle = workspace / "bundles" / pub.bundle_id
    path = bundle / "manifest.json"
    manifest = json.loads(path.read_bytes())
    scope = next(
        s for a in manifest["attempts"] for s in a["scopes"] if s["scope_id"] == "ssh"
    )
    scope.update(coverage="complete", reasons=[], limitations=[])
    scope["observed"][0]["issues"] = []
    data = deterministic_bytes(manifest)
    path.write_bytes(data)
    with opened(bundle.parent) as parent:
        checked = verify_bundle(
            parent,
            bundle.name,
            expected_manifest_sha256=hashlib.sha256(data).hexdigest(),
        )
    assert (
        checked.integrity == "verified" and checked.authenticity_reference == "matched"
    )
    assert (
        checked.profile_consistency == "failed"
        and checked.diagnostics[0].code == "system.claim"
    )


def test_interrupted_system_transfer_recovery_does_not_dispatch(
    workspace, synthetic_dispatch, monkeypatch
):
    admit = p.Transaction.admit_stream

    def interrupt(self, claim, chunks):
        if claim["scope"] != "ssh":
            return admit(self, claim, chunks)

        def cut():
            yield next(chunks)
            raise KeyboardInterrupt

        return admit(self, claim, cut())

    monkeypatch.setattr(p.Transaction, "admit_stream", interrupt)
    with opened(workspace) as case, pytest.raises(KeyboardInterrupt):
        p.capture_stream(case, STAGE, profile=SYSTEM)
    (pending,) = (stage(workspace) / "tmp").glob("object-*")
    assert pending.stat().st_size > 0
    state = json.loads(checkpoint(workspace).read_bytes())
    committed = {a["sha256"] for a in state["body"]["manifest"]["artifacts"]}

    def forbidden(*args, **kwargs):
        pytest.fail("recovery dispatched a live source")

    monkeypatch.setattr(supervision, "supervise_stream", forbidden)
    monkeypatch.setattr(src, "files", forbidden)
    monkeypatch.setattr(journal, "query", forbidden)
    with opened(workspace) as case:
        recovered = p.recover(case, STAGE)
    result = admitted(workspace, recovered)
    assert (
        result.capture_state == "incomplete"
        and result.profile_consistency == "verified"
    )
    assert set(result.snapshot.objects) == committed
    assert not pending.exists()


def test_recovery_rejects_rehashed_metadata(workspace, synthetic_dispatch):
    with opened(workspace) as case, pytest.raises(KeyboardInterrupt):
        p.capture_stream(case, STAGE, profile=SYSTEM, interrupt_at="system-units")
    state = json.loads(checkpoint(workspace).read_bytes())
    doc = state["body"]["manifest"]
    artifact = next(a for a in doc["artifacts"] if a["scope_id"] == "ssh")
    source = stage(workspace) / artifact["path"]
    content = bytearray(source.read_bytes())
    record = next(spans(content, magic=policy.MAGIC))
    content[record.offset : record.offset + 2] = (
        b"\0\x01"  # impossible fixed-root path length
    )
    key = hashlib.sha256(content).hexdigest()
    src_path = source.with_name(key)
    source.rename(src_path)
    src_path.write_bytes(content)
    artifact.update(sha256=key, path="raw/sha256/" + key)
    state["sha256"] = p.sha(deterministic_bytes(state["body"]))
    checkpoint(workspace).write_bytes(deterministic_bytes(state))
    with opened(workspace) as case, pytest.raises(Rejected, match="system.path"):
        p.recover(case, STAGE)
    assert src_path.exists() and checkpoint(workspace).exists()


def test_admission_checks_aggregate_limits_before_writing(workspace, system_tree):
    data, claim = collect(system_tree, "auth-files")

    def forbid():
        pytest.fail("read an over-budget transfer")
        yield data

    # The first three attempts only close with failure, leaving the persisted
    # profile free to reach the authentication attempt with a tight byte cap.
    with (
        opened(workspace) as case,
        p.transaction(
            case,
            STAGE,
            create=True,
            profile=SYSTEM,
            limits=Limits(logical_bytes=len(data) - 1),
        ) as tx,
    ):
        for collector in LIVE.collectors:
            tx.start(collector.slot)
            row = LIVE.failure(tx.state.manifest["attempts"][-1], "worker_failed")
            started = row["started_utc"]
            tx.commit_attempt(dict(row, ended_utc=started, duration_ns=0), active=None)
        tx.start("system-auth")
        with pytest.raises(Rejected, match="limit.logical"):
            tx.admit_stream(claim, forbid())
        assert not tx.state.manifest["artifacts"] and not tx.transfer_open


def test_worker_rejects_uninstalled_selectors(monkeypatch):
    monkeypatch.setattr(worker, "restrict", lambda: None)
    assert worker.main(["system-auth", STAGE]) == 2
    assert worker.main(["system-auth", STAGE, "arbitrary"]) == 2


def test_maximum_systemd_batch_fits_without_raising_caps(tmp_path):
    # Longest Linux names and near-maximum symlink payloads under every
    # supported unit root, including the unmerged /lib layout.
    for source in policy.INVENTORY["units"]:
        directory = tmp_path / (
            "lib/systemd/system" if source.kind == "legacy" else source.path[1:]
        )
        directory.mkdir(parents=True)
        for i in range(source.entries):
            prefix = f"{i:03}"
            wants = directory / (prefix + "w" * 246 + ".wants")
            wants.mkdir()
            for j in range(policy.NESTED_ENTRIES):
                name = f"{j}" + "u" * 246 + ".service"
                (wants / name).symlink_to("x" * 4000)
    data, claim = collect(tmp_path, "units")
    total = sum(source.entries for source in policy.INVENTORY["units"])
    assert claim["issues"] == []
    assert claim["records"] == 5 + total * (1 + policy.NESTED_ENTRIES)
    assert len(data) > 400_000 and len(data) < 512 << 10


def test_ssh_symlink_and_symlinked_parent_remain_outside_content(system_tree):
    key = system_tree / "home/example/.ssh/authorized_keys"
    target = system_tree / "etc/ssh/ssh_host_ed25519_key"
    key.unlink()
    key.symlink_to(target)
    data, claim = collect(system_tree, "ssh")
    assert b"excluded-host-key" not in data
    assert b"ssh_host_ed25519_key" not in data
    assert "unsupported_source" in claim["issues"]
    key.unlink()
    (key.parent / "id_ed25519").unlink()
    key.parent.rmdir()
    key.parent.symlink_to(target.parent)
    data, claim = collect(system_tree, "ssh")
    assert b"excluded-host-key" not in data and "unsupported_source" in claim["issues"]
