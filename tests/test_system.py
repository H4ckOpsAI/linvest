"""M09-C fixtures contain only synthetic filesystem and journal bytes."""

import errno
import hashlib
import json
import os
import stat
import subprocess
import sys
from dataclasses import replace

import pytest
from test_persistence import STAGE, admitted, checkpoint, opened, stage

from linvest import persistence as p
from linvest import profiles, supervision, verify_bundle, worker
from linvest import system_journal as journal
from linvest import system_policy as policy
from linvest import system_sources as src
from linvest.contract import Limits, Rejected, deterministic_bytes
from linvest.live_framing import encode, spans
from linvest.live_profile import LIVE, SCOPED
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


@pytest.mark.parametrize("links", [0, 2])
def test_initial_link_gate_survives_path_replacement(system_tree, monkeypatch, links):
    path = system_tree / "etc/passwd"
    original = path.stat()
    if links == 2:
        os.link(path, path.with_suffix(".link"))
    stamp = src.stamp
    called = False

    def change(fd):
        nonlocal called
        info = stamp(fd)
        if info.inode == original.st_ino and not called:
            called = True
            path.unlink()
            path.write_bytes(b"replacement:x:1:1::/:/bin/sh\n")
            # A zero-link stamp is possible when unlink wins before fstat.
            return info._replace(links=links)
        return info

    reopen = src.reopen

    def opened_content(fd_dir, pin, flags):
        assert stamp(pin).inode != original.st_ino
        return reopen(fd_dir, pin, flags)

    monkeypatch.setattr(src, "stamp", change)
    monkeypatch.setattr(src, "reopen", opened_content)
    data, claim = collect(system_tree, "accounts")
    assert called and claim["issues"] == ["source_changed"]
    assert next(payloads(data))[1:5] == (0, len(PASSWD), "source_changed", b"")


@pytest.mark.parametrize(
    "failure", [errno.EIO, errno.EACCES, "eof", "missing-final-stat"]
)
def test_pinned_regular_exact_prefix_survives_read_errors(
    system_tree, monkeypatch, failure
):
    path = system_tree / "var/log/auth.log"
    inode = path.stat().st_ino
    original = b"Q" * (policy.LOG_BYTES + 500)
    path.write_bytes(original)
    pread = os.pread
    calls = 0

    def read(fd, n, offset):
        nonlocal calls
        if os.fstat(fd).st_ino == inode:
            calls += 1
            if calls == 2 and failure != "missing-final-stat":
                if failure == "eof":
                    return b""
                raise OSError(failure, "synthetic read failure")
        return pread(fd, n, offset)

    if failure == "missing-final-stat":
        stamp = src.stamp
        samples = 0

        def missing(fd):
            nonlocal samples
            info = stamp(fd)
            if info.inode == inode:
                samples += 1
                if samples == 3:
                    raise OSError(errno.EIO, "synthetic stat failure")
            return info

        monkeypatch.setattr(src, "stamp", missing)
    monkeypatch.setattr(os, "pread", read)
    data, claim = collect(system_tree, "auth-files")
    _, at, size, reason, raw, _ = next(payloads(data))
    assert at == 500 and size == len(original) and raw == original[at : at + len(raw)]
    expected = "source_changed" if isinstance(failure, str) else "read_error"
    assert reason == expected and claim["issues"] == ["byte_limit", expected]
    assert len(raw) == (policy.LOG_BYTES if failure == "missing-final-stat" else 16384)


@pytest.mark.parametrize("kind", ["passwd", "group"])
@pytest.mark.parametrize(
    "boundary", ["ceiling", "short_read", "eof", "replacement", "closed"]
)
def test_account_field_admission_boundaries(system_tree, monkeypatch, kind, boundary):
    path = system_tree / "etc" / kind
    safe = PASSWD if kind == "passwd" else GROUP
    withheld = boundary != "closed"
    if boundary == "ceiling":
        raw = b"\n" * (policy.FILE_BYTES - 6) + b"name:!synthetic-credential:suffix\n"
    elif boundary == "replacement":
        raw = b"malformed:synthetic-credential\n"
    else:
        raw = safe + (
            b"name:*synthetic-credential:suffix\n" if withheld else b"name:x:later"
        )
    path.write_bytes(raw)
    inode = path.stat().st_ino
    read = os.pread
    calls = 0

    def observed(fd, n, offset):
        nonlocal calls
        if os.fstat(fd).st_ino == inode:
            calls += 1
            if boundary == "replacement" and calls == 1:
                path.rename(path.with_suffix(".old"))
                path.write_bytes(safe)
            if boundary in ("short_read", "eof", "closed"):
                if calls == 1:
                    return read(fd, len(safe) + (7 if withheld else 9), offset)
                if boundary == "eof":
                    return b""
                raise OSError(errno.EIO, "synthetic partial read")
        return read(fd, n, offset)

    monkeypatch.setattr(os, "pread", observed)
    data, claim = collect(system_tree, "accounts")
    _, offset, size, reason, value, at = list(payloads(data))[kind == "group"]
    assert offset == 0 and size == len(raw) and b"synthetic-credential" not in data
    row = list(spans(data, magic=policy.MAGIC))[kind == "group"]
    assert policy.STAMP.unpack_from(row.data, policy.METADATA.size)[1] == inode
    if withheld:
        assert (
            not value
            and reason == "field_unknown"
            and "field_unknown" in claim["issues"]
        )
        if boundary == "replacement":
            assert "source_changed" in claim["issues"]
    else:
        assert reason == "read_error" and value == raw[: len(safe) + 9]
        assert data[at : at + len(value)] == value


@pytest.mark.parametrize(
    "scope,change,diagnostic",
    [
        ("accounts", "non_single", "system.links"),
        ("accounts", "credential", "system.account"),
        ("accounts", "uncertain_field", "system.account"),
        ("accounts", "inode", "system.stat"),
        ("accounts", "denied_bytes", "system.extent"),
        ("accounts", "single_unsupported", "system.reason"),
        ("accounts", "unrecognized_type", "system.stat"),
        ("units", "symlink_error_bytes", "system.link"),
        ("ssh", "keys_bytes", "system.metadata"),
        ("cron", "denied_directory_members", "system.directory"),
    ],
)
def test_public_verifier_rejects_rehashed_impossible_acquisition(
    workspace, synthetic_dispatch, scope, change, diagnostic
):
    with opened(workspace) as case:
        pub = p.capture_stream(case, STAGE, profile=SYSTEM)
    bundle = workspace / "bundles" / pub.bundle_id
    path = bundle / "manifest.json"
    manifest = json.loads(path.read_bytes())
    artifact = next(a for a in manifest["artifacts"] if a["scope_id"] == scope)
    claim = next(
        s["observed"][0]
        for row in manifest["attempts"]
        for s in row["scopes"]
        if s["scope_id"] == scope
    )
    object_path = bundle / artifact["path"]
    data = bytearray(object_path.read_bytes())
    rows = list(spans(data, magic=policy.MAGIC))
    at = (
        {
            "symlink_error_bytes": next(
                i
                for i, row in enumerate(rows)
                if bytes(row.data).endswith(b"/dev/null")
            ),
        }
        if scope == "units"
        else {"keys_bytes": len(rows) - 1, "denied_directory_members": 2}
    )
    index = at.get(change, 0)
    row = rows[index]
    namesize, offset, size = policy.METADATA.unpack_from(row.data)
    meta = policy.METADATA.size
    end = meta + 2 * policy.STAMP.size
    before, after = (
        src.Stamp(*policy.STAMP.unpack_from(row.data, pos))
        for pos in (meta, meta + policy.STAMP.size)
    )
    name, raw = bytes(row.data[end : end + namesize]), bytes(row.data[end + namesize :])
    reason = row.reason
    if change == "non_single":
        before, reason = before._replace(links=2), "source_changed"
    elif change in ("credential", "uncertain_field"):
        raw = (
            b"example:synthetic-credential:1:1::/:/bin/sh"
            if change == "credential"
            else b"example:!"
        )
        before = after = before._replace(size=max(size, len(raw)))
        reason = "source_changed"
    elif change == "inode":
        after, reason = after._replace(inode=after.inode + 1), "source_changed"
    elif change in ("denied_bytes", "denied_directory_members"):
        reason = "permission_denied"
    elif change == "single_unsupported":
        raw, reason = b"", "unsupported_source"
    elif change == "unrecognized_type":
        before = after = before._replace(mode=0xF000)
        raw, reason = b"", "unsupported_source"
    elif change == "symlink_error_bytes":
        reason = "read_error"
    else:
        raw = b"synthetic key payload"
    replacement = src.Observation(before, after, offset, raw, reason).pack(name)
    header = row.offset - len(row.name) - src.live.HEADER.size
    invalid = src.live.Record(
        row.name,
        src.live.Value(replacement, reason),
        row.start,
        row.end,
        row.mono,
        row.until,
    ).encode()
    updated = data[:header] + invalid + data[row.offset + len(row.data) :]
    # Rebuild all external lengths, hashes, and coverage bindings. Failure is
    # source policy, despite both the blob and manifest matching their hashes.
    claim["length"] = artifact["length"] = len(updated)
    scope_row = next(
        s for a in manifest["attempts"] for s in a["scopes"] if s["scope_id"] == scope
    )
    reasons = sorted(set(claim["issues"]) | ({reason} if reason else set()))
    claim["issues"] = scope_row["reasons"] = reasons
    scope_row.update(
        coverage="partial" if reasons else "complete",
        limitations=[SCOPED] if reasons else [],
    )
    key = hashlib.sha256(updated).hexdigest()
    object_path.rename(object_path.with_name(key))
    object_path.with_name(key).write_bytes(updated)
    artifact.update(sha256=key, path="raw/sha256/" + key)
    manifest_bytes = deterministic_bytes(manifest)
    path.write_bytes(manifest_bytes)
    with opened(bundle.parent) as parent:
        result = verify_bundle(
            parent,
            bundle.name,
            expected_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        )
    assert result.integrity == "verified" and result.authenticity_reference == "matched"
    assert (
        result.profile_consistency == "failed"
        and result.diagnostics[0].code == diagnostic
    )


# Exact encoded maxima include the magic, headers, file metadata, the maximum
# selected names (64 for homes, 255 otherwise), directory lists and payloads.
SCOPE_MAXIMA = {
    "accounts": (197_141, 3),
    "privilege": (142_422, 18),
    "cron": (395_215, 105),
    "units": (452_029, 137),
    "ssh": (145_037, 27),
    "auth-files": (131_430, 2),
    "auth-journal": (102_548, 3),
}


@pytest.fixture
def maximum_system(tmp_path):
    def write(path, length):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"X" * length)

    result = {}
    for scope, sources in policy.INVENTORY.items():
        for source in sources:
            if source.kind == "journal":
                moment = src.live.Record(
                    "result", src.live.Value(policy.RESULT.pack(1, 0)), 1, 2, 1, 2
                )
                rows = [
                    moment,
                    replace(
                        moment,
                        name="stdout",
                        value=src.live.Value(b"J" * policy.JOURNAL_BYTES),
                    ),
                    replace(
                        moment,
                        name="stderr",
                        value=src.live.Value(b"D" * policy.DIAGNOSTIC_BYTES),
                    ),
                ]
                data = encode(rows, magic=policy.MAGIC)
                result[scope] = data, policy.source_claim(scope, data)
                break
            directory = tmp_path / (
                source.path.removeprefix("/")
                + ("/systemd/system" if source.kind == "legacy" else "")
            )
            if not source.entries:
                write(directory, policy.FILE_BYTES)
                continue
            for i in range(source.entries):
                suffix = {
                    "unit": ".service.d",
                    "legacy": ".service.d",
                    "sshd.d": ".conf",
                }.get(source.kind, "")
                limit = 64 if source.kind == "own-homes" else 255
                prefix = f"{i:03}"
                name = prefix + "z" * (limit - len(prefix) - len(suffix)) + suffix
                child = directory / name
                if source.kind in ("unit", "legacy"):
                    for j in range(policy.NESTED_ENTRIES):
                        write(
                            child / (str(j) + "n" * 249 + ".conf"), policy.ENTRY_BYTES
                        )
                elif source.kind == "own-homes":
                    write(child / ".ssh/authorized_keys", policy.ENTRY_BYTES)
                else:
                    write(child, policy.ENTRY_BYTES)
        else:
            result[scope] = collect(tmp_path, scope)
    return result


def test_every_system_scope_at_exact_capacity(maximum_system):
    assert {
        scope: (len(data), claim["records"])
        for scope, (data, claim) in maximum_system.items()
    } == SCOPE_MAXIMA
    assert (
        sum(records for _, records in SCOPE_MAXIMA.values()) == policy.MAX_NEW_RECORDS
    )
    assert sum(length for length, _ in SCOPE_MAXIMA.values()) < 1536 << 10
    from linvest.live_framing import MAX_RECORDS

    assert all(
        length <= src.live.MAX_BATCH and records <= MAX_RECORDS
        for length, records in SCOPE_MAXIMA.values()
    )


@pytest.mark.parametrize("scenario", ["minimal", "maximum", "exhausted"])
def test_system_work_budget_and_explicit_recovery(
    workspace, maximum_system, monkeypatch, scenario
):
    from test_live import largest_process

    from linvest import live_framing, live_sources

    def sample(key, data=b"", reason=""):
        return live_sources.sample(key, lambda: live_sources.Value(data, reason))

    pids = [str(1_000_000_000 + i) for i in range(live_sources.PID_LIMIT)]
    enumeration = sample("pid.entries", "\n".join(pids).encode())

    def volatile(scope):
        if scope == "context":
            scalar = {
                "kernel.arch": b"x86_64",
                "worker.pid": b"1",
                "worker.euid": b"1000",
            }
            yield [
                sample(
                    key, scalar.get(key, b""), "" if key in scalar else "source_absent"
                )
                for key in live_framing.HOST
            ]
        elif scope == "visible":
            for at in range(0, len(pids), live_sources.BATCH_PIDS):
                rows = [enumeration]
                for pid in pids[at : at + live_sources.BATCH_PIDS]:
                    for row in largest_process(pid):
                        if row.name.split("/fd.")[-1].isdigit():
                            row = replace(
                                row,
                                value=replace(row.value, data=row.value.data[:1850]),
                            )
                        rows.append(row)
                yield rows
        else:
            yield [
                sample("ns.net", b"net:[1234]"),
                sample(
                    scope,
                    b"fixture\n".ljust(live_sources.TABLE_BYTES),
                    "malformed_input",
                ),
            ]

    def dispatch(inv, budget, deadline, admit, observe, cancelled, **settings):
        for scope in (
            *policy.SLOTS.get(inv.collector.slot, ()),
            *live_sources.SCOPES.get(inv.collector.slot, ()),
        ):
            reasons = ["source_absent"]
            if scenario != "minimal":
                if scope in maximum_system:
                    pieces = (maximum_system[scope],)
                else:
                    pieces = (
                        (data, live_framing.source_claim(scope, batch, data))
                        for batch, rows in enumerate(volatile(scope))
                        for data in (encode(rows),)
                    )
                reasons = set()
                for data, claim in pieces:
                    admit(
                        claim, (data[i : i + 16384] for i in range(0, len(data), 16384))
                    )
                    reasons.update(claim["issues"])
            observe({"scope": scope, "reasons": sorted(reasons)})
        return {"status": "success"}

    monkeypatch.setattr(supervision, "supervise_stream", dispatch)
    with opened(workspace) as case:
        if scenario == "exhausted":
            with pytest.raises(Rejected, match="limit.work"):
                p.capture_stream(case, STAGE, Limits(work=50_000), profile=SYSTEM)
            state = json.loads(checkpoint(workspace).read_bytes())
            committed = {a["sha256"] for a in state["body"]["manifest"]["artifacts"]}
            assert committed and not list((workspace / "bundles").iterdir())
            with pytest.raises(Rejected, match="limit.work"):
                p.recover(case, STAGE, limits=Limits(work=10))
            pub = p.recover(case, STAGE)
        else:
            pub = p.capture_stream(case, STAGE, profile=SYSTEM)
        verification = admitted(workspace, pub)
        assert verification.profile_consistency == "verified"
        assert p.recover(case, STAGE).disposition == "existing_synced"
    if scenario == "exhausted":
        assert verification.capture_state == "incomplete"
        assert {s.coverage for s in verification.coverage} >= {"unknown", "partial"}
        assert set(verification.snapshot.objects) == committed
    elif scenario == "minimal":
        assert pub.objects == 0 and all(
            s.coverage == "unavailable" for s in verification.coverage
        )
    else:
        doc = json.loads(verification.snapshot.manifest_bytes)
        assert pub.objects == len(doc["artifacts"]) == 17
        assert (
            sum(
                c["records"]
                for a in doc["attempts"]
                for s in a["scopes"]
                for c in s["observed"]
            )
            == 1188
        )
        assert pub.logical_bytes > 3_900_000
        # The maximum original combines all system and volatile source frames.
        from linvest import normalize
        from linvest.contract import Budget

        limits = Limits(work=100_000)
        budget = Budget(limits)
        framing = normalize.check_canonical_values
        counts = []

        def frame(document, phase):
            nodes = framing(document, phase)
            counts.append(nodes)
            return nodes

        with opened(workspace) as case:
            output = normalize.normalize(case, pub.bundle_id, version="1.0")
            product = workspace / "analyses" / output.analysis_id / "normalized.json"
            wire = product.read_bytes()
            body = json.loads(wire)["payload"]
            assert len(body["sources"]) == 1188
            assert not body["observations"] and len(body["diagnostics"]) == 67
            with monkeypatch.context() as patch:
                patch.setattr(normalize, "Budget", lambda _: budget)
                patch.setattr(normalize, "check_canonical_values", frame)
                with pytest.raises(Rejected, match="limit.work"):
                    normalize.normalize(case, pub.bundle_id, limits, version="1.0")
        (nodes,) = counts
        assert 0 < budget.remaining < nodes
        assert list(product.parent.parent.iterdir()) == [product.parent]
        assert product.read_bytes() == wire
        assert (
            admitted(workspace, pub).snapshot.manifest_bytes
            == verification.snapshot.manifest_bytes
        )
        print("maximum combined normalization", len(wire), nodes)
        from test_normal_linux import measure_b2, report_capacity

        with opened(workspace) as case:
            b2, metrics = measure_b2(
                case, pub, monkeypatch, label="maximum-byte-frames"
            )
        _, expanded = report_capacity(
            workspace, b2, metrics | {"original_bytes": pub.logical_bytes}
        )
        assert len(expanded["sources"]) == 1188
        from collections import Counter

        assert Counter(r["kind"] for r in expanded["observations"]) == {
            "host.architecture": 1,
            "worker.pid": 1,
            "worker.euid": 1,
            "process.enumeration": 4,
            "process.stat": 64,
            "process.executable_link": 64,
            "namespace.link": 5,
        }
        from test_normal_network import measure_b3, report_b3

        with opened(workspace) as case:
            b3, metrics = measure_b3(case, pub, monkeypatch, label="maximum-byte-b3")
        _, network, counts = report_b3(workspace, b3, metrics)
        assert len(network["sources"]) == 1188
        assert counts["descriptor.enumeration"] == 32
        assert not any(kind.startswith("socket.") for kind in counts)
        from test_normal_system import measure
        from test_normalize import read_dataset

        with opened(workspace) as case:
            c, metrics = measure(case, pub, monkeypatch, "maximum-byte-c")
        wire, dataset = read_dataset(workspace, c)
        assert len(dataset["sources"]) == 1188
        counts = Counter(r["kind"] for r in dataset["observations"])
        assert counts["cron.periodic_member"] == 48
        assert counts["ssh.authorized_keys_stat"] == 8
        assert counts["journal.result"] == 1
        assert counts["journal.entry"] == 0
        print(json.dumps(metrics | {"bytes": len(wire)}, sort_keys=True))
        assert (
            admitted(workspace, pub).snapshot.objects == verification.snapshot.objects
        )

    print(scenario, pub.coordinator_work_units, pub.objects, pub.logical_bytes)


@pytest.mark.parametrize(
    "scenario", ["normal", "abnormal", "silent", "closed_pipes", "inherited_pipe"]
)
def test_journal_deadline_and_exit_modes(monkeypatch, scenario):
    monkeypatch.setattr(journal, "SECONDS", 0.25)
    scripts = {
        "normal": "import os; os.write(1,b'fixture\\n'); os.write(2,b'diagnostic')",
        "abnormal": "import os; os.write(2,b'diagnostic'); os._exit(23)",
        "silent": "import time; time.sleep(3)",
        "closed_pipes": "import os,time; os.close(1); os.close(2); time.sleep(3)",
        # A direct child exits normally while an independent test-owned
        # descriptor below keeps its stdout pipe from reaching EOF.
        "inherited_pipe": "pass",
    }
    read_fd = write_fd = None
    if scenario == "inherited_pipe":
        read_fd, write_fd = os.pipe()
    with subprocess.Popen(
        [sys.executable, "-I", "-c", scripts[scenario]],
        stdout=subprocess.PIPE if write_fd is None else write_fd,
        stderr=subprocess.PIPE,
    ) as child:
        if read_fd is not None:
            child.stdout = os.fdopen(read_fd, "rb")
        try:
            out, err, flags = journal.streams(child)
        finally:
            if write_fd is not None:
                os.close(write_fd)
        assert child.returncode == {
            "normal": 0,
            "abnormal": 23,
            "inherited_pipe": 0,
        }.get(scenario, -9)
    assert out == (b"fixture\n" if scenario == "normal" else b"")
    assert err == (b"diagnostic" if scenario in ("normal", "abnormal") else b"")
    assert flags == (
        0 if scenario in ("normal", "abnormal") else policy.JOURNAL_TIMEOUT
    )


@pytest.mark.parametrize("fault", ["kill", "reap"])
def test_journal_lifecycle_failure_closes_pipes_without_unbounded_wait(
    monkeypatch, fault
):
    from types import SimpleNamespace

    with src.live.opened(os.open("/proc/self/exe", os.O_PATH)) as pin:
        real_fstat = os.fstat
        binary = None

        def open_binary(*args, **kwargs):
            nonlocal binary
            binary = os.dup(pin)
            return binary

        def fstat(fd):
            if fd == binary:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o755, st_nlink=1, st_uid=0
                )
            return real_fstat(fd)

        monkeypatch.setattr(journal, "_open", open_binary)
        monkeypatch.setattr(journal.os, "fstat", fstat)
        monkeypatch.setattr(journal, "filesystem_type", lambda _: src.FILESYSTEMS[0])
        monkeypatch.setattr(
            journal.ctypes, "CDLL", lambda _: SimpleNamespace(prctl=lambda *args: 0)
        )

        class Child:
            def __init__(self):
                self.stdout, self.stderr = (
                    os.fdopen(os.open(os.devnull, os.O_RDONLY), "rb") for _ in range(2)
                )
                self.returncode = None
                self.waits = []
                self.signals = 0

            def __enter__(self):
                pytest.fail("unbounded Popen context manager used")

            def wait(self, timeout=None):
                assert timeout is not None
                self.waits.append(timeout)
                raise subprocess.TimeoutExpired("fixture", timeout)

            def kill(self):
                self.signals += 1
                if fault == "kill":
                    raise PermissionError(errno.EPERM, "synthetic signal failure")

        child = Child()

        def launch(args, **kwargs):
            assert args == (policy.JOURNAL_PATH, *policy.JOURNAL_ARGS)
            assert kwargs["executable"] == f"/proc/self/fd/{kwargs['pass_fds'][0]}"
            assert kwargs["stdin"] == subprocess.DEVNULL
            assert (
                kwargs["env"] == {"LC_ALL": "C", "TZ": "UTC"} and kwargs["cwd"] == "/"
            )
            assert not kwargs.get("start_new_session") and "process_group" not in kwargs
            return child

        monkeypatch.setattr(journal.subprocess, "Popen", launch)
        # select supports the mock /dev/null pipes and reports EOF on both.
        monkeypatch.setattr(
            journal.selectors, "DefaultSelector", journal.selectors.SelectSelector
        )
        with pytest.raises(RuntimeError, match="journal utility lifecycle failed"):
            journal.query(pin)
        assert child.stdout.closed and child.stderr.closed
        assert child.signals == 1 and len(child.waits) == (1 if fault == "kill" else 2)
        if fault == "reap":
            assert child.waits[-1] == journal.REAP_SECONDS


@pytest.mark.parametrize("scenario", ["cancel", "inherited"])
def test_outer_supervisor_stops_journal_process_group(tmp_path, monkeypatch, scenario):
    import time

    from linvest.contract import Budget

    ready = tmp_path / "utility-ready"
    utility = "import os,sys,time; from pathlib import Path\n"
    if scenario == "inherited":
        utility += "if os.fork(): os._exit(0)\n"
    utility += "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(20)"
    peer = (
        "import subprocess,sys; from linvest import system_journal; "
        f"child=subprocess.Popen([sys.executable,'-I','-c',{utility!r},sys.argv[1]],"
        "stdout=subprocess.PIPE,stderr=subprocess.PIPE); "
        "system_journal.SECONDS=0.4; out,err,flags=system_journal.streams(child); "
        "assert child.returncode == 0 and flags == 1"
    )
    launched = []

    def launch(inv):
        child = subprocess.Popen(
            [sys.executable, "-I", "-c", peer, str(ready)],
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        launched.append(child)
        return child

    handles = []

    def cancelled():
        if handles:
            return False
        try:
            pid = int(ready.read_text())
        except (FileNotFoundError, ValueError):
            return False
        assert os.getpgid(pid) == launched[0].pid
        # Pin the original proc directory. Some supported Python builds lack
        # pidfd_open, and checking a fresh path could see a reused PID.
        handles.append(os.open(f"/proc/{pid}", os.O_DIRECTORY | os.O_CLOEXEC))
        return scenario == "cancel"

    monkeypatch.setattr(supervision, "_launch", launch)
    assignment = supervision.Assignment(SYSTEM.collectors[-1], STAGE)

    def run():
        supervision._run(
            assignment,
            Budget(Limits()),
            time.monotonic() + 4,
            lambda reader: reader.read(1),
            cancelled,
        )

    try:
        if scenario == "cancel":
            with pytest.raises(KeyboardInterrupt):
                run()
        else:
            run()
            assert launched[0].returncode == 0
        assert launched[0].returncode is not None and len(handles) == 1
        with pytest.raises(ChildProcessError):
            os.waitpid(launched[0].pid, os.WNOHANG)
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            try:
                with src.live.opened(
                    os.open("stat", os.O_RDONLY, dir_fd=handles[0])
                ) as status:
                    state = os.read(status, 4096).rpartition(b")")[2].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                break
            if state in (b"Z", b"X"):
                break
            time.sleep(0.01)
        else:
            pytest.fail("journal group member remained active after supervisor cleanup")
    finally:
        for fd in handles:
            os.close(fd)
