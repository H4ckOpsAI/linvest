import errno
import os
import stat

import pytest
from conftest import FIXTURES

from linvest import Limits, validate_analysis, verify_bundle
from linvest import filesystem as fs


@pytest.mark.parametrize(
    "path",
    [
        "../x",
        "/tmp/x",
        "raw//sha256/x",
        "./raw/sha256/x",
        "raw/../x",
        "raw\\sha256\\x",
        "raw/sha256/x\x00",
        "raw/sha256/" + "F" * 64,
        "raw/sha256/" + "a" * 64,
    ],
)
def test_artifact_path_is_exact(case, path, monkeypatch):
    case.manifest["artifacts"][0]["path"] = path
    case.save()
    original = fs._open

    def guard(fd, name, flags):
        assert name in {"bundle-demo", "manifest.json"}
        return original(fd, name, flags)

    monkeypatch.setattr(fs, "_open", guard)
    assert case.verify().diagnostics[0].code == "filesystem.artifact_path"


@pytest.mark.parametrize("member", [".", "raw", "raw/sha256", "manifest.json", "blob"])
def test_no_symlinks(case, member):
    path = case.blob() if member == "blob" else case.root / member
    moved = case.root.parent / "elsewhere"
    path.rename(moved)
    path.symlink_to(moved)
    assert case.verify().diagnostics[0].code == "filesystem.link"


@pytest.mark.parametrize("member", ["manifest", "blob"])
def test_hardlink(case, member):
    path = case.blob() if member == "blob" else case.manifest_path
    os.link(path, case.root.parent / "alias")
    assert case.verify().diagnostics[0].code == "filesystem.file_type"


@pytest.mark.parametrize("kind", ["fifo", "directory"])
def test_special_objects(case, kind):
    path = case.blob()
    path.unlink()
    if kind == "fifo":
        os.mkfifo(path)
    else:
        path.mkdir()
    assert case.verify().diagnostics[0].code == "filesystem.file_type"


@pytest.mark.parametrize("mode", [stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK])
def test_no_activation_of_nonregular_inode(case, mode, monkeypatch):
    stamp = fs._stamp

    def changed(fd):
        before = stamp(fd)
        return before._replace(mode=mode) if stat.S_ISREG(before.mode) else before

    monkeypatch.setattr(fs, "_stamp", changed)
    assert case.verify().diagnostics[0].code == "filesystem.file_type"


def test_unexpected_missing_and_tampered(case):
    obj = case.blob()
    data = obj.read_bytes()
    obj.write_bytes(data.upper())
    assert case.verify().diagnostics[0].code == "integrity.digest"
    obj.unlink()
    assert case.verify().diagnostics[0].code == "filesystem.missing"
    obj.with_name("a" * 64).write_bytes(data)
    assert case.verify().diagnostics[0].code == "filesystem.unexpected"


@pytest.mark.parametrize("name", ["checkpoint.json", "raw/more", "raw/sha256/tmp"])
def test_extra_members(case, name):
    (case.root / name).mkdir()
    assert case.verify().diagnostics[0].code == "filesystem.unexpected"


def test_wrong_declared_digest(case):
    blob = case.blob()
    fake = "a" * 64
    blob.rename(blob.with_name(fake))
    case.manifest["artifacts"][0].update(sha256=fake, path="raw/sha256/" + fake)
    case.save()
    assert case.verify().diagnostics[0].code == "integrity.digest"


def test_read_only_and_detached_snapshot(case):
    paths = [case.root, *case.root.rglob("*")]
    for path in paths:
        path.chmod(0o500 if path.is_dir() else 0o400)
        os.utime(path, ns=(1, 1))
    try:

        def stamps():
            return [
                (
                    s.st_size,
                    s.st_atime_ns,
                    s.st_mtime_ns,
                    s.st_ctime_ns,
                    s.st_mode,
                    s.st_nlink,
                )
                for s in (p.stat() for p in paths)
            ]

        before = stamps()
        result = case.verify()
        assert result.disposition == "valid_complete"
        assert stamps() == before
    finally:
        for path in paths:
            path.chmod(0o700 if path.is_dir() else 0o600)
    case.blob().write_bytes(b"changed")
    assert result.snapshot.resolve("p", 0, 2) == b"41"
    assert result.snapshot.resolve("p", 0, 2).readonly
    assert (
        validate_analysis(
            result.snapshot, (FIXTURES / "analysis.json").read_bytes()
        ).disposition
        == "valid"
    )
    assert case.verify().snapshot is None


def test_exact_eof_and_cleanup_on_failure(case, monkeypatch):
    read = os.read
    before = set(os.listdir("/proc/self/fd"))

    def trailing(fd, n):
        if n == 1:
            return b"x"
        return read(fd, n)

    with monkeypatch.context() as m:
        m.setattr(fs.os, "read", trailing)
        for _ in range(8):
            assert case.verify().diagnostics[0].code == "integrity.length"
    assert set(os.listdir("/proc/self/fd")) == before
    assert case.verify().snapshot is not None


def test_short_reads_and_interruption(case, monkeypatch):
    read = os.read
    with monkeypatch.context() as m:
        m.setattr(fs.os, "read", lambda fd, n: read(fd, min(n, 11)))
        assert case.verify().disposition == "valid_complete"
    for error in (InterruptedError(errno.EINTR, "test"), OSError(errno.EIO, "test")):

        def stop(fd, n, error=error):
            raise error

        with monkeypatch.context() as m:
            m.setattr(fs.os, "read", stop)
            assert case.verify().diagnostics[0].code == "filesystem.io"
    assert case.verify().snapshot is not None


def test_premature_eof(case, monkeypatch):
    monkeypatch.setattr(fs.os, "read", lambda fd, n: b"")
    assert case.verify().diagnostics[0].code == "integrity.length"


def test_pinned_inode_during_replacement(case, monkeypatch):
    path = case.blob()
    old_open = os.open
    changed = False

    def race(name, flags, *args, **kwargs):
        nonlocal changed
        if isinstance(name, str) and name.startswith("/proc/self/fd/") and not changed:
            pinned = int(name.rsplit("/", 1)[1])
            if os.fstat(pinned).st_ino == path.stat().st_ino:
                changed = True
                path.rename(case.root.parent / "old-object")
                path.symlink_to(case.root.parent / "replacement-never-read")
        return old_open(name, flags, *args, **kwargs)

    monkeypatch.setattr(fs.os, "open", race)
    assert case.verify().diagnostics[0].code == "filesystem.changed"
    assert changed


def test_visibility_at_publication_boundary(case):
    stage = case.root.with_name(".stage-fixture")
    case.root.rename(stage)
    assert case.verify().diagnostics[0].code == "filesystem.missing"
    stage.rename(case.root)
    assert case.verify().disposition == "valid_complete"


def test_cross_mount_to_private_temp_tree(tmp_path):
    # Exercise the kernel flag using the pre-existing temporary filesystem mount.
    # Pass only the relative path to our own directory and never enumerate ancestors.
    ancestor = tmp_path
    while (
        ancestor != ancestor.parent
        and ancestor.stat().st_dev == ancestor.parent.stat().st_dev
    ):
        ancestor = ancestor.parent
    if ancestor == ancestor.parent:
        pytest.skip("temporary tree has no distinct mounted ancestor")
    fd = os.open(ancestor.parent, os.O_DIRECTORY)
    try:
        with pytest.raises(OSError) as error:
            fs._open(fd, str(tmp_path.relative_to(ancestor.parent)), os.O_PATH)
        assert error.value.errno == errno.EXDEV
    finally:
        os.close(fd)


def test_unsupported_platform_fails_closed(case, monkeypatch):
    monkeypatch.setattr(fs.platform, "machine", lambda: "unqualified")
    assert case.verify().diagnostics[0].code == "filesystem.unsupported"


def test_invalid_parent_and_child():
    assert verify_bundle(-100, "bundle-demo").diagnostics[0].code == "filesystem.parent"
    for name in [
        "/absolute",
        "../parent",
        "component/name",
        "name\n",
        "",
        ".stage-test",
    ]:
        assert verify_bundle(-100, name).diagnostics[0].code == "filesystem.bundle_name"


@pytest.mark.parametrize(
    ("limit", "threshold", "code"),
    [
        ("directory_entries", 6, "limit.entries"),
        ("artifact_bytes", 34, "limit.artifact"),
        ("physical_bytes", 82, "limit.physical"),
        ("logical_bytes", 82, "limit.logical"),
        ("records", 19, "limit.records"),
        ("references", 14, "limit.references"),
    ],
)
def test_resource_boundaries(case, limit, threshold, code):
    assert (
        case.verify(limits=Limits(**{limit: threshold})).disposition == "valid_complete"
    )
    assert (
        case.verify(limits=Limits(**{limit: threshold - 1})).diagnostics[0].code == code
    )
