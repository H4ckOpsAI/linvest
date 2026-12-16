"""Qualify original publication through the CLI using the frozen M07 evidence."""

import errno
import json
import os
import stat
from pathlib import Path

import pytest
from test_m14a import (
    REFERENCE,
    copy_bundle,
    installed_defaults,  # noqa: F401 - activate shared pytest fixture
    qualification_import,  # noqa: F401 - activate shared pytest fixture
    sha,
)
from test_m14a import command as command  # noqa: PLC0414 - re-export pytest fixture
from test_m14b import case_state
from test_m14b import rejected_case_command as rejected_case_command  # noqa: PLC0414
from test_report import encode

from linvest import storage


def original_members(root, manifest, objects, files):
    blobs = root / "raw/sha256"
    directories = {root, blobs.parent, blobs}
    expected = {root / "manifest.json": manifest}
    expected.update({blobs / digest: data for digest, data in objects.items()})
    assert {root, *root.rglob("*")} == directories | expected.keys()
    for path in directories:
        assert path.lstat().st_mode == stat.S_IFDIR | 0o700
    for path, data in expected.items():
        assert files[path][0] == data
        info = path.lstat()
        assert info.st_mode == stat.S_IFREG | 0o600 and info.st_nlink == 1
    return directories | expected.keys()


@pytest.mark.parametrize("boundary", ["before_rename", "source_sync", "acknowledged"])
def test_original_publication(
    workspace, command, rejected_case_command, monkeypatch, boundary
):
    prior = copy_bundle(workspace, REFERENCE, REFERENCE.name)
    collect = ("collect", "--synthetic", "--case", workspace)
    command("replay", "--case", workspace, prior.name)
    prior_files, prior_members = case_state(workspace)
    objects = {f.name: f.read_bytes() for f in (REFERENCE / "raw/sha256").iterdir()}
    rename, fsync = storage.rename_new, os.fsync
    candidate_inode = None
    rename_parents = []
    acknowledged = []

    def publish(source, name, target, destination):
        nonlocal candidate_inode
        if destination.startswith("bundle-"):
            assert name == destination
            candidate_inode = os.stat(name, dir_fd=source, follow_symlinks=False).st_ino
            rename_parents.extend([target, source])
            if boundary == "before_rename":
                raise OSError(errno.EIO, "injected before rename")
        rename(source, name, target, destination)

    def flush(fd):
        if rename_parents and fd in rename_parents:
            if boundary == "source_sync" and fd == rename_parents[1]:
                raise OSError(errno.EIO, "injected source parent sync failure")
            fsync(fd)
            acknowledged.append(Path(os.readlink(f"/proc/self/fd/{fd}")).name)
        else:
            fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(storage, "rename_new", publish)
        patch.setattr(os, "fsync", flush)
        if boundary == "acknowledged":
            result = command(*collect)
            assert result["disposition"] == "published_synced"
        elif boundary == "source_sync":
            result = rejected_case_command(
                *collect,
                code="publication.visible_sync_unconfirmed",
                status=7,
                disposition="visible_sync_unconfirmed",
            )
        else:
            result = rejected_case_command(
                *collect, code="publication.rename_failed", status=7
            )
    assert (
        acknowledged
        == {
            "before_rename": [],
            "source_sync": ["bundles"],
            "acknowledged": ["bundles", "tmp"],
        }[boundary]
    )

    token = result["transaction"]
    name = f"bundle-{token}"
    stage = workspace / f".stage-{token}"
    temporary = stage / "tmp"
    checkpoint = stage / "checkpoint.json"
    staged_blobs = stage / "raw/sha256"
    final = workspace / "bundles" / name
    files, members = case_state(workspace)
    envelope = json.loads(files[checkpoint][0])
    assert envelope["version"] == 1
    body = envelope["body"]
    assert envelope["sha256"] == sha(encode(body))
    assert body["sealed"] and body["active"] is None
    sealed = body["manifest"]
    assert sealed["state"] == "complete" and sealed["bundle_id"] == name
    assert sealed["reasons"] == []
    staged = {staged_blobs / key for key in objects}
    assert {path.name: files[path][0] for path in staged} == objects
    stage_members = {
        stage,
        temporary,
        checkpoint,
        staged_blobs.parent,
        staged_blobs,
        *staged,
    }
    unpublished = boundary == "before_rename"
    visible = temporary / name if unpublished else final
    assert final.exists() == (not unpublished)
    assert visible.stat().st_ino == candidate_inode
    assert members == (
        prior_members
        | stage_members
        | original_members(visible, encode(sealed), objects, files)
    )
    assert {path: files[path] for path in prior_files} == prior_files

    expected = sealed
    if unpublished:
        expected = dict(
            sealed,
            state="incomplete",
            reasons=["interrupted"],
            context=dict(sealed["context"], ended_utc=None, duration_ns=None),
        )
    recovered = command("recover", "--case", workspace, token, status=int(unpublished))
    assert recovered["disposition"] == (
        "published_synced" if unpublished else "existing_synced"
    )
    digest = sha(encode(expected))
    assert recovered["bundle_id"] == name and recovered["manifest_sha256"] == digest
    assert (
        recovered["objects"],
        recovered["physical_bytes"],
        recovered["logical_bytes"],
    ) == (3, 82, 82)
    if boundary == "acknowledged":
        assert result["manifest_sha256"] == digest

    after, after_members = case_state(workspace)
    assert after_members == (
        prior_members
        | stage_members
        | original_members(final, encode(expected), objects, after)
    )
    assert {path: after[path] for path in prior_files} == prior_files
    assert {path: after[path] for path in staged} == {
        path: files[path] for path in staged
    }
    for key in objects:
        assert after[final / "raw/sha256" / key][1] != after[staged_blobs / key][1]
    if unpublished:
        new_checkpoint = json.loads(after[checkpoint][0])
        assert new_checkpoint == {
            "version": 1,
            "body": dict(body, manifest=expected),
            "sha256": sha(encode(dict(body, manifest=expected))),
        }
    else:
        assert (after, after_members) == (files, members)
        assert final.stat().st_ino == candidate_inode

    verified = command(
        "verify", final, "--manifest-sha256", digest, status=int(unpublished)
    )
    assert verified["authenticity_reference"] == "matched"
    assert verified["disposition"] == (
        "valid_incomplete" if unpublished else "valid_complete"
    )
    repeated = command("recover", "--case", workspace, token, status=int(unpublished))
    assert (
        repeated["disposition"],
        repeated["bundle_id"],
        repeated["manifest_sha256"],
    ) == ("existing_synced", name, digest)
    assert case_state(workspace) == (after, after_members)
