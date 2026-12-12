"""M10-C-R1 production-path vectors for journal and lexical boundaries."""

import hashlib
import json
import struct

import pytest
from test_normal_linux import dispatcher, host_samples
from test_normal_network import capture, tables
from test_normal_system import collect_all, journal_stream, resolved, write
from test_normalize import original_bytes, read_dataset
from test_persistence import STAGE, admitted, opened
from test_system import system_tree  # noqa: F401

from linvest import live_sources, normalize, persistence, supervision
from linvest import system_policy as policy
from linvest.contract import Rejected, deterministic_bytes
from linvest.live_framing import encode
from linvest.system_profile import SYSTEM

ENTRY = b'{"MESSAGE":"complete sibling"}'
TAIL = b'{"MESSAGE":"unterminated but valid JSON"}'


@pytest.mark.parametrize(
    "case_name",
    [
        "nonzero",
        "timeout",
        "stdout_limit",
        "stderr_limit",
        "stderr_only",
        "record_limit",
        "stdout_and_record_limit",
        "empty",
    ],
)
def test_review_admitted_journal_streams(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
    case_name,
):
    code, flags = 1, 0
    entry, message = ENTRY, b"complete sibling"
    stderr, tail = b"", b""
    reasons = {"field_unknown", "read_error"}
    count = 1
    if case_name == "timeout":
        code, flags = -9, policy.JOURNAL_TIMEOUT
        reasons.add("time_limit")
        tail = TAIL
    elif case_name == "stdout_limit":
        code, flags = -9, policy.JOURNAL_STDOUT_LIMIT
        reasons.add("byte_limit")
        message = b"x" * 1000
        entry = b'{"MESSAGE":"' + message + b'"}'
        count, tail_size = divmod(policy.JOURNAL_BYTES, len(entry) + 1)
        tail = entry[:tail_size]
    elif case_name == "stderr_limit":
        code, flags = -9, policy.JOURNAL_STDERR_LIMIT
        reasons.add("byte_limit")
        stderr = b"d" * policy.DIAGNOSTIC_BYTES
        tail = TAIL
    elif case_name == "stderr_only":
        code, count, stderr = 0, 0, b"private diagnostic only"
    elif case_name in ("record_limit", "stdout_and_record_limit"):
        code, flags = -9, policy.JOURNAL_RECORD_LIMIT
        reasons.add("record_limit")
        count = policy.LOG_RECORDS
        if case_name == "stdout_and_record_limit":
            flags |= policy.JOURNAL_STDOUT_LIMIT
            reasons.add("byte_limit")
            # The last retained record ends in the same input chunk that hits
            # the byte ceiling. The worker discards the extra record fragment.
            message = b"x" * 368
            entry = b'{"MESSAGE":"' + message + b'"}'
    elif case_name == "empty":
        code, count = 0, 0
        reasons.remove("read_error")
    stdout = (entry + b"\n") * count + tail
    result = struct.pack("!iB", code, flags)
    system = collect_all(system_tree, journal_stream(result, stdout, stderr))
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=system)
        before = original_bytes(workspace, pub)
        out = normalize.normalize(case, pub.bundle_id, version="1.3")
        retry = normalize.normalize(case, pub.bundle_id, version="1.3")
    assert original_bytes(workspace, pub) == before
    wire, payload = read_dataset(workspace, out)
    assert read_dataset(workspace, retry)[0] == wire
    if stderr:
        assert stderr not in wire
    snapshot = admitted(workspace, pub).snapshot
    coverage = next(c for c in payload["coverage"] if c["scope_id"] == "auth-journal")
    assert coverage["coverage"] == "partial" and set(coverage["reasons"]) == reasons
    sources = {row["selector"]: (i, row) for i, row in enumerate(payload["sources"])}
    for stream, status, raw in (
        ("result", "parsed", result),
        ("stdout", "partial", stdout),
        ("stderr", "metadata", stderr),
    ):
        row = sources[stream][1]
        assert row["status"] == status and row["reason"] == ""
        assert row["payload"]["length"] == len(raw)
        frame = bytes(snapshot.resolve(**row["frame_ref"]))
        assert frame[live_sources.HEADER.size :] == stream.encode() + raw
    (result_row,) = [
        r for r in payload["observations"] if r["kind"] == "journal.result"
    ]
    resolved(snapshot, result_row, "exit_code", code, result[:4])
    resolved(snapshot, result_row, "flags", flags, result[4:])
    rows = [r for r in payload["observations"] if r["kind"] == "journal.entry"]
    assert len(rows) == count
    for i, row in enumerate(rows):
        assert row["source_index"] == sources["stdout"][0]
        assert row["raw_ref"]["offset"] == sources["stdout"][1]["payload"][
            "offset"
        ] + i * (len(entry) + 1)
        assert bytes(snapshot.resolve(**row["raw_ref"])) == entry
        resolved(snapshot, row, "message", message.decode(), b'"' + message + b'"')
    diagnostics = [
        d for d in payload["diagnostics"] if d["source_index"] == sources["stdout"][0]
    ]
    if tail:
        (diagnostic,) = diagnostics
        assert diagnostic["reason"] == "incomplete_line"
        assert bytes(snapshot.resolve(**diagnostic["raw_ref"])) == tail
    else:
        assert not diagnostics


def _unavailable_journal(*, stdout=b"", result=b"", stream_reason=""):
    return encode(
        [
            live_sources.Record(name, live_sources.Value(data, reason), 1, 2, 11, 12)
            for name, data, reason in (
                ("result", result, "permission_denied"),
                ("stdout", stdout, stream_reason),
                ("stderr", b"", ""),
            )
        ],
        magic=policy.MAGIC,
    )


@pytest.mark.parametrize(
    "fields",
    [
        {"stdout": ENTRY + b"\n"},
        {"result": struct.pack("!iB", 0, 0)},
        {"stream_reason": "permission_denied"},
    ],
)
def test_review_verifier_rejects_reason_with_journal_bytes(fields):
    with pytest.raises(Rejected, match=r"system\.journal"):
        policy.source_claim("auth-journal", _unavailable_journal(**fields))


def test_review_rehashed_journal_reason_with_stdout_rejects_normalization(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
):
    raw, claim = journal_stream(struct.pack("!iB", 0, 0), ENTRY + b"\n")
    with opened(workspace) as case:
        pub = capture(
            case, monkeypatch, tables(), system=collect_all(system_tree, (raw, claim))
        )
        root = workspace / "bundles" / pub.bundle_id
        manifest_path = root / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        artifact = next(
            a for a in manifest["artifacts"] if a["scope_id"] == "auth-journal"
        )
        data = bytearray(raw)
        struct.pack_into(
            "!B",
            data,
            len(policy.MAGIC) + 2,
            live_sources.REASONS.index("permission_denied"),
        )
        digest = hashlib.sha256(data).hexdigest()
        old_blob = root / artifact["path"]
        new_blob = old_blob.with_name(digest)
        old_blob.rename(new_blob)
        new_blob.write_bytes(data)
        artifact.update(sha256=digest, path=f"raw/sha256/{digest}")
        manifest_bytes = deterministic_bytes(manifest)
        manifest_path.write_bytes(manifest_bytes)
        with pytest.raises(Rejected, match=r"system\.journal"):
            normalize.normalize(
                case,
                pub.bundle_id,
                expected_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
                version="1.3",
            )
    assert not (workspace / "analyses").exists()


def test_review_unavailable_journal_has_only_coverage(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
):
    raw = _unavailable_journal()
    claim = policy.source_claim("auth-journal", raw)
    assert not claim["usable"] and claim["issues"] == ["permission_denied"]
    dispatch = dispatcher(
        [],
        host_samples(),
        {},
        tables=tables(),
        system=collect_all(system_tree, (raw, claim)),
    )

    def without_unavailable_frame(
        inv, budget, deadline, admit, observe, cancelled, **settings
    ):
        def usable(claim, chunks):
            if claim["scope"] != "auth-journal":
                admit(claim, chunks)

        return dispatch(inv, budget, deadline, usable, observe, cancelled, **settings)

    monkeypatch.setattr(supervision, "supervise_stream", without_unavailable_frame)
    with opened(workspace) as case:
        pub = persistence.capture_stream(case, STAGE, profile=SYSTEM)
        out = normalize.normalize(case, pub.bundle_id, version="1.3")
    _, payload = read_dataset(workspace, out)
    coverage = next(c for c in payload["coverage"] if c["scope_id"] == "auth-journal")
    assert coverage["coverage"] == "unavailable"
    assert coverage["reasons"] == ["permission_denied"] and not coverage["has_artifact"]
    assert not any(row["selection"] == "journal" for row in payload["sources"])
    assert not any(
        row["kind"].startswith("journal.") for row in payload["observations"]
    )


@pytest.mark.parametrize(
    "damage", ["missing_entry", "missing_tail", "flags", "stdout_reason"]
)
def test_review_partial_journal_mutation_rejects_publication(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
    damage,
):
    frames = journal_stream(
        struct.pack("!iB", -9, policy.JOURNAL_TIMEOUT), ENTRY + b"\n" + TAIL
    )
    build = normalize._payload

    def mutate(*args, **kwargs):
        payload = build(*args, **kwargs)
        stdout_index, stdout = next(
            (i, row)
            for i, row in enumerate(payload["sources"])
            if row["selector"] == "stdout"
        )
        if damage == "missing_entry":
            payload["observations"][:] = [
                row for row in payload["observations"] if row["kind"] != "journal.entry"
            ]
        elif damage == "missing_tail":
            payload["diagnostics"][:] = [
                row
                for row in payload["diagnostics"]
                if row["source_index"] != stdout_index
            ]
        elif damage == "flags":
            next(
                row
                for row in payload["observations"]
                if row["kind"] == "journal.result"
            )["fields"]["flags"]["value"] = 0
        else:
            stdout["reason"] = "time_limit"
        return payload

    with opened(workspace) as case:
        pub = capture(
            case, monkeypatch, tables(), system=collect_all(system_tree, frames)
        )
        before = original_bytes(workspace, pub)
        prior = normalize.normalize(case, pub.bundle_id, version="1.3")
        with monkeypatch.context() as patch:
            patch.setattr(normalize, "_payload", mutate)
            with pytest.raises(
                Rejected, match=r"normalization\.(source|field|projection)"
            ):
                normalize.normalize(case, pub.bundle_id, version="1.3")
        retry = normalize.normalize(case, pub.bundle_id, version="1.3")
    assert len(list((workspace / "analyses").iterdir())) == 2
    assert read_dataset(workspace, retry)[0] == read_dataset(workspace, prior)[0]
    assert original_bytes(workspace, pub) == before


@pytest.mark.parametrize("family", ["sudo", "ssh"])
def test_review_configuration_nul_is_diagnostic_with_valid_sibling(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
    family,
):
    path, declaration, field_name, value = (
        ("etc/sudoers", b"alice ALL=/bin/true", "command", b"/bin/true")
        if family == "sudo"
        else ("etc/ssh/sshd_config", b"Port 22", "value", b"22")
    )
    invalid = (
        declaration + b"\0 # before comment",
        declaration + b" # after comment\0",
        b"  # full comment\0",
    )
    if family == "sudo":
        invalid += (b'alice ALL="/bad \\\nnext\0 # open quote',)
    write(system_tree, path, b"\n".join((*invalid, declaration, b"")))
    system = collect_all(system_tree, journal_stream(struct.pack("!iB", 0, 0), b""))
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=system)
        before = original_bytes(workspace, pub)
        out = normalize.normalize(case, pub.bundle_id, version="1.3")
    _, payload = read_dataset(workspace, out)
    snap = admitted(workspace, pub).snapshot
    index = next(
        i for i, row in enumerate(payload["sources"]) if row["selector"] == "/" + path
    )
    rows = [r for r in payload["observations"] if r["source_index"] == index]
    diagnostics = [r for r in payload["diagnostics"] if r["source_index"] == index]
    assert [bytes(snap.resolve(**r["raw_ref"])) for r in rows] == [declaration]
    resolved(snap, rows[0], field_name, value.decode(), value)
    assert [
        (r["reason"], bytes(snap.resolve(**r["raw_ref"]))) for r in diagnostics
    ] == [("malformed_input", raw) for raw in invalid]
    assert payload["sources"][index]["status"] == "partial"
    assert original_bytes(workspace, pub) == before


def test_review_configuration_comments_and_continuations(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
):
    sudo = {
        b"  # 2026: scaffolding": None,
        b"#2026 maintenance notes": None,
        b"#2026.12 notes \\": None,
        b"": None,
        b" \t ": None,
        b'#0123, %#40 ALL=(#0007 : %#90) /bin/echo "hash # quoted" \\#literal #123 note \\': (
            "command",
            b'/bin/echo "hash # quoted" \\#literal',
        ),
        b"User_Alias PEOPLE = #15, !%#25 #123 note": ("body", b"#15, !%#25"),
        b"Defaults>#017 env_reset #123 note": ("body", b">#017 env_reset"),
        b"alice ALL=/bin/true": ("command", b"/bin/true"),
        b'#include "/fixture/file # name" # comment': (
            "body",
            b'"/fixture/file # name"',
        ),
        b"@includedir /fixture/drop\\#ins # comment": ("body", b"/fixture/drop\\#ins"),
        b"alice ALL=/bin/echo \\\n  continued": ("declaration", b"rule"),
        b"bob ALL=/bin/echo \\\\": ("command", b"/bin/echo \\\\"),
        b"carol ALL=/bin/false": ("command", b"/bin/false"),
    }
    ssh = {
        b"#2026 maintenance notes \\": None,
        b"": None,
        b" \t ": None,
        b'Include "/fixture/user # files" # comment': (
            "value",
            b'"/fixture/user # files"',
        ),
        b"AuthorizedKeysFile /fixture/user\\#keys # comment": (
            "value",
            b"/fixture/user\\#keys",
        ),
        b'Port 2222 # comment with " and \\': ("value", b"2222"),
        b'AllowUsers "bad quote # remains in value': None,
        b"Port 2223": ("value", b"2223"),
    }
    for path, vectors in (("etc/sudoers", sudo), ("etc/ssh/sshd_config", ssh)):
        write(system_tree, path, b"\n".join(vectors) + b"\n")
    system = collect_all(system_tree, journal_stream(struct.pack("!iB", 0, 0), b""))
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=system)
        out = normalize.normalize(case, pub.bundle_id, version="1.3")
    _, payload = read_dataset(workspace, out)
    snap = admitted(workspace, pub).snapshot
    for path, vectors, codes in (
        (
            "/etc/sudoers",
            sudo,
            ["unresolved_include", "unresolved_include", "unsupported_syntax"],
        ),
        ("/etc/ssh/sshd_config", ssh, ["unresolved_include", "malformed_input"]),
    ):
        index = next(
            i for i, row in enumerate(payload["sources"]) if row["selector"] == path
        )
        rows = [row for row in payload["observations"] if row["source_index"] == index]
        expected = [(raw, vector) for raw, vector in vectors.items() if vector]
        assert len(rows) == len(expected)
        for row, (raw, (key, value)) in zip(rows, expected, strict=True):
            assert bytes(snap.resolve(**row["raw_ref"])) == raw
            if key == "declaration":
                assert row["fields"][key]["value"] == value.decode()
                assert (
                    bytes(snap.resolve(**row["fields"][key]["raw_ref"]))
                    == b"alice ALL="
                )
            else:
                resolved(snap, row, key, value.decode(), value)
        if vectors is sudo:
            resolved(snap, rows[0], "users", "#0123, %#40", b"#0123, %#40")
            resolved(snap, rows[0], "run_as", "(#0007 : %#90)", b"(#0007 : %#90)")
        assert [
            d["reason"] for d in payload["diagnostics"] if d["source_index"] == index
        ] == codes
