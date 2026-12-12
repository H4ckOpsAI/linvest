"""M10-C golden vectors, verified system workloads and publication regressions."""

import errno
import hashlib
import json
import resource
import struct
import time
from collections import Counter
from dataclasses import replace

import pytest
from test_normal_linux import process_samples
from test_normal_network import capture, dense_tables, tables
from test_normalize import forbid, original_bytes, read_dataset
from test_persistence import admitted, opened
from test_system import collect, maximum_system, system_tree  # noqa: F401

from linvest import cli, live_sources, normalize, storage
from linvest import system_policy as policy
from linvest.contract import Budget, Normalization13Limits, Rejected
from linvest.live_framing import encode, spans
from linvest.normal_parsers import C_PARSERS, registry

LOCAL = b"Feb 29 12:34:56"
ISO = b"2026-12-12T01:02:03.123456+05:30"
FAILED = b" lab sshd[0042]: Failed password for invalid user alice from 192.0.2.1 port 3333 ssh2"
ACCEPTED = (
    b" lab sshd-session[9]: Accepted publickey for bob from 2001:db8::5 port 22 ssh2"
)
PAM = b" lab sudo: pam_unix(sudo:session): session opened for user alice(uid=1000) by (uid=0)"
OTHER = b" lab daemon: some other record"
SUDO_LOG = b" lab sudo: alice : TTY=pts/1 ; PWD=/fixture ; USER=root ; COMMAND=/bin/true argument"
PASSWD = (
    b"alice:x:0012:34:Fixture Alice:/home/alice:/bin/sh\n"
    b"alice:!:12:35:Fixture Two:/different:/bin/false\n"
    b"bob:x:00000000012:35:::/bin/nologin\n"
)
GROUP = b"people:x:34:alice,bob,alice\npeople:!:35:\npeople:x:4294967296:alice\n"
SSH = b'Include "/restricted/*.conf"\nPort 22\nMatch User "test user"\n    PasswordAuthentication no\n'
UNIT = (
    b"[Unit]\nDescription=Fixture # literal\nAfter=network.target\n"
    b'[Service]\nUser=alice\nExecStart=/bin/echo "a b"\nExecStart=\n'
    b'ExecStart=/bin/echo "x" \\\n# skip this comment\nExecStop=/continued\n'
    b"Environment=TOKEN=private-fixture-value\nRestart=on-failure\n"
)


def write(tree, path, data):
    item = tree / path
    item.parent.mkdir(parents=True, exist_ok=True)
    item.write_bytes(data)
    return item


def journal_stream(result, stdout, stderr=b""):
    rows = [
        live_sources.Record(name, live_sources.Value(data), 1, 2, 11, 12)
        for name, data in (("result", result), ("stdout", stdout), ("stderr", stderr))
    ]
    data = encode(rows, magic=policy.MAGIC)
    return data, policy.source_claim("auth-journal", data)


def collect_all(tree, journal):
    return {
        scope: journal if scope == "auth-journal" else collect(tree, scope)
        for scope in policy.INVENTORY
    }


@pytest.fixture
def golden_system(system_tree):  # noqa: F811
    tree = system_tree
    write(tree, "etc/passwd", PASSWD)
    write(tree, "etc/group", GROUP)
    write(tree, "etc/nsswitch.conf", b"passwd: files [!UNAVAIL=return] sss # comment\n")
    write(
        tree,
        "etc/sudoers",
        b'#include "/sandbox/a b"\nUser_Alias PEOPLE = alice, %staff\n'
        b'Defaults:PEOPLE env_reset\nPEOPLE ALL = (root : operator) NOPASSWD: CWD=/tmp /bin/echo "a # b"\n'
        b"#0123 ALL=(root) /bin/true\n",
    )
    write(tree, "etc/sudoers.d/regular", b"%ops ALL=(root) !/bin/sh\n")
    write(
        tree,
        "etc/crontab",
        b'SHELL = "/bin/sh"\n0 1 * * * alice echo a\\%b%c # literal\n',
    )
    write(tree, "etc/anacrontab", b"@monthly 15 job /synthetic\n")
    write(tree, "var/spool/cron/crontabs/example", b"@reboot echo a b\n")
    write(tree, "etc/systemd/system/example.service", UNIT)
    override = tree / "etc/systemd/system/example.service.d/override.conf"
    override.rename(override.with_name("a\udcff.conf"))
    link = tree / "etc/systemd/system/alias.service"
    link.unlink()
    link.symlink_to("example\udcfe.service")
    write(tree, "etc/ssh/sshd_config", SSH)
    write(tree, "home/zero/.ssh/authorized_keys", b"")
    write(
        tree,
        "var/log/auth.log",
        LOCAL
        + FAILED
        + b"\n"
        + ISO
        + ACCEPTED
        + b"\n"
        + LOCAL
        + PAM
        + b"\n"
        + LOCAL
        + OTHER
        + b"\n"
        + LOCAL
        + SUDO_LOG
        + b"\n"
        + LOCAL
        + FAILED,
    )
    write(tree, "var/log/secure", b"".join(LOCAL + OTHER + b"\n" for _ in range(257)))
    return collect_all(
        tree,
        journal_stream(
            struct.pack("!iB", -9, 1),
            b'{"MESSAGE":["repeat",[255,0],null],"__REALTIME_TIMESTAMP":"000123","_BOOT_ID":"0123456789abcdef0123456789abcdef","_COMM":"sshd"}\n'
            b'{"MESSAGE":"dup","M\\u0045SSAGE":"dupe"}\n'
            b'{"MESSAGE":[256]}\n'
            b'{"MESSAGE":"valid sibling","__MONOTONIC_TIMESTAMP":"222","_UID":"0012","SYSLOG_IDENTIFIER":null,"OTHER":"outside"}\n'
            b'{"MESSAGE":"valid JSON but unterminated"}',
            b"private stderr marker",
        ),
    )


def resolved(snapshot, row, key, value, lexical):
    field = row["fields"][key]
    assert field["value"] == value and field["reason"] is None
    assert bytes(snapshot.resolve(**field["raw_ref"])) == lexical


def row_by_fields(rows, **fields):
    return next(
        r
        for r in rows
        if all(r["fields"].get(k, {}).get("value") == v for k, v in fields.items())
    )


def test_c_public_golden_and_exact_support(
    workspace, monkeypatch, capfd, golden_system
):
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=golden_system)
        before = original_bytes(workspace, pub)
        versions = [
            normalize.normalize(case, pub.bundle_id, version=v)
            for v in ("1.0", "1.1", "1.2")
        ]
        default = normalize.normalize(case, pub.bundle_id)
    assert (
        read_dataset(workspace, default)[0] == read_dataset(workspace, versions[1])[0]
    )
    old = read_dataset(workspace, versions[2])[1]
    assert {r["kind"] for r in old["observations"]} >= {
        "account.local",
        "authentication.local_time",
    }
    snapshot = admitted(workspace, pub).snapshot
    monkeypatch.setattr("socket.socket", forbid)
    monkeypatch.setattr("subprocess.Popen", forbid)
    products = []
    for _ in range(2):
        assert (
            cli.main(
                [
                    "normalize",
                    "--normalized-version",
                    "1.3",
                    "--case",
                    str(workspace),
                    "--manifest-sha256",
                    pub.manifest_sha256,
                    pub.bundle_id,
                    "--format",
                    "json",
                ]
            )
            == 0
        )
        summary = json.loads(capfd.readouterr().out)
        products.append(
            (
                workspace / "analyses" / summary["analysis_id"] / "normalized.json"
            ).read_bytes()
        )
    wire = products[0]
    assert wire == products[1]
    assert not any(
        marker in wire
        for marker in (
            b"private stderr marker",
            b"private-fixture-value",
            b"excluded-key-content",
        )
    )
    document = json.loads(wire)
    body = document["payload"]
    canonical = (
        json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        + "\n"
    ).encode()
    assert hashlib.sha256(canonical).hexdigest() == document["payload_sha256"]
    assert body["coverage"] == old["coverage"]
    kinds = {}
    for row in body["observations"]:
        kinds.setdefault(row["kind"], []).append(row)
    accounts = kinds["account.declaration"]
    assert [r["fields"]["name"]["value"] for r in accounts] == ["alice", "alice", "bob"]
    for key, value, token in (
        ("uid", 12, b"0012"),
        ("gid", 34, b"34"),
        ("gecos", "Fixture Alice", b"Fixture Alice"),
        ("home", "/home/alice", b"/home/alice"),
        ("shell", "/bin/sh", b"/bin/sh"),
    ):
        resolved(snapshot, accounts[0], key, value, token)
    assert accounts[2]["fields"]["uid"]["reason"] == "invalid_integer"
    assert all("password" not in r["fields"] for r in accounts)
    groups = kinds["group.declaration"]
    resolved(snapshot, groups[0], "members", "alice,bob,alice", b"alice,bob,alice")
    assert "members" not in groups[1]["fields"]
    assert groups[2]["fields"]["gid"]["reason"] == "invalid_integer"
    nss = kinds["identity.nss"][0]
    resolved(
        snapshot,
        nss,
        "services",
        "files [!UNAVAIL=return] sss",
        b"files [!UNAVAIL=return] sss",
    )
    sudo = row_by_fields(kinds["sudo.declaration"], declaration="rule", users="PEOPLE")
    resolved(snapshot, sudo, "modifiers", "NOPASSWD: CWD=/tmp", b"NOPASSWD: CWD=/tmp")
    resolved(snapshot, sudo, "run_as", "(root : operator)", b"(root : operator)")
    resolved(snapshot, sudo, "command", '/bin/echo "a # b"', b'/bin/echo "a # b"')
    assert row_by_fields(kinds["sudo.declaration"], alias="PEOPLE")
    assert row_by_fields(kinds["sudo.declaration"], users="#0123")
    assert row_by_fields(
        kinds["sudo.declaration"], declaration="defaults", body=":PEOPLE env_reset"
    )
    cron = row_by_fields(kinds["cron.declaration"], user="alice")
    resolved(
        snapshot, cron, "command", "echo a\\%b%c # literal", b"echo a\\%b%c # literal"
    )
    assert (
        "user"
        not in row_by_fields(kinds["cron.declaration"], schedule="@reboot")["fields"]
    )
    assert row_by_fields(
        kinds["cron.declaration"], period="@monthly", delay="15", job="job"
    )
    assert row_by_fields(kinds["cron.declaration"], environment_value='"/bin/sh"')
    unit = row_by_fields(kinds["systemd.declaration"], directive="ExecStart", value="")
    resolved(snapshot, unit, "value", "", b"=")
    assert bytes(snapshot.resolve(**unit["context_ref"])) == b"[Service]"
    assert not any(
        r["fields"]["directive"]["value"] == "ExecStop"
        for r in kinds["systemd.declaration"]
        if "directive" in r["fields"]
    )
    assert row_by_fields(
        kinds["systemd.declaration"], directive="OnBootSec", value="1h"
    )
    symlink = row_by_fields(kinds["systemd.link"], target="exampleþ.service")
    resolved(snapshot, symlink, "target", "exampleþ.service", b"example\xfe.service")
    assert symlink["fields"]["target"]["encoding"] == "latin-1"
    ssh = row_by_fields(
        kinds["ssh.declaration"], directive="PasswordAuthentication", value="no"
    )
    # The standalone include drop-in has its own local scope.
    for r in kinds["ssh.declaration"]:
        if (
            body["sources"][r["source_index"]]["name"] == "/etc/ssh/sshd_config"
            and r["fields"]["directive"]["value"] == "PasswordAuthentication"
        ):
            ssh = r
    assert bytes(snapshot.resolve(**ssh["context_ref"])) == b'Match User "test user"'
    for key in kinds["ssh.authorized_keys_stat"]:
        source = body["sources"][key["source_index"]]
        assert source["payload"]["length"] == 0
        assert source["filesystem"]["before"]["raw_ref"] == key["raw_ref"]
        assert source["filesystem"]["member"]["value"] in ("example", "zero")
        (mode,) = struct.unpack(
            "!I", snapshot.resolve(**key["fields"]["sampled_mode"]["raw_ref"])
        )
        assert mode == key["fields"]["sampled_mode"]["value"]
    assert len(kinds["ssh.authorized_keys_stat"]) == 2
    nested = next(
        source
        for source in body["sources"]
        if (member := source.get("filesystem", {}).get("member"))
        and member["value"] == "aÿ.conf"
    )
    fs = nested["filesystem"]
    assert bytes(snapshot.resolve(**fs["member"]["raw_ref"])) == b"a\xff.conf"
    assert bytes(snapshot.resolve(**fs["parent_member_ref"])) == b"a\xff.conf"
    assert nested["parent_metadata_offset"] < nested["metadata_offset"]
    frame = snapshot.resolve(**nested["frame_ref"])
    name_size, number, frame_size, *interval = struct.unpack_from("!HBIQQQQ", frame)
    assert (
        number == 0
        and name_size == 6
        and len(frame) - live_sources.HEADER.size - len(b"source") == frame_size
    )
    assert interval == nested["interval"]
    name_size, file_offset, initial_size = struct.unpack(
        "!HQQ", snapshot.resolve(**fs["header_ref"])
    )
    assert (name_size, str(file_offset), str(initial_size)) == (
        nested["name_bytes"],
        nested["file_offset"],
        nested["open_size"],
    )
    for stamp in (fs["before"], fs["after"]):
        device, inode, mode, links, uid, gid, size, mtime, ctime = struct.unpack(
            "!QQIIIIQqq", snapshot.resolve(**stamp["raw_ref"])
        )
        assert [
            str(device),
            str(inode),
            mode,
            links,
            uid,
            gid,
            str(size),
            mtime,
            ctime,
        ] == [
            stamp[k]
            for k in (
                "device",
                "inode",
                "mode",
                "links",
                "uid",
                "gid",
                "size",
                "mtime_ns",
                "ctime_ns",
            )
        ]
    auth = kinds["authentication.file"]
    failed = row_by_fields(auth, event="authentication_failure")
    for key, spelling in (
        ("address", b"192.0.2.1"),
        ("pid_token", b"0042"),
        ("local_timestamp", LOCAL),
        ("port", b"3333"),
    ):
        resolved(snapshot, failed, key, spelling.decode(), spelling)
    accepted = row_by_fields(auth, event="authentication_acceptance")
    resolved(snapshot, accepted, "offset_timestamp", ISO.decode(), ISO)
    assert row_by_fields(auth, event="session_open", pam_service="sudo")
    assert row_by_fields(auth, event="unrecognized")
    assert row_by_fields(
        auth, event="sudo_command", command_token="/bin/true", target_user="root"
    )
    journals = kinds["journal.entry"]
    assert len(journals) == 2
    resolved(
        snapshot,
        journals[0],
        "message",
        '["repeat",[255,0],null]',
        b'["repeat",[255,0],null]',
    )
    assert journals[0]["fields"]["message"]["encoding"] == "journal-json"
    resolved(snapshot, journals[0], "realtime_usec", "000123", b'"000123"')
    assert journals[1]["fields"]["identifier"]["reason"] == "unavailable_value"
    assert row_by_fields(kinds["journal.result"], exit_code=-9, flags=1)
    sources = {row["selector"]: row for row in body["sources"]}
    assert sources["stdout"]["status"] == "partial"
    assert sources["stderr"]["status"] == "metadata"
    assert sources["/var/log/secure"]["file_offset"] != "0"
    assert Counter(d["reason"] for d in body["diagnostics"])["incomplete_line"] == 2
    assert original_bytes(workspace, pub) == before


@pytest.mark.parametrize(
    "damage",
    [
        "omit_observation",
        "duplicate_observation",
        "omit_diagnostic",
        "mutate_diagnostic",
        "status",
        "parent",
        "stamp",
        "member",
        "frame",
        "time_value",
        "time_ref",
        "context",
        "metadata_field",
        "invent_failure",
        "invent_frame",
    ],
)
def test_c_independent_projection_rejects_candidate_mutation(
    workspace, monkeypatch, golden_system, damage
):
    build = normalize._payload

    def mutate(*args, **kwargs):
        body = build(*args, **kwargs)
        rows, sources, diagnostics = (
            body[k] for k in ("observations", "sources", "diagnostics")
        )
        account = next(r for r in rows if r["kind"] == "account.declaration")
        ssh = next(
            r for r in rows if r["kind"] == "ssh.declaration" and r.get("context_ref")
        )
        auth = next(r for r in rows if r["kind"] == "authentication.file")
        keys = next(r for r in rows if r["kind"] == "ssh.authorized_keys_stat")
        child = next(
            s
            for s in sources
            if s.get("filesystem") and s["filesystem"]["parent_member_ref"]
        )
        if damage == "omit_observation":
            rows.remove(account)
        elif damage == "duplicate_observation":
            rows.insert(rows.index(account), account.copy())
        elif damage == "omit_diagnostic":
            diagnostics.pop()
        elif damage == "mutate_diagnostic":
            next(d for d in diagnostics if d["reason"] == "unresolved_include")[
                "reason"
            ] = "unsupported_syntax"
        elif damage == "status":
            next(s for s in sources if s["selector"] == "stdout")["status"] = "parsed"
        elif damage == "parent":
            child["parent_metadata_offset"] += 1
        elif damage == "stamp":
            child["filesystem"]["before"]["raw_ref"] = child["filesystem"]["after"][
                "raw_ref"
            ]
        elif damage == "member":
            child["filesystem"]["parent_member_ref"] = child["filesystem"]["member"][
                "raw_ref"
            ]
        elif damage == "frame":
            child["frame_ref"]["offset"] += 1
        elif damage == "time_value":
            auth["fields"]["local_timestamp"]["value"] = "Feb 29 00:00:00"
        elif damage == "time_ref":
            auth["fields"]["local_timestamp"]["raw_ref"] = auth["fields"]["program"][
                "raw_ref"
            ]
        elif damage == "context":
            ssh["context_ref"] = ssh["raw_ref"]
        elif damage == "metadata_field":
            keys["fields"]["sampled_mode"]["raw_ref"]["offset"] -= 4
        elif damage == "invent_failure":
            diagnostics[0]["reason"] = "parser_failed"
        else:
            next(s for s in sources if s["source_type"] == "volatile")["frame_ref"] = (
                child["frame_ref"]
            )
        return body

    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=golden_system)
        before = original_bytes(workspace, pub)
        monkeypatch.setattr(normalize, "_payload", mutate)
        with pytest.raises(
            Rejected,
            match=r"normalization\.(projection|source|field|diagnostic|observation_id)",
        ):
            normalize.normalize(case, pub.bundle_id, version="1.3")
    assert not (workspace / "analyses").exists()
    assert original_bytes(workspace, pub) == before


def test_c_recoverable_callback_and_retry(workspace, monkeypatch, golden_system):
    parser = C_PARSERS[policy.SOURCE_FORMAT, "1", "/etc/passwd"]

    def fail(row, name):
        if row.startswith(b"alice:x"):
            raise RuntimeError("private diagnostic payload")
        return parser.parse(row, name)

    parsers = registry(
        replace(p, parse=fail) if p == parser else p for p in set(C_PARSERS.values())
    )
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=golden_system)
        original = original_bytes(workspace, pub)
        prior = normalize.normalize(case, pub.bundle_id, version="1.3")
        expected, _ = read_dataset(workspace, prior)
        with monkeypatch.context() as patch:
            patch.setattr(normalize, "C_PARSERS", parsers)
            output = normalize.normalize(case, pub.bundle_id, version="1.3")
        actual, payload = read_dataset(workspace, output)
        assert b"private diagnostic payload" not in actual
        assert (
            sum(r["kind"] == "account.declaration" for r in payload["observations"])
            == 2
        )
        assert any(d["reason"] == "parser_failed" for d in payload["diagnostics"])
        with monkeypatch.context() as patch:

            def interrupted(*args, **kwargs):
                raise OSError(errno.ENOSPC, "injected")

            patch.setattr(storage, "rename_new", interrupted)
            with pytest.raises(OSError, match="injected"):
                normalize.normalize(case, pub.bundle_id, version="1.3")
        retry = normalize.normalize(case, pub.bundle_id, version="1.3")
    assert (
        read_dataset(workspace, retry)[0]
        == read_dataset(workspace, prior)[0]
        == expected
    )
    assert len(list((workspace / "analyses").iterdir())) == 3
    assert original_bytes(workspace, pub) == original


def test_c_restricted_and_byte_window(workspace, monkeypatch, system_tree):  # noqa: F811
    tree = system_tree
    write(
        tree,
        "etc/passwd",
        b"example:fixture-secret:1000:1000:Ignored:/fixture:/bin/false\n",
    )
    write(tree, "etc/group", b"example:fixture-secret:1000:example\n")
    write(tree, "etc/nsswitch.conf", b"# comments only\n")
    auth = LOCAL + FAILED + b"\n"
    write(
        tree,
        "var/log/auth.log",
        b"z" * policy.LOG_BYTES + b"\n" + auth + b"Feb 30 12:34:56" + FAILED + b"\n",
    )
    (tree / "var/log/secure").unlink()
    frames = collect_all(tree, journal_stream(policy.RESULT.pack(0, 0), b""))
    assert b"fixture-secret" not in frames["accounts"][0]
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=frames)
        result = normalize.normalize(case, pub.bundle_id, version="1.3")
    wire, payload = read_dataset(workspace, result)
    assert b"fixture-secret" not in wire
    sources = {r["selector"]: r for r in payload["sources"]}
    for path in ("/etc/passwd", "/etc/group"):
        assert sources[path]["status"] == "unavailable"
        assert sources[path]["reason"] == "field_unknown"
        assert sources[path]["filesystem"]["before"] is not None
    assert sources["/etc/nsswitch.conf"]["status"] == "empty"
    assert sources["/var/log/secure"]["status"] == "unavailable"
    assert sources["stdout"]["status"] == "partial"
    rows = [r for r in payload["observations"] if r["kind"] == "authentication.file"]
    assert len(rows) == 1
    assert rows[0]["fields"]["event"]["value"] == "authentication_failure"
    assert {"byte_limit"} <= set(
        next(c["reasons"] for c in payload["coverage"] if c["scope_id"] == "auth-files")
    )
    auth_index = payload["sources"].index(sources["/var/log/auth.log"])
    assert [
        d["reason"] for d in payload["diagnostics"] if d["source_index"] == auth_index
    ] == [
        "incomplete_line",
        "malformed_input",
    ]


def test_c_changed_source_keeps_verified_complete_records(
    workspace,
    monkeypatch,
    system_tree,  # noqa: F811
):
    tree = system_tree
    write(tree, "var/log/auth.log", LOCAL + FAILED + b"\n" + ISO + ACCEPTED)
    frames = collect_all(tree, journal_stream(policy.RESULT.pack(0, 0), b""))
    data, _ = frames["auth-files"]
    auth, secure = list(spans(data, magic=policy.MAGIC))
    raw = bytearray(auth.data)
    after_ctime = 18 + 2 * 56 - 8
    (ctime,) = struct.unpack_from("!q", raw, after_ctime)
    struct.pack_into("!q", raw, after_ctime, ctime + 1)
    observed = encode(
        [
            live_sources.Record(
                frame.name,
                live_sources.Value(bytes(payload), reason),
                frame.start,
                frame.end,
                frame.mono,
                frame.until,
            )
            for frame, payload, reason in (
                (auth, raw, "source_changed"),
                (secure, secure.data, secure.reason),
            )
        ],
        magic=policy.MAGIC,
    )
    frames["auth-files"] = observed, policy.source_claim("auth-files", observed)
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), system=frames)
        out = normalize.normalize(case, pub.bundle_id, version="1.3")
    _, payload = read_dataset(workspace, out)
    index, source = next(
        (i, s)
        for i, s in enumerate(payload["sources"])
        if s["selector"] == "/var/log/auth.log"
    )
    assert source["reason"] == "source_changed" and source["status"] == "partial"
    assert (
        source["filesystem"]["after"]["ctime_ns"]
        == source["filesystem"]["before"]["ctime_ns"] + 1
    )
    assert [
        r["fields"]["event"]["value"]
        for r in payload["observations"]
        if r["source_index"] == index
    ] == ["authentication_failure"]
    assert [
        d["reason"] for d in payload["diagnostics"] if d["source_index"] == index
    ] == ["incomplete_line"]
    assert "source_changed" in next(
        c["reasons"] for c in payload["coverage"] if c["scope_id"] == "auth-files"
    )


def valid_system(tree, *, saturated):
    for scope, inventory in policy.INVENTORY.items():
        if scope == "auth-journal":
            continue
        for source in inventory:
            root = source.path.removeprefix("/")
            if source.kind == "legacy":
                root += "/systemd/system"
            if source.kind in ("unit", "legacy"):
                for i in range(source.entries):
                    unit = f"job{i}"
                    if not saturated and i == 0:
                        write(
                            tree,
                            root + f"/{unit}.service",
                            b"[Unit]\nDescription=Fixture\n[Service]\nExecStart=/bin/true\n",
                        )
                    elif not saturated and i == 1:
                        write(
                            tree,
                            root + f"/{unit}.timer",
                            b"[Timer]\nOnCalendar=hourly\nUnit=job0.service\n[Install]\nWantedBy=timers.target\n",
                        )
                    elif i % 3 == 0:
                        members = tree / root / f"{unit}.target.wants"
                        members.mkdir(parents=True)
                        for j in range(2):
                            (members / f"j{j}.timer").symlink_to(f"../j{j}.timer")
                    else:
                        for j in range(2):
                            write(
                                tree,
                                root + f"/{unit}.service.d/{j}.conf",
                                b"[Service]\nUser=fixture\nWorkingDirectory=/var/lib/fixture\n",
                            )
            elif source.entries:
                for i in range(source.entries):
                    name = f"member{i}"
                    if source.kind == "own-homes":
                        write(
                            tree,
                            root + f"/{name}/.ssh/authorized_keys",
                            b"fixture-key-content",
                        )
                    elif source.kind == "sshd.d":
                        write(
                            tree,
                            root + f"/{name}.conf",
                            b"PermitRootLogin no\nPubkeyAuthentication yes\n",
                        )
                    elif source.kind == "sudoers.d":
                        write(
                            tree,
                            root + f"/{name}",
                            b"%fixture ALL = (root) NOEXEC: /usr/bin/true\nDefaults env_reset\n",
                        )
                    elif source.kind == "membership":
                        write(tree, root + f"/{name}", b"fixture-script")
                    else:
                        user = b"" if root.startswith("var/spool") else b"fixture "
                        write(
                            tree, root + f"/{name}", b"@daily " + user + b"/bin/true\n"
                        )
            elif source.kind == "auth-tail":
                write(
                    tree, root, (LOCAL + FAILED + b"\n" + ISO + ACCEPTED + b"\n") * 64
                )
            elif root == "etc/passwd":
                write(
                    tree,
                    root,
                    b"".join(
                        b"user%d:x:%d:2000:Fixture User:/home/user%d:/bin/sh\n"
                        % (i, 2000 + i, i)
                        for i in range(220)
                    ),
                )
            elif root == "etc/group":
                write(
                    tree,
                    root,
                    b"".join(
                        b"group%d:x:%d:user%d,user0\n" % (i, 2000 + i, i)
                        for i in range(160)
                    ),
                )
            else:
                write(
                    tree,
                    root,
                    {
                        "etc/nsswitch.conf": b"passwd: files [NOTFOUND=continue] systemd\ngroup: files\n",
                        "etc/sudoers": b"@includedir /etc/sudoers.d\n%adm ALL=(root) /bin/true\n",
                        "etc/ssh/sshd_config": SSH,
                        "etc/anacrontab": b"1 5 sample /bin/true\n",
                        "etc/crontab": b"@reboot fixture /bin/true\n",
                    }[root],
                )
    stream = b"".join(
        b'{"_COMM":"sshd","__REALTIME_TIMESTAMP":"1797033723%06d","__MONOTONIC_TIMESTAMP":"%d",'
        b'"_BOOT_ID":"0123456789abcdef0123456789abcdef","MESSAGE":"Fixture authentication message","_UID":"0"}\n'
        % (i, i * 100000)
        for i in range(150)
    )
    return collect_all(tree, journal_stream(policy.RESULT.pack(0, 0), stream))


def measure(case, pub, monkeypatch, label):
    budget = Budget(Normalization13Limits())
    metrics = {"label": label, "original_bytes": pub.logical_bytes}

    def wrap(name):
        action = getattr(normalize, name)

        def tracked(*args):
            start = time.perf_counter()
            result = action(*args)
            if name == "check_canonical_values":
                metrics["nodes"] = result
            else:
                metrics[name + "_seconds"] = round(time.perf_counter() - start, 4)
                if name == "validate_payload":
                    validation = args[-2]
                    metrics["references"] = validation.references
                    metrics["rows"] = validation.records
            return result

        return tracked

    with monkeypatch.context() as patch:
        patch.setattr(normalize, "Budget", lambda _: budget)
        for name in ("check_canonical_values", "validate_schema", "validate_payload"):
            patch.setattr(normalize, name, wrap(name))
        start = time.perf_counter()
        product = normalize.normalize(case, pub.bundle_id, version="1.3")
    metrics.update(
        seconds=round(time.perf_counter() - start, 4),
        work=budget.limits.work - budget.remaining,
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    )
    return product, metrics


@pytest.mark.parametrize("shape", ["system-295", "dense-combined", "maximum-malformed"])
def test_c_workload(workspace, tmp_path, maximum_system, monkeypatch, shape):  # noqa: F811
    system = (
        maximum_system
        if shape == "maximum-malformed"
        else valid_system(tmp_path / "valid", saturated=shape == "system-295")
    )
    network = dense_tables(160) if shape == "dense-combined" else tables()
    processes = (
        {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)}
        if shape != "system-295"
        else {}
    )
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, network, processes, system=system)
        before = original_bytes(workspace, pub)
        out, metrics = measure(case, pub, monkeypatch, shape)
        wire, body = read_dataset(workspace, out)
        counts = Counter(row["kind"] for row in body["observations"])
        print(
            json.dumps(
                metrics
                | {
                    "bytes": len(wire),
                    "kinds": counts,
                    "diagnostics": len(body["diagnostics"]),
                },
                sort_keys=True,
            )
        )
        system_frames = sum("frame_ref" in s for s in body["sources"])
        if shape in ("system-295", "maximum-malformed"):
            assert system_frames == policy.MAX_NEW_RECORDS
        if shape != "maximum-malformed":
            assert counts["account.declaration"] == 220
            assert counts["group.declaration"] == 160
            assert counts["journal.entry"] == 150
            assert counts["ssh.authorized_keys_stat"] == 8
            assert counts["cron.periodic_member"] == 48
            assert counts["authentication.file"] == 256
            assert counts["systemd.link"] >= 2
            assert counts["systemd.declaration"] >= 150
        if shape == "dense-combined":
            assert counts["socket.tcp4"] == 160
            assert sum(v for k, v in counts.items() if k.startswith("socket.")) == 800
            assert counts["descriptor.link"] == 512
            for key, value, rejection in (
                ("work", 500000, "limit.work"),
                ("references", 13000, "limit.references"),
                ("metadata_bytes", 1800000, "limit.metadata"),
                ("nodes", 150000, "limit.nodes"),
                ("records", 2400, "limit.records"),
            ):
                with pytest.raises(Rejected, match=rejection):
                    normalize.normalize(
                        case,
                        pub.bundle_id,
                        Normalization13Limits(**{key: value}),
                        version="1.3",
                    )
            assert len(list((workspace / "analyses").iterdir())) == 1
            assert read_dataset(workspace, out)[0] == wire
    assert original_bytes(workspace, pub) == before


def test_c_default_upper_bound_safe_rejection(workspace, tmp_path, monkeypatch):
    system = valid_system(tmp_path, saturated=True)
    write(
        tmp_path,
        "etc/passwd",
        b"".join(b"u%d:x:10:10::/:/bin/sh\n" % i for i in range(2600)),
    )
    system["accounts"] = collect(tmp_path, "accounts")
    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            dense_tables(400),
            {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)},
            system=system,
        )
        before = original_bytes(workspace, pub)
        with pytest.raises(
            Rejected, match=r"limit\.(work|references|metadata|nodes|records)"
        ):
            normalize.normalize(case, pub.bundle_id, version="1.3")
    assert not (workspace / "analyses").exists()
    assert original_bytes(workspace, pub) == before
