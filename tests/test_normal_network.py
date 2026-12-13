"""Independent socket vectors and verified normalization publication cases."""

import errno
import hashlib
import json
import resource
import time
from collections import Counter
from dataclasses import replace
from itertools import product

import pytest
from test_normal_linux import NS, dispatcher, host_samples, lookup, process_samples
from test_normalize import forbid, original_bytes, read_dataset
from test_persistence import FIXTURES, STAGE, admitted, opened
from test_system import maximum_system  # noqa: F401 (fixture dependency)

from linvest import cli, live_sources, normalize, persistence, storage, supervision
from linvest.contract import (
    Budget,
    Normalization12Limits,
    Rejected,
    check_canonical_values,
    validator,
)
from linvest.live_profile import LIVE
from linvest.normal_linux import Malformed
from linvest.normal_network import (
    TABLE_HEADER,
    fd_entries,
    fd_link,
    inet,
    table_records,
    unix,
)
from linvest.normal_parsers import B3_PARSERS, FD_PATTERN, registry
from linvest.normal_sources import VOLATILE, Extent, SourceRecord
from linvest.replay import ReplayPublicationError
from linvest.system_profile import SYSTEM

HEADER = b"  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
HEADERS = {
    "tcp": HEADER,
    "tcp6": HEADER.replace(b"rem_address", b"remote_address"),
    "udp": HEADER.rstrip() + b" ref pointer drops \n",
    "udp6": HEADER.replace(b"rem_address", b"remote_address").rstrip()
    + b" ref pointer drops\n",
    "unix": b"Num       RefCount Protocol Flags    Type St Inode Path\n",
}
ROW4 = (
    b"  0: 0100007F:FFFF 00000000:0000 01 FFFFFFFF:0000000A "
    b"00:00000000 00000000 4294967295 0 18446744073709551615 2 0000000000000000 0"
)
ROW6 = (
    b"  1:\tB80D012078563412F0DEBC9A04030201:0016 "
    b"0000000000000000FFFF00000100007F:0000 FF 00000000:00000000 "
    b"03:0000000000000001 00000000 5 0 0"
)
UDP4 = ROW4.replace(b" 01 ", b" 07 ")
UDP6 = ROW6.replace(b" FF ", b" 01 ")
UNIX_CORE = b"0000000000000000: 00000002 00000000 00010000 0005 01 12345"
UNIX_PREFIX = b" " * 55 + UNIX_CORE
UNIX_ROW = UNIX_PREFIX + b" /tmp/path \xff \t "
UNIX_ABSTRACT = UNIX_PREFIX + b" @one@@two"
UNIX_EMPTY = UNIX_PREFIX + b" "
UNIX_MISSING = UNIX_PREFIX
U64 = b"18446744073709551615"


def tables(**overrides):
    empty = {key: (b"net:[" + NS + b"]", header) for key, header in HEADERS.items()}
    return empty | overrides


def capture(
    case,
    monkeypatch,
    network_tables,
    processes=None,
    *,
    system=None,
    host=None,
    omit=(),
    stage=STAGE,
):
    processes = {} if processes is None else processes
    monkeypatch.setattr(
        supervision,
        "supervise_stream",
        dispatcher(
            list(processes),
            host_samples() if host is None else host,
            processes,
            tables=network_tables,
            system=system,
            omit=omit,
            reason="record_limit" if len(processes) == 32 else "",
        ),
    )
    return persistence.capture_stream(case, stage, profile=SYSTEM if system else LIVE)


def process_links(pid, entries, links, **replace_samples):
    template = process_samples(pid, changed=True)
    result = {}
    for key, value in template.items():
        if key == "fd.entries":
            result[key] = entries
            result.update(links)
        elif not key.startswith("fd."):
            result[key] = replace_samples.get(key, value)
    return result


def measure_b3(case, pub, monkeypatch, *, label):
    limits = Normalization12Limits()
    budget = Budget(limits)
    counts = {}
    canonical = normalize.check_canonical_values

    def bounded(doc, phase):
        counts["nodes"] = canonical(doc, phase)
        return counts["nodes"]

    with monkeypatch.context() as patch:
        patch.setattr(normalize, "Budget", lambda _: budget)
        patch.setattr(normalize, "check_canonical_values", bounded)
        start = time.perf_counter()
        out = normalize.normalize(case, pub.bundle_id, limits, version="1.2")
        elapsed = time.perf_counter() - start
    return out, {
        "workload": label,
        "work": limits.work - budget.remaining,
        **counts,
        "seconds": elapsed,
        "original_bytes": pub.logical_bytes,
        "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }


def report_b3(workspace, out, metrics):
    wire, body = read_dataset(workspace, out)
    fields = [field for row in body["observations"] for field in row["fields"].values()]
    counts = Counter(row["kind"] for row in body["observations"])
    print(
        json.dumps(
            {
                **metrics,
                "bytes": len(wire),
                "kinds": counts,
                "sources": len(body["sources"]),
                "observations": len(body["observations"]),
                "diagnostics": len(body["diagnostics"]),
                "fields": len(fields),
                "references": len(body["sources"])
                + len(body["observations"])
                + sum(bool(f["raw_ref"]) for f in fields)
                + sum(bool(d["raw_ref"]) for d in body["diagnostics"]),
                "rows": len(body["sources"])
                + len(body["observations"])
                + len(body["diagnostics"]),
            },
            sort_keys=True,
        )
    )
    return wire, body, counts


def test_public_network_golden_and_isolated_identity(workspace, monkeypatch, capfd):
    processes = {
        42: process_links(
            42,
            (b"4\n0\n2\n1\n3", "record_limit"),
            {
                "fd.4": b"socket:[12345]",
                "fd.0": b"socket:[18446744073709551615]",
                "fd.2": b"",
                "fd.1": (b"", "permission_denied"),
                "fd.3": (b"socket:[01]", "malformed_input"),
            },
        ),
        43: process_links(
            43,
            b"0\n6",
            {
                "fd.0": b"socket:[12345]",
                "fd.6": (b"", "source_changed"),
            },
            **{"ns.net": (b"", "permission_denied")},
        ),
    }
    table_rows = tables(
        tcp=(b"net:[421]", HEADERS["tcp"] + ROW4 + b"\n"),
        tcp6=(b"net:[422]", HEADERS["tcp6"] + ROW6 + b"\n"),
        udp=(b"net:[423]", HEADERS["udp"] + UDP4 + b"\n"),
        udp6=((b"", "permission_denied"), HEADERS["udp6"] + UDP6 + b"\n"),
        unix=(
            b"net:[424]",
            HEADERS["unix"]
            + b"\n".join((UNIX_ROW, UNIX_ABSTRACT, UNIX_EMPTY, UNIX_MISSING))
            + b"\n",
        ),
    )
    with opened(workspace) as case:
        pubs = [
            capture(case, monkeypatch, table_rows, processes, stage=s * 32)
            for s in "ab"
        ]
        historical = [
            normalize.normalize(case, pubs[0].bundle_id, version=v)
            for v in ("1.0", "1.1")
        ]
    before = [original_bytes(workspace, pub) for pub in pubs]
    snapshot = admitted(workspace, pubs[0]).snapshot
    monkeypatch.setattr("socket.socket", forbid)
    monkeypatch.setattr("subprocess.Popen", forbid)
    products = []
    for pub in (pubs[0], pubs[0], pubs[1]):
        assert (
            cli.main(
                [
                    "normalize",
                    "--normalized-version",
                    "1.2",
                    "--case",
                    str(workspace),
                    pub.bundle_id,
                    "--format",
                    "json",
                ]
            )
            == 0
        )
        summary = json.loads(capfd.readouterr().out)
        product = workspace / "analyses" / summary["analysis_id"] / "normalized.json"
        products.append(product.read_bytes())
    assert products[0] == products[1] != products[2]
    assert [original_bytes(workspace, pub) for pub in pubs] == before
    doc = json.loads(products[0])
    validator("normalized-1.2").validate(doc)
    body = doc["payload"]
    assert body["version"] == body["registry_version"] == "1.2"
    assert body["manifest_sha256"] == snapshot.manifest_sha256
    canonical = (
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode()
    assert hashlib.sha256(canonical).hexdigest() == doc["payload_sha256"]
    rows = lookup(body)
    sources = {source["name"]: source for source in body["sources"]}
    golden = json.loads((FIXTURES / "normalized-b3-fields.golden.json").read_text())
    for name, vectors in golden.items():
        assert len(rows[name]) == len(vectors)
        for row, by_field in zip(rows[name], vectors, strict=True):
            anchor = bytes(snapshot.resolve(**row["raw_ref"]))
            assert tuple(row["fields"].keys()) == tuple(sorted(by_field))
            for key, (value, offset, lexical, encoding) in by_field.items():
                field = row["fields"][key]
                extent = field["raw_ref"]
                assert field["value"] == value and field["reason"] is None
                assert offset == extent["offset"] - row["raw_ref"]["offset"]
                assert len(bytes.fromhex(lexical)) == extent["length"]
                assert extent["artifact_id"] == row["raw_ref"]["artifact_id"]
                assert bytes(snapshot.resolve(**extent)).hex() == lexical
                assert anchor[offset : offset + extent["length"]].hex() == lexical
                assert field.get("encoding") == encoding

    filtered = rows["42/fd.2"][0]
    ref = filtered["raw_ref"]
    anchor = bytes(snapshot.resolve(**ref))
    source = sources["42/fd.2"]
    assert (
        ref["offset"] == source["metadata_offset"] and source["payload"]["length"] == 0
    )
    n, reason, size, *interval = live_sources.HEADER.unpack_from(anchor)
    assert [n, reason, size, interval] == [7, 0, 0, source["interval"]]
    assert anchor[live_sources.HEADER.size :] == b"42/fd.2"
    assert filtered["fields"] == {
        "disposition": {"value": "filtered", "reason": None, "raw_ref": ref}
    }
    assert sources["42/fd.entries"]["status"] == "partial"
    for key in ("42/fd.1", "43/fd.6", "43/ns.net"):
        assert sources[key]["status"] == "unavailable" and key not in rows
    assert sources["42/fd.3"]["status"] == "malformed" and "42/fd.3" not in rows
    assert sources["42/stat.after"]["reason"] == "source_changed"
    assert rows["42/ns.net"][0]["fields"] != rows["42/net.after"][0]["fields"]
    assert len({r["observation_id"] for r in rows["ns.net"]}) == 4
    assert (
        len({rows[name][0]["observation_id"] for name in ("42/fd.0", "tcp", "udp")})
        == 3
    )
    assert (
        rows["42/fd.4"][0]["fields"]["socket_inode"]["value"]
        == rows["43/fd.0"][0]["fields"]["socket_inode"]["value"]
    )
    assert (
        rows["tcp"][0]["observation_id"]
        != lookup(json.loads(products[2])["payload"])["tcp"][0]["observation_id"]
    )
    assert rows["42/fd.0"][0]["fields"]["socket_inode"]["value"] == str(2**64 - 1)
    assert not ({"entities", "relationships", "findings"} & body.keys())
    for out, version in zip(historical, ("1.0", "1.1"), strict=True):
        _, old = read_dataset(workspace, out)
        assert old["version"] == version
        assert not any(
            r["kind"].startswith(("socket.", "descriptor."))
            for r in old["observations"]
        )


@pytest.mark.parametrize(
    ("raw", "parser", "selector"),
    [
        (ROW4.replace(b":FFFF", b":10000"), inet, "tcp"),
        (ROW4.replace(b"FFFFFFFF:", b"100000000:"), inet, "tcp"),
        (ROW4.replace(U64, b"18446744073709551616"), inet, "tcp"),
        (ROW4.replace(b"4294967295", b"4294967296"), inet, "tcp"),
        (ROW6.replace(b"B80D0120", b"Z80D0120"), inet, "tcp6"),
        (ROW6, inet, "tcp"),
        (UNIX_CORE + b" /bad\0path", unix, "unix"),
        (UNIX_CORE + b" " + b"x" * 109, unix, "unix"),
        (b"01", fd_entries, "fd.entries"),
        (b"0\n0", fd_entries, "fd.entries"),
        (b"2147483648", fd_entries, "fd.entries"),
        (b"socket:[0]", fd_link, "fd.0"),
        (b"socket:[18446744073709551616]", fd_link, "fd.0"),
        (b"socket:[1]\n", fd_link, "fd.0"),
    ],
)
def test_exact_numeric_and_record_rejection(raw, parser, selector):
    with pytest.raises(Malformed):
        parser(raw, selector)


def test_address_and_protocol_state_vectors():
    def values(raw, selector):
        return {f.name: f.value for f in inet(raw, selector).fields}

    row = ROW6.replace(
        b"B80D012078563412F0DEBC9A04030201", b"000080FE000000000000000001000000"
    )
    assert values(row, "tcp6")["local_address"] == "fe80::1"
    row = ROW6.replace(
        b"B80D012078563412F0DEBC9A04030201", b"00000000000000000000000001000000"
    )
    assert values(row, "tcp6")["local_address"] == "::1"
    row = ROW6.replace(b"B80D012078563412F0DEBC9A04030201", b"0" * 32)
    assert values(row, "tcp6")["local_address"] == "::"
    assert values(ROW4, "tcp")["state"] == "established"
    assert values(ROW4, "udp")["state"] == "connected"
    assert values(ROW4.replace(b" 01 ", b" 0A "), "udp")["state"] == "unknown"
    assert values(ROW4.replace(b" 01 ", b" 0A "), "tcp")["state"] == "listen"
    assert values(ROW4.replace(b" 01 ", b" 06 "), "tcp")["state"] == "time_wait"
    assert fd_entries(b"2147483647\n0", "fd.entries").fields[0].value == (2147483647, 0)


@pytest.mark.parametrize(
    ("scope", "name", "selector", "version", "source_type", "selected"),
    [
        ("visible", "42/fd.0", "fd.0", "1", "volatile", True),
        ("visible", "42/fd.2147483648", "fd.2147483648", "1", "volatile", True),
        ("visible", "42/fd.entries", "fd.entries", "1", "volatile", True),
        ("visible", "42/fd.00", "fd.00", "1", "volatile", False),
        ("visible", "42/fd.+0", "fd.+0", "1", "volatile", False),
        ("visible", "42/fd.0/suffix", "fd.0", "1", "volatile", False),
        ("visible", "42/fd.0", "fd.0", "2", "volatile", False),
        ("visible", "42/fd.0", "fd.0", "1", "unavailable", False),
        ("tcp", "42/fd.0", "fd.0", "1", "volatile", False),
        ("visible", "42/tcp", "tcp", "1", "volatile", False),
        ("udp", "tcp", "tcp", "1", "volatile", False),
        ("tcp", "tcp", "tcp", "1", "volatile", True),
        ("visible", "42/fd.<number>", FD_PATTERN, "1", "volatile", False),
    ],
)
def test_bounded_dispatch(scope, name, selector, version, source_type, selected):
    artifact = {
        "scope_id": scope,
        "source_format": VOLATILE,
        "source_format_version": version,
    }
    record = SourceRecord(selector, name, Extent("a", 0, 0), source_type=source_type)
    assert bool(normalize.selected_parser(artifact, record, B3_PARSERS)) == selected
    assert (
        normalize.selected_parser(
            artifact | {"source_format": "uninstalled"}, record, B3_PARSERS
        )
        is None
    )


def test_headers_partial_tails_unavailable_and_ambiguous_unix(workspace, monkeypatch):
    raw = HEADERS["tcp"] + ROW4 + b"\n" + ROW4 + b"\n"
    tail = ROW4 + b" " * (live_sources.TABLE_BYTES - len(raw) - len(ROW4))
    bad_header = b"sl local_address reordered\n"
    table_rows = tables(
        tcp=(b"net:[421]", (raw + tail, "byte_limit")),
        tcp6=(b"net:[422]", (b"sl local_", "read_error")),
        udp=(b"net:[423]", bad_header + UDP4 + b"\n"),
        unix=(
            b"net:[424]",
            HEADERS["unix"] + UNIX_CORE + b" /tmp/lf\n" + UNIX_CORE + b"\n",
        ),
    )
    processes = {
        42: process_links(42, (b"", "record_limit"), {}),
        43: process_links(43, b"", {}),
        44: process_links(44, b"2147483648", {"fd.2147483648": b""}),
    }
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, table_rows, processes)
        out = normalize.normalize(case, pub.bundle_id, version="1.2")
    snapshot = admitted(workspace, pub).snapshot
    _, body = read_dataset(workspace, out)
    rows = lookup(body)
    source_by_name = {s["name"]: s for s in body["sources"]}
    assert {
        key: source_by_name[key]["status"]
        for key in (
            *HEADERS,
            "42/fd.entries",
            "43/fd.entries",
            "44/fd.entries",
            "44/fd.2147483648",
        )
    } == {
        "tcp": "partial",
        "tcp6": "partial",
        "udp": "malformed",
        "udp6": "empty",
        "unix": "partial",
        "42/fd.entries": "partial",
        "43/fd.entries": "empty",
        "44/fd.entries": "malformed",
        "44/fd.2147483648": "malformed",
    }
    assert len(rows["tcp"]) == 2
    assert rows["tcp"][0]["observation_id"] != rows["tcp"][1]["observation_id"]
    assert rows.keys().isdisjoint(("tcp6", "udp", "udp6", "unix", "44/fd.2147483648"))
    diagnostics = {}
    for diag in body["diagnostics"]:
        source = body["sources"][diag["source_index"]]["name"]
        diagnostics.setdefault(source, []).append(
            (diag["reason"], bytes(snapshot.resolve(**diag["raw_ref"])))
        )
    assert diagnostics["tcp"] == [("incomplete_line", tail)]
    assert diagnostics["tcp6"] == [("incomplete_line", b"sl local_")]
    assert diagnostics["udp"] == [
        ("malformed_input", bad_header[:-1]),
        ("malformed_input", UDP4 + b"\n"),
    ]
    assert diagnostics["unix"] == [
        ("ambiguous_record", UNIX_CORE + b" /tmp/lf"),
        ("ambiguous_record", UNIX_CORE),
    ]
    assert diagnostics["44/fd.2147483648"][0][1].endswith(b"44/fd.2147483648")


def unix_row(inode, address=None):
    core = UNIX_CORE.rsplit(b" ", 1)[0] + b" " + str(inode).encode()
    return core if address is None else core + b" " + address


@pytest.mark.parametrize(
    ("records", "tail", "expected"),
    [
        pytest.param(
            (
                unix_row(11, b"/tmp/a"),
                unix_row(12, b"/tmp/b"),
                unix_row(13, b"/" + b"z" * 90),
            ),
            b"",
            ("ambiguous_record", "ambiguous_record", ""),
            id="short-filesystem-pair",
        ),
        pytest.param(
            (unix_row(11, b"@a@@b"), unix_row(12), unix_row(13)),
            b"",
            ("ambiguous_record", "ambiguous_record", ""),
            id="abstract-prefix-lookalike",
        ),
        pytest.param(
            (unix_row(11, b"/tmp/a"), b"continuation", unix_row(13, b"/" + b"z" * 90)),
            b"",
            ("ambiguous_record", "ambiguous_record", ""),
            id="embedded-lf",
        ),
        pytest.param(
            (
                unix_row(11, b"/" + b"a" * 107),
                unix_row(12, b"@" + b"b" * 107),
                unix_row(13),
            ),
            b"",
            ("", "", ""),
            id="maximum-addresses",
        ),
        pytest.param(
            (
                unix_row(11, b"/a"),
                unix_row(12, b"/b"),
                unix_row(13, b"@c"),
                unix_row(14),
                unix_row(15),
            ),
            b"",
            ("ambiguous_record",) * 4 + ("",),
            id="overlapping-ambiguity",
        ),
        pytest.param(
            (unix_row(11, b"/a"), unix_row(12, b"\0bad"), unix_row(13)),
            b"",
            ("", "malformed_input", ""),
            id="raw-nul-barrier",
        ),
        pytest.param(
            (unix_row(2**64, b"/a"), unix_row(12)),
            b"",
            ("malformed_input", ""),
            id="impossible-inode-prefix",
        ),
        pytest.param(
            (unix_row(11, b"/\xff\t a"),),
            b"",
            ("",),
            id="non-utf8",
        ),
        pytest.param(
            (unix_row(11, b"/" + b"a" * 107),),
            b"00000000: bad",
            ("", "incomplete_line"),
            id="truncated-next-record",
        ),
        pytest.param(
            (unix_row(11, b"/abc"),),
            b"x" * 103,
            ("ambiguous_record", "incomplete_line"),
            id="truncated-address-at-108",
        ),
        pytest.param(
            (unix_row(11, b"/abc"),),
            b"x" * 104,
            ("", "incomplete_line"),
            id="truncated-address-at-109",
        ),
    ],
)
def test_unix_record_boundary_projection(
    workspace, monkeypatch, records, tail, expected
):
    data = HEADERS["unix"] + b"".join(row + b"\n" for row in records) + tail
    source = (data, "read_error") if tail else data
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(unix=(b"net:[421]", source)))
        original = original_bytes(workspace, pub)
        out = normalize.normalize(case, pub.bundle_id, version="1.2")
        repeat = normalize.normalize(case, pub.bundle_id, version="1.2")
    wire, body = read_dataset(workspace, out)
    assert read_dataset(workspace, repeat)[0] == wire
    assert original_bytes(workspace, pub) == original
    snapshot = admitted(workspace, pub).snapshot
    index = next(
        i for i, row in enumerate(body["sources"]) if row["selector"] == "unix"
    )
    row = body["sources"][index]
    at = row["payload"]["offset"] + len(HEADERS["unix"])
    observations = iter(r for r in body["observations"] if r["source_index"] == index)
    diagnostics = iter(r for r in body["diagnostics"] if r["source_index"] == index)
    lines = (*records, tail) if tail else records
    for raw, code in zip(lines, expected, strict=True):
        actual = next(diagnostics if code else observations)
        assert actual["raw_ref"] == {
            "artifact_id": row["payload"]["artifact_id"],
            "offset": at,
            "length": len(raw),
        }
        assert bytes(snapshot.resolve(**actual["raw_ref"])) == raw
        if code:
            assert actual["reason"] == code
        else:
            assert actual["kind"] == "socket.unix"
            path = actual["fields"].get("path")
            if path and path.get("encoding") == "latin-1":
                assert path["value"].encode("latin-1") == b"/\xff\t a"
                assert bytes(snapshot.resolve(**path["raw_ref"])) == b"/\xff\t a"
        at += len(raw) + 1
    assert next(observations, None) is next(diagnostics, None) is None
    assert row["status"] == ("partial" if any(expected) else "parsed")


def test_unix_rendering_can_have_identical_bytes_for_distinct_record_counts():
    for address in (b"/tmp/a", b"@abstract", b"/\xff"):
        next_record = unix_row(12)
        two = unix_row(11, address) + b"\n" + next_record + b"\n"
        one = unix_row(11, address + b"\n" + next_record) + b"\n"
        assert two == one and len(address) + 1 + len(next_record) <= 108
        assert [
            code
            for _, _, code in table_records(
                HEADERS["unix"] + one, 0, len(HEADERS["unix"] + one), "unix", ""
            )
        ] == [TABLE_HEADER, "ambiguous_record", "ambiguous_record"]


def test_unix_boundary_proof_against_complete_and_cut_renderings():
    header = HEADERS["unix"]
    addresses = (
        None,
        b"/a",
        b"@a@@b",
        b"/" + b"a" * 107,
        b"/a\nfragment",
        b"@\xff\n" + unix_row(999, b"/a"),
    )
    for names in product(addresses, repeat=3):
        original = header
        complete = set()
        for inode, address in enumerate(names, 11):
            row = unix_row(inode, address)
            complete.add((len(original), len(original) + len(row)))
            original += row + b"\n"
        for cut in range(len(header), len(original) + 1):
            reason = "" if cut == len(original) else "read_error"
            records = table_records(original, 0, cut, "unix", reason)
            assert next(records) == (0, len(header) - 1, TABLE_HEADER)
            for start, stop, code in records:
                if not code:
                    assert (start, stop) in complete


def test_unavailable_table_has_only_coverage(workspace, monkeypatch):
    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(), omit=("udp6",))
        out = normalize.normalize(case, pub.bundle_id, version="1.2")
    _, body = read_dataset(workspace, out)
    assert all(s["selector"] != "udp6" for s in body["sources"])
    coverage = next(c for c in body["coverage"] if c["scope_id"] == "udp6")
    assert coverage["coverage"] == "unavailable"
    assert "source_absent" in coverage["reasons"]


@pytest.mark.parametrize(
    "mutation",
    [
        "omit_row",
        "omit_filtered",
        "duplicate",
        "field_transform",
        "field_span",
        "move_row",
        "substitute_diagnostic",
        "omit_diagnostic",
        "invent_runtime_failure",
        "empty_status",
        "header_observation",
        "metadata_boundary",
        "source_order",
    ],
)
def test_projection_rejects_candidate_mutation(workspace, monkeypatch, mutation):
    build = normalize._payload

    def damaged(*args, **kwargs):
        payload = build(*args, **kwargs)
        sources = payload["sources"]
        rows = payload["observations"]
        diag = payload["diagnostics"]
        tcp = next(row for row in rows if row["kind"] == "socket.tcp4")
        filtered = next(row for row in rows if row["fields"].get("disposition"))
        src = sources[tcp["source_index"]]
        if mutation == "omit_row":
            rows.remove(tcp)
        elif mutation == "omit_filtered":
            rows.remove(filtered)
        elif mutation == "duplicate":
            rows.append(tcp.copy())
        elif mutation == "field_transform":
            tcp["fields"]["local_address"]["value"] = "1.0.0.127"
        elif mutation == "field_span":
            tcp["fields"]["remote_port"]["raw_ref"] = tcp["fields"]["state_code"][
                "raw_ref"
            ].copy()
        elif mutation == "move_row":
            tcp["raw_ref"] = tcp["raw_ref"].copy()
            tcp["raw_ref"]["offset"] += 1
        elif mutation == "substitute_diagnostic":
            diag[0]["reason"] = "incomplete_line"
        elif mutation == "omit_diagnostic":
            diag.clear()
        elif mutation == "invent_runtime_failure":
            diag[0]["reason"] = "parser_failed"
        elif mutation == "empty_status":
            next(s for s in sources if s["selector"] == "udp6")["status"] = "parsed"
        elif mutation == "header_observation":
            tcp["raw_ref"] = src["payload"] | {"length": len(HEADER) - 1}
            parser = B3_PARSERS[VOLATILE, "1", "tcp"]
            tcp["observation_id"] = normalize.observation_id(
                payload["manifest_sha256"], parser, tcp["raw_ref"]
            )
        elif mutation == "source_order":
            rows.reverse()
        else:
            ref = filtered["raw_ref"].copy()
            ref["offset"] += 1
            ref["length"] -= 1
            filtered["raw_ref"] = ref
            parser = B3_PARSERS[VOLATILE, "1", FD_PATTERN]
            filtered["observation_id"] = normalize.observation_id(
                payload["manifest_sha256"], parser, ref
            )
        return payload

    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            tables(tcp=(b"net:[421]", HEADER + ROW4 + b"\nbad\n")),
            {
                42: process_links(42, b"0", {"fd.0": b""}),
            },
        )
        prior = normalize.normalize(case, pub.bundle_id, version="1.2")
        wire, _ = read_dataset(workspace, prior)
        before = original_bytes(workspace, pub)
        with monkeypatch.context() as patch:
            patch.setattr(normalize, "_payload", damaged)
            with pytest.raises(
                Rejected,
                match=r"normalization\.(projection|field|observation_id|source_status)",
            ):
                normalize.normalize(case, pub.bundle_id, version="1.2")
        assert len(list((workspace / "analyses").iterdir())) == 1
        assert read_dataset(workspace, prior)[0] == wire
        assert original_bytes(workspace, pub) == before


def test_callback_failures_isolate_siblings_and_exhaustion(workspace, monkeypatch):
    raw = HEADER + ROW4 + b"\n" + ROW4.replace(b"  0:", b"  1:") + b"\n"
    parser = B3_PARSERS[VOLATILE, "1", "tcp"]

    def replacement(callback):
        return registry(
            replace(p, parse=callback) if p == parser else p
            for p in set(B3_PARSERS.values())
        )

    def fail(row, name):
        if row.startswith(b"  0:"):
            raise RuntimeError("fault-injected")
        return parser.parse(row, name)

    with opened(workspace) as case:
        pub = capture(case, monkeypatch, tables(tcp=(b"net:[421]", raw)))
        original = original_bytes(workspace, pub)
        with monkeypatch.context() as patch:
            patch.setattr(normalize, "B3_PARSERS", replacement(fail))
            out = normalize.normalize(case, pub.bundle_id, version="1.2")
        wire, body = read_dataset(workspace, out)
        assert len(lookup(body)["tcp"]) == 1
        (diagnostic,) = body["diagnostics"]
        assert diagnostic["reason"] == "parser_failed"
        assert body["sources"][diagnostic["source_index"]]["status"] == "partial"

        def exhausted(row, name):
            raise Rejected("limit.work")

        monkeypatch.setattr(normalize, "B3_PARSERS", replacement(exhausted))
        with pytest.raises(Rejected, match="limit.work"):
            normalize.normalize(case, pub.bundle_id, version="1.2")
    assert len(list((workspace / "analyses").iterdir())) == 1
    assert read_dataset(workspace, out)[0] == wire
    assert original_bytes(workspace, pub) == original


@pytest.mark.parametrize("renamed", [False, True])
def test_network_publication_failure_and_retry(workspace, monkeypatch, renamed):
    rename = storage.rename_new

    def interrupted(*args):
        if renamed:
            rename(*args)
            raise OSError(errno.EIO, "fault after rename")
        raise KeyboardInterrupt

    with opened(workspace) as case:
        pub = capture(
            case, monkeypatch, tables(tcp=(b"net:[421]", HEADER + ROW4 + b"\n"))
        )
        original = original_bytes(workspace, pub)
        prior = normalize.normalize(case, pub.bundle_id, version="1.2")
        wire, _ = read_dataset(workspace, prior)
        with monkeypatch.context() as patch:
            patch.setattr(storage, "rename_new", interrupted)
            if renamed:
                with pytest.raises(
                    ReplayPublicationError, match="publication.visible_sync_unconfirmed"
                ) as failure:
                    normalize.normalize(case, pub.bundle_id, version="1.2")
                assert read_dataset(workspace, failure.value.result)[0] == wire
            else:
                with pytest.raises(KeyboardInterrupt):
                    normalize.normalize(case, pub.bundle_id, version="1.2")
        assert len(list((workspace / "analyses").iterdir())) == 1 + renamed
        retry = normalize.normalize(case, pub.bundle_id, version="1.2")
    assert (
        read_dataset(workspace, prior)[0] == read_dataset(workspace, retry)[0] == wire
    )
    assert original_bytes(workspace, pub) == original


def dense_tables(count):
    def rows(selector, row):
        return HEADERS[selector] + b"".join(row(i) + b"\n" for i in range(count))

    def numbered(row, slot):
        return b"%4d:" % slot + row[4:]

    def ipv4_row(number):
        return numbered(ROW4, number).replace(
            b"0100007F:FFFF", b"0100007F:%04X" % number
        )

    def ipv6_row(number):
        return numbered(ROW6, number).replace(b":0016 ", b":%04X " % number)

    return tables(
        **{
            selector: (b"net:[421]", rows(selector, row))
            for selector, row in {
                "tcp": ipv4_row,
                "tcp6": ipv6_row,
                "udp": ipv4_row,
                "udp6": ipv6_row,
                "unix": lambda i: UNIX_CORE.rsplit(b" ", 1)[0] + b" %d" % (10000 + i),
            }.items()
        }
    )


@pytest.mark.parametrize("mixed", [False, True])
def test_dense_network_and_all_descriptor_positions(
    workspace,
    monkeypatch,
    maximum_system,  # noqa: F811
    mixed,
):
    pids = range(1200, 1232)
    processes = {pid: process_samples(pid, changed=False) for pid in pids}
    if mixed:
        for process in processes.values():
            process.update(
                {
                    "fd.entries": (process["fd.entries"], "record_limit"),
                    "fd.0": b"",
                    "fd.1": (b"", "source_absent"),
                    "fd.2": (b"socket:[18446744073709551616]", "malformed_input"),
                    "fd.3": (b"", "permission_denied"),
                }
            )
    with opened(workspace) as case:
        pub = capture(
            case, monkeypatch, dense_tables(160), processes, system=maximum_system
        )
        original = original_bytes(workspace, pub)
        out, metrics = measure_b3(
            case, pub, monkeypatch, label="dense-mixed" if mixed else "dense-valid"
        )
        wire, body, counts = report_b3(workspace, out, metrics)
        for limits, code in (
            (Normalization12Limits(records=2200), "limit.records"),
            (Normalization12Limits(references=6500), "limit.references"),
            (Normalization12Limits(nodes=100000), "limit.nodes"),
            (Normalization12Limits(metadata_bytes=1200000), "limit.metadata"),
            (Normalization12Limits(work=220000), "limit.work"),
        ):
            if not mixed:
                with pytest.raises(Rejected, match=code):
                    normalize.normalize(case, pub.bundle_id, limits, version="1.2")
        assert len(list((workspace / "analyses").iterdir())) == 1
        assert original_bytes(workspace, pub) == original
        assert read_dataset(workspace, out)[0] == wire
    assert len(body["sources"]) == 1188
    assert counts["descriptor.enumeration"] == 32
    assert counts["descriptor.link"] == (416 if mixed else 512)
    assert all(
        counts[k] == 160
        for k in (
            "socket.tcp4",
            "socket.tcp6",
            "socket.udp4",
            "socket.udp6",
            "socket.unix",
        )
    )
    assert counts["process.stat"] == 64


def test_admitted_oversized_valid_output_fails_closed(workspace, monkeypatch):
    with opened(workspace) as case:
        prior_original = capture(case, monkeypatch, tables())
        prior = normalize.normalize(case, prior_original.bundle_id, version="1.2")
        wire, _ = read_dataset(workspace, prior)
        dense = dense_tables(660)
        assert all(
            len(table) <= live_sources.TABLE_BYTES for _, table in dense.values()
        )
        pub = capture(
            case,
            monkeypatch,
            dense,
            {pid: process_samples(pid, changed=False) for pid in range(1200, 1232)},
            stage="b" * 32,
        )
        original = original_bytes(workspace, pub)
        with pytest.raises(
            Rejected, match=r"limit\.(references|records|metadata|nodes|work)"
        ):
            normalize.normalize(case, pub.bundle_id, version="1.2")
    assert len(list((workspace / "analyses").iterdir())) == 1
    assert read_dataset(workspace, prior)[0] == wire
    assert original_bytes(workspace, pub) == original


def test_installed_schema_admission():
    schema = validator("normalized-1.2")
    schema.check_schema(schema.schema)
    assert (
        check_canonical_values({"version": "1.2"}, Budget(Normalization12Limits())) == 3
    )
