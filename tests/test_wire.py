import hashlib
import json
import re
import socket
import subprocess

import pytest
from conftest import FIXTURES
from hypothesis import given, settings
from hypothesis import strategies as st
from jsonschema import Draft202012Validator

from linvest import Limits, contract, validate_analysis
from linvest.contract import Budget, Rejected, decode, structure
from linvest.original import extent


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b'{"x":1,"x":2}', "json.duplicate_key"),
        (b'{"x":{"k":0,"\\u006b":1}}', "json.duplicate_key"),
        (b'{"x":"\xff"}', "json.utf8"),
        (b"\xef\xbb\xbf{}", "json.syntax"),
        (b'{"x": "\\udc00"}', "json.unicode"),
        (b'{"missing":}', "json.syntax"),
        (b"{} true", "json.syntax"),
        (b"null", "schema.object"),
        (b'{"x":1.2}', "json.number"),
        (b'{"x":1e0}', "json.number"),
        (b'{"x":01}', "json.number"),
        (b'{"x":-Infinity}', "json.number"),
        (b'{"x":NaN}', "json.syntax"),
        (b'{"x":Infinity}', "json.syntax"),
        (b'{"x":9223372036854775808}', "json.integer_range"),
        (b'{"x":-9223372036854775809}', "json.integer_range"),
        (b'{"x":' + b"9" * 8000 + b"}", "json.integer_range"),
        (b'{"x":' + b"[" * 10000 + b"0" + b"]" * 10000 + b"}", "limit.depth"),
        (b'{"x":"' + b"a" * 4097 + b'"}', "limit.string"),
    ],
)
def test_hostile_wire_through_api(case, data, code):
    case.manifest_path.write_bytes(data)
    result = case.verify()
    assert result.diagnostics[0].code == code
    assert result.snapshot is None


def test_metadata_boundary_before_decode(case, monkeypatch):
    original = case.manifest_path.read_bytes()
    limit = Limits().metadata_bytes
    case.manifest_path.write_bytes(original + b" " * (limit - len(original)))
    assert case.verify().disposition == "valid_complete"
    case.manifest_path.write_bytes(b" " * (limit + 1))
    monkeypatch.setattr(
        contract, "_frame", lambda *_: pytest.fail("oversized input reached framing")
    )
    assert case.verify().diagnostics[0].code == "limit.metadata"


def test_scalar_and_container_boundaries():
    doc = {"a": -(2**63), "b": 2**63 - 1, "c": "😀" * 4096, "empty": [None] * 2048}
    data = json.dumps(doc).encode()
    assert decode(data, Budget(Limits())) == doc
    with pytest.raises(Rejected, match="limit.records"):
        decode(data, Budget(Limits(records=2047)))
    nested = b'{"a":' + b"[" * 23 + b"0" + b"]" * 23 + b"}"
    assert decode(nested, Budget(Limits()))
    with pytest.raises(Rejected, match="limit.depth"):
        decode(nested, Budget(Limits(depth=23)))
    assert decode(b'{"x":0}', Budget(Limits(nodes=3)))
    with pytest.raises(Rejected, match="limit.nodes"):
        decode(b'{"x":0}', Budget(Limits(nodes=2)))


def test_budget_time_and_work(case, monkeypatch):
    assert case.verify(limits=Limits(work=1)).diagnostics[0].code == "limit.work"
    times = iter([0, 11])
    monkeypatch.setattr(contract.time, "monotonic", lambda: next(times))
    assert case.verify().diagnostics[0].code == "limit.time"


def test_framed_array_reuse_preserves_enclosing_limits_and_shared_work():
    rows = [{"a": ["text"]}]
    doc = {"prefix": [1, 2], "plan": rows}
    data = contract.deterministic_bytes(doc)
    root = Budget(Limits())
    array = contract.FramedArray.validate(rows, root)
    full = root.phase()
    assert decode(data, full) == doc
    before = root.remaining
    assert decode(data, root.phase(), array) == doc
    assert before - root.remaining == full.limits.work - full.remaining - array.work + 1

    enclosing = Limits(depth=4, nodes=11)
    array = contract.FramedArray.validate(rows, Budget(enclosing))
    assert decode(data, Budget(enclosing), array) == doc
    for limits, code in (
        (Limits(depth=3), "limit.depth"),
        (Limits(nodes=10), "limit.nodes"),
    ):
        array = contract.FramedArray.validate(rows, Budget(limits))
        with pytest.raises(Rejected, match=code):
            decode(data, Budget(limits), array)
    different = data.replace(b'"text"', b'"' + b"x" * 4097 + b'"')
    with pytest.raises(Rejected, match="limit.string"):
        decode(
            different, Budget(root.limits), contract.FramedArray.validate(rows, root)
        )


@pytest.mark.parametrize(
    "kwargs", [{"depth": 25}, {"depth": 0}, {"work": False}, {"seconds": -1}]
)
def test_reader_owns_ceiling(kwargs):
    with pytest.raises(ValueError):
        Limits(**kwargs)


def test_manifest_limits_are_inert(case):
    case.manifest["context"]["limits"]["artifact_bytes"] = 2**63 - 1
    case.save()
    assert (
        case.verify(limits=Limits(artifact_bytes=33)).diagnostics[0].code
        == "limit.artifact"
    )


def test_multichunk_limit_and_digest(case):
    contents = b"x" * Limits().artifact_bytes
    digest = hashlib.sha256(contents).hexdigest()
    original = case.blob()
    original.unlink()
    path = original.with_name(digest)
    path.write_bytes(contents)
    case.manifest["artifacts"][0].update(
        length=len(contents), sha256=digest, path="raw/sha256/" + digest
    )
    case.save()
    assert case.verify().snapshot.resolve("p", len(contents) - 1, 1) == b"x"
    with path.open("ab") as f:
        f.write(b"x")
    assert case.verify().diagnostics[0].code == "limit.artifact"


def test_no_bundle_directed_lookup_or_execution(case, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("unexpected network or process access")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(socket.socket, "connect", unexpected)
    monkeypatch.setattr(subprocess, "Popen", unexpected)
    case.manifest["artifacts"][0]["source"] = "https://invalid.example/command"
    case.manifest["plan"][0]["requested"][0]["selector"]["$ref"] = (
        "https://invalid.example/schema"
    )
    case.save()
    result = case.verify()
    assert result.disposition == "valid_complete"
    case.analysis["manifest_sha256"] = result.manifest_sha256
    case.analysis["config"] = {"command": "never execute", "$ref": "file:///unknown"}
    assert (
        validate_analysis(
            result.snapshot, json.dumps(case.analysis).encode()
        ).disposition
        == "valid"
    )
    case.manifest["$schema"] = "https://invalid.example/schema"
    case.save()
    assert case.verify().diagnostics[0].code == "schema.invalid"


def test_trusted_schemas_meta_validate():
    from importlib.resources import files

    for name in ["common", "analysis", "manifest"]:
        doc = json.loads(
            files("linvest").joinpath("schemas", name + "-1.0.json").read_bytes()
        )
        Draft202012Validator.check_schema(doc)


@given(
    st.one_of(
        st.text(max_size=80),
        st.from_regex(r"[a-z0-9][a-z0-9._-]{0,63}", fullmatch=True),
    )
)
@settings(max_examples=60, deadline=None)
def test_manifest_id_language(token):
    doc = json.loads((FIXTURES / "bundle-demo/manifest.json").read_bytes())
    doc["investigation_id"] = token
    if re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", token):
        structure(doc, "manifest", Budget(Limits()))
    else:
        with pytest.raises(Rejected, match="schema.invalid"):
            structure(doc, "manifest", Budget(Limits()))


@given(st.integers(0, 100), st.integers(0, 100), st.integers(0, 100))
def test_reference_range_property(size, start, length):
    ref = {"artifact_id": "x", "offset": start, "length": length}
    if start + length <= size:
        assert extent(ref, {"x": size}) == ("x", start, length)
    else:
        with pytest.raises(Rejected, match="reference.range"):
            extent(ref, {"x": size})


@given(st.binary(max_size=300))
def test_arbitrary_input_has_bounded_decoding(data):
    try:
        result = decode(data, Budget(Limits()))
    except Rejected:
        return
    assert result == json.loads(data.decode("utf-8"))


@given(
    st.dictionaries(
        st.text(max_size=12),
        st.one_of(
            st.text(max_size=24),
            st.integers(-(2**63), 2**63 - 1),
            st.booleans(),
            st.none(),
        ),
        max_size=8,
    )
)
def test_valid_wire_round_trip(doc):
    assert decode(json.dumps(doc, ensure_ascii=False).encode(), Budget(Limits())) == doc


def test_leap_second_and_reversed_wall_clock(case):
    ctx = case.manifest["context"]
    ctx.update(
        started_utc="2016-12-31T23:59:60.123456789Z", ended_utc="2000-01-01T00:00:00Z"
    )
    case.save()
    assert case.verify().disposition == "valid_complete"
    ctx["started_utc"] = "2016-12-01T23:59:60Z"
    case.save()
    assert case.verify().diagnostics[0].code == "schema.invalid"


def test_counts_precede_schema_traversal(case, snapshot, monkeypatch):
    monkeypatch.setattr(
        contract,
        "validator",
        lambda *_: pytest.fail("schema traversed before count guard"),
    )
    assert case.verify(limits=Limits(records=18)).diagnostics[0].code == "limit.records"
    assert (
        validate_analysis(
            snapshot, json.dumps(case.analysis).encode(), limits=Limits(references=2)
        )
        .diagnostics[0]
        .code
        == "limit.references"
    )


def test_work_and_deadline_inclusive_boundary(monkeypatch):
    clock = [0]
    monkeypatch.setattr(contract.time, "monotonic", lambda: clock[0])
    budget = Budget(Limits(work=2, seconds=1))
    clock[0] = 1
    budget.tick(2)
    with pytest.raises(Rejected, match="limit.work"):
        budget.tick()
    second = Budget(Limits(seconds=1))
    clock[0] = 3
    with pytest.raises(Rejected, match="limit.time"):
        second.tick()
