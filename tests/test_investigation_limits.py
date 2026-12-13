"""Resource boundaries exercised through the public M11-A operations."""

import json
import os
from types import SimpleNamespace

import pytest
from test_investigation import consistent_host, encode, product
from test_normal_linux import process_samples
from test_normal_network import capture, tables
from test_persistence import opened

from linvest import contract, investigation, normalize, reader, storage
from linvest.contract import DEFAULT_LIMITS, Normalization13Limits, Rejected
from linvest.investigation import (
    InvestigationLimits,
    Policy,
    investigate,
    validate_investigation,
)


@pytest.fixture
def case_inputs(workspace, monkeypatch):
    with opened(workspace) as case:
        pub = capture(
            case,
            monkeypatch,
            tables(),
            {43: process_samples(43, changed=False)},
            host=consistent_host(),
        )
        normalized = normalize.normalize(case, pub.bundle_id, version="1.3")
        args = case, pub.bundle_id, normalized.analysis_id
        yield args, investigate(*args).analysis_id


def operation(args, handle, validating, policy=None):
    policy = Policy() if policy is None else policy
    if validating:
        return validate_investigation(*args, handle, policy=policy)
    return investigate(*args, policy=policy)


def expected_totals(normal, payload):
    sources = normal["sources"]
    observations = normal["observations"]
    diagnostics = normal["diagnostics"]
    processes = payload["processes"]
    rows = 1 + sum(
        map(len, (normal["coverage"], sources, observations, diagnostics, processes))
    )
    refs = len(payload["boot_sources"]) + len(payload["pid_view_sources"])
    for source, link in zip(sources, payload["sources"], strict=True):
        refs += 3 + int("frame_ref" in source)
        refs += sum(link[key] is not None for key in ("parent", "worker_net"))
        if meta := source.get("filesystem"):
            refs += sum(item is not None for item in meta.values())
    for obs in observations:
        refs += 3 + int(
            "context_ref" in obs
        )  # Both directions of source link and the record extent.
        refs += sum(f["raw_ref"] is not None for f in obs["fields"].values())
    refs += sum(1 + (d["raw_ref"] is not None) for d in diagnostics)
    refs += sum(2 + len(p["samples"]) for p in processes)
    return rows, refs


@pytest.mark.parametrize("validating", [False, True])
def test_shared_work_and_phase_local_counts(
    workspace, case_inputs, monkeypatch, validating
):
    args, handle = case_inputs
    normalized = json.loads(product(workspace, args[2]).read_bytes())["payload"]
    payload = json.loads(product(workspace, handle).read_bytes())["payload"]
    expected = expected_totals(normalized, payload)
    roots = []
    reads = []
    original_charges = []
    Budget = investigation.Budget
    read = investigation._read
    read_original = reader.read_regular
    canonical = investigation.check_canonical_values
    publish = investigation.publish

    def record_root(limits):
        budget = Budget(limits)
        roots.append(budget)
        return budget

    def record_original(parent, name, budget, **kwargs):
        assert budget.limits == DEFAULT_LIMITS
        root = roots[0]
        assert budget.parent.parent is root
        assert budget.deadline == root.deadline
        before = root.remaining
        result = read_original(parent, name, budget, **kwargs)
        original_charges.append(before - root.remaining)
        return result

    def record_read(case, identifier, kind, budget):
        root = roots[1]
        before = root.remaining
        if kind == "normalized":
            assert budget.parent is root and budget.limits == Normalization13Limits()
        else:
            assert budget is root
        assert budget.deadline == root.deadline
        data = read(case, identifier, kind, budget)
        reads.append(kind)
        assert before - root.remaining == 2 + (len(data) + 65535) // 65536
        return data

    def record_canonical(doc, budget):
        root = roots[1]
        assert budget.parent is root and budget.deadline == root.deadline
        assert (root.records, root.references) == expected
        assert (budget.records, budget.references) == (0, 0)
        before = root.remaining
        count = canonical(doc, budget)
        assert before - root.remaining == count
        return count

    def record_publish(case, result, name, wire, budget):
        assert budget is roots[1]
        before = budget.remaining
        result = publish(case, result, name, wire, budget)
        assert before - budget.remaining >= 4
        return result

    monkeypatch.setattr(investigation, "Budget", record_root)
    monkeypatch.setattr(reader, "read_regular", record_original)
    monkeypatch.setattr(investigation, "_read", record_read)
    monkeypatch.setattr(investigation, "check_canonical_values", record_canonical)
    monkeypatch.setattr(investigation, "publish", record_publish)
    operation(args, handle, validating)
    first, second = roots
    assert first.remaining < first.limits.work - sum(original_charges)
    assert reads == (["normalized", "investigation"] if validating else ["normalized"])
    assert (second.records, second.references) == expected
    assert first.records == first.references == 0


@pytest.mark.parametrize(
    "stage,limit,validating",
    [
        ("regenerate", "work", False),
        ("regenerate", "time", True),
        ("normalized", "work", True),
        ("normalized", "time", False),
        ("investigation", "work", True),
        ("investigation", "time", True),
        ("serialize", "time", False),
    ],
)
def test_exhaustion_with_no_internal_retry(
    workspace, case_inputs, monkeypatch, stage, limit, validating
):
    args, handle = case_inputs
    previous = set((workspace / "analyses").iterdir())
    before = (
        product(workspace, args[2]).read_bytes(),
        product(workspace, handle).read_bytes(),
    )
    now = SimpleNamespace(value=100.0)
    roots = []
    invoked = []
    Budget = investigation.Budget

    def create(limits):
        budget = Budget(limits)
        roots.append(budget)
        return budget

    def exhaust(budget):
        invoked.append(stage)
        if limit == "work":
            budget.remaining = 0
        else:
            now.value = budget.deadline + 1

    monkeypatch.setattr(contract, "time", SimpleNamespace(monotonic=lambda: now.value))
    monkeypatch.setattr(investigation, "Budget", create)
    if stage == "regenerate":
        # Exhaust after successful original verification using the original root.
        verified = investigation.verified

        def verify(*parts):
            out = verified(*parts)
            exhaust(roots[0])
            return out

        monkeypatch.setattr(investigation, "verified", verify)
    elif stage == "serialize":
        encode = investigation.deterministic_bytes

        def serialize(doc):
            wire = encode(doc)
            if "analysis_id" in doc:
                exhaust(roots[1])
            return wire

        monkeypatch.setattr(investigation, "deterministic_bytes", serialize)
    else:
        read = investigation._read

        def expire_read(case, identifier, kind, budget):
            if kind == stage:
                other = roots[1]
                if kind == "normalized":
                    assert budget.parent is other and budget.remaining > 0
                else:
                    assert budget is other
                exhaust(other)
            return read(case, identifier, kind, budget)

        monkeypatch.setattr(investigation, "_read", expire_read)
    with pytest.raises(Rejected, match="limit." + limit):
        operation(args, handle, validating)
    assert invoked == [stage]
    assert len(roots) == (1 if stage == "regenerate" else 2)
    assert previous == set((workspace / "analyses").iterdir())
    assert before == (
        product(workspace, args[2]).read_bytes(),
        product(workspace, handle).read_bytes(),
    )


def test_operator_boundaries(workspace, case_inputs):
    args, handle = case_inputs
    normal_path = product(workspace, args[2])
    normal_wire = normal_path.read_bytes()
    normalized = json.loads(normal_wire)["payload"]
    payload = json.loads(product(workspace, handle).read_bytes())["payload"]
    records, refs = expected_totals(normalized, payload)
    for key, limit in (("records", records), ("references", refs)):
        exact = Policy(investigation=InvestigationLimits(**{key: limit}))
        result = investigate(*args, policy=exact)
        validate_investigation(*args, result.analysis_id, policy=exact)
        lower = Policy(investigation=InvestigationLimits(**{key: limit - 1}))
        with pytest.raises(Rejected, match="limit." + key):
            validate_investigation(*args, result.analysis_id, policy=lower)
    with pytest.raises(Rejected, match="limit.nodes"):
        investigate(*args, policy=Policy(normalization=Normalization13Limits(nodes=1)))
    # The opaque read admits the operator's exact size ceiling before comparison.
    # Use a matching normalization policy, including its embedded metadata limit.
    limits = Normalization13Limits(metadata_bytes=len(normal_wire))
    normal = normalize.normalize(args[0], args[1], limits, version="1.3")
    path = product(workspace, normal.analysis_id)
    policy = Policy(normalization=limits)
    lowered = (*args[:2], normal.analysis_id)
    result = investigate(*lowered, policy=policy)
    assert path.stat().st_size <= limits.metadata_bytes
    validate_investigation(*lowered, result.analysis_id, policy=policy)
    with path.open("r+b") as file:
        file.truncate(limits.metadata_bytes)
    with pytest.raises(Rejected, match="investigation.normalized_mismatch"):
        validate_investigation(*lowered, result.analysis_id, policy=policy)
    with path.open("r+b") as file:
        file.truncate(limits.metadata_bytes + 1)
    for validating in (False, True):
        with pytest.raises(Rejected, match="limit.metadata"):
            operation(lowered, result.analysis_id, validating, policy)
    with pytest.raises(Rejected, match="limit.metadata"):
        validate_investigation(
            *args,
            handle,
            policy=Policy(investigation=InvestigationLimits(metadata_bytes=1)),
        )

    original_output = json.loads(product(workspace, handle).read_bytes())
    config = original_output["payload"]["config"]["investigation"]
    config["metadata_bytes"] = len(encode(original_output))
    exact_size = len(encode(original_output))
    assert len(str(config["metadata_bytes"])) == len(str(exact_size))
    exact_policy = Policy(investigation=InvestigationLimits(metadata_bytes=exact_size))
    result = investigate(*args, policy=exact_policy)
    assert product(workspace, result.analysis_id).stat().st_size == exact_size
    validate_investigation(*args, result.analysis_id, policy=exact_policy)
    too_small = Policy(investigation=InvestigationLimits(metadata_bytes=exact_size - 1))
    with pytest.raises(Rejected, match="limit.metadata"):
        investigate(*args, policy=too_small)


def test_partial_write_is_never_admitted(workspace, case_inputs, monkeypatch):
    args, prior = case_inputs
    paths = set((workspace / "analyses").iterdir())
    wire = product(workspace, prior).read_bytes()
    real_write = os.write
    writes = []

    def partial(fd, data):
        writes.append(len(data))
        return real_write(fd, data[:32])

    store = storage.store_file

    def fail_during_write(parent, name, data, budget):
        budget.remaining = 1
        store(parent, name, data, budget)

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", partial)
        patch.setattr(storage, "store_file", fail_during_write)
        with pytest.raises(Rejected, match="limit.work"):
            investigate(*args)
    assert len(writes) == 1 and paths == set((workspace / "analyses").iterdir())
    result = investigate(*args)
    assert product(workspace, result.analysis_id).read_bytes() == wire
    path = product(workspace, result.analysis_id)
    path.write_bytes(wire[:32])
    with pytest.raises(Rejected, match="investigation.product_mismatch"):
        validate_investigation(*args, result.analysis_id)
