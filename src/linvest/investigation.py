"""Offline investigation 1.0. Only exact replay can admit external products."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256

from . import storage
from .contract import (
    Budget,
    Document,
    Limits,
    Normalization13Limits,
    check_canonical_values,
    deterministic_bytes,
    require,
    validate_schema,
)
from .filesystem import Entries, directory, read_regular
from .identity import Index, _index
from .normalize import _regenerate
from .persistence import verified
from .replay import Replay, publish


@dataclass(frozen=True, slots=True)
class InvestigationLimits(Limits):
    """Independent second stage, including supplied product I/O and publication."""

    metadata_bytes: int = 2 << 20
    records: int = 5120
    references: int = 40960
    nodes: int = 196608
    work: int = 458752


@dataclass(frozen=True, slots=True)
class Policy:
    normalization: Normalization13Limits = field(default_factory=Normalization13Limits)
    investigation: InvestigationLimits = field(default_factory=InvestigationLimits)

    def __post_init__(self) -> None:
        require(
            type(self.normalization) is Normalization13Limits
            and type(self.investigation) is InvestigationLimits,
            "config.limit_value",
        )


def _read(case: int, identifier: str, kind: str, budget: Budget) -> bytes:
    require(
        re.fullmatch(kind + "-[0-9a-f]{32}", identifier) is not None,
        "investigation.handle",
    )
    filename = kind + ".json"
    with (
        storage.folder(case, "analyses") as root,
        directory(root, identifier) as product,
    ):
        storage.private(product, folder=True)
        Entries(budget.limits.directory_entries).check(product, {filename}, budget)
        data, _ = read_regular(product, filename, budget, private=True)
    return data


IDENTITY_ENGINE = "linvest.identity.1.1"
ADMISSION_POLICY = "exact-replay.1.0"


def _admit(
    case: int,
    bundle: str,
    normalized: str,
    expected: str | None,
    policy: Policy,
    *,
    parent: Limits | None = None,
) -> tuple[Index, Budget]:
    require(type(policy) is Policy, "config.limit_value")
    normal = Budget(policy.normalization)
    storage.check_case(case)
    with storage.folder(case, "bundles") as bundles:
        snapshot = verified(
            bundles, bundle, normal.phase(policy.normalization.for_original()), expected
        )
    require(snapshot.mode == "live", "unsupported.investigation_profile")
    wire, data, digest, views = _regenerate(snapshot, normal, "1.3")
    require(
        not any(
            row["reason"] in ("parser_failed", "parser_contract")
            for row in data["diagnostics"]
        ),
        "investigation.runtime_failure",
    )
    normal.tick(0)
    if parent is None:
        budget = Budget(policy.investigation)
    else:
        limits = policy.investigation
        budget = Budget(
            replace(parent, seconds=min(parent.seconds, limits.seconds))
        ).phase(
            replace(
                limits,
                records=min(parent.records, limits.records),
                references=min(parent.references, limits.references),
            )
        )
    # The input is opaque. Never dispatch, decode or select limits from supplied JSON.
    supplied = _read(case, normalized, "normalized", budget.phase(policy.normalization))
    require(wire == supplied, "investigation.normalized_mismatch")
    budget.tick(1 + len(wire) // 4096)
    return _index(snapshot, data, digest, views, budget), budget


def _identity_product(
    index: Index, policy: Policy, budget: Budget
) -> tuple[str, bytes]:
    snapshot = index.snapshot
    payload: Document = {
        "format": "linvest.investigation",
        "version": "1.0",
        "sensitivity": "restricted",
        "engine": IDENTITY_ENGINE,
        "policy": ADMISSION_POLICY,
        "config": asdict(policy),
        "normalized_version": "1.3",
        "manifest_sha256": snapshot.manifest_sha256,
        "normalized_sha256": index.normalized_sha256,
        "bundle_id": snapshot.bundle_id,
        "capture_id": snapshot.capture_id,
        "host_id": snapshot.host_id,
        "boot_sources": list(index.boot_sources),
        "pid_view_sources": list(index.pid_view_sources),
        "pid_view": {
            "resolution": index.pid_view.resolution,
            "reasons": list(index.pid_view.reasons),
            "process_worker_binding": index.pid_view.process_worker_binding,
        },
        "capture_state": index.capture_state,
        "scope_count": len(index.scopes),
        "eligibility": "not_assessed",
        "sources": [],
        "observations": [],
        "processes": [],
        "relationships": [],
        "contradictions": [],
        "evaluations": [],
        "findings": [],
    }
    size = 0

    def append(key: str, row: Document) -> None:
        nonlocal size
        budget.tick()
        size += len(deterministic_bytes(row))
        require(size <= budget.limits.metadata_bytes, "limit.metadata")
        payload[key].append(row)

    for source in index.sources:
        append(
            "sources",
            {
                "frame": source.frame.document(),
                "scope": source.scope,
                "status": source.status,
                "parser_id": source.parser_id,
                "parent": source.parent,
                "worker_net": source.worker_net,
                "descriptor": source.descriptor,
                "disposition": source.disposition,
            },
        )
    for obs in index.observations:
        append(
            "observations",
            {
                "observation_id": obs.observation_id,
                "source_index": obs.source_index,
                "kind": obs.kind,
                "clock": obs.clock.basis if obs.clock else None,
                "socket_inode": obs.scalar("socket_inode"),
                "unavailable": sorted(k for k, v in obs.fields.items() if v.reason),
            },
        )
    for process in index.processes:
        append(
            "processes",
            {
                "artifact_id": process.artifact_id,
                "directory_pid": process.directory_pid,
                "enumeration": process.enumeration,
                "samples": dict(process.samples),
                "resolution": process.resolution,
                "reasons": list(process.reasons),
                "network_namespace": process.network_namespace,
                "executable": process.executable,
            },
        )
    document: Document = {"payload": payload, "analysis_id": "0" * 64}
    nodes = check_canonical_values(document, budget.phase())
    document["analysis_id"] = sha256(deterministic_bytes(payload)).hexdigest()
    budget.tick(nodes)
    validate_schema(document, "investigation", budget)
    wire = deterministic_bytes(document)
    require(len(wire) <= budget.limits.metadata_bytes, "limit.metadata")
    budget.tick(1 + len(wire) // 4096)
    return document["analysis_id"], wire


def _product(index: Index, policy: Policy, budget: Budget) -> bytes:
    return _identity_product(index, policy, budget)[1]


def investigate(
    case: int,
    bundle: str,
    normalized: str,
    *,
    expected_manifest_sha256: str | None = None,
    policy: Policy = Policy(),
) -> Replay:
    """Publish a fresh restricted identity index under a private case FD."""
    index, budget = _admit(case, bundle, normalized, expected_manifest_sha256, policy)
    wire = _product(index, policy, budget)
    result = Replay(
        "investigation-" + storage.token(),
        index.snapshot.manifest_sha256,
        "indexed",
        index.capture_state,
    )
    return publish(case, result, "investigation.json", wire, budget)


def validate_investigation(
    case: int,
    bundle: str,
    normalized: str,
    investigation: str,
    *,
    expected_manifest_sha256: str | None = None,
    policy: Policy = Policy(),
) -> Index:
    """Reconstruct from original bytes and return only the immutable regenerated view."""
    index, budget = _admit(case, bundle, normalized, expected_manifest_sha256, policy)
    supplied = _read(case, investigation, "investigation", budget)
    require(
        _product(index, policy, budget) == supplied, "investigation.product_mismatch"
    )
    budget.tick()
    return index
