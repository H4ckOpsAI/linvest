"""Exact-replay producer and validator for the M11-B intermediate product."""

from dataclasses import asdict, dataclass, field
from hashlib import sha256

from . import storage
from .contract import (
    Budget,
    Document,
    Limits,
    Rejected,
    check_canonical_values,
    deterministic_bytes,
    require,
    validate_schema,
)
from .identity import Index
from .investigation import (
    ADMISSION_POLICY,
    IDENTITY_ENGINE,
    Policy,
    _admit,
    _identity_product,
    _read,
)
from .relationship_model import ENGINE, RELATIONSHIP_POLICY, RelationshipLimits
from .relationships import Builder
from .replay import Replay, publish


@dataclass(frozen=True, slots=True)
class CorrelationLimits(Limits):
    """Aggregate index and correlation stage. Original and replay stay separate."""

    metadata_bytes: int = 4 << 20
    records: int = 28672
    references: int = 147456
    nodes: int = 393216
    work: int = 1441792


@dataclass(frozen=True, slots=True)
class CorrelationPolicy:
    identity: Policy = field(default_factory=Policy)
    processing: CorrelationLimits = field(default_factory=CorrelationLimits)
    relationships: RelationshipLimits = field(default_factory=RelationshipLimits)

    def __post_init__(self) -> None:
        require(
            type(self.identity) is Policy
            and type(self.processing) is CorrelationLimits
            and type(self.relationships) is RelationshipLimits,
            "config.limit_value",
        )


@dataclass(frozen=True, slots=True)
class Correlation:
    """Trusted reconstruction. Resolve evidence positions through the admitted index."""

    analysis_id: str
    index: Index = field(repr=False)
    wire: bytes = field(repr=False)


def _prepare(
    case: int,
    bundle: str,
    normalized: str,
    investigation: str | None,
    expected: str | None,
    policy: CorrelationPolicy,
) -> tuple[Index, str, Budget]:
    require(type(policy) is CorrelationPolicy, "config.limit_value")
    index, identity_budget = _admit(
        case, bundle, normalized, expected, policy.identity, parent=policy.processing
    )
    supplied = (
        _read(case, investigation, "investigation", identity_budget)
        if investigation is not None
        else None
    )
    identity_id, wire = _identity_product(index, policy.identity, identity_budget)
    require(supplied is None or supplied == wire, "investigation.product_mismatch")
    budget = identity_budget.parent
    if budget is None:
        raise Rejected("correlation.budget")
    budget.rows(identity_budget.records)
    budget.refs(identity_budget.references)
    return index, identity_id, budget


def _construct(
    index: Index, identity_id: str, policy: CorrelationPolicy, budget: Budget
) -> Correlation:
    product, _ = _construct_products(index, identity_id, policy, budget)
    return product


def _construct_products(
    index: Index, identity_id: str, policy: CorrelationPolicy, budget: Budget
) -> tuple[Correlation, Document]:
    b = Builder(index, policy.relationships, budget)
    b.run()
    snapshot = index.snapshot
    payload: Document = {
        "format": "linvest.correlation",
        "version": "1.0",
        "sensitivity": "restricted",
        "manifest_sha256": snapshot.manifest_sha256,
        "normalized_sha256": index.normalized_sha256,
        "normalized_version": "1.3",
        "identity_analysis_id": identity_id,
        "identity_version": "1.0",
        "identity_engine": IDENTITY_ENGINE,
        "admission_policy": ADMISSION_POLICY,
        "engine": ENGINE,
        "relationship_policy": RELATIONSHIP_POLICY,
        "capture_id": snapshot.capture_id,
        "bundle_id": snapshot.bundle_id,
        "capture_state": index.capture_state,
        "config": asdict(policy),
        **b.document(),
    }
    doc: Document = {"payload": payload, "analysis_id": "0" * 64}
    nodes = check_canonical_values(doc, budget.phase())
    budget.tick(nodes)
    doc["analysis_id"] = sha256(deterministic_bytes(payload)).hexdigest()
    validate_schema(doc, "correlation", budget)
    wire = deterministic_bytes(doc)
    require(len(wire) <= budget.limits.metadata_bytes, "limit.metadata")
    budget.tick(1 + len(wire) // 4096)
    return Correlation(doc["analysis_id"], index, wire), payload


def correlate(
    case: int,
    bundle: str,
    normalized: str,
    *,
    investigation: str | None = None,
    expected_manifest_sha256: str | None = None,
    policy: CorrelationPolicy = CorrelationPolicy(),
) -> Replay:
    """Publish a deterministic correlation from verified private case inputs."""
    index, identity_id, budget = _prepare(
        case, bundle, normalized, investigation, expected_manifest_sha256, policy
    )
    product = _construct(index, identity_id, policy, budget)
    result = Replay(
        "correlation-" + storage.token(),
        index.snapshot.manifest_sha256,
        "correlated",
        index.capture_state,
    )
    return publish(case, result, "correlation.json", product.wire, budget)


def validate_correlation(
    case: int,
    bundle: str,
    normalized: str,
    correlation: str,
    *,
    investigation: str | None = None,
    expected_manifest_sha256: str | None = None,
    policy: CorrelationPolicy = CorrelationPolicy(),
) -> Correlation:
    """Return regenerated bytes and immutable evidence after exact validation."""
    index, identity_id, budget = _prepare(
        case, bundle, normalized, investigation, expected_manifest_sha256, policy
    )
    supplied = _read(case, correlation, "correlation", budget)
    product = _construct(index, identity_id, policy, budget)
    require(product.wire == supplied, "correlation.product_mismatch")
    budget.tick()
    return product
