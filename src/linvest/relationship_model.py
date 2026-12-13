"""Bounded wire construction and exact evidence support for correlation."""

from collections import Counter
from dataclasses import dataclass, fields
from hashlib import sha256
from typing import Literal, cast

from .contract import Budget, Document, Rejected, deterministic_bytes, require
from .eligibility import Assessment, assess_scope, assess_source
from .identity import Index, Observation, Source
from .normal_sources import Extent

ENGINE = "linvest.correlation.1.0"
RELATIONSHIP_POLICY = "scoped-samples.1.0"
Disposition = Literal[
    "supported_sampled",
    "ambiguous_candidate",
    "contradicted_claim",
    "insufficient_evidence",
]


@dataclass(frozen=True, slots=True)
class RelationshipLimits:
    candidates: int = 360448
    per_key: int = 768
    per_endpoint: int = 704
    relationships: int = 3072
    contradictions: int = 512
    eligibility: int = 8192

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            require(
                type(value) is int and 1 <= value <= cast(int, item.default),
                "config.limit_value",
            )


@dataclass(frozen=True, slots=True)
class Endpoint:
    type: str
    scope: str
    support: int

    def document(self) -> Document:
        return {"type": self.type, "scope": self.scope, "support": self.support}


class Build:
    def __init__(
        self, index: Index, limits: RelationshipLimits, budget: Budget
    ) -> None:
        self.index = index
        self.limits = limits
        self.budget = budget
        self.attempted = 0
        self.extents: list[Document] = []
        self.supports: list[tuple[int, ...]] = []
        self.eligibility: list[Document] = []
        self.relationships: list[Document] = []
        self.contradictions: list[Document] = []
        self._extents: dict[tuple[int, str | None, str, Extent], int] = {}
        self._supports: dict[tuple[int, ...], int] = {}
        self._eligibility: dict[
            tuple[Assessment, int | None, int | None, int | None], int
        ] = {}
        self._sources: dict[int, tuple[int, ...]] = {}
        self._scopes: dict[int, tuple[int, ...]] = {}
        self._support_sources: dict[int, tuple[int, ...]] = {}
        self._ids: set[str] = set()
        self._bytes = 0
        self._fanout: Counter[tuple[str, int]] = Counter()

    def append(self, rows: list[Document], row: Document, refs: int) -> None:
        self.budget.rows(1)
        self.budget.refs(refs)
        self.budget.tick()
        self._bytes += len(deterministic_bytes(row))
        require(self._bytes <= self.budget.limits.metadata_bytes, "limit.metadata")
        rows.append(row)

    def single(self, source: int | None) -> Observation | None:
        if source is None:
            return None
        rows = self.index.sources[source].observations
        return self.index.observations[rows[0]] if len(rows) == 1 else None

    def cite(
        self,
        source: int,
        role: str = "frame",
        observation: Observation | None = None,
        extent: Extent | None = None,
    ) -> int:
        self.budget.tick()
        owner = self.index.sources[source]
        identifier = None
        if observation is not None:
            require(observation.source_index == source, "correlation.lineage")
            identifier = observation.observation_id
        span = extent if extent is not None else owner.frame
        key = (source, identifier, role, span)
        if key not in self._extents:
            span.validate(self.index.snapshot, owner.frame)
            row = {
                "source": source,
                "observation_id": identifier,
                "role": role,
                "raw_ref": span.document(),
            }
            self._extents[key] = len(self.extents)
            self.append(self.extents, row, 2 + int(identifier is not None))
        return self._extents[key]

    def observation(self, row: Observation) -> int:
        return self.cite(row.source_index, "observation", row, row.raw_ref)

    def field(self, row: Observation, key: str) -> int:
        component = row.component(key)
        if (
            component.value is None
            or component.reason is not None
            or component.support is None
        ):
            raise Rejected("correlation.field")
        component.support.check(row.raw_ref)
        return self.cite(row.source_index, key, row, component.support)

    def support(self, *citations: int) -> int:
        self.budget.tick(1 + len(citations))
        key = tuple(dict.fromkeys(citations))
        if key not in self._supports:
            require(bool(key), "correlation.positive_support")
            self.budget.rows(1)
            self.budget.refs(len(key))
            self._bytes += len(str(key))
            require(self._bytes <= self.budget.limits.metadata_bytes, "limit.metadata")
            self._supports[key] = len(self.supports)
            self.supports.append(key)
        return self._supports[key]

    def endpoint(self, type_: str, scope: str, *citations: int) -> Endpoint:
        return Endpoint(type_, scope, self.support(*citations))

    def dep(
        self,
        assessment: Assessment,
        *,
        scope: int | None = None,
        source: int | None = None,
        support: int | None = None,
    ) -> int:
        key = assessment, scope, source, support
        self.budget.tick()
        if key not in self._eligibility:
            require(
                len(self.eligibility) < self.limits.eligibility,
                "correlation.eligibility_limit",
            )
            self._eligibility[key] = len(self.eligibility)
            self.append(
                self.eligibility,
                {
                    "axis": assessment.axis,
                    "state": assessment.state,
                    "reasons": list(assessment.reasons),
                    "scope": scope,
                    "source": source,
                    "support": support,
                },
                sum(item is not None for item in key[1:]),
            )
        return self._eligibility[key]

    def scope_deps(self, position: int) -> tuple[int, ...]:
        if position not in self._scopes:
            self._scopes[position] = tuple(
                self.dep(a, scope=position)
                for a in assess_scope(self.index.scopes[position])
            )
        return self._scopes[position]

    def source_deps(self, source: Source) -> tuple[int, ...]:
        if source.index not in self._sources:
            support = self.support(self.cite(source.index))
            self._sources[source.index] = tuple(
                self.dep(a, scope=source.scope, source=source.index, support=support)
                for a in assess_source(source)
            )
        return self._sources[source.index]

    def candidates(self, left: int, right: int = 1) -> None:
        require(max(left, right) <= self.limits.per_key, "correlation.key_fanout")
        self.charge_candidates(left * right)

    def charge_candidates(self, count: int) -> None:
        self.attempted += count
        require(self.attempted <= self.limits.candidates, "correlation.candidate_limit")
        self.budget.tick(1 + count)

    def fanout(self, family: str, endpoint: int, count: int) -> None:
        self.budget.tick()
        key = family, endpoint
        self._fanout[key] += count
        require(
            self._fanout[key] <= self.limits.per_endpoint, "correlation.endpoint_fanout"
        )

    def _identify(self, kind: str, row: Document) -> str:
        identifier = sha256(
            deterministic_bytes(
                {
                    "manifest_sha256": self.index.snapshot.manifest_sha256,
                    "normalized_sha256": self.index.normalized_sha256,
                    "policy": RELATIONSHIP_POLICY,
                    "kind": kind,
                    "row": row,
                }
            )
        ).hexdigest()
        require(identifier not in self._ids, "correlation.duplicate")
        self._ids.add(identifier)
        return identifier

    def relationship(
        self,
        kind: str,
        predicate: str,
        left: Endpoint,
        right: Endpoint | None,
        state: Disposition,
        *,
        proof: tuple[int, ...] = (),
        eligibility: tuple[int, ...] = (),
        contradictions: tuple[int, ...] = (),
        context: Document | None = None,
    ) -> None:
        require(
            len(self.relationships) < self.limits.relationships,
            "correlation.relationship_limit",
        )
        if state == "supported_sampled":
            require(right is not None and bool(proof), "correlation.positive_support")
        if state == "contradicted_claim":
            require(bool(contradictions), "correlation.contradiction_required")
        for support in (left.support, *((right.support,) if right else ()), *proof):
            if support not in self._support_sources:
                self._support_sources[support] = tuple(
                    dict.fromkeys(
                        self.extents[ref]["source"] for ref in self.supports[support]
                    )
                )
                self.budget.tick(len(self.supports[support]))
            for position in self._support_sources[support]:
                source = self.index.sources[position]
                self.scope_deps(source.scope)
                self.source_deps(source)
        eligibility = tuple(dict.fromkeys(eligibility))
        row = {
            "kind": kind,
            "predicate": predicate,
            "left": left.document(),
            "right": right.document() if right else None,
            "disposition": state,
            "predicate_support": list(proof),
            "eligibility": list(eligibility),
            "contradictions": list(contradictions),
            "context": context or {},
        }
        identifier = self._identify("relationship", row)
        refs = (
            1
            + int(right is not None)
            + len(proof)
            + len(eligibility)
            + len(contradictions)
        )
        refs += sum(
            key.endswith("_source") and value is not None
            for key, value in (context or {}).items()
        )
        self.append(self.relationships, {"relationship_id": identifier, **row}, refs)

    def conflict(
        self,
        kind: str,
        claim: str,
        left: int,
        right: int,
        reason: str,
        context: Document,
    ) -> int:
        require(
            len(self.contradictions) < self.limits.contradictions,
            "correlation.contradiction_limit",
        )
        require(left != right, "correlation.contradiction_support")
        row = {
            "kind": kind,
            "claim": claim,
            "left": left,
            "right": right,
            "reason": reason,
            "context": context,
            "effect": "withhold_single_identity",
        }
        identifier = self._identify("contradiction", row)
        position = len(self.contradictions)
        self.append(
            self.contradictions,
            {"contradiction_id": identifier, **row},
            2 + sum(key.endswith("_source") for key in context),
        )
        return position

    def document(self) -> Document:
        return {
            "evidence": self.extents,
            "supports": [list(refs) for refs in self.supports],
            "eligibility": self.eligibility,
            "relationships": self.relationships,
            "contradictions": self.contradictions,
            "attempted_candidates": self.attempted,
            "evaluation": "complete_under_installed_policy",
        }
