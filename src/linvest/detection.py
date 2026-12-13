"""Exact-replay detection 1.0, with separate bounded rule processing."""

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field, fields
from hashlib import sha256
from typing import cast

from . import correlation, storage
from .contract import (
    Budget,
    Document,
    Limits,
    check_canonical_values,
    deterministic_bytes,
    require,
    validate_schema,
)
from .detection_rules import (
    ENGINE,
    PREDICATES,
    REGISTRY,
    RULES,
    Rule,
    installed_registry,
)
from .eligibility import Assessment, Axis, assess_field, assess_scope, assess_source
from .identity import Observation, Source
from .investigation import _read
from .normal_parsers import C_PARSERS
from .normal_sources import Extent
from .replay import Replay, publish

_TEST = Assessment.test
STATUSES = ("matched", "not_matched", "not_evaluated")
_SEVERITIES = ("informational", "low", "medium")
_POSITIVE_AXES = (
    "requested_scope",
    "observed_scope",
    "artifact_presence",
    "parser_availability",
)
_SELECTORS = {
    rule.rule_id: frozenset(
        selector
        for parser in C_PARSERS.values()
        if parser.kind in rule.observations
        for selector in parser.selectors
    )
    for rule in RULES
    if rule.observations
}


def _digest(data: Document) -> str:
    return sha256(deterministic_bytes(data)).hexdigest()


@dataclass(frozen=True, slots=True)
class DetectionLimits(Limits):
    metadata_bytes: int = 6 << 20
    nodes: int = 393216
    records: int = 24576
    references: int = 131072
    work: int = 786432


@dataclass(frozen=True, slots=True)
class EvaluationLimits:
    evaluations: int = 8192
    predicates: int = 8192
    findings: int = 3072
    candidate_groups: int = 3072
    # 1.0 defines a factored comparison and never expands a pair.
    expanded_pairs: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            low = 0 if item.name == "expanded_pairs" else 1
            require(
                type(value) is int and low <= value <= cast(int, item.default),
                "config.limit_value",
            )


@dataclass(frozen=True, slots=True)
class DetectionPolicy:
    upstream: correlation.CorrelationPolicy = field(
        default_factory=correlation.CorrelationPolicy
    )
    processing: DetectionLimits = field(default_factory=DetectionLimits)
    evaluation: EvaluationLimits = field(default_factory=EvaluationLimits)
    tcp_review_port: int = 31337

    def __post_init__(self) -> None:
        require(
            type(self.upstream) is correlation.CorrelationPolicy
            and type(self.processing) is DetectionLimits
            and type(self.evaluation) is EvaluationLimits
            and type(self.tcp_review_port) is int
            and 1 <= self.tcp_review_port <= 65535,
            "config.limit_value",
        )


@dataclass(frozen=True, slots=True)
class Detection:
    analysis_id: str
    summary: Document
    upstream: correlation.Correlation = field(repr=False)
    wire: bytes = field(repr=False)


class Evaluation:
    """Accumulate bounded rows and references from trusted inputs only."""

    def __init__(
        self,
        product: correlation.Correlation,
        cor: Document,
        binding: str,
        policy: DetectionPolicy,
        budget: Budget,
    ) -> None:
        self.index = product.index
        self.cor = cor
        self.binding = binding
        self.policy = policy
        self.budget = budget
        self.evaluations: list[Document] = []
        self.findings: list[Document] = []
        self.evaluation_ids: set[str] = set()
        self.dependencies: list[Document] = []
        self.dep_ids: dict[
            tuple[Assessment, int | None, int | None, bool, str | None], int
        ] = {}
        self.evidence: list[Document] = []
        self.extent_ids: dict[tuple[int, str, str, Extent], int] = {}
        self.attempted = 0
        self.groups = 0
        self._bytes = 0
        self.scopes: dict[str, list[int]] = defaultdict(list)
        self.sources: dict[int, list[Source]] = defaultdict(list)
        self.processes = {
            (proc.artifact_id, proc.directory_pid): proc
            for proc in self.index.processes
        }
        self.conflicts_by_observation: dict[str, list[int]] = defaultdict(list)
        self.conflicts_by_directory: dict[tuple[str, str], list[int]] = defaultdict(
            list
        )
        self.ssh_context: dict[str, list[int]] = defaultdict(list)
        self.observations = {}
        for row in self.index.observations:
            budget.tick()
            self.observations[row.observation_id] = row
        for number, scope in enumerate(self.index.scopes):
            budget.tick()
            self.scopes[scope.acquisition.scope_id].append(number)
        for source in self.index.sources:
            budget.tick()
            self.sources[source.scope].append(source)
        self._index_links()

    def _index_links(self) -> None:
        for number, conflict in enumerate(self.cor["contradictions"]):
            self.budget.tick()
            evidence = [
                self.cor["evidence"][conflict[side]] for side in ("left", "right")
            ]
            for row in evidence:
                if row["observation_id"] is not None:
                    self.conflicts_by_observation[row["observation_id"]].append(number)
            anchor = conflict["context"].get("directory_source")
            if anchor is not None:
                source = self.index.sources[anchor]
                key = (
                    source.frame.artifact_id,
                    str(conflict["context"]["directory_pid"]),
                )
                self.conflicts_by_directory[key].append(number)
        for number, rel in enumerate(self.cor["relationships"]):
            self.budget.tick()
            if rel["kind"] == "ssh_conditional_context":
                support = self.cor["supports"][rel["right"]["support"]]
                for position in support:
                    self.budget.tick()
                    row = self.cor["evidence"][position]
                    self.ssh_context[row["observation_id"]].append(number)

    def append(self, target: list[Document], row: Document, references: int) -> None:
        self.budget.rows(1)
        self.budget.refs(references)
        size = len(deterministic_bytes(row))
        self.budget.tick(1 + size // 128)
        self._bytes += size
        require(self._bytes <= self.budget.limits.metadata_bytes, "limit.metadata")
        target.append(row)

    def dep(
        self,
        assessment: Assessment,
        scope: int | None,
        source: int | None,
        required: bool,
        field_name: str | None = None,
    ) -> int:
        self.budget.tick()
        key = assessment, scope, source, required, field_name
        if key not in self.dep_ids:
            self.dep_ids[key] = len(self.dependencies)
            self.append(
                self.dependencies,
                {
                    "axis": assessment.axis,
                    "state": assessment.state,
                    "reasons": list(assessment.reasons),
                    "scope": scope,
                    "source": source,
                    "required": required,
                    "field": field_name,
                },
                int(scope is not None) + int(source is not None),
            )
        return self.dep_ids[key]

    def coverage(
        self,
        scope: int | None,
        source: Source | None,
        *,
        complete: bool,
    ) -> list[int]:
        self.budget.tick()
        assessments = assess_scope(
            self.index.scopes[scope] if scope is not None else None
        )
        links = [
            self.dep(a, scope, None, complete or a.axis in _POSITIVE_AXES)
            for a in assessments
        ]
        if source is not None:
            links.extend(
                self.dep(a, scope, source.index, complete or a.axis in _POSITIVE_AXES)
                for a in assess_source(source)
            )
            if not complete:
                links.append(
                    self.dep(
                        _TEST(
                            "source_interpretation",
                            source.status in ("parsed", "partial"),
                            "source_has_no_usable_interpretation",
                        ),
                        scope,
                        source.index,
                        True,
                    )
                )
        return links

    def transport(self, source: Source) -> list[int]:
        # These predicates consume correlation's verified frame and field
        # comparisons. Source-wide parser eligibility is contextual.
        scope = self.index.scopes[source.scope]
        return [
            self.dep(
                a,
                source.scope,
                None,
                a.axis in ("requested_scope", "artifact_presence"),
            )
            for a in assess_scope(scope)
        ] + [
            self.dep(a, source.scope, source.index, False)
            for a in assess_source(source)
        ]

    def cite(self, row: Observation, role: str, extent: Extent) -> int:
        self.budget.tick()
        key = row.source_index, row.observation_id, role, extent
        if key not in self.extent_ids:
            extent.validate(
                self.index.snapshot, self.index.sources[row.source_index].frame
            )
            self.extent_ids[key] = len(self.evidence)
            self.append(
                self.evidence,
                {
                    "source": row.source_index,
                    "observation_id": row.observation_id,
                    "role": role,
                    "raw_ref": extent.document(),
                },
                3,
            )
        return self.extent_ids[key]

    def context(
        self,
        rule: Rule,
        row: Observation,
        source: Source,
        conflicts: list[int],
    ) -> list[int]:
        assessments = []
        for axis in rule.context_axes:
            if axis == "clock":
                reason = (
                    "local_timestamp_has_no_year_or_zone"
                    if row.clock and row.clock.basis == "local_unknown_year_zone"
                    else "clock_alignment_unestablished"
                )
                assessments.append(_TEST("clock", None, reason))
            elif axis == "identity_resolution" and rule.scope == "visible":
                proc = self.processes.get(
                    (
                        source.frame.artifact_id,
                        int(source.record.name.partition("/")[0]),
                    )
                )
                state = proc.resolution if proc else "unresolved"
                assessments.append(
                    _TEST(
                        "identity_resolution",
                        {"sampled": True, "unresolved": None, "conflicting": False}[
                            state
                        ],
                        "sample_identity_" + state,
                        *(proc.reasons if proc else ()),
                    )
                )
                assessments.append(
                    _TEST(
                        "identity_resolution",
                        None,
                        "process_worker_pid_view_unobserved",
                    )
                )
                if proc and proc.executable != "compatible":
                    assessments.append(
                        _TEST(
                            "contradiction",
                            False if proc.executable == "changed" else None,
                            "executable_samples_" + proc.executable,
                        )
                    )
            else:
                reasons = {
                    "effective_resolution": "effective_policy_unresolved",
                    "namespace": "cross_view_namespace_unestablished",
                    "identity_resolution": "live_event_subject_binding_unobserved",
                }
                assessments.append(_TEST(cast(Axis, axis), None, reasons[axis]))
        if conflicts:
            assessments.append(
                _TEST("contradiction", False, "applicable_comparison_conflicted")
            )
        return [self.dep(a, source.scope, source.index, False) for a in assessments]

    def schedule(
        self,
        rule: Rule,
        subject: Document,
        scopes: list[int],
        deps: list[int],
        result: bool | None,
        *,
        support: tuple[int, ...] = (),
        cor_support: tuple[int, ...] = (),
        cor_predicate: tuple[int, ...] = (),
        relationships: tuple[int, ...] = (),
        contradictions: tuple[int, ...] = (),
        cor_deps: tuple[int, ...] = (),
    ) -> None:
        require(
            len(self.evaluations) < self.policy.evaluation.evaluations,
            "detection.evaluation_limit",
        )
        blocks = [
            i
            for i in deps
            if self.dependencies[i]["required"]
            and self.dependencies[i]["state"] != "satisfied"
        ]
        require(result is not None or bool(blocks), "detection.eligibility")
        status = "not_evaluated" if blocks else "matched" if result else "not_matched"
        require(
            status != "matched" or bool(support or cor_support or cor_predicate),
            "detection.positive_support",
        )
        row = {
            "rule_id": rule.rule_id,
            "rule_version": rule.version,
            "subject": subject,
            "scopes": scopes,
            "dependencies": deps,
            "blocking_dependencies": blocks,
            "status": status,
            "support": list(support),
            "correlation_support": list(cor_support),
            "relationships": list(relationships),
            "contradictions": list(contradictions),
            "correlation_predicate_support": list(cor_predicate),
            "correlation_dependencies": list(cor_deps),
        }
        evaluation_id = _digest(
            {"binding": self.binding, "rule": rule.rule_id, "subject": subject}
        )
        require(
            evaluation_id not in self.evaluation_ids, "detection.duplicate_evaluation"
        )
        self.evaluation_ids.add(evaluation_id)
        self.append(
            self.evaluations,
            {"evaluation_id": evaluation_id, **row},
            2
            + len(subject)
            - 1
            + sum(
                len(row[key])
                for key in (
                    "scopes",
                    "dependencies",
                    "blocking_dependencies",
                    "support",
                    "correlation_support",
                    "correlation_predicate_support",
                    "relationships",
                    "contradictions",
                    "correlation_dependencies",
                )
            ),
        )
        if status == "matched":
            require(
                len(self.findings) < self.policy.evaluation.findings,
                "detection.finding_limit",
            )
            self.append(
                self.findings,
                {
                    "finding_id": _digest(
                        {"evaluation_id": evaluation_id, "template": "1.0"}
                    ),
                    "evaluation_id": evaluation_id,
                    "rule_id": rule.rule_id,
                    "rule_version": rule.version,
                    "category": rule.category,
                    "title": rule.title,
                    "claim": rule.description,
                    "severity": rule.severity,
                    "severity_rationale": rule.rationale,
                    "uncertainty": [rule.limitation],
                    "alternatives": [rule.alternative],
                    "guidance": {
                        "support_from": evaluation_id,
                        "verify": rule.verification,
                        "additional_evidence": rule.additional_evidence,
                    },
                },
                4,
            )

    def reserve_predicate(self) -> None:
        self.budget.tick()
        self.attempted += 1
        require(
            self.attempted <= self.policy.evaluation.predicates,
            "detection.predicate_limit",
        )

    def observe(self, rule: Rule, source: Source, row: Observation) -> None:
        self.reserve_predicate()
        result, keys = PREDICATES[rule.rule_id](row, self.policy.tcp_review_port)
        required_fields = [(key, assess_field(row, key)) for key in keys]
        complete = result is not True or any(
            a.state != "satisfied" for _, a in required_fields
        )
        deps = self.coverage(source.scope, source, complete=complete)
        deps.extend(
            self.dep(a, source.scope, source.index, True, key)
            for key, a in required_fields
        )
        if result is None:
            deps.append(
                self.dep(
                    _TEST(
                        "source_interpretation", None, "predicate_semantics_unresolved"
                    ),
                    source.scope,
                    source.index,
                    True,
                )
            )
        conflicts = list(self.conflicts_by_observation.get(row.observation_id, ()))
        if rule.scope == "visible":
            directory = source.frame.artifact_id, source.record.name.partition("/")[0]
            conflicts.extend(self.conflicts_by_directory.get(directory, ()))
        conflicts = list(dict.fromkeys(conflicts))
        deps.extend(self.context(rule, row, source, conflicts))
        support = [self.cite(row, "observation", row.raw_ref)]
        for key, a in required_fields:
            extent = row.component(key).support
            if a.state == "satisfied" and extent is not None:
                support.append(self.cite(row, key, extent))
        if row.context_ref is not None:
            support.append(self.cite(row, "declaration_context", row.context_ref))
        for key in ("offset_timestamp", "local_timestamp"):
            extent = row.component(key).support
            if key in row.fields and extent is not None and extent.length:
                support.append(self.cite(row, key, extent))
        self.schedule(
            rule,
            {
                "kind": "observation",
                "position": row.observation_id,
                "source": source.index,
            },
            [source.scope],
            deps,
            result,
            support=tuple(support),
            relationships=tuple(self.ssh_context.get(row.observation_id, ())),
            contradictions=tuple(conflicts),
        )

    def population(
        self,
        rule: Rule,
        scope: int | None,
        source: Source | None,
        *,
        reason: str,
        selector: str | None = None,
    ) -> None:
        deps = self.coverage(scope, source, complete=True)
        empty = source is not None and source.status == "empty"
        if not empty:
            deps.append(
                self.dep(
                    _TEST("candidate_set", None, reason),
                    scope,
                    source.index if source else None,
                    True,
                )
            )
        self.schedule(
            rule,
            {
                "kind": "source_population"
                if source is not None
                else "scope_population",
                "position": source.index if source is not None else scope,
                "selector": selector,
            },
            [] if scope is None else [scope],
            deps,
            False if empty else None,
        )

    def observation_rule(self, rule: Rule) -> None:
        scope_names = (
            ("tcp", "tcp6")
            if rule.rule_id == "network.review_tcp_port"
            else (rule.scope,)
        )
        selectors = _SELECTORS[rule.rule_id]
        for name in scope_names:
            if not self.scopes[name]:
                self.population(
                    rule, None, None, reason="scope_not_requested", selector=name
                )
                continue
            for scope in self.scopes[name]:
                found = False
                for source in self.sources[scope]:
                    self.budget.tick()
                    if (
                        rule.scope == "visible"
                        and source.record.selector == "directory"
                    ):
                        # The verified transport emits a directory failure frame
                        # instead of all process samples, including both exe links.
                        self.population(
                            rule,
                            scope,
                            source,
                            reason="selected_directory_executable_sources_missing",
                        )
                    if source.record.selector not in selectors:
                        continue
                    found = True
                    observed = False
                    for position in source.observations:
                        self.budget.tick()
                        row = self.index.observations[position]
                        if row.kind in rule.observations:
                            self.observe(rule, source, row)
                            observed = True
                    if not observed or source.status == "partial":
                        self.population(
                            rule,
                            scope,
                            source,
                            reason=(
                                "source_population_partial"
                                if observed
                                else "source_population_unavailable"
                            ),
                        )
                if not found:
                    self.population(
                        rule, scope, None, reason="predicate_source_unavailable"
                    )

    def contradiction_rule(self, rule: Rule) -> None:
        seen_scopes = set()
        for position, row in enumerate(self.cor["contradictions"]):
            self.budget.tick()
            if row["kind"] not in rule.contradiction_kinds:
                continue
            if row["kind"] == "declaration_conflict" and not row["claim"].startswith(
                "one_numeric_value_per_local_name:"
            ):
                continue
            self.reserve_predicate()
            refs = (row["left"], row["right"])
            sources = tuple(
                dict.fromkeys(self.cor["evidence"][i]["source"] for i in refs)
            )
            scope_numbers = sorted({self.index.sources[i].scope for i in sources})
            seen_scopes.update(scope_numbers)
            deps = [
                dep for i in sources for dep in self.transport(self.index.sources[i])
            ]
            deps.append(self.dep(_TEST("contradiction", True), None, None, True))
            support = []
            if row["kind"] == "declaration_conflict":
                for ref in refs:
                    observation = self.observations[
                        self.cor["evidence"][ref]["observation_id"]
                    ]
                    name = observation.component("name").support
                    if name is not None:
                        support.append(self.cite(observation, "name", name))
                require(len(support) == 2, "detection.declaration_support")
            self.schedule(
                rule,
                {"kind": "contradiction", "position": position},
                scope_numbers,
                list(dict.fromkeys(deps)),
                True,
                support=tuple(support),
                cor_support=refs,
                contradictions=(position,),
            )
        relevant: list[int | None] = list(self.scopes[rule.scope])
        if rule.rule_id == "evidence.process_inconsistency":
            relevant = [*self.scopes["context"], *relevant]
        for scope in relevant or [None]:
            if scope not in seen_scopes:
                self.population(
                    rule, scope, None, reason="no_supported_comparison_disagreement"
                )

    def relationship_rule(self, rule: Rule) -> None:
        seen_scopes = set()
        for position, row in enumerate(self.cor["relationships"]):
            self.budget.tick()
            if row["kind"] not in rule.relationships:
                continue
            self.reserve_predicate()
            ctx = row["context"]
            left = self.index.sources[ctx["directory_source"]]
            right = (
                self.index.sources[ctx["table_source"]]
                if "table_source" in ctx
                else None
            )
            scopes = sorted(
                {left.scope, right.scope} if right is not None else {left.scope}
            )
            seen_scopes.update(scopes)
            deps = self.transport(left)
            if right is not None:
                deps.extend(self.transport(right))
            matched = row["disposition"] == "ambiguous_candidate" and right is not None
            require(
                not matched or bool(row["predicate_support"]) and ctx["pair_count"] > 0,
                "detection.group_support",
            )
            if matched:
                self.groups += 1
                require(
                    self.groups <= self.policy.evaluation.candidate_groups,
                    "detection.group_limit",
                )
            deps.append(
                self.dep(
                    _TEST(
                        "candidate_set",
                        True if matched else None,
                        "no_supported_inode_candidate",
                    ),
                    left.scope,
                    left.index,
                    True,
                )
            )
            self.schedule(
                rule,
                {"kind": "relationship", "position": position},
                scopes,
                list(dict.fromkeys(deps)),
                True if matched else None,
                relationships=(position,),
                contradictions=tuple(row["contradictions"]),
                cor_deps=tuple(row["eligibility"]),
                cor_predicate=tuple(row["predicate_support"]),
            )
        scopes_to_check: list[int | None] = list(self.scopes[rule.scope])
        for scope in scopes_to_check or [None]:
            if scope not in seen_scopes:
                self.population(
                    rule, scope, None, reason="no_supported_descriptor_candidates"
                )

    def run(self) -> None:
        actions = {
            "observation": self.observation_rule,
            "contradiction": self.contradiction_rule,
            "relationship": self.relationship_rule,
        }
        for rule in RULES:
            self.budget.tick()
            actions[rule.input](rule)

    def summary(self) -> Document:
        outcomes: dict[str, Counter[str]] = {rule.rule_id: Counter() for rule in RULES}
        blocking: Counter[str] = Counter()
        for row in self.evaluations:
            self.budget.tick()
            outcomes[row["rule_id"]][row["status"]] += 1
            reasons = set()
            for pos in row["blocking_dependencies"]:
                self.budget.tick()
                reasons.update(self.dependencies[pos]["reasons"])
            blocking.update(reasons)
        severity = Counter(row["severity"] for row in self.findings)
        return {
            "evaluations": len(self.evaluations),
            "outcomes": {s: sum(c[s] for c in outcomes.values()) for s in STATUSES},
            "by_rule": {
                rule: {s: counts[s] for s in STATUSES}
                for rule, counts in outcomes.items()
            },
            "blocking_reasons": dict(sorted(blocking.items())),
            "coverage": dict(
                Counter(s.acquisition.coverage for s in self.index.scopes)
            ),
            "findings": {s: severity[s] for s in _SEVERITIES},
            "predicates": self.attempted,
            "candidate_groups": self.groups,
            "expanded_pairs": self.policy.evaluation.expanded_pairs,
        }


def _evaluate(
    product: correlation.Correlation,
    cor: Document,
    policy: DetectionPolicy,
    budget: Budget,
) -> tuple[Detection, Document]:
    registry = {
        "id": REGISTRY,
        "rules": installed_registry(),
        "effective_parameters": {"tcp_review_port": policy.tcp_review_port},
    }
    budget.rows(1 + len(registry["rules"]))
    budget.tick(1 + len(deterministic_bytes(registry)) // 128)
    inputs = {
        key: cor[key]
        for key in (
            "manifest_sha256",
            "normalized_sha256",
            "normalized_version",
            "identity_analysis_id",
            "identity_version",
            "identity_engine",
            "admission_policy",
            "relationship_policy",
            "capture_id",
            "bundle_id",
            "capture_state",
        )
    }
    binding = {
        **inputs,
        "correlation_analysis_id": product.analysis_id,
        "correlation_version": cor["version"],
        "correlation_engine": cor["engine"],
        "engine": ENGINE,
        "ruleset_sha256": _digest(registry),
        "config": asdict(policy),
    }
    budget.refs(4)
    run = Evaluation(product, cor, _digest(binding), policy, budget)
    run.run()
    summary = run.summary()
    payload = {
        "format": "linvest.detection",
        "version": "1.0",
        "sensitivity": "restricted",
        "evaluation": "complete_under_installed_policy",
        **binding,
        "registry": registry,
        "summary": summary,
        "dependencies": run.dependencies,
        "evidence": run.evidence,
        "evaluations": run.evaluations,
        "findings": run.findings,
    }
    document: Document = {"payload": payload, "analysis_id": "0" * 64}
    nodes = check_canonical_values(document, budget.phase())
    budget.tick(nodes)
    document["analysis_id"] = _digest(payload)
    validate_schema(document, "detection", budget)
    wire = deterministic_bytes(document)
    require(len(wire) <= budget.limits.metadata_bytes, "limit.metadata")
    budget.tick(1 + len(wire) // 4096)
    return Detection(document["analysis_id"], summary, product, wire), payload


def _run(
    case: int,
    bundle: str,
    normalized: str,
    policy: DetectionPolicy,
    expected: str | None,
    supplied: str | None,
) -> tuple[Detection, Budget, Document, Document]:
    require(type(policy) is DetectionPolicy, "config.limit_value")
    index, identity_id, upstream_budget = correlation._prepare(
        case,
        bundle,
        normalized,
        None,
        expected,
        policy.upstream,
    )
    product, cor = correlation._construct_products(
        index, identity_id, policy.upstream, upstream_budget
    )
    budget = Budget(policy.processing)
    wire = _read(case, supplied, "detection", budget) if supplied is not None else None
    result, payload = _evaluate(product, cor, policy, budget)
    require(wire is None or result.wire == wire, "detection.product_mismatch")
    budget.tick(1 + (len(wire) // 4096 if wire is not None else 0))
    return result, budget, payload, cor


def detect(
    case: int,
    bundle: str,
    normalized: str,
    *,
    expected_manifest_sha256: str | None = None,
    policy: DetectionPolicy = DetectionPolicy(),
) -> tuple[Replay, Detection]:
    """Publish the restricted detection document from an exact normalized 1.3 replay."""
    result, budget, _, _ = _run(
        case, bundle, normalized, policy, expected_manifest_sha256, None
    )
    index = result.upstream.index
    publication = Replay(
        "detection-" + storage.token(),
        index.snapshot.manifest_sha256,
        "detected",
        index.capture_state,
    )
    return publish(case, publication, "detection.json", result.wire, budget), result


def validate_detection(
    case: int,
    bundle: str,
    normalized: str,
    detection: str,
    *,
    expected_manifest_sha256: str | None = None,
    policy: DetectionPolicy = DetectionPolicy(),
) -> Detection:
    """Reconstruct the full product and compare opaque, bounded supplied bytes."""
    result, _, _, _ = _run(
        case, bundle, normalized, policy, expected_manifest_sha256, detection
    )
    return result
