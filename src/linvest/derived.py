"""Validation of supplied analysis data against one verified byte snapshot."""

from __future__ import annotations

from dataclasses import dataclass

from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Diagnostic,
    Document,
    Limits,
    Rejected,
    decode,
    require,
    structure,
)
from .original import causes, extent, index
from .reader import Snapshot

Raw = tuple[str, int, int]
Scope = tuple[str, str | None, str]


def scope_key(ref: Document) -> Scope:
    return ref["slot_id"], ref["attempt_id"], ref["scope_id"]


@dataclass(frozen=True)
class AnalysisValidation:
    disposition: str
    structure: str
    diagnostics: tuple[Diagnostic, ...] = ()


def _unknown_fields(row: Document, names: tuple[str, ...]) -> None:
    """Use JSON Pointers to distinguish null measurements from optional metadata."""
    reasons = row.get("field_reasons", {})
    missing = 0
    parts: list[str] = []

    def visit(value: object) -> None:
        nonlocal missing
        if value is None:
            require("/" + "/".join(parts) in reasons, "analysis.field_reason")
            missing += 1
        elif isinstance(value, (dict, list)):
            children = value.items() if isinstance(value, dict) else enumerate(value)
            for key, item in children:
                parts.append(str(key).replace("~", "~0").replace("/", "~1"))
                visit(item)
                parts.pop()

    for name in names:
        parts.append(name)
        visit(row[name])
        parts.pop()
    require(missing == len(reasons), "analysis.field_reason")


class _Lineage:
    def __init__(self, snapshot: Snapshot, budget: Budget) -> None:
        self.budget = budget
        self.lengths = {
            aid: acquisition.length for aid, acquisition in snapshot.artifacts.items()
        }
        self.logical = 0

    def raw(self, refs: list[Document]) -> set[Raw]:
        found = set()
        for ref in refs:
            item = extent(ref, self.lengths)
            self.logical += item[2]
            require(self.logical <= self.budget.limits.logical_bytes, "limit.logical")
            found.add(item)
        require(len(found) == len(refs), "reference.duplicate")
        return found

    def links(self, ids: list[str], rows: dict[str, Document]) -> set[str]:
        found = set(ids)
        require(
            len(found) == len(ids) and all(i in rows for i in found),
            "reference.lineage",
        )
        return found

    def supported(
        self, citations: set[Raw], record_ids: set[str], records: dict[str, set[Raw]]
    ) -> set[Raw]:
        # Bound the full comparison before doing any expansion. This charge is
        # independent of hash-table traversal order and early matches.
        count = sum(len(records[rid]) for rid in record_ids)
        self.budget.tick(len(record_ids) + count * len(citations))
        spans = [span for rid in record_ids for span in records[rid]]
        return {
            (aid, start, size)
            for aid, start, size in citations
            if any(
                source == aid and offset <= start and start + size <= offset + length
                for source, offset, length in spans
            )
        }


def _validate(doc: Document, snapshot: Snapshot, budget: Budget) -> None:
    require(
        doc["manifest_sha256"] == snapshot.manifest_sha256
        and doc["bundle_id"] == snapshot.bundle_id
        and doc["capture_id"] == snapshot.capture_id,
        "analysis.binding",
    )
    artifacts = snapshot.artifacts
    if any(r.sensitivity == "restricted" for r in artifacts.values()):
        require(doc["sensitivity"] == "restricted", "analysis.sensitivity")
    scopes = {(s.slot_id, s.attempt_id, s.scope_id): s for s in snapshot.coverage}
    parsers = index(doc["parsers"], "id")
    p = doc["payload"]
    records = index(p["records"], "record_id")
    entities = index(p["entities"], "entity_id")
    observables = index(p["observables"], "observable_id")
    edges = index(p["relationships"], "relationship_id")
    evals = index(p["evaluations"], "evaluation_id")
    findings = index(p["findings"], "finding_id")
    line = _Lineage(snapshot, budget)
    raw = {}
    for key, row in records.items():
        require(row["parser_id"] in parsers, "reference.parser")
        _unknown_fields(row, ("fields",))
        raw[key] = line.raw(row["raw_refs"])

    # Derived losses may only reduce the usability of original observations.
    ranks = {"unknown": 0, "unavailable": 0, "partial": 1, "complete": 2}
    usable = {key: ranks[value.coverage] for key, value in scopes.items()}
    loss_reasons = {key: set(value.reasons) for key, value in scopes.items()}
    for diag in p["diagnostics"]:
        key_scope = scope_key(diag["scope_ref"])
        require(key_scope in scopes, "reference.scope")
        if "usable_coverage" in diag:
            usable[key_scope] = min(usable[key_scope], ranks[diag["usable_coverage"]])
            loss_reasons[key_scope].add(diag["code"])
        for aid, _, _ in line.raw(diag["raw_refs"]):
            require(
                (artifacts[aid].attempt_id, artifacts[aid].scope_id) == key_scope[1:],
                "reference.scope",
            )
    entity_records = {
        key: line.links(row["record_refs"], records) for key, row in entities.items()
    }
    unresolved_identities = set()
    for key, row in entities.items():
        _unknown_fields(row, ("identity", "attributes"))
        if any(path.startswith("/identity/") for path in row.get("field_reasons", {})):
            unresolved_identities.add(key)
        identity = row["identity"]
        if "capture_id" in identity:
            require(identity["capture_id"] == doc["capture_id"], "analysis.identity")
        if row["type"] == "host":
            require(
                identity["host_id"] == snapshot.host_id,
                "analysis.identity",
            )
    for row in observables.values():
        _unknown_fields(row, ("value",))

        require(row["subject"] in entities, "reference.subject")
        record_ids = line.links(row["record_refs"], records)
        require(
            bool(entity_records[row["subject"]] & record_ids),
            "reference.subject_lineage",
        )
    edge_records = {}
    for key, row in edges.items():
        record_ids = line.links(row["record_refs"], records)
        citations = line.raw(row["raw_refs"])
        require(
            line.supported(citations, record_ids, raw) == citations,
            "reference.unsupported_extent",
        )
        positive = {ref for ref in citations if ref[2] > 0}
        for endpoint in ("source_entity", "target_entity"):
            entity = row[endpoint]
            require(
                entity in entities
                and entity not in unresolved_identities
                and bool(
                    line.supported(positive, record_ids & entity_records[entity], raw)
                ),
                "reference.endpoint",
            )
        edge_records[key] = record_ids

    evaluated_records = {}
    for key, row in evals.items():
        subject = row["subject"]

        require(subject is None or subject in entities, "reference.subject")
        record_ids = line.links(row["record_refs"], records)
        for edge in line.links(row["relationship_refs"], edges):
            budget.tick(len(edge_records[edge]))
            record_ids.update(edge_records[edge])
        evaluated_records[key] = record_ids
        outcome = row["outcome"]
        causes(row, outcome == "not_evaluated")
        require(
            outcome == "not_evaluated"
            or not {"insufficient_coverage", "conflicting_evidence"}.intersection(
                row["reasons"]
            ),
            "analysis.coverage",
        )
        allowed = set()
        for need in row["requirements"]:
            scope = scope_key(need["scope_ref"])
            require(scope in scopes, "reference.scope")
            allowed.add(scope[1:])
            sufficient = usable[scope] >= ranks[need["minimum"]]
            if not sufficient:
                require(
                    outcome == "not_evaluated"
                    and "insufficient_coverage" in row["reasons"]
                    and loss_reasons[scope] <= set(row["reasons"]),
                    "analysis.coverage",
                )
        for rid in record_ids:
            for aid, _, _ in raw[rid]:
                budget.tick()
                require(
                    (artifacts[aid].attempt_id, artifacts[aid].scope_id) in allowed,
                    "reference.evaluation_scope",
                )
        if outcome == "matched":
            require(
                bool(row["predicates"]) and bool(record_ids), "analysis.match_support"
            )
            require(
                subject is None or bool(record_ids & entity_records[subject]),
                "reference.subject_lineage",
            )
    matched = set()
    for key, row in findings.items():
        eid = row["evaluation_id"]

        require(
            eid in evals and evals[eid]["outcome"] == "matched",
            "analysis.finding_evaluation",
        )
        ev = evals[eid]
        require(
            all(row[k] == ev[k] for k in ("subject", "rule_id", "rule_version")),
            "analysis.finding_identity",
        )
        require(
            line.links(row["relationship_refs"], edges) <= set(ev["relationship_refs"]),
            "reference.finding_relationship",
        )
        matched.add(eid)
        citations = line.raw(row["raw_refs"])
        positive = {ref for ref in citations if ref[2] > 0}
        require(bool(positive), "reference.finding_support")
        for edge in row["relationship_refs"]:
            require(
                bool(line.supported(positive, edge_records[edge], raw)),
                "reference.finding_support",
            )
        # V1 locators, digests and acquisition identities cannot establish independence.
        require(row["strength"] != "corroborated", "analysis.corroboration")
        require(
            line.supported(citations, evaluated_records[eid], raw) == citations,
            "reference.unsupported_extent",
        )
        for guidance in row["guidance"]:
            require(
                guidance["finding_id"] == key
                and line.raw(guidance["raw_refs"]) == citations,
                "reference.guidance",
            )
    require(
        matched == {k for k, v in evals.items() if v["outcome"] == "matched"},
        "analysis.missing_finding",
    )


def validate_analysis(
    snapshot: Snapshot, data: bytes, *, limits: Limits = DEFAULT_LIMITS
) -> AnalysisValidation:
    """Validate exact analysis JSON against the snapshot returned by verify_bundle."""
    return _validate_analysis(snapshot, data, Budget(limits))


def _validate_analysis(
    snapshot: Snapshot, data: bytes, budget: Budget
) -> AnalysisValidation:
    structural = "unchecked"
    try:
        doc = decode(data, budget)
        structure(doc, "analysis", budget)
        structural = "valid"
        _validate(doc, snapshot, budget)
        budget.tick()
        return AnalysisValidation("valid", structural)
    except Rejected as e:
        code = e.diagnostic.code
        if code.startswith(("json.", "schema.")):
            structural = "invalid"
        return AnalysisValidation(
            "unsupported" if code.startswith("unsupported.") else "invalid",
            structural,
            (e.diagnostic,),
        )
