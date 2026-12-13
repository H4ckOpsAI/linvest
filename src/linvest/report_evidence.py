"""Citation indexes over the admitted snapshot and reconstructed products."""

import json
from collections.abc import Sequence
from dataclasses import asdict

from .contract import Budget, Document, Rejected, require
from .identity import Index, Source
from .normal_sources import Extent


class Citations:
    def __init__(self, index: Index, budget: Budget, excerpt_bytes: int) -> None:
        self.index = index
        self.budget = budget
        self.excerpt_bytes = excerpt_bytes
        budget.rows(len(index.observations))
        self.observations = {}
        for row in index.observations:
            budget.tick()
            self.observations[row.observation_id] = row
        self.process_sources: dict[int, int] = {}
        for position, process in enumerate(index.processes):
            budget.tick(1 + len(process.samples))
            budget.refs(2 + len(process.samples))
            for source in process.samples.values():
                self.process_sources[source] = position

    def link(self, rows: Sequence[object], position: int) -> None:
        self.budget.refs(1)
        self.budget.tick()
        require(type(position) is int and 0 <= position < len(rows), "report.position")

    def raw(self, ref: Document, source: Source) -> memoryview:
        self.budget.refs(1)
        self.budget.tick()
        extent = Extent(**ref)
        return extent.validate(self.index.snapshot, source.frame)

    def evidence(self, rows: list[Document]) -> list[Document]:
        self.budget.rows(len(rows))
        resolved = []
        for row in rows:
            self.budget.refs(1 + int(row["observation_id"] is not None))
            require(
                0 <= row["source"] < len(self.index.sources), "report.source_position"
            )
            source = self.index.sources[row["source"]]
            data = self.raw(row["raw_ref"], source)
            observation = row["observation_id"]
            excerpt = None
            if observation is not None:
                require(
                    observation in self.observations
                    and self.observations[observation].source_index == source.index,
                    "report.observation_position",
                )
                prefix = data[: self.excerpt_bytes]
                excerpt = {
                    "hex": prefix.hex(),
                    "truncated": len(prefix) < len(data),
                }
            resolved.append({**row, "excerpt": excerpt})
        return resolved

    def source(self, source: Source) -> Document:
        record = source.record.document()
        self.budget.tick()
        self.raw(source.frame.document(), source)
        if source.record.payload.length:
            self.raw(record["payload"], source)
        else:
            record["payload"] = None
        fs = record.get("filesystem")
        if fs is not None:
            self.raw(fs["header_ref"], source)
            for key in ("member", "before", "after"):
                if fs[key] is not None:
                    self.raw(fs[key]["raw_ref"], source)
            if fs["parent_member_ref"] is not None:
                if source.parent is None:
                    raise Rejected("report.parent_position")
                self.raw(fs["parent_member_ref"], self.index.sources[source.parent])
        diagnostics = []
        for reason, extent in source.diagnostics:
            ref = extent.document() if extent else None
            if ref is not None:
                self.raw(ref, source)
            self.budget.tick()
            diagnostics.append({"reason": reason, "raw_ref": ref})
        process = self.process_sources.get(source.index)
        self.budget.refs(
            1 + sum(x is not None for x in (process, source.parent, source.worker_net))
        )
        return {
            **record,
            "frame_ref": source.frame.document(),
            "scope": source.scope,
            "parser_id": source.parser_id,
            "interpretation": source.status,
            "parent": source.parent,
            "worker_network_source": source.worker_net,
            "process": process,
            "descriptor": source.descriptor,
            "disposition": source.disposition,
            "diagnostics": diagnostics,
        }

    def indexes(self, detection: Document, correlation: Document) -> Document:
        index = self.index
        self.budget.rows(len(index.scopes) + len(index.sources) + len(index.processes))
        scopes = [
            {
                **asdict(scope.acquisition),
                "limitations": list(scope.acquisition.limitations),
                "reasons": list(scope.acquisition.reasons),
                "has_artifact": scope.has_artifact,
                "requested": json.loads(scope.requested),
                "observed": json.loads(scope.observed) if scope.observed else None,
            }
            for scope in index.scopes
        ]
        sources = [self.source(source) for source in index.sources]
        # Field values and their exact lexical projections remain in normalized 1.3.
        observations = []
        for row in index.observations:
            source = index.sources[row.source_index]
            raw_ref = row.raw_ref.document()
            self.raw(raw_ref, source)
            context = row.context_ref.document() if row.context_ref else None
            if context is not None:
                self.raw(context, source)
            self.budget.refs(1)
            observations.append(
                {
                    "observation_id": row.observation_id,
                    "source": row.source_index,
                    "kind": row.kind,
                    "raw_ref": raw_ref,
                    "context_ref": context,
                    "clock": asdict(row.clock) if row.clock else None,
                }
            )
        processes = [
            {
                "artifact_id": row.artifact_id,
                "directory_pid": row.directory_pid,
                "enumeration": row.enumeration,
                "samples": dict(row.samples),
                "resolution": row.resolution,
                "reasons": list(row.reasons),
                "network_namespace": row.network_namespace,
                "executable": row.executable,
            }
            for row in index.processes
        ]
        direct = self.evidence(detection["evidence"])
        correlated = self.evidence(correlation["evidence"])
        supports = correlation["supports"]
        relationships = correlation["relationships"]
        contradictions = correlation["contradictions"]
        eligibility = correlation["eligibility"]
        dependencies = detection["dependencies"]
        evaluations = detection["evaluations"]
        findings = detection["findings"]
        self.budget.rows(
            sum(
                map(
                    len,
                    (
                        supports,
                        relationships,
                        contradictions,
                        eligibility,
                        dependencies,
                        evaluations,
                        findings,
                    ),
                )
            )
        )
        for group in supports:
            for i in group:
                self.link(correlated, i)
        for row in eligibility + dependencies:
            self.budget.tick()
            for key, target in (
                ("scope", scopes),
                ("source", sources),
                ("support", supports),
            ):
                if row.get(key) is not None:
                    self.link(target, row[key])
        for row in contradictions:
            self.link(correlated, row["left"])
            self.link(correlated, row["right"])
        for row in relationships:
            self.budget.tick()
            for side in ("left", "right"):
                if row[side] is not None:
                    self.link(supports, row[side]["support"])
            for key, target in (
                ("predicate_support", supports),
                ("eligibility", eligibility),
                ("contradictions", contradictions),
            ):
                for i in row[key]:
                    self.link(target, i)
        for row in relationships + contradictions:
            for key, value in row["context"].items():
                self.budget.tick()
                if key.endswith("_source") and value is not None:
                    self.link(sources, value)
        for row in evaluations:
            self.budget.tick()
            for key, target in (
                ("scopes", scopes),
                ("dependencies", dependencies),
                ("blocking_dependencies", dependencies),
                ("support", direct),
                ("correlation_support", correlated),
                ("correlation_predicate_support", supports),
                ("relationships", relationships),
                ("contradictions", contradictions),
                ("correlation_dependencies", eligibility),
            ):
                for i in row[key]:
                    self.link(target, i)
            subject = row["subject"]
            position = subject["position"]
            kind = subject["kind"]
            if kind == "observation":
                self.link(sources, subject["source"])
                self.budget.refs(1)
                require(
                    position in self.observations
                    and self.observations[position].source_index == subject["source"],
                    "report.observation_position",
                )
            elif position is not None:
                self.link(
                    {
                        "scope_population": scopes,
                        "source_population": sources,
                        "relationship": relationships,
                        "contradiction": contradictions,
                    }[kind],
                    position,
                )
        return {
            "scopes": scopes,
            "sources": sources,
            "observations": observations,
            "processes": processes,
            "detection_evidence": direct,
            "correlation_evidence": correlated,
            "correlation_supports": supports,
            "correlation_eligibility": eligibility,
            "detection_dependencies": dependencies,
            "relationships": relationships,
            "contradictions": contradictions,
        }
