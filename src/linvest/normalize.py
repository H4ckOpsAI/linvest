"""Verify an original, normalize its admitted source bytes and publish separately."""

from collections.abc import Iterator
from dataclasses import asdict
from hashlib import sha256

from . import storage, synthetic
from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Document,
    Limits,
    check_framing,
    decode,
    deterministic_bytes,
    require,
)
from .normal_parsers import PARSERS, Field, Malformed, Parser
from .normal_sources import Extent, SourceRecord, records
from .persistence import verified
from .reader import Snapshot
from .replay import Replay, publish


def _segments(data: bytes, extent: Extent, lines: bool) -> Iterator[tuple[int, int]]:
    start = extent.offset
    end = start + extent.length
    while start < end:
        newline = data.find(b"\n", start, end) if lines else -1
        stop = end if newline == -1 else newline
        yield start, stop
        start = stop + 1


class _Dataset:
    def __init__(self, snapshot: Snapshot, budget: Budget) -> None:
        self.snapshot = snapshot
        self.budget = budget
        self.size = 0
        self.sources: list[Document] = []
        self.observations: list[Document] = []
        self.diagnostics: list[Document] = []

    def append(self, rows: list[Document], row: Document) -> None:
        self.budget.rows(1)
        self.size += len(deterministic_bytes(row))
        require(self.size <= self.budget.limits.metadata_bytes, "limit.metadata")
        rows.append(row)

    def ref(self, extent: Extent, parent: Extent) -> Document:
        self.budget.refs(1)
        extent.validate(self.snapshot, parent)
        return asdict(extent)

    def observe(
        self,
        parser: Parser,
        index: int,
        line: Extent,
        span: Extent,
        fields: tuple[Field, ...],
    ) -> str:
        code = ""
        normalized = {}
        for field in fields:
            field_ref = (
                self.ref(
                    Extent(span.artifact_id, line.offset + field.offset, field.length),
                    line,
                )
                if field.length
                else None
            )
            normalized[field.name] = {
                "value": field.value,
                "reason": field.issue,
                "raw_ref": field_ref,
            }
            if field.issue in ("invalid_integer", "absent"):
                code = "invalid_field"
        ref = self.ref(line, span)
        identity = {
            "manifest": self.snapshot.manifest_sha256,
            "parser": parser.identifier,
            "version": parser.version,
            "kind": parser.kind,
            "ref": ref,
        }
        self.append(
            self.observations,
            {
                "observation_id": sha256(deterministic_bytes(identity)).hexdigest(),
                "source_index": index,
                "kind": parser.kind,
                "raw_ref": ref,
                "fields": normalized,
            },
        )
        return code

    def parse(self, record: SourceRecord, parser: Parser, index: int) -> str:
        span = record.payload
        if not span.length:
            if record.reason and record.reason != "malformed_input":
                return "unavailable"
            if parser.lines and not record.reason:
                return "empty"
            self.append(
                self.diagnostics,
                {"source_index": index, "reason": "empty_record", "raw_ref": None},
            )
            return "malformed"
        data = self.snapshot.objects[self.snapshot.artifacts[span.artifact_id].sha256]
        successes = 0
        issues: set[str] = set()
        for start, stop in _segments(data, span, parser.lines):
            self.budget.tick(1 + (stop - start) // 256)
            # Keep an empty line's LF as evidence for the malformed record.
            line = Extent(span.artifact_id, start, max(1, stop - start))
            code = ""
            if stop - start > min(parser.record_bytes, self.budget.limits.string_chars):
                code = "record_byte_limit"
            elif parser.lines and (
                start == span.offset
                and record.file_offset
                or stop == span.offset + span.length
                and record.open_size is not None
                and (record.file_offset or 0) + span.length < record.open_size
            ):
                code = "incomplete_line"
            else:
                try:
                    fields = parser.parse(data[start:stop], record.name)
                except Malformed:
                    code = "malformed_input"
                except Exception:  # noqa: BLE001 (installed parser failure boundary)
                    # Bound failure disclosure and keep unrelated observations.
                    code = "parser_failed"
                else:
                    code = self.observe(parser, index, line, span, fields)
                    successes += 1
            if code:
                issues.add(code)
                self.append(
                    self.diagnostics,
                    {
                        "source_index": index,
                        "reason": code,
                        "raw_ref": self.ref(line, span),
                    },
                )
        if not successes and "parser_failed" in issues:
            return "failed"
        if not successes and "record_byte_limit" in issues:
            return "limit"
        if not successes and issues == {"incomplete_line"}:
            return "partial"
        if not successes:
            return "malformed"
        prefix_only = record.open_size is not None and (
            record.file_offset != 0 or span.length < record.open_size
        )
        return "partial" if issues or record.reason or prefix_only else "parsed"

    def consume(self, artifact: Document) -> None:
        fmt, version = artifact["source_format"], artifact["source_format_version"]
        for record in records(self.snapshot, artifact):
            self.budget.tick()
            self.budget.refs(1)  # The source carries its own transport extent.
            descriptor = PARSERS.get((fmt, version, record.selector))
            index = len(self.sources)
            status = (
                self.parse(record, descriptor, index) if descriptor else "unsupported"
            )
            self.append(
                self.sources,
                {
                    **asdict(record),
                    "parser_id": descriptor.identifier if descriptor else None,
                    "status": status,
                },
            )


def _payload(snapshot: Snapshot, budget: Budget) -> Document:
    manifest = decode(snapshot.manifest_bytes, budget.phase())
    context = manifest["context"]
    reference = snapshot.mode != "live"
    if reference:
        oracle = synthetic.reference("manifest.json")
        require(
            snapshot.mode == "synthetic"
            and (context["profile_id"], context["profile_version"])
            == ("fixture-basic", "1.0")
            and manifest["plan"] == oracle["plan"],
            "unsupported.normalization_profile",
        )
    engine = _Dataset(snapshot, budget.phase())
    artifacts = sorted(manifest["artifacts"], key=lambda a: a["artifact_id"])
    attempts = {row["attempt_id"]: row for row in manifest["attempts"]}
    for artifact in artifacts:
        if reference:
            attempt = attempts[artifact["attempt_id"]]
            slot = attempt["slot_id"]
            allowed = {"fixture-" + slot}
            if slot == "static" and attempt["retry_of"] is not None:
                allowed.add("fixture-static-retry")
            require(
                artifact["method"] == "synthetic" and artifact["source"] in allowed,
                "unsupported.normalization_profile",
            )
        engine.consume(artifact)
    acquired = {(a["attempt_id"], a["scope_id"]) for a in artifacts}
    return {
        "format": "linvest.normalized",
        "version": "1.0",
        "registry_version": "1.0",
        "sensitivity": "restricted",
        "plan": manifest["plan"],
        "attempts": manifest["attempts"],
        "manifest_sha256": snapshot.manifest_sha256,
        "capture_id": snapshot.capture_id,
        "bundle_id": snapshot.bundle_id,
        "capture_state": manifest["state"],
        "capture_reasons": manifest["reasons"],
        "context": context,
        "config": asdict(budget.limits),
        "parsers": [
            p.descriptor()
            for p in sorted(set(PARSERS.values()), key=lambda p: p.identifier)
        ],
        "coverage": [
            {**asdict(c), "has_artifact": (c.attempt_id, c.scope_id) in acquired}
            for c in sorted(
                snapshot.coverage,
                key=lambda c: (c.slot_id, c.attempt_id or "", c.scope_id),
            )
        ],
        "artifacts": artifacts,
        "sources": engine.sources,
        "observations": engine.observations,
        "diagnostics": engine.diagnostics,
    }


def normalize(
    case: int,
    bundle: str,
    limits: Limits = DEFAULT_LIMITS,
    expected_manifest_sha256: str | None = None,
) -> Replay:
    budget = Budget(limits)
    storage.check_case(case)
    with storage.folder(case, "bundles") as bundles:
        snapshot = verified(bundles, bundle, budget, expected_manifest_sha256)
    payload = _payload(snapshot, budget)
    digest = sha256(deterministic_bytes(payload)).hexdigest()
    wire = deterministic_bytes({"payload": payload, "payload_sha256": digest})
    check_framing(wire, budget.phase())
    result = Replay(
        "normalized-" + storage.token(),
        snapshot.manifest_sha256,
        "normalized",
        payload["capture_state"],
    )
    return publish(case, result, "normalized.json", wire, budget)
