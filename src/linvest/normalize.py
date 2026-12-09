"""Verify an original, normalize its admitted source bytes and publish separately."""

from collections.abc import Iterator
from copy import deepcopy
from dataclasses import asdict
from hashlib import sha256

from . import storage, synthetic
from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Document,
    Limits,
    Rejected,
    check_canonical_values,
    decode,
    deterministic_bytes,
    require,
    validate_schema,
)
from .normal_contract import (
    ParserContract,
    SourceView,
    checked_fields,
    coverage,
    observation_id,
    parser_descriptors,
    selected_parser,
    validate_payload,
)
from .normal_parsers import PARSERS, Field, Malformed, Parser
from .normal_sources import Extent, SourceRecord, records
from .persistence import verified
from .reader import Snapshot
from .replay import Replay, publish


def _segments(
    data: bytes, extent: Extent, lines: bool
) -> Iterator[tuple[int, int, bool]]:
    start = extent.offset
    end = start + extent.length
    while start < end:
        newline = data.find(b"\n", start, end) if lines else -1
        stop = end if newline == -1 else newline
        yield start, stop, newline != -1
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
        size = len(deterministic_bytes(row))
        self.budget.tick(1 + size // 4096)
        self.size += size
        require(self.size <= self.budget.limits.metadata_bytes, "limit.metadata")
        rows.append(row)

    def ref(self, extent: Extent, parent: Extent) -> Document:
        self.budget.refs(1)
        # The parent is a span of verified bytes, or a record within that span.
        extent.check(parent)
        return extent.document()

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
        self.append(
            self.observations,
            {
                "observation_id": observation_id(
                    self.snapshot.manifest_sha256, parser, ref
                ),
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
        for start, stop, terminated in _segments(data, span, parser.lines):
            self.budget.tick(1 + (stop - start) // 256)
            # An empty malformed line cites its delimiter rather than an EOF.
            line = Extent(span.artifact_id, start, max(1, stop - start))
            suffix_start = (
                parser.lines and start == span.offset and bool(record.file_offset)
            )
            uncertain_end = (
                parser.lines
                and not terminated
                and (
                    record.reason not in ("", "malformed_input")
                    or record.open_size is not None
                    and (record.file_offset or 0) + span.length < record.open_size
                )
            )
            if stop - start > min(parser.record_bytes, self.budget.limits.string_chars):
                code = "record_byte_limit"
            elif suffix_start or uncertain_end and not parser.partial_tail:
                code = "incomplete_line"
            elif not parser.lines and record.reason:
                code = (
                    "malformed_input"
                    if record.reason == "malformed_input"
                    else "incomplete_record"
                )
            else:
                raw = data[start:stop]
                try:
                    fields = parser.parse(raw, record.name)
                except Malformed:
                    code = "incomplete_line" if uncertain_end else "malformed_input"
                except Rejected as error:
                    if error.diagnostic.code in (
                        "limit.work",
                        "limit.time",
                        "limit.records",
                        "limit.references",
                        "limit.metadata",
                        "limit.nodes",
                        "limit.memory",
                    ):
                        raise Rejected(error.diagnostic.code) from None
                    code = "parser_failed"
                except MemoryError:
                    raise Rejected("limit.memory") from None
                except Exception:  # noqa: BLE001 (installed parser failure boundary)
                    code = "parser_failed"
                else:
                    try:
                        checked_fields(parser.kind, fields, raw)
                    except ParserContract:
                        code = "parser_contract"
                    else:
                        code = self.observe(parser, index, line, span, fields)
                        if uncertain_end:
                            code = "incomplete_line"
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
        if not successes and issues.intersection(("parser_failed", "parser_contract")):
            return "failed"
        if not successes and "record_byte_limit" in issues:
            return "limit"
        if not successes and issues.intersection(
            ("incomplete_line", "incomplete_record")
        ):
            return "partial"
        if not successes:
            return "malformed"
        prefix_only = record.open_size is not None and (
            record.file_offset != 0 or span.length < record.open_size
        )
        return "partial" if issues or record.reason or prefix_only else "parsed"

    def consume(self, record: SourceRecord, descriptor: Parser | None) -> None:
        self.budget.refs(1)  # The source carries its own transport extent.
        index = len(self.sources)
        if record.source_type == "unavailable":
            status = "unavailable"
        elif descriptor is not None:
            status = self.parse(record, descriptor, index)
        else:
            status = "unsupported"
        self.append(
            self.sources,
            {
                **record.document(),
                "parser_id": descriptor.identifier if descriptor else None,
                "status": status,
            },
        )


def _sources(
    snapshot: Snapshot, manifest: Document, budget: Budget
) -> tuple[SourceView, ...]:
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
    sources = []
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
        for record in records(snapshot, artifact):
            budget.tick()
            budget.rows(1)
            sources.append((record, selected_parser(artifact, record, PARSERS)))
    return tuple(sources)


def _payload(
    snapshot: Snapshot,
    budget: Budget,
    manifest: Document | None = None,
    sources: tuple[SourceView, ...] | None = None,
) -> Document:
    if manifest is None:
        manifest = decode(snapshot.manifest_bytes, budget.phase())
    if sources is None:
        sources = _sources(snapshot, manifest, budget.phase())
    engine = _Dataset(snapshot, budget.phase())
    for record, descriptor in sources:
        engine.consume(record, descriptor)
    artifacts = sorted(manifest["artifacts"], key=lambda a: a["artifact_id"])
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
        "context": manifest["context"],
        "config": asdict(budget.limits),
        "parsers": parser_descriptors(PARSERS),
        "coverage": coverage(snapshot, artifacts),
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
    manifest = decode(snapshot.manifest_bytes, budget.phase())
    sources = _sources(snapshot, manifest, budget.phase())
    payload = _payload(snapshot, budget, deepcopy(manifest), sources)
    document = {"payload": payload, "payload_sha256": "0" * 64}
    nodes = check_canonical_values(document, budget.phase())
    wire, digest = _wire(payload, budget)
    document["payload_sha256"] = digest
    # Reserve the schema traversal only when the shared budget can fund it.
    require(nodes <= budget.remaining, "limit.work")
    budget.tick(nodes)
    validation = budget.phase()
    validate_schema(document, "normalized", validation)
    validate_payload(payload, snapshot, manifest, PARSERS, sources, validation)
    result = Replay(
        "normalized-" + storage.token(),
        snapshot.manifest_sha256,
        "normalized",
        payload["capture_state"],
    )
    return publish(case, result, "normalized.json", wire, budget)


def _wire(payload: Document, budget: Budget) -> tuple[bytes, str]:
    budget.tick()
    try:
        encoded = deterministic_bytes(payload)
    except (TypeError, ValueError, RecursionError):
        raise Rejected("normalization.encoding") from None
    digest = sha256(encoded).hexdigest()
    # Embed the exact canonical bytes that were hashed, omitting the payload LF.
    parts = (
        b'{"payload":',
        memoryview(encoded)[:-1],
        b',"payload_sha256":"',
        digest.encode("ascii"),
        b'"}\n',
    )
    size = sum(map(len, parts))
    require(size <= budget.limits.metadata_bytes, "limit.metadata")
    budget.tick(1 + size // 4096)
    return b"".join(parts), digest
