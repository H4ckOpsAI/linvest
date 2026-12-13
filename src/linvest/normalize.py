"""Verify an original, normalize its admitted source bytes and publish separately."""

from collections.abc import Iterator, Mapping
from copy import deepcopy
from dataclasses import asdict, fields, replace
from hashlib import sha256

from . import storage, synthetic
from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Document,
    Limits,
    Normalization12Limits,
    Normalization13Limits,
    NormalizationLimits,
    Rejected,
    check_canonical_values,
    decode,
    deterministic_bytes,
    require,
    validate_schema,
)
from .normal_contract import (
    ParserContract,
    ParserFieldLimit,
    ProjectionFailures,
    SourceView,
    checked_fields,
    coverage,
    empty_status,
    interpretation_status,
    observation_id,
    parser_descriptors,
    projected_status,
    selected_parser,
    validate_payload,
)
from .normal_network import TABLE_HEADER, descriptor_metadata
from .normal_parsers import (
    B2_PARSERS,
    B3_PARSERS,
    C_PARSERS,
    PARSERS,
    PROJECTED_FIELDS,
    Field,
    Malformed,
    Parsed,
    Parser,
    metadata_disposition,
    projected_records,
    projection_parser,
    projection_restricted,
    projection_span,
)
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


def _callback_failure(error: Rejected | MemoryError) -> str:
    if isinstance(error, MemoryError):
        raise Rejected("limit.memory") from None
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
    return "parser_failed"


class _Dataset:
    def __init__(
        self,
        snapshot: Snapshot,
        budget: Budget,
        failures: ProjectionFailures | None = None,
    ) -> None:
        self.snapshot = snapshot
        self.budget = budget
        self.size = 0
        self.failures = failures if failures is not None else {}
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
        context: Extent | None = None,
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
                "value": field.wire_value,
                "reason": field.issue,
                "raw_ref": field_ref,
            }
            if field.encoding is not None:
                normalized[field.name]["encoding"] = field.encoding
            if field.issue not in (None, "unobserved", "unavailable_value"):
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
                **({"context_ref": self.ref(context, span)} if context else {}),
            },
        )
        return code

    def _diagnostic(
        self, index: int, span: Extent, at: int, stop: int, code: str
    ) -> None:
        self.append(
            self.diagnostics,
            {
                "source_index": index,
                "reason": code,
                "raw_ref": self.ref(Extent(span.artifact_id, at, stop - at), span),
            },
        )

    def parse_projected(self, record: SourceRecord, parser: Parser, index: int) -> str:
        span = projection_span(parser, record)
        data = self.snapshot.objects[self.snapshot.artifacts[span.artifact_id].sha256]
        oracle = projection_parser(parser, record)
        issues: set[str] = set()
        successes = 0
        header = False
        for candidate in projected_records(data, record, oracle):
            start, stop, code = candidate.start, candidate.stop, candidate.code
            self.budget.tick(1 + (stop - start) // 256)
            if code == TABLE_HEADER:
                header = True
                continue
            if code:
                pass
            elif stop - start > parser.record_bytes:
                code = "record_byte_limit"
            else:
                try:
                    raw = data[start:stop]
                    parsed = parser.parse(raw, candidate.name)
                    if type(parsed) is not Parsed:
                        raise ParserContract
                    if parser.parse is not oracle.parse and parsed != oracle.parse(
                        raw, candidate.name
                    ):
                        raise ParserContract
                    if not parsed.fields:
                        raise Malformed
                    checked_fields(
                        parser.kind,
                        parsed.fields,
                        raw,
                        self.budget.limits.string_chars,
                    )
                    if parsed.problem is not None:
                        offset, length = parsed.problem
                        if (
                            type(offset) is not int
                            or type(length) is not int
                            or parsed.problem_code
                            not in (
                                "malformed_input",
                                "unsupported_syntax",
                                "unresolved_include",
                            )
                            or not (0 <= offset < offset + length <= stop - start)
                        ):
                            raise ParserContract
                except Malformed:
                    code = "malformed_input"
                except ParserContract:
                    code = "parser_contract"
                except ParserFieldLimit:
                    code = "record_byte_limit"
                except (Rejected, MemoryError) as error:
                    code = _callback_failure(error)
                except Exception:  # noqa: BLE001 (installed parser failure boundary)
                    code = "parser_failed"
                else:
                    successes += 1
                    code = self.observe(
                        parser,
                        index,
                        Extent(span.artifact_id, start, stop - start),
                        span,
                        parsed.fields,
                        candidate.context,
                    )
                    if parsed.problem is not None:
                        offset, length = parsed.problem
                        self._diagnostic(
                            index,
                            span,
                            start + offset,
                            start + offset + length,
                            parsed.problem_code,
                        )
                        issues.add(parsed.problem_code)
            if code:
                issues.add(code)
                self._diagnostic(index, span, start, stop, code)
                if code in ("parser_failed", "parser_contract"):
                    # Keep runtime outcomes separate from the candidate document.
                    self.failures[
                        index, Extent(span.artifact_id, start, stop - start)
                    ] = code
        return projected_status(
            successes, issues, projection_restricted(parser, record), header
        )

    def parse(self, record: SourceRecord, parser: Parser, index: int) -> str:
        span = projection_span(parser, record)
        if parser.kind == "descriptor.link" and (
            metadata := descriptor_metadata(record)
        ):
            frame, invalid = metadata
            if invalid:
                self._diagnostic(
                    index,
                    frame,
                    frame.offset,
                    frame.offset + frame.length,
                    "malformed_input",
                )
                return "malformed"
            self.observe(
                parser,
                index,
                frame,
                frame,
                (Field("disposition", "filtered", 0, frame.length),),
            )
            return "parsed"
        if not span.length:
            status = empty_status(record, parser)
            if status != "malformed":
                return status
            self.append(
                self.diagnostics,
                {"source_index": index, "reason": "empty_record", "raw_ref": None},
            )
            return "malformed"
        if parser.kind in PROJECTED_FIELDS:
            return self.parse_projected(record, parser, index)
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
                except (Rejected, MemoryError) as error:
                    code = _callback_failure(error)
                except Exception:  # noqa: BLE001 (installed parser failure boundary)
                    code = "parser_failed"
                else:
                    try:
                        if type(fields) is not tuple:
                            raise ParserContract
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
        prefix_only = record.open_size is not None and (
            record.file_offset != 0 or span.length < record.open_size
        )
        return interpretation_status(
            successes, issues, bool(record.reason) or prefix_only
        )

    def consume(self, record: SourceRecord, descriptor: Parser | None) -> None:
        self.budget.refs(record.reference_count())
        index = len(self.sources)
        if record.source_type == "unavailable":
            status = "unavailable"
        elif descriptor is not None:
            status = self.parse(record, descriptor, index)
        else:
            status = metadata_disposition(record)
        self.append(
            self.sources,
            {
                **record.document(),
                "parser_id": descriptor.identifier if descriptor else None,
                "status": status,
            },
        )


def _parsers(version: str) -> Mapping[tuple[str, str, str], Parser]:
    if version == "1.3":
        return C_PARSERS
    if version == "1.2":
        return B3_PARSERS
    return B2_PARSERS if version == "1.1" else PARSERS


def _sources(
    snapshot: Snapshot, manifest: Document, budget: Budget, version: str = "1.0"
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
    parsers = _parsers(version)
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
        if version in ("1.2", "1.3"):
            source_records = records(
                snapshot,
                artifact,
                framed_names=True,
                network=True,
                system_details=version == "1.3",
            )
        elif version == "1.1":
            source_records = records(snapshot, artifact, framed_names=True)
        else:
            source_records = records(snapshot, artifact)
        for record in source_records:
            budget.tick()
            budget.rows(1)
            sources.append((record, selected_parser(artifact, record, parsers)))
    return tuple(sources)


def _payload(
    snapshot: Snapshot,
    budget: Budget,
    manifest: Document | None = None,
    sources: tuple[SourceView, ...] | None = None,
    version: str = "1.0",
    failures: ProjectionFailures | None = None,
) -> Document:
    if manifest is None:
        manifest = decode(snapshot.manifest_bytes, budget.phase())
    if sources is None:
        sources = _sources(snapshot, manifest, budget.phase(), version)
    engine = _Dataset(snapshot, budget.phase(), failures)
    for record, descriptor in sources:
        engine.consume(record, descriptor)
    artifacts = sorted(manifest["artifacts"], key=lambda a: a["artifact_id"])
    return {
        "format": "linvest.normalized",
        "version": version,
        "registry_version": version,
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
        "parsers": parser_descriptors(_parsers(version)),
        "coverage": coverage(snapshot, artifacts),
        "artifacts": artifacts,
        "sources": engine.sources,
        "observations": engine.observations,
        "diagnostics": engine.diagnostics,
    }


_NORMALIZATION_LIMITS = NormalizationLimits()
_NORMALIZATION_12_LIMITS = Normalization12Limits()
_NORMALIZATION_13_LIMITS = Normalization13Limits()


def normalization_ceiling(version: str | None) -> Limits:
    """Select the policy shared by the CLI and Python entry point."""
    if version == "1.0":
        return DEFAULT_LIMITS
    if version == "1.2":
        return _NORMALIZATION_12_LIMITS
    if version == "1.3":
        return _NORMALIZATION_13_LIMITS
    require(version in (None, "1.1"), "unsupported.normalized_version")
    return _NORMALIZATION_LIMITS


def normalize(
    case: int,
    bundle: str,
    limits: Limits | None = None,
    expected_manifest_sha256: str | None = None,
    *,
    version: str | None = None,
) -> Replay:
    ceiling = normalization_ceiling(version)
    if limits is None:
        limits = ceiling
    else:
        # Validate numeric values against the selected policy constructor.
        # Original verification then derives bounds from that trusted policy.
        try:
            limits = replace(
                ceiling, **{f.name: getattr(limits, f.name) for f in fields(Limits)}
            )
        except ValueError as error:
            raise Rejected("config.limit_value", str(error)) from None
    budget = Budget(limits)
    input_limits = limits.for_original()
    input_budget = (
        budget.phase(input_limits) if input_limits != budget.limits else budget
    )
    storage.check_case(case)
    with storage.folder(case, "bundles") as bundles:
        snapshot = verified(bundles, bundle, input_budget, expected_manifest_sha256)
    version = version or ("1.1" if snapshot.mode == "live" else "1.0")
    if version == "1.0":
        # Automatic synthetic normalization keeps the historical v1.0
        # policy and the work already charged under original admission.
        budget = input_budget
    wire, payload, _, _ = _regenerate(snapshot, budget, version)
    result = Replay(
        "normalized-" + storage.token(),
        snapshot.manifest_sha256,
        "normalized",
        payload["capture_state"],
    )
    return publish(case, result, "normalized.json", wire, budget)


def _regenerate(
    snapshot: Snapshot, budget: Budget, version: str
) -> tuple[bytes, Document, str, tuple[SourceView, ...]]:
    """Produce and validate the exact installed document without publishing."""
    manifest = decode(snapshot.manifest_bytes, budget.phase())
    sources = _sources(snapshot, manifest, budget.phase(), version)
    failures: ProjectionFailures = {}
    payload = _payload(snapshot, budget, deepcopy(manifest), sources, version, failures)
    document = {"payload": payload, "payload_sha256": "0" * 64}
    nodes = check_canonical_values(document, budget.phase())
    wire, digest = _wire(payload, budget)
    document["payload_sha256"] = digest
    # Reserve the schema traversal only when the shared budget can fund it.
    require(nodes <= budget.remaining, "limit.work")
    budget.tick(nodes)
    validation = budget.phase()
    validate_schema(
        document,
        "normalized-1.3"
        if version == "1.3"
        else "normalized-1.2"
        if version == "1.2"
        else "normalized-1.1"
        if version == "1.1"
        else "normalized",
        validation,
    )
    parsers = _parsers(version)
    validate_payload(
        payload, snapshot, manifest, parsers, sources, validation, failures
    )
    return wire, payload, digest, sources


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
