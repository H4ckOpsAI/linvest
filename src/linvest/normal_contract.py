"""Semantic checks for the installed normalized producer."""

import re
from collections.abc import Iterator, Mapping
from dataclasses import asdict
from hashlib import sha256

from .contract import Budget, Document, Rejected, deterministic_bytes, require
from .normal_network import FD_FRAME, FD_SELECTOR, TABLE_HEADER, descriptor_metadata
from .normal_parsers import (
    FD_PATTERN,
    FIELD_TYPES,
    NETWORK_FIELDS,
    PROJECTED_FIELDS,
    SYSTEM_FIELDS,
    SYSTEM_SCOPES,
    TABLE_KINDS,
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
from .normal_sources import Extent, SourceRecord
from .reader import Snapshot

SourceView = tuple[SourceRecord, Parser | None]
ProjectionFailures = dict[tuple[int, Extent], str]


class ParserContract(ValueError):
    """The installed callback returned a row outside its declared contract."""


def _claim(
    kind: str, name: str, value: object, issue: str | None, raw: bytes | None
) -> bool:
    expected = FIELD_TYPES[kind][name]
    if expected is None:
        return value is None and issue == "unobserved" and raw is None
    if kind == "account.local" and expected is int:
        number = int(raw) if raw and re.fullmatch(rb"[0-9]{1,10}", raw) else None
        valid = number is not None and number < 2**32
        if issue == "invalid_integer":
            return value is None and bool(raw) and not valid
        if issue == "absent":
            return value is None and raw is None
        return issue is None and type(value) is int and valid and value == number
    if issue is not None or not raw or type(value) is not expected:
        return False
    # The initial kinds preserve the lexical value, except for decimal integers.
    if isinstance(value, int):
        return bool(re.fullmatch(rb"[1-9][0-9]{0,19}", raw)) and value == int(raw)
    if name == "start_ticks" and (
        not re.fullmatch(rb"(0|[1-9][0-9]{0,19})", raw) or int(raw) >= 2**64
    ):
        return False
    return (
        isinstance(value, str)
        and len(value) <= len(raw)
        and raw == value.encode("utf-8", "surrogatepass")
    )


class ParserFieldLimit(ValueError):
    """A field exceeds the configured output string bound."""


def checked_fields(
    kind: str, fields: tuple[Field, ...], raw: bytes, string_chars: int = 4096
) -> None:
    advanced = kind in PROJECTED_FIELDS
    expected = PROJECTED_FIELDS[kind] if advanced else FIELD_TYPES[kind]
    if (
        type(fields) is not tuple
        or not fields
        or (len(fields) > len(expected) if advanced else len(fields) != len(expected))
    ):
        raise ParserContract
    seen: set[str] = set()
    for field in fields:
        if (
            type(field) is not Field
            or type(field.name) is not str
            or field.name in seen
            or field.name not in expected
            or type(field.offset) is not int
            or type(field.length) is not int
            or field.offset < 0
            or field.length < 0
            or field.offset + field.length > len(raw)
            or (field.issue is not None and type(field.issue) is not str)
        ):
            raise ParserContract
        if advanced:
            _check_projected_field(field, expected[field.name], string_chars, kind)
        elif field.encoding is not None or not _claim(
            kind,
            field.name,
            field.value,
            field.issue,
            raw[field.offset : field.offset + field.length] if field.length else None,
        ):
            raise ParserContract
        seen.add(field.name)


def _check_projected_field(
    field: Field, expected: object, string_chars: int, kind: str
) -> None:
    if field.issue is not None:
        if (
            field.value is not None
            or field.encoding is not None
            or field.issue
            not in (
                "absent",
                "invalid_integer",
                "duplicate_field",
                "malformed_value",
                "unsupported_value",
                *(("unavailable_value",) if kind == "journal.entry" else ()),
            )
            or bool(field.length) != (field.issue != "absent")
        ):
            raise ParserContract
        return
    if (
        type(field.value) is not expected
        or not field.length
        or field.encoding
        not in (
            None,
            "latin-1",
            *(("journal-json",) if kind == "journal.entry" else ()),
        )
        or field.encoding is not None
        and not isinstance(field.value, str)
        or isinstance(field.value, tuple)
        and (
            not 1 <= len(field.value) <= 32
            or any(type(item) is not int for item in field.value)
        )
    ):
        raise ParserContract
    if isinstance(field.value, str) and len(field.value) > string_chars:
        raise ParserFieldLimit


def _matches_field(field: Field, row: Document, line: Extent) -> bool:
    reference = (
        Extent(line.artifact_id, line.offset + field.offset, field.length).document()
        if field.length
        else None
    )
    return (
        row["value"] == field.wire_value
        and row["reason"] == field.issue
        and row["raw_ref"] == reference
        and row.get("encoding") == field.encoding
    )


def interpretation_status(successes: int, issues: set[str], restricted: bool) -> str:
    if successes:
        return "partial" if issues or restricted else "parsed"
    if issues.intersection(("parser_failed", "parser_contract")):
        return "failed"
    if "unsupported_syntax" in issues:
        return "partial"
    if "record_byte_limit" in issues:
        return "limit"
    if issues.intersection(
        ("incomplete_line", "incomplete_record", "ambiguous_record")
    ):
        return "partial"
    return "malformed"


def projected_status(
    successes: int, issues: set[str], restricted: bool, header: bool
) -> str:
    if header and not successes and not issues:
        return "partial" if restricted else "empty"
    return interpretation_status(successes, issues, restricted)


def empty_status(record: SourceRecord, parser: Parser) -> str:
    if parser.kind in SYSTEM_FIELDS and projection_restricted(parser, record):
        return "partial"
    if parser.kind == "descriptor.enumeration" and record.reason == "record_limit":
        return "partial"
    if record.reason and record.reason != "malformed_input":
        return "unavailable"
    if not record.reason and (
        parser.lines
        and parser.kind not in TABLE_KINDS.values()
        or parser.kind in ("process.enumeration", "descriptor.enumeration")
    ):
        return "empty"
    return "malformed"


def _projection(
    index: int,
    record: SourceRecord,
    parser: Parser,
    status: str,
    observations: Iterator[Document],
    diagnostics: Iterator[Document],
    failures: Mapping[tuple[int, Extent], str],
    snapshot: Snapshot,
    budget: Budget,
) -> int:
    """Replay one source's projection independently of the candidate rows."""
    span = projection_span(parser, record)
    issues: set[str] = set()
    successes = recovered = 0
    header = False

    def diagnose(line: Extent | None, code: str) -> None:
        row = next(diagnostics, None)
        require(
            row is not None
            and row["reason"] == code
            and row["raw_ref"] == (line.document() if line is not None else None),
            "normalization.projection",
        )
        issues.add(code)

    metadata = descriptor_metadata(record) if parser.kind == "descriptor.link" else None
    if metadata is not None:
        frame, invalid = metadata
        if invalid:
            diagnose(frame, "malformed_input")
            expected_status = "malformed"
        else:
            row = next(observations, None)
            field = Field("disposition", "filtered", 0, frame.length)
            require(
                row is not None
                and row["raw_ref"] == frame.document()
                and row["fields"].keys() == {"disposition"}
                and _matches_field(field, row["fields"]["disposition"], frame),
                "normalization.projection",
            )
            budget.refs(1)
            expected_status = "parsed"
    elif not span.length:
        expected_status = empty_status(record, parser)
        if expected_status == "malformed":
            diagnose(None, "empty_record")
    else:
        oracle = projection_parser(parser, record)
        data = snapshot.objects[snapshot.artifacts[span.artifact_id].sha256]
        for candidate in projected_records(data, record, oracle):
            start, stop, code = candidate.start, candidate.stop, candidate.code
            length = stop - start
            budget.tick(1 + length // 256)
            line = Extent(span.artifact_id, start, length)
            if code == TABLE_HEADER:
                header = True
                continue
            if code:
                diagnose(line, code)
                continue
            if length > oracle.record_bytes:
                diagnose(line, "record_byte_limit")
                continue
            failure = failures.get((index, line))
            if failure is not None:
                diagnose(line, failure)
                recovered += 1
                continue
            raw = data[start:stop]
            try:
                parsed = oracle.parse(raw, candidate.name)
                if type(parsed) is not Parsed:
                    raise Rejected("normalization.projection")
                if not parsed.fields:
                    raise Malformed
                checked_fields(
                    oracle.kind, parsed.fields, raw, budget.limits.string_chars
                )
            except Malformed:
                diagnose(line, "malformed_input")
                continue
            except ParserFieldLimit:
                diagnose(line, "record_byte_limit")
                continue
            except ParserContract:
                raise Rejected("normalization.projection") from None
            row = next(observations, None)
            if row is None or row["raw_ref"] != line.document():
                raise Rejected("normalization.projection")
            require(
                set(row["fields"]) == {f.name for f in parsed.fields}
                and row.get("context_ref")
                == (candidate.context.document() if candidate.context else None)
                and all(
                    _matches_field(f, row["fields"][f.name], line)
                    for f in parsed.fields
                ),
                "normalization.field",
            )
            budget.refs(sum(f.length > 0 for f in parsed.fields))
            successes += 1
            if parsed.problem is not None:
                offset, size = parsed.problem
                problem = Extent(span.artifact_id, start + offset, size)
                problem.check(line)
                diagnose(problem, parsed.problem_code)
            if any(f.issue not in (None, "unavailable_value") for f in parsed.fields):
                diagnose(line, "invalid_field")
        expected_status = projected_status(
            successes, issues, projection_restricted(parser, record), header
        )
    require(
        next(observations, None) is None and next(diagnostics, None) is None,
        "normalization.projection",
    )
    require(status == expected_status, "normalization.source_status")
    return recovered


def selected_parser(
    artifact: Document,
    record: SourceRecord,
    parsers: Mapping[tuple[str, str, str], Parser],
) -> Parser | None:
    fmt = artifact["source_format"]
    version = artifact["source_format_version"]
    scope = artifact["scope_id"]
    selector = record.selector
    if selector == FD_PATTERN:
        return None
    descriptor_frame = (
        scope == "visible"
        and record.name.partition("/")[2] == selector
        and FD_FRAME.fullmatch(record.name) is not None
    )
    if descriptor_frame and FD_SELECTOR.fullmatch(selector):
        selector = FD_PATTERN
    parser = parsers.get((fmt, version, selector))
    if (
        parser
        and parser.kind in SYSTEM_FIELDS
        and SYSTEM_SCOPES.get(record.name) != scope
    ):
        return None
    if parser and parser.kind in NETWORK_FIELDS:
        if parser.kind in TABLE_KINDS.values():
            if not scope == selector == record.name:
                return None
        elif not descriptor_frame:
            return None
    return parser if parser and parser.source_type == record.source_type else None


def observation_id(manifest: str, parser: Parser, ref: Document) -> str:
    identity = {
        "manifest": manifest,
        "parser": parser.identifier,
        "version": parser.version,
        "kind": parser.kind,
        "ref": ref,
    }
    return sha256(deterministic_bytes(identity)).hexdigest()


def parser_descriptors(
    parsers: Mapping[tuple[str, str, str], Parser],
) -> list[Document]:
    return [
        p.descriptor()
        for p in sorted(set(parsers.values()), key=lambda p: p.identifier)
    ]


def coverage(snapshot: Snapshot, artifacts: list[Document]) -> list[Document]:
    acquired = {(a["attempt_id"], a["scope_id"]) for a in artifacts}
    return [
        {
            **asdict(c),
            "limitations": list(c.limitations),
            "reasons": list(c.reasons),
            "has_artifact": (c.attempt_id, c.scope_id) in acquired,
        }
        for c in sorted(
            snapshot.coverage, key=lambda c: (c.slot_id, c.attempt_id or "", c.scope_id)
        )
    ]


def validate_payload(
    payload: Document,
    snapshot: Snapshot,
    manifest: Document,
    parsers: Mapping[tuple[str, str, str], Parser],
    verified_sources: tuple[SourceView, ...],
    budget: Budget,
    failures: Mapping[tuple[int, Extent], str],
) -> None:
    """Check relationships that the local normalized schema cannot express."""
    artifacts = sorted(manifest["artifacts"], key=lambda a: a["artifact_id"])
    require(
        payload["manifest_sha256"] == snapshot.manifest_sha256
        and payload["capture_id"] == snapshot.capture_id
        and payload["bundle_id"] == snapshot.bundle_id
        and payload["capture_state"] == manifest["state"]
        and payload["capture_reasons"] == manifest["reasons"]
        and all(payload[k] == manifest[k] for k in ("plan", "attempts", "context"))
        and payload["artifacts"] == artifacts
        and payload["config"] == asdict(budget.limits)
        and payload["coverage"] == coverage(snapshot, artifacts)
        and payload["parsers"] == parser_descriptors(parsers),
        "normalization.binding",
    )

    rows = payload["sources"]
    require(len(rows) == len(verified_sources), "normalization.source")
    for row, (record, parser) in zip(rows, verified_sources, strict=True):
        budget.tick()
        budget.rows(1)
        budget.refs(record.reference_count())
        require(
            row
            == {
                **record.document(),
                "parser_id": parser.identifier if parser else None,
                "status": row["status"],
            },
            "normalization.source",
        )
        status = row["status"]
        if parser is None:
            require(
                status == metadata_disposition(record),
                "normalization.source_status",
            )
        elif (
            status in ("parsed", "empty")
            and parser.kind not in NETWORK_FIELDS.keys() | SYSTEM_FIELDS.keys()
        ):
            span = record.payload
            require(
                not record.reason
                and record.file_offset in (None, 0)
                and record.open_size in (None, span.length)
                and (
                    span.length > 0
                    if status == "parsed"
                    else (parser.lines or parser.kind == "process.enumeration")
                    and span.length == 0
                ),
                "normalization.source_status",
            )

    def reference(extent: Extent, parent: Extent) -> memoryview:
        budget.refs(1)
        return extent.validate(snapshot, parent)

    def source(row: Document) -> tuple[Extent, Parser | None, str]:
        budget.tick()
        budget.rows(1)
        index = row["source_index"]
        require(
            type(index) is int and 0 <= index < len(verified_sources),
            "normalization.source_index",
        )
        record, parser = verified_sources[index]
        metadata = (
            descriptor_metadata(record)
            if parser is not None and parser.kind == "descriptor.link"
            else None
        )
        return (
            metadata[0]
            if metadata
            else projection_span(parser, record)
            if parser
            else record.payload,
            parser,
            rows[index]["status"],
        )

    identities: set[str] = set()
    observed: set[int] = set()
    projected_observations: dict[int, list[Document]] = {}
    projected_diagnostics: dict[int, list[Document]] = {}
    ordered = payload["version"] in ("1.2", "1.3")
    prior_index = -1
    for row in payload["observations"]:
        span, parser, status = source(row)
        index = row["source_index"]
        require(not ordered or index >= prior_index, "normalization.projection")
        prior_index = index
        if (
            parser is None
            or status not in ("parsed", "partial")
            or parser.kind != row["kind"]
        ):
            raise Rejected("normalization.kind")
        line = Extent(**row["raw_ref"])
        require(
            line.length
            <= (
                parser.record_bytes
                if parser.kind in PROJECTED_FIELDS
                else min(parser.record_bytes, budget.limits.string_chars)
            ),
            "normalization.record_size",
        )
        line_bytes = reference(line, span)
        identity = observation_id(snapshot.manifest_sha256, parser, row["raw_ref"])
        require(
            identity == row["observation_id"] and identity not in identities,
            "normalization.observation_id",
        )
        identities.add(identity)
        observed.add(index)
        if (context := row.get("context_ref")) is not None:
            require(
                parser.kind in ("ssh.declaration", "systemd.declaration"),
                "normalization.projection",
            )
            reference(Extent(**context), span)
        if parser.kind in PROJECTED_FIELDS:
            projected_observations.setdefault(index, []).append(row)
            continue
        for name, field in row["fields"].items():
            raw_ref = field["raw_ref"]
            raw = None
            if raw_ref is not None:
                budget.refs(1)
                extent = Extent(**raw_ref)
                extent.check(line)
                offset = extent.offset - line.offset
                raw = bytes(line_bytes[offset : offset + extent.length])
            require(
                _claim(parser.kind, name, field["value"], field["reason"], raw),
                "normalization.field",
            )

    prior_index = -1
    for row in payload["diagnostics"]:
        span, parser, status = source(row)
        index = row["source_index"]
        require(not ordered or index >= prior_index, "normalization.projection")
        prior_index = index
        require(
            parser is not None and status not in ("parsed", "empty", "unavailable"),
            "normalization.diagnostic",
        )
        if row["raw_ref"] is None:
            require(span.length == 0, "normalization.diagnostic")
        else:
            reference(Extent(**row["raw_ref"]), span)
        if parser is not None and parser.kind in PROJECTED_FIELDS:
            projected_diagnostics.setdefault(index, []).append(row)

    recovered = 0
    for index, (row, (record, parser)) in enumerate(
        zip(rows, verified_sources, strict=True)
    ):
        status = row["status"]
        if parser is not None and parser.kind in PROJECTED_FIELDS:
            recovered += _projection(
                index,
                record,
                parser,
                status,
                iter(projected_observations.get(index, ())),
                iter(projected_diagnostics.get(index, ())),
                failures,
                snapshot,
                budget,
            )
        else:
            require(
                status != "parsed" or index in observed, "normalization.source_status"
            )
    require(recovered == len(failures), "normalization.projection")
