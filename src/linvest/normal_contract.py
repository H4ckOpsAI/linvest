"""Semantic checks for the installed normalized producer."""

import re
from collections.abc import Mapping
from dataclasses import asdict
from hashlib import sha256

from .contract import Budget, Document, Rejected, deterministic_bytes, require
from .normal_parsers import (
    B2_FIELDS,
    FIELD_TYPES,
    Field,
    Malformed,
    Parsed,
    Parser,
    b2_parser,
    b2_records,
)
from .normal_sources import Extent, SourceRecord
from .reader import Snapshot

SourceView = tuple[SourceRecord, Parser | None]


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
    advanced = kind in B2_FIELDS
    expected = B2_FIELDS[kind] if advanced else FIELD_TYPES[kind]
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
            _check_b2_field(field, expected[field.name], string_chars)
        elif field.encoding is not None or not _claim(
            kind,
            field.name,
            field.value,
            field.issue,
            raw[field.offset : field.offset + field.length] if field.length else None,
        ):
            raise ParserContract
        seen.add(field.name)


def _check_b2_field(field: Field, expected: object, string_chars: int) -> None:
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
            )
            or bool(field.length) != (field.issue != "absent")
        ):
            raise ParserContract
        return
    if (
        type(field.value) is not expected
        or not field.length
        or field.encoding not in (None, "latin-1")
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


def _b2_fields(
    record: SourceRecord,
    parser: Parser,
    line: Extent,
    snapshot: Snapshot,
    budget: Budget,
) -> Parsed:
    # Select the oracle from the trusted installed policy. Independently
    # rederive the fields and exact lexical boundaries from immutable bytes.
    oracle = b2_parser(parser, record)
    span = record.payload
    data = snapshot.objects[snapshot.artifacts[span.artifact_id].sha256]
    budget.tick(1 + line.length // 256)
    start, stop = line.offset, line.offset + line.length
    end = span.offset + span.length
    if oracle.lines:
        boundary = (
            (start == span.offset or data[start - 1] == 10)
            and stop < end
            and data[stop] == 10
            and data.find(b"\n", start, stop) == -1
        )
    else:
        boundary = any(
            at == start and until == stop and not issue
            for at, until, issue in b2_records(
                data, span.offset, end, oracle, record.reason
            )
        )
    if not boundary:
        raise Rejected("normalization.record")
    try:
        parsed = oracle.parse(
            data[line.offset : line.offset + line.length], record.name
        )
    except Malformed:
        raise Rejected("normalization.field") from None
    if not isinstance(parsed, Parsed) or not parsed.fields:
        raise Rejected("normalization.field")
    return parsed


def _b2_matches(field: Field, row: Document, line: Extent) -> bool:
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


def selected_parser(
    artifact: Document,
    record: SourceRecord,
    parsers: Mapping[tuple[str, str, str], Parser],
) -> Parser | None:
    parser = parsers.get(
        (artifact["source_format"], artifact["source_format_version"], record.selector)
    )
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
        budget.refs(1)
        require(
            row["parser_id"] == (parser.identifier if parser else None)
            and all(row[key] == value for key, value in record.document().items()),
            "normalization.source",
        )
        status = row["status"]
        if parser is None:
            require(
                status
                == (
                    "unavailable"
                    if record.source_type == "unavailable"
                    else "unsupported"
                ),
                "normalization.source_status",
            )
        elif status in ("parsed", "empty"):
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
        return record.payload, parser, rows[index]["status"]

    identities: set[str] = set()
    observed: set[int] = set()
    for row in payload["observations"]:
        span, parser, status = source(row)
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
                if parser.kind in B2_FIELDS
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
        observed.add(row["source_index"])
        if parser.kind in B2_FIELDS:
            record = verified_sources[row["source_index"]][0]
            parsed = _b2_fields(record, parser, line, snapshot, budget)
            require(
                set(row["fields"]) == {f.name for f in parsed.fields}
                and all(
                    _b2_matches(f, row["fields"][f.name], line) for f in parsed.fields
                ),
                "normalization.field",
            )
            require(
                status == "partial"
                or parsed.problem is None
                and all(f.issue is None for f in parsed.fields),
                "normalization.source_status",
            )
            budget.refs(sum(f.length > 0 for f in parsed.fields))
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

    diagnosed: dict[int, set[str]] = {}
    for row in payload["diagnostics"]:
        span, parser, status = source(row)
        require(
            parser is not None and status not in ("parsed", "empty", "unavailable"),
            "normalization.diagnostic",
        )
        diagnosed.setdefault(row["source_index"], set()).add(row["reason"])
        if row["raw_ref"] is None:
            require(span.length == 0, "normalization.diagnostic")
        else:
            reference(Extent(**row["raw_ref"]), span)
    for index, (row, (record, parser)) in enumerate(
        zip(rows, verified_sources, strict=True)
    ):
        status = row["status"]
        require(status != "parsed" or index in observed, "normalization.source_status")
        if parser is not None and parser.kind in B2_FIELDS:
            codes = diagnosed.get(index, set())
            require(
                (status in ("parsed", "empty") and not codes)
                or (status == "partial" and bool(record.reason or codes))
                or (
                    status == "failed"
                    and bool(codes & {"parser_contract", "parser_failed"})
                )
                or (status == "limit" and "record_byte_limit" in codes)
                or (
                    status == "malformed"
                    and bool(codes & {"malformed_input", "empty_record"})
                ),
                "normalization.source_status",
            )
