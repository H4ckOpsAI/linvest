"""Semantic checks for the installed normalized producer."""

import re
from collections.abc import Mapping
from dataclasses import asdict
from hashlib import sha256

from .contract import Budget, Document, Rejected, deterministic_bytes, require
from .normal_parsers import FIELD_TYPES, Field, Parser
from .normal_sources import Extent, SourceRecord, records
from .reader import Snapshot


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


def checked_fields(kind: str, fields: tuple[Field, ...], raw: bytes) -> None:
    expected = FIELD_TYPES.get(kind)
    if expected is None or type(fields) is not tuple or len(fields) != len(expected):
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
        if not _claim(
            kind,
            field.name,
            field.value,
            field.issue,
            raw[field.offset : field.offset + field.length] if field.length else None,
        ):
            raise ParserContract
        seen.add(field.name)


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

    sources: list[tuple[Extent, Parser | None, str]] = []
    rows = iter(payload["sources"])
    for artifact in artifacts:
        for record in records(snapshot, artifact):
            budget.tick()
            budget.rows(1)
            budget.refs(1)
            row = next(rows, None)
            parser = selected_parser(artifact, record, parsers)
            if row is None:
                raise Rejected("normalization.source")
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
                        else parser.lines and span.length == 0
                    ),
                    "normalization.source_status",
                )
            sources.append((record.payload, parser, status))
    require(next(rows, None) is None, "normalization.source")

    def reference(extent: Extent, parent: Extent) -> memoryview:
        budget.refs(1)
        return extent.validate(snapshot, parent)

    def source(row: Document) -> tuple[Extent, Parser | None, str]:
        budget.tick()
        budget.rows(1)
        index = row["source_index"]
        require(
            type(index) is int and 0 <= index < len(sources),
            "normalization.source_index",
        )
        return sources[index]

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
            line.length <= min(parser.record_bytes, budget.limits.string_chars),
            "normalization.record_size",
        )
        reference(line, span)
        identity = observation_id(snapshot.manifest_sha256, parser, row["raw_ref"])
        require(
            identity == row["observation_id"] and identity not in identities,
            "normalization.observation_id",
        )
        identities.add(identity)
        observed.add(row["source_index"])
        for name, field in row["fields"].items():
            raw_ref = field["raw_ref"]
            raw = (
                bytes(reference(Extent(**raw_ref), line))
                if raw_ref is not None
                else None
            )
            require(
                _claim(parser.kind, name, field["value"], field["reason"], raw),
                "normalization.field",
            )

    for row in payload["diagnostics"]:
        span, parser, status = source(row)
        require(
            parser is not None and status not in ("parsed", "empty", "unavailable"),
            "normalization.diagnostic",
        )
        if row["raw_ref"] is None:
            require(span.length == 0, "normalization.diagnostic")
        else:
            reference(Extent(**row["raw_ref"]), span)
    for index, (_, _, status) in enumerate(sources):
        require(status != "parsed" or index in observed, "normalization.source_status")
