"""Bounded wire decoding and the trusted v1 schema registry."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, fields
from datetime import datetime
from functools import cache
from importlib.resources import files
from typing import Any, Literal, cast

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

Document = dict[str, Any]
Kind = Literal["manifest", "analysis"]
Schema = Literal[
    "manifest",
    "analysis",
    "normalized",
    "normalized-1.1",
    "normalized-1.2",
    "normalized-1.3",
    "investigation",
    "correlation",
    "detection",
    "report",
]


@dataclass(frozen=True, slots=True)
class Limits:
    metadata_bytes: int = 1 << 20
    artifact_bytes: int = 8 << 20
    physical_bytes: int = 32 << 20
    logical_bytes: int = 64 << 20
    directory_entries: int = 1024
    records: int = 2048
    string_chars: int = 4096
    depth: int = 24
    references: int = 8192
    nodes: int = 65536
    work: int = 131072
    seconds: int = 10

    def __post_init__(self) -> None:
        for f in fields(self):
            value = getattr(self, f.name)
            if type(value) is not int or not 1 <= value <= cast(int, f.default):
                raise ValueError(f.name)

    def for_original(self) -> Limits:
        """Apply the original and acquisition ceilings to processing limits."""
        if type(self) is Limits:
            return self
        return Limits(
            **{
                field.name: min(
                    getattr(self, field.name), getattr(DEFAULT_LIMITS, field.name)
                )
                for field in fields(Limits)
            }
        )


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True, slots=True)
class NormalizationLimits(Limits):
    """Normalized 1.1 output ceilings. Original admission still uses Limits."""

    nodes: int = 98304
    work: int = 196608


@dataclass(frozen=True, slots=True)
class Normalization12Limits(Limits):
    """Derived 1.2 ceilings under unchanged original verification limits."""

    metadata_bytes: int = 2560 << 10
    records: int = 3584
    references: int = 16384
    nodes: int = 245760
    work: int = 524288


@dataclass(frozen=True, slots=True)
class Normalization13Limits(Normalization12Limits):
    """Derived 1.3 ceilings for combined volatile and system evidence."""

    metadata_bytes: int = 4 << 20
    records: int = 4608
    references: int = 24576
    nodes: int = 393216
    work: int = 819200


@dataclass(frozen=True)
class Diagnostic:
    code: str
    location: str


class Rejected(Exception):
    def __init__(self, code: str, location: str = "") -> None:
        self.diagnostic = Diagnostic(code, location)
        super().__init__(code, location)


def require(condition: bool, code: str, location: str = "") -> None:
    if not condition:
        raise Rejected(code, location)


class Budget:
    def __init__(self, limits: Limits, parent: Budget | None = None) -> None:
        self.limits = limits
        self.parent = parent
        self.deadline: float = (
            time.monotonic() + limits.seconds if parent is None else parent.deadline
        )
        self.remaining = limits.work
        self.references = 0
        self.records = 0

    def tick(self, cost: int = 1) -> None:
        if self.parent is not None:
            self.parent.tick(cost)
        self.remaining -= cost
        require(self.remaining >= 0, "limit.work")
        if self.parent is None:
            require(time.monotonic() <= self.deadline, "limit.time")

    def phase(self, limits: Limits | None = None) -> Budget:
        """Start fresh document counters under the same work and time budget."""
        return Budget(limits or self.limits, self)

    def refs(self, number: int) -> None:
        self.references += number
        require(self.references <= self.limits.references, "limit.references")

    def rows(self, number: int) -> None:
        self.records += number
        require(self.records <= self.limits.records, "limit.records")


# The framing pass bounds container depth, total nodes, scalar token size and
# array width before json.loads constructs a Python object graph.
_SPACE = re.compile(rb"[ \t\r\n]+")
_STRING = re.compile(rb'"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"')
_NUMBER = re.compile(rb"-?(?:0|[1-9][0-9]*)")
_SCALAR = re.compile(rb"true|false|null")
_MAX_INT = 2**63 - 1


@dataclass(frozen=True)
class FramedArray:
    data: bytes
    limits: Limits
    nodes: int
    depth: int
    work: int

    @classmethod
    def validate(cls, rows: list[Document], budget: Budget) -> FramedArray:
        data = deterministic_bytes(rows).removesuffix(b"\n")
        phase = budget.phase()
        nodes, depth, _ = _frame(data, phase)
        return cls(
            data, budget.limits, nodes, depth, phase.limits.work - phase.remaining
        )


def _frame(
    data: bytes, budget: Budget, framed_array: FramedArray | None = None
) -> tuple[int, int, int]:
    limits = budget.limits
    stack: list[list[int]] = []
    pos = nodes = depth = saved_work = 0
    if framed_array is not None and framed_array.limits != limits:
        framed_array = None
    while pos < len(data):
        budget.tick()
        char = data[pos]
        if (whitespace := _SPACE.match(data, pos)) is not None:
            pos = whitespace.end()
            continue
        if char == 34:
            stop = pos + 12 * limits.string_chars + 2
            token = _STRING.match(data, pos, stop)
            if token is None:
                raise Rejected(
                    "json.string" if len(data) <= stop else "limit.string_token"
                )
            value = json.loads(token[0])
            require(len(value) <= limits.string_chars, "limit.string")
            require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value), "json.unicode")
            pos = token.end()
        elif (
            char == 91
            and framed_array is not None
            and data.startswith(framed_array.data, pos)
        ):
            # Reuse only an exact, previously framed array. Account for its
            # contribution to the enclosing document's limits before skipping.
            depth = max(depth, len(stack) + framed_array.depth)
            require(depth <= limits.depth, "limit.depth")
            nodes += framed_array.nodes
            require(nodes <= limits.nodes, "limit.nodes")
            pos += len(framed_array.data)
            saved_work = framed_array.work - 1  # This iteration was charged.
            framed_array = None  # Reuse at most once per document.
            continue
        elif char in b"[{":
            stack.append([char, 0])
            depth = max(depth, len(stack))
            require(depth <= limits.depth, "limit.depth")
            pos += 1
        elif char in b"]}":
            require(
                bool(stack) and stack.pop()[0] == (91 if char == 93 else 123),
                "json.syntax",
            )
            pos += 1
            continue
        elif char in b",:":
            if char == 44 and stack and stack[-1][0] == 91:
                stack[-1][1] += 1
                require(stack[-1][1] < limits.records, "limit.records")
            pos += 1
            continue
        elif char in b"-0123456789":
            token = _NUMBER.match(data, pos, pos + 21)
            if token is None:
                raise Rejected("json.number")
            require(
                len(token[0]) <= 20 and -(2**63) <= int(token[0]) <= _MAX_INT,
                "json.integer_range",
            )
            pos = token.end()
            require(pos == len(data) or data[pos] in b" \t\r\n,]}", "json.number")
        else:
            token = _SCALAR.match(data, pos)
            if token is None:
                raise Rejected("json.syntax")
            pos = token.end()
        nodes += 1
        require(nodes <= limits.nodes, "limit.nodes")
    require(not stack, "json.syntax")
    return nodes, depth, saved_work


def check_framing(data: bytes, budget: Budget) -> int:
    """Apply a second set of bounds to an already decoded document."""
    require(len(data) <= budget.limits.metadata_bytes, "limit.metadata")
    nodes, _, _ = _frame(data, budget)
    return nodes


def check_canonical_values(doc: Document, budget: Budget) -> int:
    """Admit a producer-owned JSON tree before passing it to the canonical encoder."""
    limits = budget.limits
    nodes = 0

    def charge(count: int) -> None:
        nonlocal nodes
        nodes += count
        require(nodes <= limits.nodes, "limit.nodes")
        budget.tick(count)

    def string(value: str) -> None:
        require(len(value) <= limits.string_chars, "limit.string")
        if not value.isascii():
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                raise Rejected("json.unicode") from None

    def visit(value: object, depth: int) -> None:
        if type(value) is dict:
            require(depth <= limits.depth, "limit.depth")
            charge(2 * len(value))  # Count both keys and their values.
            for key, child in value.items():
                require(type(key) is str, "json.string")
                string(key)
                visit(child, depth + 1)
        elif type(value) is list:
            require(depth <= limits.depth, "limit.depth")
            require(len(value) <= limits.records, "limit.records")
            charge(len(value))
            for child in value:
                visit(child, depth + 1)
        elif type(value) is str:
            string(value)
        elif type(value) is int:
            require(-(_MAX_INT + 1) <= value <= _MAX_INT, "json.integer_range")
        else:
            require(value is None or type(value) is bool, "json.syntax")

    charge(1)
    visit(doc, 1)
    return nodes


def _pairs(pairs: list[tuple[str, Any]]) -> Document:
    result: Document = {}
    for name, value in pairs:
        require(name not in result, "json.duplicate_key")
        result[name] = value
    return result


def decode(
    data: bytes, budget: Budget, framed_array: FramedArray | None = None
) -> Document:
    return decode_with_framing_work(data, budget, framed_array)[0]


def decode_with_framing_work(
    data: bytes, budget: Budget, framed_array: FramedArray | None = None
) -> tuple[Document, int]:
    """Decode and report work saved by actual framing reuse."""
    require(type(data) is bytes, "input.bytes_required")
    require(len(data) <= budget.limits.metadata_bytes, "limit.metadata")
    try:
        # Decode explicitly. json.loads(bytes) also accepts UTF-16 and UTF-32.
        decoded = data.decode("utf-8", "strict")
        _, _, saved_work = _frame(data, budget, framed_array)
        result = json.loads(decoded, object_pairs_hook=_pairs)
    except UnicodeError:
        raise Rejected("json.utf8") from None
    except ValueError:
        raise Rejected("json.syntax") from None
    require(isinstance(result, dict), "schema.object")
    return cast(Document, result), saved_work


@cache
def validator(
    kind: Schema,
) -> Draft202012Validator:
    def load(name: str) -> Document:
        filename = name + (".json" if name.startswith("normalized-1.") else "-1.0.json")
        path = files("linvest").joinpath("schemas", filename)
        return dict(json.loads(path.read_bytes()))

    common = load("common")
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    if kind.startswith("normalized"):
        manifest = load("manifest")
        registry = registry.with_resource(
            manifest["$id"], Resource.from_contents(manifest)
        )
    versions = ("normalized", "normalized-1.1", "normalized-1.2", "normalized-1.3")
    if kind in versions:
        for name in versions[: versions.index(kind)]:
            previous = load(name)
            registry = registry.with_resource(
                previous["$id"], Resource.from_contents(previous)
            )
    if kind == "report":
        for name in ("manifest", "detection", "correlation"):
            upstream = load(name)
            registry = registry.with_resource(
                upstream["$id"], Resource.from_contents(upstream)
            )
    checker = FormatChecker(formats=[])

    @checker.checks("linvest-utc", raises=ValueError)
    def valid_utc(value: object) -> bool:
        if isinstance(value, str):
            # RFC 3339 allows the leap-second spelling at the end of a UTC month.
            if value[17:19] == "60":
                from calendar import monthrange

                instant = datetime.fromisoformat(value[:17] + "59" + value[19:])
                return (instant.hour, instant.minute, instant.day) == (
                    23,
                    59,
                    monthrange(instant.year, instant.month)[1],
                )
            datetime.fromisoformat(value)
        return True

    return Draft202012Validator(load(kind), registry=registry, format_checker=checker)


# Count contract rows and typed links before invoking the schema validator.
# Selectors, config and field maps are opaque data and never enter this walk.
_CHILDREN = {
    "manifest": ("plan", "attempts", "artifacts"),
    "plan": ("requested",),
    "attempts": ("scopes",),
    "analysis": ("parsers",),
    "payload": (
        "records",
        "diagnostics",
        "entities",
        "observables",
        "relationships",
        "evaluations",
        "findings",
    ),
    "evaluations": ("requirements",),
    "findings": ("guidance",),
}
_SINGLE_LINKS = {
    "attempts": ("slot_id", "retry_of"),
    "scopes": ("scope_id",),
    "artifacts": ("attempt_id", "scope_id"),
    "records": ("parser_id",),
    "diagnostics": ("scope_ref",),
    "observables": ("subject",),
    "relationships": ("source_entity", "target_entity"),
    "evaluations": ("subject",),
    "requirements": ("scope_ref",),
    "findings": ("evaluation_id", "subject"),
    "guidance": ("finding_id",),
}


def _admit(row: Document, group: str, budget: Budget) -> None:
    budget.tick()
    budget.refs(sum(row.get(k) is not None for k in _SINGLE_LINKS.get(group, ())))
    for name in ("record_refs", "relationship_refs", "raw_refs"):
        links = row.get(name)
        if isinstance(links, list):
            budget.refs(len(links))
    for child in _CHILDREN.get(group, ()):
        rows = row.get(child)
        if isinstance(rows, list):
            budget.rows(len(rows))
            for item in rows:
                if isinstance(item, dict):
                    _admit(item, child, budget)


def structure(doc: Document, kind: Kind, budget: Budget) -> None:
    expected = (
        {
            "bundle_format": "linvest.evidence",
            "format_version": "1.0",
            "schema_version": "1.0",
        }
        if kind == "manifest"
        else {"evidence_schema_version": "1.0", "derived_schema_version": "1.0"}
    )
    for field, version in expected.items():
        if isinstance(doc.get(field), str) and doc[field] != version:
            raise Rejected("unsupported.version", field)
    features = doc.get("required_features")
    if (
        isinstance(features, list)
        and features
        and all(isinstance(f, str) for f in features)
    ):
        raise Rejected("unsupported.feature", "required_features")
    _admit(doc, kind, budget)
    if kind == "analysis" and isinstance(doc.get("payload"), dict):
        _admit(doc["payload"], "payload", budget)
    validate_schema(doc, kind, budget)


def validate_schema(
    doc: Document,
    kind: Schema,
    budget: Budget,
) -> None:
    budget.tick()
    error = next(validator(kind).iter_errors(doc), None)
    if error is not None:
        # Only the schema traversal path is reported. Hostile values stay private.
        raise Rejected(
            "schema.invalid", "/".join(str(p) for p in error.absolute_schema_path)
        )
    budget.tick()


def deterministic_bytes(payload: Document | list[Document]) -> bytes:
    """Serialize an already validated deterministic payload in its supplied array order."""
    return (
        json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
