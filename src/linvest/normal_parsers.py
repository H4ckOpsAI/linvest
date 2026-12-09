"""Installed M10-A source grammars. Byte positions below are record-relative."""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType

from . import live_sources, system_policy
from .contract import Document, deterministic_bytes
from .live_framing import BOOT
from .normal_sources import SOURCE_TYPES, VOLATILE

FIELD_TYPES: dict[str, dict[str, type[str] | type[int] | None]] = {
    "host.boot": {"boot_id": str},
    "host.os": {"os_id": str},
    "process.identity_candidate": {
        "pid": int,
        "start_ticks": str,
        "pid_namespace": None,
    },
    "account.local": {"name": str, "uid": int, "gid": int},
    "authentication.local_time": {
        "local_month_day_time": str,
        "year": None,
        "timezone": None,
    },
}


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    value: str | int | None
    offset: int
    length: int
    issue: str | None = None


class Malformed(ValueError):
    """The selected source record does not meet the installed grammar."""


def boot(raw: bytes, name: str) -> tuple[Field, ...]:
    match = re.fullmatch(b"(" + BOOT + b")\n?", raw)
    if not match:
        raise Malformed
    return (Field("boot_id", match[1].decode("ascii"), 0, len(match[1])),)


def os_id(raw: bytes, name: str) -> tuple[Field, ...]:
    match = re.fullmatch(rb"ID=([a-z0-9._-]{1,128})\n?", raw)
    if not match:
        raise Malformed
    return (Field("os_id", match[1].decode("ascii"), 3, len(match[1])),)


def process(raw: bytes, name: str) -> tuple[Field, ...]:
    pid = name.partition("/")[0]
    ticks = live_sources.start_ticks(raw, pid)
    if ticks is None:
        raise Malformed
    tail = raw.rindex(b") ") + 2
    tokens = re.finditer(rb"\S+", raw[tail:])
    for _ in range(19):
        next(tokens)
    return (
        Field("pid", int(pid), 0, len(pid)),
        Field(
            "start_ticks",
            ticks.decode("ascii"),
            tail + next(tokens).start(),
            len(ticks),
        ),
        Field("pid_namespace", None, 0, 0, "unobserved"),
    )


def account(raw: bytes, name: str) -> tuple[Field, ...]:
    parts = raw.split(b":", 7)
    if len(parts) != 7 or not parts[0] or b"\0" in raw:
        raise Malformed
    try:
        username = parts[0].decode("utf-8")
    except UnicodeDecodeError:
        raise Malformed from None
    fields = [Field("name", username, 0, len(parts[0]))]
    offset = len(parts[0]) + len(parts[1]) + 2
    for key, token in zip(("uid", "gid"), parts[2:4], strict=True):
        number = int(token) if re.fullmatch(rb"[0-9]{1,10}", token) else None
        ok = number is not None and number < 2**32
        fields.append(
            Field(
                key,
                number if ok else None,
                offset,
                len(token),
                None if ok else "invalid_integer" if token else "absent",
            )
        )
        offset += len(token) + 1
    return tuple(fields)


def log_time(raw: bytes, name: str) -> tuple[Field, ...]:
    match = re.match(
        rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ( [1-9]|[12][0-9]|3[01]|0[1-9]) ([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] ",
        raw,
    )
    if not match:
        raise Malformed
    max_day = (
        29
        if match[1] == b"Feb"
        else 30
        if match[1] in (b"Apr", b"Jun", b"Sep", b"Nov")
        else 31
    )
    if int(match[2]) > max_day:
        raise Malformed
    return (
        Field("local_month_day_time", raw[:15].decode("ascii"), 0, 15),
        Field("year", None, 0, 0, "unobserved"),
        Field("timezone", None, 0, 0, "unobserved"),
    )


@dataclass(frozen=True, slots=True)
class Parser:
    identifier: str
    version: str
    format: str
    format_version: str
    selectors: tuple[str, ...]
    kind: str
    lines: bool
    record_bytes: int
    parse: Callable[[bytes, str], tuple[Field, ...]]

    source_type: str = "reference"
    partial_tail: bool = False

    def descriptor(self) -> Document:
        policy = {
            "format": self.format,
            "format_version": self.format_version,
            "selectors": list(self.selectors),
            "source_type": self.source_type,
            "partial_tail": self.partial_tail,
            "kind": self.kind,
            "lines": self.lines,
            "record_bytes": self.record_bytes,
        }
        return {
            "component": {
                "id": self.identifier,
                "version": self.version,
                "sha256": sha256(deterministic_bytes(policy)).hexdigest(),
            },
            **policy,
        }


def registry(
    descriptors: Iterable[Parser],
) -> MappingProxyType[tuple[str, str, str], Parser]:
    mapping = {}
    ids = set()
    for descriptor in descriptors:
        if (
            descriptor.source_type not in SOURCE_TYPES
            or descriptor.source_type == "unavailable"
            or descriptor.kind not in FIELD_TYPES
            or not descriptor.selectors
            or descriptor.record_bytes <= 0
            or descriptor.partial_tail
            and not descriptor.lines
        ):
            raise ValueError("invalid parser descriptor")
        if descriptor.identifier in ids:
            raise ValueError("duplicate parser")
        ids.add(descriptor.identifier)
        for selector in descriptor.selectors:
            key = descriptor.format, descriptor.format_version, selector
            if key in mapping:
                raise ValueError("ambiguous selector")
            mapping[key] = descriptor
    return MappingProxyType(mapping)


PARSERS = registry(
    (
        Parser(
            "fixture.os",
            "1.0",
            "fixture.static",
            "1.0",
            ("fixture-static", "fixture-static-retry"),
            "host.os",
            False,
            256,
            os_id,
        ),
        Parser(
            "linux.boot",
            "1.0",
            VOLATILE,
            "1",
            ("boot.id",),
            "host.boot",
            False,
            64,
            boot,
            "volatile",
        ),
        Parser(
            "linux.stat",
            "1.0",
            VOLATILE,
            "1",
            ("stat.before", "stat.after"),
            "process.identity_candidate",
            False,
            live_sources.SMALL,
            process,
            "volatile",
        ),
        Parser(
            "linux.passwd",
            "1.1",
            system_policy.SOURCE_FORMAT,
            "1",
            ("/etc/passwd",),
            "account.local",
            True,
            4096,
            account,
            "regular_file",
        ),
        Parser(
            "linux.syslog_time",
            "1.1",
            system_policy.SOURCE_FORMAT,
            "1",
            ("/var/log/auth.log", "/var/log/secure"),
            "authentication.local_time",
            True,
            4096,
            log_time,
            "regular_file",
            partial_tail=True,
        ),
    )
)
