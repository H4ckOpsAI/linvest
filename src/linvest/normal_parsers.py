"""Versioned installed source grammars. Byte positions below are record-relative."""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType

from . import live_sources, system_policy
from . import normal_auth as auth
from . import normal_linux as linux
from . import normal_network as network
from . import normal_system as system
from .contract import Document, deterministic_bytes
from .live_framing import BOOT
from .normal_linux import Field, Malformed, Parsed
from .normal_sources import SOURCE_TYPES, VOLATILE, Extent, SourceRecord

__all__ = ["Field", "Malformed", "Parsed"]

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
    parse: Callable[[bytes, str], tuple[Field, ...] | Parsed]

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
            or descriptor.kind not in FIELD_TYPES.keys() | PROJECTED_FIELDS.keys()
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


# Field shape for the closed 1.1 schema and the callback boundary.
FieldType = type[str] | type[int] | type[tuple[int, ...]]
B2_FIELDS: dict[str, dict[str, FieldType]] = {
    "host.kernel_release": {"release": str},
    "host.architecture": {"architecture": str},
    "host.distribution": dict.fromkeys(linux.OS_KEYS.values(), str),
    "host.uptime": {"uptime_seconds": str, "idle_seconds": str},
    "worker.pid": {"pid": int},
    "worker.euid": {"effective_uid": int},
    "process.status": {
        **dict.fromkeys(
            (*linux.STATUS_TEXT.values(), *linux.STATUS_KEYS[b"State"]), str
        ),
        **dict.fromkeys(linux.CAPABILITIES.values(), str),
        **dict.fromkeys((name for name, _, _ in linux.STATUS_NUMBERS.values()), int),
        **dict.fromkeys(linux.STATUS_LISTS.values(), tuple),
        **dict.fromkeys(
            (n for group in linux.CREDENTIALS.values() for n in group), int
        ),
    },
    "proc.self": {"pid": int},
    "proc.mount_flags": {"flags": str},
    "proc.mount": {
        **dict.fromkeys(("mount_id", "parent_mount_id", "visibility_gid"), int),
        **dict.fromkeys(
            (
                "device",
                "root",
                "mount_point",
                "mount_options",
                "filesystem",
                "mount_source",
                "super_options",
                "hidepid",
                "subset",
            ),
            str,
        ),
    },
    "process.enumeration": {"selected_pids": tuple},
    "process.stat": {
        **dict.fromkeys(("pid", "parent_pid", "process_group_id", "session_id"), int),
        **dict.fromkeys(("comm", "state", "start_ticks"), str),
    },
    "process.comm": {"comm": str},
    "process.executable_link": {"target": str, "deleted_marker": str},
    "namespace.link": {"namespace_type": str, "namespace_id": int},
}

INET_FIELDS: dict[str, FieldType] = {
    **dict.fromkeys(("local_address", "remote_address", "state", "socket_inode"), str),
    **dict.fromkeys(
        ("local_port", "remote_port", "state_code", "tx_queue", "rx_queue", "uid"), int
    ),
}
TABLE_KINDS = {
    "tcp": "socket.tcp4",
    "tcp6": "socket.tcp6",
    "udp": "socket.udp4",
    "udp6": "socket.udp6",
    "unix": "socket.unix",
}
NETWORK_FIELDS: dict[str, dict[str, FieldType]] = {
    **dict.fromkeys(
        (TABLE_KINDS[k] for k in ("tcp", "tcp6", "udp", "udp6")), INET_FIELDS
    ),
    "socket.unix": {
        **dict.fromkeys(("reference_count", "flags", "type_code", "state_code"), int),
        **dict.fromkeys(
            ("socket_type", "state", "socket_inode", "address_kind", "path"), str
        ),
    },
    "descriptor.enumeration": {"selected_descriptors": tuple},
    "descriptor.link": {"socket_inode": str, "disposition": str},
}
SYSTEM_FIELDS: dict[str, dict[str, FieldType]] = {
    "account.declaration": {
        "name": str,
        "uid": int,
        "gid": int,
        "gecos": str,
        "home": str,
        "shell": str,
    },
    "group.declaration": {"name": str, "gid": int, "members": str},
    "identity.nss": {"database": str, "services": str},
    "sudo.declaration": dict.fromkeys(
        (
            "declaration",
            "alias_type",
            "alias",
            "body",
            "users",
            "hosts",
            "run_as",
            "modifiers",
            "command",
        ),
        str,
    ),
    "cron.declaration": dict.fromkeys(
        (
            "schedule",
            "user",
            "command",
            "environment_name",
            "environment_value",
            "period",
            "delay",
            "job",
        ),
        str,
    ),
    "systemd.declaration": {"section": str, "directive": str, "value": str},
    "systemd.link": {"target": str},
    "ssh.declaration": {"directive": str, "value": str},
    "ssh.authorized_keys_stat": {"sampled_mode": int},
    "cron.periodic_member": {"sampled_mode": int},
    "authentication.file": dict.fromkeys(
        (
            "local_timestamp",
            "offset_timestamp",
            "host",
            "program",
            "pid_token",
            "event",
            "method",
            "user",
            "address",
            "port",
            "remote_host",
            "pam_module",
            "pam_service",
            "session_uid",
            "target_user",
            "command_token",
        ),
        str,
    ),
    "journal.entry": dict.fromkeys((*auth.JOURNAL_FIELDS.values(), "disposition"), str),
    "journal.result": {"exit_code": int, "flags": int},
}
PROJECTED_FIELDS = B2_FIELDS | NETWORK_FIELDS | SYSTEM_FIELDS
FD_PATTERN = "fd.<number>"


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


def _volatile(
    identifier: str,
    selectors: tuple[str, ...],
    kind: str,
    limit: int,
    parse: Callable[[bytes, str], Parsed],
    *,
    lines: bool = False,
) -> Parser:
    return Parser(
        "linux." + identifier,
        "1.0",
        VOLATILE,
        "1",
        selectors,
        kind,
        lines,
        limit,
        parse,
        "volatile",
    )


B2_PARSERS = registry(
    (
        *(
            parser
            for parser in dict.fromkeys(PARSERS.values())
            if parser.identifier != "linux.stat"
        ),
        _volatile(
            "kernel_release",
            ("kernel.release",),
            "host.kernel_release",
            65,
            linux.release,
        ),
        _volatile("kernel_arch", ("kernel.arch",), "host.architecture", 64, linux.arch),
        _volatile(
            "os_release",
            ("os-release",),
            "host.distribution",
            live_sources.SMALL,
            linux.distribution,
        ),
        _volatile("uptime", ("uptime",), "host.uptime", 64, linux.uptime),
        _volatile(
            "worker_pid",
            ("worker.pid",),
            "worker.pid",
            10,
            linux.scalar_number("pid", 1, linux.PID_MAX),
        ),
        _volatile(
            "worker_euid",
            ("worker.euid",),
            "worker.euid",
            10,
            linux.scalar_number("effective_uid", 0, linux.ID_MAX),
        ),
        _volatile(
            "status",
            ("worker.status", "status"),
            "process.status",
            live_sources.SMALL,
            linux.status,
        ),
        _volatile(
            "proc_self",
            ("proc.self",),
            "proc.self",
            10,
            linux.scalar_number("pid", 1, linux.PID_MAX),
        ),
        _volatile("proc_flags", ("proc.flags",), "proc.mount_flags", 20, linux.flags),
        _volatile(
            "mountinfo",
            ("proc.mountinfo",),
            "proc.mount",
            live_sources.SMALL,
            linux.mountinfo,
            lines=True,
        ),
        _volatile(
            "pid_entries",
            ("pid.entries",),
            "process.enumeration",
            live_sources.PID_LIMIT * 11 - 1,
            linux.pid_entries,
        ),
        _volatile(
            "stat_sample",
            ("stat.before", "stat.after"),
            "process.stat",
            live_sources.SMALL,
            linux.stat_sample,
        ),
        _volatile(
            "comm", ("comm",), "process.comm", live_sources.COMM_BYTES, linux.comm
        ),
        _volatile(
            "exe_link",
            ("exe", "exe.after"),
            "process.executable_link",
            live_sources.LINK_BYTES,
            linux.executable,
        ),
        _volatile(
            "namespace",
            (
                "worker.ns.pid",
                "worker.ns.net",
                "worker.ns.mnt",
                "proc.pid1.ns.pid",
                "ns.pid",
                "ns.net",
                "ns.mnt",
                "net.after",
            ),
            "namespace.link",
            live_sources.NS_BYTES,
            linux.namespace,
        ),
    )
)


B3_PARSERS = registry(
    (
        *dict.fromkeys(B2_PARSERS.values()),
        *(
            _volatile(
                selector,
                (selector,),
                kind,
                network.RECORD_BYTES,
                network.unix if selector == "unix" else network.inet,
                lines=True,
            )
            for selector, kind in TABLE_KINDS.items()
        ),
        _volatile(
            "fd_entries",
            ("fd.entries",),
            "descriptor.enumeration",
            live_sources.FD_LIMIT * 11 - 1,
            network.fd_entries,
        ),
        _volatile("fd_link", (FD_PATTERN,), "descriptor.link", 64, network.fd_link),
    )
)


_UNIT_ROOTS = tuple(source.path for source in system_policy.INVENTORY["units"])
_PERIODIC = tuple(
    source.path
    for source in system_policy.INVENTORY["cron"]
    if source.kind == "membership"
)
SYSTEM_SCOPES = {
    source.path: scope
    for scope, sources in system_policy.INVENTORY.items()
    for source in sources
} | dict.fromkeys(("result", "stdout", "stderr"), "auth-journal")
SYSTEM_METADATA = ("ssh.authorized_keys_stat", "cron.periodic_member")


def _system(
    kind: str,
    selectors: tuple[str, ...],
    parse: Callable[[bytes, str], Parsed],
    *,
    source_type: str = "regular_file",
    record_bytes: int = system.RECORD_BYTES,
) -> Parser:
    return Parser(
        "linux." + kind,
        "1.0",
        system_policy.SOURCE_FORMAT,
        "1",
        selectors,
        kind,
        source_type in ("regular_file", "journal_stdout"),
        record_bytes,
        parse,
        source_type,
    )


C_PARSERS = registry(
    (
        *(
            p
            for p in dict.fromkeys(B3_PARSERS.values())
            if p.format != system_policy.SOURCE_FORMAT
        ),
        _system("account.declaration", ("/etc/passwd",), system.account),
        _system("group.declaration", ("/etc/group",), system.group),
        _system("identity.nss", ("/etc/nsswitch.conf",), system.nss),
        _system(
            "sudo.declaration",
            ("/etc/sudoers", "/etc/sudoers.d::member"),
            system.sudoers,
        ),
        _system(
            "cron.declaration",
            (
                "/etc/crontab",
                "/etc/anacrontab",
                "/etc/cron.d::member",
                "/var/spool/cron::member",
                "/var/spool/cron/crontabs::member",
            ),
            system.cron,
        ),
        _system(
            "cron.periodic_member",
            tuple(root + "::metadata" for root in _PERIODIC),
            system.sampled_mode,
            source_type="metadata_only",
            record_bytes=system_policy.STAMP.size,
        ),
        _system(
            "systemd.declaration",
            tuple(
                root + "::" + selection
                for root in _UNIT_ROOTS
                for selection in ("unit-member", "member")
            ),
            system.unit,
        ),
        _system(
            "systemd.link",
            (
                *(root + "::link" for root in _UNIT_ROOTS),
                "/lib::unit::link",
                *(
                    root + "::" + selection + "::link"
                    for root in _UNIT_ROOTS
                    for selection in (
                        "unit-member",
                        "drop-in",
                        "enablement",
                        "unit-link",
                    )
                ),
            ),
            system.link,
            source_type="symlink_target",
            record_bytes=live_sources.LINK_BYTES,
        ),
        _system(
            "ssh.declaration",
            ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d::member"),
            system.ssh,
        ),
        _system(
            "ssh.authorized_keys_stat",
            ("/home::authorized-key-stat",),
            system.sampled_mode,
            source_type="metadata_only",
            record_bytes=system_policy.STAMP.size,
        ),
        _system(
            "authentication.file",
            ("/var/log/auth.log", "/var/log/secure"),
            auth.auth_file,
        ),
        _system(
            "journal.entry",
            ("stdout",),
            auth.journal,
            source_type="journal_stdout",
            record_bytes=24576,
        ),
        _system(
            "journal.result",
            ("result",),
            auth.journal_result,
            source_type="journal_result",
            record_bytes=system_policy.RESULT.size,
        ),
    )
)


def projection_span(parser: Parser, record: SourceRecord) -> Extent:
    return (
        system.metadata_span(record)
        if parser.kind in SYSTEM_METADATA
        else record.payload
    )


def projection_restricted(parser: Parser, record: SourceRecord) -> bool:
    return bool(record.reason) or (
        parser.kind in SYSTEM_FIELDS
        and (
            parser.kind == "journal.entry"
            or parser.source_type == "regular_file"
            and (
                bool(record.file_offset)
                or record.open_size is not None
                and (record.file_offset or 0) + record.payload.length < record.open_size
            )
            or record.selector == "/lib::link"
            and record.selection == "legacy"
            # The literal legacy target describes the root link, not vendor inventory.
        )
    )


def projected_records(
    data: bytes, record: SourceRecord, parser: Parser
) -> Iterable[system.Line]:
    span = projection_span(parser, record)
    if parser.kind in SYSTEM_FIELDS:
        if parser.lines:
            yield from system.lines(data, record, parser.kind)
        else:
            yield system.Line(span.offset, span.offset + span.length, name=record.name)
        return
    for start, stop, code in projection_records(
        data, span.offset, span.offset + span.length, parser, record.reason
    ):
        yield system.Line(start, stop, code, name=record.name)


def metadata_disposition(record: SourceRecord) -> str:
    if record.source_type == "unavailable":
        return "unavailable"
    if record.frame and record.source_type in (
        "directory_membership",
        "metadata_only",
        "journal_stderr",
    ):
        return "metadata"
    return "unsupported"


def projection_parser(parser: Parser, record: SourceRecord) -> Parser:
    if parser.kind in SYSTEM_FIELDS:
        return C_PARSERS[parser.format, parser.format_version, record.selector]
    if parser.kind in NETWORK_FIELDS:
        selector = FD_PATTERN if parser.kind == "descriptor.link" else record.selector
        return B3_PARSERS[parser.format, parser.format_version, selector]
    return B2_PARSERS[parser.format, parser.format_version, record.selector]


def projection_records(
    data: bytes, start: int, end: int, parser: Parser, reason: str
) -> Iterable[tuple[int, int, str]]:
    """Return admissible record ranges or exact ranges for skipped records."""
    if parser.kind in TABLE_KINDS.values():
        yield from network.table_records(data, start, end, parser.selectors[0], reason)
        return
    if parser.lines:
        while start < end:
            newline = data.find(b"\n", start, end)
            if newline < 0:
                yield start, end, "incomplete_line" if reason else "malformed_input"
                break
            yield (
                (start, newline, "")
                if newline > start
                else (start, start + 1, "malformed_input")
            )
            start = newline + 1
        return
    if parser.kind == "process.status" or (
        parser.kind == "host.distribution" and reason
    ):
        # Linux status lines are LF-terminated. A vendor assignment can end
        # at a successful EOF, but a failed read cannot establish that boundary.
        stop = max(start, data.rfind(b"\n", start, end) + 1)
        if stop > start:
            yield start, stop, ""
        if stop < end:
            yield stop, end, "incomplete_line"
        return
    if (
        reason
        and parser.kind not in ("process.enumeration", "descriptor.enumeration")
        and not (
            parser.kind == "process.stat"
            and reason in ("source_changed", "malformed_input")
        )
    ):
        yield (
            start,
            end,
            "malformed_input" if reason == "malformed_input" else "incomplete_record",
        )
        return
    yield start, end, ""
