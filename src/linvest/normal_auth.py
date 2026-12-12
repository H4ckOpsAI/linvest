"""Timestamp and event grammars for installed file suffixes and journal streams."""

import ipaddress
import json
import re
from datetime import date

from . import system_policy as policy
from .normal_linux import Field, Malformed, Parsed
from .normal_system import field

MONTHS = b"Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
LOCAL = re.compile(
    rb"([A-Z][a-z]{2})[ ]{1,2}([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})(?=[ \t])"
)
ISO = re.compile(
    rb"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    rb"(?:\.[0-9]{1,9})?([Zz]|[+-][0-9]{2}:[0-9]{2})(?=[ \t])"
)
HEADER = re.compile(
    rb"[ \t]+([^ \t]+)[ \t]+([A-Za-z0-9_.@/-]+)(?:\[([0-9]{1,20})\])?:[ \t]+(.+)"
)
USER = rb"[^ \t\r\n\x00]+"
HOST = rb"[0-9A-Za-z_.:%-]+"
SSH = re.compile(
    rb"(Failed|Accepted) ([A-Za-z0-9_/-]+) for (?:invalid user )?("
    + USER
    + rb") from ("
    + HOST
    + rb") port ([0-9]{1,5})(?: ssh2(?:: [^\r\n]+)?)?(?: \[preauth\])?"
)
INVALID = re.compile(
    rb"(Invalid user) ("
    + USER
    + rb") from ("
    + HOST
    + rb")(?: port ([0-9]{1,5}))?(?: \[preauth\])?"
)
SESSION = re.compile(
    rb"([A-Za-z0-9_]+)\(([A-Za-z0-9_.-]+):session\): session (opened|closed) for user "
    rb"([^ \t(]+)(?:\(uid=([0-9]{1,10})\))?"
    rb"(?: by [^ \t(]*\(uid=[0-9]{1,10}\))?"
)
PAM_FAILURE = re.compile(
    rb"([A-Za-z0-9_]+)\(([A-Za-z0-9_.-]+):auth\): (authentication failure);"
    rb" logname=[^ \t]* uid=[0-9]+ euid=[0-9]+ tty=[^ \t]* ruser=[^ \t]*"
    rb" rhost=(" + HOST + rb")?(?:[ \t]+user=(" + USER + rb"))?[ \t]*"
)
SUDO = re.compile(
    rb"(" + USER + rb")[ \t]*:[ \t]+(?:TTY=[^;]* ; PWD=[^;]* ; )?"
    rb"USER=(" + USER + rb") ; (COMMAND=)([^ \t]+)(?:[ \t].*)?"
)


def _clock(hour: bytes, minute: bytes, second: bytes) -> None:
    if int(hour) > 23 or int(minute) > 59 or int(second) > 60:
        raise Malformed


def _date(year: int, month: int, day: int) -> None:
    try:
        date(year, month, day)
    except ValueError:
        raise Malformed from None


def _timestamp(raw: bytes) -> tuple[Field, int]:
    iso = ISO.match(raw)
    if iso:
        _date(*(int(iso[i]) for i in (1, 2, 3)))
        _clock(iso[4], iso[5], iso[6])
        zone = iso[7]
        if len(zone) > 1 and (int(zone[1:3]) > 23 or int(zone[4:]) > 59):
            raise Malformed
        return field("offset_timestamp", iso), iso.end()
    local = LOCAL.match(raw)
    if local and local[1] in MONTHS:
        # Leap-year month lengths give a validity bound without assigning a year.
        _date(2000, MONTHS.index(local[1]) + 1, int(local[2]))
        _clock(local[3], local[4], local[5])
        return field("local_timestamp", local), local.end()
    raise Malformed


def _classification(value: str, raw: re.Match[bytes], group: int, at: int) -> Field:
    return Field("event", value, at + raw.start(group), len(raw[group]))


def _peer(
    match: re.Match[bytes], address: int, port: int, at: int
) -> tuple[Field, ...]:
    try:
        ipaddress.ip_address(match[address].decode("ascii"))
    except ValueError:
        raise Malformed from None
    fields: tuple[Field, ...] = (field("address", match, address, at),)
    if match[port] is not None:
        if not 0 <= int(match[port]) <= 65535:
            raise Malformed
        fields += (field("port", match, port, at),)
    return fields


def _event(raw: bytes, program: bytes, at: int) -> tuple[Field, ...]:
    if program in (b"sshd", b"sshd-session", b"sshd-auth"):
        match = SSH.fullmatch(raw)
        if match:
            kind = (
                "authentication_failure"
                if match[1] == b"Failed"
                else "authentication_acceptance"
            )
            return (
                _classification(kind, match, 1, at),
                field("method", match, 2, at),
                field("user", match, 3, at),
                *_peer(match, 4, 5, at),
            )
        match = INVALID.fullmatch(raw)
        if match:
            return (
                _classification("invalid_user", match, 1, at),
                field("user", match, 2, at),
                *_peer(match, 3, 4, at),
            )
    match = SESSION.fullmatch(raw)
    if match:
        kind = "session_open" if match[3] == b"opened" else "session_close"
        return (
            _classification(kind, match, 3, at),
            field("pam_module", match, 1, at),
            field("pam_service", match, 2, at),
            field("user", match, 4, at),
            *((field("session_uid", match, 5, at),) if match[5] else ()),
        )
    match = PAM_FAILURE.fullmatch(raw)
    if match:
        return (
            _classification("authentication_failure", match, 3, at),
            field("pam_module", match, 1, at),
            field("pam_service", match, 2, at),
            *((field("remote_host", match, 4, at),) if match[4] else ()),
            *((field("user", match, 5, at),) if match[5] else ()),
        )
    match = SUDO.fullmatch(raw) if program == b"sudo" else None
    if match:
        return (
            _classification("sudo_command", match, 3, at),
            field("user", match, 1, at),
            field("target_user", match, 2, at),
            field("command_token", match, 4, at),
        )
    return (Field("event", "unrecognized", at, len(raw)),)


def auth_file(raw: bytes, name: str) -> Parsed:
    if b"\0" in raw:
        raise Malformed
    timestamp, at = _timestamp(raw)
    header = HEADER.fullmatch(raw, at)
    if header is None:
        return Parsed((timestamp,), (0, len(raw)), "unsupported_syntax")
    fields: tuple[Field, ...] = (
        timestamp,
        field("host", header, 1),
        field("program", header, 2),
    )
    if header[3]:
        fields += (field("pid_token", header, 3),)
    try:
        return Parsed((*fields, *_event(header[4], header[2], header.start(4))))
    except Malformed:
        return Parsed(fields, (header.start(4), len(header[4])))


JOURNAL_FIELDS = {
    "__REALTIME_TIMESTAMP": "realtime_usec",
    "__MONOTONIC_TIMESTAMP": "monotonic_usec",
    "_BOOT_ID": "boot_id",
    "__CURSOR": "cursor",
    "_COMM": "program",
    "SYSLOG_IDENTIFIER": "identifier",
    "_UID": "observed_uid",
    "MESSAGE": "message",
}
JSON_STRING = re.compile(rb'"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9A-Fa-f]{4})*"')
BYTE = re.compile(rb"(?:0|[1-9][0-9]{0,2})")
UINT = re.compile(r"[0-9]{1,20}")
BOOT = re.compile(r"[0-9a-fA-F]{32}")


class _Journal:
    """A bounded JSON reader for the Journal JSON Format's flat record grammar."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.at = 0

    def space(self) -> int:
        while self.raw[self.at : self.at + 1] in (b" ", b"\t", b"\r"):
            self.at += 1
        return self.at

    def consume(self, token: bytes) -> bool:
        if self.raw.startswith(token, self.at):
            self.at += len(token)
            return True
        return False

    def expect(self, token: bytes) -> None:
        if not self.consume(token):
            raise Malformed

    def string(self) -> str:
        token = JSON_STRING.match(self.raw, self.at)
        if token is None:
            raise Malformed
        self.at = token.end()
        try:
            value: str = json.loads(token[0].decode("utf-8"))
        except ValueError:
            raise Malformed from None
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise Malformed
        return value

    def scalar(self, *, array_member: bool = False) -> str | None:
        if self.consume(b"null"):
            return None
        if array_member and self.consume(b"["):
            self.array(binary=True)
            return None
        return self.string()

    def array(self, *, binary: bool = False) -> None:
        self.space()
        # An empty byte vector and a repeat of byte vectors are both preserved
        # in the original JSON spelling rather than collapsed to a scalar.
        if self.consume(b"]"):
            return
        binary = binary or bool(BYTE.match(self.raw, self.at))
        maximum = 4096 if binary else 64
        for _ in range(maximum):
            self.space()
            if binary:
                byte = BYTE.match(self.raw, self.at)
                if byte is None or int(byte[0]) > 255:
                    raise Malformed
                self.at = byte.end()
            else:
                self.scalar(array_member=True)
            self.space()
            if self.consume(b"]"):
                return
            self.expect(b",")
        raise Malformed


def _journal_field(
    key: str, value: str | None, start: int, size: int, raw: bytes
) -> Field:
    name = JOURNAL_FIELDS[key]
    if raw.startswith(b"["):
        if len(raw) > 4096:
            return Field(name, None, start, size, "unsupported_value")
        return Field(name, raw.decode("utf-8"), start, size, encoding="journal-json")
    if value is None:
        return Field(name, None, start, size, "unavailable_value")
    if key in ("__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP", "_UID"):
        high = 2**32 - 1 if key == "_UID" else 2**64 - 1
        if not UINT.fullmatch(value) or int(value) > high:
            return Field(name, None, start, size, "invalid_integer")
    if key == "_BOOT_ID" and not BOOT.fullmatch(value):
        return Field(name, None, start, size, "malformed_value")
    return Field(name, value, start, size)


def journal(raw: bytes, name: str) -> Parsed:
    reader = _Journal(raw)
    reader.space()
    reader.expect(b"{")
    reader.space()
    if reader.consume(b"}"):
        reader.space()
        if reader.at != len(raw):
            raise Malformed
        return Parsed(
            (Field("disposition", "no_admitted_fields", 0, len(raw)),),
            (0, len(raw)),
            "unsupported_syntax",
        )
    seen = set()
    fields = []
    problem = None
    for _ in range(32):
        key_at = reader.space()
        key = reader.string()
        key_size = reader.at - key_at
        if key in seen:
            raise Malformed
        seen.add(key)
        reader.space()
        reader.expect(b":")
        start = reader.space()
        value = None
        if reader.consume(b"["):
            reader.array()
        else:
            value = reader.scalar()
        size = reader.at - start
        if key in JOURNAL_FIELDS:
            fields.append(
                _journal_field(key, value, start, size, raw[start : reader.at])
            )
        elif problem is None:
            problem = key_at, key_size
        reader.space()
        if reader.consume(b"}"):
            reader.space()
            if reader.at != len(raw):
                raise Malformed
            if not fields:
                fields.append(Field("disposition", "no_admitted_fields", 0, len(raw)))
            return Parsed(tuple(fields), problem, "unsupported_syntax")
        reader.expect(b",")
    raise Malformed


def journal_result(raw: bytes, name: str) -> Parsed:
    code, flags = policy.RESULT.unpack(raw)
    return Parsed((Field("exit_code", code, 0, 4), Field("flags", flags, 4, 1)))
