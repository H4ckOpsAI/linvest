"""Bounded grammars for installed Linux observation format 1."""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TypeAlias

Value: TypeAlias = str | int | tuple[int, ...] | None


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    value: Value
    offset: int
    length: int
    issue: str | None = None
    encoding: str | None = None

    @property
    def wire_value(self) -> str | int | list[int] | None:
        return list(self.value) if isinstance(self.value, tuple) else self.value


class Malformed(ValueError):
    """The source record does not meet the installed grammar."""


@dataclass(frozen=True, slots=True)
class Parsed:
    fields: tuple[Field, ...]
    # The first record-level issue with supporting bytes, if any.
    problem: tuple[int, int] | None = None
    problem_code: str = "malformed_input"


PID_MAX = 2**31 - 1
ID_MAX = 2**32 - 1
TOKEN = re.compile(rb"[^ \t\n\r\v\f]+")
DECIMAL = re.compile(rb"[0-9]{1,20}")
STATES = frozenset(b"RSDZTtXxKWPI")
OS_KEYS = {
    b"ID": "os_id",
    b"ID_LIKE": "id_like",
    b"NAME": "name",
    b"PRETTY_NAME": "pretty_name",
    b"VERSION": "version",
    b"VERSION_ID": "version_id",
    b"VERSION_CODENAME": "version_codename",
    b"BUILD_ID": "build_id",
    b"VARIANT": "variant",
    b"VARIANT_ID": "variant_id",
    b"IMAGE_ID": "image_id",
    b"IMAGE_VERSION": "image_version",
}
STATUS_TEXT = {b"Name": "name"}
STATUS_NUMBERS = {
    b"Pid": ("pid", 1, PID_MAX),
    b"PPid": ("parent_pid", 0, PID_MAX),
    b"Tgid": ("thread_group_id", 1, PID_MAX),
    b"Threads": ("threads", 1, PID_MAX),
    b"NoNewPrivs": ("no_new_privs", 0, 1),
    b"Seccomp": ("seccomp", 0, 2),
    b"Seccomp_filters": ("seccomp_filters", 0, ID_MAX),
}
STATUS_LISTS = {
    b"NSpid": "namespace_pids",
    b"NStgid": "namespace_thread_group_ids",
    b"NSpgid": "namespace_process_group_ids",
    b"NSsid": "namespace_session_ids",
}
CREDENTIALS = {
    key: tuple(
        prefix + "_" + suffix for suffix in ("real", "effective", "saved", "filesystem")
    )
    for key, prefix in ((b"Uid", "uid"), (b"Gid", "gid"))
}
CAPABILITIES = {
    b"CapInh": "cap_inheritable",
    b"CapPrm": "cap_permitted",
    b"CapEff": "cap_effective",
    b"CapBnd": "cap_bounding",
    b"CapAmb": "cap_ambient",
}
STATUS_KEYS = {
    **{
        key: (name,)
        for key, name in (STATUS_TEXT | STATUS_LISTS | CAPABILITIES).items()
    },
    **{key: (spec[0],) for key, spec in STATUS_NUMBERS.items()},
    **CREDENTIALS,
    b"State": ("state", "state_description"),
}
STATUS_REQUIRED = (
    b"Name",
    b"State",
    b"Pid",
    b"PPid",
    b"Tgid",
    b"Uid",
    b"Gid",
    b"Threads",
)


def _issue(name: str, issue: str, raw: bytes = b"", offset: int = 0) -> Field:
    return Field(name, None, offset if raw else 0, len(raw), issue)


def _text(name: str, raw: bytes, offset: int, *, length: int | None = None) -> Field:
    span = len(raw) if length is None else length
    if b"\0" in raw:
        return Field(name, None, offset, span, "malformed_value")
    try:
        return Field(name, raw.decode("utf-8"), offset, span)
    except UnicodeDecodeError:
        # Latin-1 is a reversible byte mapping and keeps the character bound.
        return Field(name, raw.decode("latin-1"), offset, span, encoding="latin-1")


def _number(name: str, raw: bytes, offset: int, low: int, high: int) -> Field:
    if DECIMAL.fullmatch(raw) and low <= (number := int(raw)) <= high:
        return Field(name, number, offset, len(raw))
    return _issue(name, "invalid_integer" if raw else "absent", raw, offset)


def _single(field: Field) -> Parsed:
    return Parsed((field,))


def _scalar(raw: bytes, field: str, pattern: bytes, *, newline: bool = False) -> Parsed:
    token = raw.removesuffix(b"\n") if newline else raw
    if not re.fullmatch(pattern, token):
        raise Malformed
    return _single(_text(field, token, 0))


def release(raw: bytes, name: str) -> Parsed:
    return _scalar(raw, "release", rb"[^\x00-\x20\x7f]{1,64}", newline=True)


def arch(raw: bytes, name: str) -> Parsed:
    return _scalar(raw, "architecture", rb"[A-Za-z0-9_.-]{1,64}")


def uptime(raw: bytes, name: str) -> Parsed:
    match = re.fullmatch(
        rb"([0-9]{1,20}\.[0-9]{1,9})[ \t]+([0-9]{1,20}\.[0-9]{1,9})\n?", raw
    )
    if not match:
        raise Malformed
    return Parsed(
        tuple(
            _text(key, match[i], match.start(i))
            for i, key in enumerate(("uptime_seconds", "idle_seconds"), 1)
        )
    )


def scalar_number(field: str, low: int, high: int) -> Callable[[bytes, str], Parsed]:
    def parse(raw: bytes, name: str) -> Parsed:
        number = _number(field, raw, 0, low, high)
        if number.issue:
            raise Malformed
        return _single(number)

    return parse


def flags(raw: bytes, name: str) -> Parsed:
    if not DECIMAL.fullmatch(raw) or int(raw) >= 2**64:
        raise Malformed
    return _single(_text("flags", raw, 0))


def namespace(raw: bytes, name: str) -> Parsed:
    kind = (
        b"net"
        if name.endswith("net.after")
        else name.rsplit(".", 1)[-1].encode("ascii")
    )
    match = re.fullmatch(rb"(pid|net|mnt):\[([1-9][0-9]{0,9})\]", raw)
    if not match or match[1] != kind or int(match[2]) > ID_MAX:
        raise Malformed
    return Parsed(
        (
            _text("namespace_type", match[1], 0),
            _number("namespace_id", match[2], match.start(2), 1, ID_MAX),
        )
    )


def pid_entries(raw: bytes, name: str) -> Parsed:
    parts = raw.split(b"\n")
    if not 1 <= len(parts) <= 32 or len(set(parts)) != len(parts):
        raise Malformed
    if any(not re.fullmatch(rb"[1-9][0-9]{0,9}", part) for part in parts):
        raise Malformed
    return _single(
        Field("selected_pids", tuple(int(part) for part in parts), 0, len(raw))
    )


def stat_sample(raw: bytes, name: str) -> Parsed:
    # Kernel field 2 can contain whitespace, parentheses and embedded LFs.
    pid, opening, _ = raw.partition(b" (")
    end = raw.rfind(b") ")
    if (
        not opening
        or pid != name.partition("/")[0].encode("ascii")
        or end < len(pid) + 2
    ):
        raise Malformed
    at = end + 2
    tokens = list(TOKEN.finditer(raw, at))
    numeric = re.compile(rb"-?[0-9]{1,20}")
    if (
        len(tokens) < 20
        or not re.fullmatch(rb"[A-Za-z]", tokens[0][0])
        or any(not numeric.fullmatch(token[0]) for token in tokens[1:19] + tokens[20:])
        or b"\0" in raw
    ):
        raise Malformed
    comm_at = len(pid) + 2
    fields = [
        _number("pid", pid, 0, 1, PID_MAX),
        _text("comm", raw[comm_at:end], comm_at, length=end - comm_at)
        if end > comm_at
        else Field("comm", "", comm_at - 1, 2),
    ]
    state = tokens[0]
    fields.append(
        _text("state", state[0], state.start())
        if state[0][0] in STATES
        else _issue("state", "unsupported_value", state[0], state.start())
    )
    for key, token in zip(
        ("parent_pid", "process_group_id", "session_id"), tokens[1:4], strict=True
    ):
        fields.append(_number(key, token[0], token.start(), 0, PID_MAX))
    ticks = tokens[19]
    fields.append(
        _text("start_ticks", ticks[0], ticks.start())
        if ticks.end() < len(raw)
        and re.fullmatch(rb"(?:0|[1-9][0-9]{0,19})", ticks[0])
        and int(ticks[0]) < 2**64
        else _issue(
            "start_ticks",
            "malformed_value" if ticks.end() == len(raw) else "invalid_integer",
            ticks[0],
            ticks.start(),
        )
    )
    return Parsed(tuple(fields))


def comm(raw: bytes, name: str) -> Parsed:
    if not raw.endswith(b"\n"):
        raise Malformed
    token = raw[:-1]
    return _single(_text("comm", token, 0, length=len(token) or 1))


def executable(raw: bytes, name: str) -> Parsed:
    fields = [_text("target", raw, 0)]
    marker = b" (deleted)"
    if raw.endswith(marker):
        fields.append(_text("deleted_marker", marker, len(raw) - len(marker)))
    return Parsed(tuple(fields))


def _lines(raw: bytes) -> Iterator[tuple[int, bytes]]:
    start = 0
    while start < len(raw):
        end = raw.find(b"\n", start)
        if end < 0:
            yield start, raw[start:]
            break
        yield start, raw[start:end]
        start = end + 1


def _os_value(raw: bytes) -> bytes:
    # One assignment value. No concatenation, continuations, expansions or commands.
    if not raw:
        return raw
    quote = raw[0] if raw[0] in (34, 39) else None
    if quote is not None:
        if len(raw) < 2 or raw[-1] != quote:
            raise Malformed
        raw = raw[1:-1]
    value = bytearray()
    i = 0
    while i < len(raw):
        byte = raw[i]
        i += 1
        if byte < 32 or byte == 127 or byte == quote:
            raise Malformed
        if quote != 39 and byte == 92:
            if i == len(raw):
                raise Malformed
            if quote == 34 and raw[i] not in b'"\\$`':
                value.append(byte)
                continue
            byte = raw[i]
            i += 1
            if byte < 32 or byte == 127:
                raise Malformed
        elif (
            quote != 39
            and byte in b"$`"
            or (
                quote is None
                and byte
                not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/+:^~"
            )
        ):
            raise Malformed
        value.append(byte)
    return bytes(value)


def distribution(raw: bytes, name: str) -> Parsed:
    fields: dict[bytes, Field] = {}
    problem = None
    for at, line in _lines(raw):
        if not line.strip(b" \t") or line.lstrip(b" \t").startswith(b"#"):
            continue
        match = re.fullmatch(rb"([A-Z][A-Z0-9_]*)=(.*)", line)
        if not match:
            problem = problem or (at, len(line))
            continue
        key = match[1]
        if key not in OS_KEYS:
            try:
                _os_value(match[2]).decode("utf-8")
            except (Malformed, UnicodeDecodeError):
                problem = problem or (at, len(line))
            continue
        label = OS_KEYS[key]
        if key in fields:
            fields[key] = _issue(label, "duplicate_field", line, at)
            continue
        token = match[2]
        try:
            value = _os_value(token)
            value.decode("utf-8")
            if key in (b"ID", b"VARIANT_ID", b"IMAGE_ID") and not re.fullmatch(
                rb"[a-z0-9._-]+", value
            ):
                raise Malformed
            if key in (
                b"VERSION_ID",
                b"VERSION_CODENAME",
                b"IMAGE_VERSION",
            ) and not re.fullmatch(rb"[a-zA-Z0-9._~^+-]+", value):
                raise Malformed
            if key == b"ID_LIKE" and not re.fullmatch(
                rb"[a-z0-9._-]+(?: +[a-z0-9._-]+)*", value
            ):
                raise Malformed
        except (Malformed, UnicodeDecodeError):
            fields[key] = (
                _issue(label, "malformed_value", token, at + match.start(2))
                if token
                else _issue(label, "malformed_value", b"=", at + match.start(2) - 1)
            )
        else:
            fields[key] = (
                _text(label, value, at + match.start(2), length=len(token))
                if token
                else _text(label, value, at + match.start(2) - 1, length=1)
            )
    return Parsed(tuple(fields.values()), problem)


def _status_values(key: bytes, token: bytes, offset: int) -> tuple[Field, ...]:
    labels = STATUS_KEYS[key]
    label = labels[0]
    if not token:
        if key == b"Name":
            return (Field("name", "", offset - 1, 1),)
        return tuple(_issue(item, "absent") for item in labels)
    if key in STATUS_NUMBERS:
        _, low, high = STATUS_NUMBERS[key]
        return (_number(label, token, offset, low, high),)
    if key in CREDENTIALS:
        parts = list(TOKEN.finditer(token))
        if len(parts) != 4:
            return tuple(
                _issue(item, "malformed_value", token, offset) for item in labels
            )
        return tuple(
            _number(item, part[0], offset + part.start(), 0, ID_MAX)
            for item, part in zip(labels, parts, strict=True)
        )
    if key in STATUS_LISTS:
        ids = re.split(rb"[ \t]+", token)
        low = 1 if key in (b"NSpid", b"NStgid") else 0
        if len(ids) <= 32 and all(
            DECIMAL.fullmatch(p) and low <= int(p) <= PID_MAX for p in ids
        ):
            return (Field(label, tuple(map(int, ids)), offset, len(token)),)
        return (_issue(label, "invalid_integer", token, offset),)
    if key in CAPABILITIES and not re.fullmatch(rb"[0-9a-fA-F]{1,16}", token):
        return (_issue(label, "malformed_value", token, offset),)
    if key == b"State":
        match = re.fullmatch(rb"([A-Za-z])(?:[ \t]+\(([^()\x00]+)\))?", token)
        if not match or match[1][0] not in STATES:
            return (_issue(label, "unsupported_value", token, offset),)
        fields = [_text("state", match[1], offset)]
        if match[2] is not None:
            fields.append(_text("state_description", match[2], offset + match.start(2)))
        return tuple(fields)
    return (_text(label, token, offset),)


def status(raw: bytes, name: str) -> Parsed:
    fields: dict[bytes, tuple[Field, ...]] = {}
    problem = None
    for at, line in _lines(raw):
        match = re.fullmatch(rb"([A-Za-z][A-Za-z0-9_]*):[ \t]*(.*)", line)
        if not match:
            if line:
                problem = problem or (at, len(line))
            continue
        key = match[1]
        if key not in STATUS_KEYS:
            continue
        if key in fields:
            fields[key] = tuple(
                _issue(item, "duplicate_field", line, at) for item in STATUS_KEYS[key]
            )
            continue
        token = match[2] if key == b"Name" else match[2].rstrip(b" \t")
        # Kernel status uses exactly one tab before the rendered Name; retain
        # spaces or further tabs that are part of the name.
        offset = match.start(2)
        if key == b"Name" and line.startswith(b"Name:\t"):
            offset = len(b"Name:\t")
            token = line[offset:]
        fields[key] = _status_values(key, token, at + offset)
    if not fields:
        return Parsed((), problem)
    for key in STATUS_REQUIRED:
        if key not in fields:
            labels = ("state",) if key == b"State" else STATUS_KEYS[key]
            fields[key] = tuple(_issue(item, "absent") for item in labels)
    return Parsed(tuple(field for group in fields.values() for field in group), problem)


def mountinfo(raw: bytes, name: str) -> Parsed:
    parts = list(TOKEN.finditer(raw))
    if b"\0" in raw or len(parts) < 10:
        raise Malformed
    separator = len(parts) - 4
    if (
        parts[separator][0] != b"-"
        or parts[4][0] != b"/proc"
        or not re.fullmatch(rb"[0-9]{1,10}:[0-9]{1,10}", parts[2][0])
    ):
        raise Malformed
    fields = [
        _number(key, parts[i][0], parts[i].start(), 1, PID_MAX)
        for i, key in enumerate(("mount_id", "parent_mount_id"))
    ]
    for i, key in (
        (2, "device"),
        (3, "root"),
        (4, "mount_point"),
        (5, "mount_options"),
        (separator + 1, "filesystem"),
        (separator + 2, "mount_source"),
        (separator + 3, "super_options"),
    ):
        fields.append(_text(key, parts[i][0], parts[i].start()))
    # Visibility options are literal mount declarations. Their effective
    # effect on this worker is outside this grammar.
    options = {"hidepid": "hidepid", "subset": "subset", "gid": "visibility_gid"}
    token = parts[-1]
    seen: dict[str, Field] = {}
    offset = token.start()
    for option in token[0].split(b","):
        option_key, equals, value = option.partition(b"=")
        option_name = (
            options.get(option_key.decode("ascii")) if option_key.isascii() else None
        )
        if option_name:
            if option_name in seen:
                seen[option_name] = _issue(
                    option_name, "duplicate_field", option, offset
                )
            elif not equals or not value:
                seen[option_name] = _issue(
                    option_name, "malformed_value", option, offset
                )
            elif option_name == "visibility_gid":
                seen[option_name] = _number(
                    option_name, value, offset + len(option_key) + 1, 0, ID_MAX
                )
            else:
                seen[option_name] = _text(
                    option_name, value, offset + len(option_key) + 1
                )
        offset += len(option) + 1
    return Parsed(tuple(fields) + tuple(seen.values()))
