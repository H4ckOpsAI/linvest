"""Lexical projections of the installed M09-C system configuration sources."""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from . import system_policy as policy
from .contract import Rejected
from .normal_linux import ID_MAX, Field, Malformed, Parsed, _issue, _number, _text
from .normal_sources import Extent, SourceRecord

RECORD_BYTES = 4096
HSPACE = b" \t"
TOKEN = rb"[^ \t\r\n]+"
NAME = rb"[^:\x00-\x20\x7f]+"
SECTION = re.compile(rb"\[([A-Za-z][A-Za-z0-9]*)\]")
SSH_KEY = re.compile(rb"[A-Za-z][A-Za-z0-9]*")
SUDO_INCLUDE = re.compile(rb"[#@](?:include|includedir)(?=[ \t])")
SUDO_UID = re.compile(rb"#[0-9]+(?=$|[ \t,):])")


def _columns(raw: bytes) -> Iterator[tuple[bytes, int]]:
    offset = 0
    for token in raw.split(b":"):
        yield token, offset
        offset += len(token) + 1


def _colon(raw: bytes, size: int) -> list[tuple[bytes, int]]:
    parts = list(_columns(raw))
    if (
        len(parts) != size
        or b"\0" in raw
        or not re.fullmatch(NAME, parts[0][0])
        or not policy.MARKER.fullmatch(parts[1][0])
    ):
        raise Malformed
    return parts


def _id(name: str, raw: bytes, at: int) -> Field:
    if len(raw) > 10:
        return _issue(name, "invalid_integer", raw, at)
    return _number(name, raw, at, 0, ID_MAX)


def account(raw: bytes, name: str) -> Parsed:
    parts = _colon(raw, 7)
    return Parsed(
        (
            _text("name", *parts[0]),
            _id("uid", *parts[2]),
            _id("gid", *parts[3]),
            *(
                _text(key, *parts[i])
                for i, key in enumerate(("gecos", "home", "shell"), 4)
                if parts[i][0]
            ),
        )
    )


def group(raw: bytes, name: str) -> Parsed:
    parts = _colon(raw, 4)
    members, at = parts[3]
    if members and not all(
        re.fullmatch(rb"[^,:\x00-\x20\x7f]+", member) for member in members.split(b",")
    ):
        raise Malformed
    return Parsed(
        (
            _text("name", *parts[0]),
            _id("gid", *parts[2]),
            *((_text("members", members, at),) if members else ()),
        )
    )


def field(name: str, token: re.Match[bytes], group: int = 0, at: int = 0) -> Field:
    return _text(name, token[group], at + token.start(group))


def _part(name: str, raw: bytes, start: int, end: int) -> Field:
    value = raw[start:end]
    return _text(
        name, value.strip(HSPACE), start + len(value) - len(value.lstrip(HSPACE))
    )


def nss(raw: bytes, name: str) -> Parsed:
    visible = raw.split(b"#", 1)[0].rstrip(HSPACE)
    match = re.fullmatch(rb"[ \t]*([A-Za-z][A-Za-z0-9_-]*)[ \t]*:[ \t]*(.*)", visible)
    if match is None:
        raise Malformed
    specification = match[2]
    fields = [field("database", match, 1)]
    if not specification:
        return Parsed(tuple(fields))
    fields.append(field("services", match, 2))
    service = rb"[A-Za-z0-9_][A-Za-z0-9_.-]*"
    action = rb"!?[A-Za-z]+[ \t]*=[ \t]*[A-Za-z]+"
    lexer = re.compile(
        service + rb"|\[[ \t]*" + action + rb"(?:[ \t]+" + action + rb")*[ \t]*\]"
    )
    pos = 0
    previous_service = False
    while pos < len(specification):
        item = lexer.match(specification, pos)
        if item is None or (
            item.end() < len(specification) and specification[item.end()] not in HSPACE
        ):
            return Parsed(
                tuple(fields), (match.start(2) + pos, len(specification) - pos)
            )
        if item[0].startswith(b"["):
            if not previous_service or any(
                state.lower() not in (b"success", b"notfound", b"unavail", b"tryagain")
                or decision.lower() not in (b"return", b"continue", b"merge")
                for state, decision in re.findall(
                    rb"([A-Za-z]+)[ \t]*=[ \t]*([A-Za-z]+)", item[0]
                )
            ):
                return Parsed(
                    tuple(fields),
                    (match.start(2) + pos, len(item[0])),
                    "unsupported_syntax",
                )
        else:
            previous_service = True
        pos = len(specification) - len(specification[item.end() :].lstrip(HSPACE))
    return Parsed(tuple(fields))


SUDO_TAG = rb"(?:NO)?(?:PASSWD|EXEC|INTERCEPT|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW)"
SUDO_RESTRICTION = rb"(?:CWD|CHROOT|TIMEOUT|NOTBEFORE|NOTAFTER|ROLE|TYPE|APPARMOR_PROFILE|PRIVS|LIMITPRIVS)=[^ \t]+"
SUDO_ALIAS = rb"(?:User|Runas|Host|Cmnd)_Alias"
SUDO_HEAD = re.compile(
    rb"[ \t]*("
    + SUDO_ALIAS
    + rb"|Defaults(?=[ \t:>@!])|[#@]include(?:dir)?)(?=[ \t:>@!])"
)
# The token already includes literal negation. A separate optional "!" would
# introduce redundant ways to match each member of a selector list.
SUDO_SELECTORS = rb"[^ \t,=():]+(?:[ \t]*,[ \t]*[^ \t,=():]+)*"
SUDO_RULE = re.compile(
    rb"[ \t]*(" + SUDO_SELECTORS + rb")[ \t]+(" + SUDO_SELECTORS + rb")[ \t]*="
)
SUDO_RUNAS = re.compile(rb"[ \t]*\(([^()]*)\)")
SUDO_SCOPED_UID = re.compile(
    rb"[ \t]*(?:(?:User|Runas)_Alias[ \t]+[A-Z][A-Z0-9_]*[ \t]*=|Defaults[:>])[ \t]*("
    + SUDO_SELECTORS
    + rb")"
)
SUDO_UID_CONTINUATION = re.compile(rb"#[0-9]+[ \t]+\\(?:\n|$)")


def _sudo_hash(raw: bytes, at: int, start: int) -> bool:
    """Recognize a hash in an include keyword or a supported selector slot."""
    if at == start and SUDO_INCLUDE.match(raw, at):
        return True
    bound = min(len(raw), RECORD_BYTES)
    if not SUDO_UID.match(raw, at, bound) or (at and raw[at - 1] not in b" \t,(%!:>"):
        return False
    if at == start and SUDO_UID_CONTINUATION.match(raw, at, bound):
        return True
    if scoped := SUDO_SCOPED_UID.match(raw, 0, bound):
        return scoped.start(1) <= at < scoped.end(1)
    rule = SUDO_RULE.match(raw, 0, bound)
    if rule is None:
        return False
    if rule.start(1) <= at < rule.end(1):
        return True
    runas = SUDO_RUNAS.match(raw, rule.end(), bound)
    return runas is not None and runas.start(1) <= at < runas.end(1)


def _scan(
    raw: bytes, *, sudo: bool, quoted: bool = False, marks: dict[int, int] | None = None
) -> tuple[int, bool, bool]:
    escaped = False
    start = len(raw) - len(raw.lstrip(HSPACE))
    for at, char in enumerate(raw):
        if escaped:
            escaped = False
        elif char == 92:
            escaped = True
        elif quoted:
            if char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char == 35 and not (sudo and _sudo_hash(raw, at, start)):
            return at, False, False
        elif marks is not None and char in b"=():\n":
            marks[at] = char
    return len(raw), quoted, escaped


def _lex(raw: bytes, *, sudo: bool) -> tuple[int, dict[int, int]]:
    """Return the comment boundary and unquoted, unescaped punctuation."""
    if b"\0" in raw:
        raise Malformed
    marks: dict[int, int] = {}
    end, quoted, escaped = _scan(raw, sudo=sudo, marks=marks)
    if quoted or escaped:
        raise Malformed
    return end, marks


def _sudo_partial(fields: tuple[Field, ...], raw: bytes) -> Parsed:
    return Parsed(fields, (0, len(raw)), "unsupported_syntax")


def sudoers(raw: bytes, name: str) -> Parsed:
    try:
        end, marks = _lex(raw, sudo=True)
    except Malformed:
        if b"\0" in raw or b"\\\n" not in raw:
            raise
        return _sudo_partial((Field("declaration", "continued", 0, len(raw)),), raw)
    head = SUDO_HEAD.match(raw, 0, end)
    if head:
        word = head[1]
        category = (
            b"defaults"
            if word == b"Defaults"
            else word[1:]
            if word[:1] in (b"#", b"@")
            else b"alias"
        )
        head_fields = (
            Field("declaration", category.decode(), head.start(1), len(word)),
        )
        body = _part("body", raw, head.end(), end)
        if b"\n" in raw or not body.length:
            return _sudo_partial(head_fields, raw)
        if category in (b"include", b"includedir"):
            return Parsed(
                (*head_fields, body), (body.offset, body.length), "unresolved_include"
            )
        if category == b"alias":
            alias = re.fullmatch(
                rb"[ \t]*([A-Z][A-Z0-9_]*)[ \t]*=[ \t]*(\S.*)",
                raw[head.end() : end].rstrip(HSPACE),
            )
            if alias and not any(char == 58 for char in marks.values()):
                return Parsed(
                    (
                        *head_fields,
                        field("alias_type", head, 1),
                        field("alias", alias, 1, head.end()),
                        field("body", alias, 2, head.end()),
                    )
                )
            return _sudo_partial((*head_fields, body), raw)
        return Parsed((*head_fields, body))
    rule = SUDO_RULE.match(raw, 0, end)
    if rule is None:
        return _sudo_partial(
            (Field("declaration", "unresolved", 0, end or len(raw)),), raw
        )
    fields = [
        Field("declaration", "rule", rule.start(1), rule.end() - rule.start(1)),
        field("users", rule, 1),
        field("hosts", rule, 2),
    ]
    at = rule.end()
    if b"\n" in raw or any(c in rule[0] for c in (b"\\", b'"')):
        return _sudo_partial(tuple(fields), raw)
    runas = SUDO_RUNAS.match(raw, at, end)
    if runas and runas.end(1) in marks:
        fields.append(_part("run_as", raw, at, runas.end()))
        at = runas.end()
    restrictions = re.compile(
        rb"[ \t]*(?:(?:" + SUDO_TAG + rb")[ \t]*:|" + SUDO_RESTRICTION + rb")"
    )
    start = at
    while item := restrictions.match(raw, at, end):
        at = item.end()
    if at != start:
        fields.append(_part("modifiers", raw, start, at))
    command = _part("command", raw, at, end)
    # A single command/list with lexical negation is admitted. Compound host
    # clauses and per-command run-as/tag changes stay unresolved.
    if not command.length or any(
        char in (58, 61, 40, 41) or char == 44 and b":" in raw[pos:end]
        for pos, char in marks.items()
        if at <= pos < end
    ):
        return _sudo_partial(tuple(fields), raw)
    fields.append(command)
    return Parsed(tuple(fields))


CRON_ASSIGN = re.compile(rb"[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)")
CRON_AT = rb"@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)"
CRON_ATOM = rb"(?:[0-9]{1,2}|[A-Za-z]{3}|\*)"
CRON_TERM = CRON_ATOM + rb"(?:-" + CRON_ATOM + rb")?(?:/[0-9]{1,3})?"
CRON_SLOT = CRON_TERM + rb"(?:," + CRON_TERM + rb")*"
CRON_SCHEDULE = rb"(" + CRON_AT + rb"|" + rb"[ \t]+".join([CRON_SLOT] * 5) + rb")"
CRON_SYSTEM = re.compile(
    rb"[ \t]*" + CRON_SCHEDULE + rb"[ \t]+(" + NAME + rb")[ \t]+(.+)"
)
CRON_USER = re.compile(rb"[ \t]*" + CRON_SCHEDULE + rb"[ \t]+(.+)")
ANACRON = re.compile(
    rb"[ \t]*(@monthly|[0-9]{1,10})[ \t]+([0-9]{1,10})[ \t]+(" + NAME + rb")[ \t]+(.+)"
)


def cron(raw: bytes, name: str) -> Parsed:
    if b"\0" in raw:
        raise Malformed
    assignment = CRON_ASSIGN.fullmatch(raw)
    if assignment:
        key = field("environment_name", assignment, 1)
        if assignment[1] in (
            b"SHELL",
            b"PATH",
            b"TZ",
            b"CRON_TZ",
            b"RANDOM_DELAY",
            b"START_HOURS_RANGE",
        ):
            value = (
                field("environment_value", assignment, 2)
                if assignment[2]
                else Field(
                    "environment_value",
                    "",
                    assignment.end(1),
                    assignment.end(2) - assignment.end(1),
                )
            )
            return Parsed((key, value))
        return Parsed((key,))
    if name == "/etc/anacrontab":
        job = ANACRON.fullmatch(raw)
        if job is None:
            raise Malformed
        return Parsed(
            (
                field("period", job, 1),
                field("delay", job, 2),
                field("job", job, 3),
                field("command", job, 4),
            )
        )
    user_spool = name.startswith("/var/spool/cron")
    schedule = (CRON_USER if user_spool else CRON_SYSTEM).fullmatch(raw)
    if schedule is None:
        raise Malformed
    fields: tuple[Field, ...] = (field("schedule", schedule, 1),)
    if not user_spool:
        fields += (field("user", schedule, 2),)
    command = field("command", schedule, 2 if user_spool else 3)
    if not schedule[1].startswith(b"@") and not _valid_schedule(schedule[1]):
        time = fields[0]
        return Parsed((*fields, command), (time.offset, time.length))
    return Parsed((*fields, command))


_MONTH_NAMES = b"jan feb mar apr may jun jul aug sep oct nov dec".split()
_DAY_NAMES = b"sun mon tue wed thu fri sat".split()
_SLOTS: tuple[tuple[int, int, list[bytes]], ...] = (
    (0, 59, []),
    (0, 23, []),
    (1, 31, []),
    (1, 12, _MONTH_NAMES),
    (0, 7, _DAY_NAMES),
)


def _valid_schedule(raw: bytes) -> bool:
    for token, (low, high, names) in zip(raw.split(), _SLOTS, strict=True):
        for expression in token.lower().split(b","):
            interval, _, step = expression.partition(b"/")
            first, separator, last = interval.partition(b"-")
            if step and (not int(step) or not separator and interval != b"*"):
                return False
            if interval == b"*":
                continue
            bounds = (first, last) if separator else (first,)
            values = []
            for bound in bounds:
                if bound.isdigit() and low <= int(bound) <= high:
                    values.append(int(bound))
                elif bound in names:
                    values.append(low + names.index(bound))
                else:
                    return False
            if values != sorted(values):
                return False
    return True


UNIT_KEYS = {
    b"Unit": frozenset(
        b"Description Documentation Requires Wants After Before Requisite BindsTo PartOf Conflicts OnFailure ConditionPathExists AssertPathExists".split()
    ),
    b"Service": frozenset(
        b"ExecStart ExecStartPre ExecStartPost ExecReload ExecStop ExecStopPost ExecCondition User Group SupplementaryGroups WorkingDirectory Restart RestartSec Type RemainAfterExit".split()
    ),
    b"Timer": frozenset(
        b"OnCalendar OnActiveSec OnBootSec OnStartupSec OnUnitActiveSec OnUnitInactiveSec OnClockChange OnTimezoneChange AccuracySec RandomizedDelaySec Persistent WakeSystem Unit".split()
    ),
    b"Install": frozenset(
        b"WantedBy RequiredBy UpheldBy Alias Also DefaultInstance".split()
    ),
}
UNIT_PRIVATE = frozenset(
    b"Environment EnvironmentFile PassEnvironment UnsetEnvironment LoadCredential LoadCredentialEncrypted SetCredential SetCredentialEncrypted ImportCredential".split()
)
UNIT_DIRECTIVE = re.compile(rb"[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*=(.*)", re.DOTALL)


def unit(raw: bytes, section: str) -> Parsed:
    if b"\0" in raw:
        raise Malformed
    header = SECTION.fullmatch(raw.strip(HSPACE))
    if header:
        value = field("section", header, 1, len(raw) - len(raw.lstrip(HSPACE)))
        return Parsed(
            (value,),
            None if header[1] in UNIT_KEYS else (value.offset, value.length),
            "unsupported_syntax",
        )
    match = UNIT_DIRECTIVE.fullmatch(raw)
    if match is None:
        raise Malformed
    key = field("directive", match, 1)
    section_keys = UNIT_KEYS.get(section.encode("ascii"), frozenset())
    if section == "Service" and match[1] in UNIT_PRIVATE:
        return Parsed(
            (key,), (0, len(raw)) if b"\n" in raw else None, "unsupported_syntax"
        )
    if match[1] not in section_keys or b"\n" in raw:
        return Parsed((key,), (0, len(raw)), "unsupported_syntax")
    value = (
        field("value", match, 2)
        if match[2]
        else Field("value", "", match.end(1), match.end(2) - match.end(1))
    )
    return Parsed((key, value))


SSH_KEYS = frozenset(
    b"authenticationmethods permitrootlogin passwordauthentication pubkeyauthentication kbdinteractiveauthentication challengeresponseauthentication hostbasedauthentication gssapiauthentication kerberosauthentication permitemptypasswords usepam allowusers denyusers allowgroups denygroups port listenaddress addressfamily authorizedkeysfile authorizedkeyscommand authorizedkeyscommanduser trustedusercakeys pubkeyacceptedalgorithms include match".split()
)
SSH_DIRECTIVE = re.compile(
    rb"[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*(?:=[ \t]*|[ \t]+)(\S.*)"
)


def ssh(raw: bytes, name: str) -> Parsed:
    end, _ = _lex(raw, sudo=False)
    match = SSH_DIRECTIVE.fullmatch(raw[:end].rstrip(HSPACE))
    if match is None:
        raise Malformed
    key = field("directive", match, 1)
    canonical = match[1].lower()
    value = field("value", match, 2)
    if canonical not in SSH_KEYS:
        return Parsed((key,), (0, end), "unsupported_syntax")
    if canonical == b"include":
        return Parsed((key, value), (value.offset, value.length), "unresolved_include")
    if canonical == b"match" and not re.match(
        rb"(?i)(?:all|invalid-user|user|group|host|localaddress|localport|rdomain|address|localnetwork)(?:[ \t]|$)",
        match[2],
    ):
        return Parsed((key, value), (value.offset, value.length), "unsupported_syntax")
    return Parsed((key, value))


def sampled_mode(raw: bytes, name: str) -> Parsed:
    mode = policy.STAMP.unpack(raw)[2]
    return Parsed((Field("sampled_mode", mode, 16, 4),))


def link(raw: bytes, name: str) -> Parsed:
    return Parsed((_text("target", raw, 0),))


def metadata_span(record: SourceRecord) -> Extent:
    if record.filesystem is None or record.filesystem.before is None:
        raise Rejected("normalization.source")
    return Extent(
        record.payload.artifact_id,
        record.filesystem.offset + policy.METADATA.size,
        policy.STAMP.size,
    )


@dataclass(frozen=True, slots=True)
class Line:
    start: int
    stop: int
    code: str = ""
    context: Extent | None = None
    name: str = ""


def lines(data: bytes, record: SourceRecord, kind: str) -> Iterator[Line]:
    span = record.payload
    start = span.offset
    end = start + span.length
    context = None
    section = ""
    prefix = bool(
        record.file_offset
        and record.open_size is not None
        and record.file_offset == max(0, record.open_size - policy.LOG_BYTES)
    )
    uncertain = record.reason not in ("", "malformed_input") or (
        record.open_size is not None
        and (record.file_offset or 0) + span.length < record.open_size
    )
    journal = kind == "journal.entry"
    auth = kind == "authentication.file"
    while start < end:
        stop = data.find(b"\n", start, end)
        if stop == -1:
            stop = end
        # Never project a physical continuation as an independent declaration.
        if kind == "sudo.declaration":
            stop = _sudo_logical_end(data, start, stop, end)
        elif kind == "systemd.declaration":
            stop = _logical_end(data, start, stop, end)
        size = stop - start
        if prefix or stop == end and (uncertain or journal or auth):
            yield Line(start, max(start + 1, stop), "incomplete_line")
        elif size > (24576 if journal else RECORD_BYTES):
            if kind in ("ssh.declaration", "systemd.declaration"):
                initial = data[start : start + 64].lstrip(HSPACE)
                if initial.startswith(b"[") or _match_word(initial):
                    context = Extent(span.artifact_id, start, size)
                    section = ""
            yield Line(start, stop, "record_byte_limit")
        else:
            candidate = data[start:stop].lstrip(HSPACE)
            comment = candidate.startswith(b"#") and not (
                kind == "sudo.declaration" and _sudo_hash(candidate, 0, 0)
            )
            if not candidate or (
                not (auth or journal)
                and (
                    comment
                    or kind == "systemd.declaration"
                    and candidate.startswith(b";")
                )
            ):
                code = (
                    "malformed_input"
                    if kind in ("sudo.declaration", "ssh.declaration")
                    and b"\0" in candidate
                    else "table_header"
                )
                yield Line(start, max(start + 1, stop), code)
            else:
                header = kind == "ssh.declaration" and _match_word(candidate)
                unit_header = kind == "systemd.declaration" and candidate.startswith(
                    b"["
                )
                yield Line(
                    start,
                    stop,
                    context=None if header or unit_header else context,
                    name=section if kind == "systemd.declaration" else record.name,
                )
                if header or unit_header:
                    context = Extent(span.artifact_id, start, size)
                    match = (
                        SECTION.fullmatch(candidate.rstrip(HSPACE))
                        if unit_header
                        else None
                    )
                    section = match[1].decode("ascii") if match else ""
        start = stop + 1
        prefix = False


def _sudo_logical_end(data: bytes, start: int, stop: int, end: int) -> int:
    quoted = False
    while stop < end and stop > start and data[stop - 1] == 92:
        _, quoted, escaped = _scan(data[start:stop], sudo=True, quoted=quoted)
        if not escaped:
            break
        start = stop + 1
        following = data.find(b"\n", start, end)
        stop = end if following == -1 else following
    return stop


def _logical_end(data: bytes, start: int, stop: int, end: int) -> int:
    def comment(left: int, right: int) -> bool:
        return data[left:right].lstrip(HSPACE).startswith((b"#", b";"))

    if comment(start, stop):
        return stop
    while stop < end and stop > start and data[stop - 1] == 92:
        while True:
            at = stop + 1
            following = data.find(b"\n", at, end)
            stop = end if following == -1 else following
            if stop == end or not comment(at, stop):
                break
    return stop


def _match_word(raw: bytes) -> bool:
    return raw[:5].lower() == b"match" and (len(raw) == 5 or raw[5] in b" \t=")
