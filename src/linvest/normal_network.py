"""Network grammars for the installed Linux x86-64 observation transport."""

import re
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address

from .live_sources import FD_LIMIT, HEADER
from .normal_linux import Field, Malformed, Parsed, _text
from .normal_sources import Extent, SourceRecord

RECORD_BYTES = 512
UNIX_PATH_BYTES = 108
FD_MAX = 2**31 - 1
FD_NUMBER = r"(?:0|[1-9][0-9]{0,9})"
FD_SELECTOR = re.compile(r"fd\.(" + FD_NUMBER + r")")
FD_FRAME = re.compile(r"[1-9][0-9]{0,9}/(?:fd\.entries|fd\." + FD_NUMBER + r")")
TABLE_HEADER = "table_header"

TCP_STATES = dict(
    enumerate(
        (
            "established",
            "syn_sent",
            "syn_recv",
            "fin_wait1",
            "fin_wait2",
            "time_wait",
            "close",
            "close_wait",
            "last_ack",
            "listen",
            "closing",
            "new_syn_recv",
        ),
        1,
    )
)
UDP_STATES = {1: "connected", 7: "unconnected"}
UNIX_TYPES = {1: "stream", 2: "datagram", 5: "seqpacket"}
UNIX_STATES = {
    0: "free",
    1: "unconnected",
    2: "connecting",
    3: "connected",
    4: "disconnecting",
}

_INET_HEADER = b"st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode".split()
_UNIX_HEADER = b"Num RefCount Protocol Flags Type St Inode Path".split()
_HSPACE = re.compile(rb"[ \t]+")
_TOKEN = re.compile(rb"[^ \t]+")
_DECIMAL = re.compile(rb"[0-9]{1,20}")
_HEX = rb"[0-9A-Fa-f]"
_SUFFIX_TOKEN = re.compile(rb"(?:-?[0-9]{1,20}|[0-9A-Fa-f]{1,16}|\(null\))")
_TIMER = re.compile(_HEX + rb"{2}:" + _HEX + rb"{8,16}")
_UNIX_PREFIX = re.compile(
    rb"[ \t]*" + _HEX + rb"{8,16}:[ \t]+"
    rb"(" + _HEX + rb"{8})[ \t]+00000000[ \t]+"
    rb"(" + _HEX + rb"{8})[ \t]+"
    rb"(" + _HEX + rb"{4})[ \t]+"
    rb"(" + _HEX + rb"{2})[ \t]+([0-9]{1,20})(?=[ \t]|$)"
)
_SOCKET_LINK = re.compile(rb"socket:\[([1-9][0-9]{0,19})\]")


def _header(raw: bytes, selector: str) -> bool:
    columns = _HSPACE.split(raw.strip(b" \t"))
    if selector == "unix":
        return columns == _UNIX_HEADER
    if (
        len(columns) < 12
        or columns[:2] != [b"sl", b"local_address"]
        or columns[2] not in (b"rem_address", b"remote_address")
        or columns[3:12] != _INET_HEADER
    ):
        return False
    suffix = columns[12:]
    return not suffix or (
        selector.startswith("udp") and suffix == [b"ref", b"pointer", b"drops"]
    )


def _unix_continuation(
    data: bytes, start: int, newline: int, end: int, restricted: bool
) -> int:
    """Find the last supported endpoint of a possible LF-bearing address."""
    prefix = _UNIX_PREFIX.match(data, start, min(newline, start + RECORD_BYTES))
    if (
        prefix is None
        or prefix.end() == newline
        or data[prefix.end()] not in b" \t"
        or int(prefix[5]) >= 2**64
    ):
        return -1
    address = prefix.end() + 1
    limit = min(end, address + UNIX_PATH_BYTES + 1)
    # The renderer substitutes @ for every NUL. An observed NUL prevents
    # any legal address from crossing it, even inside the length bound.
    nul = data.find(b"\0", address, limit)
    if nul >= 0:
        limit = nul
    if restricted and limit == end and end <= address + UNIX_PATH_BYTES:
        return end
    return data.rfind(b"\n", newline + 1, limit)


def table_records(
    data: bytes, start: int, end: int, selector: str, reason: str
) -> Iterable[tuple[int, int, str]]:
    """Classify only LF-delimited records in a verified table's byte extent."""
    newline = data.find(b"\n", start, end)
    if newline < 0:
        yield start, end, "incomplete_line" if reason else "malformed_input"
        return
    if newline - start > RECORD_BYTES:
        code = "record_byte_limit"
    elif not _header(data[start:newline], selector):
        code = "malformed_input"
    else:
        code = TABLE_HEADER
    yield start, max(start + 1, newline), code
    start = newline + 1
    if code != TABLE_HEADER:
        # The suffix lacks a supported column declaration.
        if start < end:
            yield start, end, "malformed_input"
        return
    ambiguous_until = -1
    while start < end:
        newline = data.find(b"\n", start, end)
        if newline < 0:
            yield start, end, "incomplete_line" if reason else "malformed_input"
            return
        code = "" if newline > start else "malformed_input"
        if selector == "unix":
            # A row-shaped continuation can also begin a separate address
            # in an alternate segmentation, so preserve overlapping ambiguity.
            ambiguous_until = max(
                ambiguous_until,
                _unix_continuation(data, start, newline, end, bool(reason)),
            )
            if newline <= ambiguous_until:
                code = "ambiguous_record"
        yield start, max(start + 1, newline), code
        start = newline + 1


def _decimal(raw: bytes, high: int) -> int:
    if not _DECIMAL.fullmatch(raw) or (value := int(raw)) > high:
        raise Malformed
    return value


def _address(raw: bytes) -> str:
    # The kernel prints native little-endian u32 words in network word order.
    packed = bytes.fromhex(raw.decode("ascii"))
    if len(packed) == 4:
        return str(IPv4Address(packed[::-1]))
    address = IPv6Address(b"".join(packed[at : at + 4][::-1] for at in range(0, 16, 4)))
    mapped = address.ipv4_mapped
    return f"::ffff:{mapped}" if mapped is not None else str(address)


def _endpoint(token: re.Match[bytes], label: str, width: int) -> tuple[Field, Field]:
    if not re.fullmatch(_HEX + rb"{%d}:" % width + _HEX + rb"{4}", token[0]):
        raise Malformed
    address, port = token[0].split(b":")
    at = token.start()
    return (
        Field(label + "_address", _address(address), at, width),
        Field(label + "_port", int(port, 16), at + width + 1, 4),
    )


def _ranged_hex(token: re.Match[bytes], width: int) -> int:
    if not re.fullmatch(_HEX + rb"{%d}" % width, token[0]):
        raise Malformed
    return int(token[0], 16)


def inet(raw: bytes, name: str) -> Parsed:
    tokens = list(_TOKEN.finditer(raw))
    if not 10 <= len(tokens) <= 18:
        raise Malformed
    slot, local, remote, state, queues, timer, retry, uid, timeout, inode = tokens[:10]
    if (
        not slot[0].endswith(b":")
        or not _TIMER.fullmatch(timer[0])
        or not re.fullmatch(rb"-?[0-9]{1,10}", timeout[0])
        or any(not _SUFFIX_TOKEN.fullmatch(token[0]) for token in tokens[10:])
    ):
        raise Malformed
    _decimal(slot[0][:-1], FD_MAX)
    _ranged_hex(retry, 8)
    width = 32 if name.endswith("6") else 8
    state_code = _ranged_hex(state, 2)
    states = TCP_STATES if name.startswith("tcp") else UDP_STATES
    if not re.fullmatch(_HEX + rb"{8}:" + _HEX + rb"{8}", queues[0]):
        raise Malformed
    tx, rx = queues[0].split(b":")
    return Parsed(
        (
            *_endpoint(local, "local", width),
            *_endpoint(remote, "remote", width),
            Field("state_code", state_code, state.start(), 2),
            Field("state", states.get(state_code, "unknown"), state.start(), 2),
            Field("tx_queue", int(tx, 16), queues.start(), 8),
            Field("rx_queue", int(rx, 16), queues.start() + 9, 8),
            Field("uid", _decimal(uid[0], 2**32 - 1), uid.start(), len(uid[0])),
            Field(
                "socket_inode",
                str(_decimal(inode[0], 2**64 - 1)),
                inode.start(),
                len(inode[0]),
            ),
        )
    )


def unix(raw: bytes, name: str) -> Parsed:
    match = _UNIX_PREFIX.match(raw)
    if not match:
        raise Malformed
    refcount, flags, kind, state = (int(match[i], 16) for i in range(1, 5))
    fields = [
        Field("reference_count", refcount, match.start(1), 8),
        Field("flags", flags, match.start(2), 8),
        Field("type_code", kind, match.start(3), 4),
        Field("socket_type", UNIX_TYPES.get(kind, "unknown"), match.start(3), 4),
        Field("state_code", state, match.start(4), 2),
        Field("state", UNIX_STATES.get(state, "unknown"), match.start(4), 2),
        Field(
            "socket_inode",
            str(_decimal(match[5], 2**64 - 1)),
            match.start(5),
            len(match[5]),
        ),
    ]
    if match.end() < len(raw):
        # The kernel inserts one separator, then prints the address verbatim
        # (except for its own NUL-to-@ substitution).
        at = match.end() + 1
        path = raw[at:]
        if len(path) > UNIX_PATH_BYTES or b"\0" in path:
            raise Malformed
        if path:
            label = "displayed_abstract" if path.startswith(b"@") else "filesystem"
            fields.extend(
                (Field("address_kind", label, at, len(path)), _text("path", path, at))
            )
        else:
            fields.append(Field("address_kind", "empty", at - 1, 1))
    return Parsed(tuple(fields))


def fd_entries(raw: bytes, name: str) -> Parsed:
    entries = raw.split(b"\n")
    if len(entries) > FD_LIMIT or not all(
        re.fullmatch(FD_NUMBER.encode("ascii"), part) for part in entries
    ):
        raise Malformed
    numbers = tuple(_decimal(part, FD_MAX) for part in entries)
    if len(set(numbers)) != len(numbers):
        raise Malformed
    return Parsed((Field("selected_descriptors", numbers, 0, len(raw)),))


def fd_link(raw: bytes, name: str) -> Parsed:
    match = _SOCKET_LINK.fullmatch(raw)
    if not match:
        raise Malformed
    inode = _decimal(match[1], 2**64 - 1)
    return Parsed((Field("socket_inode", str(inode), match.start(1), len(match[1])),))


def descriptor_metadata(record: SourceRecord) -> tuple[Extent, bool] | None:
    """Select cases whose interpretation depends on the verified frame header."""
    match = FD_SELECTOR.fullmatch(record.selector)
    if match is None or record.metadata_offset is None:
        raise Malformed
    invalid = int(match[1]) > FD_MAX
    if invalid or not record.payload.length and not record.reason:
        return Extent(
            record.payload.artifact_id,
            record.metadata_offset,
            HEADER.size + record.name_bytes,
        ), invalid
    return None
