"""Views of installed transport records, used only after original verification."""

import stat
from collections.abc import Iterator
from dataclasses import dataclass
from typing import cast

from . import live_sources as live
from . import system_policy as system
from .contract import Document, Rejected, require
from .live_framing import Span, spans
from .reader import Snapshot

VOLATILE = "linvest.linux-observations"
SOURCE_TYPES = (
    "reference",
    "volatile",
    "regular_file",
    "directory_membership",
    "symlink_target",
    "metadata_only",
    "journal_result",
    "journal_stdout",
    "journal_stderr",
    "unavailable",
)


@dataclass(frozen=True, slots=True)
class Extent:
    artifact_id: str
    offset: int
    length: int

    def check(self, parent: "Extent") -> None:
        require(
            self.artifact_id == parent.artifact_id
            and type(self.offset) is int
            and type(self.length) is int
            and self.length > 0
            and parent.offset <= self.offset
            and self.offset + self.length <= parent.offset + parent.length,
            "reference.range",
        )

    def validate(self, snapshot: Snapshot, parent: "Extent") -> memoryview:
        self.check(parent)
        return snapshot.resolve(self.artifact_id, self.offset, self.length)

    def document(self) -> Document:
        return {
            "artifact_id": self.artifact_id,
            "offset": self.offset,
            "length": self.length,
        }


_STAMP_KEYS = (
    "device",
    "inode",
    "mode",
    "links",
    "uid",
    "gid",
    "size",
    "mtime_ns",
    "ctime_ns",
)


@dataclass(frozen=True, slots=True)
class Filesystem:
    offset: int
    member: bytes
    before: tuple[int, ...] | None
    after: tuple[int, ...] | None
    parent_member: Extent | None

    def document(self, artifact_id: str) -> Document:
        def stamp(value: tuple[int, ...] | None, offset: int) -> Document | None:
            if value is None:
                return None
            result = dict(zip(_STAMP_KEYS, value, strict=True))
            return {
                **{
                    key: str(number) if key in ("device", "inode", "size") else number
                    for key, number in result.items()
                },
                "raw_ref": Extent(artifact_id, offset, system.STAMP.size).document(),
            }

        base = self.offset + system.METADATA.size
        member = None
        if self.member:
            encoding = "utf-8"
            try:
                decoded = self.member.decode(encoding)
            except UnicodeDecodeError:
                encoding = "latin-1"
                decoded = self.member.decode(encoding)
            member = {
                "value": decoded,
                "encoding": encoding,
                "raw_ref": Extent(
                    artifact_id, base + 2 * system.STAMP.size, len(self.member)
                ).document(),
            }
        return {
            "header_ref": Extent(
                artifact_id, self.offset, system.METADATA.size
            ).document(),
            "member": member,
            "parent_member_ref": self.parent_member.document()
            if self.parent_member
            else None,
            "before": stamp(self.before, base),
            "after": stamp(self.after, base + system.STAMP.size),
        }


@dataclass(frozen=True, slots=True)
class SourceRecord:
    selector: str
    name: str
    payload: Extent
    reason: str = ""
    interval: tuple[int, int, int, int] | None = None
    metadata_offset: int | None = None
    name_bytes: int = 0
    file_offset: int | None = None
    open_size: int | None = None
    source_type: str = "reference"
    selection: str | None = None
    parent_metadata_offset: int | None = None
    frame: Extent | None = None
    filesystem: Filesystem | None = None

    def reference_count(self) -> int:
        fs = self.filesystem
        return (
            1
            + int(self.frame is not None)
            + (
                1
                + sum(x is not None for x in (fs.before, fs.after, fs.parent_member))
                + bool(fs.member)
                if fs
                else 0
            )
        )

    def document(self) -> Document:
        return {
            "selector": self.selector,
            "name": self.name,
            "payload": self.payload.document(),
            "reason": self.reason,
            "interval": list(self.interval) if self.interval is not None else None,
            "metadata_offset": self.metadata_offset,
            "name_bytes": self.name_bytes,
            "file_offset": str(self.file_offset)
            if self.filesystem
            else self.file_offset,
            "open_size": str(self.open_size) if self.filesystem else self.open_size,
            "source_type": self.source_type,
            "selection": self.selection,
            "parent_metadata_offset": self.parent_metadata_offset,
            **({"frame_ref": self.frame.document()} if self.frame else {}),
            **(
                {"filesystem": self.filesystem.document(self.payload.artifact_id)}
                if self.filesystem
                else {}
            ),
        }


def _interval(frame: Span) -> tuple[int, int, int, int]:
    return frame.start, frame.end, frame.mono, frame.until


def _frame_extent(aid: str, frame: Span) -> Extent:
    head = live.HEADER.size + len(frame.name)
    return Extent(aid, frame.offset - head, head + len(frame.data))


def _filesystem(
    frames: Iterator[Span],
    aid: str,
    source: system.Source,
    root: str,
    parent: int | None = None,
    *,
    system_details: bool = False,
    parent_member: Extent | None = None,
) -> Iterator[SourceRecord]:
    # Public verification has checked the frame sequence, names, stamps and
    # extents against this same inventory and member-selection policy.
    frame = next(frames)
    at = frame.offset
    namesize, file_offset, open_size = system.METADATA.unpack_from(frame.data)
    before = cast(
        tuple[int, ...], system.STAMP.unpack_from(frame.data, system.METADATA.size)
    )
    mode, links = before[2:4]
    prefix = system.METADATA.size + 2 * system.STAMP.size + namesize
    raw = frame.data[prefix:]
    children: list[tuple[system.Source, Extent | None]] = []
    kind = source.kind
    if not mode:
        source_type = "unavailable"
    elif stat.S_ISLNK(mode) and raw:
        source_type = "symlink_target"
    elif stat.S_ISDIR(mode) and kind == "legacy":
        source_type = "metadata_only"
        children.append((system.Source("", "unit", source.entries), None))
    elif stat.S_ISDIR(mode) and source.entries:
        source_type = (
            "unavailable"
            if not raw and frame.reason in live.ACCESS_FAILURES
            else "directory_membership"
        )
        member_offset = at + prefix
        for name in system.members(raw, source):
            child = system.selected(source, name)
            if child is None:
                raise Rejected("normalization.source")
            member_offset += system.COUNT.size
            children.append(
                (
                    child,
                    Extent(aid, member_offset, len(name)) if system_details else None,
                )
            )
            member_offset += len(name)
    elif kind in ("metadata", "authorized-key-stat") and (
        kind == "metadata" or stat.S_ISREG(mode)
    ):
        source_type = "metadata_only"
    elif (
        stat.S_ISREG(mode)
        and links == 1
        and not source.entries
        and kind not in ("legacy", "unit-link")
        and (raw or frame.reason in ("", "malformed_input"))
    ):
        source_type = "regular_file"
    else:
        source_type = "unavailable"
    fs = None
    if system_details:
        name_start = prefix - namesize
        after = cast(
            tuple[int, ...],
            system.STAMP.unpack_from(
                frame.data, system.METADATA.size + system.STAMP.size
            ),
        )
        fs = Filesystem(
            at,
            bytes(frame.data[name_start:prefix]),
            before if any(before) else None,
            after if any(after) else None,
            parent_member,
        )
    yield SourceRecord(
        selector=(root if parent is None else root + "::" + kind)
        + ("::link" if system_details and source_type == "symlink_target" else ""),
        name=root,
        payload=Extent(aid, at + prefix, len(raw)),
        reason=frame.reason,
        interval=_interval(frame),
        metadata_offset=at,
        name_bytes=namesize,
        file_offset=file_offset,
        open_size=open_size,
        source_type=source_type,
        selection=kind,
        parent_metadata_offset=parent,
        frame=_frame_extent(aid, frame) if system_details else None,
        filesystem=fs,
    )
    for child, member in children:
        yield from _filesystem(
            frames,
            aid,
            child,
            root,
            at,
            system_details=system_details,
            parent_member=member,
        )


def records(
    snapshot: Snapshot,
    artifact: Document,
    *,
    framed_names: bool = False,
    network: bool = False,
    system_details: bool = False,
) -> Iterator[SourceRecord]:
    aid = artifact["artifact_id"]
    data = snapshot.objects[snapshot.artifacts[aid].sha256]
    fmt = artifact["source_format"]
    if snapshot.mode != "live":
        yield SourceRecord(
            artifact["source"],
            artifact["source"],
            Extent(aid, 0, len(data)),
            "" if artifact["completeness"] == "complete" else "partial_artifact",
        )
        return

    scope = artifact["scope_id"]
    if fmt == system.SOURCE_FORMAT:
        frames = spans(data, magic=system.MAGIC)
        if scope == "auth-journal":
            result_reason = ""
            for frame in frames:
                result_reason = (
                    frame.reason if frame.name == "result" else result_reason
                )
                yield SourceRecord(
                    frame.name,
                    frame.name,
                    Extent(aid, frame.offset, len(frame.data)),
                    result_reason,
                    _interval(frame),
                    source_type="unavailable"
                    if result_reason
                    else "journal_" + frame.name,
                    selection="journal",
                    frame=_frame_extent(aid, frame) if system_details else None,
                )
        else:
            for source in system.INVENTORY[scope]:
                yield from _filesystem(
                    frames, aid, source, source.path, system_details=system_details
                )
        return

    require(fmt == VOLATILE, "normalization.source")
    for frame in spans(data, magic=live.MAGIC):
        selector = frame.name
        if scope == "visible" and "/" in selector:
            selector = selector.split("/", 1)[1]
        yield SourceRecord(
            selector,
            frame.name,
            Extent(aid, frame.offset, len(frame.data)),
            frame.reason,
            _interval(frame),
            metadata_offset=frame.offset - len(frame.name) - live.HEADER.size
            if framed_names
            else None,
            name_bytes=len(frame.name) if framed_names else 0,
            source_type="unavailable"
            if not frame.data
            and frame.reason not in ("", "malformed_input")
            and not (
                network and selector == "fd.entries" and frame.reason == "record_limit"
            )
            else "volatile",
        )
