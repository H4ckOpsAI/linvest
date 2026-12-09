"""Views of installed transport records, used only after original verification."""

from collections.abc import Iterator
from dataclasses import dataclass

from . import live_sources as live
from . import system_policy as system
from .contract import Document, require
from .live_framing import spans
from .reader import Snapshot

VOLATILE = "linvest.linux-observations"


@dataclass(frozen=True, slots=True)
class Extent:
    artifact_id: str
    offset: int
    length: int

    def validate(self, snapshot: Snapshot, parent: "Extent") -> None:
        require(
            self.artifact_id == parent.artifact_id
            and type(self.offset) is int
            and type(self.length) is int
            and self.length > 0
            and parent.offset <= self.offset
            and self.offset + self.length <= parent.offset + parent.length,
            "reference.range",
        )
        snapshot.resolve(self.artifact_id, self.offset, self.length)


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


def records(snapshot: Snapshot, artifact: Document) -> Iterator[SourceRecord]:
    aid = artifact["artifact_id"]
    data = snapshot.objects[snapshot.artifacts[aid].sha256]
    fmt = artifact["source_format"]
    # Only public verification of the installed live profile establishes the
    # scope, frame order, root inventory and all nested extent invariants.
    if snapshot.mode != "live" or fmt not in (VOLATILE, system.SOURCE_FORMAT):
        yield SourceRecord(
            artifact["source"], artifact["source"], Extent(aid, 0, len(data))
        )
        return
    magic = live.MAGIC if fmt == VOLATILE else system.MAGIC
    scope = artifact["scope_id"]
    roots = iter(system.INVENTORY.get(scope, ()))
    root = ""
    for frame in spans(data, magic=magic):
        at, size = frame.offset, len(frame.data)
        selector = name = frame.name
        metadata = file_offset = open_size = None
        namesize = 0
        if fmt == system.SOURCE_FORMAT and name == "source":
            metadata = at
            namesize, file_offset, open_size = system.METADATA.unpack_from(frame.data)
            prefix = system.METADATA.size + 2 * system.STAMP.size + namesize
            if not namesize:
                root = next(roots).path
            selector = root if not namesize else "member"
            name = root
            at += prefix
            size -= prefix
        elif fmt == VOLATILE and scope == "visible" and "/" in name:
            selector = name.split("/", 1)[1]
        yield SourceRecord(
            selector,
            name,
            Extent(aid, at, size),
            frame.reason,
            (frame.start, frame.end, frame.mono, frame.until),
            metadata,
            namesize,
            file_offset,
            open_size,
        )
