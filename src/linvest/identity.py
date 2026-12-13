"""Capture-local indexes. All integer links are positions within one admitted input."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Literal

from .contract import Budget, Document, Rejected, deterministic_bytes, require
from .normal_contract import SourceView
from .normal_linux import Value
from .normal_network import FD_MAX, FD_SELECTOR
from .normal_sources import Extent, SourceRecord
from .original import Coverage
from .reader import Snapshot

Resolution = Literal["sampled", "unresolved", "conflicting"]
SampleChange = Literal["compatible", "changed", "unresolved"]
PID_HIERARCHIES = ("namespace_pids", "namespace_thread_group_ids")
PID_VIEW_SOURCES = (
    "worker.pid",
    "worker.status",
    "worker.ns.pid",
    "proc.pid1.ns.pid",
    "proc.self",
    "proc.mountinfo",
    "proc.flags",
)


@dataclass(frozen=True, slots=True)
class Capture:
    manifest_sha256: str
    capture_id: str
    host_id: str


@dataclass(frozen=True, slots=True)
class SocketSample:
    observation_id: str
    inode: str
    origin: Literal["table", "descriptor"]
    source_index: int


@dataclass(frozen=True, slots=True)
class LocalDeclaration:
    observation_id: str
    kind: Literal["account", "group"]
    name: Component
    gid: Component
    uid: Component | None


@dataclass(frozen=True, slots=True)
class Scope:
    acquisition: Coverage
    has_artifact: bool
    requested: bytes
    observed: bytes | None


@dataclass(frozen=True, slots=True)
class Component:
    value: Value
    reason: str | None
    support: Extent | None
    encoding: str | None


@dataclass(frozen=True, slots=True)
class EventClock:
    basis: Literal["local_unknown_year_zone", "declared_offset", "journal"]
    timestamp: str | None = None
    realtime_usec: str | None = None
    monotonic_usec: str | None = None
    boot_id: str | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    observation_id: str
    source_index: int
    kind: str
    raw_ref: Extent
    context_ref: Extent | None
    fields: Mapping[str, Component] = field(repr=False)
    clock: EventClock | None = None

    @property
    def socket(self) -> SocketSample | None:
        inode = self.scalar("socket_inode")
        if inode is None:
            return None
        return SocketSample(
            self.observation_id,
            inode,
            "descriptor" if self.kind == "descriptor.link" else "table",
            self.source_index,
        )

    @property
    def declaration(self) -> LocalDeclaration | None:
        if self.kind not in ("account.declaration", "group.declaration"):
            return None
        account = self.kind == "account.declaration"
        return LocalDeclaration(
            self.observation_id,
            "account" if account else "group",
            self.component("name"),
            self.component("gid"),
            self.component("uid") if account else None,
        )

    def component(self, name: str) -> Component:
        return self.fields.get(name, Component(None, "unobserved", None, None))

    def scalar(self, name: str) -> str | None:
        item = self.component(name)
        if item.reason or item.encoding == "journal-json":
            return None
        return item.value if isinstance(item.value, str) else None


@dataclass(frozen=True, slots=True)
class Source:
    capture: Capture
    index: int
    record: SourceRecord = field(repr=False)
    scope: int
    frame: Extent
    status: str
    parser_id: str | None
    observations: tuple[int, ...]
    diagnostics: tuple[tuple[str, Extent | None], ...]
    parent: int | None = None
    worker_net: int | None = None
    descriptor: int | None = None
    disposition: str | None = None


@dataclass(frozen=True, slots=True)
class Process:
    capture: Capture
    artifact_id: str
    directory_pid: int
    enumeration: int
    samples: Mapping[str, int]
    resolution: Resolution
    reasons: tuple[str, ...]
    network_namespace: SampleChange
    executable: SampleChange


@dataclass(frozen=True, slots=True)
class PidView:
    resolution: Resolution
    reasons: tuple[str, ...]
    # Host and process workers open their own procfs roots independently.
    process_worker_binding: Literal["unobserved"] = "unobserved"


@dataclass(frozen=True, slots=True)
class Index:
    snapshot: Snapshot = field(repr=False)
    normalized_sha256: str
    capture_state: str
    acquisition_limits: bytes
    scopes: tuple[Scope, ...]
    sources: tuple[Source, ...]
    observations: tuple[Observation, ...]
    processes: tuple[Process, ...]
    boot_sources: tuple[int, ...]
    pid_view_sources: tuple[int, ...]
    pid_view: PidView

    def scope_for(self, source_index: int) -> Scope:
        if source_index < 0:
            raise IndexError
        return self.scopes[self.sources[source_index].scope]

    def samples(self, source_index: int) -> tuple[Observation, ...]:
        if source_index < 0:
            raise IndexError
        return tuple(
            self.observations[i] for i in self.sources[source_index].observations
        )


def _scopes(snapshot: Snapshot, data: Document) -> tuple[Scope, ...]:
    requested = {
        (p["slot_id"], r["scope_id"]): deterministic_bytes(r)
        for p in data["plan"]
        for r in p["requested"]
    }
    observed = {
        (a["attempt_id"], s["scope_id"]): deterministic_bytes(s)
        for a in data["attempts"]
        for s in a["scopes"]
    }
    return tuple(
        Scope(
            c,
            row["has_artifact"],
            requested[c.slot_id, c.scope_id],
            observed.get((c.attempt_id, c.scope_id)),
        )
        for c, row in zip(snapshot.coverage, data["coverage"], strict=True)
    )


def _event(row: Observation) -> EventClock | None:
    if row.kind == "journal.entry":
        return EventClock(
            "journal",
            realtime_usec=row.scalar("realtime_usec"),
            monotonic_usec=row.scalar("monotonic_usec"),
            boot_id=row.scalar("boot_id"),
        )
    if row.kind == "authentication.file":
        if stamp := row.scalar("offset_timestamp"):
            return EventClock("declared_offset", stamp)
        return EventClock("local_unknown_year_zone", row.scalar("local_timestamp"))
    return None


def _observation(row: Document, budget: Budget) -> Observation:
    fields = {}
    budget.tick(1 + len(row["fields"]))
    budget.refs(2 + int("context_ref" in row))
    for key, item in row["fields"].items():
        value = item["value"]
        ref = item["raw_ref"]
        budget.refs(int(ref is not None))
        fields[key] = Component(
            tuple(value) if isinstance(value, list) else value,
            item["reason"],
            Extent(**ref) if ref else None,
            item.get("encoding"),
        )
    obs = Observation(
        row["observation_id"],
        row["source_index"],
        row["kind"],
        Extent(**row["raw_ref"]),
        Extent(**row["context_ref"]) if "context_ref" in row else None,
        MappingProxyType(fields),
    )
    clock = _event(obs)
    return replace(obs, clock=clock) if clock else obs


def _single(
    sources: list[Source],
    observations: tuple[Observation, ...],
    source: int,
) -> Observation | None:
    rows = sources[source].observations
    return observations[rows[0]] if len(rows) == 1 else None


def _pid_hierarchies(
    get: Callable[[str], Value],
    outer: int | None,
    inner: int | None,
    missing: list[str],
    conflicts: list[str],
) -> None:
    paths = []
    for key in PID_HIERARCHIES:
        path = get(key)
        if not isinstance(path, tuple) or not path:
            missing.append(key + "_unresolved")
            continue
        paths.append(path)
        if (outer is not None and path[0] != outer) or (
            inner is not None and path[-1] != inner
        ):
            conflicts.append(key + "_conflict")
    if len(paths) == 2 and paths[0] != paths[1]:
        conflicts.append("pid_hierarchies_conflict")


def _pid_view(
    positions: list[int], sources: list[Source], observations: tuple[Observation, ...]
) -> PidView:
    if not positions:
        return PidView("unresolved", ("pid_view_unobserved",))
    by_name = {sources[i].record.name: i for i in positions}
    missing: list[str] = []
    conflicts: list[str] = []

    def sample(name: str) -> Observation | None:
        i = by_name.get(name)
        if i is None or sources[i].record.reason:
            return None
        return _single(sources, observations, i)

    def number(name: str, field: str) -> int | None:
        row = sample(name)
        value = row.component(field).value if row else None
        if isinstance(value, int):
            return value
        missing.append(name + "_unresolved")
        return None

    outer = number("proc.self", "pid")
    inner = number("worker.pid", "pid")
    number("worker.ns.pid", "namespace_id")
    number("proc.pid1.ns.pid", "namespace_id")
    flags = sample("proc.flags")
    if flags is None or flags.scalar("flags") is None:
        missing.append("proc.flags_unresolved")
    mount_index = by_name.get("proc.mountinfo")
    mount = sample("proc.mountinfo")
    if mount_index is not None and len(sources[mount_index].observations) > 1:
        missing.append("proc.mountinfo_ambiguous")
    elif (
        mount_index is None
        or sources[mount_index].status != "parsed"
        or mount is None
        or mount.scalar("filesystem") != "proc"
    ):
        missing.append("proc.mountinfo_unresolved")
    status = sample("worker.status")
    if status is None:
        missing.append("worker.status_unresolved")
    else:

        def get(key: str) -> Value:
            return status.component(key).value

        for key in ("pid", "thread_group_id"):
            value = get(key)
            if value is None:
                missing.append("worker.status." + key + "_unresolved")
            elif outer is not None and value != outer:
                conflicts.append("worker.status." + key + "_conflict")
        pid = get("pid")
        tgid = get("thread_group_id")
        if isinstance(pid, int) and isinstance(tgid, int) and pid != tgid:
            conflicts.append("worker.status.leader_conflict")
        if outer is None and isinstance(pid, int):
            outer = pid
        _pid_hierarchies(get, outer, inner, missing, conflicts)
    return PidView(
        "conflicting" if conflicts else "unresolved" if missing else "sampled",
        tuple(conflicts + missing),
    )


def _process(
    artifact: str,
    pid: int,
    enumeration: int,
    samples: dict[str, int],
    sources: list[Source],
    observations: tuple[Observation, ...],
    boot_known: bool,
    pid_view: PidView,
) -> Process:
    def get(selector: str, key: str) -> Value:
        row = (
            _single(sources, observations, samples[selector])
            if selector in samples
            else None
        )
        return row.component(key).value if row else None

    missing = []
    conflicts = []
    if not boot_known:
        missing.append("boot_unresolved")
    selection = sources[enumeration].observations
    selected = (
        observations[selection[0]].component("selected_pids").value
        if len(selection) == 1
        else None
    )
    if not isinstance(selected, tuple) or pid not in selected or pid > 2**31 - 1:
        missing.append("selection_unresolved")
    if get("ns.pid", "namespace_id") is None:
        missing.append("pid_namespace_unresolved")
    for selector in ("stat.before", "status", "stat.after"):
        value = get(selector, "pid")
        if value is None:
            missing.append(selector + "_pid_unresolved")
        elif value != pid:
            conflicts.append(selector + "_pid_conflict")
    _pid_hierarchies(lambda key: get("status", key), pid, None, missing, conflicts)
    group = get("status", "thread_group_id")
    if group is None:
        missing.append("thread_group_unresolved")
    elif group != pid:
        conflicts.append("thread_group_conflict")
    before = get("stat.before", "start_ticks")
    after = get("stat.after", "start_ticks")
    if before is None or after is None:
        missing.append("start_ticks_unresolved")
    elif before != after:
        conflicts.append("start_ticks_changed")
    if any(
        sources[samples[selector]].record.reason == "source_changed"
        for selector in ("directory", "stat.before", "stat.after", "status", "ns.pid")
        if selector in samples
    ):
        missing.append("source_changed")
    if "status" in samples and sources[samples["status"]].record.reason not in (
        "",
        "source_changed",
    ):
        missing.append("status_restricted")
    if pid_view.resolution == "conflicting":
        conflicts.append("pid_view_conflicting")
    elif pid_view.resolution == "unresolved":
        missing.append("pid_view_unresolved")

    def compare(left: str, right: str, key: str) -> SampleChange:
        def component(selector: str) -> Component | None:
            i = samples.get(selector)
            if i is None or sources[i].record.reason:
                return None
            row = _single(sources, observations, i)
            return row.component(key) if row else None

        a, b = component(left), component(right)
        if a is None or b is None or a.value is None or b.value is None:
            return "unresolved"
        # Encoding distinguishes byte strings with the same decoded display.
        if (a.value, a.encoding) != (b.value, b.encoding):
            return "changed"
        return "compatible"

    return Process(
        sources[enumeration].capture,
        artifact,
        pid,
        enumeration,
        MappingProxyType(samples),
        "conflicting" if conflicts else "unresolved" if missing else "sampled",
        tuple(conflicts + missing),
        compare("ns.net", "net.after", "namespace_id"),
        compare("exe", "exe.after", "target"),
    )


def _index(
    snapshot: Snapshot,
    data: Document,
    digest: str,
    views: tuple[SourceView, ...],
    budget: Budget,
) -> Index:
    capture = Capture(snapshot.manifest_sha256, snapshot.capture_id, snapshot.host_id)
    budget.tick(len(snapshot.coverage))
    budget.rows(
        1  # Shared PID-view assessment.
        + len(snapshot.coverage)
        + len(views)
        + len(data["observations"])
        + len(data["diagnostics"])
    )
    scopes = _scopes(snapshot, data)
    scope_ids = {
        (s.acquisition.attempt_id, s.acquisition.scope_id): i
        for i, s in enumerate(scopes)
    }
    observations = tuple(_observation(row, budget) for row in data["observations"])
    by_source: list[list[int]] = [[] for _ in views]
    for i, obs in enumerate(observations):
        by_source[obs.source_index].append(i)
    diagnostics: list[list[tuple[str, Extent | None]]] = [[] for _ in views]
    for row in data["diagnostics"]:
        budget.tick()
        ref = row["raw_ref"]
        budget.refs(1 + int(ref is not None))
        diagnostics[row["source_index"]].append(
            (row["reason"], Extent(**ref) if ref else None)
        )

    sources: list[Source] = []
    groups: dict[tuple[str, int], dict[str, int]] = {}
    enumerations: dict[str, int] = {}
    workers: dict[str, int] = {}
    metadata: dict[tuple[str, int], int] = {}
    boots = []
    pid_views = []
    for i, ((record, _), row) in enumerate(zip(views, data["sources"], strict=True)):
        budget.tick()
        aid = record.payload.artifact_id
        artifact = snapshot.artifacts[aid]
        scope = artifact.scope_id
        parent = worker = descriptor = None
        disposition = None
        frame = record.frame
        if frame is None:
            start = record.metadata_offset
            if start is None:
                raise Rejected("identity.frame")
            frame = Extent(
                aid, start, record.payload.offset + record.payload.length - start
            )
        frame.validate(snapshot, Extent(aid, 0, artifact.length))
        if record.filesystem:
            metadata[aid, record.filesystem.offset] = i
            if record.parent_metadata_offset is not None:
                parent = metadata[aid, record.parent_metadata_offset]
        if scope == "context":
            if record.name == "boot.id":
                boots.append(i)
            if record.name in PID_VIEW_SOURCES:
                pid_views.append(i)
        elif scope == "visible":
            if record.name == "pid.entries":
                enumerations[aid] = i
            else:
                pid = int(record.name.partition("/")[0])
                group = groups.setdefault((aid, pid), {})
                require(record.selector not in group, "identity.duplicate")
                group[record.selector] = i
                if match := FD_SELECTOR.fullmatch(record.selector):
                    number = int(match[1])
                    descriptor = number if number <= FD_MAX else None
                    disposition = row["status"]
                    if by_source[i]:
                        obs = observations[by_source[i][0]]
                        disposition = (
                            "socket" if obs.scalar("socket_inode") else "filtered"
                        )
        elif record.name == "ns.net":
            workers[aid] = i
        elif aid in workers:
            worker = workers[aid]
        budget.refs(
            record.reference_count()
            + 2
            + len(by_source[i])
            + int(parent is not None)
            + int(worker is not None)
        )
        sources.append(
            Source(
                capture,
                i,
                record,
                scope_ids[artifact.attempt_id, scope],
                frame,
                row["status"],
                row["parser_id"],
                tuple(by_source[i]),
                tuple(diagnostics[i]),
                parent,
                worker,
                descriptor,
                disposition,
            )
        )
    budget.refs(len(boots) + len(pid_views))
    budget.tick(1 + len(pid_views))
    pid_view = _pid_view(pid_views, sources, observations)
    boot_known = (
        len(boots) == 1
        and len(by_source[boots[0]]) == 1
        and observations[by_source[boots[0]][0]].scalar("boot_id") is not None
    )
    processes = []
    for (aid, pid), samples in groups.items():
        budget.tick(1 + len(samples))
        budget.refs(2 + len(samples))  # Artifact identity and enumeration.
        budget.rows(1)
        processes.append(
            _process(
                aid,
                pid,
                enumerations[aid],
                samples,
                sources,
                observations,
                boot_known,
                pid_view,
            )
        )
    return Index(
        snapshot,
        digest,
        data["capture_state"],
        deterministic_bytes(data["context"]["limits"]),
        scopes,
        tuple(sources),
        observations,
        tuple(processes),
        tuple(boots),
        tuple(pid_views),
        pid_view,
    )
