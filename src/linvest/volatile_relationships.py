"""Process-directory, PID identity and inode comparisons under installed sampling."""

from collections import defaultdict
from dataclasses import dataclass

from .contract import Rejected
from .eligibility import Assessment, assess_field
from .identity import Observation, Process, Source
from .normal_network import FD_SELECTOR
from .normal_parsers import TABLE_KINDS
from .relationship_model import Build

_TEST = Assessment.test
_PROTOCOL = {
    "tcp": ("tcp", "ipv4"),
    "tcp6": ("tcp", "ipv6"),
    "udp": ("udp", "ipv4"),
    "udp6": ("udp", "ipv6"),
    "unix": ("unix", "unix"),
}


@dataclass(frozen=True, slots=True)
class Directory:
    process: Process
    anchor: int
    enumeration: Observation | None
    descriptors: tuple[Source, ...]
    conflicts: tuple[int, ...]
    identity_deps: tuple[int, ...]


def _comparison(
    b: Build,
    left: Observation | None,
    left_key: str,
    right: Observation | None,
    right_key: str,
    context: dict[str, int],
    kind: str,
    claim: str,
    reason: str,
    *,
    end: int | None = None,
) -> int | None:
    if left is None or right is None:
        return None
    a = left.component(left_key).value
    z = right.component(right_key).value
    if end is not None:
        a = a[end] if isinstance(a, tuple) and a else None
    if a is None or z is None or a == z:
        return None
    return b.conflict(
        kind, claim, b.field(left, left_key), b.field(right, right_key), reason, context
    )


def _pid_conflicts(
    b: Build,
    status: Observation | None,
    outer: Observation | None,
    inner: Observation | None,
    context: dict[str, int],
    *,
    kind: str = "identity_conflict",
    use_status_pid: bool = False,
) -> tuple[int, ...]:
    conflicts = []
    hierarchy_outer = outer if outer is not None or not use_status_pid else status
    for left, left_key, right, right_key, end in (
        (status, "pid", outer, "pid", None),
        (status, "thread_group_id", outer, "pid", None),
        (status, "pid", status, "thread_group_id", None),
        (status, "namespace_pids", hierarchy_outer, "pid", 0),
        (status, "namespace_thread_group_ids", hierarchy_outer, "pid", 0),
        (status, "namespace_pids", inner, "pid", -1),
        (status, "namespace_thread_group_ids", inner, "pid", -1),
        (status, "namespace_pids", status, "namespace_thread_group_ids", None),
    ):
        conflict = _comparison(
            b,
            left,
            left_key,
            right,
            right_key,
            context,
            kind,
            left_key + ":" + right_key,
            "incompatible_pid_view_components",
            end=end,
        )
        if conflict is not None:
            conflicts.append(conflict)
    return tuple(conflicts)


def host_conflicts(b: Build) -> tuple[int, ...]:
    samples = {b.index.sources[i].record.name: i for i in b.index.pid_view_sources}

    def qualified(name: str) -> Observation | None:
        position = samples.get(name)
        if position is None or b.index.sources[position].record.reason:
            return None
        return b.single(position)

    status = qualified("worker.status")
    if status is None:
        # Complete fields in a restricted frame can disagree internally. They
        # do not qualify the host PID view or contradict a target identity.
        _pid_conflicts(
            b,
            b.single(samples.get("worker.status")),
            None,
            None,
            {},
            kind="acquisition_inconsistency",
        )
        return ()
    return _pid_conflicts(
        b,
        status,
        qualified("proc.self"),
        qualified("worker.pid"),
        {},
        use_status_pid=True,
    )


def _pid_kind(source: Source) -> str:
    return "acquisition_inconsistency" if source.record.reason else "identity_conflict"


def _directory_conflicts(
    b: Build,
    proc: Process,
    anchor: int,
    selected: Observation | None,
) -> tuple[int, ...]:
    before = b.single(proc.samples.get("stat.before"))
    after = b.single(proc.samples.get("stat.after"))
    status = b.single(proc.samples.get("status"))
    context = {"directory_source": anchor, "directory_pid": proc.directory_pid}
    conflicts = []
    ticks = _comparison(
        b,
        before,
        "start_ticks",
        after,
        "start_ticks",
        context,
        "acquisition_inconsistency",
        "same_start_ticks_across_bracket",
        "bracketing_start_ticks_differ",
    )
    if ticks is not None:
        conflicts.append(ticks)
    selected_values = selected.component("selected_pids").value if selected else None
    # The frame name independently identifies the directory even when the
    # enumeration parser cannot establish a supported numeric selection.
    directory = b.cite(anchor)
    if (
        selected
        and isinstance(selected_values, tuple)
        and proc.directory_pid in selected_values
    ):
        directory = b.field(selected, "selected_pids")
    for sample, key in (
        (before, "pid"),
        (after, "pid"),
        (status, "pid"),
        (status, "thread_group_id"),
        (status, "namespace_pids"),
        (status, "namespace_thread_group_ids"),
    ):
        if sample is None:
            continue
        value = sample.component(key).value
        head = value[0] if isinstance(value, tuple) and value else value
        if head is not None and head != proc.directory_pid:
            conflicts.append(
                b.conflict(
                    _pid_kind(b.index.sources[sample.source_index]),
                    key + ":directory_pid",
                    directory,
                    b.field(sample, key),
                    "pid_component_disagrees_with_directory",
                    context,
                )
            )
    if status is not None:
        conflicts.extend(
            _pid_conflicts(
                b,
                status,
                None,
                None,
                context,
                kind=_pid_kind(b.index.sources[status.source_index]),
            )
        )
    return tuple(conflicts)


def directories(b: Build) -> tuple[Directory, ...]:
    host = host_conflicts(b)
    result = []
    for proc in b.index.processes:
        b.budget.tick(1 + len(proc.samples))
        anchor = next(
            proc.samples[k] for k in ("directory", "stat.before") if k in proc.samples
        )
        selected = b.single(proc.enumeration)
        conflicts = _directory_conflicts(b, proc, anchor, selected) + host
        reasons = proc.reasons
        identity = _TEST(
            "identity_resolution",
            True
            if proc.resolution == "sampled"
            else False
            if proc.resolution == "conflicting"
            else None,
            *reasons,
        )
        deps = (
            b.dep(identity, source=anchor, support=b.support(b.cite(anchor))),
            b.dep(
                _TEST("contradiction", not conflicts, "identity_claim_conflicted"),
                source=anchor,
            ),
        )
        before = b.single(proc.samples.get("stat.before"))
        after = b.single(proc.samples.get("stat.after"))
        proof = tuple(
            b.field(row, "start_ticks")
            for row in (before, after)
            if row is not None and row.component("start_ticks").value is not None
        )
        b.relationship(
            "process_identity",
            "bracketing_directory_identity_compatible",
            b.endpoint(
                "process_stat_sample", "artifact_directory", b.observation(before)
            )
            if before
            else b.endpoint("process_directory", "artifact_directory", b.cite(anchor)),
            b.endpoint(
                "process_stat_sample", "artifact_directory", b.observation(after)
            )
            if after
            else None,
            "contradicted_claim"
            if conflicts
            else "supported_sampled"
            if proc.resolution == "sampled"
            else "insufficient_evidence",
            proof=(b.support(*proof),) if proof else (),
            eligibility=deps,
            contradictions=conflicts,
            context={
                "directory_source": anchor,
                "directory_pid": proc.directory_pid,
                "process_resolution": proc.resolution,
            },
        )
        result.append(
            Directory(
                proc,
                anchor,
                selected,
                tuple(
                    b.index.sources[p]
                    for k, p in proc.samples.items()
                    if FD_SELECTOR.fullmatch(k)
                ),
                conflicts,
                deps,
            )
        )
    return tuple(result)


def _selected(row: Observation | None, key: str, number: int | None) -> bool | None:
    value = row.component(key).value if row else None
    return number in value if isinstance(value, tuple) and number is not None else None


def _ordered(left: Source, right: Source) -> bool:
    a, z = left.record.interval, right.record.interval
    return bool(
        a
        and z
        and left.frame.artifact_id == right.frame.artifact_id
        and a[3] <= z[2]
        and left.frame.offset < right.frame.offset
    )


def _descriptor_edges(
    b: Build,
    directory: Directory,
) -> list[tuple[Source, Observation]]:
    proc = directory.process
    source = b.index.sources[directory.anchor]
    listing_position = proc.samples.get("fd.entries")
    listing = b.single(listing_position)
    fds: list[tuple[Source, Observation]] = []
    dsupport = b.cite(source.index)
    left = b.endpoint("process_directory", "artifact_directory", dsupport)
    selected = _selected(directory.enumeration, "selected_pids", proc.directory_pid)
    selection = (
        b.field(directory.enumeration, "selected_pids")
        if directory.enumeration and selected
        else None
    )
    selection_dep = b.dep(
        _TEST("selection", selected, "directory_selection_unresolved"),
        source=proc.enumeration,
        support=b.support(selection) if selection is not None else None,
    )
    context = {"directory_source": source.index, "directory_pid": proc.directory_pid}
    if listing_position is None:
        b.relationship(
            "process_descriptor",
            "number_selected_and_link_sampled",
            left,
            None,
            "insufficient_evidence",
            eligibility=(
                *directory.identity_deps,
                selection_dep,
                b.dep(
                    _TEST("required_field", None, "descriptor_enumeration_unavailable"),
                    source=source.index,
                ),
            ),
            contradictions=directory.conflicts,
            context=context,
        )
        return fds

    enum = b.index.sources[listing_position]
    b.relationship(
        "descriptor_enumeration",
        "directory_has_enumeration_frame",
        left,
        b.endpoint("descriptor_enumeration", "artifact_directory", b.cite(enum.index)),
        "supported_sampled"
        if selected and _ordered(source, enum)
        else "insufficient_evidence",
        proof=(b.support(selection, b.cite(enum.index)),)
        if selection is not None
        else (),
        eligibility=(
            *directory.identity_deps,
            selection_dep,
            *b.source_deps(enum),
            b.dep(assess_field(listing, "selected_descriptors"), source=enum.index),
        ),
        contradictions=directory.conflicts,
        context=context,
    )
    for fd in directory.descriptors:
        b.budget.tick()
        observed = b.single(fd.index)
        contained = _selected(listing, "selected_descriptors", fd.descriptor)
        defensible = bool(selected and contained and _ordered(enum, fd))
        link = b.cite(fd.index)
        right = b.endpoint("numbered_descriptor_frame", "artifact_directory", link)
        disposition = fd.disposition
        if not defensible:
            reason = "outside_defensible_selection"
        else:
            reason = {
                "socket": "socket_link_observed",
                "filtered": "non_socket_target_filtered",
                "malformed": "descriptor_malformed",
                "unavailable": "descriptor_unavailable",
            }.get(disposition or "", "descriptor_unresolved")
        supported = defensible and disposition in ("socket", "filtered")
        proof: tuple[int, ...] = ()
        if defensible and listing is not None and selection is not None:
            link_support = b.observation(observed) if observed is not None else link
            proof = (
                b.support(
                    selection,
                    b.field(listing, "selected_descriptors"),
                    link,
                    link_support,
                ),
            )
        b.relationship(
            "process_descriptor",
            "number_selected_and_link_sampled",
            left,
            right,
            "supported_sampled" if supported else "insufficient_evidence",
            proof=proof,
            eligibility=(
                *directory.identity_deps,
                selection_dep,
                *b.source_deps(fd),
                b.dep(
                    _TEST("selection", defensible, "outside_defensible_selection"),
                    source=enum.index,
                    support=proof[0] if proof else None,
                ),
                b.dep(
                    _TEST("required_field", supported, reason),
                    source=fd.index,
                    support=b.support(link),
                ),
            ),
            contradictions=directory.conflicts,
            context={
                **context,
                "descriptor": fd.descriptor,
                "descriptor_state": reason,
            },
        )
        if defensible and disposition == "socket" and observed is not None:
            fds.append((fd, observed))
    return fds


def _namespace(
    b: Build,
    directory: Directory,
    table: Source,
) -> tuple[Assessment, tuple[int, ...]]:
    proc = directory.process
    before = b.single(proc.samples.get("ns.net"))
    after = b.single(proc.samples.get("net.after"))
    worker = b.single(table.worker_net)
    values = tuple(
        row.component("namespace_id").value if row else None
        for row in (before, after, worker)
    )
    proof = tuple(
        b.field(row, "namespace_id")
        for row, value in zip((before, after, worker), values, strict=True)
        if row is not None and value is not None
    )
    if proc.network_namespace == "changed":
        return _TEST("namespace", False, "target_network_namespace_changed"), proof
    if None in values or proc.network_namespace != "compatible":
        return _TEST("namespace", None, "network_namespace_sample_missing"), proof
    return _TEST(
        "namespace", values[0] == values[2], "worker_target_namespace_disagreement"
    ), proof


def volatile(b: Build, processes: tuple[Directory, ...]) -> None:
    # Preflight full Cartesian cardinality by inode before building any edges.
    # The product represents all pairs compactly using exact endpoint sets
    # partitioned by directory and table acquisition. No pair is dropped.
    sockets: dict[str, dict[int, list[Observation]]] = defaultdict(
        lambda: defaultdict(list)
    )
    links: dict[str, list[Source]] = defaultdict(list)
    table_kinds = frozenset(TABLE_KINDS.values())
    for row in b.index.observations:
        b.budget.tick()
        if (
            row.kind in table_kinds
            and (inode := row.scalar("socket_inode"))
            and inode != "0"
        ):
            sockets[inode][row.source_index].append(row)
    for directory in processes:
        for fd in directory.descriptors:
            b.budget.tick()
            descriptor = b.single(fd.index)
            if (
                descriptor
                and (inode := descriptor.scalar("socket_inode"))
                and inode != "0"
            ):
                links[inode].append(fd)
    for inode, descriptors in links.items():
        tables = sockets.get(inode, {})
        total = sum(len(rows) for rows in tables.values())
        b.candidates(len(descriptors), total)
        for fd in descriptors:
            b.fanout("socket_descriptor", fd.index, total)
        for rows in tables.values():
            for row in rows:
                # The observation position is unique even in a repeated source.
                b.fanout("socket_table", b.observation(row), len(descriptors))

    table_gaps = tuple(
        b.dep(
            _TEST(
                "candidate_set", None, "no_matching_nonzero_inode_in_admitted_tables"
            ),
            scope=i,
        )
        for i, scope in enumerate(b.index.scopes)
        if scope.acquisition.slot_id == "live-net"
    )
    if not table_gaps:
        table_gaps = (
            b.dep(_TEST("requested_scope", False, "network_scope_not_requested")),
        )
    worker_view = b.dep(
        _TEST("identity_resolution", None, "process_worker_pid_view_unobserved")
    )
    clock = b.dep(_TEST("clock", None, "cross_worker_temporal_binding_unestablished"))
    for directory in processes:
        grouped: dict[str, list[Observation]] = defaultdict(list)
        for _, row in _descriptor_edges(b, directory):
            inode = row.scalar("socket_inode")
            if inode is None:
                raise Rejected("correlation.descriptor_inode")
            grouped[inode].append(row)
        proc = directory.process
        for inode, fd_rows in grouped.items():
            b.budget.tick()
            fd_support = tuple(b.field(r, "socket_inode") for r in fd_rows)
            left = b.endpoint(
                "descriptor_socket_samples", "artifact_directory", *fd_support
            )
            context = {
                "directory_source": directory.anchor,
                "directory_pid": proc.directory_pid,
                "inode": inode,
                "process_resolution": proc.resolution,
                "target_network_context": proc.network_namespace,
                "executable_context": proc.executable,
                "target_network_before_source": proc.samples.get("ns.net"),
                "target_network_after_source": proc.samples.get("net.after"),
            }
            if inode not in sockets:
                b.relationship(
                    "descriptor_socket_table",
                    "equal_nonzero_inode_token",
                    left,
                    None,
                    "insufficient_evidence",
                    eligibility=(
                        *directory.identity_deps,
                        *table_gaps,
                        worker_view,
                        clock,
                    ),
                    contradictions=directory.conflicts,
                    context=context,
                )
                continue
            for position, samples in sockets[inode].items():
                table = b.index.sources[position]
                protocol, family = _PROTOCOL[table.record.selector]
                assessment, refs = _namespace(b, directory, table)
                ns = b.dep(
                    assessment,
                    source=position,
                    support=b.support(*refs) if refs else None,
                )
                right = b.endpoint(
                    "socket_table_samples",
                    "table_acquisition",
                    *(b.field(r, "socket_inode") for r in samples),
                )
                b.relationship(
                    "descriptor_socket_table",
                    "equal_nonzero_inode_token",
                    left,
                    right,
                    "ambiguous_candidate",
                    proof=(left.support, right.support),
                    eligibility=(
                        *directory.identity_deps,
                        *b.source_deps(table),
                        ns,
                        worker_view,
                        clock,
                    ),
                    contradictions=directory.conflicts,
                    context={
                        **context,
                        "protocol": protocol,
                        "address_family": family,
                        "table_source": position,
                        "table_worker_network_source": table.worker_net,
                        "pair_count": len(fd_rows) * len(samples),
                    },
                )
