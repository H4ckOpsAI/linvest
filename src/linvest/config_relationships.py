"""Verified filesystem membership and scoped lexical configuration relationships."""

import posixpath
from collections import defaultdict

from .contract import Rejected
from .declaration_relationships import Declarations, token
from .eligibility import Assessment, assess_field
from .identity import Observation, Source
from .normal_sources import Extent
from .relationship_model import Build, Disposition

_TEST = Assessment.test
_DECLARATION_PREDICATES = {
    "account.declaration": ("local_account_source", "local_account_line_acquired"),
    "group.declaration": ("local_group_source", "local_group_line_acquired"),
    "identity.nss": ("nss_source", "nss_declaration_acquired"),
    "sudo.declaration": ("privilege_source", "privilege_declaration_acquired"),
    "cron.declaration": ("cron_source", "cron_declaration_acquired"),
    "cron.periodic_member": ("cron_periodic_metadata", "cron_member_mode_sampled"),
    "systemd.declaration": ("systemd_source", "systemd_declaration_acquired"),
    "systemd.link": ("systemd_link_source", "systemd_link_target_sampled"),
    "ssh.declaration": ("ssh_source", "ssh_declaration_acquired"),
    "ssh.authorized_keys_stat": (
        "authorized_key_metadata",
        "authorized_keys_mode_sampled",
    ),
}
_SPOOL = ("/var/spool/cron", "/var/spool/cron/crontabs")


def _member(b: Build, source: Source) -> int:
    fs = source.record.filesystem
    if fs is None or not fs.member:
        raise Rejected("correlation.filesystem_member")
    extent = Extent(
        source.frame.artifact_id,
        source.record.payload.offset - len(fs.member),
        len(fs.member),
    )
    return b.cite(source.index, "filesystem_member", extent=extent)


def _membership(b: Build, child: Source) -> None:
    if child.parent is None:
        return
    parent = b.index.sources[child.parent]
    fs = child.record.filesystem
    if fs is None:
        raise Rejected("correlation.filesystem_member")
    member = _member(b, child)
    left = b.endpoint(
        "filesystem_parent_frame", "filesystem_artifact", b.cite(parent.index)
    )
    right = b.endpoint(
        "filesystem_child_frame", "filesystem_artifact", b.cite(child.index)
    )
    if fs.parent_member is not None:
        fs.parent_member.check(parent.record.payload)
        proof = b.support(
            b.cite(parent.index, "parent_inventory_member", extent=fs.parent_member),
            member,
        )
        predicate = "parent_inventory_names_child_frame"
    else:
        # The installed legacy directory grammar mandates one nested unit frame.
        proof = b.support(b.cite(parent.index), member)
        predicate = "installed_legacy_root_contains_nested_frame"
    b.relationship(
        "filesystem_membership",
        predicate,
        left,
        right,
        "supported_sampled",
        proof=(proof,),
        eligibility=(
            b.dep(
                _TEST("transport_membership", True),
                source=child.index,
                support=proof,
            ),
        ),
    )


def _from_source(b: Build, row: Observation) -> None:
    kind, predicate = _DECLARATION_PREDICATES[row.kind]
    source = b.index.sources[row.source_index]
    cite = b.observation(row)
    frame = b.cite(source.index)
    b.relationship(
        kind,
        predicate,
        b.endpoint("filesystem_source_frame", "filesystem_artifact", frame),
        b.endpoint(row.kind, "source_observation", cite),
        "supported_sampled",
        proof=(b.support(frame, cite),),
        eligibility=(
            b.dep(
                _TEST("transport_membership", True),
                source=source.index,
                support=b.support(cite),
            ),
        ),
    )


def _ssh_context(b: Build, row: Observation, known: dict[Extent, Observation]) -> None:
    context = row.context_ref
    if context is None:
        return
    header = known.get(context)
    source = row.source_index
    right = b.endpoint("ssh.declaration", "source_observation", b.observation(row))
    cite = b.cite(source, "ssh_match_context", extent=context)
    if (
        header is not None
        and header.source_index == source
        and (header.scalar("directive") or "").lower() == "match"
        and header.scalar("value") is not None
    ):
        left = b.endpoint(
            "ssh_match_header", "source_observation", b.observation(header)
        )
        status: Disposition = "supported_sampled"
    else:
        left = b.endpoint("ssh_context_extent", "source_observation", cite)
        status = "insufficient_evidence"
    b.relationship(
        "ssh_conditional_context",
        "declaration_follows_source_match_boundary",
        left,
        right,
        status,
        proof=(b.support(cite, b.observation(row)),),
        eligibility=(
            b.dep(
                _TEST(
                    "required_field",
                    status == "supported_sampled",
                    "ssh_match_header_unresolved",
                ),
                source=source,
                support=b.support(cite),
            ),
            b.dep(_TEST("effective_resolution", None, "ssh_match_effect_unobserved")),
        ),
    )


def _paths(b: Build) -> dict[int, bytes]:
    paths: dict[int, bytes] = {}
    for source in b.index.sources:
        b.budget.tick()
        fs = source.record.filesystem
        if fs is not None:
            paths[source.index] = (
                source.record.name.encode("ascii")
                if source.parent is None
                else posixpath.join(paths[source.parent], fs.member)
            )
    return paths


def _unit_candidate(
    b: Build,
    kind: str,
    source: Source,
    ref: int,
    candidates: list[Source],
    source_type: str,
) -> None:
    b.candidates(1, len(candidates))
    b.fanout(kind, ref, len(candidates))
    predicate = (
        "exact_unit_name_in_observed_drop_in_directory"
        if kind == "systemd_drop_in"
        else "lexical_target_matches_acquired_unit_path"
    )
    left = b.endpoint(source_type, "filesystem_artifact", ref)
    effective = b.dep(
        _TEST(
            "effective_resolution", None, "effective_systemd_configuration_unobserved"
        )
    )
    if not candidates:
        b.relationship(
            kind,
            predicate,
            left,
            None,
            "insufficient_evidence",
            eligibility=(
                effective,
                b.dep(
                    _TEST("candidate_set", None, "no_matching_acquired_unit_frame"),
                    source=source.index,
                    support=b.support(ref),
                ),
            ),
        )
    for unit in candidates:
        unit_ref = _member(b, unit)
        b.fanout(kind, unit_ref, 1)
        b.relationship(
            kind,
            predicate,
            left,
            b.endpoint("systemd_unit_frame", "filesystem_artifact", b.cite(unit.index)),
            "ambiguous_candidate",
            proof=(b.support(ref, unit_ref),),
            eligibility=(effective,),
        )


def configuration(b: Build, accounts: Declarations) -> None:
    paths = _paths(b)
    units: dict[bytes, list[Source]] = defaultdict(list)
    for source in b.index.sources:
        fs = source.record.filesystem
        if source.record.selection == "unit-member" and fs and fs.before:
            units[paths[source.index]].append(source)
    for source in b.index.sources:
        b.budget.tick()
        _membership(b, source)
        fs = source.record.filesystem
        if fs is None or not fs.member:
            continue
        if source.record.selection == "drop-in" and fs.member.endswith(
            (b".service.d", b".timer.d")
        ):
            _unit_candidate(
                b,
                "systemd_drop_in",
                source,
                _member(b, source),
                units.get(paths[source.index][:-2], []),
                "systemd_drop_in_frame",
            )
        if (
            source.record.name in _SPOOL
            and source.record.selection == "member"
            and source.record.source_type == "regular_file"
        ):
            accounts.match(
                "cron_spool_account",
                "uid",
                fs.member,
                source.index,
                _member(b, source),
                "cron_spool_member",
                scope="filesystem_artifact",
                extra=(
                    b.dep(
                        _TEST(
                            "effective_resolution",
                            None,
                            "effective_cron_spool_owner_unobserved",
                        )
                    ),
                ),
            )
        if source.record.selection == "authorized-key-stat" and fs.before is not None:
            accounts.match(
                "authorized_keys_home_account",
                "uid",
                fs.member,
                source.index,
                _member(b, source),
                "authorized_keys_home_name",
                scope="filesystem_artifact",
                extra=(
                    b.dep(
                        _TEST(
                            "effective_resolution", None, "ssh_authorization_unobserved"
                        )
                    ),
                ),
            )

    headers: dict[Extent, Observation] = {}
    for row in b.index.observations:
        b.budget.tick()
        if row.kind in _DECLARATION_PREDICATES:
            _from_source(b, row)
        source = b.index.sources[row.source_index]
        if (
            row.kind == "systemd.link"
            and source.record.selection
            in (
                "unit-link",
                "unit-member",
            )
            and (target := token(row, "target"))
        ):
            # This is a lexical candidate only. In particular, normalizing
            # .. cannot establish what a traversal through links would visit.
            path = posixpath.normpath(
                posixpath.join(posixpath.dirname(paths[source.index]), target)
            )
            _unit_candidate(
                b,
                "systemd_link_unit",
                source,
                b.field(row, "target"),
                units.get(path, []),
                "systemd_link_observation",
            )
        if row.kind == "ssh.declaration":
            _ssh_context(b, row, headers)
            if (row.scalar("directive") or "").lower() == "match":
                headers[row.raw_ref] = row
        if row.kind == "cron.declaration" and (name := token(row, "user")) is not None:
            accounts.match(
                "cron_user_account",
                "uid",
                name,
                source.index,
                b.field(row, "user"),
                "cron_user_token",
                extra=(
                    b.dep(
                        _TEST(
                            "effective_resolution",
                            None,
                            "effective_cron_execution_identity_unobserved",
                        )
                    ),
                ),
            )


def authentication(b: Build, accounts: Declarations) -> None:
    for row in b.index.observations:
        b.budget.tick()
        if row.clock is None:
            continue
        clock = row.clock
        scope = "authentication_event"
        context: dict[str, object] = {"clock_basis": clock.basis}
        evidence = b.observation(row)
        supported_fields = (
            "program",
            "identifier",
            "pid_token",
            "local_timestamp",
            "offset_timestamp",
            "boot_id",
            "realtime_usec",
            "monotonic_usec",
        )
        deps = []
        for name in supported_fields:
            if row.scalar(name) is not None:
                deps.append(
                    b.dep(
                        assess_field(row, name),
                        source=row.source_index,
                        support=b.support(b.field(row, name)),
                    )
                )
        if clock.basis == "local_unknown_year_zone":
            reason = "authentication_year_and_zone_unobserved"
        elif clock.basis == "declared_offset":
            reason = "offset_timestamp_has_no_boot_or_process_binding"
        elif not clock.boot_id or not clock.monotonic_usec or not clock.realtime_usec:
            reason = "journal_boot_or_clock_component_unobserved"
        else:
            reason = "journal_clock_not_bound_to_process_sample"
        deps.append(
            b.dep(
                _TEST("clock", None, reason),
                source=row.source_index,
                support=b.support(evidence),
            )
        )
        deps.append(
            b.dep(
                _TEST(
                    "identity_resolution", None, "event_process_binding_unestablished"
                ),
                source=row.source_index,
                support=b.support(evidence),
            )
        )
        if row.kind == "authentication.file":
            name_value = token(row, "user")
            accounts.match(
                "authentication_account",
                "uid",
                name_value,
                row.source_index,
                b.field(row, "user") if name_value is not None else evidence,
                "source_reported_authentication_event",
                scope=scope,
                extra=tuple(deps),
                context=context,
            )
        else:
            uid = row.scalar("observed_uid")
            if uid is not None:
                accounts.match(
                    "journal_local_number",
                    "uid",
                    int(uid),
                    row.source_index,
                    b.field(row, "observed_uid"),
                    "journal_reported_emitter_uid",
                    scope=scope,
                    extra=tuple(deps),
                    context=context,
                )
            else:
                # Keep clock and withholding eligibility even with no admitted UID.
                accounts.match(
                    "journal_local_number",
                    "uid",
                    None,
                    row.source_index,
                    evidence,
                    "journal_event",
                    scope=scope,
                    extra=tuple(deps),
                    context=context,
                )
