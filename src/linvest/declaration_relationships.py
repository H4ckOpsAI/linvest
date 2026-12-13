"""Relationships between acquired local declarations and observed tokens."""

from collections import defaultdict
from collections.abc import Iterable
from itertools import combinations

from .eligibility import Assessment, assess_field
from .identity import Observation, Source
from .normal_sources import Extent
from .relationship_model import Build, Disposition
from .volatile_relationships import Directory

_TEST = Assessment.test
Name = bytes


def token(row: Observation, key: str) -> Name | None:
    value = row.scalar(key)
    if value is None:
        return None
    return value.encode(row.component(key).encoding or "utf-8")


class Declarations:
    def __init__(self, b: Build) -> None:
        self.b = b
        self.names: dict[tuple[str, Name], list[Observation]] = defaultdict(list)
        self.numbers: dict[tuple[str, int], list[Observation]] = defaultdict(list)
        self.conflicts: dict[str, list[int]] = defaultdict(list)
        self.sources: tuple[Source, ...] = tuple(
            source
            for source in b.index.sources
            if source.record.name in ("/etc/passwd", "/etc/group")
        )
        self.groups = []
        for row in b.index.observations:
            b.budget.tick()
            if row.declaration is None:
                continue
            group = row.kind == "group.declaration"
            key = "gid" if group else "uid"
            name = token(row, "name")
            number = row.component(key).value
            if name is not None:
                self.names[key, name].append(row)
            if isinstance(number, int):
                self.numbers[key, number].append(row)
            if group:
                self.groups.append(row)
        self._compare()

    def coverage(self, key: str) -> tuple[int, ...]:
        source_path = "/etc/passwd" if key == "uid" else "/etc/group"
        deps = tuple(
            dep
            for source in self.sources
            if source.record.name == source_path
            for dep in (*self.b.scope_deps(source.scope), *self.b.source_deps(source))
        )
        if deps:
            return deps
        scopes = tuple(
            i
            for i, s in enumerate(self.b.index.scopes)
            if s.acquisition.scope_id == "accounts"
        )
        if scopes:
            return tuple(dep for i in scopes for dep in self.b.scope_deps(i))
        return (
            self.b.dep(
                _TEST("requested_scope", False, "local_declarations_not_requested")
            ),
        )

    def _compare(self) -> None:
        for (key, _), rows in self.names.items():
            fields = (key, "gid") if key == "uid" else ("gid",)
            self._compare_bucket(rows, fields, "one_numeric_value_per_local_name")
        for rows in self.numbers.values():
            self._compare_bucket(rows, ("name",), "one_local_name_per_numeric_value")

    def _compare_bucket(
        self,
        rows: list[Observation],
        fields: tuple[str, ...],
        claim: str,
    ) -> None:
        if len(rows) < 2:
            return
        b = self.b
        b.candidates(len(rows), 0)
        # Compare only lines from one declaration source. A different acquisition
        # can legitimately observe a changed declaration.
        by_source: dict[int, list[Observation]] = defaultdict(list)
        for row in rows:
            b.budget.tick()
            by_source[row.source_index].append(row)
        for source, group in by_source.items():
            b.charge_candidates(len(group) * (len(group) - 1) // 2)
            for row in group:
                b.fanout(claim, b.observation(row), len(group) - 1)
            for left, right in combinations(group, 2):
                b.budget.tick(len(fields))
                for field in fields:
                    a, z = left.component(field), right.component(field)
                    if (
                        a.value is None
                        or z.value is None
                        or (a.value == z.value and a.encoding == z.encoding)
                    ):
                        continue
                    pos = b.conflict(
                        "declaration_conflict",
                        claim + ":" + field,
                        b.field(left, field),
                        b.field(right, field),
                        "incompatible_single_value_mapping_in_source",
                        {"declaration_source": source},
                    )
                    self.conflicts[left.observation_id].append(pos)
                    self.conflicts[right.observation_id].append(pos)

    def match(
        self,
        kind: str,
        key: str,
        value: int | Name | None,
        source: int,
        reference: int,
        left_type: str,
        *,
        scope: str = "source_observation",
        extra: tuple[int, ...] = (),
        inherited: tuple[int, ...] = (),
        context: dict[str, object] | None = None,
    ) -> None:
        b = self.b
        component = key if isinstance(value, int) else "name"
        if value is None:
            matches: list[Observation] = []
        elif isinstance(value, int):
            matches = self.numbers.get((key, value), [])
        else:
            matches = self.names.get((key, value), [])
        b.candidates(1, len(matches))
        b.fanout(kind, reference, len(matches))
        left = b.endpoint(left_type, scope, reference)
        context = context or {}
        eligibility = (*extra, *self.coverage(key))
        predicate = (
            "equal_local_number"
            if kind in ("process_local_number", "journal_local_number")
            else "equal_local_name_bytes"
        )
        if not matches:
            missing = (
                "required_component_unobserved"
                if value is None
                else "no_matching_admitted_local_declaration"
            )
            b.relationship(
                kind,
                predicate,
                left,
                None,
                "insufficient_evidence",
                eligibility=(
                    *eligibility,
                    b.dep(_TEST("candidate_set", None, missing), source=source),
                ),
                contradictions=inherited,
                context=context,
            )
        for match in matches:
            field = b.field(match, component)
            b.fanout(kind, field, 1)
            right = b.endpoint(
                match.kind, "local_declaration_source", b.observation(match)
            )
            name = token(match, "name")
            number = match.component(key).value
            ambiguous = (
                len(matches) > 1
                or (name is not None and len(self.names[key, name]) > 1)
                or (isinstance(number, int) and len(self.numbers[key, number]) > 1)
            )
            local = tuple(self.conflicts.get(match.observation_id, ()))
            disposition: Disposition = (
                "supported_sampled"
                if kind == "process_local_number" and not ambiguous
                else "ambiguous_candidate"
            )
            b.relationship(
                kind,
                predicate,
                left,
                right,
                disposition,
                proof=(b.support(reference, field),),
                eligibility=(
                    *eligibility,
                    b.dep(
                        _TEST(
                            "identity_resolution",
                            not ambiguous,
                            "multiple_local_declarations",
                        ),
                        source=match.source_index,
                        support=b.support(field),
                    ),
                    b.dep(
                        _TEST(
                            "effective_resolution",
                            None,
                            "effective_nss_resolution_unobserved",
                        ),
                        source=match.source_index,
                    ),
                    b.dep(
                        _TEST(
                            "contradiction",
                            not local,
                            "single_local_mapping_conflicted",
                        ),
                        source=match.source_index,
                    ),
                ),
                contradictions=tuple(dict.fromkeys((*inherited, *local))),
                context=context,
            )

    def credentials(self, directories: Iterable[Directory]) -> None:
        b = self.b
        for directory in directories:
            proc = directory.process
            status = b.single(proc.samples.get("status"))
            source = proc.samples.get("status", directory.anchor)
            for key in ("uid", "gid"):
                for label in ("real", "effective", "saved", "filesystem"):
                    b.budget.tick()
                    component = key + "_" + label
                    assessment = assess_field(status, component)
                    value = status.component(component).value if status else None
                    observed = status is not None and isinstance(value, int)
                    support = (
                        b.field(status, component)
                        if observed and status is not None
                        else b.cite(source)
                    )
                    self.match(
                        "process_local_number",
                        key,
                        value if isinstance(value, int) else None,
                        source,
                        support,
                        "process_status_component" if observed else "process_directory",
                        scope="artifact_directory",
                        inherited=directory.conflicts,
                        extra=(
                            *directory.identity_deps,
                            b.dep(
                                assessment,
                                source=source,
                                support=b.support(support) if observed else None,
                            ),
                            b.dep(
                                _TEST(
                                    "identity_resolution",
                                    None,
                                    "credential_id_mapping_unobserved",
                                )
                            ),
                        ),
                        context={
                            "directory_source": directory.anchor,
                            "directory_pid": proc.directory_pid,
                            "component": component,
                        },
                    )

    def members(self) -> None:
        b = self.b
        for group in self.groups:
            component = group.component("members")
            members = token(group, "members")
            if not members or component.support is None:
                continue
            offset = component.support.offset
            # Split the positively supported field bytes, retaining each exact
            # member token. A repeated token has a distinct source position.
            for name in members.split(b","):
                b.budget.tick()
                extent = Extent(group.raw_ref.artifact_id, offset, len(name))
                extent.check(component.support)
                support = b.cite(
                    group.source_index, "group_member_token", group, extent
                )
                self.match(
                    "group_member_account",
                    "uid",
                    name,
                    group.source_index,
                    support,
                    "group_member_token",
                    extra=(
                        b.dep(
                            _TEST(
                                "effective_resolution",
                                None,
                                "effective_supplementary_membership_unobserved",
                            )
                        ),
                    ),
                    inherited=tuple(self.conflicts.get(group.observation_id, ())),
                )
                offset += len(name) + 1
