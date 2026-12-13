"""Claim-specific dependencies over an admitted investigation view."""

from dataclasses import dataclass
from typing import Literal

from .identity import Observation, Scope, Source

State = Literal["satisfied", "unsatisfied", "unknown"]
Axis = Literal[
    "requested_scope",
    "collector_execution",
    "observed_scope",
    "acquisition_coverage",
    "collection_limits",
    "artifact_presence",
    "parser_availability",
    "source_interpretation",
    "required_field",
    "identity_resolution",
    "namespace",
    "clock",
    "contradiction",
    "selection",
    "candidate_set",
    "effective_resolution",
    "transport_membership",
]


@dataclass(frozen=True, slots=True)
class Assessment:
    axis: Axis
    state: State
    reasons: tuple[str, ...] = ()

    @classmethod
    def test(cls, axis: Axis, result: bool | None, *reasons: str) -> "Assessment":
        if result is None:
            return cls(axis, "unknown", reasons)
        if result:
            return cls(axis, "satisfied")
        return cls(axis, "unsatisfied", reasons)


def assess_scope(scope: Scope | None) -> tuple[Assessment, ...]:
    """Evaluate acquisition axes independently, without treating gaps as negatives."""
    test = Assessment.test
    if scope is None:
        return (
            test("requested_scope", False, "scope_not_requested"),
            test("collector_execution", None, "scope_not_requested"),
            test("observed_scope", None, "scope_not_requested"),
            test("acquisition_coverage", None, "scope_not_requested"),
            test("collection_limits", None, "scope_not_requested"),
            test("artifact_presence", None, "scope_not_requested"),
        )
    acquisition = scope.acquisition
    status = acquisition.attempt_status
    limits = tuple(item for item in acquisition.reasons if item.endswith("_limit"))
    return (
        test("requested_scope", True),
        test(
            "collector_execution",
            None if status is None else status == "success",
            "collector_" + (status or "unattempted"),
        ),
        test(
            "observed_scope",
            None
            if scope.observed is None
            else acquisition.coverage in ("complete", "partial"),
            "scope_extent_unestablished",
        ),
        test(
            "acquisition_coverage",
            None
            if acquisition.coverage == "unknown"
            else acquisition.coverage == "complete",
            "coverage_" + acquisition.coverage,
            *acquisition.reasons,
        ),
        test(
            "collection_limits",
            False if limits else True if acquisition.coverage == "complete" else None,
            *(limits or ("limit_effect_unresolved",)),
        ),
        test("artifact_presence", scope.has_artifact, "artifact_absent"),
    )


def assess_source(source: Source) -> tuple[Assessment, ...]:
    """Assess complete interpretation of this source, independent of usable fields."""
    return (
        Assessment.test(
            "parser_availability", bool(source.parser_id), "parser_unavailable"
        ),
        Assessment.test(
            "source_interpretation",
            None
            if source.status == "unsupported"
            else source.status in ("parsed", "empty"),
            "source_" + source.status,
            *dict.fromkeys(
                reason
                for reason in (
                    source.record.reason,
                    *(r for r, _ in source.diagnostics),
                )
                if reason
            ),
        ),
    )


def assess_field(observation: Observation | None, name: str) -> Assessment:
    """Positive supported components remain usable under partial interpretation."""
    component = observation.component(name) if observation else None
    return Assessment.test(
        "required_field",
        True
        if component
        and component.support
        and component.support.length > 0
        and component.value is not None
        and component.reason is None
        else None,
        component.reason if component and component.reason else "field_unobserved",
    )
