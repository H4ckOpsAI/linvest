"""Bounded scheduling of bundled capture slots."""

from collections.abc import Mapping
from dataclasses import dataclass

from .contract import Document, require


@dataclass(frozen=True)
class Collector:
    slot: str
    identifier: str
    version: str
    volatility: int
    priority: int
    prerequisite: str | None = None
    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def withheld(self, statuses: Mapping[str, str]) -> str | None:
        if any(statuses.get(dep) != "success" for dep in self.required):
            return "dependency_unavailable"
        return self.prerequisite


BUNDLED = (
    Collector("process", "fixture.process", "1.0.0", 2, 1),
    Collector("socket", "fixture.socket", "1.0.0", 2, 0),
    Collector("static", "fixture.static", "1.0.0", 1, 0),
    Collector("auth", "fixture.auth", "1.0.0", 0, 0, "permission_denied"),
)


def schedule(entries: tuple[Collector, ...]) -> list[Collector]:
    require(len(entries) <= 64, "plan.size")
    pending = {c.identifier: c for c in entries}
    require(
        len(pending) == len(entries) == len({c.slot for c in entries}), "plan.duplicate"
    )
    for c in entries:
        require(len(c.required) + len(c.optional) <= 64, "plan.size")
        require(set(c.required + c.optional) <= pending.keys(), "plan.unknown")
    ordered = []
    while pending:
        ready = [
            c
            for c in pending.values()
            if pending.keys().isdisjoint(c.required + c.optional)
        ]
        require(bool(ready), "plan.cycle")
        head = min(ready, key=lambda c: (-c.volatility, -c.priority, c.identifier))
        ordered.append(pending.pop(head.identifier))
    return ordered


def effective(plan: list[Document]) -> list[Collector]:
    ordered = schedule(BUNDLED)
    require(len(plan) == len(ordered), "plan.binding")
    for c, row in zip(ordered, plan, strict=True):
        require(
            (c.slot, c.identifier, c.version)
            == (row["slot_id"], row["collector_id"], row["collector_version"]),
            "plan.binding",
        )
    return ordered
