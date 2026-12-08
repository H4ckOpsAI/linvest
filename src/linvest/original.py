"""Invariants across original records. The structural schema runs first."""

from __future__ import annotations

from dataclasses import dataclass

from .contract import Budget, Document, require


@dataclass(frozen=True)
class Coverage:
    slot_id: str
    attempt_id: str | None
    scope_id: str
    coverage: str
    attempt_status: str | None
    limitations: tuple[str, ...]
    reasons: tuple[str, ...]


def index(rows: list[Document], key: str) -> dict[str, Document]:
    result = {row[key]: row for row in rows}
    require(len(result) == len(rows), "semantic.duplicate_id", key)
    return result


def causes(row: Document, needed: bool = False) -> None:
    reasons = row["reasons"]
    require(reasons == sorted(set(reasons)), "semantic.reason_order")
    require(not needed or bool(reasons), "semantic.reason_missing")


def validate_manifest(doc: Document, budget: Budget) -> tuple[Coverage, ...]:
    incomplete = doc["state"] == "incomplete"
    causes(doc, incomplete)
    ctx = doc["context"]
    if None in ctx.values() or None in ctx["access"].values():
        require(bool(ctx["limitations"]), "semantic.context_limitation")
    if ctx["ended_utc"] is None or ctx["duration_ns"] is None:
        require(incomplete, "semantic.capture_time")

    slots = index(doc["plan"], "slot_id")
    requested = {key: index(row["requested"], "scope_id") for key, row in slots.items()}
    attempts = index(doc["attempts"], "attempt_id")
    artifacts = index(doc["artifacts"], "artifact_id")
    previous: dict[str, str] = {}
    attempted: set[str] = set()
    coverage: list[Coverage] = []
    by_scope: dict[tuple[str, str], str] = {}
    for aid, row in attempts.items():
        slot, retry, status = row["slot_id"], row["retry_of"], row["status"]

        require(slot in slots, "semantic.slot")
        if retry is not None:
            require(previous.get(retry) == slot, "semantic.retry")
        previous[aid] = slot
        attempted.add(slot)
        causes(
            row,
            status != "success"
            or any(row[k] is None for k in ("started_utc", "ended_utc", "duration_ns")),
        )
        if status == "timed_out":
            require("time_limit" in row["reasons"], "semantic.timeout_reason")
        scopes = index(row["scopes"], "scope_id")

        require(scopes.keys() == requested[slot].keys(), "semantic.scope_membership")
        for sid, scope in scopes.items():
            state = scope["coverage"]
            causes(scope, state != "complete")
            if status == "skipped":
                require(
                    state in ("unknown", "unavailable") and not scope["observed"],
                    "semantic.skipped_scope",
                )
            if state == "unavailable":
                require(not scope["observed"], "semantic.unavailable_extent")
            if state in ("complete", "partial"):
                require(bool(scope["observed"]), "semantic.observed_extent")
            require(
                all(observed.keys() != {"count"} for observed in scope["observed"]),
                "semantic.observed_extent",
            )
            by_scope[aid, sid] = state
            coverage.append(
                Coverage(
                    slot,
                    aid,
                    sid,
                    state,
                    status,
                    tuple(scope["limitations"]),
                    tuple(scope["reasons"]),
                )
            )
    for slot in slots.keys() - attempted:
        require(incomplete, "semantic.unattempted")
        for sid in requested[slot]:
            coverage.append(
                Coverage(slot, None, sid, "unknown", None, (), tuple(doc["reasons"]))
            )

    sizes: dict[str, int] = {}
    logical = 0
    for row in artifacts.values():
        aid, sid, digest = row["attempt_id"], row["scope_id"], row["sha256"]

        require(aid in attempts, "semantic.attempt")
        require((aid, sid) in by_scope, "semantic.artifact_scope")
        require(attempts[aid]["status"] != "skipped", "semantic.skipped_artifact")
        # An attempted read can capture a diagnostic stream without inspecting the selector.
        require(
            by_scope[aid, sid] != "unavailable" or row["method"] == "binary_stderr",
            "semantic.unavailable_artifact",
        )
        require(row["path"] == "raw/sha256/" + digest, "filesystem.artifact_path")
        causes(row, row["completeness"] != "complete")
        if row["completeness"] == "truncated":
            require("source_offset" in row, "semantic.source_offset")
        if row["method"].startswith("binary_"):
            metadata = row.get("method_metadata", {})
            require(
                metadata.get("stream") == row["method"].removeprefix("binary_"),
                "semantic.stream",
            )
        else:
            require("method_metadata" not in row, "semantic.stream")
        size = row["length"]
        require(size <= budget.limits.artifact_bytes, "limit.artifact")
        require(sizes.setdefault(digest, size) == size, "integrity.shared_length")
        logical += size
        require(logical <= budget.limits.logical_bytes, "limit.logical")
    require(sum(sizes.values()) <= budget.limits.physical_bytes, "limit.physical")
    return tuple(
        sorted(coverage, key=lambda c: (c.slot_id, c.attempt_id or "", c.scope_id))
    )


def extent(ref: Document, lengths: dict[str, int]) -> tuple[str, int, int]:
    aid, start, size = ref["artifact_id"], ref["offset"], ref["length"]
    require(aid in lengths, "reference.artifact")
    require(start <= lengths[aid] and size <= lengths[aid] - start, "reference.range")
    return aid, start, size
