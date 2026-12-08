"""The bundled reference source. All acquisition claims describe the frozen epoch."""

from __future__ import annotations

import json
import re
from importlib.resources import files

from . import registry
from .contract import Document, Limits, deterministic_bytes, require

STREAMS = {
    "process": b"41 900 77 6001 /tmp/demo-agent\n",
    "socket": b"77 6001 tcp 127.0.0.1 4444 LISTEN\n",
    "static": b"ID=fixture-linux\n",
}
SLOTS = ("process", "socket", "static", "auth")


def reference(name: str) -> Document:
    return dict(json.loads(files("linvest").joinpath("reference", name).read_bytes()))


def plan(stage: str, investigation: str, capture: str, limits: Limits) -> Document:
    doc = reference("manifest.json")
    ceilings = doc["context"]["limits"]
    ceilings.update(
        artifact_bytes=min(ceilings["artifact_bytes"], limits.artifact_bytes),
        run_bytes=min(ceilings["run_bytes"], limits.logical_bytes),
        attempt_records=min(ceilings["attempt_records"], limits.records),
        attempt_duration_ns=min(
            ceilings["attempt_duration_ns"], limits.seconds * 10**9
        ),
    )
    doc.update(
        bundle_id="bundle-" + stage,
        investigation_id=investigation,
        capture_id=capture,
        state="incomplete",
        reasons=["interrupted"],
        attempts=[],
        artifacts=[],
    )
    doc["context"].update(ended_utc=None, duration_ns=None)
    return doc


def terminal(slot: str, attempt: str, retry: str | None) -> Document:
    row: Document = reference("manifest.json")["attempts"][SLOTS.index(slot)]
    row.update(attempt_id=attempt, retry_of=retry)
    return row


def provisional(row: Document, *, observed: bool) -> Document:
    scope = row["scopes"][0]
    scope.update(
        coverage="partial" if observed else "unknown",
        observed=scope["observed"] if observed else [],
        limitations=[],
        reasons=["interrupted"],
    )
    row.update(
        status="failed", ended_utc=None, duration_ns=None, reasons=["interrupted"]
    )
    return row


def withheld(row: Document, reason: str) -> Document:
    scope = dict(
        row["scopes"][0],
        coverage="unavailable",
        observed=[],
        reasons=[reason],
        limitations=["Prerequisite check."],
    )
    return dict(
        row,
        status="skipped",
        reasons=[reason],
        started_utc=None,
        ended_utc=None,
        duration_ns=None,
        scopes=[scope],
    )


def failed(active: Document, reason: str) -> Document:
    require(
        reason in ("worker_failed", "malformed_input", "time_limit", "resource_limit"),
        "synthetic.failure",
    )
    return dict(
        active,
        status="timed_out" if reason == "time_limit" else "failed",
        ended_utc=active["started_utc"],
        duration_ns=0,
        reasons=[reason],
        scopes=[dict(active["scopes"][0], reasons=[reason])],
    )


def descriptor(slot: str, attempt: str, retry: bool) -> Document:
    row: Document = reference("manifest.json")["artifacts"][SLOTS.index(slot)]
    row.update(attempt_id=attempt)
    if retry:
        row["artifact_id"] += "2"
        row["source"] = "fixture-static-retry"
    return row


def validate_profile(
    doc: Document, active: str | None, stage: str, limits: Limits
) -> None:
    """Admit only reachable reference histories, including one optional static retry."""
    for key, prefix in (("capture_id", "cap-"), ("investigation_id", "case-")):
        require(
            bool(re.fullmatch(prefix + "[a-f0-9]{32}", doc[key])), "synthetic.identity"
        )
    expected = plan(stage, doc["investigation_id"], doc["capture_id"], limits)
    if doc["state"] == "complete":
        expected.update(state="complete", reasons=[])
        expected["context"].update(
            ended_utc=expected["context"]["started_utc"], duration_ns=0
        )
    else:
        expected["reasons"] = doc["reasons"]
        require(
            doc["reasons"]
            in (
                ["interrupted"],
                ["storage_full"],
                ["malformed_input"],
                ["write_error"],
                ["worker_failed"],
                ["byte_limit"],
                ["resource_limit"],
                ["record_limit"],
                ["time_limit"],
            ),
            "synthetic.reason",
        )
    slots = [row["slot_id"] for row in doc["attempts"]]
    require(
        any(
            slots == list(order[: len(slots)])
            for order in (SLOTS, ("process", "socket", "static", "static", "auth"))
        ),
        "synthetic.order",
    )
    artifacts = {a["attempt_id"] for a in doc["artifacts"]}
    statuses: dict[str, str] = {}
    collectors = {c.slot: c for c in registry.BUNDLED}
    for i, row in enumerate(doc["attempts"]):
        aid, slot = row["attempt_id"], row["slot_id"]
        require(bool(re.fullmatch("[0-9a-f]{32}", aid)), "synthetic.identity")
        retry = (
            doc["attempts"][i - 1]["attempt_id"]
            if i == 3 and slot == "static"
            else None
        )
        template = terminal(slot, aid, retry)
        collector = collectors[slot]
        denied = collector.withheld(statuses)
        statuses[collector.identifier] = row["status"]
        if aid in artifacts:
            require(slot != "auth", "synthetic.artifact")
            expected["artifacts"].append(descriptor(slot, aid, retry is not None))
        if row["status"] in ("failed", "timed_out") and row["ended_utc"] is not None:
            require(denied is None and len(row["reasons"]) == 1, "synthetic.failure")
            template = failed(
                provisional(template, observed=aid in artifacts), row["reasons"][0]
            )
        elif row["status"] in ("failed", "timed_out"):
            require(
                i == len(slots) - 1 and doc["state"] == "incomplete", "synthetic.active"
            )
            template = provisional(template, observed=aid in artifacts)
            template["reasons"] = template["scopes"][0]["reasons"] = doc["reasons"]
            if doc["reasons"] == ["time_limit"]:
                template["status"] = "timed_out"
        elif denied is not None:
            require(aid not in artifacts, "synthetic.artifact")
            template = withheld(template, denied)
        else:
            require((aid in artifacts) == (slot != "auth"), "synthetic.artifact")
        expected["attempts"].append(template)
    if active is not None:
        require(
            bool(slots)
            and doc["attempts"][-1]["attempt_id"] == active
            and doc["attempts"][-1]["status"] == "failed",
            "checkpoint.active",
        )
    # JSON comparison distinguishes integer metadata from booleans.
    require(
        deterministic_bytes(expected) == deterministic_bytes(doc), "synthetic.profile"
    )
