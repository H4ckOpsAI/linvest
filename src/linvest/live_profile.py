"""Trusted linux-volatile 1.0 admission and pure historical reconstruction."""

from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime

from . import live_sources as src
from . import profiles, registry, storage
from .contract import Budget, Document, Limits, Rejected, deterministic_bytes, require
from .live_framing import BOOT, HOST, MAX_RECORDS, source_claim, spans

SCOPED = "The worker closed this selector with source limitations."
SOURCE_STOPS = (*src.ACCESS_FAILURES, "byte_limit", "record_limit", "resource_limit")
LIMITATIONS = [
    "Host token is case-local. Machine identity and clock synchronization are unknown.",
    "Procfs and namespaces describe the invoking view. Visibility and kernel truthfulness are unverified.",
    "Null identity or access fields could not be established. See independent source observations.",
]
NOTES = [
    "Local UTC may step, including backwards. Durations use the local monotonic clock."
]
COLLECTORS = (
    registry.Collector("live-host", "linux.host", "1.0.0", 1, 3),
    registry.Collector("live-process", "linux.process", "1.0.0", 1, 2),
    registry.Collector("live-net", "linux.network", "1.0.0", 1, 1),
)
CLAIM_KEYS = {
    "scope",
    "batch",
    "length",
    "records",
    "selected",
    "enumerated",
    "issues",
    "started_utc",
    "ended_utc",
    "enumeration_sha256",
    "host_view",
}


def timestamp(value: object) -> bool:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9}Z", value
    ):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def ceiling(limits: Limits) -> Document:
    return {
        "artifact_bytes": min(src.MAX_BATCH, limits.artifact_bytes),
        "attempt_bytes": min(4 * src.MAX_BATCH, limits.logical_bytes),
        "run_bytes": min(
            4 * src.MAX_BATCH + 5 * (src.TABLE_BYTES + 1024) + 64 * 1024,
            limits.logical_bytes,
        ),
        "attempt_records": min(11, limits.records),
        "source_records": min(
            limits.records, len(HOST) + 4 * MAX_RECORDS + 2 * len(src.PROTOCOLS)
        ),
        "attempt_artifacts": 5,
        "attempt_work": min(65536, limits.work),
        "queue_bytes": 16384,
        "attempt_duration_ns": min(5, limits.seconds) * 10**9,
    }


def skeleton(
    stage: str, case: str, capture: str, ctx: Document, limits: Limits
) -> Document:
    selectors = {
        "context": {"sources": list(HOST)},
        "visible": {
            "view": "visible-procfs",
            "pid_limit": src.PID_LIMIT,
            "fd_limit": src.FD_LIMIT,
            "directory_entry_limit": src.ENTRY_LIMIT,
        },
    }
    return {
        "bundle_format": "linvest.evidence",
        "format_version": "1.0",
        "schema_version": "1.0",
        "bundle_id": "bundle-" + stage,
        "investigation_id": case,
        "capture_id": capture,
        "state": "incomplete",
        "reasons": ["interrupted"],
        "required_features": [],
        "artifacts": [],
        "attempts": [],
        "context": dict(
            ctx,
            mode="live",
            build="linvest-0.1.0",
            profile_id="linux-volatile",
            profile_version="1.0",
            limits=ceiling(limits),
            limitations=LIMITATIONS,
            clock_notes=NOTES,
        ),
        "plan": [
            {
                "slot_id": c.slot,
                "collector_id": c.identifier,
                "collector_version": c.version,
                "requested": [
                    {
                        "scope_id": s,
                        "domain": c.identifier.split(".")[1],
                        "selector": selectors.get(
                            s, {"table": s, "namespace": "worker-current"}
                        ),
                    }
                    for s in src.SCOPES[c.slot]
                ],
            }
            for c in COLLECTORS
        ],
    }


def scope_for(row: Document, sid: object) -> Document:
    for scope in row["scopes"]:
        if scope["scope_id"] == sid:
            return dict(scope)
    raise Rejected("live.scope")


def open_scope(row: Document, sid: object) -> Document:
    for scope in row["scopes"]:
        if not finished(scope):
            require(scope["scope_id"] == sid, "live.scope_order")
            return dict(scope)
    raise Rejected("live.duplicate")


def change_scope(row: Document, scope: Document) -> Document:
    return dict(
        row,
        scopes=[
            scope if s["scope_id"] == scope["scope_id"] else s for s in row["scopes"]
        ],
    )


def finished(scope: Document) -> bool:
    return bool(scope["coverage"] == "complete" or scope["limitations"] == [SCOPED])


def causes(values: object) -> bool:
    return (
        isinstance(values, list)
        and all(isinstance(x, str) and x in src.REASONS[1:] for x in values)
        and values == sorted(set(values))
    )


def initial_access(uid: int) -> Document:
    return {
        "boot_id": None,
        "pid_ns": None,
        "net_ns": None,
        "mount_ns": None,
        "access": {"effective_uid": uid, "capabilities": None},
    }


def host_context(context: Document, claim: Document) -> Document:
    view = claim.get("host_view")
    if claim["scope"] != "context":
        require(view is None, "live.context")
        return context
    view = claim["host_view"]
    patterns = {
        "boot_id": BOOT.decode("ascii"),
        "pid_ns": "[0-9]{1,20}",
        "net_ns": "[0-9]{1,20}",
        "mount_ns": "[0-9]{1,20}",
        "cap_mask": "[0-9a-f]{16}",
        "uid": "[0-9]{1,10}",
    }
    require(
        isinstance(view, dict)
        and view.keys() == patterns.keys()
        and all(
            v is None or isinstance(v, str) and re.fullmatch(patterns[k], v)
            for k, v in view.items()
        ),
        "live.context",
    )
    uid = context["access"]["effective_uid"]
    capabilities = None
    if view["uid"] == str(uid) and view["cap_mask"] is not None:
        mask = int(view["cap_mask"], 16)
        capabilities = [f"cap-{bit}" for bit in range(64) if mask & (1 << bit)]
    return dict(
        context,
        **{k: view[k] for k in ("boot_id", "pid_ns", "net_ns", "mount_ns")},
        access={"effective_uid": uid, "capabilities": capabilities},
    )


class LiveProfile(profiles.StreamProfile):
    skeleton = staticmethod(skeleton)

    def capture_identity(self, stage: str, investigation: str) -> str:
        return (
            "cap-"
            + hashlib.sha256(
                f"{self.identifier}/{self.version}/{stage}/{investigation}".encode()
            ).hexdigest()[:32]
        )

    def plan(
        self, stage: str, investigation: str, capture: str, limits: Limits
    ) -> Document:
        ctx = dict(
            started_utc=src.utc(time.time_ns()),
            ended_utc=None,
            duration_ns=None,
            host_id="host-" + storage.token(),
            **initial_access(os.geteuid()),
        )
        return self.skeleton(stage, investigation, capture, ctx, limits)

    def completed_context(self, context: Document, elapsed_ns: int = 0) -> Document:
        return dict(context, ended_utc=src.utc(time.time_ns()), duration_ns=elapsed_ns)

    def begin(self, slot: Document, aid: str) -> Document:
        return dict(profiles.start(slot, aid), started_utc=src.utc(time.time_ns()))

    def admission(
        self, row: Document, metadata: Document
    ) -> tuple[Document, Document, int]:
        require(metadata.keys() == CLAIM_KEYS, "live.claim")
        sid, batch = metadata["scope"], metadata["batch"]
        scope = open_scope(row, sid)
        seen = scope["observed"]
        require(
            all(
                type(metadata[k]) is int
                for k in ("batch", "length", "enumerated", "records", "selected")
            ),
            "live.claim",
        )
        total, selected = metadata["enumerated"], metadata["selected"]
        digest = metadata["enumeration_sha256"]
        require(
            0 <= total <= src.PID_LIMIT
            and batch == len(seen)
            and 0 <= batch < max(1, (total + src.BATCH_PIDS - 1) // src.BATCH_PIDS)
            and selected == min(src.BATCH_PIDS, total - batch * src.BATCH_PIDS)
            and 0 < metadata["length"] <= src.MAX_BATCH
            and 0 < metadata["records"] <= MAX_RECORDS
            and timestamp(metadata["started_utc"])
            and timestamp(metadata["ended_utc"])
            and causes(metadata["issues"]),
            "live.claim",
        )
        if sid == "visible":
            require(
                isinstance(digest, str)
                and re.fullmatch("[0-9a-f]{64}", digest) is not None
                and all(
                    s["enumerated"] == total and s["enumeration_sha256"] == digest
                    for s in seen
                ),
                "live.enumeration",
            )
        else:
            require(
                total == selected == batch == 0
                and digest is None
                and metadata["records"] == (len(HOST) if sid == "context" else 2),
                "live.claim",
            )
        desc = {
            "scope_id": sid,
            "source": f"linux-observations/{sid}/{batch}",
            "method": self.method,
            "source_format": "linvest.linux-observations",
            "source_format_version": "1",
            "started_utc": metadata["started_utc"],
            "ended_utc": metadata["ended_utc"],
            "completeness": "complete",
            "reasons": [],
            "sensitivity": "restricted",
        }
        scope.update(coverage="partial", observed=[*seen, dict(metadata)])
        return desc, change_scope(row, scope), metadata["length"]

    def check_payload(
        self, claim: Document, data: bytes | bytearray, enumeration: bytes | None = None
    ) -> bytes | None:
        actual = source_claim(claim["scope"], claim["batch"], data)
        require(deterministic_bytes(actual) == deterministic_bytes(claim), "live.claim")
        if claim["scope"] == "visible":
            first = next(spans(data))
            current = hashlib.sha256(
                memoryview(data)[: first.offset + len(first.data)]
            ).digest()
            require(enumeration is None or enumeration == current, "live.enumeration")
            return current
        return enumeration

    def observation(self, row: Document, claim: Document) -> Document:
        require(
            claim.keys() == {"scope", "reasons"} and causes(claim["reasons"]),
            "live.scope",
        )
        scope = open_scope(row, claim["scope"])
        seen = scope["observed"]
        reasons = claim["reasons"]
        if seen:
            require(
                sum(s["selected"] for s in seen) == seen[0]["enumerated"]
                and reasons == sorted({r for s in seen for r in s["issues"]}),
                "live.coverage",
            )
        else:
            require(
                bool(reasons)
                and all(
                    r in (*src.ACCESS_FAILURES, "malformed_input") for r in reasons
                ),
                "live.coverage",
            )
        scope.update(
            coverage=("partial" if reasons else "complete") if seen else "unavailable",
            limitations=[SCOPED] if reasons else [],
            reasons=reasons,
        )
        return change_scope(row, scope)

    def terminal(self, row: Document, claim: Document) -> Document:
        if (
            claim.keys() == {"status", "reason"}
            and claim["status"] == "failed"
            and claim["reason"] in SOURCE_STOPS
        ):
            return self.failure(row, claim["reason"])
        require(
            claim == {"status": "success"} and all(finished(s) for s in row["scopes"]),
            "live.terminal",
        )
        return dict(row, status="success", reasons=[])

    def failure(
        self, row: Document, reason: str, *, interrupted: bool = False
    ) -> Document:
        return dict(
            row,
            status="timed_out" if reason == "time_limit" else "failed",
            reasons=[reason],
            scopes=[
                s
                if finished(s)
                else dict(
                    s,
                    reasons=sorted(
                        {reason, *(r for c in s["observed"] for r in c["issues"])}
                    ),
                )
                for s in row["scopes"]
            ],
        )

    def withheld(self, row: Document, reason: str) -> Document:
        raise Rejected("live.prerequisite")

    def validate(
        self, doc: Document, active: str | None, stage: str, limits: Limits
    ) -> None:
        ctx = doc["context"]
        case = doc["investigation_id"]
        require(
            re.fullmatch("case-[0-9a-f]{32}", case) is not None
            and re.fullmatch("host-[0-9a-f]{32}", ctx["host_id"]) is not None
            and timestamp(ctx["started_utc"]),
            "live.context",
        )
        uid = ctx["access"]["effective_uid"]
        require(type(uid) is int and 0 <= uid < 2**32, "live.access")
        dynamic = dict(
            started_utc=ctx["started_utc"],
            host_id=ctx["host_id"],
            **initial_access(uid),
        )
        complete = doc["state"] == "complete"
        require(
            (timestamp(ctx["ended_utc"]) and type(ctx["duration_ns"]) is int)
            if complete
            else ctx["ended_utc"] is None and ctx["duration_ns"] is None,
            "live.time",
        )
        expected = self.skeleton(
            stage,
            case,
            self.capture_identity(stage, case),
            dict(dynamic, ended_utc=ctx["ended_utc"], duration_ns=ctx["duration_ns"]),
            limits,
        )
        require(
            doc["reasons"] == []
            if complete
            else len(doc["reasons"]) == 1 and doc["reasons"][0] in profiles.STOPS,
            "live.stop",
        )
        expected.update(state=doc["state"], reasons=doc["reasons"])
        rows = doc["attempts"]
        require(
            len(rows) <= len(self.collectors)
            and (not complete or len(rows) == len(self.collectors))
            and (active is None or bool(rows) and rows[-1]["attempt_id"] == active),
            "live.order",
        )
        if complete:
            require(
                sum(r["duration_ns"] or 0 for r in rows) <= ctx["duration_ns"],
                "live.time",
            )
        for i, row in enumerate(rows):
            aid = row["attempt_id"]
            require(
                re.fullmatch("[0-9a-f]{32}", aid) is not None
                and timestamp(row["started_utc"]),
                "live.attempt",
            )
            progress = dict(
                profiles.start(expected["plan"][i], aid), started_utc=row["started_utc"]
            )
            records = [a for a in doc["artifacts"] if a["attempt_id"] == aid]
            bounds = expected["context"]["limits"]
            require(
                len(records) <= bounds["attempt_artifacts"]
                and len(records) + 1 + len(row["scopes"]) <= bounds["attempt_records"]
                and all(a["length"] <= bounds["artifact_bytes"] for a in records)
                and sum(a["length"] for a in records) <= bounds["attempt_bytes"],
                "live.limit",
            )
            for s in row["scopes"]:
                sid = s["scope_id"]
                for a in (a for a in records if a["scope_id"] == sid):
                    index = len(scope_for(progress, sid)["observed"])
                    seen = scope_for(row, sid)["observed"]
                    require(
                        index < len(seen) and isinstance(seen[index], dict),
                        "live.claim",
                    )
                    desc, progress, size = self.admission(progress, seen[index])
                    require(
                        seen[index]["scope"] == sid
                        and re.fullmatch("[0-9a-f]{32}", a["artifact_id"]) is not None,
                        "live.binding",
                    )
                    expected["context"] = host_context(expected["context"], seen[index])
                    expected["artifacts"].append(
                        dict(
                            desc,
                            attempt_id=aid,
                            artifact_id=a["artifact_id"],
                            length=size,
                            sha256=a["sha256"],
                            path="raw/sha256/" + a["sha256"],
                        )
                    )
                if finished(s):
                    progress = self.observation(
                        progress, {"scope": s["scope_id"], "reasons": s["reasons"]}
                    )
            if aid == active:
                require(
                    not complete and doc["reasons"] == ["interrupted"], "live.active"
                )
            elif row["ended_utc"] is None:
                require(not complete and i == len(rows) - 1, "live.active")
                progress = self.failure(progress, doc["reasons"][0], interrupted=True)
            else:
                require(
                    timestamp(row["ended_utc"]) and type(row["duration_ns"]) is int,
                    "live.time",
                )
                if row["status"] == "success":
                    progress = self.terminal(progress, {"status": "success"})
                else:
                    require(
                        len(row["reasons"]) == 1
                        and row["reasons"][0] in (*profiles.FAILURES, *SOURCE_STOPS),
                        "live.failure",
                    )
                    progress = self.failure(progress, row["reasons"][0])
                progress.update(
                    ended_utc=row["ended_utc"], duration_ns=row["duration_ns"]
                )
            expected["attempts"].append(progress)
        require(
            sum(
                c["records"]
                for row in expected["attempts"]
                for scope in row["scopes"]
                for c in scope["observed"]
            )
            <= expected["context"]["limits"]["source_records"]
            and sum(a["length"] for a in doc["artifacts"])
            <= expected["context"]["limits"]["run_bytes"],
            "live.limit",
        )
        require(
            deterministic_bytes(doc) == deterministic_bytes(expected), "live.binding"
        )


LIVE = LiveProfile("linux-volatile", "1.0", 2, COLLECTORS, method="kernel_interface")


def validate_public(doc: Document, budget: Budget) -> LiveProfile:
    """Reconstruct published state using the acquisition ceilings it records."""
    ctx = doc["context"]
    try:
        profile = profiles.resolve(ctx["profile_id"], ctx["profile_version"])
    except Rejected:
        raise Rejected("unsupported.live_profile") from None
    if not isinstance(profile, LiveProfile):
        raise Rejected("unsupported.live_profile")
    stage = doc["bundle_id"].removeprefix("bundle-")
    require(re.fullmatch("[0-9a-f]{32}", stage) is not None, "live.binding")
    bounds = ctx["limits"]
    try:
        limits = Limits(
            artifact_bytes=bounds["artifact_bytes"],
            logical_bytes=bounds["run_bytes"],
            records=bounds["source_records"],
            work=bounds["attempt_work"],
            seconds=bounds["attempt_duration_ns"] // 10**9,
        )
    except (KeyError, ValueError):
        raise Rejected("live.limit") from None
    budget.tick(1 + sum(len(doc[key]) for key in ("plan", "attempts", "artifacts")))
    profile.validate(doc, None, stage, limits)
    budget.tick(0)
    return profile


def payload_claims(manifest: Document) -> dict[str, list[Document]]:
    """Index only after installed policy validation bound each locator and batch."""
    claims: dict[str, list[Document]] = {}
    attempts = {r["attempt_id"]: r for r in manifest["attempts"]}
    for artifact in manifest["artifacts"]:
        scope = scope_for(attempts[artifact["attempt_id"]], artifact["scope_id"])
        batch = int(artifact["source"].rsplit("/", 1)[1])
        claims.setdefault(artifact["sha256"], []).append(scope["observed"][batch])
    return claims
