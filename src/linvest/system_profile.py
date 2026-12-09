"""Explicitly selected expanded Linux policy. Historical validation is pure."""

from __future__ import annotations

import hashlib

from . import registry
from . import system_policy as policy
from .contract import Document, Limits, deterministic_bytes, require
from .live_framing import MAX_RECORDS
from .live_profile import (
    COLLECTORS as VOLATILE_COLLECTORS,
)
from .live_profile import (
    SCOPED,
    LiveProfile,
    ceiling,
    change_scope,
    open_scope,
    skeleton,
    timestamp,
)
from .live_sources import MAX_BATCH, REASONS

COLLECTORS = (
    *VOLATILE_COLLECTORS,
    *(
        registry.Collector(
            slot,
            "linux." + slot.removeprefix("system-"),
            "1.0.0",
            0,
            int(slot == "system-auth"),
        )
        for slot in policy.SLOTS
    ),
)
LIMITATIONS = [
    "Local files exclude remote NSS providers. Account data with a non-marker password field is withheld.",
    "Sudo and SSH includes and external authorization are incomplete. Configuration does not establish effective authorization.",
    "Cron scripts and configured references are outside scope. Systemd unit presence and link text do not establish runtime state.",
    "Authentication file suffixes and selected journal output have bounded and permission-limited visibility.",
]


SELECTORS = {
    scope: {
        "sources": [source.path for source in sources],
        "policy_sha256": hashlib.sha256(
            deterministic_bytes(
                {
                    "inventory": [source.selector() for source in sources],
                }
            )
        ).hexdigest(),
    }
    for scope, sources in policy.INVENTORY.items()
}


class SystemProfile(LiveProfile):
    @staticmethod
    def skeleton(
        stage: str, case: str, capture: str, ctx: Document, limits: Limits
    ) -> Document:
        doc = skeleton(stage, case, capture, ctx, limits)
        context = doc["context"]
        context.update(
            profile_id=policy.PROFILE_ID,
            profile_version="1.0",
            limitations=[*context["limitations"], *LIMITATIONS],
        )
        bounds = context["limits"]
        # Derive from uncapped volatile maxima before applying user ceilings.
        baseline = ceiling(Limits())
        bounds["run_bytes"] = min(
            baseline["run_bytes"] + (1536 << 10), limits.logical_bytes
        )
        bounds["source_records"] = min(
            baseline["source_records"] + policy.MAX_NEW_RECORDS, limits.records
        )
        doc["plan"].extend(
            {
                "slot_id": c.slot,
                "collector_id": c.identifier,
                "collector_version": c.version,
                "requested": [
                    {
                        "scope_id": scope,
                        "domain": c.identifier.split(".")[1],
                        "selector": {
                            "sources": list(SELECTORS[scope]["sources"]),
                            "policy_sha256": SELECTORS[scope]["policy_sha256"],
                        },
                    }
                    for scope in policy.SLOTS[c.slot]
                ],
            }
            for c in registry.schedule(COLLECTORS)
            if c.slot in policy.SLOTS
        )
        return doc

    def admission(
        self, row: Document, metadata: Document
    ) -> tuple[Document, Document, int]:
        if row["slot_id"] not in policy.SLOTS:
            return super().admission(row, metadata)
        require(
            metadata.keys()
            == {
                "scope",
                "batch",
                "length",
                "records",
                "usable",
                "issues",
                "started_utc",
                "ended_utc",
            },
            "system.claim",
        )
        sid = metadata["scope"]
        scope = open_scope(row, sid)
        require(
            not scope["observed"]
            and type(metadata["batch"]) is int
            and metadata["batch"] == 0
            and type(metadata["length"]) is int
            and 0 < metadata["length"] <= MAX_BATCH
            and type(metadata["records"]) is int
            and 0 < metadata["records"] <= MAX_RECORDS
            and metadata["usable"] is True
            and issues(metadata["issues"])
            and timestamp(metadata["started_utc"])
            and timestamp(metadata["ended_utc"]),
            "system.claim",
        )
        descriptor = {
            "scope_id": sid,
            "source": f"linux-system-observations/{sid}/0",
            "method": "file_read",
            "source_format": policy.SOURCE_FORMAT,
            "source_format_version": "1",
            "started_utc": metadata["started_utc"],
            "ended_utc": metadata["ended_utc"],
            "completeness": "complete",
            "reasons": [],
            "sensitivity": "restricted",
        }
        scope.update(coverage="partial", observed=[dict(metadata)])
        return descriptor, change_scope(row, scope), metadata["length"]

    def check_payload(
        self, claim: Document, data: bytes | bytearray, enumeration: bytes | None = None
    ) -> bytes | None:
        if claim["scope"] not in policy.INVENTORY:
            return super().check_payload(claim, data, enumeration)
        actual = policy.source_claim(claim["scope"], data)
        require(
            deterministic_bytes(actual) == deterministic_bytes(claim), "system.claim"
        )
        return enumeration

    def observation(self, row: Document, claim: Document) -> Document:
        if row["slot_id"] not in policy.SLOTS:
            return super().observation(row, claim)
        require(
            claim.keys() == {"scope", "reasons"} and issues(claim["reasons"]),
            "system.scope",
        )
        scope = open_scope(row, claim["scope"])
        seen = scope["observed"]
        reasons = claim["reasons"]
        require(
            reasons == seen[0]["issues"]
            if seen
            else bool(reasons) and all(reason in policy.ACCESS for reason in reasons),
            "system.coverage",
        )
        scope.update(
            coverage=("partial" if reasons else "complete") if seen else "unavailable",
            limitations=[SCOPED] if reasons else [],
            reasons=reasons,
        )
        return change_scope(row, scope)


def issues(value: object) -> bool:
    return (
        isinstance(value, list)
        and all(
            isinstance(reason, str) and reason in (*REASONS[1:], "time_limit")
            for reason in value
        )
        and value == sorted(set(value))
    )


SYSTEM = SystemProfile(
    policy.PROFILE_ID, "1.0", 2, COLLECTORS, method="kernel_interface"
)
