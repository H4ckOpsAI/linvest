"""Generate only the versioned, hand-authored reference interpretation."""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from . import storage, synthetic
from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Limits,
    Rejected,
    decode,
    deterministic_bytes,
    require,
)
from .derived import _validate_analysis
from .persistence import verified


@dataclass(frozen=True)
class Replay:
    analysis_id: str
    manifest_sha256: str
    disposition: str
    capture_state: str


class ReplayPublicationError(Rejected):
    def __init__(self, code: str, result: Replay) -> None:
        super().__init__(code)
        self.result = result


def replay(case: int, bundle: str, limits: Limits = DEFAULT_LIMITS) -> Replay:
    budget = Budget(limits)
    storage.check_case(case)
    budget.tick()
    with storage.folder(case, "bundles") as bundles:
        snapshot = verified(bundles, bundle, budget)
    require(snapshot.mode != "live", "unsupported.live_replay")
    doc = decode(snapshot.manifest_bytes, budget)
    # Match every observation, context, selector and descriptor to the pinned
    # reference, allowing only coordinator identities and effective ceilings.
    slots = [row["slot_id"] for row in doc["attempts"]]
    unattempted_auth = doc["state"] == "incomplete" and slots == list(
        synthetic.SLOTS[:-1]
    )
    require(
        unattempted_auth or slots == list(synthetic.SLOTS), "synthetic.replay_profile"
    )
    oracle = synthetic.reference("manifest.json")
    attempts: dict[str, str | None] = {}
    if doc["state"] == "incomplete":
        oracle.update(state="incomplete", reasons=["interrupted"])
        oracle["context"].update(ended_utc=None, duration_ns=None)
        if unattempted_auth:
            attempts["aa"] = None
            oracle["attempts"].pop()
    for actual, expected in zip(doc["attempts"], oracle["attempts"], strict=True):
        attempts[expected["attempt_id"]] = actual["attempt_id"]
        expected["attempt_id"] = actual["attempt_id"]
    for row in oracle["artifacts"]:
        row["attempt_id"] = attempts[row["attempt_id"]]
    for key in ("investigation_id", "bundle_id", "capture_id"):
        oracle[key] = doc[key]
    oracle["context"]["limits"] = doc["context"]["limits"]
    require(
        deterministic_bytes(doc) == deterministic_bytes(oracle),
        "synthetic.replay_profile",
    )
    analysis = synthetic.reference("analysis.json")
    aid = "analysis-" + storage.token()
    analysis.update(
        analysis_id=aid,
        bundle_id=bundle,
        capture_id=snapshot.capture_id,
        manifest_sha256=snapshot.manifest_sha256,
    )
    for entity in analysis["payload"]["entities"]:
        entity["identity"]["capture_id"] = snapshot.capture_id
    if unattempted_auth:
        analysis["payload"]["evaluations"][1]["reasons"] = [
            "insufficient_coverage",
            "interrupted",
        ]
    for evaluation in analysis["payload"]["evaluations"]:
        for item in evaluation["requirements"]:
            ref = item["scope_ref"]
            ref["attempt_id"] = attempts[ref["attempt_id"]]
    data = deterministic_bytes(analysis)
    checked = _validate_analysis(snapshot, data, budget.phase())
    if checked.disposition != "valid":
        raise Rejected(checked.diagnostics[0].code)
    result = Replay(aid, snapshot.manifest_sha256, "analysis_valid", doc["state"])
    return publish(case, result, "analysis.json", data, budget)


def publish(
    case: int, result: Replay, filename: str, data: bytes, budget: Budget
) -> Replay:
    """Publish one installed derived document into a fresh private analysis directory."""
    prefix = {
        "analysis.json": "analysis",
        "normalized.json": "normalized",
        "investigation.json": "investigation",
        "correlation.json": "correlation",
        "detection.json": "detection",
    }.get(filename)
    if prefix is None:
        raise Rejected("publication.destination")
    return _publish(case, result, prefix, {filename: data}, budget)


def publish_report(
    case: int, result: Replay, files: Mapping[str, bytes], budget: Budget
) -> Replay:
    require(
        bool(files) and files.keys() <= {"report.json", "report.md"},
        "publication.destination",
    )
    return _publish(case, result, "report", files, budget)


def _publish(
    case: int, result: Replay, prefix: str, files: Mapping[str, bytes], budget: Budget
) -> Replay:
    aid = result.analysis_id
    require(
        re.fullmatch(f"{prefix}-[a-f0-9]{{32}}", aid) is not None,
        "publication.destination",
    )
    budget.tick()
    storage.mkdir(case, "analyses", shared=True)
    with storage.folder(case, "analyses") as analyses:
        temp = ".replay-" + storage.token()
        budget.tick()
        identity = None
        created = visible = synced = False
        try:
            os.mkdir(temp, 0o700, dir_fd=analyses)
            created = True
            # Keep staging creation and its parent sync inside the cleanup boundary.
            os.fsync(analyses)
            with storage.folder(analyses, temp) as candidate:
                for filename, data in files.items():
                    storage.store_file(candidate, filename, data, budget)
                os.fsync(candidate)
                budget.tick()
                identity = os.fstat(candidate)
                storage.rename_new(analyses, temp, analyses, aid)
                visible = True
                os.fsync(analyses)
                synced = True
                budget.tick(0)
            return result
        except (Rejected, OSError, KeyboardInterrupt) as error:
            if synced:
                if isinstance(error, Rejected):
                    code = "publication.synced_deadline"
                elif isinstance(error, KeyboardInterrupt):
                    code = "publication.synced_interrupted"
                else:
                    code = "publication.synced_error"
                raise ReplayPublicationError(
                    code,
                    replace(result, disposition="published_synced"),
                ) from None
            if not visible and identity is not None:
                # Rename can become visible before the caller gets its result.
                try:
                    dest = os.stat(aid, dir_fd=analyses, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                except (OSError, KeyboardInterrupt):
                    raise ReplayPublicationError(
                        "publication.existing_unconfirmed",
                        replace(result, disposition="unconfirmed"),
                    ) from None
                else:
                    visible = (dest.st_dev, dest.st_ino) == (
                        identity.st_dev,
                        identity.st_ino,
                    )
            if visible:
                raise ReplayPublicationError(
                    "publication.visible_sync_unconfirmed",
                    replace(result, disposition="visible_sync_unconfirmed"),
                ) from None
            # This invocation exclusively created one directory and its allowlisted files.
            if created:
                try:
                    with storage.folder(analyses, temp) as candidate:
                        for filename in files:
                            try:
                                os.unlink(filename, dir_fd=candidate)
                            except FileNotFoundError:
                                pass
                    os.rmdir(temp, dir_fd=analyses)
                except OSError:
                    pass
            raise
