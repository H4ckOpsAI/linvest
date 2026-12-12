"""Public API for establishing an immutable, verified original snapshot."""

from __future__ import annotations

import errno
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Diagnostic,
    Limits,
    Rejected,
    decode,
    require,
    structure,
)
from .filesystem import Entries, check_parent, directory, read_regular
from .live_profile import LIVE, payload_claims, validate_public
from .original import Coverage, validate_manifest
from .system_policy import PROFILE_ID as SYSTEM_ID


@dataclass(frozen=True)
class Acquisition:
    attempt_id: str
    scope_id: str
    sha256: str
    length: int
    source: str = field(repr=False)
    sensitivity: str


@dataclass(frozen=True)
class Snapshot:
    manifest_bytes: bytes = field(repr=False)
    manifest_sha256: str
    objects: Mapping[str, bytes] = field(repr=False)
    bundle_id: str
    capture_id: str
    host_id: str
    artifacts: Mapping[str, Acquisition]
    coverage: tuple[Coverage, ...]

    mode: str = "synthetic"

    def resolve(self, artifact_id: str, offset: int, length: int) -> memoryview:
        """Return a read-only half-open extent. Invalid IDs/ranges raise KeyError/ValueError."""
        data = self.objects[self.artifacts[artifact_id].sha256]
        if (
            type(offset) is not int
            or type(length) is not int
            or not (0 <= offset <= len(data) and 0 <= length <= len(data) - offset)
        ):
            raise ValueError("reference.range")
        return memoryview(data)[offset : offset + length]


@dataclass(frozen=True)
class Verification:
    disposition: str = "invalid"
    structure: str = "unchecked"
    integrity: str = "unchecked"
    authenticity_reference: str = "not_supplied"
    manifest_sha256: str | None = None
    capture_state: str | None = None
    coverage: tuple[Coverage, ...] = ()
    physical_bytes: int | None = None
    logical_bytes: int | None = None
    diagnostics: tuple[Diagnostic, ...] = ()
    snapshot: Snapshot | None = field(default=None, repr=False)
    profile_consistency: str = "not_applicable"


def verify_bundle(
    parent_fd: int,
    bundle_id: str,
    *,
    expected_manifest_sha256: str | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> Verification:
    """Verify one canonical bundle child of an operator-selected, pinned parent."""
    return _verify_bundle(
        parent_fd, bundle_id, Budget(limits), expected_manifest_sha256
    )


def _verify_bundle(
    parent_fd: int,
    bundle_id: str,
    budget: Budget,
    expected_manifest_sha256: str | None,
) -> Verification:
    input_limits = budget.limits.for_original()
    if input_limits != budget.limits:
        budget = budget.phase(input_limits)
    result = Verification(
        authenticity_reference="unchecked"
        if expected_manifest_sha256 is not None
        else "not_supplied"
    )
    try:
        require(
            re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", bundle_id) is not None,
            "filesystem.bundle_name",
        )
        if expected_manifest_sha256 is not None:
            require(
                re.fullmatch("[0-9a-f]{64}", expected_manifest_sha256) is not None,
                "reference.digest_format",
            )
        check_parent(parent_fd)
        entries = Entries(budget.limits.directory_entries)
        with directory(parent_fd, bundle_id) as root:
            entries.check(root, {"manifest.json", "raw"}, budget)
            data, digest = read_regular(root, "manifest.json", budget)
            result = replace(result, manifest_sha256=digest)
            if expected_manifest_sha256 is not None:
                result = replace(
                    result,
                    authenticity_reference="matched"
                    if digest == expected_manifest_sha256
                    else "mismatch",
                )
            doc = decode(data, budget)
            structure(doc, "manifest", budget)
            result = replace(result, structure="valid")
            require(doc["bundle_id"] == bundle_id, "semantic.bundle_name")
            coverage = validate_manifest(doc, budget)
            ctx = doc["context"]
            live_profile = None
            if ctx["mode"] == "live" or ctx["profile_id"] in (
                LIVE.identifier,
                SYSTEM_ID,
            ):
                result = replace(result, profile_consistency="failed")
                live_profile = validate_public(doc, budget)
                result = replace(result, profile_consistency="unchecked")
            sizes = {r["sha256"]: r["length"] for r in doc["artifacts"]}
            acquisitions = {
                r["artifact_id"]: Acquisition(
                    r["attempt_id"],
                    r["scope_id"],
                    r["sha256"],
                    r["length"],
                    r["source"],
                    r["sensitivity"],
                )
                for r in doc["artifacts"]
            }
            objects = {}
            with directory(root, "raw") as raw:
                entries.check(raw, {"sha256"}, budget)
                with directory(raw, "sha256") as blobs:
                    entries.check(blobs, set(sizes), budget)
                    for key, size in sizes.items():
                        content, actual = read_regular(blobs, key, budget, length=size)
                        require(key == actual, "integrity.digest")
                        objects[key] = content
        budget.tick()
        result = replace(
            result,
            integrity="verified",
            capture_state=doc["state"],
            coverage=coverage,
            physical_bytes=sum(sizes.values()),
            logical_bytes=sum(r["length"] for r in doc["artifacts"]),
        )
        if live_profile is not None:
            result = replace(result, profile_consistency="failed", coverage=())
            enumeration = None
            for key, claims in payload_claims(doc).items():
                for claim in claims:
                    budget.tick(claim["records"])
                    enumeration = live_profile.check_payload(
                        claim, objects[key], enumeration
                    )
            budget.tick(0)
            result = replace(result, profile_consistency="verified", coverage=coverage)
        require(
            result.authenticity_reference != "mismatch", "reference.digest_mismatch"
        )
        snapshot = Snapshot(
            data,
            digest,
            MappingProxyType(objects),
            bundle_id,
            doc["capture_id"],
            doc["context"]["host_id"],
            MappingProxyType(acquisitions),
            coverage,
            doc["context"]["mode"],
        )
        return replace(result, disposition="valid_" + doc["state"], snapshot=snapshot)
    except OSError as e:
        code = {
            errno.ENOENT: "filesystem.missing",
            errno.EXDEV: "filesystem.mount_or_escape",
            errno.ELOOP: "filesystem.link",
            errno.EACCES: "filesystem.access",
            errno.EPERM: "filesystem.access",
        }.get(e.errno or 0, "filesystem.io")
        diagnostic = Diagnostic(code, "")
    except Rejected as e:
        diagnostic = e.diagnostic
    code = diagnostic.code
    return replace(
        result,
        diagnostics=(diagnostic,),
        disposition="unsupported" if code.startswith("unsupported.") else "invalid",
        structure="invalid"
        if code.startswith(("json.", "schema."))
        else result.structure,
        integrity="failed"
        if code.startswith("integrity.")
        or code in ("filesystem.missing", "filesystem.unexpected")
        else result.integrity,
    )
