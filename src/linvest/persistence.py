"""Single-owner checkpoint, object and publication transactions."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import re
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, fields, replace

from . import profiles, registry, storage, supervision, synthetic
from .contract import (
    DEFAULT_LIMITS,
    Budget,
    Document,
    FramedArray,
    Limits,
    Rejected,
    check_framing,
    decode_with_framing_work,
    deterministic_bytes,
    require,
    structure,
)
from .filesystem import read_regular
from .live_profile import LiveProfile, host_context, payload_claims
from .live_sources import utc
from .original import validate_manifest
from .reader import Snapshot, _verify_bundle

HEX = re.compile("[a-f0-9]{32}")
DIGEST = re.compile("[a-f0-9]{64}")
# raw, tmp, checkpoint.json and raw/sha256, before counting digest objects.
STAGE_ENTRIES = 4
FRAMING_LIMITS = ("metadata_bytes", "depth", "nodes", "records", "string_chars")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Publication:
    transaction: str
    bundle_id: str
    disposition: str
    manifest_sha256: str
    capture_state: str
    physical_bytes: int
    logical_bytes: int
    objects: int
    records: int
    manifest_bytes: int
    checkpoint_bytes: int
    pending_peak_bytes: int
    coordinator_work_units: int
    elapsed_ns: int
    synthetic: bool = True


def verified(
    parent: int, name: str, budget: Budget, digest: str | None = None
) -> Snapshot:
    result = _verify_bundle(parent, name, budget.phase(), digest)
    if result.snapshot is None:
        raise Rejected(result.diagnostics[0].code)
    return result.snapshot


@dataclass
class Checkpoint:
    manifest: Document
    limits: Limits
    active: str | None = None
    sealed: bool = False

    @property
    def profile(self) -> profiles.Profile:
        ctx = self.manifest["context"]
        return profiles.resolve(ctx["profile_id"], ctx["profile_version"])

    def encode(self) -> bytes:
        body = {
            "manifest": self.manifest,
            "limits": asdict(self.limits),
            "active": self.active,
            "sealed": self.sealed,
        }
        data = deterministic_bytes(body)
        # Preserve the canonical outer key order and hash the canonical body
        # including its newline. Embed the same body without its final newline.
        trailer = f',"sha256":"{sha(data)}","version":{self.profile.checkpoint}}}\n'
        return b'{"body":' + data.removesuffix(b"\n") + trailer.encode("ascii")

    @classmethod
    def parse(
        cls, data: bytes, stage: str, budget: Budget, plan: FramedArray | None = None
    ) -> Checkpoint:
        budget = budget.phase()
        doc, saved_work = decode_with_framing_work(data, budget, plan)
        require(
            type(doc.get("version")) is int and doc["version"] in (1, 2),
            "unsupported.checkpoint",
        )
        require(doc.keys() == {"version", "body", "sha256"}, "checkpoint.fields")
        body = doc["body"]
        require(
            type(body) is dict
            and body.keys() == {"manifest", "limits", "active", "sealed"}
            and sha(deterministic_bytes(body)) == doc["sha256"],
            "checkpoint.binding",
        )
        values = body["limits"]
        require(
            type(values) is dict and values.keys() == {f.name for f in fields(Limits)},
            "checkpoint.limits",
        )
        try:
            limits = Limits(**values)
        except ValueError:
            raise Rejected("checkpoint.limits") from None
        active, sealed, manifest = body["active"], body["sealed"], body["manifest"]
        require(
            type(manifest) is dict
            and type(sealed) is bool
            and (
                active is None
                or (type(active) is str and HEX.fullmatch(active) is not None)
            ),
            "checkpoint.fields",
        )
        # Replay the framing pass only if a recorded ceiling is stricter.
        # Schema and semantic validation use the already decoded manifest once.
        structural_budget = budget
        extra_framing_work = 0
        if doc["version"] == 2:
            stricter = {
                key: getattr(limits, key)
                for key in (*FRAMING_LIMITS, "references")
                if getattr(limits, key) < getattr(budget.limits, key)
            }
            if stricter:
                structural_budget = Budget(replace(budget.limits, **stricter), budget)
                if any(key in stricter for key in FRAMING_LIMITS):
                    check_framing(data, structural_budget)
                    extra_framing_work = (
                        structural_budget.limits.work - structural_budget.remaining
                    )
        structure(manifest, "manifest", structural_budget)
        validate_manifest(manifest, budget)
        state = cls(manifest, limits, active, sealed)
        profile = state.profile
        require(doc["version"] == profile.checkpoint, "unsupported.checkpoint")
        if isinstance(profile, profiles.StreamProfile):
            # The fixed policy bounds reconstruction and framing bounds its input.
            budget.tick(
                1 + sum(len(manifest[key]) for key in ("plan", "attempts", "artifacts"))
            )
        profile.validate(manifest, active, stage, limits)
        # Historical acquisition admission includes the full pending stream,
        # even for a dedup hit. Recovery bytes and work use the current budget.
        retained: dict[str, int] = {}
        logical = 0
        acquisition = manifest["context"]["limits"]
        for count, row in enumerate(manifest["artifacts"], 1):
            budget.tick()
            size, key = row["length"], row["sha256"]
            logical += size
            require(
                size
                <= min(acquisition["artifact_bytes"], acquisition["attempt_bytes"]),
                "checkpoint.acquisition_artifact",
            )
            require(
                logical <= acquisition["run_bytes"], "checkpoint.acquisition_logical"
            )
            require(
                sum(retained.values()) + size <= limits.physical_bytes,
                "checkpoint.acquisition_physical",
            )
            require(count <= limits.records, "checkpoint.acquisition_records")
            retained[key] = size
            require(
                len(retained) + STAGE_ENTRIES <= limits.directory_entries,
                "checkpoint.acquisition_entries",
            )
        require(not sealed or active is None, "checkpoint.active")
        if not sealed:
            require(manifest["state"] == "incomplete", "checkpoint.phase")
            failed = [
                r["attempt_id"]
                for r in manifest["attempts"]
                if r["status"] == "failed" and r["ended_utc"] is None
            ]
            require(failed == ([active] if active else []), "checkpoint.active")
            if isinstance(profile, profiles.StreamProfile):
                require(manifest["reasons"] == ["interrupted"], "checkpoint.phase")
        budget.tick()
        if isinstance(profile, profiles.StreamProfile):
            require(
                budget.limits.work - budget.remaining - extra_framing_work + saved_work
                <= limits.work,
                "limit.work",
            )
        return state


class Transaction:
    def __init__(
        self,
        stage: str,
        root: int,
        tmp: int,
        blobs: int,
        bundles: int,
        budget: Budget,
        entered_ns: int,
    ) -> None:
        self.stage, self.root, self.tmp, self.blobs, self.bundles = (
            stage,
            root,
            tmp,
            blobs,
            bundles,
        )
        self.budget = budget
        self.state: Checkpoint
        self.entered_ns = entered_ns
        self.remaining_entries = budget.limits.directory_entries
        self.transfer_open = False
        self.pending_peak = 0
        self.process_enumeration: bytes | None = None
        self.started = 0.0
        self.checkpoint_failed = False
        self.staged_temporary: set[str] = set()
        self.framed_plan: FramedArray | None = None

    def commit(self, state: Checkpoint) -> None:
        require(not self.checkpoint_failed, "checkpoint.reopen_required")
        self.budget.tick(0)
        data = state.encode()
        checked = Checkpoint.parse(data, self.stage, self.budget, self.framed_plan)
        if not hasattr(self, "state") and isinstance(checked.profile, LiveProfile):
            self.framed_plan = FramedArray.validate(
                checked.manifest["plan"], self.budget
            )
        temp = "checkpoint-" + storage.token()
        self.checkpoint_failed = True
        storage.store_file(self.tmp, temp, data, self.budget)
        self.budget.tick()
        os.replace(temp, "checkpoint.json", src_dir_fd=self.tmp, dst_dir_fd=self.root)
        os.fsync(self.root)
        os.fsync(self.tmp)
        self.state = checked
        self.checkpoint_failed = False
        self.budget.tick(0)

    def start(self, slot: str, retry_of: str | None = None) -> str:
        state = self.state
        require(not state.sealed and state.active is None, "checkpoint.phase")
        aid = storage.token()
        profile = state.profile
        if not isinstance(profile, profiles.StreamProfile):
            require(slot in synthetic.SLOTS, "synthetic.slot")
            attempt = synthetic.provisional(
                synthetic.terminal(slot, aid, retry_of), observed=False
            )
        else:
            index = len(state.manifest["attempts"])
            plan = state.manifest["plan"]
            require(
                index < len(plan)
                and plan[index]["slot_id"] == slot
                and retry_of is None,
                "profile.order",
            )
            attempt = profile.begin(plan[index], aid)
        manifest = dict(state.manifest, attempts=[*state.manifest["attempts"], attempt])
        self.commit(Checkpoint(manifest, state.limits, aid))
        self.started = time.monotonic()
        return aid

    def _deadline(self) -> None:
        self.budget.tick()
        require(not self._attempt_expired(), "limit.time")

    def _attempt_expired(self) -> bool:
        ns: int = self.state.manifest["context"]["limits"]["attempt_duration_ns"]
        return time.monotonic() >= self.started + ns / 1e9

    def _stream_deadline(self) -> None:
        self.budget.tick()
        if self._attempt_expired():
            raise supervision.WorkerFailure("time_limit")

    def accept(
        self, metadata: Document, chunks: Iterable[bytes], *, observed: list[Document]
    ) -> None:
        """Accept one framed transfer for the active invocation; no source has a store FD."""
        state, budget = self.state, self.budget
        if (
            state.active is None
            or state.sealed
            or self.transfer_open
            or self.checkpoint_failed
        ):
            raise Rejected("checkpoint.phase")
        row = state.manifest["attempts"][-1]
        require(state.profile is profiles.REFERENCE, "checkpoint.phase")
        descriptor, progress = profiles.REFERENCE.artifact(row, metadata, observed)
        manifest = state.manifest
        artifacts = manifest["artifacts"]
        require(
            all(a["attempt_id"] != state.active for a in artifacts),
            "transfer.duplicate",
        )
        limits = manifest["context"]["limits"]
        size = descriptor["length"]
        sizes = {a["sha256"]: a["length"] for a in artifacts}
        require(
            size
            <= min(
                limits["artifact_bytes"],
                limits["attempt_bytes"],
                budget.limits.artifact_bytes,
            ),
            "limit.artifact",
        )
        require(
            sum(a["length"] for a in artifacts) + size
            <= min(limits["run_bytes"], budget.limits.logical_bytes),
            "limit.logical",
        )
        require(len(artifacts) + 1 <= budget.limits.records, "limit.records")
        require(
            len(sizes.keys() | {descriptor["sha256"]}) + STAGE_ENTRIES
            <= budget.limits.directory_entries,
            "limit.entries",
        )
        # Reserve retained plus pending bytes even on a dedup hit.
        require(
            sum(sizes.values()) + size <= budget.limits.physical_bytes, "limit.physical"
        )
        self._deadline()
        self.transfer_open = True
        temp = "object-" + storage.token()
        digest = hashlib.sha256()
        pending = 0
        with storage.new_file(self.tmp, temp) as fd:
            for chunk in chunks:
                self._deadline()
                require(
                    type(chunk) is bytes and 0 < len(chunk) <= limits["queue_bytes"],
                    "transfer.frame",
                )
                require(len(chunk) <= size - pending, "transfer.length")
                storage.write_all(fd, chunk, budget)
                digest.update(chunk)
                pending += len(chunk)
                self.pending_peak = max(self.pending_peak, pending)
            require(pending == size, "transfer.length")
            key = digest.hexdigest()
            require(key == descriptor["sha256"], "integrity.digest")
            os.fsync(fd)
        self.install_object(temp, key, size)
        self._deadline()
        updated = dict(
            manifest,
            attempts=[*manifest["attempts"][:-1], progress],
            artifacts=[*artifacts, descriptor],
        )
        self.commit(Checkpoint(updated, state.limits, state.active))
        self.transfer_open = False

    def observe_scope(self, claim: Document) -> None:
        state = self.state
        profile = state.profile
        if (
            not isinstance(profile, profiles.StreamProfile)
            or state.active is None
            or self.transfer_open
        ):
            raise Rejected("checkpoint.phase")
        try:
            progress = profile.observation(state.manifest["attempts"][-1], claim)
        except Rejected:
            raise supervision.WorkerFailure("malformed_input") from None
        self._stream_deadline()
        self.commit_attempt(progress, active=state.active)

    def commit_attempt(self, row: Document, *, active: str | None) -> None:
        state = self.state
        require(
            not state.sealed
            and not self.transfer_open
            and state.active is not None
            and state.active == row["attempt_id"],
            "checkpoint.phase",
        )
        manifest = dict(
            state.manifest, attempts=[*state.manifest["attempts"][:-1], row]
        )
        self.commit(Checkpoint(manifest, state.limits, active))

    def admit_stream(self, metadata: Document, chunks: Iterator[bytes]) -> None:
        """Consume exactly one A..E sequence, advancing progress only after object sync."""
        state = self.state
        profile = state.profile
        if (
            not isinstance(profile, profiles.StreamProfile)
            or state.active is None
            or self.transfer_open
            or self.checkpoint_failed
            or state.sealed
        ):
            raise Rejected("checkpoint.phase")
        row = state.manifest["attempts"][-1]
        try:
            provenance, progress, size = profile.admission(row, metadata)
        except Rejected:
            raise supervision.WorkerFailure("malformed_input") from None
        limits = state.manifest["context"]["limits"]
        artifacts = state.manifest["artifacts"]
        if isinstance(profile, LiveProfile):
            acquired = sum(
                c["records"]
                for r in state.manifest["attempts"]
                for s in r["scopes"]
                for c in s["observed"]
            )
            require(
                acquired + metadata["records"] <= limits["source_records"],
                "limit.records",
            )
        same = [a for a in artifacts if a["attempt_id"] == state.active]
        objects = {a["sha256"]: a["length"] for a in artifacts}
        require(
            len(same) + 2 + len(row["scopes"]) <= limits["attempt_records"],
            "limit.records",
        )
        require(
            len(same) < limits["attempt_artifacts"]
            and len(artifacts) < self.budget.limits.records,
            "limit.records",
        )
        attempt_left = limits["attempt_bytes"] - sum(a["length"] for a in same)
        run_left = limits["run_bytes"] - sum(a["length"] for a in artifacts)
        physical_left = self.budget.limits.physical_bytes - sum(objects.values())

        def capacity(n: int) -> None:
            require(n <= limits["artifact_bytes"], "limit.artifact")
            require(n <= min(attempt_left, run_left), "limit.logical")
            require(n <= physical_left, "limit.physical")

        capacity(size or 0)
        self._stream_deadline()
        temp = "object-" + storage.token()
        length = 0
        digest = hashlib.sha256()
        self.transfer_open = True
        payload = bytearray()
        enumeration = self.process_enumeration
        with storage.new_file(self.tmp, temp) as fd:
            try:
                for data in chunks:
                    self._stream_deadline()
                    if type(data) is not bytes:
                        raise supervision.WorkerFailure("malformed_input")
                    length += len(data)
                    if not 0 < len(data) <= limits["queue_bytes"] or (
                        size is not None and length > size
                    ):
                        raise supervision.WorkerFailure("malformed_input")
                    capacity(length)
                    if isinstance(profile, LiveProfile):
                        payload.extend(data)
                    storage.write_all(fd, data, self.budget)
                    digest.update(data)
                    self.pending_peak = max(self.pending_peak, length)
                if size is not None and length != size:
                    raise supervision.WorkerFailure("malformed_input")
                if isinstance(profile, LiveProfile):
                    self.budget.tick(metadata["records"])
                    try:
                        enumeration = profile.check_payload(
                            metadata, payload, enumeration
                        )
                    except Rejected:
                        raise supervision.WorkerFailure("malformed_input") from None
                self._stream_deadline()
                os.fsync(fd)
            except supervision.WorkerFailure:
                os.unlink(temp, dir_fd=self.tmp)
                os.fsync(self.tmp)
                self.transfer_open = False
                raise
        self._deadline()
        key = digest.hexdigest()
        if len(objects.keys() | {key}) + STAGE_ENTRIES > state.limits.directory_entries:
            # The digest is known only after streaming. Retire the rejected
            # transfer before attempting to record the entry-limit failure.
            os.unlink(temp, dir_fd=self.tmp)
            os.fsync(self.tmp)
            self.transfer_open = False
            raise Rejected("limit.entries")
        self.install_object(temp, key, length)
        # An over-deadline sync may have installed an uncommitted object.
        # Stop dispatch so its storage remains charged until explicit recovery.
        self._deadline()
        descriptor = dict(
            provenance,
            attempt_id=state.active,
            artifact_id=storage.token(),
            length=length,
            sha256=key,
            path="raw/sha256/" + key,
        )
        manifest = dict(
            state.manifest,
            context=host_context(state.manifest["context"], metadata)
            if isinstance(profile, LiveProfile)
            else state.manifest["context"],
            attempts=[*state.manifest["attempts"][:-1], progress],
            artifacts=[*artifacts, descriptor],
        )
        self.commit(Checkpoint(manifest, state.limits, state.active))
        self.process_enumeration = enumeration
        self.transfer_open = False

    def finish(self, row: Document, *, supervised: bool = False) -> None:
        state = self.state
        require(
            state.active is not None
            and not self.transfer_open
            and row.get("attempt_id") == state.active
            and row.get("status") in ("success", "skipped"),
            "checkpoint.active",
        )
        if supervised:
            # Supervision confirmed the attempt deadline before group cleanup.
            self.budget.tick()
        else:
            self._deadline()
        active = state.manifest["attempts"][-1]
        expected = synthetic.terminal(
            active["slot_id"], active["attempt_id"], active["retry_of"]
        )
        if row.get("status") == "skipped" and row.get("reasons") == [
            "dependency_unavailable"
        ]:
            expected = synthetic.withheld(expected, "dependency_unavailable")
        # Commit revalidates prerequisite eligibility against earlier dispositions.
        require(row == expected, "synthetic.terminal")
        updated = dict(
            state.manifest, attempts=[*state.manifest["attempts"][:-1], expected]
        )
        self.commit(Checkpoint(updated, state.limits))

    def worker_failure(self, reason: str) -> None:
        state = self.state
        require(state.active is not None and not self.transfer_open, "checkpoint.phase")
        active = state.manifest["attempts"][-1]
        row = synthetic.failed(active, reason)
        updated = dict(state.manifest, attempts=[*state.manifest["attempts"][:-1], row])
        self.commit(Checkpoint(updated, state.limits))

    def seal(self, reason: str | None = None) -> None:
        state = self.state
        require(not state.sealed, "checkpoint.phase")
        manifest = dict(state.manifest)
        if reason is None:
            require(state.active is None, "checkpoint.active")
            manifest.update(
                state="complete",
                reasons=[],
                context=state.profile.completed_context(
                    manifest["context"], time.monotonic_ns() - self.entered_ns
                ),
            )
        else:
            manifest["reasons"] = [reason]
            if state.active is not None:
                row = manifest["attempts"][-1]
                scopes = [dict(s, reasons=[reason]) for s in row["scopes"]]
                terminal = dict(
                    row,
                    reasons=[reason],
                    scopes=scopes,
                    status="timed_out" if reason == "time_limit" else "failed",
                )
                profile = state.profile
                if isinstance(profile, profiles.StreamProfile):
                    terminal = profile.failure(row, reason, interrupted=True)
                manifest["attempts"] = [*manifest["attempts"][:-1], terminal]
        self.commit(Checkpoint(manifest, state.limits, sealed=True))

    def install_object(self, temp: str, key: str, size: int) -> None:
        try:
            storage.rename_new(self.tmp, temp, self.blobs, key)
        except FileExistsError:
            self.check_object(key, size)
            os.unlink(temp, dir_fd=self.tmp)
        os.fsync(self.blobs)
        os.fsync(self.tmp)

    def check_object(
        self, key: str, size: int, consume: Callable[[bytes], None] | None = None
    ) -> None:
        storage.private_size(self.blobs, key)
        _, actual = read_regular(
            self.blobs, key, self.budget, length=size, retain=False, consume=consume
        )
        require(actual == key, "integrity.digest")

    def closure(self, *, historical: bool = False) -> dict[str, int]:
        manifest = self.state.manifest
        sizes = {a["sha256"]: a["length"] for a in manifest["artifacts"]}
        profile = self.state.profile
        claims = (
            payload_claims(manifest)
            if historical and isinstance(profile, LiveProfile)
            else {}
        )
        enumeration = None
        for key, size in sizes.items():
            self.budget.tick()
            if isinstance(profile, LiveProfile) and key in claims:
                data = bytearray()
                self.check_object(key, size, data.extend)
                for claim in claims[key]:
                    self.budget.tick(claim["records"])
                    enumeration = profile.check_payload(claim, data, enumeration)
            else:
                self.check_object(key, size)
        return sizes

    def names(self, parent: int) -> set[str]:
        result = set()
        for name in storage.members(parent, self.budget):
            self.remaining_entries -= 1
            require(self.remaining_entries >= 0, "limit.entries")
            result.add(name)
        return result

    def inspect_stage(self) -> None:
        """Bound crash residue before making any recovery changes."""
        budget = self.budget
        artifact_limit = budget.limits.artifact_bytes
        physical_limit = budget.limits.physical_bytes
        expected = {"raw", "tmp", "checkpoint.json"}
        require(self.names(self.root) == expected, "filesystem.unexpected")
        with storage.folder(self.root, "raw") as raw:
            require(self.names(raw) == {"sha256"}, "filesystem.unexpected")
        retained = 0
        for key in self.names(self.blobs):
            require(DIGEST.fullmatch(key) is not None, "filesystem.unexpected")
            size = storage.private_size(self.blobs, key)
            require(size <= artifact_limit, "limit.artifact")
            retained += size
            require(retained <= physical_limit, "limit.physical")
        pending_metadata = 0
        pending_evidence = 0
        self.staged_temporary = self.names(self.tmp)
        for key in self.staged_temporary:
            if key == self.state.manifest["bundle_id"] and self.state.sealed:
                continue  # Inspected at fixed depth before cleanup.
            require(
                re.fullmatch("(checkpoint|object)-[a-f0-9]{32}", key) is not None,
                "filesystem.unexpected",
            )
            size = storage.private_size(self.tmp, key)
            if key.startswith("checkpoint-"):
                pending_metadata += size
                require(
                    pending_metadata <= budget.limits.metadata_bytes, "limit.metadata"
                )
            else:
                require(size <= artifact_limit, "limit.artifact")
                pending_evidence += size
                require(
                    retained + pending_evidence <= physical_limit,
                    "limit.physical",
                )
        budget.tick(0)

    def discard_candidate(self, name: str, objects: dict[str, int]) -> None:
        """Only the known candidate grammar and bounded files can be removed."""
        with storage.folder(self.tmp, name) as candidate:
            names = self.names(candidate)
            require(names <= {"manifest.json", "raw"}, "filesystem.unexpected")
            if "manifest.json" in names:
                require(
                    storage.private_size(candidate, "manifest.json")
                    <= self.budget.limits.metadata_bytes,
                    "limit.metadata",
                )
            if "raw" in names:
                with storage.folder(candidate, "raw") as raw:
                    children = self.names(raw)
                    require(children <= {"sha256"}, "filesystem.unexpected")
                    if children:
                        with storage.folder(raw, "sha256") as blobs:
                            keys = self.names(blobs)
                            require(keys <= objects.keys(), "filesystem.unexpected")
                            for key in keys:
                                require(
                                    storage.private_size(blobs, key) <= objects[key],
                                    "limit.artifact",
                                )
                            for key in keys:
                                self.budget.tick()
                                os.unlink(key, dir_fd=blobs)
                        self.budget.tick()
                        os.rmdir("sha256", dir_fd=raw)
                self.budget.tick()
                os.rmdir("raw", dir_fd=candidate)
            if "manifest.json" in names:
                self.budget.tick()
                os.unlink("manifest.json", dir_fd=candidate)
        self.budget.tick()
        os.rmdir(name, dir_fd=self.tmp)
        os.fsync(self.tmp)

    def publish(
        self, *, recovery: bool = False, objects: dict[str, int] | None = None
    ) -> Publication:
        state, budget = self.state, self.budget
        require(state.sealed, "checkpoint.phase")
        manifest = deterministic_bytes(state.manifest)
        digest, name = sha(manifest), state.manifest["bundle_id"]
        if objects is None:
            objects = self.closure()
        require(len(manifest) <= budget.limits.metadata_bytes, "limit.metadata")
        if recovery:
            # Recovery can bind only an exact, privately held, verified original.
            try:
                # A successful rename consumed the entire candidate name.
                require(
                    name not in self.staged_temporary,
                    "publication.collision",
                )
                verified(self.bundles, name, budget, digest)
                with storage.folder(self.bundles, name) as root:
                    budget.tick()
                    storage.sync_private_file(root, "manifest.json")
                    with storage.folder(root, "raw") as raw:
                        with storage.folder(raw, "sha256") as blobs:
                            for key in objects:
                                budget.tick()
                                storage.sync_private_file(blobs, key)
                            os.fsync(blobs)
                        os.fsync(raw)
                    os.fsync(root)
            except (Rejected, OSError, KeyboardInterrupt) as error:
                raise Rejected("publication.existing_unconfirmed") from error
        else:
            require(not _exists(self.bundles, name), "publication.collision")
            budget.tick()
            storage.mkdir(self.tmp, name)
            with storage.folder(self.tmp, name) as candidate:
                storage.mkdir(candidate, "raw")
                with storage.folder(candidate, "raw") as raw:
                    storage.mkdir(raw, "sha256")
                    with storage.folder(raw, "sha256") as blobs:
                        for key, size in objects.items():
                            with storage.new_file(blobs, key) as fd:
                                self.check_object(
                                    key,
                                    size,
                                    lambda data: storage.write_all(fd, data, budget),
                                )
                                os.fsync(fd)
                        os.fsync(blobs)
                    os.fsync(raw)
                storage.store_file(candidate, "manifest.json", manifest, budget)
                os.fsync(candidate)
            verified(self.tmp, name, budget, digest)
            budget.tick()
            try:
                storage.rename_new(self.tmp, name, self.bundles, name)
            except FileExistsError:
                raise
            except (KeyboardInterrupt, OSError):
                # A failure can arrive after the kernel made the name visible.
                try:
                    with storage.folder(self.bundles, name):
                        verified(self.bundles, name, budget, digest)
                except FileNotFoundError:
                    raise Rejected("publication.rename_failed") from None
                except (Rejected, OSError):
                    raise Rejected("publication.existing_unconfirmed") from None
                raise Rejected("publication.visible_sync_unconfirmed") from None
        try:
            os.fsync(self.bundles)
            os.fsync(self.tmp)
        except (OSError, KeyboardInterrupt):
            raise Rejected("publication.visible_sync_unconfirmed") from None
        try:
            budget.tick(0)
        except Rejected:
            raise Rejected("publication.synced_deadline") from None
        return Publication(
            self.stage,
            name,
            "existing_synced" if recovery else "published_synced",
            digest,
            state.manifest["state"],
            sum(objects.values()),
            sum(a["length"] for a in state.manifest["artifacts"]),
            len(objects),
            sum(1 + len(slot["requested"]) for slot in state.manifest["plan"])
            + sum(1 + len(row["scopes"]) for row in state.manifest["attempts"])
            + len(state.manifest["artifacts"]),
            len(manifest),
            len(state.encode()),
            self.pending_peak,
            budget.limits.work - budget.remaining,
            time.monotonic_ns() - self.entered_ns,
            state.manifest["context"]["mode"] == "synthetic",
        )


@contextmanager
def transaction(
    case: int,
    stage: str,
    *,
    create: bool,
    limits: Limits = DEFAULT_LIMITS,
    profile: profiles.Profile = profiles.REFERENCE,
) -> Iterator[Transaction]:
    require(
        profiles.resolve(profile.identifier, profile.version) is profile,
        "unsupported.profile",
    )
    limits = limits.for_original()
    entered_ns = time.monotonic_ns()
    budget = Budget(limits)
    require(HEX.fullmatch(stage) is not None, "path.syntax")
    if create and isinstance(profile, profiles.StreamProfile):
        require(limits.directory_entries >= STAGE_ENTRIES, "limit.entries")
    storage.check_case(case)
    budget.tick()
    name = ".stage-" + stage
    if create:
        storage.mkdir(case, name)
    with ExitStack() as stack:
        root = stack.enter_context(storage.folder(case, name))
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if create:
            storage.mkdir(root, "tmp")
            storage.mkdir(root, "raw")
        tmp = stack.enter_context(storage.folder(root, "tmp"))
        raw = stack.enter_context(storage.folder(root, "raw"))
        if create:
            storage.mkdir(raw, "sha256")
            storage.mkdir(case, "bundles", shared=True)
        blobs = stack.enter_context(storage.folder(raw, "sha256"))
        bundles = stack.enter_context(storage.folder(case, "bundles"))
        tx = Transaction(stage, root, tmp, blobs, bundles, budget, entered_ns)
        if create:
            investigation = "case-" + storage.token()
            tx.commit(
                Checkpoint(
                    profile.plan(
                        stage,
                        investigation,
                        profile.capture_identity(stage, investigation),
                        limits,
                    ),
                    limits,
                )
            )
        else:
            storage.private_size(root, "checkpoint.json")
            data, _ = read_regular(root, "checkpoint.json", budget)
            tx.state = Checkpoint.parse(data, stage, budget)
            tx.inspect_stage()
            # Retry interrupted directory fsyncs before relying on the checkpoint.
            for fd in (blobs, raw, tmp, root, case):
                budget.tick()
                os.fsync(fd)
            budget.tick(0)
        yield tx


def _exists(parent: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def recover(case: int, stage: str, limits: Limits = DEFAULT_LIMITS) -> Publication:
    with transaction(case, stage, create=False, limits=limits) as tx:
        previously_sealed = tx.state.sealed
        name = tx.state.manifest["bundle_id"]
        exists = _exists(tx.bundles, name)
        if exists and not previously_sealed:
            raise Rejected("publication.collision")
        objects = tx.closure(historical=True)
        if not exists:
            if name in tx.staged_temporary:
                tx.discard_candidate(name, objects)
            # Candidate preflight and committed closure verification must succeed
            # before removing any pending transfers or checkpoint snapshots.
            for pending in tx.staged_temporary - {name}:
                tx.budget.tick()
                os.unlink(pending, dir_fd=tx.tmp)
            tx.budget.tick()
            os.fsync(tx.tmp)
            tx.budget.tick(0)
            if not previously_sealed:
                tx.seal("interrupted")
            elif tx.state.manifest["state"] == "complete":
                # Acquisition finished, but the original seal never became visible.
                # Preserve terminal outcomes and identify interrupted finalization.
                manifest = dict(
                    tx.state.manifest,
                    state="incomplete",
                    reasons=["interrupted"],
                    context=dict(
                        tx.state.manifest["context"], ended_utc=None, duration_ns=None
                    ),
                )
                tx.commit(Checkpoint(manifest, tx.state.limits, sealed=True))
        return tx.publish(recovery=exists, objects=objects)


def _acquire(
    tx: Transaction,
    collector: registry.Collector,
    aid: str,
    retry: bool,
    terminal: Document,
) -> None:
    metadata = synthetic.descriptor(collector.slot, aid, retry)
    scope = terminal["scopes"][0]
    inv = supervision.Invocation(
        collector,
        aid,
        scope["scope_id"],
        scope["observed"],
        metadata["length"],
    )
    deadline = (
        tx.started + tx.state.manifest["context"]["limits"]["attempt_duration_ns"] / 1e9
    )

    def admit(data: bytes) -> None:
        if sha(data) != metadata["sha256"]:
            raise supervision.WorkerFailure("malformed_input")
        tx.accept(metadata, (data,), observed=scope["observed"])

    supervision.supervise(inv, tx.budget, deadline, admit)


def capture(
    case: int,
    stage: str,
    limits: Limits = DEFAULT_LIMITS,
    *,
    interrupt_at: str | None = None,
    retry_static: bool = False,
) -> Publication:
    with transaction(case, stage, create=True, limits=limits) as tx:
        previous = None
        order = registry.effective(tx.state.manifest["plan"])
        if retry_static:
            order.insert(3, order[2])
        statuses: dict[str, str] = {}
        try:
            for i, collector in enumerate(order):
                slot = collector.slot
                if interrupt_at == "before-auth" and slot == "auth":
                    raise KeyboardInterrupt
                retry = previous if i == 3 and slot == "static" else None
                reason = collector.withheld(statuses)
                aid = tx.start(slot, retry)
                if slot == interrupt_at:
                    raise KeyboardInterrupt
                terminal = synthetic.terminal(slot, aid, retry)
                if reason is None:
                    try:
                        _acquire(tx, collector, aid, retry is not None, terminal)
                    except supervision.WorkerFailure as failure:
                        tx.worker_failure(str(failure))
                        statuses[collector.identifier] = "failed"
                        previous = aid
                        continue
                else:
                    terminal = synthetic.withheld(terminal, reason)
                tx.finish(terminal, supervised=reason is None)
                statuses[collector.identifier] = terminal["status"]
                previous = aid
        except (OSError, Rejected) as error:
            # Never retry a failed checkpoint replacement using stale in-memory state.
            if not tx.checkpoint_failed:
                reason = _stop_reason(error)
                try:
                    tx.seal(reason)
                except (OSError, Rejected):
                    pass  # Original failure is the out-of-band diagnostic.
            raise
        tx.seal()
        return tx.publish()


def _stop_reason(error: OSError | Rejected) -> str:
    if isinstance(error, OSError):
        return (
            "storage_full"
            if error.errno in (errno.ENOSPC, errno.EDQUOT)
            else "write_error"
        )
    if error.diagnostic.code.startswith("supervisor."):
        return "worker_failed"
    if not error.diagnostic.code.startswith("limit."):
        return "malformed_input"
    return {
        "limit.logical": "byte_limit",
        "limit.physical": "byte_limit",
        "limit.artifact": "byte_limit",
        "limit.records": "record_limit",
        "limit.time": "time_limit",
    }.get(error.diagnostic.code, "resource_limit")


def capture_stream(
    case: int,
    stage: str,
    limits: Limits = DEFAULT_LIMITS,
    *,
    profile: profiles.StreamProfile,
    cancelled: Callable[[], bool] = lambda: False,
    interrupt_at: str | None = None,
) -> Publication:
    """Internal coordinator entry point. Callers select only installed streaming policies."""
    require(
        profiles.resolve(profile.identifier, profile.version) is profile,
        "unsupported.profile",
    )
    with transaction(case, stage, create=True, limits=limits, profile=profile) as tx:
        statuses: dict[str, str] = {}
        try:
            for collector in registry.schedule(profile.collectors):
                if cancelled():
                    raise KeyboardInterrupt
                start_ns = time.monotonic_ns()
                aid = tx.start(collector.slot)
                if collector.slot == interrupt_at:
                    raise KeyboardInterrupt
                ceiling = tx.state.manifest["context"]["limits"]
                deadline = tx.started + ceiling["attempt_duration_ns"] / 1e9
                run_budget = tx.budget
                tx.budget = run_budget.phase()
                tx.budget.remaining = ceiling["attempt_work"]
                try:
                    denied = collector.withheld(statuses)
                    if denied:
                        row = profile.withheld(
                            tx.state.manifest["attempts"][-1], denied
                        )
                    else:
                        try:
                            terminal = supervision.supervise_stream(
                                supervision.Assignment(
                                    collector, aid, profile_id=profile.identifier
                                ),
                                tx.budget,
                                deadline,
                                tx.admit_stream,
                                tx.observe_scope,
                                cancelled,
                                frame_bytes=ceiling["queue_bytes"],
                                profile_id=profile.identifier,
                                profile_version=profile.version,
                            )
                            current = tx.state.manifest["attempts"][-1]
                            try:
                                row = profile.terminal(current, terminal)
                            except Rejected:
                                raise supervision.WorkerFailure(
                                    "malformed_input"
                                ) from None
                        except supervision.WorkerFailure as exc:
                            row = profile.failure(
                                tx.state.manifest["attempts"][-1], str(exc)
                            )
                finally:
                    tx.budget = run_budget
                if isinstance(profile, LiveProfile):
                    row = dict(
                        row,
                        ended_utc=utc(time.time_ns()),
                        duration_ns=time.monotonic_ns() - start_ns,
                    )
                statuses[collector.identifier] = row["status"]
                tx.commit_attempt(row, active=None)
        except (Rejected, OSError) as exc:
            if not tx.checkpoint_failed:
                try:
                    tx.seal(_stop_reason(exc))
                except (Rejected, OSError):
                    pass
            raise
        tx.seal()
        return tx.publish()
