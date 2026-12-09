"""Private installed acquisition worker entry point. stdout is a framed pipe."""

import errno
import json
import os
import re
import resource
import signal
import struct
import sys

from . import synthetic
from .contract import Document
from .registry import BUNDLED

HEADER = struct.Struct("!cI")
FRAME = 1024
REFERENCE_ARTIFACT_BYTES = 128


def frame(kind: bytes, data: bytes) -> None:
    view = memoryview(HEADER.pack(kind, len(data)) + data)
    while view:
        view = view[os.write(1, view) :]


def metadata(kind: bytes, doc: Document) -> None:
    frame(kind, json.dumps(doc, separators=(",", ":")).encode())


def restrict() -> None:
    for key, ceiling in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_AS, 256 << 20),
        (resource.RLIMIT_CPU, 2),
        (resource.RLIMIT_NOFILE, 32),
    ):
        soft, hard = resource.getrlimit(key)
        value = min(v for v in (soft, hard, ceiling) if v != resource.RLIM_INFINITY)
        resource.setrlimit(key, (value, value))


def generated(attempt: str) -> int:
    """An installed non-host source, reachable only via the internal fixture harness."""
    metadata(
        b"H",
        {
            "protocol": "linvest/2",
            "profile": "fixture-stream",
            "profile_version": "1.0",
            "collector": "fixture.generated",
            "version": "1.0.0",
            "attempt": attempt,
        },
    )
    chunk = bytes(range(256)) * 64
    for scope, member in (("primary", 0), ("primary", 1), ("secondary", 1)):
        metadata(
            b"A",
            {"scope": scope, "member": member, "method": "synthetic", "length": None},
        )
        for _ in range(64):
            frame(b"D", chunk)
        frame(b"E", b"")
    metadata(b"S", {"scope": "primary", "coverage": "complete", "reason": None})
    metadata(
        b"S",
        {"scope": "secondary", "coverage": "partial", "reason": "permission_denied"},
    )
    metadata(b"T", {"status": "success"})
    return 0


def transfer(claim: Document, data: bytes) -> None:
    metadata(b"A", claim)
    for offset in range(0, len(data), 16384):
        frame(b"D", data[offset : offset + 16384])
    frame(b"E", b"")


def system_scope(slot: str) -> int:
    from . import live_sources as src
    from . import system_journal, system_policy, system_sources
    from .contract import Rejected
    from .filesystem import check_platform
    from .live_framing import encode

    for scope in system_policy.SLOTS[slot]:
        try:
            with src.opened(
                os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
            ) as root:
                if scope == "auth-journal":
                    check_platform()
                    rows = system_journal.query(root)
                else:
                    with src.worker_view() as (_, _, fds):
                        rows = system_sources.files(root, fds, scope)
            data = encode(rows, magic=system_policy.MAGIC)
            claim = system_policy.source_claim(scope, data)
        except (Rejected, OSError, src.SourceError) as exc:
            if isinstance(exc, OSError) and exc.errno in (
                errno.ENOMEM,
                errno.EMFILE,
                errno.ENFILE,
                errno.EAGAIN,
            ):
                metadata(b"T", {"status": "failed", "reason": "resource_limit"})
                return 0
            reason = system_sources.cause(exc)
            if reason in ("record_limit", "byte_limit"):
                metadata(b"T", {"status": "failed", "reason": reason})
                return 0
            metadata(b"S", {"scope": scope, "reasons": [reason]})
        else:
            if claim["usable"]:
                transfer(claim, data)
            metadata(b"S", {"scope": scope, "reasons": claim["issues"]})
            del data, rows
    metadata(b"T", {"status": "success"})
    return 0


def live(slot: str, attempt: str, *, expanded: bool = False) -> int:
    from . import live_sources as src
    from .contract import Rejected
    from .live_framing import encode, source_claim, unobserved
    from .live_profile import LIVE
    from .system_profile import SYSTEM

    profile = SYSTEM if expanded else LIVE
    collector = next(c for c in profile.collectors if c.slot == slot)
    metadata(
        b"H",
        {
            "protocol": "linvest/2",
            "profile": profile.identifier,
            "profile_version": profile.version,
            "collector": collector.identifier,
            "version": collector.version,
            "attempt": attempt,
        },
    )
    if slot not in src.SCOPES:
        return system_scope(slot)
    for scope in src.SCOPES[slot]:
        issues: set[str] = set()
        emitted = False
        try:
            with src.worker_view() as (root, own, fds):
                for batch, rows in enumerate(src.batches(slot, scope, root, own, fds)):
                    primary = rows[-1 if slot == "live-net" else 0].value
                    if slot != "live-host" and unobserved(primary.data, primary.reason):
                        issues.update(r.value.reason for r in rows if r.value.reason)
                        break
                    data = encode(rows)
                    claim = source_claim(scope, batch, data)
                    issues.update(claim["issues"])
                    transfer(claim, data)
                    emitted = True
                    del (
                        data,
                        rows,
                    )  # Release the preceding envelope before building the next.
        except (OSError, src.SourceError, Rejected) as exc:
            if isinstance(exc, Rejected):
                if exc.diagnostic.code != "filesystem.unsupported":
                    raise
                reason = "unsupported_source"
            elif isinstance(exc, OSError) and exc.errno in (
                errno.ENOMEM,
                errno.EMFILE,
                errno.ENFILE,
                errno.EAGAIN,
            ):
                reason = "resource_limit"
            else:
                reason = src.cause(exc)
            if emitted or reason in ("byte_limit", "record_limit", "resource_limit"):
                metadata(b"T", {"status": "failed", "reason": reason})
                return 0
            issues.add(reason)
        metadata(b"S", {"scope": scope, "reasons": sorted(issues)})
    metadata(b"T", {"status": "success"})
    return 0


def main(args: list[str]) -> int:
    # The coordinator handles Ctrl-C and terminates the worker group itself.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM})
    restrict()
    if len(args) == 3:
        from .system_profile import SYSTEM

        slot, attempt, identity = args
        if (
            identity == SYSTEM.identifier
            and re.fullmatch("[a-f0-9]{32}", attempt)
            and any(slot == c.slot for c in SYSTEM.collectors)
        ):
            return live(slot, attempt, expanded=True)
        return 2
    if len(args) != 2:
        return 2
    slot, attempt = args
    if slot in ("live-host", "live-process", "live-net") and re.fullmatch(
        "[a-f0-9]{32}", attempt
    ):
        return live(slot, attempt)
    if slot == "generated" and re.fullmatch("[a-f0-9]{32}", attempt):
        return generated(attempt)
    collector = next(
        (c for c in BUNDLED if c.slot == slot and not c.prerequisite), None
    )
    if collector is None or not re.fullmatch("[a-f0-9]{32}", attempt):
        return 2
    data = synthetic.STREAMS[slot]
    metadata(
        b"H",
        {
            "protocol": "linvest/1",
            "attempt": attempt,
            "collector": collector.identifier,
            "version": collector.version,
        },
    )
    scope = synthetic.terminal(slot, attempt, None)["scopes"][0]
    metadata(
        b"A",
        {
            "scope": scope["scope_id"],
            "observed": scope["observed"],
            "length": len(data),
        },
    )
    frame(b"D", data)
    frame(b"E", b"")
    metadata(b"T", {"status": "success"})
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except MemoryError:
        os.write(1, HEADER.pack(b"F", 0))
        sys.exit(1)
