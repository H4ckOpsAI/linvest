"""Private installed acquisition worker entry point. stdout is a framed pipe."""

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


def live(slot: str, attempt: str) -> int:
    from . import live_sources as src
    from .contract import Rejected
    from .live_framing import encode, source_claim, unobserved
    from .live_profile import LIVE

    collector = next(c for c in LIVE.collectors if c.slot == slot)
    metadata(
        b"H",
        {
            "protocol": "linvest/2",
            "profile": LIVE.identifier,
            "profile_version": LIVE.version,
            "collector": collector.identifier,
            "version": collector.version,
            "attempt": attempt,
        },
    )
    for scope in src.SCOPES[slot]:
        issues: set[str] = set()
        try:
            with src.worker_view() as (root, own, fds):
                for batch, rows in enumerate(src.batches(slot, scope, root, own, fds)):
                    primary = rows[-1 if slot == "live-net" else 0].value
                    if slot != "live-host" and unobserved(primary.data, primary.reason):
                        issues.add(primary.reason)
                        break
                    data = encode(rows)
                    claim = source_claim(scope, batch, data)
                    issues.update(claim["issues"])
                    metadata(b"A", claim)
                    for offset in range(0, len(data), 16384):
                        frame(b"D", data[offset : offset + 16384])
                    frame(b"E", b"")
        except (OSError, src.SourceError) as exc:
            issues.add(src.cause(exc))
        except Rejected as exc:
            if exc.diagnostic.code != "filesystem.unsupported":
                metadata(b"T", {"status": "failed", "reason": "read_error"})
                return 0
            issues.add("unsupported_source")
        metadata(b"S", {"scope": scope, "reasons": sorted(issues)})
    metadata(b"T", {"status": "success"})
    return 0


def main(args: list[str]) -> int:
    # The coordinator handles Ctrl-C and terminates the worker group itself.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM})
    restrict()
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
