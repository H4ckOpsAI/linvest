"""Bounded generated peers for subprocess qualification, excluded from distribution."""

import os
import sys
import time

from linvest.worker import HEADER, frame, metadata, restrict

scenario, attempt = sys.argv[1:]
restrict()
metadata(
    b"H",
    {
        "protocol": "linvest/2",
        "attempt": attempt,
        "profile": "fixture-stream",
        "profile_version": "x" if scenario == "binding" else "1.0",
        "collector": "fixture.generated",
        "version": "1.0.0",
    },
)
start = {"scope": "primary", "member": 0, "method": "synthetic", "length": None}
if scenario in ("measure8", "measure256"):
    metadata(b"A", start)
    chunk = b"x" * 16384
    for _ in range(int(scenario.removeprefix("measure"))):
        frame(b"D", chunk)
    frame(b"E", b"")
    metadata(
        b"S", {"scope": "primary", "coverage": "partial", "reason": "source_absent"}
    )
    metadata(
        b"S",
        {
            "scope": "secondary",
            "coverage": "unavailable",
            "reason": "permission_denied",
        },
    )
    metadata(b"T", {"status": "success"})
    sys.exit(0)
metadata(b"A", start)
frame(b"D", b"saved")
frame(b"E", b"")
metadata(b"S", {"scope": "primary", "coverage": "partial", "reason": "source_absent"})
second = dict(start, scope="secondary")
if scenario == "closed":
    metadata(b"A", dict(start, member=1))
elif scenario == "duplicate_scope":
    metadata(
        b"S", {"scope": "primary", "coverage": "partial", "reason": "source_absent"}
    )
elif scenario == "scope":
    metadata(b"A", dict(second, scope="../raw"))
elif scenario == "unsolicited":
    frame(b"D", b"x")
elif scenario == "metadata":
    os.write(1, HEADER.pack(b"A", 1025))
elif scenario == "malformed":
    frame(b"A", b'{"length":0,"length":null}')
elif scenario == "negative":
    metadata(b"A", dict(second, length=-1))
elif scenario == "status":
    metadata(b"T", {"status": "success"})
elif scenario == "failed":
    metadata(b"T", {"status": "failed", "reason": "read_error"})
else:
    metadata(b"A", dict(second, length=8 if scenario == "short" else None))
    frame(b"D", b"part")
    if scenario == "oversize":
        os.write(1, HEADER.pack(b"D", 16385))
    elif scenario == "truncated":
        os.write(1, HEADER.pack(b"D", 10) + b"x")
    elif scenario == "illegal":
        metadata(b"T", {"status": "success"})
    elif scenario == "empty_frame":
        frame(b"D", b"")
    elif scenario == "stall":
        time.sleep(8)
    elif scenario != "eof":
        frame(b"E", b"")
        metadata(
            b"S",
            {"scope": "secondary", "coverage": "partial", "reason": "source_absent"},
        )
        metadata(b"T", {"status": "success"})
        if scenario == "trailing":
            os.write(1, b"x")
        if scenario == "exit":
            sys.exit(1)
