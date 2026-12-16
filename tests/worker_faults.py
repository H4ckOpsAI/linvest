"""Disposable protocol peers. Imported only in test subprocesses."""

import errno
import json
import os
import resource
import signal
import sys
import time

from linvest import synthetic, worker

profile, slot, attempt = sys.argv[1:4]
data = synthetic.STREAMS[slot]
scope = synthetic.terminal(slot, attempt, None)["scopes"][0]
ceilings = {
    resource.RLIMIT_AS: 256 << 20,
    resource.RLIMIT_CORE: 0,
    resource.RLIMIT_CPU: 2,
    resource.RLIMIT_FSIZE: 0,
    resource.RLIMIT_NOFILE: 32,
}
inherited = {key: resource.getrlimit(key) for key in ceilings}
worker.restrict()


def deny(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system", "os.exec")):
        raise AssertionError(event)


sys.addaudithook(deny)
hello = {
    "protocol": "linvest/1",
    "attempt": attempt,
    "collector": "fixture." + slot,
    "version": "1.0.0",
}
if profile == "limits":
    worker.metadata(b"H", hello)
    for key, ceiling in ceilings.items():
        expected = min(
            [
                ceiling,
                *(value for value in inherited[key] if value != resource.RLIM_INFINITY),
            ]
        )
        assert resource.getrlimit(key) == (expected, expected)
    try:
        bytearray(300 << 20)
    except MemoryError:
        worker.frame(b"F", b"")
        sys.exit(1)
    sys.exit(90)
if profile == "descriptors":
    worker.metadata(b"H", hello)
    descriptors = []
    ceiling, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        for _ in range(ceiling + 1):
            descriptors.append(os.open("/dev/null", os.O_RDONLY))
    except OSError as error:
        assert error.errno == errno.EMFILE
        assert descriptors and descriptors[-1] == ceiling - 1
        worker.frame(b"F", b"")
        sys.exit(1)
    finally:
        for fd in descriptors:
            os.close(fd)
    sys.exit(91)
if profile == "inspect":
    assert os.getcwd() == "/" and set(os.environ) <= {"LC_CTYPE"}
    dev, inode = map(int, sys.argv[4:])
    for name in os.listdir("/proc/self/fd"):
        try:
            info = os.fstat(int(name))
        except OSError:
            continue
        assert (info.st_dev, info.st_ino) != (dev, inode)
    sys.exit(worker.main([slot, attempt]))
if profile == "signal_policy":
    assert signal.SIGINT in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    original_metadata = worker.metadata

    def check_signals(kind, doc):
        if kind == b"H":
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
            assert not mask.intersection({signal.SIGINT, signal.SIGTERM})
            assert signal.getsignal(signal.SIGINT) == signal.SIG_IGN
            assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
            os.kill(os.getpid(), signal.SIGINT)
        original_metadata(kind, doc)

    worker.metadata = check_signals
    sys.exit(worker.main([slot, attempt]))
if profile == "transfer_bound":
    data = b"x" * int(sys.argv[4])
if profile == "ignore":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
if profile in ("ignore", "stall", "cancel"):
    time.sleep(20)
if profile == "delayed":
    time.sleep(0.15)
if profile == "partial":
    os.write(1, b"H\x00")
    time.sleep(20)
if profile == "oversize":
    os.write(1, worker.HEADER.pack(b"H", 2**32 - 1))
elif profile == "malformed":
    worker.frame(b"H", b'{"x":"\xff"}')
elif profile == "duplicate_key":
    worker.frame(b"H", b'{"x":0,"x":0}')
elif profile == "depth":
    worker.frame(b"H", b'{"x":' + b"[" * 40 + b"0" + b"]" * 40 + b"}")
elif profile == "order":
    worker.frame(b"T", b"{}")
elif profile == "identity":
    hello["attempt"] = "0" * 32
elif profile == "collector":
    hello["collector"] = "fixture.other"
elif profile == "version":
    hello["protocol"] = "linvest/2"
elif profile == "early":
    sys.exit(0)
elif profile == "signal":
    os.kill(os.getpid(), signal.SIGKILL)
elif profile == "fragmented":
    payload = json.dumps(hello).encode()
    for byte in worker.HEADER.pack(b"H", len(payload)) + payload:
        os.write(1, bytes([byte]))
        time.sleep(0.001)
if profile != "fragmented":
    worker.metadata(b"H", hello)
worker.metadata(
    b"A",
    {"length": len(data), "observed": scope["observed"], "scope": scope["scope_id"]},
)
if profile == "empty_frame":
    worker.frame(b"D", b"")
if profile == "interrupted":
    os.write(1, worker.HEADER.pack(b"D", len(data)) + data[:2])
    sys.exit(0)
if profile == "excess":
    worker.frame(b"D", data * 20)
if data:
    worker.frame(b"D", data[:8])
if len(data) > 8:
    worker.frame(b"D", data[8:])
worker.frame(b"E", b"")
if profile == "late":
    time.sleep(20)
worker.metadata(b"T", {"status": "success"})
if profile == "descendant":
    if os.fork() == 0:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(20)
        os._exit(88)
elif profile == "duplicate_terminal":
    worker.metadata(b"T", {"status": "success"})
elif profile == "trailing":
    os.write(1, b"!")
elif profile == "nonzero":
    sys.exit(10)
