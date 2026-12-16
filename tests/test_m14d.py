"""Qualification of independent synthetic CLI invocations on private cases."""

import json
import os
import select
import signal
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from test_m14a import (
    REFERENCE,
    installed_defaults,  # noqa: F401
    qualification_import,  # noqa: F401
)
from test_m14a import command as command  # noqa: PLC0414
from test_m14b import case_state
from test_m14b import rejected_case_command as rejected_case_command  # noqa: PLC0414
from test_m14c import original_members
from test_report import stamps

import linvest

# Complete import before the gate. Only collect is in the measured interval.
COLLECT = r"""
import resource
import sys
import time
import linvest
from linvest.cli import main

assert linvest.__file__ == sys.argv[1]
print("ready", flush=True)
assert sys.stdin.readline() == "go\n"
before = resource.getrusage(resource.RUSAGE_SELF)
start = time.monotonic_ns()
status = main(sys.argv[2:])
end = time.monotonic_ns()
own = resource.getrusage(resource.RUSAGE_SELF)
workers = resource.getrusage(resource.RUSAGE_CHILDREN)
print(start, end, own.ru_utime - before.ru_utime, own.ru_stime - before.ru_stime,
      own.ru_maxrss, workers.ru_utime, workers.ru_stime, workers.ru_maxrss,
      flush=True)
raise SystemExit(status)
"""
INTERVAL = 0.010


def children(pid):
    return tuple(map(int, Path(f"/proc/{pid}/task/{pid}/children").read_text().split()))


def process_memory(pid, parent):
    proc = Path(f"/proc/{pid}")
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    if int(fields[1]) != parent or fields[0] in ("Z", "X"):
        raise ProcessLookupError(pid)
    status = (proc / "status").read_text().splitlines()
    rss = next(
        (int(row.split()[1]) for row in status if row.startswith("VmRSS:")), None
    )
    if rss is None:
        raise ProcessLookupError(pid)
    return int(fields[19]), rss  # starttime identifies the process across samples


def sample(roots):
    """Take one bounded procfs scan and discard incomplete membership reads."""
    try:
        members = {pid: children(pid) for pid in roots}
        for workers in members.values():
            assert len(workers) <= 1, "more than one reference worker in a case"
            assert all(not children(pid) for pid in workers)
        parents = {pid: os.getpid() for pid in roots}
        parents.update(
            {child: pid for pid, workers in members.items() for child in workers}
        )
        readings = {pid: process_memory(pid, parent) for pid, parent in parents.items()}
        if any(children(pid) != workers for pid, workers in members.items()):
            return None
    except (FileNotFoundError, ProcessLookupError):
        return None
    return readings


def stop(proc):
    if proc.poll() is None:
        # Give the coordinator a chance to dispose of its separate worker group.
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def collect_batch(cases, limits):
    with ExitStack() as stack:
        processes = []
        for case, limit in zip(cases, limits, strict=True):
            proc = stack.enter_context(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        COLLECT,
                        linvest.__file__,
                        "collect",
                        "--synthetic",
                        "--case",
                        str(case),
                        "--limit-logical-bytes",
                        str(limit),
                        "--format",
                        "json",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )
            stack.callback(stop, proc)
            processes.append(proc)

        deadline = time.monotonic() + 15
        for proc in processes:
            assert select.select(
                [proc.stdout], [], [], max(0, deadline - time.monotonic())
            )[0]
            assert proc.stdout.readline() == "ready\n"
        for proc in processes:
            proc.stdin.write("go\n")
            proc.stdin.close()
            proc.stdin = None

        pids = {proc.pid for proc in processes}
        samples = []
        while all(proc.poll() is None for proc in processes):
            assert time.monotonic() < deadline
            start = time.monotonic_ns()
            readings = sample(pids)
            if readings is not None:
                samples.append((start, time.monotonic_ns(), readings))
            time.sleep(INTERVAL)

        publications, timing = [], []
        for proc in processes:
            out, err = proc.communicate(timeout=max(0.001, deadline - time.monotonic()))
            assert (proc.returncode, err) == (0, ""), (out, err)
            publication, measure = out.splitlines()
            publications.append(json.loads(publication))
            first, last, *usage = measure.split()
            timing.append((int(first), int(last), tuple(map(float, usage))))

    common_start = max(row[0] for row in timing)
    common_end = min(row[1] for row in timing)
    assert common_start < common_end
    complete_samples = [
        readings
        for start, end, readings in samples
        if common_start <= start <= end <= common_end
    ]
    peaks = {}
    for readings in complete_samples:
        for pid, (identity, rss) in readings.items():
            key = ("coordinator" if pid in pids else "worker", pid, identity)
            peaks[key] = max(peaks.get(key, 0), rss)
    peak = max(
        (sum(rss for _, rss in row.values()) for row in complete_samples), default=None
    )
    scan_ms = max(((end - start) / 1e6 for start, end, _ in samples), default=None)
    measurement = (
        f"M14-D concurrency={len(cases)} overlap_s={(common_end - common_start) / 1e9:.6f} "
        f"elapsed_s={[(end - start) / 1e9 for start, end, _ in timing]} "
        f"self_and_reaped_child_usage={[usage for _, _, usage in timing]} "
        f"complete_samples={len(complete_samples)} max_scan_ms={scan_ms} "
        f"max_sample_members={max(map(len, complete_samples), default=0)} "
        f"rss_sum_kib={peak} "
        f"per_process_sample_max_kib={list(peaks.values())} "
        f"roles={[key[0] for key in peaks]}"
    )
    return publications, measurement


def published(case, publication, invoke, objects):
    bundle = case / "bundles" / publication["bundle_id"]
    args = ("--case", case, bundle.name)
    verified = invoke(
        "verify", bundle, "--manifest-sha256", publication["manifest_sha256"]
    )
    assert verified["disposition"] == "valid_complete"
    assert verified["authenticity_reference"] == "matched"
    assert verified["logical_bytes"] == verified["physical_bytes"] == 82
    files = stamps(bundle)
    manifest = files[bundle / "manifest.json"][0]
    original_members(bundle, manifest, objects, files)
    replay = invoke("replay", *args)
    analysis = case / "analyses" / replay["analysis_id"] / "analysis.json"
    assert set(analysis.parent.iterdir()) == {analysis}
    assert analysis.parent.lstat().st_mode == stat.S_IFDIR | 0o700
    assert analysis.lstat().st_mode == stat.S_IFREG | 0o600
    document = json.loads(stamps(analysis.parent)[analysis][0])
    assert document["manifest_sha256"] == publication["manifest_sha256"]
    checked = invoke("analyze", bundle, "--analysis", analysis)
    assert checked["analysis"]["disposition"] == "valid"
    stage = case / (".stage-" + publication["transaction"])
    staged_blobs = stage / "raw/sha256"
    assert set(stage.rglob("*")) == {
        stage / "tmp",
        stage / "checkpoint.json",
        staged_blobs.parent,
        staged_blobs,
        *(staged_blobs / digest for digest in objects),
    }
    return json.loads(manifest), analysis


def test_independent_invocations(workspace, command, rejected_case_command):
    cases = [workspace / name for name in ("first", "second")]
    for case in cases:
        case.mkdir(mode=0o700)
    objects = {
        path.name: path.read_bytes() for path in (REFERENCE / "raw/sha256").iterdir()
    }
    measurements = []
    # Seed both cases with verified originals and replay products before overlap.
    for case in cases:
        (prior,), measurement = collect_batch([case], [82])
        measurements.append(measurement)
        published(case, prior, command, objects)
    prior_files = stamps(workspace)
    before_members = [{*case.rglob("*")} for case in cases]

    results, measurement = collect_batch(cases, [82, 83])
    measurements.append(measurement)
    outputs = [
        published(case, pub, command, objects)
        for case, pub in zip(cases, results, strict=True)
    ]
    for case, pub, limit in zip(cases, results, (82, 83), strict=True):
        assert (pub["objects"], pub["logical_bytes"], pub["physical_bytes"]) == (
            3,
            82,
            82,
        )
        assert pub["disposition"] == "published_synced"
        assert pub["pending_peak_bytes"] == 34
        checkpoint = case / (".stage-" + pub["transaction"]) / "checkpoint.json"
        assert (
            json.loads(stamps(checkpoint.parent)[checkpoint][0])["body"]["limits"][
                "logical_bytes"
            ]
            == limit
        )
    for key in ("bundle_id", "capture_id", "investigation_id"):
        assert outputs[0][0][key] != outputs[1][0][key]
    attempts = [{row["attempt_id"] for row in doc["attempts"]} for doc, _ in outputs]
    assert attempts[0].isdisjoint(attempts[1])
    for manifest, _ in outputs:
        assert {row["artifact_id"] for row in manifest["artifacts"]} == {"n", "p", "s"}
        assert {row["attempt_id"] for row in manifest["artifacts"]} <= {
            row["attempt_id"] for row in manifest["attempts"]
        }
    assert outputs[0][1].parent.name != outputs[1][1].parent.name
    for case, pub, (_, analysis), prior in zip(
        cases, results, outputs, before_members, strict=True
    ):
        stage = case / (".stage-" + pub["transaction"])
        bundle = case / "bundles" / pub["bundle_id"]
        assert set(case.rglob("*")) == (
            prior
            | {analysis.parent, analysis, stage, bundle}
            | set(stage.rglob("*"))
            | set(bundle.rglob("*"))
        )
    before_crossed = case_state(workspace)
    assert {path: before_crossed[0][path] for path in prior_files} == prior_files
    crossed = command(
        "analyze",
        cases[0] / "bundles" / results[0]["bundle_id"],
        "--analysis",
        outputs[1][1],
        status=3,
    )
    analysis = crossed["analysis"]
    assert analysis["disposition"] == "invalid"
    assert analysis["diagnostics"][0]["code"] == "analysis.binding"
    assert case_state(workspace) == before_crossed

    for case, args, status, code, retained, reason in (
        (
            cases[0],
            ("--limit-logical-bytes", "81"),
            3,
            "limit.logical",
            65,
            "byte_limit",
        ),
        (cases[1], ("--interrupt-at", "socket"), 130, "interrupted", 31, "interrupted"),
    ):
        before_files, before_members = case_state(workspace)
        failure = rejected_case_command(
            "collect", "--case", case, "--synthetic", *args, status=status, code=code
        )
        token = failure["transaction"]
        stage = case / (".stage-" + token)
        bundle = case / "bundles" / ("bundle-" + token)
        admitted = {
            digest: data
            for digest, data in objects.items()
            if len(data) in ((31, 34) if retained == 65 else (31,))
        }
        blobs = stage / "raw/sha256"
        checkpoint = stage / "checkpoint.json"
        stage_dirs = {stage, stage / "tmp", blobs.parent, blobs}
        stage_files = {checkpoint, *(blobs / digest for digest in admitted)}
        residue = stage_dirs | stage_files
        rejected_files, rejected_members = case_state(workspace)
        assert residue.isdisjoint(before_members)
        assert rejected_members == before_members | residue
        assert rejected_files.keys() == before_files.keys() | stage_files
        assert {path: rejected_files[path] for path in before_files} == before_files
        assert all(path.lstat().st_mode == stat.S_IFDIR | 0o700 for path in stage_dirs)
        assert all(path.lstat().st_mode == stat.S_IFREG | 0o600 for path in stage_files)
        assert {
            path.name: rejected_files[path][0] for path in stage_files - {checkpoint}
        } == admitted
        committed = json.loads(rejected_files[checkpoint][0])["body"]["manifest"]
        assert committed["bundle_id"] == bundle.name

        recovered = command("recover", "--case", case, token, status=1)
        assert recovered["disposition"] == "published_synced"
        assert recovered["bundle_id"] == bundle.name
        checked = command(
            "verify",
            bundle,
            "--manifest-sha256",
            recovered["manifest_sha256"],
            status=1,
        )
        assert checked["disposition"] == "valid_incomplete"
        assert checked["authenticity_reference"] == "matched"
        assert checked["logical_bytes"] == checked["physical_bytes"] == retained
        files, members = case_state(workspace)
        manifest = files[bundle / "manifest.json"][0]
        recovered_manifest = json.loads(manifest)
        assert recovered_manifest["reasons"] == [reason]
        assert recovered_manifest["artifacts"] == committed["artifacts"]
        published_members = original_members(bundle, manifest, admitted, files)
        assert members == rejected_members | published_members
        assert {path: files[path] for path in before_files} == before_files
    print("\n".join(measurements))
