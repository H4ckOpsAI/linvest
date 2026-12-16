# M14-D · Resource pressure, concurrency and deadlines

Authorization starts from clean `main` at
`41743b67b25e92c7cbe7232bfdcab3677ef34b7b` on
`review/m14d-resource-pressure-concurrency-deadlines`.
D01–D11, original schema 1.0, private checkpoints 1 and 2, and published
derived versions govern the qualification. The D03 default is one active
worker per investigation. The bounded concurrent workload runs two
independent invocations in separate private cases.
[Decision register](MASTER_BLUEPRINT.md)

## Accounting domains and approved ceilings

The linked contracts define exact per-profile and per-phase limits,
including tighter selector and output-family bounds. Operator ceilings can
reduce admission. Work units count operations under the relevant ledger.
File lengths, virtual address space, resident memory and elapsed time are
measured in separate domains.

| Domain | Installed ceilings and accounting |
| --- | --- |
| Original reader and coordinator | Defaults of 1 MiB per metadata document, 8 MiB per artifact, 32 MiB distinct physical bytes, 64 MiB logical bytes, 1,024 directory entries, 2,048 records, 8,192 references, 65,536 JSON nodes, 4,096 characters per string, depth 24, 131,072 work units and ten cooperative seconds. Logical charges include repeated acquisitions. Writer charges unique staged objects plus the full pending transfer even for dedup, with separate entry limits. Original transaction file lengths are bounded by `2 × physical_bytes + 3 × metadata_bytes`, covering copy and checkpoint overhead. Filesystem allocation, journal use and other transactions are outside that expression. Recovery counts staging, candidate and residue under its current operational limits and validates recorded admission under historical limits. [M07](M07_Persistence.md#accounting-and-security-boundary) |
| Reference acquisition and worker | One descriptor, eight attempt records, 1,024 evidence bytes and one second per attempt, 65,536 evidence bytes per run. Supervisor accepts at most 128 reference artifact bytes and 1,024 metadata bytes per frame with a 4 KiB pipe request. Worker caps soft and hard CPU at 2 seconds, AS at 256 MiB, NOFILE at 32, and CORE and FSIZE at zero, subject to lower inherited bounds. These are per process. [M08](M08_Supervision.md) |
| Streaming acquisition | Generated profile allows three descriptors, eight attempt records, 8 MiB per artifact, 16 MiB per attempt and run, and 32,768 work units per attempt. Live and system profiles allow five descriptors, 11 attempt records, 2 MiB and 65,536 work units per attempt. Live caps 893 frames and 2,823,168 logical bytes per run. System caps 17 artifacts and 4,396,032 evidence bytes per run. Dispatch has a five-second ceiling within the shared ten-second, 131,072-unit default run. Admission holds one pending transfer, bounded frames and, for live envelopes, one bounded validation payload. [M09-A](M09A_Acquisition_Infrastructure.md), [M09-B](M09B_Live_Collection.md), [M09-C](M09C_System_Collection.md) |
| Normalized datasets | 1.0 defaults to 1 MiB, 2,048 records, 8,192 references and 131,072 work units. 1.1 raises its node and work ceilings to 98,304 and 196,608. 1.2 uses 2.5 MiB, 3,584 records, 16,384 references, 245,760 nodes and 524,288 work units. 1.3 uses 4 MiB, 4,608 records, 24,576 references, 393,216 nodes and 819,200 work units. Each version shares one ten-second root with original admission and derives structural charges per phase. Original verification keeps its smaller bounds. [M10-A](M10A_Normalization_Foundation.md), [M10-B1](M10B1_Normalization_Capacity.md), [M10-B2](M10B2_Host_Process_Namespace_Parsers.md), [M10-B3](M10B3_Network_Socket_Descriptor_Parsers.md), [M10-C](M10C_System_Authentication_Parsers.md) |
| Investigation and correlation | Identity index uses 2 MiB, 5,120 records, 40,960 references, 196,608 nodes, 458,752 work units and ten seconds after normalized regeneration. Correlation shares its root with the historically bounded identity child and caps 4 MiB, 28,672 records, 147,456 references, 393,216 nodes, 1,441,792 work units and ten seconds. Candidate, fan-out and record-family limits are distinct. [M11-A](M11A_Investigation_Contracts_Identity.md), [M11-B](M11B_Relationships_Contradictions_Coverage.md) |
| Detection and reporting | Detection adds a 6 MiB envelope, 24,576 records, 131,072 references, 393,216 nodes, 786,432 work units and ten seconds. Reporting adds a 16 MiB combined output ceiling, 65,536 model records, 393,216 references, 1,572,864 nodes, 4,194,304 work units and 15 seconds. The documented aggregate defaults across roots are 3,047,424 units and 30 cooperative seconds through detection, and 7,241,728 units and 45 seconds through reporting. [M11-C](M11C_Deterministic_Detection_Findings.md), [M13](M13_Investigation_Reporting.md) |

## Workloads and acceptance

Use the installed reference collector and the frozen M07 oracle for the
two-case test. Three digest files contain 31, 34 and 17 bytes. Both cases
first publish a sequential capture and replay. The two subsequent captures
run through the public CLI with logical limits of 82 and 83 bytes. Require
both recorded limits, each 82-byte logical and physical closure and each
34-byte pending transfer peak. Require distinct bundle, capture,
investigation, attempt and published analysis identities. Artifact names
`p`, `n` and `s` are scoped by capture. They bind to each capture's own
attempts and exact bytes. Require exact membership, private modes,
successful digest verification and replay validation, and `analysis.binding`
for analysis supplied against the other case's original. Verify prior file
bytes, inode, mode, atime and mtime after publication.

| Boundary or fault | Acceptance and disposition |
| --- | --- |
| Logical capacity and interruption | Reference logical ceiling 82 admits all three artifacts. At 81, collect returns 3 with `limit.logical`. The socket-boundary interruption returns 130 with `interrupted`. Neither adds a final name before explicit recovery. Recovery and digest verification return 1, with precisely 65 and 31 committed bytes respectively, `byte_limit` or `interrupted` manifest reason, no pending transfer and prior products intact. |
| Reader and coordinator pressure | Reuse exact and one-below byte, record, reference and work tests, reference retry logical and physical reservation (99 bytes needed for 82 retained plus 17 pending), streaming descriptor and entry boundaries, parent work exhaustion, derived ledgers and partial-write cases, and candidate write failure. Require stable `limit.*` or stage-specific diagnostics, the documented admitted closure, preserved prior products and no partial derived publication. |
| Worker pressure and ownership | Disposable peers use the production supervisor. Require exact soft and hard rlimit values relative to inheritance, AS allocation refusal without touching the proposed 300 MiB, bounded real `EMFILE` at the worker descriptor-number boundary and mapped `resource_limit` with no admitted data. Reuse injected selector `EMFILE` and verify direct-child reaping and parent descriptor baseline. Reuse invalid ownership and launch denial. Actual CPU saturation and host-wide descriptor exhaustion are outside this lane. |
| Same-case contention | Reuse nonblocking transaction ownership, no-replace rename contention and collisions with a prior sentinel. Require a single rename winner and preservation of the occupied destination and checkpoint. The existing contention regression tests the atomic primitive. The new two-case workload tests independent CLI invocations. |
| Attempt deadline and cancellation | Require responsive IPC checks for stalled pipes, partial frames and retained protocol descriptors. Attempt timeout maps to `time_limit`, with extent determined by committed progress. Check launch interruption, cancellation predicate, cleanup and direct-child reap. The test-only subreaper observes the trusted same-group descendant's exit. |
| Shared run deadline and cleanup | The attempt clock covers worker launch through confirmed EOF and zero exit. Responsive IPC waits are capped at 50 ms and the lesser remaining attempt or run time. Cleanup has up to 100 ms leader grace and 500 ms direct-child reap wait. After worker success near the attempt deadline, cleanup can cross that deadline and terminal checkpointing can proceed under the run budget. Run expiry yields `limit.time`. Unresolved cleanup yields `supervisor.unresolved`. For streaming admission, check the old checkpoint before replacement and the new one after completed replacement and sync. Check closed scopes and discarded pending prefixes. Reuse the derived deadline and publication checks, including the documented synced-deadline and unconfirmed-visibility dispositions. |
| Historical and publication preservation | Reuse the frozen M14-A mixed case, both legacy payloads, nine output pins, 2,519 reference occurrences, 87 observations and independent original fixture checksums. Reuse M14-B-R1's before-retry report snapshot, M14-C's original publication cases and checkpoint-2 process-death recovery. [M14-A](M14A_Historical_Replay.md), [M14-B](M14B_Hostile_Inputs_Offline_Isolation.md), [M14-C](M14C_Storage_Durability_Recovery.md) |

Qualification requires the same focused tests to pass with zero skips on
CPython 3.14.10 source and CPython 3.11.15 isolated installed wheel, in that
order, with package-byte equivalence and actual in-process import checks.
Use an unprivileged account, trusted Linux procfs, private synthetic cases
on approved ext4, and private scratch outside the checkout. Preserve the
test and fixture inputs throughout. Report elapsed and resource observations
with the environment and workload. Measurements have no new pass/fail
threshold.

## Measurement scope

The subprocess gate releases at most two already-imported interpreters
through private pipes. The harness bounds readiness, completion and fallback
cleanup. Each child times its public collect call with the monotonic clock.
The overlap is the intersection of those measured intervals. Both must
actually overlap for concurrent qualification. The sampled workload covers
original capture. Verification and replay run through the public interfaces
after capture, outside that interval. CPU is the coordinator's
`RUSAGE_SELF` delta and the sum of reaped workers' CPU via
`RUSAGE_CHILDREN`. Self max RSS is the coordinator lifetime high-water
mark, including startup. Child max RSS represents the largest reaped worker
high-water, separately from elapsed time and sampled RSS.

Between scans the sampler sleeps 10 ms. It reads Linux procfs from each
coordinator root through the single direct reference worker, checks parent
PID, process start time, non-zombie state and absence of worker descendants,
and repeats the direct-child membership query. Discard scans that race
with exit or membership changes and retain scans wholly within the common
capture interval. Sum individual `VmRSS` readings within each accepted
scan and select the largest such sum. Keep per-process sampled maxima
separate. Each scan is sequential and can miss short-lived populations
and peaks. Shared pages may be counted once per process. This gives an
approximate sampled sum for these processes, with scan skew reported.
Atomic instantaneous memory and worst-case demand require other evidence.
Unavailable procfs or missing reliable scans leaves aggregate measurement
open. Existing sequential 128 KiB and 4 MiB streaming
regressions separately measure coordinator Python allocations using
`tracemalloc`. They exclude the worker heap, kernel buffers and
verification snapshot.

## Formal qualification still required

Cooperative deadlines can be detected late during synchronous kernel,
storage and library operations. A real stalled-I/O run requires an approved
disposable lab. Retain the Guardian, disposable Kali VM, OS-enforced
isolation, restricted-account, real exhaustion and quota, device faults,
VM interruption and physical power-loss gates. D03 does not claim
containment of group escape, parent death or hostile code. The local
measurements establish the workload, platform and process topology stated
here. Denser simultaneous workloads and target-platform behavior remain
unqualified. M14-E and later stages remain outside this authorization.

## R1-01 · Immediate preservation at rejection boundaries

After both concurrent captures and replays publish, snapshot both cases.
Cross-case analysis must return exit 3 with an invalid analysis and
`analysis.binding`. Compare complete membership and no-atime regular-file
snapshots immediately after validation, including the newly published
originals and analyses.

For the 81-byte logical limit and socket-boundary interruption, snapshot
both cases independently before each call. Require disposition
`unconfirmed` with diagnostic `limit.logical` (exit 3) or `interrupted`
(exit 130). Before recovery, compare prior files and allow only the new
private stage and its checkpoint, exact retained raw object closure, and
empty temporary directory. Each recovery must publish one verified
incomplete original with the recorded acquisition descriptors and 65 or 31
bytes, respectively. Check exact membership and prior file snapshots again.
Each file comparison covers bytes, inode, mode, atime and mtime.

The R1 selection is `test_independent_invocations` and the
`limits-resource_limit-False` and `descriptors-resource_limit-False`
variants of `test_peer`. The source lane also runs the complete focused
selection below in one invocation.
R1 passed all three selectors on both runtimes and all 163 focused source
cases in one invocation, with zero skips.
[R1 verification evidence](../PROJECT_STATUS.md#m14-d-r1-immediate-preservation)

## Focused pytest selectors

Use these selectors sequentially in the two lanes. The installed run uses
absolute selector paths and empty pytest `pythonpath`.
[Commands and results](../PROJECT_STATUS.md#m14-d-local-resource-and-deadline-qualification)

```text
tests/test_m14d.py
tests/test_supervision.py
tests/test_wire.py::test_work_and_deadline_inclusive_boundary
tests/test_filesystem.py::test_resource_boundaries
tests/test_derived.py::test_aggregate_reference_and_byte_limits
tests/test_persistence.py::test_limits
tests/test_persistence.py::test_retry_provenance_and_dedup
tests/test_persistence.py::test_publication_bytes_are_separate_from_dedup_admission
tests/test_persistence.py::test_candidate_write_exhaustion_preserves_committed_evidence
tests/test_persistence.py::test_exclusive_ownership_and_traversal
tests/test_persistence.py::test_concurrent_atomic_no_replace
tests/test_persistence.py::test_collision_preserves_original
tests/test_persistence.py::test_descriptor_cleanup_and_recovery_reader_limits
tests/test_persistence.py::test_slow_worker_cleanup_preserves_capture_and_replay
tests/test_persistence.py::test_attempt_deadline_and_hostile_metadata
tests/test_persistence.py::test_late_attempt_records_timeout_separately_from_coverage
tests/test_persistence.py::test_recovery_late_directory_sync_stops_before_cleanup
tests/test_persistence.py::test_replay_publication_boundary
tests/test_acquisition.py::test_incremental_limits
tests/test_acquisition.py::test_stream_count_and_empty
tests/test_acquisition.py::test_admission_heap
tests/test_acquisition.py::test_supervised_stream_memory
tests/test_acquisition.py::test_stream_budgets
tests/test_acquisition.py::test_deadline_during_object_install
tests/test_acquisition.py::test_admission_checkpoint_deadlines
tests/test_acquisition.py::test_expiry_at_stream_end_discards_prefix
tests/test_acquisition.py::test_scope_deadline_preserves_admitted_evidence
tests/test_acquisition.py::test_exact_stream_stage_entry_limits
tests/test_acquisition.py::test_stream_candidate_exact_operational_entry_boundary
tests/test_acquisition.py::test_checkpoint_cached_historical_work_boundary
tests/test_acquisition.py::test_general_checkpoint_after_process_death
tests/test_live.py::test_limit_on_framed_source_records
tests/test_system.py::test_admission_checks_aggregate_limits_before_writing
tests/test_system.py::test_system_work_budget_and_explicit_recovery
tests/test_system.py::test_journal_deadline_and_exit_modes
tests/test_normalize.py::test_schema_validation_deadline_prevents_publication
tests/test_normalize.py::test_shared_exhaustion_preserves_outputs_and_allows_retry
tests/test_investigation_limits.py
tests/test_correlation.py::test_relationship_exhaustion
tests/test_correlation.py::test_aggregate_exhaustion
tests/test_detection.py::test_cli_and_publication
tests/test_report.py::test_empty_report_inventory_budget
tests/test_m14c.py
tests/test_m14b.py::test_mixed_admission_and_publication
tests/test_m14a.py
```
