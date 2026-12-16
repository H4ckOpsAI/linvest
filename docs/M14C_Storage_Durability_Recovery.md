# M14-C · Storage durability and explicit recovery

The maintainer authorized qualification from clean `main` at
`bee30498f805a0648eeb5727f002af4751d2090a` on
`review/m14c-storage-durability-recovery`. This stage exercises the approved
D01–D11 contracts on synthetic cases. Original evidence remains at schema
1.0. The original persistence, supervision and live profiles govern private
checkpoint versions, storage ordering, admission and outcome semantics.
[Decision register](MASTER_BLUEPRINT.md)

## Contract and expected state transitions

The collector supervisor hands off observations. Only the coordinator admits
bytes, allocates acquisitions, checkpoints coverage and publishes. The
coordinator holds the private stage lock. Reference checkpoint 1 and
streaming checkpoint 2 bind the plan, attempt identities, committed
descriptors, prior terminal outcomes and recorded acquisition limits.
Streaming checkpoints also preserve independently committed scope closures
and any admitted context projection. Current limits govern recovery work and
residue. Recovery is explicit and uses the recorded profile and bytes without
dispatching collectors.
[M07](M07_Persistence.md), [M08](M08_Supervision.md), [M09-A](M09A_Acquisition_Infrastructure.md),
[M09-B](M09B_Live_Collection.md#admission-coverage-and-recovery-limits), [M09-C](M09C_System_Collection.md#framing-coverage-and-recovery)

| Boundary | Required disposition and state |
| --- | --- |
| Attempt start, transfer and checkpoint | The plan and active attempt precede dispatch. A pending prefix or digest-shaped orphan conveys zero acquisition coverage. The object, acquisition identity and supported extent join the closure only through the checkpoint. A replacement whose sync fails stops acquisition. Recovery checks the visible snapshot and repeats sync before relying on it. |
| Interrupted acquisition | Controlled capture may return 130, and abrupt process exit may return no CLI result. The final name stays absent until explicit recovery. Unattempted scopes remain unknown with null attempt IDs. An open scope retains partial coverage only where committed observations support it. Closed scopes and prior terminal outcomes survive. |
| Failure during admission or finalization | Check the actual error boundary, stopping further admission and checking safe cleanup or bounded residue for the next recovery. ENOSPC and EDQUOT map to `storage_full` at the CLI. EIO during admission can seal `write_error`. If recording the failure also fails, recovery starts from the available checkpoint and can establish only interruption. |
| Sealed, before publication rename | No new final bundle name. The injected rename failure returns 7 with `publication.rename_failed` and `unconfirmed`. Explicit recovery of an unpublished complete seal yields `published_synced`, exit 1 and an incomplete original with `interrupted`, while retaining acquisition identities and terminal observations. Discard admitted private candidates and pending files only after preflight and closure checks. |
| Final name visible with missing parent sync acknowledgement | The complete candidate is visible under the final name. Original publication returns 7 and `publication.visible_sync_unconfirmed`, with disposition `visible_sync_unconfirmed`. Explicit recovery verifies against the seal, synchronizes the existing result and rename parents, and returns `existing_synced` on success. |
| Successful new publication | Case readers see a fully verified candidate after atomic no-replace rename. `published_synced` requires both rename-parent sync calls to return successfully. Complete and incomplete success use exits 0 and 1. A late detected deadline after both syncs returns 7 with `publication.synced_deadline` and `published_synced`. |
| Repeated recovery or unsuitable destination | Successful explicit recovery of an existing result returns `existing_synced` with the same bundle name and manifest digest and no new publication. Collision, mismatched content, or a surviving second candidate alongside a final name fails closed. Final files and independent prior products retain their identities and bytes. |
| Derived replay and report publication | Pre-rename interruption leaves prior publications unchanged. A verified visible result can have unconfirmed synchronization. Retrying derived generation creates a fresh output handle and preserves any output already visible. The original checkpoint recovery contract applies to original bundles. |

## Synthetic provenance and existing evidence

- M07 uses its installed reference acquisition and the separately frozen
  `tests/fixtures/bundle-demo` oracle. Three digest files contain 31, 34 and
  17 bytes. Public CLI publication cases keep a private copy of that
  original and an existing replay product in the same case. The expected
  raw inventory comes from the frozen fixture. The seal created before
  rename supplies the run-specific IDs and acquisition records for the
  expected final manifest. The unpublished branch allows only the
  documented interruption and finalization fields to change.
- M09-A's existing subprocess exits at a checkpoint-2 transfer boundary.
  Its literal `committed` and `uncommitted` bytes distinguish descriptor
  closure from pending residue. Its generated attempt admits only
  `primary/0`. The secondary scope and dependent slot supply coverage
  controls. The enhanced regression compares the recovered manifest and
  checkpoint with the prior state and exercises public recovery, digest
  verification and repeat recovery.
- M09-B uses the existing synthetic proc and network tree and collector
  fixture worker. M09-C uses the synthetic system tree and dispatcher,
  including fixture authentication bytes and a withheld privilege slot.
  These regressions exercise live-profile checkpoint semantics with
  controlled sources. Earlier M09 live runs provide historical regression
  evidence. The M14-C run uses synthetic sources.
- Prior M07/M09 regressions exercise abrupt coordinator exits before
  checkpoint replacement, during an open transfer and after a visible
  rename. Deterministic fault tests inject short/zero writes, ENOSPC,
  EDQUOT, EIO, checkpoint replacement errors and source/destination sync
  errors. The M14-B-R1 pattern snapshots regular-file bytes, inode, mode,
  atime and mtime with no-atime reads, and checks exact case membership
  before retry. M14-A provides the fixed historical originals and replay
  oracles. [M14-A](M14A_Historical_Replay.md), [M14-B](M14B_Hostile_Inputs_Offline_Isolation.md#r1-review-corrections)

## Local acceptance criteria

1. Run the same focused selection sequentially on CPython 3.14.10 source
   and the isolated CPython 3.11.15 installed wheel. Assert the actual
   pytest import origin, interpreter and environment prefix. Writer cases
   must run on the approved private local ext4 test parent. Require zero
   failures and zero skips.
2. Verify incomplete recovery against the original evidence contract:
   preserve the committed raw bytes, exact admitted acquisition identities
   and scope coverage. Exclude pending and unreferenced data. Check
   recorded limits, cleanup boundaries and successful repeat recovery.
3. Require the established fault assertions to pass for short or zero
   writes, storage and quota errors, replacement, synchronization and
   publication failures. Confirm the expected checkpoint at each fault,
   rejected residue preservation where applicable, recoverability after
   removing the fault, and the descriptor cleanup regression.
4. For each original publication test, check the final name and complete
   candidate inventory at the fault boundary before recovery, confirm
   rename identity when visible, and distinguish one or both actual sync
   acknowledgements. Verify exact membership, private modes, single-link
   files and independent staging/publication inodes. Repeat recovery must
   keep the published identity and original and prior derived snapshots.
   Reuse the report and replay tests for their derived boundaries.
5. Run both historical reference replays and the mixed case. Match both
   legacy payloads, all nine historical output pins, the 2,519 raw
   reference occurrences and the 87-observation inventory, including
   independent source and capture bindings. Check historical fixture and
   test paths against the starting revision, eight legacy fixture checksums
   and independent canonical payload comparison.
6. Record the actual filesystem, test selection, artifact provenance,
   outcomes and resource measurement scope. Local acceptance establishes
   the tested application transitions, explicit recovery and successful
   sync acknowledgements on the stated configuration.

## Reproduction

Use the M14-A lane variables `LINVEST_M14A_LANE` and
`LINVEST_M14A_PYTHON` with the selected absolute interpreter path.
Set `LINVEST_TEST_EXT_PARENT` to the fresh owner-only case parent under
the approved ext4 test infrastructure. Use a separate private pytest
`--basetemp` for each lane. Unset `PYTHONPATH`. Run from the repository
for source using `python -m pytest`. For wheel, use a private work directory
outside the checkout, `python -I -m pytest -o pythonpath=`, and absolute
forms of the selectors below. Both lanes use
`-q -ra -rP --tb=short -p no:cacheprovider`. Use a verified offline wheel
and compare installed, archive and source package bytes.

```text
tests/test_m14c.py
tests/test_persistence.py::test_full_publication_and_independent_oracles
tests/test_persistence.py::test_recovery_only_checkpointed_progress
tests/test_persistence.py::test_short_writes
tests/test_persistence.py::test_faults_before_committed_ownership
tests/test_persistence.py::test_out_of_band_failure_with_error_record_when_possible
tests/test_persistence.py::test_no_space_to_record_error_retains_last_checkpoint
tests/test_persistence.py::test_candidate_write_exhaustion_preserves_committed_evidence
tests/test_persistence.py::test_publication_faults_and_idempotent_recovery
tests/test_persistence.py::test_recovery_interruption_preserves_closure
tests/test_persistence.py::test_process_death_after_object_and_before_checkpoint
tests/test_persistence.py::test_process_death_with_final_name_visible
tests/test_persistence.py::test_interrupted_complete_seal_is_recovered_incomplete
tests/test_persistence.py::test_descriptor_cleanup_and_recovery_reader_limits
tests/test_persistence.py::test_recovery_current_residue_limit_and_historical_policy
tests/test_persistence.py::test_recovery_late_directory_sync_stops_before_cleanup
tests/test_persistence.py::test_malformed_candidate_preserves_pending_and_committed_files
tests/test_persistence.py::test_collision_preserves_original
tests/test_persistence.py::test_replay_publication_boundary
tests/test_acquisition.py::test_stream_capture_and_recovery
tests/test_acquisition.py::test_general_checkpoint_after_process_death
tests/test_acquisition.py::test_interruption_reopens_committed_progress
tests/test_live.py::test_scope_survival_and_recovery
tests/test_system.py::test_interrupted_system_transfer_recovery_does_not_dispatch
tests/test_m14a.py
tests/test_m14b.py::test_mixed_admission_and_publication
```

Run `tests/test_persistence.py::test_cli_offline_lifecycle` on each lane
as the supplemental public workflow check. Use the same interpreter,
working directory and import setup with a separate `--basetemp`.
This exercises the CLI's controlled interruption at socket, verification
of the recovered incomplete original and recognition of the existing result.

## Qualification levels and environmental prerequisites

| Evidence level | What the result establishes | Prerequisite or current gate |
| --- | --- | --- |
| Deterministic local fault injection | Application behavior at the exact injected failure and subsequent recovery | Private bounded synthetic cases on local ext4 |
| Actual controlled process termination | Kernel descriptor and lock release and visibility to a new recovery invocation on the running kernel | Disposable same-account synthetic subprocesses using abrupt `os._exit` |
| Filesystem synchronization acknowledgement | The running kernel returned success for the exercised file and directory sync calls | Responsive persistent ext4, cooperative I/O deadlines, trusted kernel, filesystem and storage stack |
| Virtual storage durability | Survival of the expected old-or-new closure and allowed residue after a deliberately stopped VM and a fresh boot | Blocked pending separate authorization for disposable dated images and virtual storage. Record host/hypervisor, guest, cache and flush policies, exact stop mechanism, remount behavior, independently pinned bytes and identities, and reproducible cut points before/after checkpoint replacement, rename and each parent sync. |
| Real storage failure | Behavior under actual data-block or metadata/inode exhaustion, enforced quota and device or filesystem faults | Blocked pending separately approved disposable storage. Use bounded controlled workloads, record the effective quota, filesystem and device fault conditions, and independently verify preserved closures, cleanup and retry. |
| Physical power-loss durability | Media and cache behavior across actual loss and restoration of power | Blocked pending dedicated approved hardware, specified storage stack, cache and power protection configuration, controlled power cuts and fresh verification. A VM stop leaves the host and device power in place. |

The local results apply to the measured ext4 configuration and invocation.
The account owns its private cases. File snapshots cover admitted regular
files and the asserted membership and mode checks. Processes run on a
continuously running kernel, and sync results give no observation of
post-power-loss media. The separate M14-A Guardian/VM and M14-B
OS-enforced isolation/restricted-account gates stay in
[project status](../PROJECT_STATUS.md).

## R1 review corrections

The checkpoint-2 abrupt-exit regression asserts exactly four unique
coverage rows for the installed `fixture-stream` 1.0 plan. The `generated`
slot has a failed attempt with partial `primary` coverage and unknown
`secondary` coverage. Both scopes of the planned `restricted` slot
have unknown coverage with null attempt ID and status. All four rows
carry `interrupted`. The expected inventory uses literal slot and scope
IDs, with the committed attempt ID bound to both attempted rows.

Before and after repeat recovery, the test checks for exactly one bundle
and exactly the expected manifest, raw directories and committed object.
No-atime snapshots compare both regular files' bytes, inode, mode, atime
and mtime. Repeat recovery must return `existing_synced` with the same
bundle ID and digest and preserve the bundle directory inode.

The R1 selection is `tests/test_acquisition.py::test_general_checkpoint_after_process_death`
and the three cases in `tests/test_m14c.py`. Use the same lane and import
checks as above. Both lanes passed all four cases. The earlier 66-case
selection and supplemental CLI run remain historical evidence.
[R1 run record](../PROJECT_STATUS.md#m14-c-r1-review-corrections)
