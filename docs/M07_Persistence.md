# M07 · Synthetic capture, persistence and explicit recovery

M07 publishes the four-slot reference investigation through the v1 evidence interface.
Process, socket and static observations contain 31, 34 and 17 original bytes. The
authentication prerequisite yields a skipped attempt with unavailable coverage.
All observation times, host context and source bytes describe the synthetic epoch.
The installed package carries its own reference data. The independently frozen test
files remain the conformance oracle. [Evidence model](05_Evidence_Model.md)

## Operator workflow

Select a pre-existing, operator-owned 0700 case directory on responsive persistent
local ext4 outside the checkout. Establish the case directory durably on the
selected media before acquisition. Use a direct path through trusted ancestors.

```sh
case_dir=$(mktemp -d /var/tmp/linvest-case-XXXXXXXX)
linvest collect --synthetic --case "$case_dir" --format json
linvest verify "$case_dir/bundles/$bundle_id" --manifest-sha256 "$digest"
linvest replay --case "$case_dir" "$bundle_id" --format json
linvest analyze "$case_dir/bundles/$bundle_id" \
  --analysis "$case_dir/analyses/$analysis_id/analysis.json"
```

Set `bundle_id` and `digest` from the capture result's `bundle_id` and
`manifest_sha256`. Set `analysis_id` from replay. Passing the coordinator's
digest checks continuity with that capture. A custody check requires an
independently trusted reference.

```sh
linvest collect --synthetic --case "$case_dir" --interrupt-at socket --format json
linvest recover --case "$case_dir" "$transaction" --format json
```

Use the interruption result's transaction handle. After abrupt process death,
the handle is the 32 lowercase hex characters following `.stage-` in the selected
case. Recovery is explicit. A new collect invocation always creates another
capture. The controlled interruption points `process`, `socket`, `static` and
`auth` stop just after the attempt-start checkpoint. `before-auth` stops after
the three successful observations and before authentication starts.

All three additive commands accept the M06 configuration, format and lower-limit
options. JSON writes one result to stdout. Errors also emit a fixed diagnostic on
stderr. Results contain operational IDs, dispositions, digests and bounded counts.
Original verification and analysis-validation result formats retain M06 semantics.
Plain `collect` returns 6. [CLI options and limits](M06_CLI.md)

| Exit | Synthetic command result |
|---:|---|
| 0 | Complete publication, confirmed existing complete publication, or valid reference replay for a complete input |
| 1 | The same successful operations for an incomplete input |
| 2 | Usage, configuration or transaction-handle syntax error |
| 3 | Checkpoint, evidence, resource, private-storage or fixture-profile rejection |
| 4 | Unsupported version, platform, filesystem or mandatory primitive |
| 7 | Storage or output failure, collision, ownership contention or ambiguous publication |
| 130 | Controlled or operator interruption before a confirmed result |

`published_synced` records successful publication and both parent syncs.
`existing_synced` records explicit verification and synchronization of a bound
existing result. `visible_sync_unconfirmed` means that the name is visible and a
sync acknowledgement is missing. `unconfirmed` covers earlier failure and
unresolved identity. If the final sync succeeded after the cooperative deadline,
the operation returns 7 with `published_synced` and `publication.synced_deadline`.
Replay returns `analysis_valid` and the exact source manifest digest.

## Coordinator and ownership

`capture(case_fd, stage, limits)` runs a trusted synthetic source. The CLI supplies
a UUID4 transaction nonce. Its bundle ID is `bundle-<nonce>`. Case, capture and
attempt IDs use separately generated UUID4 values. An optional static retry in
the conformance API uses a new attempt, predecessor link, locator and acquisition
descriptor. The CLI selects the normal reference plan.

A transaction pins the private directory descriptors and holds nonblocking
exclusive `flock` on the stage directory inode through finalization. Kernel
descriptor closure releases ownership on process death. Only the coordinator
calls the storage operations. The acquisition boundary is attempt start, an
explicit observation extent and descriptor plus bounded byte frames, then a
terminal outcome. A future supervisor can deliver decoded messages to these
operations. Source/profile admission in M07 recognizes only the shipped reference
case. The writer assigns and checks storage names independently of source locators.

```text
CASE/
  .stage-<nonce>/
    checkpoint.json
    raw/sha256/<digest>
    tmp/object-<random>                  pending stream
    tmp/checkpoint-<random>              pending snapshot
    tmp/<bundle_id>/                     private publication candidate
  bundles/<bundle_id>/{manifest.json,raw/sha256/<digest>}
  analyses/<analysis_id>/analysis.json
```

The case owner retains the sealed checkpoint and staged closure for identity
binding and repeat recovery. Allow space for both private and published copies.
A process death can leave private temporary files, a partial candidate or a
private derived directory named `.replay-<random>`. Missing the first checkpoint
leaves an unusable private transaction. The operator controls case retention.
Ordinary verification opens only the selected published bundle.

## Checkpoint version 1

The envelope is bounded UTF-8 JSON with exactly `version` (integer 1), `body` and
`sha256`. The hash covers compact sorted-key UTF-8 encoding of the body, including
its final LF. It detects accidental corruption. It has no signature authority.
The body has exactly four members.

| Member | Meaning |
|---|---|
| `manifest` | Provisional or sealed v1 original manifest with effective plan, context, attempted slots and acquired descriptors |
| `limits` | Complete numeric coordinator ceiling set. Recovery independently applies its own limits |
| `active` | Null or the unique ID of the last, in-flight invocation |
| `sealed` | Boolean identifying a final manifest ready for verified publication |

Each checkpoint is a complete snapshot. The reader bounds bytes before reading,
frames JSON before materializing it, checks version, digest, types, supported
limits, original structure and relationships, stage/bundle binding and reachable
reference histories. Stored ceilings cannot enlarge an operator limit. Each
unsealed active row carries its conservative terminal representation for use
after interruption. The `active` member identifies its in-flight status.

| Transition | Durable meaning |
|---|---|
| New → planned | Incomplete manifest contains the entire effective plan, zero attempts and zero objects |
| Planned or terminal → active | Fresh attempt ID, requested scopes and start metadata committed before calling the source |
| Active → progress | One fully installed object, its acquisition descriptor and explicitly observed extent committed together |
| Active → terminal | Validated terminal outcome and per-scope coverage replace the provisional record |
| Terminal → sealed complete | All planned slots have terminal outcomes, including prerequisite skips |
| Active or terminal → sealed incomplete | Recoverable interruption or recorded resource failure preserves only checkpointed relationships |
| Sealed → visible → synchronized | Atomic rename makes the verified candidate visible. Parent synchronization confirms the publication operation |

An active attempt with no committed observation becomes failed with unknown
coverage and an interruption reason. A checkpointed reference observation supports
partial coverage until the terminal claim commits. A recorded attempt deadline
can yield timed_out with partial coverage. Later slots remain present with no
invented attempts. Their coverage is unknown. Previously terminal attempts keep
their individual execution and coverage results.

## Write and synchronization order

1. Create each private directory with mode 0700, open the canonical child from
   its pinned parent and synchronize the parent for each new directory entry.
   Exclusive file creation uses mode 0600. Ownership and resulting modes are
   checked. An incompatible umask causes failure.
2. Before a stream, validate its acquisition and extent against the active
   slot and reserve expected length against artifact, logical and pending
   physical ceilings. Check each nonempty byte frame and the remaining transfer
   length. Loop on short writes, reject zero progress, hash exactly the accepted
   bytes and require the declared EOF length and digest.
3. Fsync and close the exclusive temporary object. Install its canonical digest
   with Linux x86-64 `renameat2(RENAME_NOREPLACE)`. On EEXIST, check private
   regular single-link type, exact length, EOF and digest through pinned
   descriptors before removing the duplicate temporary copy. Fsync the object
   directory and the temporary directory before committing references.
4. Encode and validate the entire new checkpoint. Write a fresh exclusive
   temporary file, fsync and close it, replace the private `checkpoint.json`
   atomically, then fsync the stage and temporary directories. Only then advance
   the in-memory state. A replacement or directory-sync failure stops acquisition.
   The visible checkpoint after a failed sync needs explicit revalidation.
5. Commit the seal. Re-read and hash its exact referenced staging closure.
   Build a fresh private candidate in `tmp/<bundle_id>` using independent files.
   Write and fsync each blob, fsync `sha256`, then `raw`. Write and fsync the
   manifest and fsync the candidate root. Verify the closed candidate through
   the M05-B verifier with the expected manifest digest.
6. Move the directory from `tmp` to `bundles` with a single same-filesystem
   `renameat2(RENAME_NOREPLACE)`. Fsync `bundles`, then `tmp`. Colliding files,
   directories and links retain their original contents. Unsupported primitives
   stop publication. There is no alternate publication path.

## Recovery and failure handling

Recovery holds the same exclusive lock as acquisition. It validates the
checkpoint, checks staging membership, counts and sizes, checks file type, link
count, permissions and ownership, and repeats directory syncs. It hashes every
committed blob. Digest-shaped orphan files can remain in staging and never
enter the closure. Private pending files can be discarded after validation.
Candidate cleanup accepts only the manifest and the fixed-depth raw layout
with bounded subsets of the expected filenames. It traverses pinned descriptors
and explicitly unlinks individual members. Unexpected input or unusable
checkpoints yield diagnostics and preserve the checkpoint for investigation.

When the final name is absent, recovery builds a fresh candidate. An interrupted
finalization before rename yields an incomplete publication even when acquisition
had finished. A visible final name requires an already sealed checkpoint, its
exact manifest digest, the correct bundle ID and verified object closure.
Recovery synchronizes the existing private files and directories bottom-up and
retries both rename-parent syncs. A mismatch, a second surviving candidate or an
unbound destination fails closed. Recovery never replaces a final name.

Storage exhaustion, quota, I/O and limit failures stop admission. When possible
the coordinator records the cause in a sealed incomplete checkpoint. If the
error record itself fails, the command reports failure out of band. A stopped
checkpoint replacement is never retried using stale in-memory state. A repeated
recovery starts by reopening the available checkpoint. A process death between
an error and recording its cause can leave only the defensible interruption reason.

## Accounting and security boundary

| Resource | Accounting and bound |
|---|---|
| Logical evidence | Sum every acquisition length, including duplicates. Apply the reference run ceiling and operator logical ceiling before transfer |
| Retained and pending evidence | Sum unique staged object lengths. Reserve one full transfer alongside those objects. Charge frames as written. The static retry requires room for 82 retained plus 17 pending bytes and yields 99 logical bytes |
| Publication space | Each candidate contains at most one extra copy of the admitted closure and one manifest. Staging and published files have independent inodes |
| Metadata | Bound each checkpoint, manifest and analysis independently. Checkpoint replacement can hold the old and new metadata simultaneously. Recovery separately caps accumulated abandoned temporary metadata |
| Objects, entries and records | Bound digest membership, aggregate recovery directory visits, plan and requested-scope rows, attempts, scope outcomes and acquisitions. The fixed profile admits at most four slots, five attempts and four acquisitions |
| Work and time | Charge framing, row admission, I/O loops and directory visits to bounded work and monotonic deadlines. Candidate verification and derived validation also apply independent M05-B per-call budgets |
| Result counters | `physical_bytes`, `logical_bytes`, `objects`, `records`, `manifest_bytes` and `checkpoint_bytes` describe the final state. `pending_peak_bytes`, `coordinator_work_units` and `elapsed_ns` describe the current coordinator invocation. Recovery starts fresh operational counters |

The writer requires x86-64 Linux, trustworthy procfs, effective-UID ownership,
a trusted kernel and responsive persistent local storage honoring file and
directory fsync. Select ext4. Runtime admission checks ext-family magic 0xef53
(shared by ext2/3/4), the mandatory secure-open and rename primitives, and their
actual return values. Subtype, device-cache policy and physical media behavior
are operator responsibilities. The writer rejects tmpfs. The M05-B reader also
admits tmpfs. Within the case, secure existing-member opens use
`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`. Existing regular
files are type-pinned before data access. Case selection checks for overlapping
v1 evidence directories before creating staging.

Application-controlled immutability depends on exclusive operational control.
The owning UID or a privileged adversary can modify storage or forge a
self-consistent checkpoint. Checksums establish byte consistency. Source truth,
host integrity, clock accuracy and custody require separate evidence. Synchronous
kernel I/O can outlast a cooperative deadline. Hard worker deadlines and process
tree containment belong to M08.

## Derived output and qualification

Replay takes a verified immutable snapshot and admits the exact frozen source,
selectors, versions, artifact descriptors, bytes and outcomes. It binds the
reference interpretation to the current capture, attempt IDs and manifest
digest. Repeated replay of one input produces identical deterministic payload
bytes under fresh analysis IDs. An interrupted reference capture with all three
observations and unattempted auth yields a planned-scope citation and an
unevaluated auth rule. Inputs outside the supported profile can still use
supplied-analysis validation. The adapter validates its output through M05-B,
then fsyncs and atomically publishes it under the sibling analyses directory.

Run the full suite with `LINVEST_TEST_EXT_PARENT` set to a private ext4 directory
when pytest's ordinary temporary directory uses tmpfs. Tests use synthetic
private subdirectories. Fault injection exercises partial writes, quota and space
errors, fsync and rename failures, verification rejection, collision and
interruption. Child-process exits exercise real descriptor closure and reopen.
These tests measure application behavior on the stated system. Power cuts,
device caches, real disk filling, quota administration, same-device bind mounts,
other distributions and storage hardware require separate qualification.
[Measured results and remaining gates](../PROJECT_STATUS.md)
