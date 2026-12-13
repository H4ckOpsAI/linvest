# M11-A · Investigation admission and scoped identity

## Contract audit and compatibility

The [evidence model](05_Evidence_Model.md), [verification profile](M05B_Verification.md)
and [persistence protocol](M07_Persistence.md) remain in force. Analysis 1.0
requires engine, parsers, normalizer, correlator, ruleset and parameters.
Its validator checks capture and manifest bindings, bounded positive endpoint
support, scope requirements, subject and evaluation lineage, matching findings,
guidance citations and the prohibition on unsupported corroboration. It
validates supplied analysis. It cannot independently reconstruct an arbitrary
producer, and its records do not bind the live normalized projection,
source frames, parser outcomes or individual sampling contexts.

Keep its exact extents, acquisition IDs, coverage distinctions, outcome
vocabulary and positive-support requirements. Leave the historical schema,
validator, `analyze` command and reference-only synthetic `replay` intact.
Normalized 1.0–1.3 remain regenerable with their respective registries and
ceilings. Automatic selection remains 1.0 for synthetic and 1.1 for live.
The new [investigation 1.0 schema](../src/linvest/schemas/investigation-1.0.json)
describes a restricted intermediate index. It needs neither a placeholder
ruleset nor a new interpretation of an old analysis.

## Public interface

Use an operator-owned private 0700 ext4 case outside the checkout. The
Python caller supplies a trusted pinned case FD and one canonical bundle
name. Select normalized 1.3 explicitly. For an existing transferred
product, supply its `normalized-<32 lowercase hex>` handle directly.

```python
from linvest.normalize import normalize
from linvest.investigation import investigate, validate_investigation

normal = normalize(case_fd, bundle_id, version="1.3",
                   expected_manifest_sha256=trusted_digest)
args = (case_fd, bundle_id, normal.analysis_id)
publication = investigate(*args, expected_manifest_sha256=trusted_digest)
index = validate_investigation(*args, publication.analysis_id,
                               expected_manifest_sha256=trusted_digest)
```

`Replay.analysis_id` is the fresh directory handle for each publication.
The investigation **document** has a deterministic `analysis_id` equal to
SHA-256 of the canonical payload including its final LF. The publication
handle is excluded. `validate_investigation` verifies from scratch and
returns the regenerated immutable index with the original snapshot. No
caller-created snapshot, dictionary, parser list or candidate index is an
admission credential. Keep this interface in Python until a downstream
workflow warrants a new CLI command.

Both operations accept an optional `Policy(normalization=Normalization13Limits(...),
investigation=InvestigationLimits(...))`. The operator must reproduce the
normalizer's effective limits, including lowered values. The validation
policy must also reproduce the investigation limits. Both are bound into
the payload. A change in installed semantics requires a new engine or policy
version and a compatibility disposition.

## Trust boundary

1. Check case policy and verify one original using the existing descriptor-relative
   reader, live profile and original ceilings. Accept complete and incomplete
   installed live captures. Keep artifacts distinct by acquisition ID even
   when their digest objects coincide. Validate the manifest, closure, lengths,
   hashes, frame sequences, scope claims and metadata. Preserve exact manifest
   bytes and the immutable digest-indexed objects.
2. Regenerate normalized 1.3 once in memory with the installed registry.
   The public normalizer shares this path. It checks the installed schema,
   canonical limits, parser descriptors, config, source and observation order,
   unique IDs, field projections, diagnostics, containment and exact support.
   Its digest is SHA-256 of canonical payload bytes including LF. Refuse any
   replay with `parser_failed` or `parser_contract`, even if the same failure
   was recorded previously. A historical transient fault cannot be proved
   independently. Preserve that dataset separately and normalize afresh.
   Deterministic limits, malformed observations and acquisition failures
   remain admissible when exactly reproducible.
3. Read the supplied normalized file as opaque bytes under the normalized
   metadata bound. Require equality of the **entire** regenerated canonical
   envelope, including digest, order and LF. There is no JSON decoding,
   configuration selection or failure recovery directed by supplied bytes.
   This also rejects equivalent noncanonical encodings. A detached digest
   would require another trusted channel and a policy for who approved the
   projection. Semantic import would need a second complete parser and failure
   oracle. Exact replay uses the installed producer directly.
4. Build solely from regenerated rows and verified source records. A supplied
   investigation also requires equality with the entire reconstructed
   investigation wire after canonical bounds and installed schema checks.
   A locally valid schema or recomputed hash alone cannot authorize a changed
   field, missing reference, source index, duplicate, clock assertion,
   namespace substitution or resolution upgrade.

An optional independent manifest SHA-256 must match when supplied. Without
it, a mutually consistent replacement of the entire evidence chain can
pass. Replay establishes consistency with the installed semantics and
provenance within that supplied chain. It cannot prove the identity of the
original producer, custody, completeness of the host view, clock accuracy
or host truthfulness. A shared bug in the installed parser can reproduce.
Independent lexical and golden tests remain necessary.

### Files and failures

Products live under `analyses/<handle>/` with exactly one 0600 regular,
single-link owner file named `normalized.json` or `investigation.json`.
Use private pinned directories and the extant openat2 beneath, no-link
and no-mount-crossing policy, inert file pins, no-atime reads, before/after
stamps and bounded enumeration. Check file ownership and mode on the pin.
Reopen only through the held FD. Later path replacement cannot redirect
interpretation. Source names, members, symlink targets and includes are data.
The caller must control the case and its ancestors. This boundary excludes attacks by a malicious analysis kernel or same-user code in the trusted process.

Admission and validation perform no writes. The producer uses the shared
private derived publisher after validation. It stages a new directory,
syncs file and candidate, uses no-replace rename, and syncs the destination.
Rejection, I/O errors and KeyboardInterrupt propagate. The publisher attempts
pre-rename cleanup and checks destination inode identity on ambiguous rename.
Preserve `ReplayPublicationError.result` and its `unconfirmed`,
`visible_sync_unconfirmed` or `published_synced` disposition. Never overwrite
or remove an earlier result during retry. Abrupt death or failed cleanup can
leave private staging for operator review. Original checkpoint recovery
remains separate.

## Index and evidence semantics

Every array position belongs to the exact manifest and normalized payload
digests in this envelope. The installed identities are
`linvest.identity.1.0` and `exact-replay.1.0`. The wire is an index into
the admitted 1.3 document, so the pair must be retained together.

* Source position **i** means normalized source **i**. Its positive frame
  extent covers header, original name and payload, including a zero-byte
  failure. Scope indexes address the ordered normalized coverage table.
  Follow the artifact ID through the verified descriptor for SHA-256,
  attempt, scope and acquisition identity. Volatile frame offsets derive
  from the verified header offset. System frames retain the verified
  metadata and parent positions.
* Observation position **j** means normalized observation **j** with that
  exact ID, source index and kind. The ID hashes the canonical object with
  keys `manifest`, `parser`, `version`, `kind` and `ref`. Resolve row,
  lexical field and optional context extents independently through
  `index.snapshot.resolve(**extent.document())`. Preserve missing or invalid
  field reasons and encoding tags. `component(name)` distinguishes absent
  fields from available values. `scalar(name)` excludes journal arrays.
  A zero-length source or missing field cannot supply positive byte support.
* `index.samples(i)` retrieves ordered observations and `scope_for(i)` returns
  their acquisition scope. Each source retains acquisition reason, parser
  ID or null, interpretation status, exact diagnostic extents and the
  original interval. Each scope carries attempt status, acquisition coverage,
  limitations, reasons, artifact presence and canonical requested and observed
  records. Capture limits and the manifest retain the wider policy, access
  and timing context. Scopes without artifacts remain present, including
  unattempted slots. Successful collection may be partial. Header-only
  interpreted tables can be empty. An unavailable, unsupported or malformed
  table cannot support an absence claim. Field loss, identity state and
  relationship eligibility are separate. Eligibility is always
  `not_assessed` in 1.0.

### Sampled subjects

| Subject | Scope, evidence and uncertainty |
|---|---|
| Host and PID view | Host token is capture-local. Boot sources and separate worker PID/status/namespace, PID 1, proc-self, mount and flag samples retain their subjects. A target PID namespace link describes that target. It cannot establish the collector's numbering namespace. |
| Process | One group per artifact and selected directory PID within the capture. Enumeration and selector links identify the original samples, including failed directory opens. Require usable boot, selection, PID, status and namespace context and before/after samples for the conservative sampled state. Compare stat PID and start ticks, status PID, thread group and leading namespace IDs against directory context. Preserve executable spelling and encoding and both network samples. Different values produce explicit conflict reasons. Missing context produces unresolved reasons. Conflict takes precedence while retaining both sets. Even `sampled` describes compatible samples only. No atomic interval, continuity, PID reuse conclusion or across-capture identity follows. |
| Network | Protocol and family or Unix kind, row ID, source interval and same-artifact table worker namespace source qualify every inode. Keep zero, repeated and shared values as observations. Target network samples remain separate from the worker. |
| Descriptor | Directory group, FD selection, numbered frame, interval and disposition identify the sample. Keep socket-link inode, filtered non-socket, malformed and unavailable positions distinct. Withhold out-of-range numbers while retaining the frame spelling. Descriptor churn and inode reuse remain possible. No ownership inference. |
| Accounts and groups | Each declaration retains its own observation ID, file source, name, GID and account UID where applicable. Invalid numeric fields retain reasons. No deduplication, NSS resolution or membership inference. |
| Files and configuration | Root, selection, artifact, metadata offset and exact member bytes identify one source. Parent indexes use the same artifact and verified parent metadata offset. Preserve the separate parent membership citation, when present, and both stamp tuples in the [1.3 field order](M10C_System_Authentication_Parsers.md), including device, inode, mode, links, UID, GID, size, mtime and ctime. Use `record.filesystem.document(artifact_id)` for named values and exact references. Preserve declaration context, unresolved includes and conditional blocks. No effective sudo, systemd or SSH policy and no authorization claim from file metadata. |
| Authentication | An event is one observed record in source order. Frame realtime and monotonic start/end nanoseconds describe acquisition. Source-reported traditional local time lacks year and zone. Preserve offset-bearing declarations verbatim. Journal realtime and monotonic microseconds and journal boot ID are independently nullable. Missing, invalid and array-valued timestamp fields remain distinguishable through their components. No timezone, ordering across sources, common boot, clock conversion or global timeline is inferred. |

See the [process](M10B2_Host_Process_Namespace_Parsers.md),
[network](M10B3_Network_Socket_Descriptor_Parsers.md) and
[system](M10C_System_Authentication_Parsers.md) transport boundaries.

## Bounded processing

Each public operation runs these two phases exactly once. Calling the
producer and then the validator is two operations. Failure stops the
operation. No internal retry restarts a timer.

| Default ceiling | Verification and installed replay | Index, supplied product comparison and output |
|---|---:|---:|
| Cooperative seconds | 10 | 10 |
| Work units | 819,200 | 458,752 |
| Metadata | 4 MiB normalized | 2 MiB investigation |
| JSON nodes | 393,216 | 196,608 |
| Aggregate records | 4,608 normalized | 5,120 |
| References | 24,576 | 40,960 |
| Candidate relationships, contradictions, evaluations, findings | 0 | 0 |

Original admission retains its smaller limits and shares replay's work
and deadline. The normalized input read uses its own metadata bound under
the second deadline. Validation can additionally read one bounded
investigation. The sum is at most 1,277,952 work units and 20 cooperative
seconds per operation at defaults. Time is checked around bounded units,
including schema traversal, serialization and synchronous I/O. Long calls
can overrun a deadline before cancellation is observed.

Charge scopes, sources, observations, diagnostics and process groups.
Count field and record references, frame and metadata links, source
positions, scope links and process selectors. Index by attempt/scope,
artifact, metadata offset and source position. All joins here are
transport lookups. PID selection has a maximum of 32 entries. There is
no all-pairs inode, account or process scan. Charge the canonical node walk,
reserve schema work and check row encoding size incrementally and final
envelope size before publication. The private snapshot, regenerated tree,
bounded wire buffers and index can coexist. The work bound is deterministic
for a fixed successful input. RSS and elapsed time are measurements.

### Qualification vectors

The [public regressions](../tests/test_investigation.py) include independent
canonical encoding and observation-ID construction, incompatible PID,
executable and namespace samples, missing stat sides, duplicate numbers,
declaration and clock ambiguity, partial scope, empty table, runtime faults,
private input checks, rehashed substitutions, resource exhaustion, interrupted
writes, ambiguous rename and deterministic retry. They use controlled fixtures
only. Invalid and oversized rejection cases are separate from the dense run.

For a fixed synthetic golden vector, use the installed volatile test
dispatcher with `test_normal_network.capture(case, monkeypatch, tables(),
{42: process_samples(42, changed=True)})`, stage 32 lowercase a's, UID
1000. During fixture creation only, supply sequential 32-digit lowercase
hex storage tokens starting at one, `time.time_ns() = 1770000000000000000`
and `time.monotonic_ns() = 1`. Keep the actual deadline clock. The
pre-change checkout at `e992fb6` independently produced the first four
bindings. Both qualified interpreters reproduced them and the final ID.

| Object | SHA-256 |
|---|---|
| Original manifest | `bf35b183223f55c2dc7b5b02a611fe5c7196e7fec3a89fc1d165b106633bfc06` |
| Normalized 1.3 payload | `b4a2a767b77beb5118af204f0c3ef19da8f6dca557085fe28830b78a2cd9e92a` |
| Stat before, source 16, offset 113, length 174 | `20b25d17a93f0518af73ede7ea2ebeb705039ca7657bed248cd6f1f3de55565b` |
| Stat after, source 42, offset 2212, length 155 | `825f419a5162f85868550946fa1979fa2268d49d4b9bd2a7761563c1caa84110` |
| Investigation payload | `52c461fe5975f335cb6bf8edd008a9fd70242e551ee1074c73786ec602fd609e` |

Both stat samples use artifact `0000000000000000000000000000000e`
and `linux.stat_sample` 1.0. Expect conflicting state with reasons
`start_ticks_changed`, `net_namespace_changed`, `executable_changed`
and `source_changed`, in that order.

### Measured workloads

Kali 2026.4, x86-64 Linux 7.2.15+kali-amd64, private ext4 cases, installed
locked dependencies. The new dense case uses 32 process directories,
512 descriptor links, 160 rows in each of five network tables and the
valid mixed M10-C system fixture. Output varies with fresh acquisition
identities and artifact order. These two runs used the same workload shape
on independently generated originals.

| Interpreter | Normalized bytes | Initial normalize | Investigation bytes | Investigate including replay and synced publication | Process peak RSS through case |
|---|---:|---:|---:|---:|---:|
| 3.14.10 source | 3,501,754 | 5.942 s | 796,539 | 7.340 s | 92,740 KiB |
| 3.11.15 installed wheel, separate run | 3,501,697 | 6.358 s | 795,956 | 8.889 s | 82,712 KiB |

Each admission charged 710,922 work units for replay and 158,440
for the second phase, with 4,078 index records and 30,575 references.
Peak RSS comes from the pytest process high-water mark, including prior
tests and the fixture. It does not isolate incremental memory. The source
run overlapped another suite. The separate historical dense normalization
case took 8.821 s on source and 8.030 s in the wheel rerun. The first
wheel run alongside source exceeded the ten-second limit in that historical
case during schema validation. M14 must measure headroom and contention.
No limits were raised. An original can fit verification and exceed either
downstream budget.

Additional controlled probes on both interpreters covered an empty
seven-scope capture, absent boot context, change during read, path swap,
hard links, descriptor cleanup, pre-publication deadline and a synced
deadline failure. With Python audit hooks denying socket and process
creation, a fixed mixed original reproduced normalized 1.0–1.3 against
`e992fb6` byte for byte. Source and wheel agreed on the 55-observation
investigation, with full wire SHA-256
`83f92a9deab85c351d8fe8e9ce8734191c10d40262a78cb8a76ece295cd9e6ee`.
Independent compact sorted jq encoding matched the canonical documents.
Original and derived file contents, identities, modes and time stamps
survived admission and validation. The same probes exercised original
verification, historical analysis validation and reference replay.
Process supervision tests elsewhere in the suite still launch their
controlled workers.

## Downstream version boundaries

Investigation 1.0 requires exactly empty relationship, contradiction,
evaluation and finding arrays. Empty arrays mean these stages have not
run. They provide no negative evidence. A future version must define
and validate the following contracts before emitting a single record.

* **M11-B** must consume a revalidated index and bind its analysis ID,
  exact input digests and installed relationship policy. Define endpoint
  identities, required scope, clock compatibility, positive evidence
  and exclusion conditions separately for each relationship kind.
  A definitive edge requires sufficiently resolved endpoints, compatible
  observation contexts and positive byte support for each endpoint and
  the predicate. Keep ambiguous candidates distinct from asserted edges.
  Preserve reasons for withheld attribution. A contradiction must identify
  the claim, each incompatible observation and its separate references,
  the applicable context and resulting uncertainty. No latest-value rule.
* Evaluate each dependency against requested and observed scope, acquisition
  limits, artifact presence, parser support, source disposition, required
  fields, identity state, temporal applicability and contradictions.
  Record gaps with scope links even if no positive byte reference exists.
  Require finite fan-out, candidate, contradiction, output and support
  caps before expansion. Charge attempted matches and discarded candidates.
  Measure dense and high-collision inputs under one invocation budget,
  including admission, before opening the zero limits. No silent thinning.
* **M11-C** should bind rule ID, version, content digest, parameters,
  subject, dependencies, predicate evidence and any relationship and
  contradiction IDs. Preserve `matched`, `not_matched` and `not_evaluated`.
  Only an eligible evaluated predicate can support a negative result.
  Record reasons for abstention. Each finding needs a matched evaluation,
  compatible subject, positive exact references within evaluation lineage,
  severity rationale, claim-specific support and limitations, plausible
  alternatives and evidence-linked human verification steps. Do not
  introduce corroboration without a supported independence model.
  No host verdict, compromise percentage, automated remediation, reporting,
  executable plugins or AI processing belongs to this stage.
