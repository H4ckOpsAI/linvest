# M05-A · Evidence model and bundle contract

**Contract version 1.0.** This specification defines the logical records and the proposed v1 directory representation for M05-B. MUST and SHOULD denote requirements and recommendations respectively. Changes to the logical meaning of an observation, reference, or verification result require explicit versioning. Decision authority resides in the [master blueprint](MASTER_BLUEPRINT.md).

## Identity, ownership and time

An investigation is a case. It can include multiple captures and hosts. A capture is one execution of an acquisition plan against one host view. One v1 original bundle describes one capture. The coordinator assigns opaque, collision-resistant investigation, capture and bundle IDs; an operator may supply an existing investigation ID for grouping. A retry of an entire capture gets new capture and bundle IDs. An attempt is one invocation or planned skip of one collector. A retry within a capture gets a new attempt ID and links to its predecessor. Never derive a case or host ID from a hostname, machine ID or username by default.

Within a bundle, local IDs are unique within record type, immutable, case-sensitive ASCII tokens matching `[a-z0-9][a-z0-9._-]{0,63}`. Each reference names its type explicitly or through its field. Cross-bundle references require the bundle ID and exact manifest digest. Collision, duplicate key, duplicate record ID or ambiguous resolution is invalid. Identical observations from different attempts retain separate identities.

Use UTC RFC 3339 timestamps with a literal Z and up to nine fractional digits, and integer monotonic durations in nanoseconds. Preserve source timestamp text, resolution, timezone or offset if known, and clock basis when deriving event time. Unknown or ambiguous times carry a null normalized value and a reason. Clock steps may reverse UTC endpoints; use monotonic time for deadlines and duration. Relate monotonic readings only within the same clock and boot. Mark unknown boot ID, namespaces, kernel view, clock accuracy and synchronization explicitly. The capture interval brackets observation; it does not assign an event time to every byte.

| Record | Creator and owner | Minimum logical content |
|---|---|---|
| Investigation and capture context | Coordinator | Investigation, capture and bundle IDs, case-local host token, collector plan and profile version, Linvest build, capture mode, time interval, effective access and host scope. |
| Collector attempt and scope result | Coordinator using supervisor events | Unique invocation, collector and artifact-format versions, plan slot, retry link, requested and observed scope, terminal status, timing, coverage, reasons and limitations. |
| Raw artifact | Coordinator accepting a worker stream | Distinct acquisition ID, owning attempt and scope, method and source descriptor, bounded byte object, length, exact digest, completeness and sensitivity. |
| Parsed record and diagnostic | Versioned parser | Artifact reference with byte extent, parser ID/version, record kind, losslessly located fields, diagnostics for malformed, skipped or ambiguous data. |
| Normalized entity and observable | Normalizer | Typed scoped identity, source-record references, normalized attributes or atomic observed values with units, observation interval and missing-field reasons. |
| Relationship | Correlator | Typed directed endpoints, join predicate/version, scoped keys, temporal compatibility, raw evidence references, ambiguities. |
| Indicator definition | Bundled rule registry | Versioned named observable pattern, required inputs and coverage, applicability, match conditions, severity rubric and known benign explanations. |
| Rule evaluation and finding | Deterministic rule engine | Evaluation per rule and subject/scope. A supported match yields a finding with rationale, affected subject, severity, strength, limits and raw evidence links. |
| Analysis envelope and report | Analysis coordinator and renderer, respectively | Input manifest binding, processing versions and config, typed derived records, rendering version, citations, scope, gaps and human guidance. Optional AI supplies a labeled narrative only. |

## Original manifest and wire conventions

The v1 manifest is a bounded UTF-8 JSON object. Use strings, booleans, null, arrays, objects and bounded integers; lengths, offsets and durations are nonnegative integers in the range 0 through 2^63−1. Reject duplicate keys, nonfinite values, malformed UTF-8 and out-of-range numbers. Identifiers, digests and protocol enums compare exactly. Display labels and source strings are data. Never use them to construct storage paths. The following field lists are required unless described as optional or nullable. M05-B will encode this vocabulary in machine-readable schemas plus cross-record validators.

| Manifest member | v1 meaning |
|---|---|
| `bundle_format`, `format_version`, `schema_version` | Literal `linvest.evidence`, directory protocol `1.0`, logical schema `1.0` (strings). |
| `bundle_id`, `investigation_id`, `capture_id` | Three typed opaque IDs bound together by this document. |
| `state`, `reasons` | `complete` means the coordinator finalized the plan normally and every slot has a terminal disposition. `incomplete` means acquisition or finalization was interrupted or aborted. Include causal reason codes for incomplete state. Both states can contain partial or unavailable scopes. |
| `context` | Object containing `host_id`, `mode` (live or synthetic), `build`, `profile_id`, `profile_version`, `started_utc`, `ended_utc`, `duration_ns`, `boot_id`, `pid_ns`, `net_ns`, `mount_ns`, `access`, `clock_notes`, `limits` and `limitations`. Access records effective UID and visible capabilities when known. Limits record the applied numeric ceilings and units. Unknown context fields are null with a limitation. A crash may leave end and duration unknown. |
| `plan` | Array of slots with unique `slot_id`, `collector_id`, `collector_version` and `requested` scope list. Records the effective authorized selection even if a worker never starts. |
| `attempts` | Array of terminal records with `attempt_id`, `slot_id`, `retry_of` (null or earlier attempt in same slot), `status`, `started_utc`, `ended_utc`, `duration_ns`, `scopes` and `reasons`. Inherit collector identity/version from slot. Skipped or interrupted work may lack timing, with a reason. An interrupted slot with no recorded invocation remains visible in the plan as unattempted. |
| `artifacts` | Array of acquisition descriptors linked to a recorded attempt and requested scope. The coordinator owns descriptors and blob membership. |
| `required_features` | Array of feature names that must be understood before verification or replay, empty in baseline 1.0. |

**Scopes.** Each requested item has a slot-local `scope_id`, `domain` and `selector` object specifying source, namespace, object filter, time window or byte range as applicable. State any intentionally excluded sources. Every terminal attempt reports one `scopes` entry per requested scope, with its `scope_id`, `coverage`, `observed` (actual selectors or extents), `reasons` and `limitations`. A completed enumeration with zero members records the successfully inspected selector and zero count. An unreadable source has no observed extent. Preserve per-scope detail through retries. Where scopes overlap, retain every attempt, combine only compatible observation windows, and expose any conflicts.

**Execution and coverage.** Wire statuses are `success`, `failed`, `timed_out` and `skipped`. Use skipped for an invocation withheld at a prerequisite or policy check; use failed for an attempted acquisition ending in error. Enforced timeout includes returns that arrive after the deadline. Successful bounded work may reach a limit. Coverage values are `complete` (entire requested selector inspected), `partial` (some inspected, known gaps), `unavailable` (none inspected, known reason), and `unknown` (extent cannot be established). A failed or timed-out attempt may retain previously committed evidence. Skipped attempts yield no artifacts. Explicitly report unattempted slots in incomplete bundles with unknown coverage and the bundle's cause. Never infer coverage solely from status, artifact count, exit code or a successful digest check.

**Stable reasons.** These v1 strings have fixed meanings. Preserve a sorted, distinct list if causes coexist. Successful full coverage normally has an empty list. Missing, partial, conflicting or unknown inputs require reasons at the level affected. Free text may explain a code; consumers branch on the code.

| Codes | Meaning, in order |
|---|---|
| `permission_denied`, `source_absent`, `tool_missing`, `unsupported_source` | Access refused, requested source missing, required executable missing, format or capability unsupported. |
| `dependency_unavailable`, `policy_excluded` | Required acquisition input unavailable, planned work withheld by explicit policy. |
| `time_limit`, `byte_limit`, `record_limit`, `resource_limit` | Deadline, byte ceiling, count ceiling, or another resource ceiling reached. |
| `read_error`, `source_changed`, `worker_failed` | Read failed, source changed or vanished during observation, worker failed independently of timeout. |
| `storage_full`, `write_error`, `interrupted` | Space or quota exhausted, other persistence failure, cancellation or unclean interruption. |
| `malformed_input`, `field_unknown`, `conflicting_evidence`, `insufficient_coverage` | Parse loss, unresolved field or context, incompatible observations, unmet rule input coverage. |

**Artifact descriptor.** Require `artifact_id`, `attempt_id`, `scope_id`, `source` (opaque display locator), `method` (file read, kernel interface, binary stdout/stderr or synthetic), `source_format`, `source_format_version`, observation `started_utc` and `ended_utc`, `length`, `sha256`, `path`, `completeness`, `reasons` and `sensitivity`. Record source offset for ranged reads and, when applicable, executable identity, sanitized arguments, exit disposition and stream identity as method metadata. Use separate descriptors for stdout and stderr. Sensitive acquisition parameters use explicit omissions in metadata. Source descriptors never grant authority to open host paths during replay.

Hash the exact accepted byte sequence once logically, with no decoding, newline conversion, redaction or padding. Encode SHA-256 as 64 lowercase hexadecimal characters. Length is the number of stored octets. A zero-byte artifact can represent a confirmed empty source. Use `complete`, `truncated` (known captured subset with offset and reason) or `unknown` for artifact completeness; never infer the full source size from a short read. When bytes are missing within a stream, store separate located extents or mark location unknown. A blob may serve several acquisition descriptors. Preserve each attempt, timestamp, locator and reference even when every byte agrees.

### Minimal manifest example

This smaller synthetic example exercises a normally finalized, unreadable journal scope with no byte objects. Limits shown are fixture settings. An implementation must also apply its own non-overridable reader ceilings. The four-source case below exercises positive evidence.

```json
{
  "bundle_format": "linvest.evidence",
  "format_version": "1.0",
  "schema_version": "1.0",
  "bundle_id": "bundle-empty",
  "investigation_id": "case-demo",
  "capture_id": "cap-empty",
  "state": "complete",
  "reasons": [],
  "context": {
    "host_id": "host-demo", "mode": "synthetic", "build": "fixture-1.0",
    "profile_id": "auth-only", "profile_version": "1.0",
    "started_utc": "2000-01-01T00:00:00Z", "ended_utc": "2000-01-01T00:00:00Z",
    "duration_ns": 0, "boot_id": "boot-demo", "pid_ns": "pidns-demo",
    "net_ns": "77", "mount_ns": "mnt-demo",
    "access": {"effective_uid": 1000, "capabilities": []},
    "clock_notes": ["fixed synthetic epoch"],
    "limits": {"artifact_bytes": 128, "attempt_bytes": 1024, "run_bytes": 65536,
               "attempt_records": 8, "queue_bytes": 1024, "attempt_duration_ns": 1000000000},
    "limitations": ["fixture scope only"]
  },
  "plan": [{
    "slot_id": "auth", "collector_id": "fixture.auth", "collector_version": "1.0.0",
    "requested": [{"scope_id": "selected", "domain": "auth",
                   "selector": {"source": "fixture-journal", "epoch": "demo"}}]
  }],
  "attempts": [{
    "attempt_id": "aa", "slot_id": "auth", "retry_of": null, "status": "skipped",
    "started_utc": null, "ended_utc": null, "duration_ns": null,
    "scopes": [{"scope_id": "selected", "coverage": "unavailable", "observed": [],
                "reasons": ["permission_denied"], "limitations": ["prerequisite check"]}],
    "reasons": ["permission_denied"]
  }],
  "artifacts": [],
  "required_features": []
}
```

## Derived records, assessment and disclosure

A derived analysis has its own `analysis_id` and envelope containing `bundle_id`, `capture_id`, exact `manifest_sha256`, evidence and derived schema versions, engine/build, parser, normalizer, correlator and ruleset IDs, versions and content identities, effective analysis configuration, and versioned rule parameters or baseline inputs. Record renderer version and profile with each report. Carry policy limits and parse losses into analysis coverage. Each stage writes to a separate analysis destination outside the original root. A reanalysis creates a new result, including when the original is incomplete.

- **Evidence reference.** In a single analysis a raw reference is `{artifact_id, offset, length}` scoped by the envelope. Offsets are zero-based and half-open. Check offset ≤ artifact length and referenced length ≤ artifact length minus offset. A whole-artifact reference uses zero and the full length. Missing-source claims cite attempt/scope (or unattempted plan slot) separately. A record ID alone cannot support a finding unless its source chain resolves to original bytes. Include at least one direct raw reference on each finding. Preserve the chain even for byte-identical blobs.
- **Parser and normalizer.** A parsed record carries `record_id`, kind, field map, parser identity and raw refs. A diagnostic carries a code, raw extent where available and affected scope. An entity carries `entity_id`, type, typed identity key, attributes and record refs. An observable carries its own ID, subject, field, typed value, unit where applicable, observation interval and record refs. An observed path, account identifier or endpoint is a fact with a source. Its significance depends on a rule. Preserve source spelling beside canonical values when conversion loses information. Represent unknown as null plus field-specific reason. Preserve independent contradictory observations and qualify downstream joins.
- **Correlation.** Store `relationship_id`, type, endpoint IDs, join rule/version, supporting raw refs and limits. Process instance identity uses capture, boot, PID namespace, PID and start ticks. Socket identity and ownership require compatible capture, network namespace, stable socket discriminator and compatible observation times. Namespace-local IDs may be reused. If mandatory keys are missing or multiple incompatible candidates survive, retain candidates and diagnostics, and withhold a definitive relationship. A linked observation only supports its recorded interval.
- **Evaluation.** Specify `evaluation_id`, rule ID/version, subject or scope, required input coverage, relevant scope or record refs, `outcome`, reasons and matched predicate details. Rules declare coverage needs per predicate, including any visibility needed for a negative assertion. Evaluate only with applicable, usable inputs. Emit `matched` for a supported match, `not_matched` for an evaluated false predicate, or `not_evaluated` for insufficient or conflicting required inputs. Positive existential observations may be usable in a partial scope if the rule explicitly permits them. Silence never proves absence.
- **Finding.** A finding includes `finding_id`, matched evaluation ID, subject, rule identity, claim, predicate rationale, nonempty raw refs, severity, evidence strength with rationale, limitations and analyst verification or remediation guidance. Cite the same finding and evidence IDs on each guidance item. Severity describes potential operational impact if the interpretation is confirmed. Use informational for context, low for a limited anomaly, medium for a condition warranting investigation, high for evidence of serious impact, and critical for an observed condition with urgent severe impact. Rules document the rationale and benign explanations. Strength describes support for the *specific claim*: direct (observed in the cited source), corroborated (compatible observations with explained independence), or limited (indirect or materially uncertain). Duplicate views of one source cannot establish independent corroboration. Uncertainty belongs in plain language. Conflicts can narrow a claim or preclude evaluation. Do not score the probability of host compromise.
- **Sensitivity.** Mark artifacts `restricted` by default, or `synthetic` for deliberate fixtures. Derived views inherit the strictest input handling until an explicit disclosure policy produces a minimized export. Avoid secrets at collection. Escape hostile text in terminals and reports, disable active content and external resources in renderers, redact exports, and retain IDs and offsets in redacted views. Keep original bytes private. Keep case data out of telemetry and source control. Optional AI receives only authorized minimized findings and limitations; reject fabricated citations and ignore embedded instructions.

## Directory representation and publication

The following names describe three sibling roots in an operator-selected private case directory. Angle brackets stand for validated identifiers or digests. The verified input root is the published bundle directory.

```text
.stage-<random>/                     coordinator-private transaction on destination filesystem
    checkpoint.json                  last committed capture snapshot
    raw/sha256/<64hex>               committed content objects
    tmp/                             bounded, uncommitted streams and metadata
bundles/<bundle_id>/
    manifest.json                    entire original index, context, plan, attempts and descriptors
    raw/sha256/<64hex>               exact bytes, one regular file per distinct digest
analyses/<analysis_id>/
    analysis.json                    derived envelope and records
    reports/                         exports and any separately labeled narrative
```

Use private directories (0700) and files (0600) under an operator-controlled parent on creation. Restrict access to any copies and protect storage according to case policy. POSIX modes alone cannot defend against a privileged or same-user adversary. The coordinator is the sole writer of staging and original bundles. Workers send bounded data and claims over a framed, non-executable IPC format; the coordinator assigns storage names and validates lengths. Never deserialize worker-supplied executable objects. Use a fresh transaction per capture. Refuse existing destination names, including links.

1. **Plan and checkpoint.** Write and sync a private snapshot of context and plan before starting acquisition. A checkpoint contains the provisional manifest with state incomplete and active attempt IDs, slots, scopes and start metadata. Commit an attempt-start checkpoint before allowing worker reads. At a checkpoint boundary accept only whole, length-checked byte objects or explicitly labeled retained prefixes. Stream to exclusive temporary files, enforce limits during transfer, hash accepted bytes, sync the file and publish it under the validated digest without replacing an existing object. Verify an existing object before reuse. Sync directories that acquired new entries before checkpointing references.
2. **Commit progress.** Write the next checkpoint to a fresh file, sync it, atomically replace the coordinator's private checkpoint, and sync its parent. Include descriptors and their owning attempts as one consistent unit. For active attempts the checkpoint carries provisional scope progress. Preserve only fully checkpointed objects and relationships on recovery. Count staged, pending and deduplicated data correctly against both physical and logical limits. Retries never reuse an attempt ID.
3. **Seal.** Construct a fresh private publication directory on the same filesystem with only the closure of the final manifest and referenced objects. Transfer verified objects without exposing writable aliases. Verify and sync files and directories bottom-up. Publish the entire directory with an atomic **no-replace** operation and sync its destination parent (and the source parent for a cross-directory rename). Serialize competing writers or use filesystem-enforced exclusion. Consumers recognize only a verified published directory. If safe publication or required durability is unsupported, leave private staging and report the limitation. Never degrade to copying into a visible final directory.
4. **Exhaustion or interruption.** On space, quota, metadata write, timeout or cancellation errors stop admitting affected work, close workers, and preserve the last durable checkpoint. Record the applicable reasons. Publish incomplete only when a valid manifest and its entire object closure fit and verify. If even the error record cannot be written, report the persistence failure out of band and leave the checkpoint. Apply finite byte, memory, file count, metadata and wall-time budgets even to cleanup and recovery.
5. **Recover explicitly.** Ordinary verification ignores staging. A recovery operation runs under exclusive transaction ownership, bounds and validates the checkpoint as hostile input, copies only its validated closure, drops temporary and orphan files, marks active attempts failed/interrupted with defensible coverage, and lists remaining planned slots. Publish a new sealed incomplete result without altering a published bundle. If the original final name exists, verify its ID and manifest binding against the sealed transaction if available; return the already published result on agreement. On collision or uncertain commit identity, preserve staging and report ambiguity. A missing, invalid or unusable checkpoint yields a recovery error. Never infer success by scanning blobs. If the operator retries collection, allocate a fresh capture.

### Offline verification and safe reopening

Verification is read-only. Use only trusted local schema definitions. A reader MUST report structural integrity, completeness of capture, coverage by scope and any independent authenticity check as separate results.

1. Apply reader-owned budgets before enumerating or decoding anything. Cap total entries, path lengths, metadata bytes, object sizes, total expanded/logical bytes, references, nesting, memory and elapsed time. Stream object reads. Reject excessive input with a limit diagnostic. Ignore any request inside the bundle to raise these caps, execute commands, resolve URLs, import modules, or read host sources.
2. Open a selected directory through a trusted parent. Resolve from pinned directory descriptors, beneath that root, disallowing symlinks including intermediate components, magic links and mount crossings. Accept only the specified directory members and ordinary single-link regular files. Reject devices, FIFOs, sockets, hard-linked files, unexpected members, archive inputs, absolute paths, empty components, dot segments, NUL, backslashes and noncanonical names. Require `path == "raw/sha256/" + sha256` exactly. Never recursively follow filesystem entries. Establish type safely before consuming bytes, with nonblocking, descriptor-based checks or equivalent. A path precheck followed by an independent open is insufficient.
3. Bound and hash the exact manifest bytes and strictly validate format, required features, schema, IDs, enums, slots, attempts, retries, coverage and descriptor-to-attempt/scope consistency. Check complete disposition of every slot in a complete bundle. Reject dangling, conflicting or cyclic identity references. Validate the blob set against the manifest, including missing and unexpected objects, exact EOF, lengths and SHA-256, handling shared objects once physically and charging all referenced extents logically.
4. Verification and analysis must consume the same bytes. Use verified private copies or an equivalent immutable snapshot for replay on mutable/untrusted media. Re-check identity, length and digest when copying and verify the complete snapshot before interpretation. If a safe view cannot be established, refuse replay. A structural or digest failure invalidates the bundle. Valid partial coverage does not invalidate intact bytes. Separately validate a derived envelope, every reference, range, stage lineage and finding-to-matched-evaluation invariant before accepting any derived output.
5. State whether an independently supplied manifest digest or other trusted custody reference was checked. A self-consistent edited bundle can pass internal validation. An external digest match binds bytes to that reference; acquisition accuracy, collector honesty, chronology and host integrity remain separate judgments. V1 has no built-in signature authority.

### Replay and evolution

Replay takes a verified original snapshot, an explicit supported derived schema and locally installed, version-pinned analysis inputs. It must work without networking, reading live state, or importing executable content from the bundle. Resolve all joins deterministically. Give derived records stable IDs from versioned type-specific keys or deterministic enumeration of sorted inputs. Define tie-breaks using type, scoped keys, source artifact ID and byte offset, with a final deterministic ordinal for distinct records. Keep capture-assigned IDs as inputs. Preserve unknown values, conflicts, time uncertainty and coverage gaps.

For identical verified bytes and identical pinned processing inputs, the deterministic result must have the same records, IDs, order, evaluation outcomes, finding citations and report content under a fixed renderer/profile. For golden comparison, encode the deterministic JSON payload in UTF-8 without BOM, sorted object keys, compact separators, literal Unicode except required JSON escapes, LF terminator, integer numeric values, and arrays in specified stable order (ordered observations retain their source order). Exclude invocation metadata such as fresh analysis ID, runtime, output path, export time and optional AI appendix from that payload and from deterministic report text. Keep them in the envelope or export metadata. Identity of the original manifest always uses its exact stored bytes. Pin serialization and renderer conformance vectors in M05-B.

Version directory protocol, logical evidence schema, source formats, derived schema, rule packs and tool releases independently. A v1.0 reader accepts the explicitly supported version pairs and required features only. Return unsupported before replay if semantics are unknown. A later minor version may add optional fields with documented defaults; enable support only after compatibility tests. New required fields, reinterpretation of statuses or changed identity semantics require a major version or new format. Never silently reinterpret unknown reason codes as success. Retain old readers or use an explicit offline conversion producing a **new** bundle or derived result with old bundle ID, old manifest digest, conversion tool/version, mappings, losses and validation results. Preserve the old capture and references. Version upgrades to rules or parsers constitute a new analysis.

## Synthetic reference investigation

The following is a conformance vector, not a representation of Linux procfs syntax. All four sources and all identifiers are invented. A fixture reader supplies immutable, simultaneous observations from one frozen fixture epoch. No process runs and no socket is opened.

Use case `case-demo`, capture `cap-demo`, bundle `bundle-demo`, host `host-demo`, boot `boot-demo`, PID namespace `pidns-demo` and network namespace 77. Store context namespace IDs as strings; normalize the fixture's decimal network namespace token to the same string. The profile is `fixture-basic` version `1.0`, mode synthetic, UTC epoch `2000-01-01T00:00:00Z`. Four independent planned slots select exactly one fixture source each. Use one scope `selected` per slot, collector ID `fixture.<slot>`, collector version `1.0.0`, synthetic method and one-line fixture source format per slot at version `1.0`. Known values may use zero duration in this frozen case. Missing context is null with a limitation.

The raw literals below are ASCII. Decode the final two printed characters backslash-n as exactly one LF byte. No CR, surrounding quotes or other bytes are present. Blob path follows the digest rule above.

| Slot / attempt / artifact | Raw literal | Length | SHA-256 |
|---|---|---:|---|
| process / ap / p | `41 900 77 6001 /tmp/demo-agent\n` | 31 | `38517115dcaad96aed789ad6390021aa645f13022ede279e044cc1c36389e390` |
| socket / an / n | `77 6001 tcp 127.0.0.1 4444 LISTEN\n` | 34 | `f450f8cca70fb91c1f0c527ac11bc1c8dcec2abc555f5a7548ff8ff22396bb67` |
| static / as / s | `ID=fixture-linux\n` | 17 | `1120e12fe40cdacb15636b7bf10a2cf173a52f8a007a91c82dd10a83b59666a8` |

The three attempts finish `success` with complete coverage of their respective source and complete synthetic artifacts. The fourth slot, `auth`, requests the fixture's authentication journal for the epoch. Its prerequisite check records attempt `aa` as `skipped`, observed scope empty, coverage `unavailable`, reason `permission_denied`. The run can finalize `complete`.

| Stage | Expected derived content for fixture components at version 1.0 |
|---|---|
| Parse | Record rp cites p[0,31) with PID, start ticks, network namespace, held socket cookie and executable path. Record rn cites n[0,34) with namespace, socket cookie, protocol, address, port and state. Record rs cites s[0,17) with OS ID. |
| Normalize | Process ep has scoped identity (cap-demo, boot-demo, pidns-demo, 41, 900). Socket en has scoped identity (cap-demo, boot-demo, "77", 6001). Host metadata eh has ID fixture-linux as an OS attribute linked to rs. Observables include ep's path and en's TCP listening endpoint. |
| Correlate | Edge e1 links ep to en by the same network namespace and fixture-defined stable socket cookie in the same frozen epoch. Retain rp and rn and both raw refs. Static OS identity supplies report context. Neither PID alone nor a matching port establishes socket ownership. |
| Evaluate and find | Fixture rule temp-listener v1.0 requires usable linked process and socket observations. The path is under /tmp and the linked TCP socket is listening. Evaluation ev1 is matched. Finding f1 cites ev1, edge e1, p[0,31) and n[0,34). Medium severity warrants review; record strength direct for that narrow claim, and record unknown intent as a limitation. The finding's claim is the observed temporary-path process with a loopback listener. |
| Evaluate a coverage gap | Fixture rule auth-failures v1.0 requires complete auth coverage for the epoch to evaluate repeated failures. Evaluation ev2 cites aa/selected, is not_evaluated with insufficient_coverage and underlying permission_denied. It emits no finding. |
| Report | Show one finding, the two citations, the loopback binding, host OS context with s[0,17), and the auth gap. Link analyst guidance to f1 and its sources: verify the executable's origin and the service owner's expected listener before considering a manual response. Legitimate local test services can produce this observation. |

### Conformance outcomes

| Input or variation | Required outcome |
|---|---|
| Published complete fixture | Original verification succeeds, capture complete, auth coverage unavailable. Replay produces f1 and ev2 as above. |
| Valid incomplete bundle | Interrupt after committing the three artifacts and before starting auth. Publish incomplete with interrupted, retain the three artifacts and expose auth as unattempted/unknown. Verification succeeds with incomplete disposition. ev1 can match; ev2 cites the planned scope and missing coverage. |
| Modified byte | Change one byte of p, keeping its manifest. Fail digest verification even if length matches. Produce no analysis from it. |
| Broken evidence reference | A descriptor pointing to an unknown attempt invalidates the original. A finding pointing to artifact x or p[0,32) invalidates that analysis; the original verifies independently. |
| Unsafe artifact path | A path with ../, an absolute component, a symlinked raw directory or a linked object fails safe reopening before consuming the target. |
| Unsupported version | A well-formed manifest declaring schema 2.0 yields unsupported, with no replay or automatic migration. |
| Duplicate content | Add a second static acquisition with a distinct attempt, locator and artifact ID, and the bytes of s. Verify one physical blob, two acquisition descriptors and two resolvable provenance chains. Do not promote evidence strength simply because content occurs twice. |
| Interrupted finalization | Before directory publication, readers see no final bundle. Recovery uses only the durable checkpoint and labels the new publication incomplete. After a durable rename and parent sync, verification sees the sealed bundle. A crash in the durability window requires rechecking the destination and checkpoint; never overwrite an existing bundle. |
