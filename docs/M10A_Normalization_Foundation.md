# M10-A · Deterministic normalization foundation

## Operator interface

`linvest normalize --case CASE BUNDLE_ID [--manifest-sha256 HEX] [--format json]` opens the published original under a private case. The ordinary summary returns a publication handle, capture state and manifest binding. A successful independent digest check is reported as matched. The private product is `CASE/analyses/<analysis_id>/normalized.json`. Its contents, including names, source selectors, timestamps, paths, raw references and diagnostics, require restricted handling.

A successful run uses the case commands' original-state exits, 0 for a complete capture and 1 for an incomplete capture. Either may contain gaps. A source-level failure is recorded in the dataset. An invalid original, digest mismatch, unsupported profile, exhausted shared budget or publication error follows the existing failure mapping. A fresh run publishes a new directory through exclusive creation, file and directory sync, no-replace rename and destination sync. Post-rename failures retain the existing publication visibility dispositions. Replay still produces the installed synthetic analysis. Analyze still validates a supplied analysis.

## Input and contract boundary

The public Python entry is `normalize.normalize(case_fd, bundle_id, limits, expected_manifest_sha256)`. It checks the private case and calls the coordinator's verified-reader wrapper under a shared budget. The reader owns filesystem admission, manifest structure and semantics, exact blob closure, sizes, hashes, immutable bytes, original coverage and independent digest comparison. Only valid_complete and valid_incomplete can supply a snapshot. Parsing never reopens a path from a descriptor or consults a current procfs, account database, timezone or log.

Both installed Linux profiles require successful public offline consistency verification, including reconstruction of claims against their envelopes. For synthetic input the reader's profile consistency is not applicable. Normalization separately requires fixture-basic 1.0 in synthetic mode, its installed plan, synthetic method and slot-specific locators, including the installed static retry locator. Record selectors and source format/version determine grammar applicability. Other synthetic profiles are unsupported. Invalid transport fails original verification. Source bytes accepted by the acquisition policy may still be malformed under the selected parser. Hash agreement establishes byte integrity. Source authenticity and clock accuracy remain external questions.

The existing analysis 1.0 contract binds a correlator and ruleset and defines downstream evaluation and lineage semantics. M10-A adds an intermediate format, `linvest.normalized` 1.0, so consumers need no dummy analysis components. Its installed Draft 2020-12 schema references the existing common and manifest schemas through the offline registry. Plan, attempts, artifact descriptors, context, raw references and the component triplet retain their existing meanings. Canonical UTF-8 JSON uses the evidence contract's sorted keys, compact separators and final LF. Qualification validates emitted records against the installed normalized schema. The producer checks reference containment during construction and checks whole-document framing before publication. To establish agreement with the original and installed interpretation, regenerate from the verified original and compare the deterministic bytes. The CLI has no import path for a supplied normalized dataset.

## Transport and exact support

Artifact ID identifies an acquisition. Several IDs can point to the same digest object. `normal_sources.records` enumerates each descriptor independently in artifact-ID order and uses views over the verified object. The `payload` extent on a source describes the available bytes and can be empty. Substantive record, diagnostic and field references have positive length. Extent validation checks integer offsets and lengths, artifact identity, containment in the owning record and resolution against the snapshot. `Snapshot.resolve(artifact_id, offset, length)` returns the exact read-only bytes. A missing field has a null reference, and scope coverage can identify a missing source without a citation.

* Reference input uses descriptor-local bytes starting at zero.
* Volatile input uses the installed magic and `live_framing.spans`. Each payload starts after the frame header and collector-assigned name. For process records the name retains the PID and before/after selector. The stat PID field itself cites bytes in the stat payload.
* System input uses the installed system magic. For filesystem frames, `metadata_offset` addresses the METADATA header followed by two STAMPs. The relative name occupies the following `name_bytes` bytes. The payload begins immediately afterwards. `file_offset` and `open_size` describe the sampled filesystem object. They use different coordinates from the artifact-relative reference. Empty relative names advance the installed root inventory in verified order. Nested records retain their root and exact relative-name bytes. Membership, links, stamps, journal result and streams retain their source-specific encodings. Unsupported interpretations stay visible.
* Each normalized row cites its source record. Line extents omit the delimiter. An empty malformed line cites its LF. Field extents omit surrounding separators. Nonzero log suffix starts conservatively withhold the first line because a preceding delimiter is outside the available span. A retained prefix ending mid-line yields an incomplete-line diagnostic.

## Registry, lifecycle and types

The installed registry maps a format, format version and record selector to one immutable descriptor. Descriptors declare parser ID/version, accepted selectors, line or whole-source framing, byte ceiling, callable and output kind. The serialized component digest covers the canonical declarative policy. A grammar implementation change requires a parser version change. The registry rejects duplicate IDs and overlapping keys during construction. Adding a grammar within the supported record lifecycle requires a descriptor and parser, and a new output kind requires a schema addition and version disposition. No executable selection comes from text inside a record.

| Parser | Typed output and exact support |
|---|---|
| fixture.os | OS identifier following the literal ID assignment in the static reference stream. Process and socket fixture streams have explicit unsupported outcomes in this milestone. |
| linux.boot | Lowercase UUID spelling in boot.id, excluding the optional trailing newline. |
| linux.stat | PID and boot-relative process start ticks from fields 1 and 22 in stat.before and stat.after. The installed grammar tolerates spaces, parentheses and newlines in comm. A decimal string retains the unsigned tick range. The PID namespace is unknown within this record. |
| linux.passwd | Local name and numeric UID/GID from seven colon-delimited fields. Exact lexical extents preserve leading zeros. An empty numeric field yields null/absent. An invalid or out-of-range token yields null/invalid_integer with its raw extent. Other invalid lines retain a diagnostic and source reference. The password marker stays outside normalized fields. |
| linux.syslog_time | A traditional English month/day and HH:MM:SS prefix from an admitted authentication log line. The field preserves its spelling at second precision. Year and timezone remain unknown. The observed prefix establishes neither authentication success nor the event's absolute time. |

The parsed record and normalized projection share a row. Its record reference identifies the input, and its source index identifies the decoder, parser and acquisition. Each typed field carries its projected value, raw support when available, and a reason for missing or invalid values. The installed schema closes field sets by observation kind. No inferred entity, edge, predicate result or finding is emitted. The reference to the raw line preserves uninterpreted fields for later consumers.

Source outcomes are parsed, empty, partial, malformed, unsupported, unavailable, limit and failed. Empty denotes an available line stream with zero records. A zero-byte required scalar yields a malformed outcome and an empty_record diagnostic with scope provenance and null byte support. Missing inputs can also be represented solely by their original scope. Malformed input, truncated boundary lines, excessive record size and operational parser exceptions carry bounded codes. Partial sources can retain good rows, mixed-quality rows and individually cited rejected lines. Exceptions from parser callbacks are isolated from unrelated records. Exhaustion of a shared processing ceiling aborts publication.

## Identity, time and coverage

The dataset binds bundle, capture, exact manifest SHA-256, host and capture context. Each row resolves through its source extent to its descriptor, attempt, slot and scope. Original reasons, visibility limits, observed extents, access, selectors and retry history remain available. The scope summary provides acquisition state and artifact presence. Source status and diagnostics describe interpretation independently. A later rule can require specific supported source types, field availability, observation interval and original visibility. Unsupported sources, missing artifacts and absent fields cannot support a negative assertion.

Capture start/end/duration come from the manifest. Artifact acquisition UTC endpoints remain on the descriptor. A framed interval is an ordered tuple of realtime start/end in Unix nanoseconds and monotonic start/end in nanoseconds. Nanosecond representation describes the encoding precision. Wall time may reverse. Boot-relative ticks retain their original unit. Configuration observations have no event timestamp. The capture's worker namespace is context for that worker. The stat parser leaves the process namespace unresolved. Additional namespace, socket and filesystem identity components remain separately attributable in the verified frames. Repeated PIDs, names, inodes and incompatible observations remain separate for M11.

## Determinism and ceilings

Artifact sorting is lexical, frame and line order follow captured bytes, and parser descriptors sort by stable ID. Scope summaries sort by slot, attempt and scope. Diagnostics follow their source and record order. The observation ID is SHA-256 over canonical manifest binding, parser ID/version, kind and record extent. Different offsets, attempts with distinct artifacts, before/after samples and distinct original manifests produce separate identities. The installed contract version, registry version, descriptors and all effective processing limits are included in the payload. The outer digest covers its canonical bytes. Publication identifiers, elapsed runtime and current clocks are excluded.

The verifier, interpretation phases, final framing check and writer share the work budget and deadline. Verification enforces logical and physical byte ceilings before parsing. Framing iterates memoryviews, line segmentation searches bounded ranges in the verified object, and parsers copy one bounded record. Before appending, the engine accounts for derived rows and serialized row bytes. References have a cumulative counter. The installed parser set has fixed field counts and bounded nonrecursive grammars. The final wire passes the ordinary metadata-byte, string, node, array, depth, integer and work limits. Default ceilings include 2,048 derived rows, 8,192 references, 1 MiB wire bytes, 131,072 work units and ten seconds. Lower reader ceilings carry through. The verified snapshot, bounded result graph and temporary canonical encodings can coexist. Time checks are cooperative around a bounded record, serialization and synchronous kernel I/O.

## Measured qualification

Both workloads used M09-C's generated filesystem tree, including an empty auth source, inaccessible or unsupported inputs and malformed records. The larger workload repeats the well-formed passwd line 96 times. Every repetition has independent provenance. Each capture was fixed before starting the timer. The measurements cover original verification through synced publication, in the source CPython 3.14.10 environment on private local ext4. Peaks are traced Python allocations during that interval with tracemalloc enabled. They exclude pre-existing allocations and do not measure whole-process RSS.

| Quantity | One valid account line | 96 valid account lines |
|---|---:|---:|
| Logical original artifact bytes | 11,658 | 14,128 |
| Acquired frames | 38 | 38 |
| Frame outcomes (parsed / partial / empty / unsupported) | 1 / 1 / 1 / 35 | 1 / 1 / 1 / 35 |
| Fully parsed lines (account plus timestamp) | 2 | 97 |
| Partially usable / rejected lines | 1 / 2 | 1 / 2 |
| Normalized observations | 3 | 98 |
| Substantive field, row and diagnostic references | 12 | 392 |
| Additional source extents | 38 | 38 |
| Output bytes | 33,009 | 88,566 |
| Charged work units | 9,752 | 21,057 |
| Elapsed seconds | 0.207 | 0.394 |
| Peak traced bytes | 238,312 | 471,056 |

Reproduce with `LINVEST_MEASURE_NORMALIZE=1` and `LINVEST_TEST_EXT_PARENT` set to the private ext4 parent, using `.venv/bin/pytest -qs tests/test_normalize.py`. New captures have new original identities and intervals. The full reference golden instead binds the frozen manifest. Independent compact jq encoding of that normalized payload hashes to `9fce71fab0b0e3daa60aa5748127d8d675af9b9fd3a14698de531de671bfd833`. Linux field vectors check source spellings through resolved citations. The tests exercise both public Linux profile verifiers with generated sources, distinct acquisitions over one digest, multiple publications, interruption before rename, lowered ceilings, unavailable coverage, malformed records, parser failure and ambiguity. Offline normalization tests deny socket and subprocess creation.

### Distribution and regression procedure

On the established private ext4 parent, run the full source suite with `.venv/bin/python -m pytest -q -ra`. For the installed wheel, unset PYTHONPATH, change to /tmp and use the private 3.11 interpreter with `-I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests`. These suites also exercise synthetic collect/verify/recover/replay/analyze, profile consistency for generated volatile and system bundles, and replay publication failures across rename and sync.

Final full runs passed 650 cases in 96.59 seconds on CPython 3.14.10 and 650 in 100.15 seconds on the isolated CPython 3.11.15 installation, with zero skips. The focused ext4 run passed 23 in 4.41 seconds. Audit hooks denied network and process execution in independent CLI runs on both interpreters. The two 7,994-byte products matched the reference golden byte for byte, and jq independently reproduced the stored payload digest.

Static gates are Ruff lint, format check, security rules on src/linvest and strict mypy. Compatibility checks include the original eight SHA256SUMS entries and independent compact jq encoding of the historical analysis payload. The offline uv lock, locked environment sync and installed dependency checks passed. The isolated offline build cache lacked setuptools 80.9.0. The wheel used that installed pin with `uv build --offline --wheel --no-build-isolation`. A fresh offline 3.11 reinstall matched all 36 packaged files against source and wheel. The tested wheel SHA-256 was `fd5d503816d62d5c62d211fe9a68a454fc2a631ae5d6f8b10766ee8d4d997d5f`.

## Remaining scope

M10-B should implement volatile process state, per-process namespace samples, descriptors, network table formats and socket identity components with race, reuse and interval fixtures. M10-C should add group, privilege, scheduled-task, service/timer, SSH and journal/authentication grammars, source-specific directory/member context and richer ambiguous-time handling. Unknown formats and variants need explicit outcomes. New schemas or grammar revisions need their own compatibility vectors. M11 owns candidate joins, contradiction evaluation, rule eligibility and findings.

The M10-A dataset consumer can reproduce the intermediate from an original. A separately admitted external normalized-input reader, full distribution matrix, larger coverage scales, whole-process memory, hostile-kernel behavior, containment and storage durability qualification remain open. M14 owns scalability and platform qualification. M17 owns matched competitive measurements.
