# M10-B1 · Normalization capacity

M10-A and its R1 corrections are approved at `61d4287`. M10-B1 keeps
`linvest.normalized` 1.0, the installed parser grammars, and every approved
resource ceiling. The improvement is to admit the producer's JSON tree before
canonical encoding and to reuse immutable source descriptors within one verified
original. The existing runtime schema and semantic validator both run before
publication.

## Matched capacity results

Synthetic captures were produced once using the existing test fixtures, then
copied into fresh private case directories for each run. The baseline came
from `61d4287`. Both revisions ran with CPython 3.14.10 as UID 1000 on local
ext4, Kali Rolling 2026.4, x86-64 Linux 7.2.15+kali-amd64, on an Intel
i3-8145U. The comparisons exclude capture and fixture copying. Random capture
identities and assigned artifact order can vary between independently produced
captures, so wire sizes from M10-A-R1 or a fresh capture can differ. For each
of the eight workloads that reached wire construction, the matched baseline
and corrected candidates agreed by both SHA-256 and direct byte comparison,
including the three baseline candidates that exhausted schema admission.

| Fixture | Original logical / physical bytes | Frames | Segments / callbacks | Observations / diagnostics | References | Wire bytes / JSON nodes |
|---|---:|---:|---:|---:|---:|---:|
| Empty original | 0 / 0 | 0 | 0 / 0 | 0 / 0 | 0 | 15,476 / 1,157 |
| Representative system | 14,128 / 14,128 | 38 | 100 / 99 | 98 / 3 | 430 | 92,379 / 8,665 |
| 400 accounts | 13,095 / 13,095 | 38 | 401 / 401 | 400 / 1 | 1,639 | 266,919 / 26,470 |
| 640 accounts | 16,455 / 16,455 | 38 | 641 / 641 | 640 / 1 | 2,599 | 406,998 / 40,630 |
| 700 accounts | 17,295 / 17,295 | 38 | 701 / 701 | 700 / 1 | 2,839 | 441,225 / 44,170 |
| Maximum system inventory | 1,565,822 / 1,565,822 | 295 | 3 / 0 | 0 / 3 | 298 | 152,359 / 13,016 |
| Maximum combined inventory | 4,292,312 / 4,292,312 | 1,188 | 67 / 0 | 0 / 67 | 1,255 | 564,126 / 49,248 |
| 2,008 accounts | 35,607 / 35,607 | 38 | 1,770 / 1,770 through rejection | 1,768 / 1 appended | 7,113 attempted | No candidate |
| Dense account and auth fixture | 28,053 / 28,053 | 38 | 976 / 976 | 976 / 0 | 3,910 | 607,146 / 60,249 |

References include the transport extent on every source, each observation
record extent, each populated field extent, and each cited diagnostic. For
example, the representative fixture has 392 observation and diagnostic
references plus 38 source references. A segment can be diagnosed before a
parser callback. The dense workload uses 960 account lines and 16 log lines
through installed grammars. Its repeated numeric spelling and timestamp
fields are checked against original bytes at their distinct offsets.

| Fixture | Baseline actual work | Baseline result or projected schema admission | M10-B1 actual work | M10-B1 result |
|---|---:|---|---:|---|
| Empty original | 6,503 | Published | 5,323 | Published |
| Representative system | 30,359 | Published | 21,811 | Published |
| 400 accounts | 84,358 | Published | 58,343 | Published |
| 640 accounts | 127,318 | Published | 87,417 | Published |
| 700 accounts | 93,143 | `limit.work` at 137,313 projected | 94,685 | Published |
| Maximum system inventory | 45,170 | Published | 32,435 | Published |
| Maximum combined inventory | 110,554 | `limit.work` at 159,802 projected | 113,161 | Published |
| 2,008 accounts | 5,819 | `limit.metadata` during assembly | 7,626 | `limit.metadata` during assembly |
| Dense account and auth fixture | 125,577 | `limit.work` at 185,826 projected | 127,709 | Published |

The projected totals add the full rejected reservation to actual work. They
exclude schema entry and exit, semantic validation and publication. The
original baseline tracer reported an overdraw as a negative remaining budget.
The table counts only successful work charges. The initial reproduction
observed 5,817 units at the assembly rejection for the 2,008-account capture.
The matched capture encountered two additional source frames before reaching
the same rejection. In both matched runs the assembled row total was
1,048,550 bytes just before the attempted row took it to 1,049,136, over the
1,048,576-byte cap. The row count and reference count had headroom. No final
candidate was assembled.

## Work and runtime attribution

The table separates original verification from the second, normalization-side
manifest decode. The verification column includes the original manifest
decode. The source column includes enumeration, classification and dispatch.
Segment work includes the byte-scaled parser record allowance. In the baseline,
row sizing and canonical encoding had no separately charged work. Runtime
schema work below includes the node reservation plus two work units when
validation was actually invoked.

| Fixture | Verify + normalize decode | Source + segment | Row sizing | Value or byte framing + wire encoding | Schema | Semantic | Publish |
|---|---:|---:|---:|---:|---:|---:|---:|
| Empty, baseline → M10-B1 | 1,536 + 1,462 | 0 + 0 | 0 → 0 | 2,342 → 1,157 + 5 | 1,159 | 0 | 4 |
| Representative | 2,078 + 1,941 | 38 + 116 | 0 → 139 | 17,376 → 8,665 + 24 | 8,667 | 139 | 4 |
| 400 accounts | 2,075 + 1,938 | 38 + 401 | 0 → 439 | 52,991 → 26,470 + 67 | 26,472 | 439 | 4 |
| 640 accounts | 2,075 + 1,938 | 38 + 641 | 0 → 679 | 81,311 → 40,630 + 101 | 40,632 | 679 | 4 |
| 700 accounts | 2,075 + 1,938 | 38 + 701 | 0 → 739 | 88,391 → 44,170 + 109 | 0 → 44,172 | 0 → 739 | 0 → 4 |
| Maximum system inventory | 2,561 + 2,135 | 295 + 771 | 0 → 298 | 26,088 → 13,016 + 39 | 13,018 | 298 | 4 |
| Maximum combined inventory | 4,673 + 3,266 | 1,188 + 2,883 | 0 → 1,255 | 98,544 → 49,248 + 139 | 0 → 49,250 | 0 → 1,255 | 0 → 4 |
| 2,008 accounts | 2,075 + 1,938 | (36 + 1,770) → (38 + 1,770) | 0 → 1,805 | — | — | — | — |
| Dense account and auth fixture | 2,075 + 1,938 | 38 + 976 | 0 → 1,014 | 120,550 → 60,249 + 150 | 0 → 60,251 | 0 → 1,014 | 0 → 4 |

Timings in the next table are single fresh-process wall observations in
milliseconds with phase timers and tracing disabled. The traced allocation
peaks come from separate runs with `tracemalloc` enabled around normalization.
Linux RSS is the whole-process high-water mark in KiB from the untraced run
and includes interpreter imports. Storage sync and schema loading are included.
Rejection timings stop at the rejection boundary.

| Fixture | Wall ms before → after | Verify ms before → after | Runtime schema ms before → after | Semantic ms before → after | Peak traced bytes before → after | RSS KiB before → after |
|---|---:|---:|---:|---:|---:|---:|
| Empty original | 48 → 47 | 13.9 → 16.0 | 15.9 → 13.5 | 0.3 → 0.3 | 371,854 → 373,587 | 33,408 → 33,540 |
| Representative | 220 → 211 | 25.5 → 27.8 | 130.5 → 154.6 | 3.1 → 2.5 | 728,063 → 738,708 | 33,976 → 33,960 |
| 400 accounts | 643 → 532 | 19.9 → 21.5 | 441.4 → 448.5 | 8.7 → 14.4 | 1,564,198 → 1,573,004 | 34,952 → 34,996 |
| 640 accounts | 1,020 → 839 | 24.5 → 19.9 | 716.9 → 725.6 | 20.3 → 17.5 | 2,303,813 → 2,313,860 | 35,668 → 35,844 |
| 700 accounts | 280 → 978 | 19.6 → 21.8 | — → 855.4 | — → 18.1 | 2,489,871 → 2,498,310 | 35,900 → 36,060 |
| Maximum system inventory | 241 → 253 | 27.2 → 52.4 | 115.5 → 160.8 | 7.2 → 2.0 | 2,450,090 → 2,507,446 | 35,860 → 35,904 |
| Maximum combined inventory | 322 → 693 | 65.7 → 69.2 | — → 546.6 | — → 3.8 | 6,979,771 → 7,379,308 | 40,600 → 40,880 |
| 2,008 accounts | 142 → 139 | 22.0 → 29.3 | — | — | 3,639,299 → 3,650,583 | 36,780 → 36,736 |
| Dense account and auth fixture | 384 → 1,316 | 29.1 → 22.7 | — → 1,160.9 | — → 21.8 | 3,384,429 → 3,397,043 | 36,640 → 36,812 |

A separate fine-grained pass wrapped the processing calls and measured the
400-account fixture below. Nested timings overlap. Transport enumeration
measures advancement of the transport-frame iterator. Classification is the
remaining time in the source-record iterator, including construction of its
immutable descriptor. Callback field validation and lexical checking overlap.
Containment accounting includes field and record extents. Setup includes schema
registry loading in fresh processes. These instrumented observations show
where repeated calls occurred. Wall measurements describe the observed runs.

| Operation | Baseline ms | M10-B1 ms | Accounting |
|---|---:|---:|---|
| Original verification, including manifest decode | 20.47 | 37.36 | 2,075 units, 1,938 for manifest decode |
| Independent normalization manifest decode | 5.13 | 9.17 | 1,938 units |
| Transport enumeration | 0.59 | 0.28 | Shared frame allowance |
| Classification and descriptor construction | 0.96 | 0.55 | Shared frame allowance |
| Parser dispatch | 0.11 | 0.04 | Shared frame allowance, 38 total units |
| Record segmentation | 0.70 | 0.49 | Shared per-record and byte allowance |
| Parser callbacks | 5.49 | 4.34 | Shared segment allowance, 401 total units |
| Callback field validation | 4.57 | 3.54 | Callback/record allowance |
| Lexical checks across both stages | 3.98 | 5.01 | Record and semantic row allowances |
| Reference construction | 10.71 | 3.05 | Independent counter plus record allowance |
| Snapshot resolution | 5.16 | 1.47 | Reference, record and semantic allowances |
| Extent containment | Included in resolution | 2.86 | Reference, record and semantic allowances |
| Observation ID creation and rederivation | 11.15 | 13.49 | Record and semantic allowances |
| Source document projection and comparison | 0.79 | 0.13 | Source and semantic allowances |
| Row serialization | 9.82 | 8.13 | 0 → 439 units |
| Payload canonical encoding | 4.19 | 3.92 | Included in 67 wire encoding units after change |
| Producer framing / value admission | 180.70 | 10.59 | 52,991 → 26,470 units |
| Hash and envelope construction | Included in overall wall | ~1.31 | Included in 67 wire encoding units |
| Installed schema | 564.10 | 581.47 | 26,472 units including precharge |
| Semantic validation | 13.28 | 23.11 | 439 units including containment and ID checks |
| Publication | 11.94 | 24.28 | 4 units for the observed write and publication |

Baseline framing charged about two units per node and reparsed keys, string
values and integers from bytes that the installed encoder had just produced.
Its cost scaled almost linearly in observations. For short accounts, the
400-to-640 delta was 179 work units per observation. The corrected delta is
about 121.1. Fixed work is visible in the empty capture, where two manifest
decodes still consume 2,924 units. Installed schema traversal remains the
largest wall-time component on successful populated outputs. Source reuse
reduces 76 source enumerations to 38 on the 400-account workload. Retaining
the frozen views alongside the document adds bounded memory. The combined
case also completes schema and semantic validation, so its peak incorporates
phases absent from the baseline.

## Selected design and alternatives

| Approach | Disposition |
|---|---|
| A · Retain the ceilings and remove avoidable processing | Selected. The two required rejections become successful under the existing supported policy. Structural admission charges one unit per JSON node, and schema admission independently charges the same node count. |
| B · Add normalization-specific ceilings | Defer. Acquisition, original verification, normalization and downstream analysis have different growth factors and can justify distinct limits. A larger wire or work bound would affect normalized 1.0 configuration admission and default payload identity, and could enable expensive inputs without a measured fit for the next grammar. Original verification limits must remain independent if a later stage gains additional budget. |
| C · Bounded incremental validation and canonical encoding | Selected for structural admission of the producer tree. Keep single canonical payload encoding and complete envelope construction. Streaming encoding or segmented schema/semantic validation would add ordering, hashing, reference and atomic-publication complexity. Current measurements leave no need to repartition the document. |
| D · Reuse immutable verified provenance | Selected per invocation. Transport classification and parser selection occur once per acquisition record. Independently validate the emitted table and all references against immutable input. Keep separate manifest data for the validator so changes to the output cannot revise its comparison source. |
| E · Compact normalized provenance | Defer. Repeated references contribute to wire size, but source and field support have different meanings and acquisitions can share identical object bytes. Replacing their representation would affect existing normalized readers, schema and direct M11 lineage. |

The normalized producer walks only plain dictionaries, lists, strings,
signed 64-bit integers, booleans and null before encoding. It enforces the same
key/value node count, container depth, array width, string length and Unicode
scalar constraints as the bounded byte framing applicable to a canonical JSON
tree. Plain string keys and a sorted, trusted encoder establish valid syntax,
unique serialized keys and complete framing. This entry point constructs its
own normalized values. External manifest, analysis and checkpoint framing
still use their existing byte parser. Tests compare the
new structural count with the existing byte-framing count over escaped and
non-ASCII text, signed integer endpoints, lists and nested containers.

The encoder supplies the exact canonical payload bytes to both SHA-256 and
the wire envelope. The assembled row-byte budget is evaluated before retaining
each row, and exact envelope size is checked before allocating the final
wire. One bounded row encoding is intentionally repeated by the full payload
encoder. Its first encoding provides the early byte admission for rows. Whole
payload encoding remains bounded by the admitted row bytes and the original
metadata, coverage projection and fixed registry. The byte limits and short
cooperative boundaries continue to apply even if source records amplify into
many rows.

The reader verifies profile framing and transport claims before normalization.
A per-invocation tuple holds frozen source records and their frozen installed
parser descriptors in artifact and frame order. Its count is bounded before
append. Its construction is independent of the mutable output table. Semantic
validation compares the full table, including length, source type, selectors,
intervals, reasons, parent byte offsets and payload extents. It separately
checks the installed parser descriptors and parser IDs, kind, original binding
and sensitivity, coverage, source indices, observation status, field types and
reason/value agreement. Each observation resolves its record once against the
verified acquisition. Field views still require positive, same-acquisition
containment and are sliced from that exact read-only record view. Diagnostics
resolve against their source span. Both observation identity generation and
independent rederivation use the original manifest hash, parser identity and
record coordinates. This preserves distinct retry acquisitions sharing a
digest and the narrowest supported citation for later consumers.

Source reuse starts afresh for each invocation, bound to the exact immutable
snapshot and installed registry. The budget charges the enumeration in full.
Assembly and semantic validation maintain separate counters for the
same row and reference ceilings, and share the outer work ledger and deadline.
Lexical validation establishes byte support for the reported value. A future
parser must establish its own field-level grammatical correctness with
positive, negative, partial and malformed input.

## Resource and compatibility policy

Operators can lower the existing bounds through the CLI settings, environment
or version-1 JSON configuration. The positive integer defaults below are
also the enforced maxima. The public Python `Limits` entry point uses the
same maxima. Original verification independently enforces input bounds while
also consuming the same invocation-wide work and deadline as normalization.

| Bound | Default and maximum | Application |
|---|---:|---|
| Metadata | 1,048,576 bytes | Original manifest, accumulated canonical derived row bytes and exact normalized envelope |
| Artifact size | 8,388,608 bytes | Each original blob |
| Physical evidence | 33,554,432 bytes | Unique original objects |
| Logical evidence | 67,108,864 bytes | Original bytes counted per acquisition |
| Directory entries | 1,024 | Existing original-reader directory admission |
| Records | 2,048 | Existing input and array checks, source enumeration, and total sources + observations + diagnostics |
| References | 8,192 | Existing input links and cumulative normalized source/record/field/diagnostic references per pass |
| String length | 4,096 Unicode code points | Original and normalized document keys and values, also bounds record bytes with the installed parser's own cap |
| JSON depth | 24 containers | Original and normalized framing |
| JSON nodes | 65,536 including keys | Each framed document, including the normalized envelope |
| Work | 131,072 units | One cumulative balance across verification, normalization, validation and publication |
| Deadline | 10 seconds | One monotonic deadline shared across all phases |

The work ledger charges verified input and manifest framing, one unit per
source descriptor, `1 + floor(record bytes / 256)` per segmented record,
`1 + floor(row bytes / 4096)` per serialized row, one per framed JSON
node, an encoding entry charge plus `1 + floor(wire bytes / 4096)`, the
schema reservation plus entry and exit, one per semantic row, and existing
publication charges. Canonical encoding, schema traversal and synchronous I/O
remain cooperative intervals. The reader retains up to the physical-byte
ceiling, plus the currently assembled blob bounded by the per-artifact cap
during read. Normalization adds a bounded manifest comparison copy, source
descriptors and row graph, one bounded parser record and the canonical output
buffers. The final envelope itself is capped at 1 MiB. Python container
overhead, encoding scratch space and jsonschema allocations are workload- and
interpreter-dependent. The peak RSS figures are fixture measurements.

The schemas, parser descriptor versions, acquisition profiles, historical
fixtures, configuration grammar and deterministic fields retain their
approved forms. The payload encodes effective configuration and parser identity. A
lowered value still changes payload identity. The externally supplied
original digest continues to bind the exact original manifest.

## Exhaustion and publication

The natural lower-limit tests exercise verification, assembly byte and
reference admission, tree node admission and early work rejection. The combined
frame fixture also rejects with an explicit 100,000-unit limit at schema
admission, with a positive shared balance smaller than the reservation and
no debit for the declined traversal. The 700-account fixture still rejects
at an explicit 75,000 units. Fault injection exhausts the shared ledger in
verification, source enumeration, parser processing, row assembly, canonical
encoding, semantic validation and candidate writing. A schema traversal
deadline injection prevents publication. Corrupted candidate tests cover missing
or modified source rows, schema shape, parser and artifact bindings, identity,
ranges and lexical support.

The candidate writer retains its private directory, exclusive file, sync
and no-replace rename behavior. A partially written candidate that exhausts
work is removed before rename. Before-rename interruption also cleans up.
A fault after the rename preserves the complete visible product and reports
`visible_sync_unconfirmed`. The existing synced disposition remains when
sync was completed. Tests retain prior output and original bytes across
failures, and an explicit retry publishes a fresh, byte-identical product.

## Parser expansion envelope

The measured combined inventory leaves 17,911 work units, 16,288 nodes,
484,450 wire bytes, 793 aggregate rows and 6,937 references. A short account
observation costs about 59 nodes, 582 wire bytes, four references and 121
work units in the matched 400-to-640 increment. At that shape the combined
inventory could add roughly 147 observations before work becomes limiting.
An illustrative wider shape of 80 nodes, six references and 800 bytes costs
about 163 work units per short record and reduces the envelope to about 109
observations. These are planning figures based on small, already verified
records. New grammar, diagnostics, larger references and additional per-line
work can change them. For comparison, the 295-frame system-only fixture
leaves 98,637 work units, allowing about 814 additional account-shaped
observations by work, before other workload-specific constraints.

* M10-B2 should prototype host scalars, process samples and namespace identity
  while preserving before/after separation and source intervals. A first
  qualification target is at most 108 additional account-shaped rows on the
  maximum combined fixture, approximately 13,100 units. The calculation
  permits three rows per each of 32 PIDs plus 12 host rows. Measure actual
  field counts and reference density before selecting the final per-source
  projection. Independently qualify restricted views, PID reuse and racing
  sources. Keep descriptors and network tables for M10-B3.
* M10-B3 must benchmark descriptor and socket row growth separately and
  mixed with B2. The original profile permits 32 × 16 = 512 selected
  descriptor positions, and a network table can admit 128 KiB per protocol.
  Cardinality is controlled by logical records and available bytes. A
  production grammar needs explicit expansion and rejection behavior, or
  measured justification for a policy or wire revision.
* M10-C must test the account and system inputs mixed with dense auth
  workloads. The two file tails and journal each admit up to 256 logical
  records. At 768 auth records alone, short account-shaped rows would
  consume roughly 93,000 additional work units. Future auth field counts,
  diagnostics and mixed volatile workloads require new measurement.
* M11 should define a separate bound for indexes, joins and rule states.
  Preserve original-acquisition identity, field-level evidence resolution
  and source coverage when using normalized rows as inputs.

The limits can reject valid admitted acquisition inputs. The 2,008-account
case demonstrates this at assembly, and the matched dense case leaves only
3,363 work units. M10-B1 qualifies one host and the recorded synthetic
fixtures. Hard wall-time interruption during stalled kernel I/O, full
distribution coverage, concurrent RSS, durable storage fault qualification
and grammar-specific validation for future parsers remain separate work.

## Reproduction and qualification

Set `LINVEST_TEST_EXT_PARENT` to the established private ext4 parent.
Run the public-entry capacity tests with `LINVEST_MEASURE_NORMALIZE=1`
and CPython 3.14.10. In the baseline checkout, use the same test selections
except the newly added dense case. To match captures exactly, copy each
selected original at the end of the fixture's `capture_stream` call and
replay the private copy at both revisions with an independent fresh output
directory.

```sh
LINVEST_MEASURE_NORMALIZE=1 .venv/bin/python -m pytest -qs \
  tests/test_normalize.py tests/test_system.py \
  -k 'system_offline or normalization_capacity or high_density_normalization or maximum_system_frames or empty_original_capacity or (system_work_budget and maximum)'
```

For detailed attribution measure successful calls to the shared root budget,
the count requested by schema admission, and separately time the resolver,
parser, serialization and validation boundaries. Run memory tracing
independently from the wall and RSS pass. A normalized candidate's byte count
and digest are available at byte framing on the baseline, and from wire
construction on M10-B1, before any publication.

Full source and installed-wheel qualification results are recorded in
[project status](../PROJECT_STATUS.md#m10-b1-implementation-and-qualification).
