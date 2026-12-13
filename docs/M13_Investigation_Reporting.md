# M13 · Restricted investigation reporting

M13 adds Report 1.0, `linvest.report.json.1.0` and
`linvest.report.markdown.1.0`. It presents the findings, evaluation outcomes,
coverage and sampled relationships of an admitted Detection 1.0 product.
Original evidence, historical analysis, normalization 1.0–1.3 and the
investigation, correlation and detection contracts retain their approved
semantics.

## Case-local workflow

Use an operator-owned 0700 case on admitted persistent storage. The original
bundle and the selected normalized and detection handles already reside in
that case. The reporting command uses the same configuration precedence as
`detect`. Explicit CLI normalization limits override environment values,
which override the explicit configuration file and installed defaults.
Supply the normalization limits, `--tcp-review-port` and `--detection-work`
used to produce the selected detection product. Python callers can supply a
complete `ReportPolicy` with lowered upstream limits. `--report-work` lowers
the report-stage work ceiling and participates in the report identity.

```sh
linvest report --case "$CASE" "$BUNDLE" --normalized "$NORMALIZED" \
  --detection "$DETECTION" --report-formats both --format json

linvest report --case "$CASE" "$BUNDLE" --normalized "$NORMALIZED" \
  --detection "$DETECTION" --report-formats both --validate "$REPORT" --format json
```

Use `--report-formats json` or `--report-formats markdown` for a single file.
The default is `both`. Supply the same selection for validation. `--format`
selects the operational stdout format. The JSON result's `analysis_id`
selects the private publication directory and `report_sha256` is the
deterministic report ID. The result includes the manifest digest, capture
state, disposition and filenames. Findings, coverage details and raw
evidence stay in the case. An optional `--manifest-sha256` checks the supplied
digest reference. Use the same reference option for report validation.

An admitted complete capture returns 0 on success and an admitted incomplete
capture returns 1. These codes concern capture state and operation success.
Existing usage, validation, operational, digest mismatch, unsupported and
interruption conventions apply. Visible publication with unconfirmed
durability carries the directory handle and an operational error.

## Admission and report identity

The reporting entry points take a trusted case descriptor and case-local
handles. They invoke the same exact replay used by Detection 1.0, including
original manifest and object closure, normalized 1.3 replay, identity
reconstruction, correlation and rule evaluation. The whole supplied
detection wire must equal the reconstruction. The report uses the one
reconstructed detection and correlation payload and the admitted immutable
identity index for all requested renders. It uses installed parser and rule
descriptors. No supplied report, detection or normalized JSON selects
executable behavior or configuration.

`report.json` is an envelope with `payload` and `report_id`. The ID is
SHA-256 over the canonical payload, encoded as sorted object keys, ordered
arrays, compact UTF-8 JSON and one final LF. The envelope uses the same
encoding. The document excludes the publication handle, report generation
timestamps and operator-local output paths. Times in acquisition context are
source evidence bound by the original manifest. The same report ID applies
to JSON, Markdown and both selections. The renderer identities and report
limits are part of the payload. The format selection describes the actual
directory membership.

The bindings include the original manifest and normalized payload digests,
investigation, correlation and detection analysis IDs, original and upstream
contract versions, normalized registry version, the installed engines and
policies and the installed ruleset digest. The registry carries effective
parameters and exact rule descriptors. The configuration records the
upstream and reporting policy limits. An independent reference status of
`matched` records comparison to the digest supplied by the operator. The
operator establishes the reference's independence. Custody, acquisition
identity and source truth remain unestablished.

The installed schema describes the report envelope, bindings, reporting
sections and exact upstream row contracts. Canonical value and size checks
run before publication. The trust decision uses full reconstruction and
byte equality, including the JSON digest, nested records and the complete
Markdown file. A substituted citation, an omitted withheld evaluation or a
changed claim with a recomputed digest fails verification. A Markdown-only
report validates against the canonical model reconstructed in memory.

For an independent serialization check on a restricted local copy of the
JSON publication, `jq -cS . report.json | cmp - report.json` checks the
envelope. `jq -cS .payload report.json | sha256sum` independently computes the
ID for comparison to `report_id`. For integer values outside jq's exact
integer range use an encoder that preserves integer precision. Such a check
covers canonical encoding and identity. Run the case-local validation
command to verify admission and both renderers' content.

## Sections and citation indexes

- `investigation` identifies the case-local investigation, bundle and
  capture, states its reference status and carries the verified acquisition
  context and capture limitations.
- `summary` preserves counts by severity, scope coverage, rule and
  evaluation outcome. Blocking reasons count affected evaluations once per
  reason. A coverage category absent from the count map has zero rows. One
  evaluation can contain more than one blocker. The
  `evaluation_policy_status` concerns completion under the installed
  policy. Findings are scoped indicators or informational evidence-quality
  records with explicit uncertainty and governed wording.
- `inventory` lists the original verified artifact identities, artifact
  digests and lengths, acquisition attempts and observed scopes, collector
  slots and parser descriptors used by the source index. The artifact
  digest resolves its original object. Normalized and derived products
  resolve through their digest bindings.
- `findings` and `evaluations` retain their exact Detection 1.0 rows. The
  finding joins by `evaluation_id` to the observed subject, scope and
  evidence. It preserves category, severity, rationale, alternatives,
  nonclaims and installed guidance for human verification and additional
  evidence requirements.
- `indexes` contains the authoritative coverage, evidence and relationship
  tables used by both renderers. A numerical citation is a zero-based
  position in its named table. Observation IDs address entries in
  `observations` and the same exact normalized rows. Where consumers need
  component values, parser encodings or byte-level field projections, they
  resolve them in the bound normalized product.
- `presentation` defines the bounded excerpt encoding, the Markdown
  detail policy and zero expanded socket pairs.

| Mark | JSON table | Resolution |
| --- | --- | --- |
| Q | `scopes` | Requested scope, observed acquisition record, attempt, coverage, limits, restrictions and reasons. |
| S | `sources` | Normalized source position, artifact and frame, parser and interpretation, source type, sampling interval, diagnostics and applicable parent, worker and process links. |
| P | `processes` | Selected PID directory context, verified enumeration source and available sample positions. |
| D | `detection_evidence` | Positive exact byte reference, role, source and observation ID when applicable. |
| C | `correlation_evidence` | Positive exact byte reference with its correlation support role. |
| G | `correlation_supports` | An ordered group of C references. |
| R | `relationships` | Scoped derived predicate, disposition, endpoint and predicate groups, eligibility and relevant contradictions. |
| X | `contradictions` | Positive left and right C references, comparison criterion, reason, context and effect. |
| L | `correlation_eligibility` | Assessment state and reasons, with applicable Q, S and G references. |
| B | `detection_dependencies` | Scope, source or field assessment, state, reasons and required flag. |
| V | `evaluations` | Exact scoped subject, outcome, dependencies, blockers and all relationship and support links. |

A positive byte reference uses an original artifact ID, byte offset and
positive byte length. Resolution confirms artifact identity, immutable
object closure, extent bounds and containment in the owning source frame.
The report preserves evidence roles even when they address the same bytes.
Acquisition intervals are realtime start, realtime end, monotonic start and
monotonic end in nanoseconds. For filesystem sources, the metadata-header,
member, before/after stamp references and parent membership bytes are
resolved against their respective verified frames. A verified failure frame
can provide acquisition context. An unavailable payload supplies no
positive payload reference.

Missing coverage remains a scope citation. A withheld evaluation of a
selected process directory identifies the verified failure source, scope,
dependency and selection source. It carries no fabricated executable
support. Required-field availability, parser interpretation, acquisition
coverage and collector execution describe distinct dependencies. Markdown
lists withheld reasons and makes selected-directory gaps individually
visible. The JSON retains all individual outcomes, including scoped
`not_matched` and `not_evaluated` rows.

The two raw sides of a contradiction remain independently visible.
Relationship dispositions preserve sampled changes and ambiguity alongside
acquisition inconsistencies and identity conflicts. Socket candidates
keep the two endpoint sets, sampled directory and table positions,
protocol and namespace context, eligibility, predicate support and
applicable contradictions. The logical alternative count describes
possible pairings. Ownership and confirmed connection or activity counts
remain outside the claim.

## Display safety and restricted data

Report excerpts are at most 32 original bytes from observation-linked
positive spans, represented in JSON as lower-case hex. Each excerpt carries
a separate truncation flag. Source frames without observation links keep
their full references without a copied prefix. Original truncation is
recorded in the acquisition metadata. Field projections and the quoted
Markdown prefix are distinct from literal original bytes.

Markdown inserts acquired display data into bounded one-line code spans
with escaped backticks, pipes, angle brackets, ampersands, backslashes,
control characters and non-ASCII characters. Embedded line breaks and
direction controls become visible data escapes. Binary byte prefixes use
replacement escapes for display and exact hex in the JSON. Path, link,
image and script-like text cannot generate new sections, syntax or
requests. Markdown shows selected byte details, per-rule outcomes, blocking
reasons, exact findings and both sides of contradictions. Its indexed
references lead to complete machine-readable inventories and grouped
support. Markdown-only reviewers can regenerate that model with the
bound case inputs.

JSON is machine data. Its strings may retain Unicode source content,
including direction controls. A downstream UI must apply its own
context-appropriate escaping before display. The report may contain
sensitive case observations. It stays in local private derived storage.
A redacted or public export requires a separate policy and artifact
contract.

## Publication and resource envelope

Reporting uses descriptor-relative, no-follow, no-cross-mount case access.
It builds and validates the model, renders the requested formats and then
writes them to one private stage. File contents are synced, the stage
directory is synced, and one no-replace rename makes the whole requested
set visible under `analyses/report-<32 hex>/`. Files are owner-only 0600 and
directories owner-only 0700. A final parent sync confirms durability. A
second-renderer failure precedes publication. A caught staging failure
cleans the temporary files. A visible rename followed by failed sync or
interruption reports its disposition with the publication handle. Retry
creates a fresh publication with identical deterministic bytes. Abrupt
termination can leave a hidden uncommitted stage for operator assessment.
Validation enforces exact directory membership and compares bounded
streams against reconstructed bytes. Neither operation changes original
or previously published inputs.

| Ceiling | Installed report default |
| --- | ---: |
| Model records | 65,536 |
| Evidence and index references visited | 393,216 |
| Canonical JSON nodes including keys | 1,572,864 |
| JSON and Markdown output bytes combined | 16 MiB |
| Evidence prefix bytes | 32 |
| Markdown render lines | 65,536 |
| Reporting work units | 4,194,304 |
| Reporting cooperative seconds | 15 |

The report stage charges the index traversal, canonical model checks,
serialization tokens, Markdown lines and output, and publication or
validation under one reporting budget. Original verification shares the
normalized admission root under original ceilings, followed by the shared
identity and correlation root and the detection root. At installed
defaults the admission and report roots sum to 7,241,728 work units and
45 cooperative seconds across the four phases. The original verification
limits remain 1 MiB of metadata, 8 MiB per artifact, 32 MiB of physical
objects and 64 MiB of logical artifact bytes. The normalized, correlation
and detection metadata ceilings remain 4 MiB, 4 MiB and 6 MiB
respectively. The correlation root includes the historically bounded
investigation reconstruction. Lowered upstream settings
continue to apply. Neither format selection nor validation retries any
exhausted phase internally. Dense candidate groups traverse actual support
members and group references with zero logical pair expansions. Deadlines
remain cooperative across filesystem operations, schema checks and
synchronization.

## Qualification and follow-on requirements

The focused regression suite adds independent controlled outcomes, rule
inventory and rendered heading vectors, byte slicing against original
objects, tamper and rehash mutations, selected-directory gaps, binary
and hostile Markdown data, format selection and deterministic retries.
Both dense cases use the same admitted workloads as M11-C. The benign
fixture produced this outcome table alongside its two scoped findings.

| Finding severity | Count | Evaluation outcome | Count |
| --- | ---: | --- | ---: |
| Informational | 1 | `matched` | 2 |
| Low | 1 | `not_matched` | 11 |
| Medium | 0 | `not_evaluated` | 31 |

The informational finding is the factored shared-inode lead. The low
finding concerns the observed legitimate temporary executable sample.
The seeded fixture reports 18 matches, 7 scoped negatives and 23 withheld
evaluations. Both fixtures include all 13 rule identities. The generated Markdown was
read through identification, findings, coverage, exact citations, paired
contradiction sides and the reproducibility appendix. The seeded output
kept the literal sudo declaration separate from effective authorization.
The candidate leads retained both endpoint groups and withheld attribution.

| Local publication | Matched / not matched / withheld | JSON bytes | Markdown bytes |
| --- | ---: | ---: | ---: |
| Controlled benign, 3.14.10 source | 2 / 11 / 31 | 360,282 | 18,446 |
| Controlled seeded, 3.14.10 source | 18 / 7 / 23 | 388,547 | 47,473 |
| Ordinary-user Kali ext4, 3.11.15 wheel | 0 / 22 / 139 | 1,006,318 | 12,377 |

The ordinary-user installed CLI ran collect, verify, normalize 1.3,
detect, detect validation, report in both formats and report validation.
All seven returned 0 on Kali Rolling 2026.4, x86-64, Linux
7.2.15+kali-amd64, ext4. The capture contained five complete scopes and
two partial scopes. The report preserved zero findings and left the 139
withheld evaluations explicit. Acquisition identity remained
unestablished after the digest reference check. Original and existing
derived files retained their bytes, modes, inodes and nanosecond
timestamps. A Python audit hook denied network and process execution
throughout the offline stages and recorded zero attempts.

A fixed mixed synthetic case reproduced normalized 1.0–1.3, investigation
1.0 and correlation 1.0 against the approved M11 baseline. Detection
matched the approved engine 1.1 output. Both M13 renderers produced
identical source and installed-wheel bytes for that case. Independent
canonical encoding and payload digests matched. The compatibility
workflow also verified the frozen synthetic original, replayed the
historical analysis and validated it under offline audit hooks.

Ruff lint, formatting and source security rules passed. Strict mypy passed
on 47 modules. Both runtime environments matched 21 applicable locked
versions and the 62 source, wheel and installed package members byte for
byte. All 11 installed schemas passed Draft 2020-12 checks. The eight
frozen checksums and independent encoding of the historical analysis
payload passed. The offline wheel used the existing locked cache and
setuptools 80.9.0 with `--no-build-isolation`. Offline reinstall used the
existing isolated 3.11.15 environment. The qualified wheel SHA-256 was
`4198dbb006a8444010ff0a4a8d5e6407c26da112426ca36fd548a54d4e0eda36`.

### Full suite execution

The suites used a private ext4 `LINVEST_TEST_EXT_PARENT`. Source used
`.venv/bin/python -m pytest -q -s --tb=short -ra`. The wheel used the
existing CPython 3.11.15 environment from outside the checkout, with
`PYTHONPATH` unset and `python -I -m pytest -o pythonpath= -q -s
--tb=short -ra <absolute tests directory>`. The installed-wheel run
passed 979 tests in 870.80 seconds with zero skips. Collection comparison
retained all 973 approved baseline cases and identified six new
report cases.

The first 3.14.10 source run passed 977 cases, including all six report
cases. Two upstream dense tests hit the existing cooperative replay
deadline while the separate compatibility qualification was running.
The serialized 3.14.10 rerun passed all 979 tests in 908.98 seconds
with zero skips and unchanged upstream limits.

### Dense report measurements

The approved workload retains 1,272 evaluations. The matching workload
retains 1,368 evaluations and 327,680 logical socket alternatives in
128 groups, each with 16 descriptor members and 160 table members. Both
preserve all unique support rows and visit group members once per stored
support group. The report tests independently sliced every positive
D and C reference from the original object and compared the report
indexes with the admitted detection and correlation rows.

| Runtime and fixture | Report records / references | JSON / Markdown bytes | Model seconds | End-to-end generation / validation seconds | Report work, generation / validation | Process peak RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3.14.10 source, approved combined | 32,951 / 120,969 | 7,356,840 / 113,283 | 7.21 | 23.26 / 23.34 | 2,083,664 / 2,083,778 | 170,124 |
| 3.14.10 source, dense matching | 34,907 / 131,865 | 8,033,223 / 291,938 | 7.83 | 23.75 / 23.83 | 2,243,827 / 2,243,954 | 177,428 |
| 3.11.15 wheel, approved combined | 32,951 / 120,969 | 7,357,922 / 113,267 | 6.65 | 19.94 / 20.48 | 2,083,664 / 2,083,778 | 163,884 |
| 3.11.15 wheel, dense matching | 34,907 / 131,865 | 8,047,171 / 292,311 | 6.73 | 20.99 / 20.27 | 2,243,830 / 2,243,957 | 170,340 |

Model timing covers the index walk, schema validation and canonical
encoding. Suite fixtures have fresh capture bindings and can vary in byte
length. The fixed-input comparison verifies cross-runtime byte identity.
Generation and validation timings each include upstream
reconstruction and the selected renderer work. RSS is the process
high-water mark within the suite. A 2,097,152-unit draft ceiling admitted
the combined fixture and rejected the matching fixture while encoding its
model. The final reporting ceiling accounts for the measured matching
case without increasing upstream budgets. The matching report
used about 54% of the reporting work ceiling, 54% of the record ceiling
and 50% of the combined output ceiling. The ceilings leave room for
larger admitted report inputs and still reject excess before publication.

M14 must qualify the complete workflow on the named x86-64 candidates
(Kali Rolling, Debian 13 and Ubuntu 24.04 LTS) and storage matrix,
including actual resource pressure, stalled kernel I/O,
hard deadline behavior, same-device bind mounts, interruptions around
publication and realistic durability failures. Measure phase timing, RSS
and disk use under a documented workload on each verified configuration.

M12 must consume validated findings and their resolvable evidence,
outcomes and claim boundaries from Report 1.0. Use an opt-in local adapter
with approved disclosure fields and a privilege boundary that denies
tools, changes to case products and remediation. Require injection,
fabricated citation, privacy and failure testing before accepting model
summaries.

M16 must consume the same validated model and version its renderers.
Treat evidence data, paths, links, assets and renderer configuration as
untrusted. Use context-specific escaping and deterministic resource
ceilings. Require offline rendering with remote resources, script and
active content disabled, plus a sandbox that restricts local file access.
Retain exact citation roles, group structure, omitted display detail and
uncertainty in any output. Rendering qualification must cover malformed
Unicode, HTML and PDF active content and blocked resource loads.

## M13-R1 boundary corrections

The reviewed baseline is `79b51df` on
`review/m13-investigation-reporting`. Report 1.0 and its admission,
publication and rendering contracts retain their installed versions.

### Markdown position lists

A current admitted report cannot emit the previous empty position
marker. Finding rows originate from matched observation, contradiction
or relationship evaluations. The observation supplies its source scope.
A contradiction supplies the scopes of its positive sources. A matched
socket relationship supplies endpoint scopes, and its eligibility list
contains the namespace, worker-view and clock assessments. Every other
Markdown position-list call checks for members before formatting it.
Withheld scope populations can carry an empty scope list when the
selector was outside the requested profile. Markdown summarizes those
evaluations with the outcome counts and blocker reasons. Reports with
zero findings skip the finding position-list formatting.

The fallback nonetheless failed the renderer's ASCII encoding when
called with an empty list. It now returns `(none)`. The regression
exercises that encoding directly. The installed bounded literal escaping
and all admitted report language are preserved.

### Materialized inventory records

The reporting record ceiling charges materialized artifact, collector,
parser and rule rows, findings and evaluations, and rows in each evidence
and coverage index. The collector inventory projects the verified
manifest plan, so the charge uses the plan length. The attempted
acquisition remains distinct through the attempt and status fields of
each scope and the attempt linkage of acquired artifacts.

The complete control materialized three planned collectors and three
attempts. Interrupting at the process collector and recovering through
the existing coordinator produced an independently verified incomplete
capture with three planned collectors and two attempts. The five
unattempted network scopes kept their requested selectors and unknown
coverage. They had no observed scope, attempt status or artifact.
Charging attempts had allowed this report to pass at one record below
the actual materialized count. The regression counts the emitted record
tables independently, requires rejection at one below the count, and
checks publication and exact validation at the count for both captures.
Both produce zero findings with preserved evaluation and summary
inventories. The reporting ceilings are unchanged.

R3 reuses the baseline tests for hostile and non-UTF-8 presentation,
selected-directory gaps, all three format selections, deterministic
reconstruction and atomic multi-format publication. The original and
derived products continue through the exact-replay workflow. The
M14 timing, storage and platform gates remain open.

### Focused report inspection

The complete and recovered reports exercised the empty finding section
and withheld populations through public generation and validation.
The controlled benign and seeded Markdown reports were generated again
and inspected in the private ext4 case area.

| Controlled capture | Findings | Matched / scoped negative / withheld | Markdown bytes |
| --- | ---: | ---: | ---: |
| Benign | 2 | 2 / 11 / 31 | 18,446 |
| Seeded | 18 | 18 / 7 / 23 | 47,461 |

The benign report kept the low-severity sampled executable finding
separate from the informational socket lead. The seeded report presented
both exact references for each of seven contradictions. Its sudo and SSH
declarations retained effective authorization as unresolved. Finding
labels, scope gaps, grouped support and the citation appendix remained
readable, with no material defect observed in those samples.

The installed CPython 3.11.15 CLI also generated and validated both
formats on an ordinary-user Kali Rolling ext4 capture with five complete
scopes and two partial scopes. It retained 20 scoped negatives, 139
withheld evaluations and zero findings. Input bytes, file modes, inodes
and timestamps were unchanged. The offline phases ran under execution
and network denial audit hooks with zero denied attempts.

### Static, canonical and packaging checks

Ruff lint, format and source security rules passed, along with strict
mypy on 47 modules. The offline lock, existing environment sync and
dependency checks passed. The no-build-isolation offline wheel used
setuptools 80.9.0 and was reinstalled in the qualified 3.11.15 environment.
All 11 installed schemas, eight frozen checksums and 62 package members
passed independent comparisons. Each environment matched the 21
applicable locked versions. The wheel SHA-256 is
`b9a10f246aea957e65c406926bcfae9b14ca2575132ba18af60ccf9ebd068fc6`.

The fixed synthetic case reproduced normalized 1.0–1.3, investigation,
correlation and the approved Detection 1.0 product byte for byte.
Both report formats matched across source, installed wheel and the
M13 baseline for that case. Independent canonical report and detection
encoding and digest checks passed, along with historical synthetic
verification, replay and analysis validation.

### Sequential full qualification and dense workloads

The source suite ran on CPython 3.14.10 with the private ext4 test parent
and passed 982 tests in 838.41 seconds with zero skips. The isolated
CPython 3.11.15 wheel suite followed from outside the checkout and
passed 982 tests in 861.93 seconds with zero skips. Test collection
preserved all 979 baseline IDs and added three cases.

Both workloads retained their existing 1,272 and 1,368 evaluation
inventories respectively. The matching workload preserved 327,680
logical socket alternatives in 128 groups with zero pair expansion.
The record and reference counts match the M13 baseline. The inventory
correction tracks the same record count on complete captures, where
these plans have one attempt per slot.

| Runtime and workload | Model records / references | JSON / Markdown bytes | Generation / validation seconds | Report work, generation / validation |
| --- | ---: | ---: | ---: | ---: |
| 3.14.10 source, approved | 32,951 / 120,969 | 7,352,596 / 113,318 | 18.59 / 18.50 | 2,083,663 / 2,083,777 |
| 3.14.10 source, matching | 34,907 / 131,865 | 8,042,802 / 292,290 | 20.19 / 20.53 | 2,243,829 / 2,243,956 |
| 3.11.15 wheel, approved | 32,951 / 120,969 | 7,357,935 / 113,283 | 19.46 / 19.99 | 2,083,664 / 2,083,778 |
| 3.11.15 wheel, matching | 34,907 / 131,865 | 8,044,034 / 292,391 | 21.23 / 20.12 | 2,243,829 / 2,243,956 |

Timings include exact replay and both formats. Matching model
construction took 6.84 seconds on source and 6.94 seconds on the wheel.
Suite peak RSS at the matching workload was 176,920 KiB on source and
171,280 KiB on the wheel. Fixture bytes and timing can vary with capture
bindings and the test environment. The fixed-input comparison checks
exact byte equality.

## Changed files

| Files | Role |
| --- | --- |
| `src/linvest/report.py`, `src/linvest/schemas/report-1.0.json` | Exact admission, canonical Report 1.0 encoder, versioned contract, generation and validation. |
| `src/linvest/report_evidence.py`, `src/linvest/report_markdown.py` | Verified evidence indexes and bounded Markdown rendering. |
| `src/linvest/detection.py`, `src/linvest/contract.py` | Reuse the reconstructed intermediates and load the installed schema contracts offline. |
| `src/linvest/cli.py`, `src/linvest/replay.py` | Case-local CLI and atomic format-set publication using the existing derived publisher. |
| `tests/test_report.py`, `tests/fixtures/report-m13-golden.json` | Report admission, rendering, compatibility and adversarial qualification vectors. |
| `docs/M13_Investigation_Reporting.md`, `docs/MASTER_BLUEPRINT.md`, `PROJECT_STATUS.md` | Reporting contract, authority and qualification status. |

The M13-R1 working-tree changes are limited to `src/linvest/report.py`,
`src/linvest/report_markdown.py`, `tests/test_report.py`, this
specification and `PROJECT_STATUS.md`.
