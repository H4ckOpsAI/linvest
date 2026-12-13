# M11-C · Deterministic detection and evidence-backed findings

Detection 1.0 evaluates the installed rules against one verified live capture.
It publishes a restricted machine-readable product for verification and M13
report rendering. Capture state, the completeness of rule execution, and the
coverage of each claim are independent. A run with zero findings can contain
unavailable subjects, withheld predicates and partial coverage.

## Public workflow

Use an existing private ext4 case directory owned by the invoking user. The
variables below hold a case path and the case-local handles returned by each
command. A capture can be transferred into an existing private case using the
approved original and derived import procedure.

```sh
# Optional when a verified capture already exists.
linvest collect --live --case "$CASE" --format json
linvest verify "$CASE/bundles/$BUNDLE" --format json
linvest normalize --case "$CASE" "$BUNDLE" --normalized-version 1.3 --format json
linvest detect --case "$CASE" "$BUNDLE" --normalized "$NORMALIZED" --format json
linvest detect --case "$CASE" "$BUNDLE" --normalized "$NORMALIZED" \
  --validate "$DETECTION" --format json
```

`--manifest-sha256 HEX` accepts an independently held digest on verify,
normalize and detect. A publisher returns a fresh handle under
`analyses/detection-<32 lowercase hex>/detection.json`. The handle is distinct
from the deterministic `evaluation_sha256` shown in the CLI summary. The
identity and correlation products are reconstructed in memory. Validation
opens one supplied detection handle under the same private case, reconstructs
all stages, and performs no publication. The API can return the reconstructed
correlation and admitted index for evidence resolution.

`detect` uses the existing M06 precedence for output and reader options.
Its `--limit-*` options select normalized 1.3 processing ceilings and must
reproduce the limits used to publish the selected normalized product. The
operator can select the TCP review port with `--tcp-review-port PORT` and
lower the detection work budget with `--detection-work N`. Use the same
effective options for validation. The CLI selects the installed identity,
correlation and remaining detection defaults. The typed Python API
`DetectionPolicy` also supports lowering the individual limits. Effective
parameters and all selected ceilings are bound into the product.

Stdout carries a concise operational result, with coverage category counts,
outcomes, finding severity counts and blocking reason counts. JSON additionally
includes the per-rule counts. Findings, sample values and raw references
remain in the private product. An original marked complete gives exit 0 after
successful publication or validation. An admitted incomplete original gives
exit 1 after successful processing. Existing exit codes retain their meanings
for usage, rejection, unsupported input, expected manifest mismatch,
operational failure and interruption. Exhaustion yields rejection and no
complete evaluation summary. Visible publication with unconfirmed sync is an
operational error with its existing durability disposition and handle.
Historical `analyze` validates supplied analysis 1.0, and historical `replay`
produces the installed synthetic analysis.

## Admission, versioning and publication

The producer verifies the exact original manifest and artifact closure,
replays normalized 1.3 once using installed parsers, and compares the exact
normalized bytes. It builds the M11-A identity index and identity 1.0
document once under `linvest.identity.1.1`. It constructs the exact
correlation 1.0 product once under `linvest.correlation.1.0` and
`scoped-samples.1.0`. The admission policy is `exact-replay.1.0`. The
detector consumes that in-memory canonical reconstruction. The public entry
points accept case descriptors and case-local handles.

The installed [detection schema](../src/linvest/schemas/detection-1.0.json)
defines the closed wire shape. The payload binds the capture, original and
normalized digests, identity and correlation analysis IDs, all engine and
policy versions, the effective ruleset, and processing configuration.
SHA-256 values in this contract use the compact, sorted-key UTF-8 canonical
encoding with a terminal LF. Evidence verification establishes internal
consistency within the supplied capture. Authenticity depends on independently
trusted custody and the optional expected manifest digest.

The validator reads the supplied product as opaque, bounded bytes. It
compares the full reconstructed canonical envelope, including ordering and
completeness. A self-declared or recomputed digest cannot authorize additional
or missing matches, changed rule parameters, negative outcomes, modified
guidance, fabricated severity, reference substitution or cross-capture joins.
The original, historical analysis 1.0, normalized 1.0–1.3, investigation 1.0
and correlation 1.0 retain their established contracts.

Publication uses a pinned descriptor chain and the shared private publisher.
The stage uses mode 0700 and the product uses 0600. The publisher
synchronizes the file and stage, renames with no replacement, then
synchronizes the destination. Pre-rename failure triggers cleanup, including
failure during the parent sync of a newly created stage. Only a stage
created by the invocation is eligible for that cleanup. An ambiguous rename
is checked against the staged inode. Visible results retain the original
unconfirmed or synchronized disposition on errors. Retry generates a new
handle with identical canonical bytes. Process death or another cleanup
failure can leave private staging for operator review.

## Installed registry and rules

`linvest.detection.1.1` selects `linvest.rules.1.0`. The bundled registry is
closed and deterministic. Every rule below has version `1.0` and supplies
a descriptor, declared field and relationship dependencies, context axes,
severity rationale, observed claim, alternatives, human guidance and
limitations. The descriptor digest covers the serialized policy descriptor,
excluding its digest field. The ruleset digest covers the complete ordered
registry and its effective parameters. Executable authenticity depends on
the installed package and its distribution trust. The descriptor digest
identifies documented content and cannot authenticate executable code.
Functions are dispatched through the installed table. Evidence and operator
configuration provide no executable rules or expressions.

The TCP review port is the only parameter, an integer from 1 through 65535
with default 31337. This is an explicit triage selection. All other rule
parameters are fixed by the version. Registry validation rejects duplicate
IDs, malformed versions and unsupported dependencies.

| Rule | Subject and predicate | Evidence and disposition limits | Severity |
|---|---|---|---|
| `account.additional_uid_zero` | Acquired passwd row with numeric UID 0 and exact name other than `root`. | Both fields and full row. Effective NSS and actual use remain unresolved. | Medium |
| `account.conflicting_declarations` | Exact M11-B same-source contradiction of kind `declaration_conflict` for numeric value per name. Applies to UID/GID fields for passwd and GID for group. | Both conflicting extents and both name extents. Shared number under different names is outside the predicate. | Low |
| `process.temporary_executable` | Each before/after link observation whose target names a literal child of `/tmp/`, `/var/tmp/` or `/dev/shm/`. Remove one trailing space-`(deleted)` for the comparison. Reject empty, dot and dot-dot components and spellings containing backslash, quote, backtick, dollar or percent. | Exact target field, sampled directory and selector. Worker PID-view mapping, actual writeability and process continuity remain unresolved. | Low |
| `process.deleted_executable` | Each executable-link observation ending in the exact space-`(deleted)` spelling. | Target and marker separately cited. A literal filename or routine update can account for this spelling. | Low |
| `network.review_tcp_port` | Each acquired TCP v4/v6 table row with supported `listen` state and local port equal to the operator selection. Unknown state code withholds evaluation. | State and port extents in an exact table source. Worker namespace context stays attached. Reachability and ownership remain unresolved. | Low |
| `network.shared_inode_candidate` | One M11-B `ambiguous_candidate` group for `descriptor_socket_table`, with two nonempty endpoints and positive predicate groups. | Complete factored endpoint sets, positive inode comparisons, relationship requirements and contradictions. Unmatched links produce withheld evaluations. | Informational, evidence quality |
| `cron.temporary_command` | Acquired cron/anacron command field whose first space or tab delimited token is a literal child as above, using only ASCII letters, digits, slash, underscore, dot, plus and hyphen. | Exact command and record. Assignments are inapplicable. Schedule validity, shell interpretation, permissions and execution remain unresolved. | Medium |
| `systemd.temporary_exec` | Acquired supported Service directive starting with `Exec`, with the same literal leading-token comparison on its value. | Directive, value, section context and record. Unit merging, activation, expansion and execution remain unresolved. | Medium |
| `sudo.nopasswd_all` | Supported sudo rule whose modifier field consists solely of `NOPASSWD`, optional spaces or tabs, and a colon, with command exactly `ALL`. | Declaration, users, hosts, modifiers, command and record. Alias, include, order, run-as and effective authorization remain unresolved. | Medium |
| `ssh.empty_password_declaration` | Acquired directive `PermitEmptyPasswords yes` with case ignored. | Directive, value and record, conditional context extent and its correlation relationship when present. Include resolution, Match applicability and effective authorization remain unresolved. | Medium |
| `ssh.authorized_keys_writable` | Acquired authorized-keys metadata observation whose numeric sampled mode intersects octal `022`. | Exact sampled mode bytes and metadata row. Access, contents, key identity and effective authorization remain unresolved. | Medium |
| `authentication.ssh_root_acceptance` | Supported auth-file record from sshd, sshd-session or sshd-auth classified as acceptance with exact reported username `root`. | Program, event, user, record and available timestamp spelling. The traditional timestamp has no assigned year or zone. A declared offset supplies no trusted cross-source clock alignment. Journal emitter UID and sampled live PIDs are outside this predicate. | Low |
| `evidence.process_inconsistency` | Each M11-B identity conflict or acquisition inconsistency with two positive comparisons. Includes the installed restricted PID disposition. | Both positive sides and their exact correlation context. PID reuse, intent and tampering remain unresolved. | Informational, evidence quality |

The severity is the significance of the established scoped observation.
Informational preserves an investigative lead or constraint. Low marks a
triage indicator with common benign explanations. Medium marks a declared
or sampled condition with a concrete potential access or executable
provenance impact if applicable. None of the installed predicates assign
high severity. The contract has no confidence percentage or corroboration
strength. A configuration declaration alone does not establish execution or
active policy.

Complex cron shell or systemd command syntax, effective sudo and SSH
authorization, NSS identity, definitive socket ownership, native journal
message interpretation and repeated authentication failure classification
are deferred. A temporal rule needs a defined source completeness,
deduplication and compatible clock policy. A live correlation needs positive
worker, namespace, PID and clock applicability for that claim.

## Eligibility, scheduling and outcomes

The scheduler visits rules in installed order and evidence in admitted
source and observation order. A direct rule schedules each recognized
observation in its selected sources. An empty source gets one
`source_population` evaluation. An unsupported, unavailable or partly
interpreted population gets a source evaluation describing the gap. A
partly interpreted source can therefore contribute both supported observed
rows and an explicit population gap. When no applicable source is acquired
or the scope was never requested, a `scope_population` evaluation retains
the applicable scope or unrequested selector. Dedicated comparison rules
schedule the explicit correlation contradictions or socket relationships.
A comparison scope with no supported comparison gets a withheld
population evaluation. This inventory does not establish the absence of
conflicting or shared samples across unobserved populations.

Each dependency records an axis, a state, a possible scope or source, a
reason list and whether it gates this evaluation. States are `satisfied`,
`unsatisfied` and `unknown`. A false condition and an unestablished
condition remain distinguishable. The acquisition axes include requested
and observed scope, attempt outcome, artifact presence, coverage and
collection limits. Interpretation separately checks the parser, source
status and fields. The predicate requires positive support of the fields
actually used, such as event and program for a different accepted event
type, plus username when checking an SSH acceptance. A continued sudo
record, unknown socket state or unsupported auth event classification
cannot support a negative claim.

| Outcome | Required scope and evidence |
|---|---|
| `matched` | A supported predicate and capture-local subject, with positive extents or positive correlation endpoints. Direct row matches require the requested and observed scope, artifact, installed parser, usable interpretation and supported fields. A usable row can match within partial coverage. The payload keeps the remaining scope and interpretation gaps. Verified correlation comparisons use their own positive support and preserve source-wide context. |
| `not_matched` | A completed false predicate or an eligible empty interpreted source. All acquisition and interpretation axes for that scoped negative must be satisfied, including complete coverage, applicable collection limits and required fields. An eligible empty socket table yields a negative about that exact table. |
| `not_evaluated` | At least one required dependency is unsatisfied or unknown. Its indices appear in `blocking_dependencies`. This includes unavailable populations and predicates without supported semantics. |

Where applicable the rule records namespace, clock, sampled identity,
effective resolution and contradiction context. A process link can still
match for one captured directory sample while identity conflicts or a
changed executable prevent any claim about a continuous process. Supported
network groups retain `process_worker_pid_view_unobserved`, cross-worker
temporal uncertainty and the sampled namespace assessment through
correlation dependencies. Conditional SSH and sudo declarations remain
lexically eligible while effective resolution remains unknown. Each
cited contradiction retains both exact positive sides. Correlation field
and index references are meaningful only under their bound input digests.

A dense network match is one group for an exact directory, inode and
table source. The two ordered endpoint support sets denote every pair
in their Cartesian product. The detector copies the correlation
relationship handle and the exact predicate-support group references,
with eligibility and contradictions. It consumes the factored relation
once. It emits one informational finding per eligible group, with zero
attempted pair expansions. Correlation still charges all attempted
logical pairs. No finding is emitted for an insufficient-evidence edge.

## Finding lineage and guidance

The evaluation ID hashes the exact binding, rule and typed subject.
An exact observation uses the normalized observation ID and source
position. A correlation subject uses its position in the exact
reconstructed product. Scope and source population subjects identify the
applicable verified index position where one exists. A finding ID hashes
the matched evaluation ID and the installed template version. Every match
emits exactly one finding. All other outcomes have no finding.

The finding inherits its exact subject, scope, dependency and evidence
links from the named evaluation. Detection 1.0 fulfills the evidence
model's direct-byte support requirement through this fixed lineage.
Each finding carries the evaluation reference for access to the positive
extents. Validation reconstructs and checks that entire chain. `support` addresses the detection
evidence table containing positive original byte extents and their roles.
`correlation_support` addresses exact correlation evidence positions.
`correlation_predicate_support` addresses complete correlation support
groups. The evaluation also points to the applicable relationships,
contradictions and correlation eligibility rows. The verified artifact
descriptor and normalized source provide provenance and capture intervals.
The evidence resolver follows the file ID to the admitted blob and checks
its offsets against the source frame. Missing coverage is cited via scope
positions and can have no original extent.

A finding keeps the observed claim, severity rationale, uncertainty,
plausible alternative and two classes of guidance. `verify` describes the
human check on already acquired evidence. `additional_evidence` describes
independent collection or corroboration that may resolve uncertainty.
`support_from` points to the evaluation carrying the evidence for that
guidance. These are plain statements for investigator review. They perform
no execution, host changes or remediation decisions.

## Resource envelope

Verification and normalized replay retain the 819,200-unit root and
10-second deadline with the original verification child ceilings.
Identity and correlation retain their shared 1,441,792-unit root and
ten-second deadline with the approved identity child ceilings. Detection
starts a separate root after successful correlation. At defaults it
allows the following limits.

| Detection accounting | Default ceiling |
|---|---:|
| Registry | 32 installed descriptors, one bounded integer parameter in the effective configuration |
| Scheduled evaluations and attempted predicates | 8,192 each |
| Findings and consumed factored groups | 3,072 each |
| Pair expansions | 0 |
| Aggregate registry, evidence, dependency, evaluation and finding records | 24,576 |
| References | 131,072 |
| Canonical JSON nodes | 393,216 |
| Metadata for the supplied or produced detection envelope | 6 MiB each |
| Detection work and cooperative time | 786,432 units and 10 seconds |

Record and reference ceilings charge each derived object once. Link arrays
charge their included references even when canonicalized support is shared.
The detection phase charges supplied document I/O, index traversal,
predicate attempts, dependency and evidence construction, byte and
canonical node traversal, schema admission, exact comparison and
publication. Each operation can spend at most 3,047,424 work units and
30 cooperative seconds across the three processing roots at defaults.
Every root is used once. Child document checks share work and deadlines.
Exhaustion and interruption stop the operation. Synchronous OS I/O and
individual library calls can overrun a cooperative check. M14 retains
stalled-I/O, full platform and concurrency qualification.

## Controlled detection qualification

The independent tests use generated filesystem trees, table rows, log
records and proc frames. They verify matches against literal byte tokens
and compute canonical IDs with a separate JSON encoder. They do not
modify host configuration.

| Controlled observation | Intended result | Independent evidence check |
|---|---|---|
| Alternate passwd name with UID 0 and same-name UID disagreement | Medium UID-zero indicator and low conflict. UID 1000 is the negative control. An invalid numeric field blocks evaluation. | Resolve UID `0`, both account names and both conflicting numeric extents. |
| Same group name with GID disagreement | Low declaration conflict. Identical duplicate or single-valued declaration supplies no discrepancy. | Resolve both correlation comparison sides. |
| Staged executable path with deletion marker versus legitimate build path | Low temporary-path indicator for both samples under the selected root, and a separate low deletion-marker indicator only for the staged sample. | Resolve target bytes and exact suffix. Compare sample scope and report changed context. |
| Listening TCP row at selected port versus adjacent port | Low review-port indicator only at the selected port. A malformed table is withheld and an eligible header-only table yields an empty-source negative. | Resolve hexadecimal port, state and original table scope. |
| Shared nonzero inode with missing PID-view and clock bindings | One informational candidate group, including when the process samples conflict. | Follow all group members, exact predicate support and unresolved ownership dependencies. |
| Cron command and Service Exec value with a temporary prefix | Medium for each matching declaration. Sibling prefixes do not match. | Resolve literal command/value independently of active scheduler or service state. |
| Sudo alias context with NOPASSWD ALL and SSH Match with PermitEmptyPasswords yes | Medium for each lexical match. PASSWD and no are the negative controls. | Resolve modifiers and command, directive, value and acquired Match context. |
| Authorized-keys mode with group or other write bits | Medium for sampled mode 0662. Mode 0640 is the negative control. | Compare the exact binary mode field including file type. |
| SSH root acceptance with offset and with unknown-year/zone timestamps | Two low indicators with distinct captured timestamp spelling and unresolved alignment. A different reported username and a failure event do not trigger the acceptance predicate. | Resolve program, event, root field and individual timestamp extents. |
| Incompatible sampled PID components | Informational inconsistency only. Matching PID samples supply no discrepancy. | Resolve both positive sides and check scoped correlation disposition. |

The controlled benign capture produced **2 matched, 11 not_matched, and
31 not_evaluated**. It retained one expected low triage indicator for a
legitimate build and one informational shared-inode candidate. The controlled
seeded capture produced **18 matched, 7 not_matched, and 23 not_evaluated**,
including 6 medium, 7 low and 5 informational findings. All 13 rules matched
their intended seeded observations. Both fixtures had zero high-severity
alerts. Common withholding reasons were partial coverage, unresolved
includes or selection, unsupported syntax, missing fields and malformed
input. These are controlled-fixture observations with no extrapolated recall,
false-positive rate or cross-tool comparison.

Rehashed mutations include omitted, duplicated and reordered evaluations,
fabricated positive and negative outcomes, changed eligibility, version,
parameters and product bindings, cross-capture substitution, fabricated
findings, omitted finding lineage, changed severity/rationale/guidance,
changed raw evidence and a changed normalized replay. Resource tests
exercise evaluation, group, record, reference, metadata, node and work
exhaustion with an unchanged publication directory. Publication tests
exercise interrupted writes, sync failure before and after rename and
deterministic retry. The source and installed suites also retain earlier
original, identity and correlation hostile-input and immutability assertions.

## Capacity qualification

The approved B2/B3/C workload combines 32 process groups, five socket
tables with 160 rows each and bounded system/authentication sources.
The corrected matching variant shares one nonzero inode across 512
descriptor observations and 640 table observations. The source and
wheel suites run sequentially. Each dense case reconstructs the full
chain through public publication and validation, then independently
checks the exact endpoint and predicate support groups.

| Fixture | Evaluations | Matched / negative / withheld | Informational / low / medium | Groups / attempted expansions |
|---|---:|---:|---:|---:|
| Approved | 1,272 | 76 / 816 / 380 | 4 / 64 / 8 | 0 / 0 |
| Matching | 1,368 | 204 / 816 / 348 | 132 / 64 / 8 | 128 / 0 |

| Installed rule | Approved matched / negative / withheld | Matching matched / negative / withheld |
|---|---:|---:|
| `account.additional_uid_zero` | 0 / 220 / 0 | 0 / 220 / 0 |
| `account.conflicting_declarations` | 0 / 0 / 1 | 0 / 0 / 1 |
| `authentication.ssh_root_acceptance` | 0 / 256 / 0 | 0 / 256 / 0 |
| `cron.temporary_command` | 0 / 0 / 50 | 0 / 0 / 50 |
| `evidence.process_inconsistency` | 4 / 0 / 1 | 4 / 0 / 1 |
| `network.review_tcp_port` | 0 / 160 / 160 | 0 / 160 / 160 |
| `network.shared_inode_candidate` | 0 / 0 / 32 | 128 / 0 / 0 |
| `process.deleted_executable` | 64 / 0 / 0 | 64 / 0 / 0 |
| `process.temporary_executable` | 0 / 0 / 64 | 0 / 0 / 64 |
| `ssh.authorized_keys_writable` | 8 / 0 / 0 | 8 / 0 / 0 |
| `ssh.empty_password_declaration` | 0 / 0 / 37 | 0 / 0 / 37 |
| `sudo.nopasswd_all` | 0 / 0 / 35 | 0 / 0 / 35 |
| `systemd.temporary_exec` | 0 / 180 / 0 | 0 / 180 / 0 |

The approved case charged 320 correlation candidate attempts. The
matching case charged 328,000 correlation attempts, including 327,680
logical socket pairs. The detector consumed the latter as 128 groups. It
attempted 1,268 and 1,364 predicates, respectively. Lowering the group
ceiling to 127 rejects the matching workload without publishing a partial
product. The resource qualification ran on valid admitted inputs.

The timings below are wall-clock seconds. Admission includes normalized
replay and the identity index. Detection includes canonical encoding and
schema admission. Validation repeats the same reconstruction and compares
the supplied bytes.

| Runtime and fixture | Admission / correlation / detection, production | End-to-end production / validation | Detection bytes | Detection records / references | Peak RSS KiB |
|---|---:|---:|---:|---:|---:|
| 3.14.10 source, approved | 10.433 / 3.909 / 1.486 | 15.847 / 14.257 | 1,676,701 | 6,201 / 38,419 | 351,824 |
| 3.14.10 source, matching | 8.612 / 3.730 / 1.760 | 14.123 / 14.313 | 1,874,765 | 6,453 / 42,679 | 351,824 |
| 3.11.15 wheel, approved | 7.558 / 2.651 / 1.180 | 11.406 / 10.994 | 1,679,989 | 6,201 / 38,419 | 351,824 |
| 3.11.15 wheel, matching | 7.423 / 3.111 / 1.345 | 11.896 / 11.292 | 1,869,080 | 6,453 / 42,679 | 351,824 |

| Runtime and fixture | Replay / shared identity and correlation / detection work | Aggregate production / validation work | Upstream correlation records / references |
|---|---:|---:|---:|
| 3.14.10 source, approved | 710,923 / 885,014 / 333,229 | 1,929,166 / 1,929,194 | 26,692 / 103,337 |
| 3.14.10 source, matching | 710,922 / 1,319,576 / 359,581 | 2,390,079 / 2,390,110 | 28,396 / 110,677 |
| 3.11.15 wheel, approved | 710,923 / 885,015 / 333,230 | 1,929,168 / 1,929,196 | 26,692 / 103,337 |
| 3.11.15 wheel, matching | 710,921 / 1,319,571 / 359,580 | 2,390,072 / 2,390,103 | 28,396 / 110,677 |

The largest measured detection phase used 359,612 work units through
validation reconstruction, 6,453 records, 42,679 references and less than
1.9 MB of wire bytes. Work sampling ends after schema admission and
serialization. Final exact comparison charges one unit plus one per
4 KiB of supplied output. Production continues under the same root for
publication. The detection defaults retain more than twice the observed
work and more than three times the observed metadata, record and
reference use for additional supported matches and dependencies.
The upstream ceilings remain independent. RSS is the process high-water
mark sampled by the fixture within the full suite. Measurements from
different captures can vary in wire size while the observed rule counts
agree. A fixed input and policy regenerate identical bytes across
the two runtimes.

A separate 3.14.10 source run traced allocations during detection
construction for the matching workload. It recorded 8,811,349 peak
traced bytes and 2,177,114 current traced bytes when detection
returned. The instrumented detection phase took 5.978 seconds.
The full process reached 81,536 KiB RSS in that fresh run. The
allocation tracer starts after correlation, so its counts cover
detection construction and exclude allocations made by admission
and correlation.

## Release and ordinary-user qualification

Both full suites ran sequentially on Kali Rolling 2026.4, x86-64,
Linux 7.2.15+kali-amd64, with private ext4 synthetic cases. CPython
3.14.10 source passed 971 tests in 753.15 seconds. CPython 3.11.15
installed wheel passed 971 tests in 625.22 seconds, from outside the
checkout with source imports and `PYTHONPATH` disabled. Both had
zero skips. All 963 baseline test IDs were retained with eight
additional cases.

The source used `.venv/bin/python -m pytest -q -s --tb=short -ra`.
The wheel used `python -I -m pytest -o pythonpath= -q -s --tb=short -ra`
with the absolute tests directory. Both used
`LINVEST_TEST_EXT_PARENT` pointing to the private ext4 parent.
Local execution allowed the existing Unix-domain socket fixture.
Ruff 0.17.6 lint, formatting and S rules, strict mypy 1.20.2 on 44
modules, ten installed schema meta-validations and eight frozen
fixture checksums passed. Independent canonical encoding matched the
frozen analysis.

uv 0.11.7 verified the offline lock, completed the locked source
sync in the existing environment and verified both dependency sets.
The wheel built offline with setuptools 80.9.0 and
`--no-build-isolation`. Offline reinstall in an isolated copy of the
qualified 3.11 environment matched 58 source, wheel and installed
package members and all 21 applicable locked versions on each runtime.
Wheel SHA-256
`9e4d2d01424fc11daab3e31c66522d5f5cdef6032630411a0792ad8beea5e047`.

On one fixed mixed synthetic case, normalized 1.0–1.3, investigation 1.0
and correlation 1.0 matched the approved `9c9c3c0` baseline byte for byte.
Source and wheel also agreed on the new detection bytes. Independent jq
canonical encoding and payload SHA-256 comparisons passed. Independent
slicing of admitted objects resolved all 4,551 correlation and 2,643
detection citations. The reference synthetic verification, replay and
analysis validation passed in the same offline comparison. Original and
pre-existing derived contents, inode, mode and timestamps matched on
both runtimes.

The installed wheel exercised the documented public workflow on an
ordinary-user `linux-volatile` capture on Kali ext4. Collect, verify,
normalize 1.3, detect and detect validation each exited 0. The capture
reported five complete and two partial scopes. Detection returned 20
scoped negatives and 139 withheld evaluations with zero findings.
The synthetic cases exercise the account, privilege, cron, unit, SSH
and authentication rules independently of live host configuration.
The offline CLI stages ran with Python audit hooks denying socket and
process execution events. No denied attempts occurred. Original and
normalized input stamps and contents matched, and the private product
file had mode 0600. Only aggregate counts enter this handoff.

## M13 reporting prerequisites

Render only a fully validated detection product with the matching original,
normalized and reconstructed upstream products and the same effective
configuration. Resolve finding-to-evaluation lineage and every displayed
positive citation before presentation. Include the capture state, scope,
blocking dependencies, interpretation and acquisition gaps even for empty
results. Preserve category, severity rationale, observed claim, uncertainty,
alternative explanations and the two human guidance fields. Retain both
sides of cited contradictions, and preserve compact exact endpoint sets or
disclose any bounded display projection. Keep raw evidence and quotes
restricted by default. Escape artifact-derived strings for each output
format and treat them as data. Keep JSON or Markdown presentation output
distinct from the durable restricted detection envelope. For a withheld
directory population, report the verified source and scope with its
blocking reason. The selection link leads back through the admitted
process group. AI interpretation, additional collection and remediation
are separate interfaces.

## Changed files

| Files | Purpose |
|---|---|
| `src/linvest/detection.py`, `src/linvest/detection_rules.py` | Admission, rule registry, bounded evaluation, evidence lineage and exact validation. |
| `src/linvest/schemas/detection-1.0.json`, `src/linvest/contract.py` | Add and install the closed detection wire schema. |
| `src/linvest/correlation.py` | Supply the reconstructed correlation tree to the detector under the existing correlation budget and wire contract. |
| `src/linvest/cli.py`, `src/linvest/replay.py` | Public detection and validation, restricted publication and staging sync cleanup. |
| `tests/test_detection.py` | Independent semantic vectors, focused mutations, CLI, capacity and publication tests. |
| `pyproject.toml` | Narrow Ruff security lint exception for the literal path prefixes used solely as evidence comparisons. |
| `docs/M11C_Deterministic_Detection_Findings.md`, `docs/MASTER_BLUEPRINT.md`, `PROJECT_STATUS.md` | Contract, qualification and roadmap. |

Rule, predicate or guidance changes require an explicit version and
compatibility disposition. A future policy may evaluate additional
subjects or use stricter prerequisites. Historical products retain the
rule and correlation versions under which they were created.

## M11-C-R1 predicate and population review

The maintainer authorized this review on `576a70d`. Detection contract
1.0 keeps its wire structure, registry, predicates and ceilings.
Engine `linvest.detection.1.1` identifies the corrected scheduling.
The schema can describe both review and current engine identifiers.
Exact validation under the installed engine requires regeneration of
review-engine products. Historical normalized, investigation and
correlation products retain their original bindings and meanings.

### Systemd boundary qualification

The test uses the public detection producer and validator over an acquired
synthetic system tree. All seven installed Service execution directives
match with supported literal temporary path tokens. The positive extents
include the captured directive and value and its `[Service]` context.
An unsupported `Exec`-prefixed directive, `ExecStart` under `[Unit]`,
and `ExecStart` before any section each withhold evaluation because the
installed normalization grammar withholds a usable value.

With complete acquisition and interpretation, empty and whitespace-only
resets, quoted or escaped first tokens, a systemd command prefix, specifier
and variable tokens, and a `/tmp-archive` lookalike all yield scoped
negative evaluations. The check concerns the first literal token.
Effective unit merging, execution, and persistent activity remain
outside the observation. The review baseline passed these checks and
the predicate is retained.

### Selected process populations

The original scheduler walked executable-link source frames. In a mixed
capture, an admitted directory failure frame remained visible through
the process index and the rule's partial-scope dependencies, but neither
executable rule scheduled the selected directory itself. The reproduction
failed on the review baseline because both rules lacked that one
withheld evaluation.

Each rule now emits one `source_population` evaluation for each verified
directory failure frame, with reason
`selected_directory_executable_sources_missing`. The subject position
addresses the actual directory failure source and its scope. The admitted
process group links to the verified selection enumeration. Detection
creates no executable observation or raw support extent for the gap.
It charges both scheduled records and their links under the existing
detection budget. There is no predicate attempt for the missing sample.
Existing executable frames with unavailable contents continue to use
their own withheld source populations.

| Fixture subject | Temporary and deleted executable rule outcome |
|---|---|
| Supported temporary target with deletion marker | Both bracket observations match for each rule. |
| Ordinary target under complete coverage | Both observations yield scoped negatives in the complete control capture. |
| Same ordinary target in the mixed partial scope | Both observations are withheld under the existing negative policy. |
| Selected directory that disappeared | One withheld directory population per rule. |
| Both executable links denied | Two withheld source populations per rule. |
| Partly interpreted target and supported bracket sibling | The partly interpreted source has a withheld row and population. The supported sibling matches under partial coverage. |

The test resolves the actual selection, asserts the inventory for both rules,
and rejects rehashed omission and substitution of a withheld directory
evaluation. The process scope and observed selector continue to bound the
unobserved host population. The dense regression checks that a record-limit
boundary appears on the withheld negatives. The detector creates no subjects
for processes outside verified selection and makes no host-wide absence
claim. A fully supported row can still match within partial coverage.

### R1 dense requalification

The approved and matching workloads still schedule 1,272 and 1,368
evaluations. Neither fixture contains failed directory frames. Their
outcome and severity distributions match the original qualification.
The corrected matching case still preserves 327,680 logical socket
alternatives in 128 factored groups with zero expansions. Its 328,000
correlation attempts and group-limit rejection remain covered.

| Runtime and fixture | Detection records / references | Detection bytes | Production / validation seconds | Detection work, production / validation |
|---|---:|---:|---:|---:|
| 3.14.10 source, approved | 6,201 / 38,419 | 1,678,220 | 12.399 / 12.330 | 333,229 / 333,257 |
| 3.14.10 source, matching | 6,453 / 42,679 | 1,871,962 | 12.269 / 12.347 | 359,581 / 359,612 |
| 3.11.15 wheel, approved | 6,201 / 38,419 | 1,678,338 | 13.565 / 13.290 | 333,229 / 333,257 |
| 3.11.15 wheel, matching | 6,453 / 42,679 | 1,878,353 | 13.575 / 13.535 | 359,582 / 359,613 |

Times cover the public operation with reconstruction. Work is sampled
through detection encoding and schema admission. Fixture wire lengths
depend on their capture bindings. All resource ceilings remain at the
existing values.

Process peak RSS at the matching fixture was 133,728 KiB on source and
129,748 KiB on the wheel, sampled within the respective regression suites.
The benign fixture retained one low-severity legitimate temporary
executable indicator and one informational shared inode candidate.
Its outcome counts were 2 matched, 11 negative and 31 withheld.
The seeded fixture retained 18 matched, 7 negative and 23 withheld.

### R1 release qualification

Sequential full tests used Kali Rolling 2026.4 x86-64 with a private
ext4 case parent. CPython 3.14.10 source passed 973 in 684.16 seconds.
CPython 3.11.15 installed wheel passed 973 in 704.95 seconds from
outside the checkout with source imports disabled. Both had zero
skips. All 971 review-baseline IDs and assertions were retained.
Ruff lint, formatting and source S rules, strict mypy, ten
installed schemas, eight frozen checksums, and independent canonical
encoding of the frozen analysis all passed.

The existing source and isolated wheel environments were reused.
The offline lock, sync and dependency checks passed. The offline
wheel built with setuptools 80.9.0 and `--no-build-isolation`.
Offline reinstall, 58 source/wheel/installed file comparisons and
21 applicable locked versions passed. Wheel SHA-256
`3ff7a3733f322be503cc73d68a4babb2baf2b5f5bc49638d51469e153af6345b`.

The fixed synthetic case reproduced normalized 1.0–1.3, investigation
1.0 and correlation 1.0 byte for byte against approved main
`9c9c3c0`. Source and wheel produced identical Detection 1.1 engine
envelopes. Independent jq canonical encoding and payload digests
matched. Both runtimes resolved 4,551 correlation and 2,643 detection
citations. Original and pre-existing derived input immutability,
synthetic replay, analysis validation, and audit-hook network and
process-execution denial passed.

R1 changes `detection.py`, `detection_rules.py`, the detection 1.0
schema's engine vocabulary, `tests/test_detection.py`, this
specification and `PROJECT_STATUS.md`.
