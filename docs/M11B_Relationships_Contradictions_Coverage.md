# M11-B · Evidence relationships, contradictions and coverage

## Interface and trust

`linvest.correlation.correlate(case_fd, bundle, normalized, *, investigation=None,
expected_manifest_sha256=None, policy=CorrelationPolicy())` publishes a restricted
`analyses/correlation-<32 lowercase hex>/correlation.json` through the safe case
descriptor. The return value follows the derived publication interface. Its
`analysis_id` names the publication directory. The JSON `analysis_id` is a separate
deterministic SHA-256 of the canonical payload including its terminal LF.

`validate_correlation(case_fd, bundle, normalized, correlation, *, ...)` returns
the regenerated canonical bytes, payload ID and admitted immutable
investigation index. The public functions accept case-local handles and a
bounded typed configuration. A supplied manifest digest is checked during
original verification. Normalized 1.3 is regenerated once using installed
processing and compared byte for byte with the supplied product. The identity
index and canonical investigation 1.0 identity product are regenerated once
using engine `linvest.identity.1.1`. If an identity product is supplied, exact
bytes must match. If omitted, the regenerated identity product supplies its
ID without publication. Artifact digests establish consistency with the
admitted manifest. Independent custody establishes trust in the manifest.

Correlation 1.0 binds the manifest and normalized payload digests, identity
analysis ID and version, capture and bundle, admission `exact-replay.1.0`,
engine `linvest.correlation.1.0`, relationship policy `scoped-samples.1.0` and
effective configuration. The installed schema closes the wire structure.
Exact deterministic reconstruction checks completeness and rejects substituted,
missing, reordered, duplicated or fabricated content even with updated
hashes. Supplied products are opaque bounded bytes. The API has no route from
a supplied index or a caller-supplied evidence dictionary to publication.

Original, analysis 1.0, normalized 1.0–1.3 and investigation 1.0 keep their
historical meanings and limits. Investigation 1.0 still requires empty
relationships, contradictions, evaluations and findings. Correlation has
its own schema, handle and file. There is no new CLI command. The writer
uses private staging, file and directory sync, and no-replace publication.
Publication failures before visibility clean the stage. Errors after visible
rename carry the publication handle and durability disposition. A retry from
the same inputs and effective configuration yields identical bytes.

## Identity, support and dispositions

Scope, source and observation positions refer to one admitted index bound
to one exact manifest and normalized payload. The scope index resolves the
requested selector, observed extents, attempt, artifact presence, status,
coverage, limitations and reasons. A source index resolves its exact frame,
artifact, acquisition interval, parser, diagnostics, source path metadata,
parent and table worker namespace source. An observation reference includes
its deterministic observation ID and source position. Within a source, raw
offsets preserve source ordering. File tails additionally retain their file
offset at acquisition through the source record.

Each `evidence` entry names a source, optional observation ID, a support role
and a positive artifact-relative extent. Resolve it through the admitted
snapshot. The `supports` array interns ordered groups of distinct evidence
positions. Typed endpoints resolve through one such group. A relationship's
`predicate_support` links to its own positive evidence groups. One extent
can support multiple roles. For example, a numbered frame identifies a
descriptor endpoint and helps establish the selection predicate, alongside
the separate list bytes. Source/frame support does not establish a
successful object read.

Relationship and contradiction IDs hash the canonical object containing
`manifest_sha256`, `normalized_sha256`, `policy`, `kind` (the record family) and
`row` (all record fields except the ID). The canonical encoding sorts object
keys, uses compact UTF-8, preserves array order and includes a terminal LF.
The traversal uses installed source and observation order, stable component
order and first appearance in keyed indexes. IDs address claims within the
exact deterministic product and do not assert identity between captures.

| Disposition | Meaning |
|---|---|
| `supported_sampled` | Supported endpoints and a positive installed predicate in the sampled context. A wider claim may have unsatisfied or unknown dependencies. |
| `ambiguous_candidate` | Positive comparison that preserves a possible association while withholding attribution, including contextual disagreement. |
| `contradicted_claim` | Individually supported incompatible observations block the named identity claim. |
| `insufficient_evidence` | The installed policy cannot establish this predicate or candidate from admitted evidence. An unresolved endpoint can be null. |

## Installed predicates

| Relationship | Endpoints and predicate support | Claim boundaries |
|---|---|---|
| `process_identity` | Before and after stat samples at a selected directory, checked against the approved PID, hierarchy, boot and view assessment. The tick field extents and cited contradictions are attributable independently. | Matching bracket values are sampled compatibility. Process continuity, PID reuse and tampering remain unproven. Executable and network changes are retained as separate contexts. |
| `descriptor_enumeration` | Directory sample frame and exact enumeration frame in the same artifact, ordered relative to opening and PID selection. | The existence of a frame can be supported under an unavailable enumeration. |
| `process_descriptor` | Directory frame, numbered frame, selected PID bytes, selected descriptor-list bytes and link payload or filter frame when available. The verified artifact, ordering and exact frame name delimit selection. | Distinguishes socket link, filtered non-socket target, unavailable, malformed and unresolved/outside selection. The directory association can survive contradicted process identity. Descriptor lifetime is unobserved. |
| `descriptor_socket_table` | Nonzero equal inode fields in descriptor links and table observations. One factored group per directory, matching inode and exact table source. The two ordered endpoint lists denote their full Cartesian product. The namespace dependency compares both target samples and the table worker's own sample. | Every pair is a candidate. Missing or changed target namespace, mismatched worker namespace, unknown cross-worker temporal applicability and unobserved process-worker PID view withhold attribution. Host PID-view compatibility supplies no process-worker equivalence. Unmatched links report a gap across admitted table scopes. |
| `process_local_number` | Each real, effective, saved and filesystem UID/GID token in a process status sample, compared with supported local UID/GID declarations. | Exact numeric equality only. Credential mapping and effective NSS resolution are unobserved. Duplicate numeric values or names keep alternatives visible. No authenticated identity or effective supplementary membership follows. |
| `group_member_account` | An exact individual byte token within the supported group member field and an exact local account name. Repeated tokens retain separate extents. | Explicit lexical declaration. It cannot establish supplementary membership or NSS resolution. |
| `filesystem_membership` | Parent inventory extent and exact child member metadata in the same verified artifact. The installed legacy directory grammar also mandates a specific nested frame. | A child frame proves observed transport membership even when opening the leaf failed. No traversal beyond the captured sequence. |
| `local_account_source`, `local_group_source`, `nss_source`, `privilege_source`, `cron_source`, `systemd_source`, `systemd_link_source`, `ssh_source` | Exact declaration observation and its verified filesystem source frame. | These are transport claims. Separate source diagnostics preserve unsupported syntax, include limitations, partial coverage and interpretation uncertainty. |
| `cron_periodic_metadata`, `authorized_key_metadata` | Verified selected frame and positive sampled metadata bytes. | Presence and sampled metadata only. Key material, scheduler state and access decisions are unobserved. |
| `systemd_drop_in` | Exact unit-name portion of an observed unit-specific drop-in directory matches an acquired unit-member path in that root. | The candidate supplies no merge, precedence or active unit state. Type-wide drop-ins have no single-unit association. |
| `systemd_link_unit` | Acquired unit or enablement link target and an acquired unit-member path. Byte-based path reduction provides a lexical comparison with the link's observed parent. | A lexical match allows a candidate. There is no filesystem traversal, link resolution or activation claim. |
| `cron_spool_account`, `cron_user_account` | Verified spool member name or supported explicit cron user token and matching local name bytes. | The candidate cannot establish execution identity or scheduler activity. |
| `ssh_conditional_context` | A normalized SSH context extent and a following declaration in the same source. A represented Match header provides positive endpoint support. | The lexical boundary can be supported. Applicability of Match conditions and effective authorization remain unassessed. |
| `authorized_keys_home_account` | Selected home name from authorized-key metadata acquisition and matching local name bytes. | No home ownership, key validity or SSH authorization claim. |
| `authentication_account`, `journal_local_number` | Authentication-file reported username or the journal record's admitted emitter UID and the matching local declaration. The event observation identifies its exact source position. Program, file PID token and clock components retain distinct evidence. | Neither predicate joins a live process or authenticates an account. Journal emitter UID is distinct from the subject of a message. The journal parser supplies no admitted username or PID from free text. |

Traditional timestamps retain their missing year and zone. Offset-bearing
timestamps retain their declared offset without a boot or process binding.
Journal boot, realtime and monotonic values remain independent. No installed
predicate compares event and acquisition clocks or assumes clock
synchronization. A future temporal join must establish a shared boot, clock
basis and defensible correspondence with the acquisition window.

## Contradictions and eligibility

A contradiction names the compared component and identity context, the
two exact positive references, an incompatibility reason, and the effect
`withhold_single_identity`. Process cases compare directory PID, status
PID/TGID and namespace hierarchies, host view outer/inner PID values, or the
two exact start-tick samples in one directory bracket. A tick disagreement
is an acquisition inconsistency. Same-source local declarations can
conflict with a single-valued name/number claim. Duplicate identical
declarations preserve ambiguity without fabricating a conflict. Changed
executable and network samples, different scopes, missing samples and
observations at different times remain distinct conditions. The possible
explanations include acquisition races, changing context, view discrepancy
and source inconsistency.

`linvest.eligibility` exposes typed assessments for a scope, source or
required field. `satisfied`, `unsatisfied` and `unknown` describe the specific
dependency. Scope rows independently assess request, execution, observation,
acquisition coverage, limits and artifact availability. Source rows assess
parser availability and interpretation with reasons. The endpoint and
predicate support groups identify their source rows and the corresponding
scope assessments. The relationship eligibility array adds dependencies
specific to that comparison. Claim rows add field,
transport, selection, identity, namespace, clock, candidate and contradiction
requirements. An eligibility row has nullable scope, source and positive
support links so that a missing artifact can cite the scope without
fabricating a byte extent. Follow linked scope and source metadata for exact
selectors, limits and gaps. Valid scoped positives remain usable under
partial coverage. Empty sources and wholly unsupported interpretation
cannot establish host-wide absence.

## Bounds and qualification

Original verification and normalized regeneration retain the separate
installed verification phase. Correlation and identity share an invocation
work balance and ten-second cooperative deadline. The identity child keeps
its own historic limits. Correlation 1.0 caps metadata at 4 MiB, canonical
JSON at 393,216 nodes, aggregate records at 28,672, aggregate references at
147,456 and shared work at 1,441,792 units. These aggregate counts include the
regenerated investigation index. The relation policy caps 360,448 attempted
candidates, 768 members per matching key side, 704 candidate links per
endpoint within a family, 3,072 relationships, 512 contradictions and
8,192 eligibility rows. Operators may lower limits. A limit failure rejects
the product without a partial publication or an internal retry. Logical join limits
return `correlation.candidate_limit`, `correlation.key_fanout` or
`correlation.endpoint_fanout`. Record-family limits return
`correlation.relationship_limit`, `correlation.contradiction_limit` or
`correlation.eligibility_limit`. Shared processing failures use
the established `limit.*` diagnostics.

Socket tables index exact nonzero inode tokens by table source. The
engine computes full collision cardinality and endpoint fan-out before
materializing factored groups. It charges pairs directly, including those
blocked from attribution. Other comparisons use keyed lookups for numeric
IDs, name bytes or acquired paths. Contradictions compare declaration
rows only within the same source. Evidence, support groups and eligibility
are interned to keep full dense alternatives within the byte envelope.
A published `complete_under_installed_policy` evaluation certifies completion
of the bounded traversal. Scope and claim records still carry their own
visibility gaps and unresolved dependencies.

## Measured workload and independent vectors

The approved shape has 32 directory groups, 512 socket links, 800
table observations and the mixed B2/B3/C filesystem and authentication
populations. The fixture's original table values do not match its
descriptor inode. The paired matching variant changes four table
populations to that inode. It contains 327,680 logical socket pairs
in 128 groups. Both shapes reconstruct 4,079 identity records and
30,607 identity references. The remaining 320 attempted pairs in each
case are local declaration associations.

| Workload measure | Source approved | Source matching | Wheel approved | Wheel matching |
|---|---:|---:|---:|---:|
| Attempted pairs | 320 | 328,000 | 320 | 328,000 |
| Relationships | 2,743 | 2,839 | 2,743 | 2,839 |
| Supported / ambiguous / contradicted / insufficient | 1,560 / 320 / 32 / 831 | 1,560 / 448 / 32 / 799 | 1,560 / 320 / 32 / 831 | 1,560 / 448 / 32 / 799 |
| Contradictions | 4 | 4 | 4 | 4 |
| Eligibility satisfied / unsatisfied / unknown | 5,680 / 244 / 970 | 5,680 / 372 / 970 | 5,680 / 244 / 970 | 5,680 / 372 / 970 |
| Aggregate index and product records / refs | 26,788 / 103,881 | 28,492 / 111,221 | 26,788 / 103,881 | 28,492 / 111,221 |
| Product bytes | 3,350,945 | 3,737,176 | 3,353,524 | 3,739,695 |
| Shared work, publication / validation | 890,524 / 890,578 | 1,325,085 / 1,325,145 | 890,525 / 890,579 | 1,325,086 / 1,325,146 |
| Admission / construction | 6.702 s / 2.545 s | 6.688 s / 2.873 s | 8.090 s / 2.922 s | 7.780 s / 3.271 s |
| Full publish / validate | 9.266 s / 9.916 s | 9.583 s / 9.621 s | 11.033 s / 10.195 s | 11.071 s / 10.477 s |
| Pytest process peak RSS | 100,852 KiB | 103,924 KiB | 351,824 KiB | 351,824 KiB |

Admission includes original verification, normalized replay and identity.
Construction starts after admission and excludes the final publication.
The ten-second deadlines apply to their established separate phases.
RSS is the pytest process high-water mark and includes fixtures and
earlier tests. A fresh installed-wheel process running only the dense
matching and collision case peaked at 87,920 KiB. Exact wire byte
counts can vary with fresh synthetic manifest and artifact identities.
Separately tracing construction on the same compact 63,427-byte
product measured 443,371 peak Python
allocation bytes on source and 811,398 on the installed wheel. Tracing
began after admission and included schema setup on each interpreter.

The first 12,288-record prototype exhausted during credential correlation.
The 20,480-record trial exhausted during authentication, the 2 MiB trial
exhausted during configuration, and the 98,304-reference trial exhausted
before it finished. The matched variant exceeded 327,680 JSON nodes.
Those probes and the final measured record, reference, work and byte
totals motivate the separate M11-B ceilings. The approved identity
and normalization limits remain in force.

The hostile variant adds 160 matches in Unix, raising the socket
cardinality to 409,600 pairs. Normalized 1.3 was valid. Correlation
rejected the 800-row key at its fan-out preflight in 6.669 seconds on source
and 7.662 seconds on the wheel, including admission. The case published no correlation product.
Lowered-limit tests separately force candidate, per-key, endpoint,
relationship, contradiction, eligibility and aggregate exhaustion.

Relationship counts below were identical on both interpreters.

| Kind | Disposition | Approved shape | Matching variant |
|---|---|---:|---:|
| `authentication_account` | `insufficient_evidence` | 256 | 256 |
| `authorized_key_metadata` | `supported_sampled` | 8 | 8 |
| `authorized_keys_home_account` | `insufficient_evidence` | 8 | 8 |
| `cron_periodic_metadata` | `supported_sampled` | 48 | 48 |
| `cron_source` | `supported_sampled` | 50 | 50 |
| `cron_spool_account` | `insufficient_evidence` | 32 | 32 |
| `cron_user_account` | `insufficient_evidence` | 17 | 17 |
| `descriptor_enumeration` | `supported_sampled` | 32 | 32 |
| `descriptor_socket_table` | `ambiguous_candidate` | 0 | 128 |
| `descriptor_socket_table` | `insufficient_evidence` | 32 | 0 |
| `filesystem_membership` | `supported_sampled` | 253 | 253 |
| `group_member_account` | `ambiguous_candidate` | 320 | 320 |
| `journal_local_number` | `insufficient_evidence` | 150 | 150 |
| `local_account_source` | `supported_sampled` | 220 | 220 |
| `local_group_source` | `supported_sampled` | 160 | 160 |
| `nss_source` | `supported_sampled` | 2 | 2 |
| `privilege_source` | `supported_sampled` | 34 | 34 |
| `process_descriptor` | `insufficient_evidence` | 32 | 32 |
| `process_descriptor` | `supported_sampled` | 512 | 512 |
| `process_identity` | `contradicted_claim` | 32 | 32 |
| `process_local_number` | `insufficient_evidence` | 256 | 256 |
| `ssh_conditional_context` | `supported_sampled` | 1 | 1 |
| `ssh_source` | `supported_sampled` | 36 | 36 |
| `systemd_drop_in` | `insufficient_evidence` | 24 | 24 |
| `systemd_link_source` | `supported_sampled` | 24 | 24 |
| `systemd_link_unit` | `insufficient_evidence` | 24 | 24 |
| `systemd_source` | `supported_sampled` | 180 | 180 |

The public regression vectors encode independent IDs and resolve
exact descriptor selection, frame, socket, start-tick and filesystem
membership excerpts. Mutations cover cross-capture products, rehashed
omission, duplication, endpoint and extent substitution, contradiction
and eligibility changes, input immutability, no egress or process
creation, both sides of publication rename and deterministic retry.
A matched synthetic compatibility case regenerated normalized 1.0–1.3
and investigation 1.0 byte for byte against `4fbadbf`. Both runtimes
reproduced that case's correlation bytes and independently resolved 97
positive extents. Independent sorted compact jq encoding produced
payload digest `43ee19cb53ba7c9bdfcb53fd8e31cc84ab68c8fb108a5e6bdfd0479afd551dd1`.
The full wire SHA-256 was
`70e8d237f60dc005d762d3ecb5eef44f5a479a38c58207773b0cc56c31ab9c77`.

## Changed files

| File | Responsibility |
|---|---|
| `correlation.py`, `schemas/correlation-1.0.json` | Python producer and validator, effective limits, installed wire contract. |
| `relationship_model.py`, `relationships.py` | Bounded construction, deterministic identities, exact support and installed traversal. |
| `volatile_relationships.py`, `declaration_relationships.py`, `config_relationships.py` | Process, descriptor, socket, local declaration, system and authentication predicates. |
| `eligibility.py` | Typed claim, scope, source and field assessments. |
| `investigation.py`, `contract.py`, `replay.py` | Reuse of exact identity construction, schema registration and private publication. |
| `tests/test_correlation.py` | Public golden, mutation, publication, dense and exhaustion cases. |
| `PROJECT_STATUS.md`, `docs/MASTER_BLUEPRINT.md`, this specification | Milestone status, decisions and qualification. |

## M11-C prerequisites

Consume these products through exact validation. Define versioned rule
IDs, content digests, effective parameters, subject identity, declared
prerequisites and positive predicate evidence. Specify which tri-state
dependencies gate each predicate and which correlation dispositions can
serve as inputs. Handle factored candidate groups with an independent
budget and preserve all relevant alternatives. Require additional
acquisition or independently established view, identity and clock bindings
for stronger attribution. A missing dependency yields an explained
`not_evaluated`. A negative result requires an eligible predicate with
adequate observation scope. Bind any future finding to its evaluation,
subject, evidence, applicable contradiction records, rationale, alternatives
and evidence-linked human verification. The M14 full platform, I/O and
dense normalization timing qualifications remain open.

## M11-B-R1 review correction

The public producer at `585f9f8` attached `fd.entries` as a
`numbered_descriptor_frame` with a null descriptor. The defect added one
`insufficient_evidence` relationship per directory with an enumeration
frame. The corrected traversal matches the installed `FD_SELECTOR`
grammar used by the identity index. This preserves zero and every numbered
frame accepted by that grammar, including numbers outside the normalized
descriptor range. Enumeration frames keep their own relationship kind.
An absent enumeration still produces the existing gap with a null right
endpoint.

The review producer also let a restricted `worker.status` disagree
with `proc.self` and attach the result to target relationships, even
when the approved host PID-view assessment withheld that status sample.
Cross-source host PID comparisons now use the approved acquisition-reason
boundary. In a restricted worker status frame, mutually incompatible positive
PID components can still support a local acquisition inconsistency. Those
records remain outside target identity dependencies. A missing `proc.self`
allows supported status PID bytes to anchor a hierarchy comparison within
that status sample. It leaves the external procfs sample unobserved. Missing
namespace evidence cannot resolve a PID view. Genuine supported PID
hierarchy disagreements retain their component-level contradiction scope.

For a restricted or changed target status frame, individually supported PID
components can disagree with one another or with the selected directory
number. The product identifies these as acquisition inconsistencies while
preserving the approved identity index's unresolved or conflicting disposition.
They can withhold bracket compatibility. They establish neither continuous
process identity nor the cause of the disagreement. Start-tick and namespace
change semantics retain their existing boundaries.

The correction applies within unapproved correlation 1.0. Exact reconstruction
rejects affected review products with `correlation.product_mismatch`. Regenerate
them from the admitted original and normalized data. The corrected validator
can admit byte-identical products where the correction has no effect. The
review baseline product in the matched synthetic qualification case was
rejected by the corrected installed validator.

On that fixed input the product went from 63,427 to 62,595 bytes,
34 to 33 relationships and 220 to 218 eligibility records. Both runtimes
reproduced the corrected bytes and independently resolved all 97 positive
extents. Independent compact sorted encoding calculated payload SHA-256
`f4e8c0e02da6138c8a154b424d1be44eee0ee7d64c7195f8300b4bac4c94f186`.
The corrected wire SHA-256 is
`1cb68a5b74d15408b6673381a08992c7d1962dabb402bbf9a116210b1e41d860`.

R1 regressions exercise numbered descriptor zero, socket, filtered, unavailable,
malformed and out-of-range frames, absent enumeration, and unavailable
enumeration. R2 vectors exercise restricted worker status, incompatible
positive components in a partial worker frame, missing proc self, missing
worker PID namespace evidence, restricted target status, positive
target disagreements under restricted or changed acquisition, and clean PID
hierarchy incompatibilities. The dense tests independently check the endpoint
sets, every directory–table group, exact attempted-pair totals and exact
numbered-descriptor counts. Earlier qualification measurements above describe
the pre-correction review implementation.

### R1 dense requalification

Each case now emits 512 supported numbered-descriptor relationships, zero
insufficient numbered-descriptor relationships and 32 separate enumeration
relationships. Each lost 32 artificial relationships, 64 eligibility
records, 96 aggregate records and 544 aggregate references. The 4,079 identity
records and 30,607 identity references stayed constant. The matched workload
preserved 128 groups covering exactly 327,680 socket pairs. Both interpreters
charged 320 declaration pairs in addition to any socket pairs. The valid
409,600-pair collision failed before publication at the key fan-out check
in 7.667 s on source and 8.131 s on the wheel, including admission.

| R1 measure | Source approved | Source matching | Wheel approved | Wheel matching |
|---|---:|---:|---:|---:|
| Relationships | 2,711 | 2,807 | 2,711 | 2,807 |
| Contradictions | 4 | 4 | 4 | 4 |
| Eligibility satisfied / unsatisfied / unknown | 5,680 / 180 / 970 | 5,680 / 308 / 970 | 5,680 / 180 / 970 | 5,680 / 308 / 970 |
| Aggregate records / references | 26,692 / 103,337 | 28,396 / 110,677 | 26,692 / 103,337 | 28,396 / 110,677 |
| Output bytes | 3,328,564 | 3,716,609 | 3,327,185 | 3,701,094 |
| Shared work, publish / validate | 885,015 / 885,068 | 1,319,576 / 1,319,635 | 885,015 / 885,068 | 1,319,570 / 1,319,629 |
| Admission / construction | 7.320 s / 2.804 s | 7.489 s / 3.022 s | 8.263 s / 3.061 s | 8.137 s / 3.556 s |
| Full publish / validate | 10.144 s / 10.332 s | 10.540 s / 11.226 s | 11.344 s / 10.910 s | 11.713 s / 12.117 s |
| Suite peak RSS at workload | 101,036 KiB | 103,488 KiB | 351,824 KiB | 351,824 KiB |

Measurements use fresh synthetic acquisitions and the established separate
phase deadlines. RSS includes previous tests in the process. All resource
ceilings retain their review-baseline values.
