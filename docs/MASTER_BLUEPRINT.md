# Linvest master blueprint

This is the canonical architectural decision register from M05-A onward. The [evidence contract](05_Evidence_Model.md) specifies record semantics, bundle layout, verification and replay. The [project status](../PROJECT_STATUS.md) owns milestone state, release gates and outstanding work. Amendments must name the earlier decision, its replacement, rationale and compatibility consequences.

## Product and boundaries

Linvest is a Python, CLI-first framework for passive Linux compromise assessment. An investigator chooses a collection scope. The coordinator records what workers could observe, seals the capture, and allows analysis to run on a separate trusted system. Deterministic processing follows the path raw bytes → parsed records → normalized entities and observables → relationships → rule evaluations → evidence-linked findings → reports. Findings and coverage are sufficient inputs to an optional narrative adapter. Human investigators own verification of hypotheses and decisions about remediation.

Live reads have side effects such as cache activity, audit events and resource use. Prefer narrow reads of local kernel interfaces and selected files. Scope utility fallbacks by trusted configuration, fixed argument vectors, controlled environment, deadlines and output limits. The target may falsify every observation, including the time and the result of a direct kernel query. Record visibility, limitations and source provenance. Keep acquisition, operational telemetry, derived analysis, and exports under distinct access and lifecycle controls.

## Decision register

| ID | Accepted at M05-A | Consequence |
|---|---|---|
| D01 | The coordinator owns versioned bundle persistence. Workers hand off bounded byte streams and acquisition metadata. | Checkpoint during acquisition. Parsers, rules, reporters and AI receive read-only access appropriate to their stage. |
| D02 | Bound acquisition and storage. | Enforce time, bytes, records, queue and run limits under coordinator control. Retain credible partial observations with explicit reasons. |
| D03 | Supervise live collectors in worker processes. Default to one active worker. | Bound initialization, acquisition and teardown. The parent owns cancellation, descendant cleanup and status. Forced termination can bypass worker teardown. Concurrency may expand under the same safety and dependency contracts. Processes provide fault containment. A same-user worker can still use its OS privileges, and a compromised kernel controls both processes. |
| D04 | Track execution status and evidence coverage independently, with stable reason codes. | Preserve requested scope, observed scope, gaps, and legitimate empty observations through evaluation and reporting. |
| D05 | Required dependencies determine eligibility before volatility or priority. Acquire raw sources independently when possible. | Reject cycles, ambiguous providers and unresolved required dependencies at planning time or explicitly skip an unavailable prerequisite. Choose ready workers by volatility, priority then collector ID. Optional dependency failure leaves independent work eligible. Correlation owns attribution. |
| D06 | Hash the exact accepted bytes of each artifact with SHA-256. Maintain distinct acquisition identities. | A verified digest demonstrates consistency with the supplied manifest. Authenticity requires an independently trusted reference. Even a trusted signature on a manifest cannot establish truthfulness of the host observation. |
| D07 | Verify offline and replay deterministically. | Bind derived output to one exact source manifest and versioned processing inputs. A new live collection creates a new capture. AI text is outside the reproducibility boundary. |
| D08 | Ship a bundled MVP collector registry. | Retain manifest metadata, lifecycle interfaces and versions. Limit execution to shipped, explicitly selected collectors. Defer third-party discovery pending a trust and confinement model. |
| D09 | AI is optional, downstream and findings-first. | Supply minimized approved finding fields, evidence IDs and coverage. Treat every string as data, including artifact-derived instructions. Give AI no tools, execution path, raw-store handle or write access to evidence or findings. Validate citations and escape narrative output. On failure emit the deterministic report. External disclosure needs case-specific authorization covering provider, destination and payload. |
| D10 | Operate with least privilege and no implicit elevation. | Run as invoked. Record actual access failures, visibility scope and limitations. Avoid modifying the host to gain visibility. Keep sensitive sources such as full environments, private keys and password hashes outside defaults. |
| D11 | Initial qualification candidates are Kali Rolling, Debian 13 and Ubuntu 24.04 LTS. Initial packaging target is x86-64. | Pin exact test images, including a dated Kali snapshot. Exercise full VMs, minimal installations, restricted accounts, namespace visibility, missing commands and volatile journals. Publish only measured support. |

## M05-B implementation of D02, D04, D06 and D07

The maintainer authorized the executable evidence contract against dd3d8c6. Python 3.11+ package metadata, local JSON Schema Draft 2020-12 validation, separate semantic checks and immutable bounded byte snapshots implement the approved decisions. The linked wire profile defines concrete field shapes, independent version checks, byte and work budgets, and the initial Linux filesystem boundary. These choices instantiate v1.0. The approved logical model and historical decisions stand. Filesystem and distribution qualification remain separate gates. [Executable contract and API](M05B_Verification.md)

### M05-B-R1 verifier profile amendment

The maintainer authorized the correction round on `review/m05b-evidence-engine` at `c90bf7a` and approved the amended verifier profile merged into `main` at `f6c9be3`. D04, D06, D07 and D10 retain their approved meanings. This amendment changes the admissibility of some v1.0 documents without changing their schema shapes, version identifiers, status meanings or fixture bytes.

| Prior verifier behavior | Amended v1.0 validation and compatibility |
|---|---|
| Distinct display locators admitted `corroborated`. | Withhold `corroborated` for all v1.0 input. V1.0 lacks trusted, claim-specific source independence. Existing analyses using that classification need a new, justified analysis with an admissible strength. |
| Empty extents could satisfy positive byte lineage. Endpoint identity validation checked only top-level identity values. | Require positive-length support for findings, each relationship endpoint and each relationship a finding cites. Definitive relationships require resolved identities, including nested identity values. Empty artifacts, diagnostic and record citations, and supplementary empty ranges remain representable. |
| A count could stand alone as an observed extent, and unavailable scopes rejected all artifact descriptors. | Counts describe a selector or extent and must accompany its metadata. An attempted unavailable scope may retain a separately identified binary stderr stream for diagnostics. That stream confers no coverage. |
| Some lookups walked the bundle-relative path again after directory enumeration. | Open each child from the descriptor of its enumerated parent. Keep the read-only flags, type, metadata, closure, length and digest checks. This changes no intended bundle layout. |

Any future acceptance of `corroborated` requires a reviewed provenance and trust contract. The operator transfer workflow creates a private verifier-owned copy and retains fail-closed opens on that copy. [Verifier profile and regression review](M05B_Verification.md)

## M06 public CLI and configuration

The CLI implements offline verification and validation of supplied analysis through M05-B. The operator selects local storage explicitly. The CLI pins its parent using no-follow component opens, and the verifier keeps its existing boundary for the canonical child. Versioned JSON configuration follows defaults → environment → file → CLI and can only lower the existing reader ceilings. The output schema and exit codes expose capture state, limited coverage and evidence integrity separately. Collection is reserved. Coordinator persistence, recovery and synthetic replay belong to M07. [CLI and configuration contract](M06_CLI.md)

## Reconciliation with design history

| Design record | Carried forward | Superseded or narrowed for this release sequence |
|---|---|---|
| [Project vision](01_Project_Vision.md) and [Day 01](development/Day-01.md) | Offline Python CLI, evidence-linked conclusions, modularity, reproducibility, minimal impact and standalone deployment. | The repeatability guarantee applies to a fixed bundle and processing inputs. Live collection is time-scoped. An assumed privileged operator becomes scoped ordinary-user operation. Direct raw-evidence AI interpretation gives way to D09. Broader distro support follows measured qualification. |
| [Architecture](02_Architecture.md) and [Day 02](development/Day-02.md) | Staged orchestration, separate telemetry, immutable effective config (defaults → environment → file → CLI), rules after correlation, optional narrative and multiple report sinks. | A coordinator writer persists before reporting. Parser output is an explicit intermediate stage. Coverage gates boolean predicates. A full graph export requires intentional disclosure. Encrypted transport archives are a possible export feature. MVP discovery uses D08 in place of scanning host directories. |
| [Evidence collection](03_Evidence_Collection.md) and [Day 03](development/Day-03.md) | Passive, targeted raw collection with direct Linux sources preferred, contextual metadata, typed downstream normalization and bounded native fallbacks. | “File parsing collectors” acquire bytes. Network ownership mapping happens downstream. Readiness takes precedence over strict global volatility order. A missing command yields a scoped unavailable outcome. In-memory handoff ends at the coordinator writer. |
| [Collector framework](04_Collector_Framework.md) and [Day 04](development/Day-04.md) | Initialize, Collect, Teardown; metadata, dependency DAG, optional and required inputs, privilege checks, graceful degradation, provenance and collector versioning. | D03 replaces the live thread option. D08 replaces optional signature checks and auto-discovery in the MVP. Bounded handoff may apply backpressure or stop acquisition. Separate coverage supplements the four terminal outcomes. Parent-side cleanup remains possible after a worker crash. |

## Release architecture

1. **Evidence engine.** Versioned original bundles, safe reopening, offline verification, recoverable capture and pinned replay of synthetic evidence.
2. **Linux investigation engine.** Built-in passive collectors, bounded orchestration, Linux parsers and typed scoped observations on the proposed qualification targets.
3. **Deterministic MVP.** Evidence-linked correlation, rules, coverage-aware findings and actionable JSON and Markdown reports. All core functions operate offline.
4. **Flagship release.** Broaden documented coverage across the ten Day 03 domains. Include HTML and PDF, optional bounded AI interpretation, evidence-linked investigation and human remediation guidance, measured performance and detection quality, independent security review, reproducible installation and contributor workflows. Publish scope-specific competitive measurements with their test protocol.

Full disk imaging, full memory acquisition, packet capture and continuous monitoring are outside V1. Fleet coordination, graph query services and external plugin execution remain possible future work. The historical sub-60-second acquisition target, zero high-severity findings on baseline fixtures and detection of every explicitly seeded test case are qualification targets. Attach hardware, collection profile, fixture population and results to each claim.

## Boundaries still requiring decisions

M06 defines the initial JSON configuration grammar. A rule grammar and any additional configuration formats require separate decisions. External plugin verification, encrypted export and distributed execution have no approved trust or key lifecycle. Signature-assisted custody is separate from internal bundle verification. Release packaging, stronger confinement, expanded rule semantics and field-level AI disclosure all require later specifications. The project status assigns these decisions to their first dependent milestone.

## M07 persistence profile and product direction

The maintainer authorized implementation of D01, D02, D04, D06 and D07 at
78759a5. The private checkpoint has an independent version. Original and
derived v1.0 records, verification, configuration precedence and existing CLI
invocations retain their contracts. Synthetic capture, explicit recovery and
fixture-specific replay are additive interfaces. Operators select persistent local ext4. The writer admits ext-family magic and
requires working secure opens, directory synchronization and atomic no-replace
rename. This narrower writer profile addresses publication durability.
The reader retains its approved filesystem profile. [Persistence specification](M07_Persistence.md)

M07-R1 records historical acquisition limits separately from the current
recovery budget, accounts for the independent original publication copy, and
requires cumulative coordinator accounting and explicit derived sync
dispositions. The correction uses the existing evidence and metadata ceilings
and retains the original, derived and checkpoint formats. D01, D02, D04, D06
and D07 retain their approved meanings. Maintainer disposition is pending
final M07 review. [Persistence accounting and recovery](M07_Persistence.md#accounting-and-security-boundary)

The maintainer requires measurable improvements to investigation workflows.
Priorities are cross-domain correlation, explicit coverage and detection
eligibility, byte-traceable findings, contradiction-aware reasoning, repeatable
offline analysis, prioritized investigative guidance and optional grounded AI.
Native utilities and third-party tools can supply evidence. Their conclusions
require independent evaluation, and redistribution requires license review.
Claims of comparative advantage require equivalent workflows and documented
measurements of detection quality, false alerts, evidence traceability, analyst
effort, resource consumption and setup complexity. A bounded gap assessment
before M09 informs collection and detection priorities. M17 owns formal
competitive benchmarking.

## M09 acquisition sequence and compatibility decision

The maintainer approved M08 including M08-R1 at `364887d`. The documentation-based assessment establishes seven product targets: coverage-aware rule eligibility, identity-safe cross-domain joins, explicit contradictions, exact-byte traceability, evidence-driven human guidance, reproducible offline analysis and optional constrained, grounded AI. M17 owns measurement. [Assessment and limitations](COMPETITIVE_GAP_ASSESSMENT.md)

Under D01, D02, D04, D06–D08 the maintainer authorized M09-A to add installed acquisition policies, bounded streaming, incremental object admission and profile-aware recovery. This addresses sources whose eventual length and digest are unknown at dispatch. The proposed implementation pairs a separate private checkpoint version and worker protocol with the internal generated profile. The reference profile retains its v1 checkpoint, worker protocol and exact replay interpretation. Both publish evidence schema 1.0. An older coordinator rejects the new checkpoint version. Maintainer review of the implementation is pending. [M09-A contract](M09A_Acquisition_Infrastructure.md)

M09-B follows infrastructure review and covers host context, process and network socket observations with namespace and identity context. M09-C adds accounts, privilege configuration, persistence and authentication. Each requires separate implementation authorization. Later flagship work includes file and package integrity, kernel and environment evidence, mature-tool observations and external evidence interoperability.

### M09-C installed system profile

The maintainer authorized M09-C against the approved M09-B-R1 revision
`a0d12e5`. Under D01–D08 and D10, `linux-system` 1.0 is an explicit
installed profile for the existing volatile selectors plus bounded local
system and authentication sources. A separate identity keeps the existing
`--live` selection and historical `linux-volatile` 1.0 plans stable.
Persistent observations use a separately identified binary envelope under
the existing manifest 1.0, checkpoint 2 and worker protocol 2. Installed
policy reconstructs the effective selectors and source claims offline.
Selected journal command output is a multiplexed observation with the
executable policy and each stream explicitly identified. The evidence store
retains its existing access, admission and publication boundary. The M09-C
implementation remains subject to maintainer review. [System collection contract](M09C_System_Collection.md)

## M10-A intermediate dataset under D06–D08

The maintainer authorized a deterministic parsing foundation at `55299a9`. Analysis 1.0 requires correlator and ruleset identities even when no evaluation exists. The separately versioned normalized 1.0 document binds verified originals and parser policies ahead of those stages. It reuses manifest descriptors, common byte references, component identity shape, canonical serialization and private derived publication. Existing original, analysis and checkpoint interfaces retain their interpretation. The new intermediate contract is submitted for maintainer review. [M10-A contract](M10A_Normalization_Foundation.md)

M10-A-R1 hardens the preapproval normalized 1.0 contract at `aa0eb0b`. The
producer validates schema and original bindings before publication, classifies
verified sources before dispatch and requires evidence for record boundaries.
This corrects the normalized source and parser descriptor shapes and changes
the preapproval normalized golden. The original, analysis and checkpoint
contracts and historical fixtures retain their approved bytes. The maintainer
authorized these preapproval corrections. Acceptance of the implementation
remains pending. [M10-A contract](M10A_Normalization_Foundation.md)

### M10-B1 producer resource admission

The maintainer approved M10-A and R1 at `61d4287` and authorized capacity
engineering. The normalized 1.0 producer admits its own JSON values before
canonical encoding under the existing framing limits. It reuses frozen source
descriptors from the verified snapshot per acquisition. The installed schema
and independent semantic checks still gate publication under one shared
work budget and deadline. Verified source binding, canonical wire bytes,
effective limit fields and the original and analysis contracts retain their
approved meanings. Any later increase in parser expansion requires measured
qualification under its intended workload. [M10-B1 measurements and policy](M10B1_Normalization_Capacity.md)

### M10-B2 normalized 1.1 under D06–D08

The maintainer authorized compatible normalized-contract evolution and measured
normalization-specific capacity changes at `b75093d`. The new kinds require
normalized 1.1 because the 1.0 schema closes observation kinds and field sets.
Live originals default to 1.1. The 1.0 schema, registry and legacy regeneration
path remain installed. Original verification retains its approved input ceilings
and contributes to the invocation-wide work and deadline. The new contract
binds each sample to the verified acquisition record and keeps identity
components scoped to that sample. Implementation and qualification are
submitted for maintainer review.
[Source contract and measurements](M10B2_Host_Process_Namespace_Parsers.md)

### M10-B3 normalized 1.2 under D06–D08

The maintainer authorized additive socket and descriptor normalization
on the approved `a416cdc` baseline. Normalized 1.2 is explicitly
selectable. Its closed registry extends the installed normalized 1.1
projection with socket tables, descriptor selection and descriptor
links. A filtered link cites the verified frame header and name for its
zero-byte disposition. A table header participates in source interpretation
and requires no emitted observation. Namespace and identity samples
remain individual acquisition records.

The dense mixed workload required a larger derived policy. Normalized
1.2 permits 2,621,440 metadata bytes, 3,584 aggregate rows, 16,384
references, 245,760 JSON nodes and 524,288 shared work units. The
cooperative deadline is ten seconds. Original admission, acquisition
ceilings and the normalized 1.0 and 1.1 regeneration contracts retain
their approved policies. M11 owns cross-source identity and relationships.
Implementation and qualification are submitted for maintainer review.
[Field contract, transport boundaries and measurements](M10B3_Network_Socket_Descriptor_Parsers.md)

### M10-C normalized 1.3 under D06–D08

The maintainer authorized the final system and authentication projection on
main at `84d7084`. Normalized 1.3 is explicitly selectable. Automatic live
and synthetic version selection remain 1.1 and 1.0, respectively. Versions
1.0 through 1.2 retain their schemas, parser meanings and resource ceilings.
1.3 adds verified system-frame identity, sampled metadata, lexical
declarations and observations of authentication records. Acquisition
coverage remains independent of interpretation. Original verification keeps
its installed limits. Effective policy, cross-source identity, correlation
and detection remain downstream. Implementation and qualification are
subject to maintainer review. [System parser contract](M10C_System_Authentication_Parsers.md)

### M11-A trusted investigation inputs under D01, D02, D04 and D06–D08

The maintainer approved Checkpoints 1 and 2 through M10-C-R1 at
`e992fb6` and authorized M11-A only. The installed investigation 1.0
index consumes live normalized 1.3 by exact canonical replay against a
freshly verified original. The operator selects processing limits.
Parser execution failures and contract faults block admission. A second
bounded stage indexes the immutable samples and publishes separately.
A supplied index also needs exact regeneration. Authentication of the
manifest remains an independent custody decision.

Analysis 1.0 requires a correlator and ruleset and cannot express this
pre-correlation index faithfully. The additive format preserves that
contract, historical CLI semantics and all earlier regeneration paths.
Only the Python producer and validator expose this stage. Process groups
describe one selected directory per artifact. Their consistency state
does not establish atomicity. Relationship, contradiction, evaluation
and finding collections are closed empty in this version. Opening them
requires versioned downstream contracts and separate authorization.
No accepted decision changes. Implementation review is pending.
[Investigation contract and qualification](M11A_Investigation_Contracts_Identity.md)

### M11-B scoped relationships under D01, D02, D04–D08

The maintainer approved the M11-A-R1 baseline at `4fbadbf` and authorized
M11-B over normalized 1.3 and identity engine 1.1. Installed correlation
1.0 is a new intermediate contract. It preserves investigation 1.0's
empty downstream collections and all historical public entry points.
The Python API replays the exact original, normalized and identity
bindings once per invocation and reconstructs supplied correlation
products. It uses the established private publisher. No D01–D11 decision
changes.

The correlation stage emits sampled relationships, factored ambiguous
inode candidates, incompatible identity observations and per-claim typed
dependencies. An inode group is lossless within one directory and table
source, with every logical pair charged and an exhaustion outcome before
publication. The correlation ceilings are version-specific and include
the historically bounded identity index. See the
[M11-B contract and workload qualification](M11B_Relationships_Contradictions_Coverage.md).

### M11-C installed deterministic detection under D02, D04 and D06–D08

The maintainer authorized M11-C on `9c9c3c0`. Detection 1.0 uses one
exact-replay admission, the approved sampled identity and correlation
policies, an installed rule registry and a separately bounded evaluation
phase. Predicate-specific coverage and explicit outcomes preserve limited
visibility. Evidence and category-linked findings record uncertainty,
severity rationale and human investigation guidance. A factored socket
comparison supplies an evidence-quality lead with attribution unresolved.
The additive `detect` command publishes or validates one private detection
product through the shared publisher. D01–D11 and historical interfaces
retain their meanings. M13 consumes validated findings for presentation.
[M11-C detection contract](M11C_Deterministic_Detection_Findings.md)

### M13 restricted investigation reporting under D01, D02, D04 and D06–D08

The maintainer authorized M13 at `0b097ad`. Report 1.0 presents only
exactly reconstructed Detection 1.0 results and their bound original,
normalized, investigation and correlation evidence. A deterministic
canonical model binds the installed policies, configuration and renderer
versions. The additive `report` command generates or validates restricted
JSON and Markdown. One atomic publication contains the requested file
set. Both formats retain scoped claims and coverage, including withheld
evaluations, positive sides of contradictions and complete factored
candidate groups through the bound indexes. Historical input and
detection semantics are unchanged.
[Report contract and qualification](M13_Investigation_Reporting.md)
