# Linvest project status

**Current objective · M05-A, architecture finalization and logical evidence contract.** The documentation is ready for maintainer review. **Next implementation objective · M05-B, executable evidence contract and synthetic fixture.** No implementation or platform qualification is recorded at this baseline. Use the [blueprint](docs/MASTER_BLUEPRINT.md) for architecture, the [evidence contract](docs/05_Evidence_Model.md) for interfaces and examples, and the [agent instructions](AGENTS.md) for working practices.

## Recovery baseline and completed milestones

Local baseline on 2026-12-08: main and the locally recorded origin/main at a1f5588, initially clean. Nine tracked files comprised .gitignore, four design documents and four journals. The eight reachable commits form the following sequence; v0.1.0 denotes project foundation.

| Design milestone | Design commit | Journal commit | Completed outcome |
|---|---|---|---|
| 01 · Foundation | 8b7705a · initialize project foundation (v0.1.0) | bbaba66 · complete Day 1 | Product, scope, Python CLI, offline evidence-first principles. |
| 02 · Architecture | 7f60fbb · define system architecture | 422f836 · complete Day 2 | Pipeline, configuration, error handling and subsystem boundaries. |
| 03 · Evidence collection | 9dbe91f · define evidence collection framework | 647dd76 · complete Day 3 | Source taxonomy, raw/parsed/normalized stages and safe collection constraints. |
| 04 · Collector framework | dd6c6eb · define collector framework | a1f5588 · complete Day 4 | Lifecycle, dependency eligibility, scheduling, failure handling and provenance. |
| 05-A · Evidence contract | Current documentation change | Review pending | Canonical register, continuity workflow, logical model, bundle protocol and synthetic conformance case. |

## Approved decisions

The maintainer approved D01–D11 in the blueprint. Their scope covers coordinator-owned bounded persistence, supervised live worker processes with one active by default, independent status and coverage with stable reasons, dependency-first scheduling, independent raw acquisition and downstream attribution, exact-byte hashes, versioned bundles with offline verification and replay, bundled MVP registry, findings-first AI, least privilege and no implicit elevation. Initial x86-64 qualification candidates are Kali Rolling, Debian 13 and Ubuntu 24.04 LTS. Product support is pending measured qualification. New v1 field names, wire representation, checkpoint procedure and fixture vectors are M05-A specification choices.

## Pending implementation roadmap

Estimates are focused engineer-days for one experienced contributor with access to disposable VMs. They are planning ranges, subject to change after the evidence engine is exercised. Review time, independent audit scheduling, support for additional architectures and externally hosted AI are separate. Earlier checkpoint tests remain release gates.

| Checkpoint / milestone | Depends on | Deliverable and acceptance gate | Estimate |
|---|---|---|---:|
| 1 · M05-B executable model | 05-A | Local schemas, bounded reader, semantic validators and synthetic bundle with golden analysis expectations. All eight contract variations have executable assertions or, for crash mechanics, testable publication expectations. | 3–5 |
| 1 · M06 CLI and configuration | 05-B | Define verify, analyze and collect surfaces, immutable defaults → environment → file → CLI config, and documented exit dispositions. Exercise offline verify, stdout/stderr separation, invalid input and incomplete capture. | 2–3 |
| 1 · M07 orchestration and persistence | 05-B, 06 | Coordinator writer, checkpoint/recovery and separate derived store. A synthetic source traverses capture, verify and replay through the CLI. Fault-inject at publication boundaries and storage exhaustion. **Evidence engine gate.** | 4–7 |
| 2 · M08 collector supervision | 07 | Bundled registry and bounded worker protocol. Test cycles, deterministic ordering, pruning of required dependencies, optional dependencies, crash, timeout and descendant cleanup. | 4–6 |
| 2 · M09 Linux collection | 08 | Scoped process, socket, account, selected persistence and authentication sources. Exercise ordinary-user and restricted visibility cases. Track source version, acquisition window and missing prerequisites. | 5–8 |
| 2 · M10 parsing and normalization | 05-B, 09 | Parsers for M09 with golden Linux samples, typed entities, identity and coverage propagation. Validate malformed and ambiguous data, namespace restrictions, PID reuse and supported source variants. **Linux investigation engine gate** on named test images. | 4–6 |
| 3 · M11 correlation and detection | 10 | Versioned built-in rules, coverage predicates, reproducible joins and evidence-linked findings. Detect each seeded case and withhold evaluations where required inputs are missing. | 4–6 |
| 3 · M13 investigation reports | 11 | JSON and Markdown including source citations, limitations, severity rationale and evidence-linked analyst investigation and remediation guidance. Validate safe rendering and empty/partial results. | 2–4 |
| 3 · M14 qualification | Start at 05-B; gate after 13 | Golden replay, tamper and hostile-input suites, egress tests and named full VM matrix. Measure runtime, memory, disk use, coverage and baseline/seeded detection outcomes under a documented profile. | 5–8 |
| 3 · M15 reproducible installation and MVP release | 13, 14 | License, README, build/install instructions, verified offline x86-64 artifact, checksums, vulnerability reporting and contribution workflow. Rebuild in clean environments and install on fresh VMs without target compilation. **Deterministic MVP gate.** | 3–6 |
| 4 · M12 optional AI interpretation | 11, 13 | Opt-in findings-only local adapter with injection, fabricated citation, tool denial, privacy and failure tests. Deterministic reporting works independently. External adapters require a separate disclosure design. | 4–8 |
| 4 · M16 coverage and professional reports | 10, 11, 13 | Publish a capability matrix for every Day 03 domain, broaden collectors and rules with fixtures and negative controls, add offline safe HTML and PDF renderers. Each report preserves evidence links and human remediation guidance. | 15–30 |
| 4 · M17 competitive analysis and differentiation | 14–16 | Compare named, versioned alternatives on appropriate shared tasks using the same documented images, scenarios and access. Publish time to evidence-linked finding, traceable findings, coverage gaps surfaced, runtime, resource use, seeded detections and baseline false alerts with denominators. Identify gaps and measurable advantages from results. | 4–7 |
| 4 · M18 flagship release qualification | 12, 15–17 | Repeat performance/detection benchmarks on the expanded matrix. Complete independent security audit, track fixes and retests, verify reproducible installation and offline reports, publish user/operator/developer docs and contribution and disclosure workflows. **Flagship gate.** | 7–15 plus external review |

Later scope includes external plugin trust, stronger worker confinement, custody signatures, encrypted export and broader platform support. External AI services, fleet coordination and advanced memory forensics have no MVP dependency.

## Open decisions and blockers

| Decision | Owner and deadline | Working direction and effect |
|---|---|---|
| Machine-readable schema dialect, validation library, serialization vectors, numeric ceilings | Evidence maintainer · M05-B | Start with local JSON schemas and Python standard-library byte handling. Specify exact field and aggregate caps and prove boundary cases before accepting external bundles. No general architecture blocker for synthetic fixture work. |
| Durable filesystem primitives and supported filesystems | Storage maintainer · M07 | Test descriptor-relative safe opens, exclusive publication, fsync ordering, disk-full handling and crash recovery on a named local Linux filesystem. Limit claims to verified semantics. |
| IPC framing and privilege/confinement profiles | Collector maintainer · M08 | Bounded length-delimited data and a supervised process tree. Identify OS conditions where termination or cleanup cannot be guaranteed, and qualify any stronger isolation separately. |
| CLI codes, safe config grammar, rule grammar, time skew and identity joins | CLI / detection maintainers · M06, M10–11 | Begin with JSON configuration, curated deterministic rules and conservative joins. Preserve documented precedence. Decide YAML support and explicit bounded parsing before enabling it. |
| License, reproducible build toolchain, qualification images and benchmark hardware | Release maintainer · M14–15 | Pin dated images and dependencies and publish build and measurement inputs. License selection blocks distribution. |
| AI field policy and model choice, HTML/PDF renderer, custody and export design | Security and reporting maintainers · M12, M16 or before feature release | Test prompt injection, unsupported claims and disclosure boundaries. Select a local offline renderer and audit its resource-loading behavior. External signed custody and encrypted export remain unscheduled. |

## Validation and acceptance

- M05-A design review traced all four historical designs and their journals to the blueprint reconciliation. The historical assumptions about live repeatability, sandboxing, permissive plugin discovery and reporting-owned persistence have explicit dispositions.
- The synthetic byte literals, lengths, SHA-256 digests and full-record references were checked from the specification text. Local document links and the scope of Git changes were checked. These checks validate the documentation only.
- The M05-A review gate covers the eleven decision entries, record ownership and provenance, separate execution/coverage/integrity outcomes, safe publication and reopening, all eight fixture variations, and the four checkpoint gates. Executable enforcement, destructive fault simulations in disposable environments, benchmark results, packaging and cross-distribution validation are pending.

## Next actionable task

Implement M05-B against the evidence contract. Start with a hand-reviewable, synthetic fixture directory and expected derived records from the reference case. Freeze the original manifest bytes and digest in the fixture tests. Use Python, a local schema registry, strict UTF-8/JSON decoding, streaming SHA-256 and explicit validation of IDs, ranges and provenance. Prefer the standard library for filesystem and byte handling; select a schema validator only if it can be pinned and shipped offline. Keep fixture construction independent of the verifier so a shared encoding bug cannot manufacture a passing golden result.

Acceptance requires both valid bundle dispositions, exact digest verification, safe rejection of tampered, dangling, unsafe and unsupported input, deduplication with separate provenance, and deterministic comparison of derived fixture records. Use a private temporary filesystem tree for interruption vectors and preserve the original input in every test. M07 owns the production writer and fault-injected crash recovery. Record test commands, results, unresolved cases and the next objective here at handoff.
