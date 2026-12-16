# Linvest project status

**M14-C and M14-C-R1 are integrated at `41743b6` on `main`.**
The maintainer confirmed fast-forward integration and push after M14-A/A-R1
at `ed59c3d` and M14-B/B-R1 at `bee3049`. Local prequalification passed.
M14-A's Guardian and disposable Kali VM gates, M14-B's OS-enforced isolation
and restricted-account gates, and M14-C's real-storage gates remain open.
The maintainer authorized M14-D resource pressure, concurrency and deadline
qualification on `review/m14d-resource-pressure-concurrency-deadlines`.
[Current specification](docs/M14D_Resource_Pressure_Concurrency_Deadlines.md)

## Recovery baseline and completed milestones

Local baseline on 2026-12-08: main and the locally recorded origin/main at a1f5588, initially clean. Nine tracked files comprised .gitignore, four design documents and four journals. The eight reachable commits form the following sequence; v0.1.0 denotes project foundation.

| Design milestone | Design commit | Journal commit | Completed outcome |
|---|---|---|---|
| 01 · Foundation | 8b7705a · initialize project foundation (v0.1.0) | bbaba66 · complete Day 1 | Product, scope, Python CLI, offline evidence-first principles. |
| 02 · Architecture | 7f60fbb · define system architecture | 422f836 · complete Day 2 | Pipeline, configuration, error handling and subsystem boundaries. |
| 03 · Evidence collection | 9dbe91f · define evidence collection framework | 647dd76 · complete Day 3 | Source taxonomy, raw/parsed/normalized stages and safe collection constraints. |
| 04 · Collector framework | dd6c6eb · define collector framework | a1f5588 · complete Day 4 | Lifecycle, dependency eligibility, scheduling, failure handling and provenance. |
| 05-A · Evidence contract | dd3d8c6 | Maintainer approved | Canonical register, continuity workflow, logical model, bundle protocol and synthetic conformance case. |
| 05-B · Executable evidence contract | c90bf7a, merged at f6c9be3 | Maintainer approved | Versioned schemas, bounded descriptor-relative verification, immutable snapshot, derived validation and synthetic conformance suite. |
| 05-B-R1 · Independent review corrections | f6c9be3 on main | Maintainer approved, including verifier profile amendment | V1.0 verification corrections and operator transfer workflow with regression coverage. |
| 06 · CLI and configuration | 78759a5 on main | Maintainer approved and merged | Public offline verification and supplied-analysis validation, private path selection, immutable bounded configuration and reserved collect surface. |
| 07 · Persistence and recovery | `d9920eb` on main | Maintainer approved M07 and M07-R1 | Coordinator-owned synthetic capture, explicit recovery, atomic publication and separate fixture replay. |

## Approved decisions

The maintainer approved D01–D11 in the blueprint. Their scope covers coordinator-owned bounded persistence, supervised live worker processes with one active by default, independent status and coverage with stable reasons, dependency-first scheduling, independent raw acquisition and downstream attribution, exact-byte hashes, versioned bundles with offline verification and replay, bundled MVP registry, findings-first AI, least privilege and no implicit elevation. Initial x86-64 qualification candidates are Kali Rolling, Debian 13 and Ubuntu 24.04 LTS. Product support is pending measured qualification. M05-A established the v1 field vocabulary, directory protocol, checkpoint procedure and fixture vectors. M05-B uses the maintainer-selected Python 3.11+ baseline, src layout, JSON Schema Draft 2020-12 and jsonschema, pytest/Hypothesis, Ruff and mypy. uv.lock pins the dependency closure. The implementation chose a trusted parent-FD API, Linux openat2, in-memory snapshots, conservative filesystem admission and fixed reader ceilings. The wire profile records those review decisions. D01–D11 retain their approved meanings.

## Pending implementation roadmap

Estimates are focused engineer-days for one experienced contributor with access to disposable VMs. They are planning ranges, subject to change after the evidence engine is exercised. Review time, independent audit scheduling, support for additional architectures and externally hosted AI are separate. Earlier checkpoint tests remain release gates.

| Checkpoint / milestone | Depends on | Deliverable and acceptance gate | Estimate |
|---|---|---|---:|
| 3 · M11-A admission and identities | 10 | Exact replay of live normalized 1.3, immutable capture-scoped indexes, coverage inputs, deterministic publication and adversarial validation. | Approved at `4fbadbf` |
| 3 · M11-B relationships and coverage | 11-A | Versioned bounded joins with endpoint evidence, explicit contradictions and dependency-specific eligibility. | Approved at `9c9c3c0` |
| 3 · M11-C rules and findings | 11-B | Versioned rules and evidence-linked human guidance. Detect each seeded case and withhold evaluation when prerequisites fail. | Approved at `0b097ad` |
| 3 · M13 investigation reports | 11-C | Exact-replay JSON and Markdown with evidence citations, scope limitations, preserved outcomes and bounded, private publication. | M13-R1 integrated and locally qualified. Accepted as M14 baseline. |
| 3 · M14 qualification | 13 | Six stages below. M14-D is the current authorized stage. | 5–8 total |
| 3 · M15 reproducible installation and MVP release | 13, 14 | License, README, build/install instructions, verified offline x86-64 artifact, checksums, vulnerability reporting and contribution workflow. Rebuild in clean environments and install on fresh VMs without target compilation. **Deterministic MVP gate.** | 3–6 |
| 4 · M12 optional AI interpretation | 11-C, 13 | Opt-in findings-only local adapter with injection, fabricated citation, tool denial, privacy and failure tests. Deterministic reporting works independently. External adapters require a separate disclosure design. | 4–8 |
| 4 · M16 coverage and professional reports | 10, 11, 13 | Publish a capability matrix for every Day 03 domain, broaden collectors and rules with fixtures and negative controls, add offline safe HTML and PDF renderers. Each report preserves evidence links and human remediation guidance. | 15–30 |
| 4 · M17 competitive analysis and differentiation | 14–16 | Compare named, versioned alternatives on appropriate shared tasks using the same documented images, scenarios and access. Publish time to evidence-linked finding, traceable findings, coverage gaps surfaced, runtime, resource use, seeded detections and baseline false alerts with denominators. Identify gaps and measurable advantages from results. | 4–7 |
| 4 · M18 flagship release qualification | 12, 15–17 | Repeat performance/detection benchmarks on the expanded matrix. Complete independent security audit, track fixes and retests, verify reproducible installation and offline reports, publish user/operator/developer docs and contribution and disclosure workflows. **Flagship gate.** | 7–15 plus external review |

| M14 stage | Scope | Authorization and status |
|---|---|---|
| A | Historical replay and evidence references | A and A-R1 integrated, local prequalification passed. Disposable Kali VM and Guardian review open. [Specification](docs/M14A_Historical_Replay.md) |
| B | Hostile synthetic inputs and offline isolation | B and B-R1 integrated, local prequalification passed. OS-enforced isolation and restricted-account gates open. [Specification](docs/M14B_Hostile_Inputs_Offline_Isolation.md) |
| C | Storage durability and explicit recovery | C and C-R1 integrated at `41743b6`. Local qualification passed. Formal storage lab open. [Specification](docs/M14C_Storage_Durability_Recovery.md) |
| D | Resource pressure, concurrency and deadlines | Local qualification completed from `41743b6`. Maintainer review and formal lab qualification open. [Specification](docs/M14D_Resource_Pressure_Concurrency_Deadlines.md) |
| E | Detection and performance | Pending authorization |
| F | Distribution matrix and disposition | Pending authorization |

Later scope includes external plugin trust, stronger worker confinement, custody signatures, encrypted export and broader platform support. External AI services, fleet coordination and advanced memory forensics have no MVP dependency.

## Open decisions and blockers

| Decision | Owner and deadline | Working direction and effect |
|---|---|---|
| Storage qualification beyond M07 | Storage maintainer · M14 | Local ext4 synthetic runs exercised no-replace rename, synchronization and process death. Qualify sustained fault conditions, real quota exhaustion, power interruption, device caches and target images separately. |
| Broader worker containment qualification | Collector maintainer · M14 | M08 exercises unprivileged, trusted same-group workers. Stronger confinement and qualification across distributions require separate work. |
| Expanded rule grammar and temporal attribution | Detection maintainers · after M11-C | Detection 1.0 uses installed code and one bounded integer parameter. Wider temporal or authorization predicates require independently justified source, clock and identity bindings. |
| License, reproducible build toolchain, qualification images and benchmark hardware | Release maintainer · M14–15 | Pin dated images and dependencies and publish build and measurement inputs. License selection blocks distribution. |
| AI field policy and model choice, HTML/PDF renderer, custody and export design | Security and reporting maintainers · M12, M16 or before feature release | Test prompt injection, unsupported claims and disclosure boundaries. Select a local offline renderer and audit its resource-loading behavior. External signed custody and encrypted export remain unscheduled. |

## Validation and acceptance

M05-A design approval at dd3d8c6 covers the eleven decisions, logical records, publication protocol and reference investigation. M05-B exercises the published-reader side of the protocol. The complete and interrupted fixture variants, tamper and reference failures, unsafe paths, unsupported versions, distinct acquisitions sharing one object, and pre/post-publication visibility all have automated assertions.

Baseline M05-B validation ran on Kali Rolling 2026.4, Linux 7.2.15+kali-amd64, x86-64. Temporary test trees used tmpfs. The checkout fixture was also verified on a local filesystem reporting ext-family magic 0xef53. The development environment used uv 0.11.7, jsonschema 4.26.0, pytest 9.2.0, Hypothesis 6.170.32, Ruff 0.17.6 and mypy 1.20.2. uv fetched tools into isolated environments. Offline checks used a populated /tmp/linvest-uv-cache.

| Command or evidence | Observed result |
|---|---|
| `.venv/bin/pytest -q` | 164 passed on CPython 3.14.10. |
| `/tmp/linvest-test-311/bin/pytest -q -o pythonpath=` | 164 passed on CPython 3.11.15 with the installed wheel. |
| `.venv/bin/ruff check .`, `.venv/bin/ruff format --check .`, `.venv/bin/ruff check --select S src/linvest` | Lint, formatting and security rules passed. |
| `.venv/bin/mypy` | Strict mode passed on all six package modules with the Python 3.11 target. |
| `uv lock --check --offline`, `uv sync --locked --offline`, `uv pip check --python .venv/bin/python` | Current lock, successful local environment sync and compatible installed dependencies. |
| `uv build --offline --wheel --out-dir /tmp/linvest-m05b-dist` | Built a wheel with three local schemas and typing marker. Installed offline in the isolated 3.11 environment with `uv pip install --offline --no-deps --reinstall`. |
| Installed-wheel smoke using `python -I` and a Python audit hook rejecting socket, subprocess, system and exec events | Original valid_complete, independent digest matched, analysis valid. Zero denied events. |
| In tests/fixtures, `sha256sum -c SHA256SUMS` and `jq -cS .payload analysis.json \| cmp - payload.golden.json` | All eight fixture file checksums and independent compact encoding matched. |
| Hostile I/O tests | Actual symlinks, hard links, FIFO, real cross-mount traversal, pinned-inode replacement, read-only timestamps, cleanup on interruption, and bounded EOF/short-read cases passed. Character/block device and socket type decisions were fault-injected. |

The frozen original manifest SHA-256 is `3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1`. The fixture verifies three blobs, 82 physical bytes and 82 logical bytes. The static retry variation verifies 82 physical and 99 logical bytes. The golden analysis binds f1 to matched ev1 and e1 with two raw citations. ev2 remains not_evaluated for the unavailable auth selector. The compact deterministic payload SHA-256 is `feecb37c4bad4c41bdd8c07ad623620c761decc6b968b6f4024c2b186539970a`. These are synthetic supplied records. Parser, rule and renderer implementation remain later milestones.

Qualification gaps include hard deadlines during stalled kernel I/O, measured RSS under concurrency, real same-device bind-mount testing, signature/custody trust, an independent security audit and the named VM matrix. Bandit and pip-audit executables were unavailable in this environment. Ruff security rules and the hostile-input suite ran locally. Production writer durability, storage exhaustion, checkpoint recovery and crash fault injection belong to M07.

### M05-B-R1 validation and disposition

| Finding | Correction and regression evidence |
|---|---|
| R1 | Withhold `corroborated` because v1.0 cannot establish claim-specific source independence. Regressions cover distinct slots, identical retry bytes and changed bytes under a retry alias. Valid `direct` and `limited` cases still replay. |
| R2 | Require positive-length byte support for findings and definitive relationship endpoints. Regressions exercise empty artifacts, empty EOF citations, findings with only empty support for a relationship and empty endpoint citations. |
| R3 | Open each child through its already-enumerated parent descriptor. Raw and blob directory replacement tests check the opened parent inode, rejection, descriptor cleanup and retry. Same-length mutation during a read is also rejected. |
| R4 | Reject count-only observed extents. Preserve mixtures of status, coverage and artifact completeness and allow diagnostic stderr from an attempted unavailable scope. Regression coverage confirms stderr does not raise usable coverage. |
| R5 | Document transfer into a private verifier-owned copy. A synthetic controlled copy verifies with the expected digest, and injected directory and file permission denials show fail-closed `O_NOATIME` behavior. |
| R6 | Reject definitive relationships whose endpoint identity contains a nested unknown. A paired regression allows the unknown value in the endpoint's attributes. |

| Check | M05-B-R1 result |
|---|---|
| `.venv/bin/pytest -q -ra` | 188 passed, no skips, including 24 additional collected cases on CPython 3.14.10. Kali Rolling 2026.4, Linux 7.2.15+kali-amd64, x86-64, tmpfs test trees. |
| Ruff lint, format check and `ruff check --select S src/linvest` | Passed with Ruff 0.17.6. |
| `.venv/bin/mypy` | Strict check passed on six package modules with mypy 1.20.2 and Python 3.11 target. |
| `sha256sum -c SHA256SUMS` and `jq -cS .payload analysis.json` compared with `payload.golden.json` | All eight checksums and the independent encoding matched. |
| `uv lock --check --offline`, `uv sync --check --locked --offline`, `uv pip check --python .venv/bin/python` | Passed with uv 0.11.7. The existing environment needed no changes. |

The maintainer approved M05-B and the [R1 verifier profile amendment](docs/MASTER_BLUEPRINT.md#m05-b-r1-verifier-profile-amendment), and merged both into `main` at `f6c9be3`. Final approval evidence recorded 188 passing tests on CPython 3.14.10 and 188 passing tests in 3.54 seconds on CPython 3.11.15 using the revised installed wheel with source pythonpath disabled. The compatibility import resolved to site-packages. Online and offline wheel builds, all static gates, fixture checksums, independent payload serialization and dependency checks passed. Independent static review accepted all six corrections. Live foreign-UID denial, same-device bind mounts and the named distribution matrix remain open.

### M06 specification and implementation

`linvest` and `python -m linvest` expose original verification, supplied analysis validation and the unavailable collection command. JSON configuration v1 and result schema v1.0 are documented with stable exit codes. The CLI pins operator-selected parent directories without following symlinks and applies the safe regular-file reader to selected config and analysis files. No evidence schema, golden fixture or dependency lock changed. [M06 contract](docs/M06_CLI.md)

### M06 verification

Local test system was Kali Rolling, Linux 7.2.15+kali-amd64, x86-64. Synthetic copy tests used tmpfs and checkout fixtures exercised ext-family storage.

| Check | Observed result |
|---|---|
| `.venv/bin/pytest -q -ra` | 240 passed in 14.74 seconds on CPython 3.14.10, including all 188 existing regressions and 52 new CLI tests. |
| `env -u PYTHONPATH ~/.local/share/linvest/venvs/py311/bin/python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests` from `/tmp` | 240 passed in 16.48 seconds on CPython 3.11.15. A separate isolated import resolved to the environment's `lib/python3.11/site-packages/linvest/__init__.py`. |
| `.venv/bin/ruff check .`, `.venv/bin/ruff format --check .`, `.venv/bin/ruff check --select S src/linvest`, `.venv/bin/mypy` | Ruff 0.17.6 lint, format and security checks passed. Strict mypy 1.20.2 passed on 10 source files with the Python 3.11 target. |
| `sha256sum -c SHA256SUMS` and `jq -cS .payload analysis.json \| cmp - payload.golden.json` from `tests/fixtures` | All eight frozen file checksums and the independent serialization matched. |
| `uv lock --check --offline`, `uv sync --check --locked --offline`, `uv pip check --python ...` | Lock and sync consistency passed. Dependencies were compatible in the primary and Python 3.11 environments. Checks used the populated `/tmp/linvest-uv-cache`. |
| `uv build --offline --wheel --out-dir /tmp/linvest-m06-dist` | Built fresh wheel with the installed console entry point, typing marker and all three schemas. Wheel and installed schema bytes matched the checkout. Installed offline into the existing 3.11 environment with `uv pip install --offline --no-deps --reinstall`. |
| Installed CLI and isolation | Installed console verification reported `valid_complete`, matched independent reference and counted 82 physical and logical bytes. Isolated `python -I -m linvest analyze` validated supplied synthetic analysis. Public CLI subprocess tests exercised every documented exit code. A Python audit-hook run denied sockets and child-process execution while verification succeeded and retained nanosecond timestamps. |

The verifier still relies on trusted local storage, kernel and procfs. I/O deadlines remain cooperative. Local tests do not qualify other distributions or the open M05-B filesystem cases. Capture completeness and integrity do not establish source truth or custody. Collection, analysis generation, persistence, recovery and general-purpose replay remain future work.

### M07 implementation and acceptance evidence

The maintainer approved the independent M06 review and fast-forward merge at
`78759a5`. The approval included the manual verification, JSON and supplied
analysis demonstration, ordinary collect exit 6, offline packaging and 240
passing tests on each supported interpreter described above.

The M07 writer uses private stage ownership, immutable checkpoint snapshots and
a verified fresh publication candidate. Explicit recovery restores the exact
committed closure, preserves unattempted coverage and binds an existing result
to the seal. The fixture adapter publishes validated analysis separately. D01,
D02, D04, D06 and D07 now have executable synthetic writer coverage. The
blueprint also records the maintainer's measurable differentiation requirement.
[Implementation and protocol](docs/M07_Persistence.md)

| Check | M07 result |
|---|---|
| Primary full suite | `LINVEST_TEST_EXT_PARENT=<private ext4 parent> .venv/bin/pytest -q -ra` passed 313 tests in 23.09 s on CPython 3.14.10. All 240 original cases and 73 new cases ran. |
| Compatibility full suite | From /tmp, with PYTHONPATH unset and the private ext4 test parent selected, the installed CPython 3.11.15 interpreter ran `python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests`. All 313 tests passed in 22.16 s. Neither full run skipped any cases. |
| Static and dependency checks | Ruff 0.17.6 lint, formatting and security rules passed. Strict mypy 1.20.2 passed on 14 package modules with a 3.11 target. The locked project environment was refreshed offline after the package-data change. uv 0.11.7 lock and sync checks passed and both environments passed dependency checks. |
| Independent golden inputs | All eight `sha256sum -c SHA256SUMS` records and `jq -cS .payload analysis.json` compared with `payload.golden.json` passed. New capture manifest and replay payload matched the frozen records after replacing invocation-specific identities with fixture IDs. Same-input replay payloads matched byte for byte. |
| Wheel | `uv build --offline --wheel` succeeded using cached locked dependencies. The wheel SHA-256 was `bc165fcfe59e4ab23195722716e5b0b45ca86f805b75c61816eca8cf33c8dbb5`. Package contents compared byte for byte among source, wheel and installed files. Isolated imports resolved under the persistent 3.11 environment's `lib/python3.11/site-packages/linvest/`. |
| Synthetic CLI demonstration | Installed console capture returned 0 and published three objects with 82 logical and physical bytes. Verify matched manifest `369a4b0513c33611e58d5cba9f0c44e5d7d1cd882d576cf97dd3cc4dee008f26`. Auth was skipped/unavailable. Replay and supplied-analysis validation returned 0. Interruption at socket returned 130. Recovery returned 1 with one 31-byte process object. Verify returned valid_incomplete and repeat recovery returned existing_synced with the same digest. Plain collect returned 6 with stderr only. |
| Fault injection | Short and zero-progress writes, ENOSPC, EDQUOT, failed object sync/install, checkpoint file/replace/parent failures, candidate validation/write/rename failures and both post-rename parent sync failures were injected. Tests also cover inability to persist the error record, unsupported no-replace, contention, bounded recovery and rejected hostile paths, membership and files. |
| Process termination and offline operation | Two children used abrupt process exit on actual ext4, one before descriptor checkpoint replacement and one immediately after visible publication. Explicit recovery excluded the orphan in the first and retained the original published inode in the second. The CLI lifecycle passed a Python audit hook denying socket and child-process execution. |

Tests ran unprivileged on Kali Rolling 2026.4, x86-64 Linux
7.2.15+kali-amd64. Writer cases used private directories under /var/tmp on
ext4. The existing reader suite exercised tmpfs temporary trees and the
ext-family checkout. The selected writer profile rejects volatile tmpfs.
Power loss, physical disk filling, actual enforced quotas, the named VM matrix,
same-device bind mounts and protection against privileged mutation remain
unqualified. File and directory sync results rely on kernel and media honesty.
I/O deadlines are cooperative. Sealed staging is intentionally retained for
explicit recovery. No release or distribution support claim is implied.

### M07-R1 specification, corrections and verification

| Finding | Disposition and regression evidence |
|---|---|
| R1 | Accounting ambiguity. Staging evidence and residue, the independent publication copy and metadata have separate bounds using existing limits. Reader byte counts retain their meaning. Regressions cover deduplicated admission, copy and metadata sizes, orphan and pending admission, and injected candidate ENOSPC and EDQUOT. |
| R2 | Mixed limit domains in checkpoint parsing. Recovery applies the current ceilings throughout and preserves the stored policy and acquisition context. Tests cover stricter recovery admission, looser residue admission, and rejection of impossible historical dedup admission. |
| R3 | Derived publication could lose visibility information after rename or interruption. Replay ties uncertain sync results to the visible analysis ID and source digest and distinguishes late acknowledged sync. CLI regressions exercise both sides of rename and parent sync. |
| R4 | Validation could start separate work or time budgets, and recovery reread the committed closure. Coordinator phases now charge one invocation budget, with per-document structural counters and per-attempt timing. Tests exhaust cumulative work and inject late synchronization. |
| R5 | Recovery removed pending files before validating the candidate. Fixed-depth candidate preflight follows staging admission and committed closure verification. Tests preserve pending files and the checkpoint when candidates contain unexpected entries, unsafe links or excessive content. |

| Check | M07-R1 result |
|---|---|
| Development suite | `LINVEST_TEST_EXT_PARENT=<private ext4 parent> .venv/bin/pytest -q -ra` passed 334 tests in 27.73 s on CPython 3.14.10, with all 313 baseline tests and 21 new cases. |
| Installed wheel suite | From `/tmp`, with PYTHONPATH unset and the same ext4 test parent, the persistent CPython 3.11.15 environment ran `python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests`. All 334 tests passed in 27.80 s. An isolated import resolved under the environment's `lib/python3.11/site-packages/linvest/`. |
| Static gates | Ruff 0.17.6 lint, formatting and `--select S src/linvest` passed. Strict mypy 1.20.2 passed across 14 source files with its Python 3.11 target. |
| Golden fixtures | `sha256sum -c SHA256SUMS` passed all eight records. `jq -cS .payload analysis.json` matched the frozen payload byte for byte. |
| Dependency and distribution checks | uv 0.11.7 lock and locked sync checks passed offline. Both environments passed `uv pip check --offline`. The offline wheel built and reinstalled with `--no-deps --reinstall`. Wheel SHA-256 is `9af6d4bfeaf45aad5e601b4a6bd95142c32824199f204941810ec86555ea1c66`. |

Persistence tests ran as `kali` in private synthetic directories on ext4 on
Kali Rolling 2026.4, x86-64 Linux 7.2.15+kali-amd64. Fault injection exercised
write, rename, interruption and sync boundaries. The two existing child exit
tests exercised real process death on ext4 and explicit recovery. Regular-file
length accounting excludes filesystem allocation overhead. Deadlines remain
cooperative. Actual power loss, disk filling, enforced quotas, storage hardware,
the distribution matrix and same-device bind mounts remain unqualified.
The checkpoint and committed staging closure remain available for repeat
recovery. Operators manage abandoned derived candidates and retained outputs.

### M08 implementation and qualification

M08 preserves the four-slot plan, schema versions and frozen replay profile. A durable invocation now precedes each bundled worker launch. The coordinator admits complete, scope-checked bytes through M07 before accepting a worker terminal outcome. Independent dispatch continues after a worker-only failure. The public CLI and M07 recovery demonstrations retain their existing configuration and exit meanings. [Interface, failure mapping and containment boundary](docs/M08_Supervision.md)

Qualification used CPython 3.14.10 and 3.11.15 on Kali Rolling 2026.4, x86-64 Linux 7.2.15+kali-amd64, as UID 1000 with zero effective capabilities. Writer tests used private synthetic cases on ext4 under the existing `/var/tmp/linvest-m07-4qIDSj6J` parent. Reader tests also use tmpfs. The frozen manifest's observation times describe its demo epoch.

| Gate | Evidence |
|---|---|
| Primary regression | `LINVEST_TEST_EXT_PARENT=<ext4 parent> .venv/bin/pytest -q -ra --durations=15` passed 371 cases in 50.48 seconds, zero skips. All 334 prior cases ran. |
| Installed regression | From /tmp with PYTHONPATH unset and the same test parent, the persistent 3.11.15 interpreter ran `python -I -m pytest -q -ra --durations=15 -o pythonpath= /home/kali/linvest/tests`. All 371 cases passed in 48.94 seconds, zero skips. |
| Process lifecycle | With a 1.25-second test deadline, the primary ignored-TERM peer completed its test in 1.35 seconds and was reaped after SIGKILL. The retained-pipe case completed in 1.27 seconds with leader exit 0 and an independently waited descendant exit by SIGKILL. The test suite also exercises cancellation, SIGINT during launch, address-space exhaustion, truncated frames, failure after admission and descriptor cleanup. |
| Static analysis | Ruff lint, format check, security selection on src/linvest and strict mypy passed. Mypy checked 17 modules for Python 3.11. |
| Golden data and dependencies | Eight checksums passed. Independent `jq -cS .payload analysis.json` matched payload.golden.json byte for byte. Offline uv lock, locked sync check and both environment dependency checks passed. The lock and schemas have no diff. |
| Distribution | Cached `uv build --offline --wheel` and `uv pip install --offline --no-deps --reinstall` succeeded. Wheel SHA-256 `7f1b1340925a2b2fd3cc551316757ec51a5d3479a4ca4126101fd9a84cddd1a7`. Every packaged linvest file matched the installed file and the source byte for byte. An isolated import from /tmp resolved the worker under the compatibility environment's lib/python3.11/site-packages/linvest. |
| Installed CLI | Synthetic capture published 82 bytes. Independent manifest SHA-256 `cb2482b756425610217eb785ef94c52164c50797489c9f7ddfa933dc2d519d5d` matched verify. Process, socket and static were success/complete. Auth was skipped/unavailable. Replay and analyze both returned 0. Interruption at socket returned 130. Recover and verify returned 1 with 31 bytes. Repeat recovery returned existing_synced. Plain collect returned 6. |

Startup denial and coordinator descriptor exhaustion were fault-injected. Worker processes, cancellation, signals, EOF handling, virtual-address allocation failure and the retained-pipe descendant ran on actual Linux. Remaining limits include same-UID access, trusted kernel/procfs and storage, group escapes, abrupt parent death, uninterruptible tasks, synchronous coordinator I/O and the untested distribution matrix. Independent review and maintainer approval remain open.

### M08-R1 corrections

| Finding | Disposition and evidence |
|---|---|
| R1 | Confirmed that the worker inherits the coordinator's launch-time SIGINT block. Worker startup ignores and unblocks SIGINT and enables default, unblocked SIGTERM delivery. A real subprocess checks the inherited mask and startup policy and completes the protocol after sending itself SIGINT. |
| R2 | Confirmed that the supervisor's final attempt check could charge cleanup to a completed attempt. Persistence also rechecked the attempt clock before writing its terminal checkpoint. The supervisor confirms zero exit within the attempt deadline, completes cleanup and checks cancellation and the shared run budget. Persistence charges supervised terminal recording to the run budget. Regression cases cover near-deadline success, delayed cleanup, run expiry and failed cleanup. A capture test verifies publication and replay after the attempt deadline passes during cleanup. Existing incomplete acquisitions still time out. |
| R3 | Confirmed the frame ceiling was used for artifact admission. The synthetic supervisor now enforces the documented 128-byte pending artifact ceiling and any stricter configured artifact limit before launch. Cases cover exact bounds, zero, over-limit lengths and invalid types or values. |

### M08-R1 qualification

Both final suites passed 385 cases, preserving all 371 baseline cases and adding 14, with zero skips. Tests ran as UID 1000 on Kali Rolling 2026.4, x86-64 Linux 7.2.15+kali-amd64. Writer tests reused `/var/tmp/linvest-m07-4qIDSj6J` on ext4.

| Gate | Result |
|---|---|
| CPython 3.14.10 source suite | `.venv/bin/pytest -q -ra` passed in 53.38 s. |
| CPython 3.11.15 installed-wheel suite | From `/tmp` with `PYTHONPATH` unset, `python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests` passed in 53.75 s. The isolated import resolved to `site-packages`. All 24 packaged files matched their installed and source bytes. |
| Static analysis | Ruff 0.17.6 lint, format and `--select S src/linvest` passed. Strict mypy 1.20.2 passed for 17 source files. |
| Frozen data | `sha256sum -c SHA256SUMS` passed eight records. `jq -cS .payload analysis.json` matched the frozen payload byte for byte. |
| Dependencies and distribution | uv 0.11.7 offline lock and locked sync checks passed. Both environments passed `uv pip check --offline`. `uv build --offline --wheel` and offline reinstall with `--no-deps --reinstall` succeeded. Wheel SHA-256 `c1e1f487ba5ee5f8e79d0c095ed073a6270429a12bc2b52d16b4a5b993f1df9a`. |

Deadline boundary tests use an injected monotonic clock with real worker processes. Cleanup failure is injected. Qualification remains limited to the synthetic profile on the existing Kali/ext4 environment. Deadlines remain cooperative for synchronous I/O. Descendant group escapes, abrupt parent death, uninterruptible tasks and the distribution matrix remain outside qualification.

## M09-A implementation and qualification

The session began on clean `main` at `364887d`, equal to the local `origin/main`. The approved M08 baseline was 385 passing tests with zero skips on CPython 3.14.10 and the CPython 3.11.15 installed wheel. Earlier milestone entries above describe their historical review states. The maintainer's initial [competitive assessment](docs/COMPETITIVE_GAP_ASSESSMENT.md) sets seven differentiation targets. Published documentation informed the scope. M17 retains comparative measurement.

The installed acquisition registry pairs the reference implementation with an internal streaming fixture. Only the latter uses checkpoint 2 and protocol 2. Both publish the approved evidence 1.0 schema. The generated path exercises a durable attempt start, three unknown-length acquisitions, coordinator-computed SHA-256, a shared object, independent scope closure and a dependent skip. A private staged object becomes admissible only through descriptor and progress checkpoint replacement. Recovery validates the installed policy and object closure before cleanup. [Protocol, accounting and threat model](docs/M09A_Acquisition_Infrastructure.md)

| Acceptance gate | Observed evidence |
|---|---|
| Regression, source | CPython 3.14.10, 435 passed in 75.60 s, zero skips. All 385 approved cases and 50 M09-A cases ran. |
| Regression, installed distribution | CPython 3.11.15 from /tmp using isolated imports and disabled pytest source pythonpath, 435 passed in 73.20 s, zero skips. |
| Static gates | Ruff lint, format check and security rules on src/linvest passed. Strict mypy passed for 18 modules. |
| Frozen conformance data | All eight fixture checksums passed. Independent `jq -cS .payload analysis.json` matched the frozen payload exactly. Its SHA-256 was `feecb37c4bad4c41bdd8c07ad623620c761decc6b968b6f4024c2b186539970a`. |
| Dependencies and wheel | `uv lock --offline --check`, `uv sync --locked --offline --check`, and offline dependency checks for both environments passed using the established populated cache. Offline wheel build and fresh offline reinstall succeeded. Isolated import resolved to the persistent py311 environment's site-packages. All 25 package members matched the wheel, installation and source bytes. Wheel SHA-256 was `a84e05b857ca1dd68e8b03583f2c17becebf54e2e7a9ccc3e2d7384bcec95f84`. |
| Public entry points | Installed CLI synthetic collect and verify returned 0, replay produced analysis_valid and analyze validated it. Controlled interruption returned 130, explicit incomplete recovery returned 1, and plain collect returned 6. |
| Streaming demonstration | Three 1 MiB descriptors, 3,145,728 logical bytes, one 1,048,576-byte physical object. CLI verify reported valid_complete. Recover on the published transaction reported existing_synced. A separate interrupted generated attempt recovered with unknown primary coverage and partial secondary coverage. |
| Measured allocations | On CPython 3.14.10, tracemalloc peaks for writer admission were 38,861 and 42,234 bytes for 128 KiB and 4 MiB inputs. The corresponding supervised coordinator peaks including IPC and checkpointing were 63,002 and 62,317 bytes. These measurements cover Python allocations in the named intervals. Publication verification separately constructs a bounded in-memory snapshot. |
| Failure and interruption | Actual subprocess peers exercised oversized frames, truncation, malformed metadata, illegal order, early EOF, deadline, trailing data and nonzero exit. A real coordinator child exited mid-write after a prior commit. Explicit recovery retained the committed bytes and excluded the abandoned prefix. Injected storage, checkpoint and publication failures exercised recovery, closed-scope preservation and original immutability. Injected work exhaustion, run expiry and expiry during object installation exercised independent ceilings. |

Qualification ran as UID 1000 on x86-64 Linux 7.2.15+kali-amd64 with Ruff 0.17.6, mypy 1.20.2 and uv 0.11.7. Writer qualification used private case directories under `/var/tmp/linvest-m07-4qIDSj6J` on local ext4. No real host collection or comparative benchmark ran. Execution remains trusted same-UID with process-group containment. Synchronous I/O latency, real power loss, real quota exhaustion, additional distributions, whole-process RSS and external audit remain open qualification limits. The new internal profile intentionally discards uncommitted prefixes. A future live profile must justify its own source contracts, visibility, intervals, methods and ceilings.

## M09-A-R1 independent review

The correction cycle began from a clean `review/m09a-acquisition-infrastructure` at `3f6a217`. Its approved main baseline was `364887d`. The cycle covered synthetic streaming admission and explicit recovery. Version 1 reference recovery and replay remain part of the regression gate. [Admission and recovery specification](docs/M09A_Acquisition_Infrastructure.md#admission-durability-and-recovery)

| Finding | Disposition and regression evidence |
|---|---|
| R1 | The post-install attempt deadline is a defensible admission boundary. Added checks before transfer creation, at transfer end, after the temporary file sync and before scope checkpoint authorization. When an authorized checkpoint encounters attempt expiry during preparation, temporary snapshot storage, replacement or sync, the admitted evidence is retained. Injected investigation expiry before replacement preserves the earlier snapshot. Expiry during replacement or sync allows both directory syncs to finish, then returns the run-limit failure. A real worker peer exercises scope validation expiry and later expiry during the authorized scope checkpoint. The existing late object-install and M08-R1 cleanup cases still apply. |
| R2 | Fixed creation below the four-entry staging floor and disposal of an entry-rejected stream. Kept the historical committed-entry ceiling and separate current aggregate traversal ceiling. At five entries, two acquisitions of one digest succeed and a second digest is rejected. Pending prefix and installed orphan cases reopen at six entries, a failed checkpoint replacement at seven, and a complete interrupted candidate at ten. Each one-below recovery rejects before cleanup. Verified original bytes exclude uncommitted evidence. An older empty checkpoint with a recorded three-entry ceiling reopens with four current entries. |
| R3 | Version 2 had applied historical byte limits to crash residue and repeated full decode, schema and semantic validation whenever limits changed. Recovery now checks recorded limits against the committed acquisition and current limits against present residue. One schema and semantic pass runs with shared invocation accounting. A historical framing pass runs for tighter recorded framing limits and also charges the parent. Regressions cover lower acquisition settings, tighter current metadata, work, artifact and physical limits, forged historical physical, entry, depth, reference and work limits, shared parent time and work, and deduplicated recovery under a current physical ceiling below the historical reservation. |

| Gate | Result |
|---|---|
| CPython 3.14.10 source | `.venv/bin/pytest -q -ra` passed 460 cases in 74.83 s with zero skips. The suite retains 435 baseline cases and adds 25. |
| CPython 3.11.15 installed wheel | From `/tmp` with `PYTHONPATH` unset, `python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests` passed 460 cases in 67.37 s with zero skips. The isolated import resolved to `site-packages`. |
| Static checks | Ruff 0.17.6 lint, format check and `--select S src/linvest` passed. Strict mypy 1.20.2 passed for 18 source modules. |
| Frozen data | All eight checksums passed. Independent `jq -cS .payload analysis.json` matched `payload.golden.json` byte for byte. |
| Dependencies and wheel | uv 0.11.7 offline lock and locked sync checks and both environment dependency checks passed. Offline build and reinstall succeeded. All 25 installed package files matched the wheel and the source. Wheel SHA-256 `e30065f1577d00f92141cf64256bb9cf999a6be60a816630c0a809ce6702898d`. |

Qualification used UID 1000 and local ext4 under `/var/tmp/linvest-m07-4qIDSj6J` on x86-64 Linux 7.2.15+kali-amd64. Deadlines remain cooperative around synchronous I/O. Explicit recovery needs current headroom for actual staged and candidate entries and work. Recorded limits and checksums cannot demonstrate historical elapsed time or cumulative acquisition work. Real power loss, quota exhaustion, hostile-kernel behavior and broader platform qualification remain open.

## M09-B implementation and local qualification

The session began with a clean `main` at `a0c1284a0bef90e52c3ea62c58bc5b974222abe2`. The maintainer approved M09-A including its correction cycles at this revision. The authorized objective was operational live evidence acquisition through the installed profile, supervised workers and coordinator-owned persistence. No amendment to the accepted evidence schema or blueprint decisions was needed. The older milestone sections record their historical review states.

`linux-volatile` 1.0 adds three independent collectors. It captures bounded raw observations, including denied sources, scoped process identity checks and current-network-namespace tables. Boot, namespace and capability fields start unknown. The coordinator validates the supervised host worker's framed evidence and publishes these fields in the same checkpoint as their source artifact. Recovery rechecks the historical closure and its source claims before cleanup. The case-local host token supplies no machine identity. [Source inventory, byte framing and coverage contract](docs/M09B_Live_Collection.md)

| Acceptance gate | Final evidence |
|---|---|
| CPython 3.14.10 source suite | `LINVEST_TEST_EXT_PARENT=/var/tmp/linvest-m07-4qIDSj6J .venv/bin/pytest -q -ra` passed 512 tests in 85.94 s, zero skips. This includes all 460 approved tests and 52 M09-B cases. |
| CPython 3.11.15 installed wheel | Fresh offline reinstall in the specified persistent py311 environment. From /tmp with PYTHONPATH unset, `python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests` passed 512 tests in 62.21 s, zero skips, using the same ext4 parent. All 28 linvest package members matched source, wheel and installed bytes. The isolated worker import resolved under py311/lib/python3.11/site-packages/linvest. |
| Static checks | Ruff 0.17.6 lint, formatting and security rules on src/linvest passed. Strict mypy 1.20.2 passed for 21 source modules. |
| Frozen contract | All eight fixture checksums passed. Independent `jq -cS .payload analysis.json` matched payload.golden.json exactly. The original fixture, evidence schemas and uv.lock have no diff. |
| Offline environment and packaging | uv 0.11.7 offline lock and locked sync checks passed, as did dependency checks in both environments and the check after reinstall. The isolated offline build could not resolve the setuptools distribution from the surviving uv cache. The successful offline wheel build used `uv build --offline --no-build-isolation --python .venv/bin/python --wheel` with the verified, pinned setuptools 80.9.0 already installed. Wheel SHA-256 `fb2bd33e104eaaeb961f2972c0d921ed4fb661775232d499b935f80b6b1b6015`. |
| Public operational path | Installed-wheel live collection and independent-digest verification succeeded. Three successful attempts, five complete network scopes, partial host and process scopes. A separate SIGINT during transfer returned 130, recovery and verify returned 1, and repeat recovery returned existing_synced. Synthetic collect, verify, replay and analyze returned 0. Plain collect returned 6. Live replay and analyze returned 4. |
| Volume and resources | 32 PID entries selected, 381 framed records, 10 artifacts, 145,925 logical and unique physical bytes. Collect including publication took 1.352 s, with 25 checkpoint commits, 37,128 coordinator work units and a 72,236-byte peak pending file. The specification includes acquisition, checkpoint, publication and verification timings and measured whole-process RSS. |
| Corrected acquisition boundary | Separate fixtures interrupt immediately before and after host admission, reject a forged host projection and forbid live-source dispatch on recovery. The actual SIGINT case excluded a 16,159-byte prefix and retained the 2,836-byte host artifact with partial coverage. |

Qualification ran as UID 1000 on Kali Rolling 2026.4, Linux 7.2.15+kali-amd64, x86-64, using local ext4. Actual worker collection, a disposable child, ordinary-user access gaps and real interruption were exercised locally. PID reuse, clock and namespace changes, specific restriction scenarios and storage failures used fixtures or fault injection. Machine identity, kernel truthfulness, visibility beyond the selected mount and namespace, exact hard limits during stalled I/O, power loss, other distributions and independent security qualification remain open. [Measured results and limitations](docs/M09B_Live_Collection.md#measured-qualification)

## M09-B-R1 boundary review

The review began on clean `review/m09b-live-collection` at `b46ed81` against approved main `a0c1284`. Its scope covered the installed live worker, its framed source policy, public verification and interrupted recovery. The approved architecture decisions continue to apply. Envelope format 1, manifest schema 1.0 and profile `linux-volatile` 1.0 still describe the existing layout and supported selectors. The stricter validator can reject historically accepted inconsistency and missing limitations without rewriting original bytes. [Source and compatibility details](docs/M09B_Live_Collection.md#framing-time-and-identity)

| Finding | Disposition and regression evidence |
|---|---|
| R1 · Aggregate capacity | Confirmed. A 217-record process fixture reaches 804,817 B including headers and names. Tests exercise 524,288 B, one byte over, and overflow during worker construction before and after a committed batch. The worker records `byte_limit` and earlier admitted bytes and extents survive. |
| R2 · Network namespace | The installed worker's pinned self directory and stable task namespace support the per-table association. Covered stable worker identity, a different independently recorded host-worker identity, missing identity and simultaneous namespace and table failure. Matching link text supplies interval-specific context with namespace reuse and mutable table contents still possible. |
| R3 · Source validation | Confirmed policy gaps. Enforced per-source ceilings and grammar, reason/payload validity, repeated enumeration interval and conservative treatment of malformed or absent identity. Cases distinguish preserved source bytes and read prefixes from invalid acquisition metadata. |
| R4 · Public verification | Confirmed public verification previously accepted hash-consistent claim conflicts. It now reconstructs published live state and checks claims against raw envelopes offline. Tampered-claim and tampered-object cases retain exact digest agreement and fail profile consistency. Synthetic reference verification and replay retain their regression coverage. |
| R5 · Between-batch failure | Confirmed. Access and resource stops preserve prior batches without a premature scope close. Tests exercise first-batch and later overflow, permission and descriptor exhaustion, supervised timeout, cancellation, malformed scope close and the worker resource frame. Open scope coverage remains partial with committed bytes and unknown before the first commit. |

| Qualification gate | Result |
|---|---|
| CPython 3.14.10 source | Full suite passed 542 tests in 76.70 s with zero skips. The 512 provisionally accepted cases and 30 additional cases ran. |
| CPython 3.11.15 installed wheel | Full suite passed 542 tests in 75.53 s with zero skips. From `/tmp`, `python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests` used the fresh offline wheel install with `PYTHONPATH` unset. |
| Static checks | Ruff lint, format check and `--select S src/linvest` passed. Strict mypy passed for 21 source modules. |
| Frozen inputs | All eight SHA-256 checks passed. `jq -cS .payload analysis.json` matched the frozen canonical payload byte for byte. |
| Offline environment and distribution | uv offline lock and locked sync checks passed, as did dependency checks in both environments and after the 3.11 reinstall. The wheel was built offline with `--no-build-isolation` using the pinned setuptools 80.9.0 already in the 3.14 environment. All 28 package members matched the wheel, source and isolated installed copy. Wheel SHA-256 `a7e44a14e8e5df2c94f15e67c25dfca534d05d59df9bfccb5e14d9c553e9ae09`. |
| Installed live smoke | Ordinary-user collect and verify returned 0. The capture admitted 10 objects, 144,197 logical bytes and five complete network scopes, with partial host and process coverage. Real SIGINT during the second process transfer returned 130. Recovery and verify returned 1, retained the host and first process objects covering eight PIDs and excluded a 15,910 B prefix. Repeat recovery returned `existing_synced`. Synthetic collect, verify, replay and analyze returned 0. |

Qualification used the established private local ext4 test parent as UID 1000 on Kali Rolling 2026.4, x86-64 Linux 7.2.15+kali-amd64. Source truth and external custody remain unverified. Worker and reader deadlines remain cooperative around kernel I/O. Isolated offline build reproducibility, real power loss and quota exhaustion, hostile-kernel behavior and qualification on additional distributions remain open.

## M09-C scope and acceptance

The implementation and regression work is confined to supervised original-evidence
acquisition for local accounts, privilege configuration, cron, systemd, SSH and
authentication. `--system` selects the independently versioned installed profile.
`--live` retains the approved volatile selection. Profile-aware verification
and recovery rederive committed claims offline. The evidence schemas, frozen
fixtures and dependency lock have no changes.
[Source, framing, and operator contract](docs/M09C_System_Collection.md)

The ordinary-user source run exercised nine collectors and 14 scopes on local
ext4. The expanded capture admitted 16 artifacts with 466 framed records and
182,794 logical and physical bytes. Scope coverage was six complete, seven
partial, one unavailable and zero unknown. Capture took 2.457 seconds and
verification took 0.207 seconds. Capture used 121,953 coordinator work units,
50 checkpoint commits and a 72,445-byte peak pending file. An actual SIGINT at
an instrumented transfer boundary returned 130. Recovery and verification
returned 1, preserved 15 committed objects, and excluded 15,115 pending bytes.
Repeat recovery returned `existing_synced`.

| Acceptance gate | Observed result |
|---|---|
| CPython 3.14.10 source | 583 passed in 79.18 s, zero skips. Focused M09-C passed 41 cases on the same ext4 parent. |
| CPython 3.11.15 installed wheel | 583 passed in 77.56 s, zero skips. Isolated imports and all 32 wheel, installed and source members matched. The installed CLI exercised expanded and volatile capture and verification, synthetic replay, and SIGINT recovery. |
| Static and frozen contract | Ruff lint, format and security rules, strict mypy, eight fixture hashes and independent canonical payload comparison passed. |
| Offline packaging | Lock, locked sync and dependency checks passed. Fresh offline wheel build and reinstall passed using setuptools 80.9.0 with isolation disabled due to the unavailable isolated offline cache. |

The selected log files were absent in both CLI runs. The installed journal
query executed with a read limitation and unknown visibility. Unit, process
and cron ceilings were reached. The measured expanded run used about 93%
of the coordinator work budget. Larger collection workloads, distribution
qualification beyond the tested Kali host, and stronger containment and
durability qualification remain open.

### M09-C-R1 disposition

| Finding | Result |
|---|---|
| R1 | Confirmed offline inconsistency for initial zero- or multi-link regular files and impossible combinations of final identity, reasons and payloads. The reader and verifier preserve pinned exact bytes after legitimate replacement or read failure, and require metadata-only outcomes for ineligible sources. Rehashed synthetic bundles verify their manifest and object digests and fail the corresponding source-policy checks. |
| R2 | Confirmed the journal subprocess context could wait without a timeout after a reap or termination failure. A 1.5-second drain and normal-wait allowance is followed by a 100 ms direct-child reap allowance when stopped. Utility failures hand group cleanup to the existing supervisor. Synthetic tests exercised no output, partial output, ceilings, abnormal exit, inherited pipe descriptors, termination/reap failure and cancellation. |
| R3 | All fixed scope inventories fit the existing envelope. Exact maxima total 1,565,822 encoded bytes and 295 records. The largest scope is units at 452,029 encoded bytes, 445,856 packed record-body bytes before encoding and 137 records. Exact-max fixtures and long enablement links exercised the bounds. |
| R4 | Confirmed ambiguity at a nonempty unterminated final passwd or group password field. The shared lexical check withholds the full content span with `field_unknown` and preserves available metadata, even after replacement. Partial exact bytes with a closed marker field remain admissible. The protection applies to the selected colon-delimited field in captured bytes. |
| R5 | Confirmed redundant framing of the same plan in repeated checkpoints and duplicate serialization of each checkpoint body. Exact-array reuse preserves enclosing limits, per-checkpoint historical work checks and snapshot validation. The ordinary run used 95,458 of 131,072 work units on both interpreters. The measured baseline used 121,952. Limits and write/verify boundaries remain in force. |

The controlled minimal and maximum-record workloads took 27,379 and 100,530
work units. The latter published and verified 17 artifacts, 1,188 source
records and 4,292,312 logical bytes. The same workload exhausted a 50,000-unit
limit. Default-budget recovery published a verified incomplete original with
13 previously committed artifacts, and repeat recovery returned
`existing_synced`. Ordinary-user system captures admitted 16 artifacts and
466 framed records. Real SIGINT at a units-transfer boundary returned 130,
and recover/verify/repeat returned `1/1/1` with 15 committed objects retained
and a 15,115-byte pending prefix excluded on each interpreter.
[Work, capacity and recovery detail](docs/M09C_System_Collection.md)

| R1 qualification gate | Observed result |
|---|---|
| CPython 3.14.10 source | Full suite 623 passed in 89.93 s. The two changed cleanup probes then passed on the same package source. |
| CPython 3.11.15 installed wheel | Full isolated suite 623 passed in 89.35 s from `/tmp`, with `PYTHONPATH` unset and pytest source `pythonpath` disabled. Both suites retained all 583 baseline cases and had zero skips. |
| Static and frozen contracts | Ruff lint, format and security checks passed. Strict mypy passed on 25 modules. All eight frozen fixture hashes and the independent `jq -cS` canonical payload comparison passed. |
| Offline packaging | Offline lock, locked sync and both environment dependency checks passed. The isolated build cache lacked setuptools 80.9.0. The offline build used the installed pin with `--no-build-isolation`, followed by offline wheel reinstall and dependency check in the existing 3.11 environment. All 32 source, wheel and installed files matched byte for byte. Wheel SHA-256 `67899a196d5efb0ca0374a8a150e39c9e1e3783b29076664d77e367b7df0f395`. |

R1 qualification reused the established private local ext4 test parent on
Kali Rolling x86-64 Linux `7.2.15+kali-amd64`, with UID 1000 and zero effective
capabilities. The Linux distribution matrix, best- and worst-case pipe and
storage behavior, real quota and power faults and independent containment
review still require qualification. M14 will quantify those effects on
coordinator and recovery headroom. M17 will compare work, time, volume and
coverage under matched access, datasets and recovery scenarios. No evidence
schema, frozen fixture or dependency changed. The fixed installed selectors
and valid volatile and synthetic evidence remain compatible.

### M09-C-R2 cached framing accounting

At `ef90df2`, a direct checkpoint parse with an unused cache could reject a
valid snapshot at its exact historical work ceiling. New live transactions
cache their validated canonical plan, preserve it across commits and use
the same applicable limits in run and attempt phases. Recovery parses
external checkpoints without a cache. Those supported paths did not expose
the false rejection.

The historical work check now adds back the amount actually saved by framing
reuse. The added amount is the array's full framing cost minus the one unit
already charged to skip it. On a miss it is zero. The invocation still pays
for all actual work, including any second pass for tighter historical framing
limits. Only the historical comparison excludes that second pass. Focused
tests reproduced three false rejections before the fix and passed for exact
reuse, different wire bytes, mismatched limits, an absent matching array,
the exact historical work ceiling and one below, and enclosing node and
depth ceilings.

The canonical system checkpoint fixture cost 848 units to parse uncached.
Reuse charged 296 current units and restored 552 solely for the historical
comparison. A whitespace-only plan encoding change cost 849 actual units
with zero adjustment. The two installed live profiles produced byte-identical
synthetic checkpoints compared with the R1 wheel.

CPython 3.14.10 passed all 627 cases in 107.51 s. The isolated CPython
3.11.15 wheel passed all 627 in 106.02 s with source imports disabled. Both
retained the 623 R1 cases and had zero skips. Ruff lint, formatting and
security checks, strict mypy, the eight frozen fixture hashes, canonical
payload comparison and offline lock and environment checks passed. The
setuptools 80.9.0 offline build and reinstall passed, all 32 packaged files
matched source and installation, and the installed CLI verified the frozen
bundle against its independent digest. Wheel SHA-256
`9275de8db449b8bf7944ae8bea4944528fce9cb53a4096440793436df20bbb84`.

## M10-A implementation and qualification

The public normalize command re-verifies complete or incomplete originals, supports optional independent manifest binding and publishes a separate restricted dataset. Five installed grammars cover fixture OS ID, boot ID, process start ticks, passwd identity fields and traditional log timestamps. The original and analysis 1.0 schemas and eight frozen vectors retain their approved bytes. No acquisition code or dependency lock changed.

The two controlled workloads produced 3 and 98 observations in 0.207 and 0.394 seconds with 238,312 and 471,056 peak traced bytes, respectively. M14 still owns distribution, hard-I/O, containment, durability and whole-process resource qualification. M17 still owns matched scalability and competitive evaluation. [Test method and limitations](docs/M10A_Normalization_Foundation.md#measured-qualification)

Final qualification on the private ext4 parent passed **650 tests** on CPython 3.14.10 source (96.59 s) and **650 tests** on the fresh CPython 3.11.15 installed wheel (100.15 s), with zero skips. All 627 baseline cases ran alongside 23 new cases. The focused run passed 23 in 4.41 s. Ruff lint, format and security rules, strict mypy (28 modules), eight original fixture checksums, independent analysis encoding, offline lock, locked sync and dependency checks passed. The pinned setuptools 80.9.0 offline build used no isolation because the isolated cache lacked the pin. All 36 packaged files matched the installed wheel and source. Independent audit-hook CLI runs produced identical 7,994-byte normalized documents on both interpreters. The compact jq payload SHA-256 matched the stored digest and the golden fixture. The M10-A wheel SHA-256 was `fd5d503816d62d5c62d211fe9a68a454fc2a631ae5d6f8b10766ee8d4d997d5f`.

### M10-A-R1 correction cycle

The working branch is `review/m10a-normalization-foundation` at `aa0eb0b`,
with approved main at `55299a9`. The maintainer authorized R1–R5 within the
existing normalization foundation. The public Python and CLI entry points are
the acceptance boundary.

| Finding | Result |
|---|---|
| R1 | The publisher now requires the installed normalized schema and semantic agreement with the verified snapshot, sources, installed parsers, and field support. Corrupt candidates are rejected before a publication directory is created. |
| R2 | LF-terminated records survive short reads. Stable no-LF EOF remains valid. Uncertain tails can support a delimited timestamp with a diagnostic. Complete account and scalar claims are withheld where their acquisition cannot establish them. |
| R3 | Verified source type gates parser dispatch. Nested filesystem records retain exact names, parent frame offsets and the root's source policy. Unavailable journal acquisition remains in original coverage when the worker admits no artifact. |
| R4 | Contract violations and recoverable callback exceptions produce separate diagnostic codes and preserve valid rows. Shared resource exhaustion aborts the invocation. Arbitrary callback exception text is excluded from summaries. |
| R5 | The 640-account workload used 127,318 units. The 700-account workload exhausted shared work at schema precharge. The 2,008-account workload reached output metadata during row assembly. The 295-frame system limit fixture published. Combined maximum-frame admission exceeds normalization work at schema precharge. |

Original, analysis and checkpoint contracts and the eight historical vectors
retain their approved bytes. The single changed golden is preapproval
`normalized.golden.json` with the corrected source representation and parser
descriptors. The normalized Linux field vector remains identical.
[Exact dispositions, measurements and remaining limits](docs/M10A_Normalization_Foundation.md)

R1 qualification completed on the established private ext4 parent. CPython
3.14.10 source passed **703 tests in 130.60 seconds**. Isolated CPython
3.11.15 installed-wheel passed **703 tests in 126.19 seconds**. Both had zero
skips. Collection confirmed all 650 baseline test IDs and 53 additions. Ruff
lint, formatting and security rules, strict mypy on 29 modules, all eight
historical checksums and the independent analysis and normalized payload
comparisons passed.

Offline lock, sync and dependency checks passed. The offline setuptools
80.9.0 no-build-isolation build and offline wheel reinstall passed. All 37
package members matched the wheel, source and installed copy. Wheel SHA-256
`8aee1a3d0dbb45b71aaf7d1e2c5bb5b3538b7749216575db4b56d707f6180d2d`.
Audit-hook CLI runs on both interpreters denied network and process execution
and emitted the same private 8,451-byte golden product. The independent
original digest matched and original bytes, identities, modes, sizes and
file timestamps were preserved. Failure regressions checked candidate cleanup
and prior product preservation.

The 640-account case published and charged 40,632 schema units and 679
semantic units. The 700-account case would need 137,313 cumulative units at
schema admission. The 1,188-frame case framed 564,106 bytes in a run that
had spent 110,554 units. Its 49,248-node schema precharge would require
159,802 units. Both exceeded the unchanged 131,072-unit ceiling and
published nothing. [Distribution and regression details](docs/M10A_Normalization_Foundation.md#distribution-and-regression-procedure)

## M10-B1 implementation and qualification

The normalized producer now checks structural limits directly on its JSON
values before canonical encoding. It reuses one immutable source view per
verified acquisition record. The installed runtime schema, independent
semantic binding, exact field support and private no-replace publication
remain in production. Normalized 1.0, original and analysis 1.0, acquisition
profiles, effective limit fields and parser grammars retain their approved
representations. [M10-B1 design, work attribution, and capacity](docs/M10B1_Normalization_Capacity.md)

All eight matched candidates that reached wire construction had identical
bytes across revisions. The 700-account and 1,188-frame cases published at
94,685 and 113,161 work units. The 976-observation account and auth workload
published at 127,709 units. The 2,008-account workload stopped during
assembly when the next row projected 1,049,136 bytes against the 1 MiB
assembly cap. Explicitly lowered limits and staged exhaustion tests exercise
verification, source enumeration, parsing, row and reference admission,
canonical encoding, schema, semantics and candidate writing. Before-rename
failure preserved prior products and originals and allowed retry.
After-rename failure retained the complete visible product with its
existing sync-unconfirmed disposition.

The source suite on CPython 3.14.10 passed **723 tests in 146.24 s** and the
isolated CPython 3.11.15 installed-wheel suite passed **723 in 154.05 s** on
the established private ext4 parent, both with zero skips. Collection
preserved all 703 baseline IDs and added 20 cases. Ruff lint, formatting and
security rules, strict mypy on 29 modules, all eight fixture checksums, the independent
canonical analysis comparison and both offline environment checks passed.
The offline setuptools 80.9.0 wheel build used the qualified
no-build-isolation procedure. Reinstall and all 37 wheel member comparisons
passed. Wheel SHA-256
`e2ed411241829cbc16bab93955ce86d5b5cd6dd7782f31fcc9a3656ddc24a6a4`.

On both interpreters, audit-hook CLI invocations denied network and process
execution and produced the 8,451-byte normalized golden. Independent jq
encoding confirmed the payload digest
`7d313962d248362d46ad7e41398a96fa5ecc2336a1a1962abdc543d2078b53fb`.
Original paths, identities, modes, sizes, file timestamps and bytes were
preserved. A private, unprivileged installed `--live` capture admitted
147,213 logical bytes. Source and wheel verified it against the independent
manifest digest and normalized it to identical 213,837-byte products with
381 sources and 65 observations.

The combined inventory leaves 17,911 units, enough for about 147 additional
short, account-shaped rows by work. Larger rows, noisy sources and concurrent
loads still require measured qualification. Time checks remain cooperative.
The benchmark covers the established ext4 host and recorded fixtures.

## M10-B2 implementation and qualification

On main at `b75093d`, B2 adds the installed normalized 1.1 schema and
registry for live evidence. It interprets the installed host, worker,
procfs view, process and namespace records. Before and after samples have
separate source identities and intervals. Original verification, acquisition,
and normalized 1.0 retain their existing ceilings and the explicit 1.0
path regenerates the baseline bytes. The observed dense workload supports
normalization-only limits of 98,304 nodes and 196,608 shared work units.

The 1,188-frame maximum-byte fixture published 140 observations at 143,198
work units. The dense 1,188-frame fixture included all 32 selected process
records and published 345 observations with 1,814 fields and 3,350 references.
It used 80,604 JSON nodes, 837,241 output bytes and 175,071 work units.
Reduced-ceiling and recovery cases preserved the originals and prior products.
The dense fixture completed in 5.368 s under isolated tracing. A concurrent
traced attempt hit the cooperative deadline.

Installed ordinary-user captures covered `linux-volatile` and
`linux-system` on Kali Rolling 2026.4, using the established private ext4
parent. Both interpreters produced identical 1.1 bytes per original under
seccomp and Python audit-hook network and subprocess denial, and regenerated
1.0 bytes identical to baseline `b75093d`. Original bytes and file metadata
were preserved. The 8,451-byte historical synthetic golden and the independent
B2 value and byte-span vectors passed.

Final qualification passed **767 tests on CPython 3.14.10 source in
209.13 s** and **767 on the isolated CPython 3.11.15 installed wheel in
163.97 s**, with zero skips. Collection confirmed all 723 baseline test
IDs and 44 additions. Ruff lint, format and security checks and strict
mypy on 30 modules passed. Both normalized schemas passed Draft 2020-12
schema checks. All eight frozen checksums and the independent canonical
analysis comparison passed.

Offline lock, locked sync in check mode and both installed dependency
checks passed. The offline wheel build used pinned setuptools 80.9.0
with no build isolation because the temporary cache was lost at reboot.
Offline reinstall succeeded and all 39 packaged files matched source and
installation. Wheel SHA-256
`0b7b4c2f6434f98754ebddc564eefd354746bda7f04256f529eb7a4d8358b897`.

[Field contract, selector coverage and qualification](docs/M10B2_Host_Process_Namespace_Parsers.md)

## M10-B2-R1 projection completeness

Review on `review/m10b2-host-process-namespace` at `b73c35f` reproduced
11 production-path candidate mutations that reached publication. These
included omission of a valid mount row with a `parsed` source, missing or
altered diagnostics, and an invented callback failure. The R1 semantic
pass replays every B2 record from its verified source and checks the exact
observations, diagnostics and source status. Only independently recorded
recoverable failures can account for a skipped eligible record. Sibling
observations remain publishable and shared exhaustion remains fatal.

The three matched capacity pairs produced byte-identical products. Dense
volatile and dense combined remained at 145,412 and 175,071 work units.
Maximum-byte combined moved from 143,198 to 144,446 units. Replay covers
malformed and skipped spans under the existing ceiling. The correction
retains the approved acquisition and normalized contracts and historical
fixtures. [R1 contract and measurements](docs/M10B2_Host_Process_Namespace_Parsers.md#m10-b2-r1-projection-completeness)

Final R1 qualification passed **781 tests** on CPython 3.14.10 source
in 199.44 s and **781** on the isolated CPython 3.11.15 installed
wheel in 190.25 s, with zero skips. All 767 baseline cases ran with
14 additions. Ruff lint, formatting and security rules, strict mypy,
both normalized schema checks, all eight historical checksums and
independent canonical analysis and normalization checks passed. Offline
lock, environment checks, pinned setuptools 80.9.0 wheel build and
reinstall passed. The 39 package members matched source and installation.
Wheel SHA-256 `80ce4b30da277ff3b57407edaf26706a7309d1f28408c4753475eecc5fb6d146`.

## M10-B3 network, socket and descriptor normalization

Normalized 1.2 is available through the explicit `--normalized-version 1.2`
option. Installed parsers project TCP and UDP IPv4/IPv6, Unix sockets,
selected descriptor enumerations and socket-link observations. Existing
frame intervals, namespace samples, process stat samples, reasons and
acquisition coverage support later identity evaluation. Verified frame
metadata supports successful zero-byte filtered descriptor observations.
The trusted projection validates record boundaries, decoded fields,
diagnostics and source status before publication.

The dense valid combined fixture normalized 800 socket rows with all
512 socket links and the B2 process inventory. It used 2,212,299 output
bytes, 453,669 shared work units, 217,042 nodes, 12,758 references and
2,880 aggregate rows. The approved maximum-byte combined original
produced a 1,052,422-byte 1.2 dataset using 175,908 work units. Valid
oversized output and lower operator ceilings exercised candidate
rejection. The original verifier and acquisition limits retain their
approved values.

Ordinary-user Kali ext4 captures under both installed profiles were
normalized offline on both interpreters under kernel and Python
network/process denial. Each capture had all five table namespace
samples. The public capture selection hit permission denials on all 32
target FD enumerations per profile. Unix display ambiguities yielded
explicit partial coverage. The 1.2 products matched across interpreters
and explicit historical regeneration matched `a416cdc` on both
captures. A controlled ordinary-user process sample exercised actual
socket and filtered descriptor acquisition, with 16 selected positions
and matching 1.2 products on both interpreters.

The static checks, six installed schema checks, eight historical
checksums, independent analysis and normalized comparisons, lock and
offline dependency checks passed. Pinned setuptools 80.9.0 built the
wheel offline and all 41 package members matched the installed files
and source. The full source suite passed 832 cases on CPython 3.14.10
in 477.33 seconds. The isolated CPython 3.11.15 installed wheel passed
832 in 308.26 seconds with source pythonpath disabled. Both runs had
zero skips and preserved all 781 baseline cases.
[B3 specification, implementation and qualification](docs/M10B3_Network_Socket_Descriptor_Parsers.md)

## M10-B3-R1 resource-policy and Unix boundary corrections

The review reproduced live normalized 1.1 using 1.2 ceilings through
the Python API until late schema rejection. The corrected API and CLI
use the same version ceilings. Incompatible numeric values reject
before original admission, while approved lower values carry through
to the product. Original verification retains its input limits and
shares invocation work and time. Verified synthetic automatic
regeneration retains its 1.0 policy.

Unix boundary qualification confirmed that the short adjacent-row
ambiguity is inherent in the installed rendering. The corrected
bounded window stops at raw NUL, excludes impossible inode prefixes,
and accounts for an acquisition cutoff exactly at a possible address
LF. It retains independently recoverable siblings and stops treating
an overlength unfinished suffix as an address. The focused suite
passed 27 cases, including 26 additions to the 832-case baseline and
one existing mixed table case. The CPython 3.14.10 source suite passed
858 cases in 265.26 seconds and the isolated CPython 3.11.15 installed
wheel passed 858 in 274.55 seconds with source pythonpath disabled.
Both had zero skips. Dense valid 1.2 requalified 800 socket
rows and 512 socket links with 217,042 nodes, 12,758 references and
453,668 work units. The maximum-byte original used 175,908 work
units. Both workloads retained their aggregate row and reference
counts. Static, installed-schema, frozen-fixture and offline package
checks passed.

A paired passive Kali ext4 capture produced identical 1.2 bytes on
`cbcbaae` and both corrected interpreters under network and process
execution denial. The product established 486 Unix records from
1,120 physical data lines and recorded 634 ambiguity diagnostics.
Explicit normalized 1.0 and 1.1 regenerated the `a416cdc` bytes.
Original bytes and file metadata were preserved.
[R1 contract, paired cases and qualification](docs/M10B3_Network_Socket_Descriptor_Parsers.md#m10-b3-r1-resource-policy-and-unix-boundaries)

## M10-C system configuration and authentication normalization

The explicit normalized 1.3 path projects the verified installed system
inventory, filesystem samples and member chains, local account and group
declarations, NSS, sudoers, cron, anacron, systemd, SSH, selected
authorized-key metadata, authentication files and journal records. It
retains the B2/B3 volatile projection and the installed lower verifier
ceilings. Automatic version selection stays live 1.1 and synthetic 1.0.
All three historical versions regenerated baseline bytes on the matched
ordinary-user capture. No acquisition code or dependency lock changed.
[Source matrix, field contract and qualification](docs/M10C_System_Authentication_Parsers.md)

Ordinary-user capture on private Kali ext4 admitted 198,575 original
bytes across 14 scopes. CPython 3.14.10 source and CPython 3.11.15
installed wheel produced the same 1,521,624-byte normalized 1.3 output
under network and process-execution denial with the original bytes
and metadata preserved. Controlled fixtures exercise privilege text,
auth-file tails and authorized-key metadata unavailable on this capture.

The full CPython 3.14.10 source suite passed **881 cases in 362.45 s**.
The isolated CPython 3.11.15 installed-wheel suite passed **881 in
346.77 s** with source imports disabled. Both had zero skips. Collection
retained all 858 baseline IDs and added 23. Ruff lint, format and security
checks, strict mypy, seven installed schemas, eight frozen fixture
checksums, independent canonical comparisons and offline lock and
dependency checks passed. The pinned setuptools 80.9.0 offline build and
reinstall matched all 44 package members byte for byte.

The dense B2/B3/C source workload produced 3,503,555 bytes and used
710,927 work units, 343,606 nodes, 21,351 refs and 4,032 rows in 7.250 s.
The installed wheel normalized the same generated workload shape in
7.466 s. The exact 4,292,312-byte original requalified under 1.1 and 1.2
and produced a 1,449,035-byte 1.3 dataset. Lower operator limits,
installed upper-bound exhaustion, callback recovery, projection tamper
and publication retry tests passed. The 1.3 capacity decision retains
the cooperative ten-second deadline. Peak traced allocations were
measured separately with instrumentation. Further distribution
qualification and M11 correlation and evaluation budgets are open.

## M10-C-R1 journal and configuration boundary corrections

The maintainer authorized the focused review on
`review/m10c-system-authentication` at `e465d14`. The installed journal
verifier admits no stream payload when the result has an acquisition
reason. Confirmed partial results carry a result payload and separate
flags, and their usable LF-terminated stdout already normalizes. Journal
production code retains that contract. The sudoers and SSH lexical
correction rejects raw NUL across comment boundaries, keeps clean comments
outside the declaration projection, and preserves separately framed valid
sudoers siblings after a comment or escaped terminal backslash.
[Correction contract and evidence](docs/M10C_System_Authentication_Parsers.md#m10-c-r1-journal-and-lexical-boundary-review)

The final source suite passed **901 cases in 454.00 s** on CPython
3.14.10. The isolated CPython 3.11.15 installed-wheel suite passed **901
cases in 469.67 s**. Both had zero skips, with all 881 baseline test IDs
retained and 20 added. Ruff, strict mypy, seven installed schemas, eight
frozen checksums, independent canonical encoding, offline lock and
dependency checks, and offline wheel build and reinstall passed. The
44 installed files matched the wheel and source.

Matched replay under network and process-execution denial preserved the
original content and metadata and regenerated normalized 1.0, 1.1 and 1.2
byte for byte against `e465d14`. The 1.3 journal projection matched on
the mixed case. The matched dense 1.3 product stayed byte-identical at
3,504,456 bytes and 710,833 work units. Both full suites requalified the
4,292,312-byte maximum original at 251,972 work units under 1.3. The
derived and original ceilings are the established policies. Effective
configuration and correlation remain downstream work.

## M11-A investigation admission and identity

The [contract and qualification](docs/M11A_Investigation_Contracts_Identity.md)
cover the Python producer and validator. Original verification,
normalized regeneration and analysis 1.0 retain their approved interfaces.
The new consumer admits exact replay only and preserves sample conflicts,
missing fields, source intervals and separate coverage axes. No live
relationships or evaluations have been produced.

### M11-A verification

Kali 2026.4 x86-64, Linux 7.2.15+kali-amd64, private ext4 test parent.
All 901 baseline test IDs were retained with 12 new cases, including
parameterized limits and loops over 19 normalized and 14 investigation
mutations. CPython 3.14.10 source passed 913 tests in 542.21 s with
zero skips. The full isolated CPython 3.11.15 installed-wheel suite
passed 913 in 438.07 s with zero skips when run separately. The
first wheel run overlapped the source suite, passed 912 and
exceeded the unchanged normalization deadline in the historical dense
1.3 schema traversal. The separate rerun of that case took 8.030 s.

The new dense investigation workload used 710,922 replay units and
158,440 investigation units, 4,078 index records and 30,575 references.
End-to-end investigation took 7.340 s on source and 8.889 s on the
separate wheel run. These fixture results provide no guarantee for
every verified original. No ceilings changed on the historical path.

* Ran `python -m pytest -q -s --tb=short -ra` on source and
  `python -I -m pytest -o pythonpath= -q -s --tb=short -ra` with the
  isolated installed wheel and `LINVEST_TEST_EXT_PARENT` set.
* Ruff lint, format and source security rules, strict mypy, eight
  installed schema checks, eight frozen SHA-256 checks and independent
  compact sorted jq comparisons passed. Offline uv lock, locked source
  sync and dependency checks passed. Both environments matched all
  21 applicable package versions. Before qualification, an offline
  interpreter switch replaced the project virtual environment and hit
  a cache miss. Restoring CPython 3.14.10 used locked package downloads.
  Wheel testing used a separate copy of the qualified 3.11 environment.
  The offline build used setuptools 80.9.0
  with `uv build --wheel --offline --no-build-isolation`. Offline wheel
  reinstall and all 47 package member comparisons passed. Wheel SHA-256
  `90d5df823117d7eac31279f0cc01565af91d868e12c62f600ddf18b5c8b1cfc2`.
* A fixed synthetic mixed capture reproduced normalized 1.0–1.3
  byte for byte against `e992fb6`. Python audit hooks denied process
  and socket creation during verification, analysis validation, replay,
  normalization and investigation. Both runtimes agreed on the index.
  An independent file comparison resolved 307 frame, metadata, record,
  field, context and diagnostic citations across 10 artifacts. Input
  contents and metadata were preserved. Storage probes included changed
  pins, path replacement, links, interrupted writes and durability errors.

## M11-A-R1 PID view and aggregate resources

The review baseline could report a sampled process with denied proc self,
missing PID-1 namespace evidence or incompatible host worker PID claims.
Engine 1.1 adds a host PID-view assessment and propagates gaps or conflicts
to process resolution. The index retains separate target namespace
evidence and explicitly leaves host-to-process-worker view binding
unobserved. Network namespace and executable comparisons have their own
compatible, changed and unresolved states. Engine 1.0 products from the
review baseline require regeneration for current admission. See the
[PID-view and resource contract](docs/M11A_Investigation_Contracts_Identity.md#pid-view-review-and-resolution-policy).

The two work balances and deadlines remain as established. The correction
charges one shared PID-view row and each process group's artifact link.
Production-path regressions cover child ceilings, charged reads, inherited
deadlines, exact aggregate records and references, lower policy limits,
exhaustion without retry, short-write cleanup and rejection of truncated
published copies.

On Kali 2026.4 x86-64 with a private ext4 test parent, the sequential
suites retained all 913 baseline test IDs and added 23 cases. CPython
3.14.10 source passed **936 in 479.98 s**. CPython 3.11.15 installed
wheel with source imports disabled passed **936 in 484.24 s**. Both
suites had zero skips. The R1 dense investigate and validate operations
took 8.163 s and 8.213 s on source, and 8.687 s and 8.798 s on the
wheel. Each indexed 4,079 records and 30,607 references.

Ruff lint, format and source security checks, strict mypy, eight installed
schemas, eight frozen checksums, independent canonical encoding and
payload digests passed. Offline lock and dependency checks, setuptools
80.9.0 no-build-isolation wheel build, offline reinstall and comparison
of 47 source, wheel and installed package members passed. Both
interpreter environments matched the 21 applicable locked versions.
Wheel SHA-256
`40c5f5253c7385ca5359aa84f10fc1e7ed1336d70abbd2a3c7ef954d1c5afa1f`.

Under audit-hook network and process denial, normalized 1.0–1.3
regenerated byte for byte against `e992fb6`. Synthetic verification,
replay and analysis validation passed. A genuine engine 1.0 investigation
from `579b100` was rejected by current admission. Both runtimes agreed on
the R1 product and resolved 307 citations independently. Input content
and metadata immutability and storage failure probes passed.

## M11-B relationships, contradictions and coverage

[Correlation 1.0](docs/M11B_Relationships_Contradictions_Coverage.md)
publishes scoped samples and explicitly withheld attribution through a
Python API. Exact byte replay binds the original, normalized 1.3 and
approved investigation identity before construction. The separate
format preserves the historical investigation and other product
semantics. A deterministic reconstruction validates all supplied
correlation relationships, evidence, contradictions and eligibility
records. No detection, effective configuration or authorization logic
is part of this milestone.

The approved dense input and an added matching variant exercise
separate paths. The matching variant repeats one inode across 512
descriptor observations and 640 table observations. The index charges
every logical pair and preserves all alternatives in factored groups.
Resource limits are specific to the aggregate correlation phase. This
phase shares work and a cooperative time limit with identity while
preserving the latter's child ceilings.

### M11-B qualification

Kali Rolling 2026.4, Linux 7.2.15+kali-amd64, x86-64, with private
synthetic cases on ext4. The full suites ran sequentially. All
936 baseline test IDs and their assertions were retained, with 18
new cases.

| Gate | Observed result |
|---|---|
| CPython 3.14.10 source | 954 passed in 509.56 s, zero skips. |
| CPython 3.11.15 isolated installed wheel | 954 passed in 534.43 s, zero skips. Source pythonpath was disabled and imports resolved to site-packages. |
| Static checks | Ruff 0.17.6 lint, format and source security checks, strict mypy 1.20.2 on 42 modules, all nine installed schemas and working-tree whitespace checks passed. |
| Historical compatibility | All eight frozen checksums passed. Normalized 1.0–1.3 and investigation 1.0 regenerated byte for byte against `4fbadbf` on a matched synthetic input. Synthetic original verification, replay and supplied analysis validation passed. |
| Correlation reconstruction | Source and wheel produced identical wire bytes on the matched synthetic input. Independent canonical encoding, payload digest checks and independent resolution of 97 positive citations passed. Audit hooks denied network and process execution during processing. Inputs retained contents, inode, mode and timestamps. |
| Offline distribution | uv 0.11.7 lock, locked sync check and dependency checks passed. Both environments matched all 21 applicable locked package versions. The offline wheel used setuptools 80.9.0 with `--no-build-isolation`. Offline reinstall and byte comparison of 55 source, wheel and installed package members passed. |

The source command used `.venv/bin/python -m pytest -q -s --tb=short -ra`
with a private ext4 test parent. The wheel used the existing qualified
3.11 environment copied to an isolated location. From `/tmp` with
`PYTHONPATH` unset, it ran
`python -I -m pytest -o pythonpath= -q -s --tb=short -ra /home/kali/linvest/tests`.
The first sandboxed run passed 953 cases and failed the historical
Unix-domain socket fixture at bind. The qualifying runs used approved
local execution, which allowed this synthetic fixture to run. The
independent audit-hook gate exercised execution denial on the
evidence-processing path.

Wheel SHA-256
`381b7fa3a7069488e27ff6d6785446973f2271c4ecd7c8edb9aa21d410d17e28`.
The approved dense case preserved 4,079 identity records and 30,607
identity references. The added matching variant charged 328,000
attempted pairs, with 327,680 socket pairs represented by 128 candidate
groups. It emitted 2,839 relationships, four contradictions and 7,022
dependency assessments. Its combined index and product consumed
28,492 records and 111,221 references. The collision preflight rejected
409,600 pairs from a valid original without publishing. Lower-limit
exhaustion and publication interruption and retry passed. Full
per-kind, timing and memory results are in the M11-B specification.

### M11-B-R1 implementation

The correction uses the installed numbered descriptor grammar and preserves
enumeration as its own relationship. Restricted PID samples retain positive
local disagreements as acquisition inconsistencies under the approved identity
view limits. The nine new public cases reproduce both review defects and
validate the corrected behavior. Collection retained all 954 review
baseline test IDs. See the [R1 contract and disposition](docs/M11B_Relationships_Contradictions_Coverage.md#m11-b-r1-review-correction).

### M11-B-R1 qualification

Sequential full tests with private ext4 synthetic cases on Kali 2026.4,
Linux 7.2.15+kali-amd64, x86-64, passed **963 on CPython 3.14.10 source
in 563.14 seconds** and **963 on the isolated CPython 3.11.15 installed
wheel in 573.07 seconds**. Both had zero skips. The source ran
`.venv/bin/python -m pytest -q -s --tb=short -ra`. The wheel ran from
`/tmp` with `PYTHONPATH` unset using
`python -I -m pytest -o pythonpath= -q -s --tb=short -ra /home/kali/linvest/tests`.
Both used approved local execution for the historical Unix-domain socket
fixture. The project environment and lock were retained.

Ruff lint, format and source security, strict mypy on 42 modules, nine
installed schemas, eight frozen checksums and independent canonical
comparisons passed. Normalized 1.0–1.3 and investigation 1.0 regenerated
byte for byte against approved main and the review baseline. Synthetic
verification, replay, supplied analysis validation, 97 independently
resolved correlation citations, execution denial and input immutability
passed. The corrected installed validator rejected the affected review
product. Resource exhaustion and publication interruption, cleanup and
retry passed.

Offline lock, locked sync and dependency checks passed with 21 applicable
locked versions. The wheel built with setuptools 80.9.0 using
`--no-build-isolation` and reinstalled offline in the isolated copy of the
qualified 3.11 environment. All 55 source, wheel and installed files matched.
Wheel SHA-256
`52843cd05d9e9c0c61c52c30ea8399823c2e74da5d68dac6a5e5ea5283d9cd85`.

The approved and matching dense cases each emitted 512 numbered descriptor
relationships and 32 separate enumeration relationships. Both dropped 32
artificial relationships. The matching case retained 327,680 socket pairs
in 128 groups and charged 328,000 total attempted pairs. The 409,600-pair
collision rejected a valid input before publication. The
[R1 workload measurements](docs/M11B_Relationships_Contradictions_Coverage.md#r1-dense-requalification)
record the corrected size, work, timing and capacity on both runtimes.

## M11-C deterministic detection and investigation CLI

The [M11-C specification](docs/M11C_Deterministic_Detection_Findings.md)
describes detection 1.0, thirteen versioned rules, evidence-backed outcomes
and the public `detect` production and validation path. It uses one
reconstruction per operation and retains historical product shapes and
limits. Controlled seeded and benign fixtures exercise lexical,
scope-sensitive and factored candidate predicates. The shared publisher
cleans up a newly created stage if the parent sync fails before rename.

### M11-C qualification

The release qualification used Kali Rolling 2026.4 x86-64, Linux
7.2.15+kali-amd64 and private ext4 cases. The CPython 3.14.10 source
suite passed **971 in 753.15 seconds**. The sequential isolated
CPython 3.11.15 installed-wheel suite passed **971 in 625.22 seconds**.
Both had zero skips. Collection retained 963 baseline test IDs and
added eight cases. Ruff lint, formatting and S rules, strict mypy,
ten installed schemas, eight frozen checksums, offline lock, locked
sync, dependency checks and offline wheel build and reinstall passed.
The 58 package members and 21 applicable locked versions matched.
The fixed synthetic comparison reproduced normalized 1.0–1.3,
investigation 1.0 and correlation 1.0 byte for byte against `9c9c3c0`.
Source and wheel produced identical detection envelopes. Independent
canonical encoding, payload SHA-256 comparison, 4,551 correlation and
2,643 detection reference resolutions, reference replay, analysis
validation and original and derived immutability all passed.

The seeded fixture matched all 13 rules. Its 18 matches comprised six
medium, seven low and five informational findings. The benign fixture
retained a low temporary-build indicator and one informational factored
socket candidate. Both had zero high-severity findings. The dense
matching case scheduled 1,368 evaluations and retained 327,680 logical
pairs in 128 groups with zero expansions. The group-limit rejection
left publication unchanged. The separate dense source run measured
8,811,349 peak traced detection allocation bytes and 81,536 KiB peak
process RSS. See the [capacity and release
qualification](docs/M11C_Deterministic_Detection_Findings.md#capacity-qualification)
for per-rule outcomes, time, work, reference and size measurements.

The ordinary-user installed CLI verified, normalized, evaluated and
validated a `linux-volatile` capture without sudo. Audit hooks denied
network and process execution during offline processing. The five
CLI commands exited 0. Detection recorded 20 scoped negative and 139
withheld evaluations, with zero findings. Exact input contents and
metadata were retained.

### M11-C-R1 review correction

At review baseline `576a70d`, the systemd lexical predicate passed
the public grammar boundary vectors. The mixed process vector reproduced
omitted evaluations for a selected directory that failed before its
executable-link frames were produced. Detection engine 1.1 now retains
one withheld source population per executable rule, anchored to the
verified directory failure and scope. The wire format and resource
ceilings remain unchanged. Review-engine detection products require
regeneration. See the [R1 contract and evidence](docs/M11C_Deterministic_Detection_Findings.md#m11-c-r1-predicate-and-population-review).

The R1 sequential full suites passed **973 with zero skips** on both
runtimes. Source CPython 3.14.10 took 684.16 seconds and isolated
CPython 3.11.15 wheel took 704.95 seconds. All 971 baseline IDs
were retained. Both dense cases retained their evaluation and finding
counts. The matching case preserved 327,680 alternatives in 128 groups
with zero expansions and used at most 359,613 detection work units
through reconstruction. The benign and seeded outcomes matched
the review baseline.

Static, frozen fixture, canonical encoding, offline lock and packaging
gates passed. Historical normalized 1.0–1.3, investigation 1.0 and
correlation 1.0 matched approved main byte for byte. Both runtimes
agreed on R1 detection bytes. Independent citation resolution,
input immutability and reference replay passed.

### M13 implementation and qualification

Report 1.0 reconstructs the complete Detection 1.0 chain once per operation,
resolves citations against the verified original and renders restricted
canonical JSON and investigator Markdown. The new `report` command
publishes the selected format set atomically or validates an existing
case-local report byte for byte. Findings, evaluation outcomes, coverage
gaps and factored candidate groups retain their admitted meanings.
[Report contract and qualification](docs/M13_Investigation_Reporting.md)

M13 began on clean `main` at `0b097ad` and retained all 973 M11-C-R1
test IDs. It added six report regressions covering controlled benign and
seeded cases, hostile presentation and unavailable coverage, atomic
failure and retry, and the two approved dense workloads.

The fixed mixed synthetic case preserved the historical normalized,
investigation, correlation and detection bytes and produced identical
JSON and Markdown on source and wheel. Independent canonical encoding,
historical fixture checksums, synthetic replay, analysis validation and
audit-hook execution denial passed. The installed ordinary-user Kali
ext4 workflow generated and validated both formats with 22 scoped
negatives, 139 withheld evaluations, five complete and two partial
scopes, and zero findings. Original and existing derived inputs were
unchanged. The controlled fixture reports were inspected, including both
sides of the seeded contradictions and the benign evidence-quality lead.

| Qualification | Observed result |
| --- | --- |
| Full CPython 3.14.10 source | 979 passed in 908.98 seconds with zero skips on the serialized rerun. The initial concurrent run hit two upstream cooperative deadlines and passed the other 977 cases. |
| Full isolated CPython 3.11.15 wheel | 979 passed in 870.80 seconds with zero skips. Imports came from the installed wheel outside the checkout with source imports disabled. |
| Static and package checks | Ruff lint, formatting and security rules, strict mypy on 47 modules, 11 installed schemas, eight frozen checksums, the offline lock and reinstall, and 62 source/wheel/installed package-member comparisons passed. |
| Matching report workload | 327,680 logical alternatives in 128 groups and zero pair expansions. Source/wheel generation took 23.75/20.99 seconds including replay. The reporting stage used approximately 2.24 million work units, 34,907 records and 131,865 references. |

M14 is the next qualification gate. It
covers stalled-I/O and deadline behavior, additional storage failure
modes and the named distribution matrix. M12 requires a separately
qualified local findings-only adapter. M16 requires independently
qualified offline presentation and content-handling controls for HTML
and PDF. Both consume validated Report 1.0 semantics.

### M13-R1 reporting boundaries

The review baseline was clean `review/m13-investigation-reporting` at
`79b51df`, with approved main at `0b097ad`. The renderer's empty-position
fallback now conforms to the renderer's ASCII output boundary. Current
admitted findings always have scopes, and matched factored groups always
have eligibility references. Empty populations remain visible through
the evaluation outcome and coverage sections.

The inventory model now charges each materialized planned collector.
The recovered interruption fixture retained three planned collectors and
two attempts. Its unattempted network scopes remained unknown, with
requested selectors and no attempt, observation or artifact. The complete
control and recovered capture both reproduced the zero-finding detection
inventory and enforced the model record boundary. The focused cases
preserve the existing resource ceilings.
[Reporting boundary specification](docs/M13_Investigation_Reporting.md#m13-r1-boundary-corrections)

| M13-R1 qualification | Observed result |
| --- | --- |
| Complete sequential suites | CPython 3.14.10 source passed 982 in 838.41 seconds and CPython 3.11.15 isolated wheel passed 982 in 861.93 seconds. Both had zero skips. All 979 baseline test IDs were preserved. |
| Approved and matching report workloads | Both retained their baseline record and reference counts. The matching workload retained 327,680 socket alternatives in 128 groups with zero expansion. Both formats generated in 20.19 seconds on source and 21.23 seconds on the wheel, including replay. |
| Static, offline packaging and canonical gates | Ruff, strict mypy, 11 installed schemas, eight frozen checksums, 62 package members, the offline lock/build/reinstall and exact historical product comparisons passed. The fixed synthetic reports matched the M13 baseline on both runtimes. |
| Report review and publication | The benign and seeded Markdown retained scoped findings and both sides of each contradiction. Format selection, hostile display, zero findings, withheld populations and atomic publication and cleanup passed. |

Local qualification used Kali x86-64 and ext4.

## M14-A local prequalification

The authorized review branch started from clean `main` at
`cb558882fca660ee0f9e07c868206f61627f4b73`. The implementation consists of
the [specification](docs/M14A_Historical_Replay.md), frozen synthetic corpus,
historical output pins and public-interface tests. Production contracts and
historical fixtures retain their approved versions and contents.

Local runs used Kali Rolling 2026.4, Linux `7.2.15+kali-amd64`, x86-64,
UID 1000 and a private ext4 parent under `/var/tmp`. No approved disposable
VM was available. Source used CPython 3.14.10. The isolated wheel lane used
CPython 3.11.15 from outside the checkout with `PYTHONPATH` unset,
`python -I` and pytest `-o pythonpath=`. Both used pytest 9.2.0,
jsonschema 4.26.0 and referencing 0.37.0. The wheel was built offline
using uv 0.11.7 and the installed setuptools 80.9.0 with
`--no-build-isolation`, then installed offline with `--no-deps --reinstall`
into a temporary copy of the existing compatibility environment. Wheel
SHA-256 was
`5b90773022ec97ed882e9ce855593bfdc1d60f53a8f1ef89a132b7f5cdbc2e2a`.
`uv.lock` SHA-256 was
`2b4e66617d8cd42cec4ebde5a6656f1d14b74dd3e7c5e88225fafea611fb3eec`.

| Check | Observed result |
| --- | --- |
| Historical source archives | All five archived revisions published their selected products against the same mixed original. Normalized 1.3 matched across all five, and Detection 1.0 matched on `0b097ad` and `79b51df`. |
| Public entry points and selected regressions | `pytest -q -ra --tb=short -rP` on the M14-A tests and the targeted node selection in the specification passed 21 on source and 21 on wheel, zero skips. The isolated wheel's `python -I -m linvest verify` also admitted the complete historical fixture. |
| Final validation-only checks | After strengthening the no-publication and file immutability assertions on every validation interface, `pytest -q -ra --tb=short tests/test_m14a.py` passed all three cases on each runtime. Source elapsed 7.56 s at 64,284 KiB maximum RSS. Installed wheel elapsed 7.96 s at 57,160 KiB. |
| Resource measurements | Source elapsed 64.94 s, user 59.98 s, system 1.01 s and maximum RSS 66,968 KiB. Wheel elapsed 73.95 s, user 68.75 s, system 0.95 s and maximum RSS 59,992 KiB. Values come from a monotonic wall timer and Linux `wait4` for the selected pytest invocation. They are single-run measurements, with no aggregate process-tree or performance guarantee. The mixed original uses 34,245 logical file bytes including its manifest. Its nine deterministic output files total 1,150,456 bytes. |
| Historical results | Both runtimes matched all nine size and digest pins and both historical replay payloads. Exactly reconstructed JSON identifiers, Markdown, capture dispositions and scope coverage matched. |
| Independent evidence and immutability | Both lanes walked 2,519 byte-reference occurrences, including 87 detection and 221 correlation evidence rows. All seven contradiction pairs, 14 scope rows and the factored 16-alternative group matched. Original and prior derived file contents, modes, inodes, atime and mtime were preserved. |
| Static and offline package checks | New test Ruff lint and format passed. The existing source-only Ruff security gate passed. `uv --no-cache lock --check --offline`, isolated `uv pip check --offline`, eight historical checksums and `jq -cS .payload analysis.json \| cmp - payload.golden.json` passed. All 62 wheel package members matched checkout and installed bytes. |

The first mixed-case probe matched the historical product bytes but failed
in the new test's independent audit, which assumed that every normalized
source carried an explicit frame reference. The test now walks the documented
raw frame format and checks the normalized binding by frame reference or
metadata offset. The corrected probe passed. No product defect was observed.

The approved Kali VM run is blocked pending availability. The Guardian
review should verify fixture provenance, historical pin authority, raw
frame and reference checks, source and wheel isolation, and the scope of
the immutability assertions. Formal M14-A acceptance awaits that review
and the VM run.

### M14-A-R1 review corrections

R1 started from clean `review/m14a-historical-replay` at
`cd7754822f9fd4f5d9a7c29c3ad27b93ef4873c2`, matching the local
`origin/review/m14a-historical-replay` ref. Local `main` was at
`cb55888`. The changes are limited to the qualification test, specification
and this status record.

| Finding | Disposition and local evidence |
| --- | --- |
| R1-01 | All 2,519 raw-reference occurrences retain the bounds check. Normalized 1.3 and downstream indexes now have independent checks for frame and payload spans, filesystem and parent bindings, observation and diagnostic source association, and evidence roles linked to exact spans. Literal semantic checks cover the seven contradiction pairs, four representative rules and the factored socket group. |
| R1-02 | Both pytest processes asserted and recorded their actual import origins, interpreter paths and environment prefixes. An otherwise isolated wheel test with a deliberately preloaded checkout package was rejected by the installed-origin assertion. All 62 wheel, installed and checkout package members matched, using the wheel recorded above. |
| R1-03 | The eight per-product counts and the aggregate 2,519 occurrences are exact assertions. Both lanes also asserted the same 87 distinct observation IDs in normalized 1.3 and the report observation index. There was no counting discrepancy. |

| Lane | Interpreter and import origin | Focused result |
| --- | --- | --- |
| Source | CPython 3.14.10, `/home/kali/linvest/.venv/bin/python` resolving to `/usr/bin/python3.14`. Linvest loaded from `/home/kali/linvest/src/linvest/__init__.py`. | 3 passed in 6.78 s |
| Installed wheel | CPython 3.11.15, `/tmp/linvest-m14a-py311/bin/python` resolving to the uv-managed 3.11.15 interpreter. Linvest loaded from `/tmp/linvest-m14a-py311/lib/python3.11/site-packages/linvest/__init__.py`. | 3 passed in 7.21 s |

Both runs used the local private ext4 test parent and the explicitly
selected lane commands in the [specification](docs/M14A_Historical_Replay.md).
Both passed with zero skips and all nine historical pins. Ruff lint and
format on the test, the source-only Ruff security gate and
`git diff --check` passed. The frozen corpus, pinned historical outputs,
production source and dependency declarations were verified unchanged.

The maintainer accepted A and A-R1 for integration. The fast-forward
includes `cd77548` and `ed59c3d`. The approved disposable Kali VM run
remains blocked pending availability. The Guardian gate remains open.

## M14-B local prequalification

The verified starting checkout was clean `main` at
`ed59c3d0e834137649886473bba732b8582d4a94`, matching local `origin/main`.
Only the [M14-B specification](docs/M14B_Hostile_Inputs_Offline_Isolation.md),
qualification tests and this status record are in scope. The review branch
is `review/m14b-hostile-inputs-offline-isolation` at the same revision.

Both focused runs used Kali Rolling 2026.4, x86-64 Linux
`7.2.15+kali-amd64`, UID 1000, a 0700 ext4 writer parent under
`/var/tmp/linvest-m14a` and private tmpfs reader directories under `/tmp`.
The cross-mount check exercised the existing ext4-to-tmpfs boundary.
The test environment used pytest 9.2.0, jsonschema 4.26.0, referencing
0.37.0 and Hypothesis 6.170.32. Existing M14-A test fixtures checked
the actual pytest-process origin, executable and environment prefix.

The focused selection and pytest options are listed in the M14-B
specification. The source lane ran first. The wheel lane uses `-I`,
`-o pythonpath=`, an external working directory and no `PYTHONPATH`.
The offline build used uv 0.11.7 and setuptools 80.9.0 with
`--no-build-isolation`, and the wheel was reinstalled with
`--offline --no-deps` in a fresh private copy of the compatibility
environment. Its SHA-256 was
`ee0b8ba58f72e26b3649b108d0745b0038e344590f79dd663655712434ed4852`.
The offline lock and dependency checks passed. All 62 installed, wheel
and checkout package members matched byte for byte. Ruff lint, formatting
and source security checks passed, as did the eight historical fixture
checksums and independent canonical legacy payload comparison.

| Lane | Interpreter and import origin | Focused result |
| --- | --- | --- |
| Source | CPython 3.14.10, `/home/kali/linvest/.venv/bin/python` resolving to `/usr/bin/python3.14`. Linvest loaded from `/home/kali/linvest/src/linvest/__init__.py`. | 138 passed in 103.82 s, zero skips |
| Installed wheel | CPython 3.11.15, `/tmp/linvest-m14b.ERINUn/py311/bin/python` resolving to the uv-managed 3.11.15 interpreter. Linvest loaded from `/tmp/linvest-m14b.ERINUn/py311/lib/python3.11/site-packages/linvest/__init__.py`. | 138 passed in 111.20 s, zero skips |

Each lane matched both historical replay payloads, all nine mixed product
pins and all 2,519 raw reference occurrences. The focused run produced no
test failures and exposed no production defect or contract ambiguity.

The qualification adds 12 cases to the focused selection. The tests reuse
the M14-A frozen corpus, reference replay, output pins and no-atime file
snapshots, the existing report presentation fixture, and the established
audit and publication fault-injection patterns. Existing selected
regressions cover wire limits, filesystem and permission boundaries,
parser degradation, exact replay, supplied-product mutations and atomic
publication.

The CLI cases checked stable diagnostic and exit codes for invalid
originals, unsupported versions, malformed and oversized metadata,
symlink and FIFO rejection, an out-of-range analysis citation, a rehashed
detection with the wrong manifest binding and a modified Markdown file.
The invalid cases published nothing. Original and prior regular-file
bytes, inodes, modes, atime and mtime were preserved. A caught pre-rename
interruption removed the stage. A caught post-rename interruption returned
`publication.visible_sync_unconfirmed` with a complete private format set.
Retry created a fresh handle with the same pinned bytes.

Both lanes recorded zero audited socket or process events after
the two synthetic hook canaries. Activity during imports, native calls
and external renderers is outside this audit. OS-enforced isolation and
restricted-account qualification are blocked by the lack of an approved
disposable lab with those controls. Local runs exercise ordinary-user
access and fault-injected permission denial. M14-A's Kali VM and Guardian
gates remain open. At the M14-B handoff, M14-C through M14-F were deferred.

Independent review should confirm fixture provenance, exact-replay and
diagnostic expectations, preservation before and after publication faults,
wheel import isolation and the audit hook's limits. The branch is ready
for maintainer review. The disposable lab run remains an open gate.

### M14-B-R1 review corrections

R1 started from clean `review/m14b-hostile-inputs-offline-isolation` at
`406f395229def7af961547a86c8b6bedc2271ee2`, matching its local tracking ref.
`main` was at `ed59c3d`. The changes are limited to qualification assertions
and documentation. [M14-B specification](docs/M14B_Hostile_Inputs_Offline_Isolation.md#r1-review-corrections)

| Finding | Correction and local evidence |
| --- | --- |
| R1-01 | The post-rename test independently inspects the visible report before retry. It checks the complete 0700/0600 format set, exact pinned bytes, unchanged prior regular-file snapshots and exact case membership. The retry adds only a distinct complete publication and preserves the first publication's bytes, inode, mode, atime and mtime. The initial CLI result still reports `publication.visible_sync_unconfirmed`. |
| R1-02 | The audit fixture deactivates a registered callback through `finally`, covering registration, canaries, the guarded tests and the final event assertion. An isolated baseline probe reproduced continued denial after setup failed. Corrected lifecycle probes exercise registration and canary failures, body and audit-count assertion failures, and normal completion by issuing only synthetic audit events. |

The same 30 documented pytest selectors ran sequentially on Kali Rolling
2026.4 x86-64, kernel `7.2.15+kali-amd64`, UID 1000, with private ext4
writer cases and tmpfs reader cases. The earlier `/tmp` wheel environment
was unavailable. The R1 wheel was built offline from the baseline's
archived package sources and installed without dependency resolution into
a private copy of the existing CPython 3.11.15 compatibility environment.
Its SHA-256 was
`647ed3cb33854f1c950882504d9def3d0218aed330f3bf63b05b118c53399e56`.
All 62 package members matched checkout, wheel and installed bytes. Ruff
lint, formatting and source security checks, offline lock and wheel
dependency checks, eight historical fixture checksums and the independent
canonical legacy payload comparison passed.

| Lane | Interpreter and verified import origin | Focused result |
| --- | --- | --- |
| Source | CPython 3.14.10, `/home/kali/linvest/.venv/bin/python` resolving to `/usr/bin/python3.14`. Linvest loaded from `/home/kali/linvest/src/linvest/__init__.py`. | 138 passed in 97.03 s, zero skips |
| Installed wheel | CPython 3.11.15, `/tmp/linvest-m14b-r1.7P1Y0X/py311/bin/python` resolving to the uv-managed interpreter. Linvest loaded from `/tmp/linvest-m14b-r1.7P1Y0X/py311/lib/python3.11/site-packages/linvest/__init__.py` under `-I` with pytest `pythonpath` empty, `PYTHONPATH` unset and an external working directory. | 138 passed in 107.77 s, zero skips |

Both lanes matched the nine historical output pins, both legacy replay
payloads and all 2,519 raw reference occurrences. Both recorded zero audited
network or process events in the qualification tests after the canaries.
The separate fixture lifecycle probe passed on both runtimes.

The disposable Kali VM and Guardian gates for M14-A remain open. M14-B's
independently enforced OS isolation and restricted-account gates still
require an approved disposable lab. The corrected report assertions cover
the local injected rename interruption and retry. They establish visibility
and file preservation at the tested checkpoints. Crash durability remains
outside that evidence. The audit hook observes covered CPython events after
installation. Native calls and pre-installation activity remain outside its
coverage. Independent review should verify the before-retry checkpoint and
audit failure cleanup before disposition of both findings.

## M14-C local storage and recovery qualification

The verified baseline was clean `main` at
`bee30498f805a0648eeb5727f002af4751d2090a`, matching the local `origin/main`
ref. The maintainer confirmed M14-B and M14-B-R1 integration and push.
The authorized review branch started at that revision. The
[specification](docs/M14C_Storage_Durability_Recovery.md) defines storage
transitions, command dispositions, synthetic oracles and qualification levels.
The implementation consists of three original-publication test cases and an
extension of the existing M09-A abrupt-exit regression. Qualification uses
the existing M07/M09 storage and recovery tests and M14-A/M14-B-R1
historical replay and publication checks.

| Area | Local evidence |
| --- | --- |
| Checkpoint and explicit recovery | Checkpoint-1 recovery distinguishes committed observations from pending and orphaned files. After checkpoint-2 coordinator exit during a generated transfer, the prior acquisition ID, `primary/0` extent and exact nine `committed` bytes survived. The eleven pending `uncommitted` bytes were excluded and the pending file removed. Recovery, digest verification and repeated recovery returned 1. The open primary scope stayed partial, the secondary and unattempted scopes stayed unknown, and repeated recovery kept the same bundle and digest. M09-B/C fixture cases checked previously closed scopes and committed system evidence without recollection. |
| Deterministic storage errors | The established write, fsync, replacement, ENOSPC, EDQUOT and EIO cases preserved or reopened the expected checkpoint. Error sealing, insufficient space to seal the error, independent candidate-copy failures, residue admission and cleanup, and descriptor cleanup exercised their documented boundaries. |
| Original and derived publication | Original CLI failure before rename returned 7 with `publication.rename_failed`, with the complete private candidate and no new final name. Recovery of that seal returned 1 and published a verified incomplete original with preserved terminal acquisitions. Failure at the source-parent sync returned 7 with `publication.visible_sync_unconfirmed` after destination-parent acknowledgement. Successful publication returned 0 with both acknowledgements. Both visible complete results recovered with `existing_synced`, unchanged bytes and inode identity. Each repeat preserved exact case membership and file snapshots. Existing replay and report fault tests checked the derived boundaries and prior output preservation. Existing abrupt-exit tests checked the orphan before checkpoint replacement and the visible final after rename. |
| Historical compatibility | Both historical reference payloads and all nine mixed output pins matched. Both lanes checked all 2,519 byte-reference occurrences and 87 observation IDs. All eight legacy fixture checksums and the independent canonical encoding matched. Git comparison to the baseline found the frozen corpus, historical tests and specifications, output pins, production package, dependency declarations and blueprint unchanged. |

The tests ran sequentially on Kali Rolling 2026.4, x86-64 Linux
`7.2.15+kali-amd64`, UID 1000, with no process elevation. The writer used
`/var/tmp/linvest-m14a/m14c.mAGD2x`, an owner-only 0700 directory on the
local ext4 root filesystem. The mount reported
`rw,noatime,nodiratime,errors=remount-ro,commit=60`. The private
`/tmp/linvest-m14c.UdCS5M` scratch used tmpfs. Test processes used pytest
9.2.0, jsonschema 4.26.0, referencing 0.37.0 and Hypothesis 6.170.32.
The source lane ran first. Both lanes inherited `LINVEST_TEST_EXT_PARENT`
set to that private ext4 directory, with `PYTHONPATH` unset and
`LINVEST_M14A_LANE` and `LINVEST_M14A_PYTHON` set to their respective
lane and interpreter. The 26 selectors are in the specification.

```sh
cd /home/kali/linvest
set -- $(cat /tmp/linvest-m14c.UdCS5M/nodes)
/home/kali/linvest/.venv/bin/python -m pytest -q -ra -rP --tb=short -p no:cacheprovider --basetemp /tmp/linvest-m14c.UdCS5M/pytest-source "$@"
cd /tmp/linvest-m14c.UdCS5M
set -- $(sed 's|^|/home/kali/linvest/|' /tmp/linvest-m14c.UdCS5M/nodes)
/tmp/linvest-m14c.UdCS5M/py311/bin/python -I -m pytest -o pythonpath= -q -ra -rP --tb=short -p no:cacheprovider --basetemp /tmp/linvest-m14c.UdCS5M/pytest-wheel "$@"
```

| Lane | Interpreter and in-process package provenance | Result |
| --- | --- | --- |
| Source | CPython 3.14.10, `/home/kali/linvest/.venv/bin/python` resolving to `/usr/bin/python3.14`. Import `/home/kali/linvest/src/linvest/__init__.py`. | 66 passed in 57.88 s, zero skips |
| Installed wheel | CPython 3.11.15, `/tmp/linvest-m14c.UdCS5M/py311/bin/python` resolving to the uv-managed interpreter. Import `/tmp/linvest-m14c.UdCS5M/py311/lib/python3.11/site-packages/linvest/__init__.py`. | 66 passed in 59.79 s, zero skips |

The supplemental `test_cli_offline_lifecycle` regression ran sequentially
under the same interpreter, working directory and import settings. It used
the single selector `tests/test_persistence.py::test_cli_offline_lifecycle`
with the same pytest options except `-rP`, and separate `pytest-source-cli`
and `pytest-wheel-cli` scratch base directories. The public CLI returned
130 for a controlled interruption at socket, then 1 for recovery,
verification and repeat recovery. Source passed in 5.52 s and wheel in
4.59 s, with zero skips.

The monotonic wall time, user CPU time, system CPU time and Linux `wait4`
maximum RSS were 58.52 s, 47.49 s, 2.06 s and 71,480 KiB on source, and
60.41 s, 49.66 s, 2.02 s and 62,192 KiB on wheel. These are single
invocations with no simultaneous process-tree RSS or storage latency
measurement. The first harness invocation stopped before pytest because
`/usr/bin/time` was unavailable. The recorded runs used the `wait4` harness.

The wheel was the prior M14-B-R1 offline artifact,
`linvest-0.1.0-py3-none-any.whl` with SHA-256
`647ed3cb33854f1c950882504d9def3d0218aed330f3bf63b05b118c53399e56`.
It was reinstalled in a private copy of the CPython 3.11.15 compatibility
environment with `uv --no-cache pip install --offline --no-deps --reinstall`.
All 62 archive, installed and checkout package members matched byte for byte.
`uv --no-cache lock --check --offline` and the wheel dependency check passed.
Ruff lint and format on both test files, the existing source security lint
and `git diff --check` passed.

The local runs exercised injected failures, ordinary kernel-observed process
exit, and actual synchronization acknowledgements on the stated ext4
configuration. Actual exhaustion, enforced quotas, device-level faults,
virtual storage durability after VM interruption, and physical power-loss
durability are blocked pending approved disposable environments. The
M14-A Guardian and VM gates and M14-B OS-isolation and restricted-account
gates remain open. No production defect or contract ambiguity was observed
in these cases.

Independent review should check the pre-recovery snapshot for all three
original publication boundaries, the checkpoint-2 byte and coverage oracle,
the provenance of the historical and installed inputs, and the limits of the
local sync evidence. Maintainer disposition and approved lab qualification
are the next actions. M14-D through M14-F remain deferred.

### M14-C-R1 review corrections

R1 started from a clean index and working tree on
`review/m14c-storage-durability-recovery` at
`ab85191e755b1fdbe15142e8aca3e66781b75210`, matching its local upstream.
`main` was at `bee3049`.

- R1-01 asserts exactly four unique coverage rows for the generated fixture,
  including both unattempted dependent scopes. The committed bytes,
  acquisition identity and incomplete recovery assertions still pass.
- R1-02 snapshots the manifest and committed raw file with no-atime reads
  before and after repeat recovery. Their bytes, inode, mode, atime and
  mtime match. Only the expected bundle and members are present, and the
  bundle directory inode, ID and digest are preserved.

The [R1 selection](docs/M14C_Storage_Durability_Recovery.md#r1-review-corrections)
ran sequentially as UID 1000 on the established private ext4 parent
`/var/tmp/linvest-m14a/m14c.mAGD2x`. The mount reported
`rw,noatime,nodiratime,errors=remount-ro,commit=60`. Both lanes used
`-q -ra -rP --tb=short -p no:cacheprovider`, separate `--basetemp`
directories under `/tmp/linvest-m14c-r1.93xTJy` and the existing M14-A
provenance variables. Source ran `python -m pytest` from the checkout.
Wheel ran `python -I -m pytest -o pythonpath=` from the private scratch
directory with absolute selectors and `PYTHONPATH` unset.

| Lane | Verified pytest import | Result |
| --- | --- | --- |
| CPython 3.14.10 source, `.venv/bin/python` | `/home/kali/linvest/src/linvest/__init__.py` | 4 passed in 4.07 s, zero skips |
| CPython 3.11.15 wheel, `/tmp/linvest-m14c.UdCS5M/py311/bin/python` | `/tmp/linvest-m14c.UdCS5M/py311/lib/python3.11/site-packages/linvest/__init__.py` | 4 passed in 3.36 s, zero skips |

R1 reused the prior wheel and isolated environment. All 62 package
members matched the wheel, installation and checkout. Ruff lint and
format checks and `git diff --check` passed. The original 66-plus-1
results remain historical run evidence.

The corrections are ready for maintainer review. Real storage exhaustion,
enforced quotas, device faults, VM interruption and physical power loss
remain open formal gates, along with the M14-A Guardian and VM and M14-B
OS-isolation and restricted-account requirements.

## M14-D local resource and deadline qualification

The verified starting branch was clean `main` at
`41743b67b25e92c7cbe7232bfdcab3677ef34b7b`, matching local `origin/main`.
The authorized review branch started at that revision. The qualification
adds a two-case synthetic CLI workload and a bounded worker descriptor
test, and strengthens the inherited worker rlimit assertions.
[Specification and acceptance criteria](docs/M14D_Resource_Pressure_Concurrency_Deadlines.md)

The writer cases used the owner-only ext4 parent
`/var/tmp/linvest-m14a/m14d.WxHiXG`, with
`rw,noatime,nodiratime,errors=remount-ro,commit=60`. Scratch was private
tmpfs at `/tmp/linvest-m14d.CilKLP`. The host ran Kali Rolling 2026.4,
Linux `7.2.15+kali-amd64`, x86-64, UID 1000, with 4 KiB pages, four
available logical CPUs and 16,252,232 KiB RAM. The pre-run checks observed
about 10.3 million KiB available RAM, 171,931,560 KiB free on ext4 and
7,846,252 KiB on tmpfs. The session cgroup reported `cpu.max=max 100000`
and `memory.max=max`. Load and cache state were uncontrolled. The test
host had no external target or real evidence input.

The existing isolated environment was reused with the offline wheel
`/tmp/linvest-m14b-r1.7P1Y0X/dist/linvest-0.1.0-py3-none-any.whl`,
SHA-256 `647ed3cb33854f1c950882504d9def3d0218aed330f3bf63b05b118c53399e56`.
An isolated Python comparison checked the full `linvest/` package file
sets and matched all 62 archive, installed and checkout members byte
for byte. `uv --no-cache pip check --python /tmp/linvest-m14c.UdCS5M/py311/bin/python`
and `uv --no-cache lock --check --offline` passed. All eight fixture
checksums and `jq -cS .payload analysis.json | cmp - payload.golden.json`
passed from `tests/fixtures`.

The selector file contains the list in the specification. The two lane
commands ran sequentially with `PYTHONPATH` unset and these settings.

```sh
repo=/home/kali/linvest
scratch=/tmp/linvest-m14d.CilKLP
export LINVEST_TEST_EXT_PARENT=/var/tmp/linvest-m14a/m14d.WxHiXG
export TMPDIR="$scratch"
unset PYTHONPATH
cd "$repo"
export LINVEST_M14A_LANE=source
export LINVEST_M14A_PYTHON="$repo/.venv/bin/python"
set -- $(cat "$scratch/nodes")
"$LINVEST_M14A_PYTHON" -m pytest -q -ra -rP --tb=short -p no:cacheprovider --basetemp "$scratch/pytest-source" "$@"
"$LINVEST_M14A_PYTHON" -m pytest -q -ra -rP --tb=short -p no:cacheprovider --basetemp "$scratch/pytest-source-limit-recheck" 'tests/test_supervision.py::test_peer[limits-resource_limit-False]'
cd "$scratch"
export LINVEST_M14A_LANE=wheel
export LINVEST_M14A_PYTHON=/tmp/linvest-m14c.UdCS5M/py311/bin/python
set -- $(sed "s|^|$repo/|" "$scratch/nodes")
"$LINVEST_M14A_PYTHON" -I -m pytest -o pythonpath= -q -ra -rP --tb=short -p no:cacheprovider --basetemp "$scratch/pytest-wheel" "$@"
```

The source process imported `/home/kali/linvest/src/linvest/__init__.py`
with CPython 3.14.10 from `.venv/bin/python` (target
`/usr/bin/python3.14`). Its focused run recorded 162 passes, one failure,
and zero skips in 155.88 s. The new test peer's rlimit oracle used the
single-argument form of `min` when both inherited limits were unlimited,
so the peer failed before the intended allocation refusal. The corrected
selector passed in 0.49 s. The 163 source cases passed across those two
invocations.

The wheel process ran CPython 3.11.15 under `-I` from
`/tmp/linvest-m14c.UdCS5M/py311/bin/python`, resolving to the uv-managed
interpreter. It imported
`/tmp/linvest-m14c.UdCS5M/py311/lib/python3.11/site-packages/linvest/__init__.py`.
The focused wheel lane passed all 163 cases in 163.30 s with zero skips.

| Area | Local evidence |
| --- | --- |
| Byte, row, reference, work and descriptor pressure | Exact and one-below fixtures exercised reader charges, derived ledgers, streaming entries and historical work, and the reference logical boundary. AS refusal and real worker `EMFILE` returned `resource_limit`. Injected selector `EMFILE` reaped the worker. Candidate and normalization failures preserved original and prior products. The 99-byte retained-plus-pending dedup boundary stayed distinct from the published copy. |
| Independent cases and same-case contention | Both concurrent collectors published synced 82-byte logical and physical closures with 34-byte pending peaks and their individually recorded 82/83-byte ceilings. Bundle, capture, investigation, attempt and analysis identities were distinct. The three local artifact labels resolved through their own attempt and capture. Public verification and replay validation passed. Cross-case analysis returned `analysis.binding`. The reused same-case checks rejected a busy transaction, admitted one rename winner and preserved the occupied destination. |
| Cooperative deadlines and cancellation | The worker checks covered delayed completion, interrupted launch, cancellation during IPC, partial frames, ignored TERM, retained protocol pipes and trusted same-group descendant kill. Near-deadline worker completion survived the separate cleanup allowance when the shared run budget remained. Run expiry rejected with `limit.time` and failed cleanup with `supervisor.unresolved`. Injection on both sides of checkpoint replacement checked which scope claims and bytes survived. Derived expiry rejected before rename or reported the documented post-rename state, including `publication.synced_deadline` after acknowledged sync. |
| Evidence and publication | The new pressure/cancellation cases returned 3/`limit.logical` and 130/`interrupted`. Explicit recovery added only the expected original per case, with 65 and 31 bytes respectively. The rejected calls added no final name or derived output. Existing bundles and analyses kept their bytes, inode, mode, atime and mtime. Reused report and original publication/recovery checks covered prior output preservation at fault boundaries. |
| Compatibility | Both legacy replay payloads, nine mixed output pins, all 2,519 evidence reference occurrences and 87 distinct observations were verified. The frozen fixtures, historical tests and pins, production package, dependency declarations and decision register match the starting revision. |

For the reference workload, the measurements begin at the collect call
after imports and end on its return. Verification, replay and recovery
are outside the measurements. CPU columns show user/system seconds.
RSS is in KiB. The largest child high-water is a kernel rusage value
across already reaped workers. Per-process values in the last column
are individual sampled maxima (coordinators first) and may come from
different scans. Aggregate is the maximum per-scan sum of the covered
processes, with shared pages potentially counted multiple times.

| Lane and workload | Elapsed s | Coordinator CPU | Reaped worker CPU | Coordinator / largest worker high-water | Accepted scans / largest sampled population / scan duration max ms | Aggregate sampled RSS | Individual sampled maxima |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Source sequential 1 | 0.964017 | 0.2120/0.0034 | 0.5782/0.0436 | 66,476 / 35,628 | 88 / 2 / 3.396 | 67,344 | 35,972 / 31,448, 31,440, 31,384 |
| Source sequential 2 | 1.268451 | 0.2022/0.0190 | 0.6595/0.0462 | 66,604 / 35,472 | 103 / 2 / 5.190 | 67,264 | 35,900 / 31,436, 31,420, 31,396 |
| Source concurrent 2, overlap 1.398155 s | 1.398959, 1.468972 | 0.2289/0.0135, 0.2169/0.0102 | 0.6688/0.0782, 0.6987/0.0610 | 66,604 / 35,468 and 66,604 / 35,436 | 95 / 4 / 6.419 | 134,528 | 35,888, 35,940 / 31,368, 31,300, 31,388, 31,372, 31,412, 31,356 |
| Wheel sequential 1 | 0.961680 | 0.1724/0.0121 | 0.5476/0.0789 | 56,376 / 32,552 | 82 / 2 / 2.639 | 61,196 | 32,800 / 28,436, 28,428, 28,416 |
| Wheel sequential 2 | 1.022654 | 0.1833/0.0096 | 0.5607/0.0708 | 56,376 / 32,472 | 83 / 2 / 3.434 | 61,236 | 32,764 / 28,488, 28,520, 28,268 |
| Wheel concurrent 2, overlap 1.370657 s | 1.382117, 1.370657 | 0.2394/0.0043, 0.2307/0.0147 | 0.6209/0.0753, 0.6372/0.0579 | 56,376 / 32,472 and 56,376 / 32,324 | 98 / 4 / 8.996 | 122,256 | 32,852, 32,760 / 28,408, 28,444, 28,560, 28,212, 28,336, 28,364 |

The sampler slept 10 ms between scans. Accepted scans checked coordinator
and direct worker membership under procfs. Scan durations above are the
largest successful scan per batch, including scans that the overlap filter
later excluded. Samples can miss short-lived peaks. Synchronous I/O can
exceed a cooperative deadline.

The sequential streaming cases sent 128 KiB and 4 MiB. The coordinator's
Python allocation peaks for direct admission were 34,874 and 39,220 bytes
on source and 51,457 and 58,188 bytes on wheel. For supervised streaming
they were 61,550 and 61,327 bytes on source and 76,549 and 73,894 bytes on
wheel. These are `tracemalloc` peaks for the existing test intervals,
described separately from the sampled tree RSS.

Ruff lint and formatting for the three changed tests, source-only Ruff
security lint, and `git diff --check` passed. The full diff is qualification
tests and documentation. The source test-peer oracle was the only failure.
No production defect or contract ambiguity surfaced in the exercised cases.

M14-A Guardian and disposable Kali VM runs, M14-B OS-enforced isolation
and restricted-account runs, and M14-C actual exhaustion, quota, device
fault, VM interruption and physical power-loss tests are still open pending
approved labs and reviewer availability. Real stalled kernel I/O and
target-platform resource behavior remain open. The concurrent measurement
covers two small reference captures. Concurrent derived execution, denser
workloads and worst-case process-tree peaks remain unqualified.
M14-E and later are deferred.

Independent review should check the inherited rlimit and descriptor
oracles, overlap and procfs membership, capture-scoped bindings and
before/after preservation, cooperative checkpoint ordering, and both
interpreter origins. Maintainer review is the next action.

### M14-D-R1 immediate preservation

R1 started on clean `review/m14d-resource-pressure-concurrency-deadlines`
at `f5658564b1aa439b5f33c16e230837a0f5bf0f81`, matching the local
upstream. `main` resolved to `41743b6`.

R1-01 is addressed in `test_independent_invocations`. It compares exact
membership and no-atime regular-file snapshots of both cases immediately
after `analysis.binding`, including the newly published originals and
replays. Each collect rejection has its own before-call and pre-recovery
checkpoint. `limit.logical` (exit 3) and `interrupted` (exit 130) both
return `unconfirmed`. The only new membership is one private stage with
its checkpoint, expected raw objects and empty temporary directory. Each
recovery publishes one verified incomplete original with the previously
committed acquisition descriptors and exactly 65 or 31 bytes,
respectively. It preserves all prior originals and analyses, including
the first recovered original during the subsequent cancellation scenario.
File snapshots compare bytes, inode, mode, atime and mtime.
[Specification](docs/M14D_Resource_Pressure_Concurrency_Deadlines.md#r1-01--immediate-preservation-at-rejection-boundaries)

The test runs used UID 1000 and a 0700 ext4 parent
`/var/tmp/linvest-m14a/m14d-r1.e6ZXc9` with
`rw,noatime,nodiratime,errors=remount-ro,commit=60`. Private tmpfs
scratch was `/tmp/linvest-m14d-r1.MSHNcR`. The original verified wheel
and compatibility environment were reused. The SHA-256 remained
`647ed3cb33854f1c950882504d9def3d0218aed330f3bf63b05b118c53399e56`.
An isolated comparison matched all 62 wheel, installed and checkout
package files byte for byte, and the wheel dependency check passed.

`r1-nodes` lists the three R1 selectors. `nodes` matches the original
163-case focused selection. The commands ran in the order shown.

```sh
repo=/home/kali/linvest
scratch=/tmp/linvest-m14d-r1.MSHNcR
export LINVEST_TEST_EXT_PARENT=/var/tmp/linvest-m14a/m14d-r1.e6ZXc9
export TMPDIR="$scratch"
unset PYTHONPATH
cd "$repo"
export LINVEST_M14A_LANE=source
export LINVEST_M14A_PYTHON="$repo/.venv/bin/python"
set -- $(cat "$scratch/r1-nodes")
"$LINVEST_M14A_PYTHON" -m pytest -q -ra -rP --tb=short -p no:cacheprovider --basetemp "$scratch/pytest-source-r1-nodes" "$@"
set -- $(cat "$scratch/nodes")
"$LINVEST_M14A_PYTHON" -m pytest -q -ra -rP --tb=short -p no:cacheprovider --basetemp "$scratch/pytest-source-nodes" "$@"
cd "$scratch"
export LINVEST_M14A_LANE=wheel
export LINVEST_M14A_PYTHON=/tmp/linvest-m14c.UdCS5M/py311/bin/python
set -- $(sed "s|^|$repo/|" r1-nodes)
"$LINVEST_M14A_PYTHON" -I -m pytest -o pythonpath= -q -ra -rP --tb=short -p no:cacheprovider --basetemp "$scratch/pytest-wheel-r1-nodes" "$@"
```

| Run | In-process import provenance | Result |
| --- | --- | --- |
| CPython 3.14.10 source, R1 selectors | `/home/kali/linvest/src/linvest/__init__.py`, interpreter target `/usr/bin/python3.14` | 3 passed in 8.62 s |
| CPython 3.14.10 source, full focused selection | Same verified checkout import and interpreter | 163 passed in 167.58 s in one invocation |
| CPython 3.11.15 isolated wheel, R1 selectors | `/tmp/linvest-m14c.UdCS5M/py311/lib/python3.11/site-packages/linvest/__init__.py`, uv-managed interpreter | 3 passed in 7.54 s |

All three runs had zero skips. The full focused source run passed both
legacy payloads, nine pinned outputs, 2,519 evidence reference occurrences
and 87 observations. The two R1 runs measured 1.475 and 1.307 seconds of
overlap on source and wheel, respectively. The full focused source run
measured 1.411 seconds. Detailed captures are in `source-r1.log`,
`source-full.log` and `wheel-r1.log` under the private scratch path.
The original qualification measurements remain the earlier run record.

Ruff lint, formatting, source security lint and `git diff --check`
passed. All eight frozen fixture checksums and the independent legacy
payload encoding matched. The diff covers test assertions and the two
qualification records. R1 is ready for maintainer review. The existing
Guardian, disposable Kali VM, OS isolation, restricted-account, real-storage
and stalled-kernel-I/O gates remain open.
