# M09-B live Linux collection

`linvest collect --live --case CASE` selects the installed **linux-volatile 1.0** profile. It publishes original evidence with seven requested scopes. Verification reports byte integrity, live profile consistency and the coverage of each verified scope. A trusted digest can bind a verifier to a particular manifest. Local kernel observations can still be incomplete, misleading or mutually inconsistent.

## Operator workflow

Select an existing, operator-owned 0700 case directory on local ext4 outside the checkout. Keep the case, staging directory, manifest and derived copies private. Raw socket endpoints, UNIX socket paths, boot and namespace identifiers, numeric identities, process names, executable references and mount options can identify a host or its workloads. The summary prints coordinator metadata. The verification summary includes scope IDs, disposition and stable reasons. Both commands support human and JSON output and the existing configuration precedence and lower limits.

```sh
linvest collect --live --case "$CASE" --format json
linvest verify "$CASE/bundles/$BUNDLE_ID" --manifest-sha256 "$DIGEST" --format json
linvest recover --case "$CASE" "$TRANSACTION" --format json
```

Use the bundle and transaction identifiers from collection. A separately retained manifest digest supplies the reference for verification. Ctrl-C returns 130 when the coordinator handles an interruption during acquisition. Explicit recovery can publish an incomplete original and return 1. Repeated recovery revalidates an existing publication. For a repeatable interruption just after the durable start of the network attempt, add `--interrupt-at live-net`. Plain collect returns 6. Synthetic collect and reference replay retain their existing entry points. Live replay and the CLI analysis path return 4 with `unsupported.live_replay` or `unsupported.live_analysis`. Parsing, joins and findings require the later M10 and M11 contracts.

## Registry and source inventory

All three collectors are version **1.0.0**, use worker protocol 2 and produce `linvest.linux-observations` format **1**. The coordinator dispatches them serially in the following order. Each has an empty required and optional collector dependency list. Losing host identity leaves the independent process and network attempts eligible. The installed interpreter, package, Linux x86-64 system interface, procfs and persistent writer are the operational dependencies. Individual unavailable source interfaces produce scoped gaps. There are no utility adapters.

| Slot and collector | Requested selectors | Original inputs and sampling policy |
|---|---|---|
| `live-host` · `linux.host` | `context`, the 15 named observations below | One host-worker view at acquisition time |
| `live-process` · `linux.process` | `visible`, numeric entries visible in the mounted procfs directory | Up to 32 PID entries, in directory order, grouped eight per artifact. For each pinned PID directory, read `stat` before and after, `comm`, `status`, the `exe` link before and after, `ns/pid`, `ns/net` before and after, and `ns/mnt`. Enumerate up to 16 numeric entries in `fd` and inspect their link text. |
| `live-net` · `linux.network` | Five independent scopes, `tcp`, `tcp6`, `udp`, `udp6`, `unix` | For each table, read the network worker's `ns/net` link and `net/TABLE` through its own pinned numeric proc directory. Preserve table bytes, including the header. |

| Host frame name | Source and encoding |
|---|---|
| `kernel.release`, `boot.id`, `uptime` | Exact bytes from `/proc/sys/kernel/osrelease`, `/proc/sys/kernel/random/boot_id` and `/proc/uptime`, respectively |
| `kernel.arch` | Filesystem-encoded machine field from uname |
| `os-release` | Vendor file `/usr/lib/os-release` on the admitted root mount. This selector excludes local overrides and links. |
| `worker.pid`, `worker.euid` | Decimal ASCII encoding of getpid and geteuid |
| `worker.status` | Worker proc status bytes, including available UID, GID and capability fields |
| `proc.pid1.ns.pid`, `proc.self` | Literal targets of `/proc/1/ns/pid` and `/proc/self` in this mount |
| `proc.mountinfo`, `proc.flags` | Exact complete lines selected by the mount-point field `/proc` from the worker's mountinfo, subject to the recorded byte ceiling. Decimal ASCII encoding of fstatvfs flags on the pinned proc root. |
| `worker.ns.pid`, `worker.ns.net`, `worker.ns.mnt` | Literal targets of the host worker's PID, network and mount namespace links |

Process status and stat bytes preserve the numeric IDs, parent, state and start ticks as supplied by the kernel. Socket table columns remain available for later interpretation of endpoints, state, inode and UID where the interface provides them. A kernel table that opens and reads successfully may still contain variant or malformed rows. Structural checks in M09-B cover frame grammar, identity probes and table header markers. Full row, distribution and status parsing belongs to M10.

## Source access and supervision

Only supervised workers acquire live-source bytes. At planning time the coordinator reads its own effective UID and clocks, assigns case, capture and attempt identities and creates a fresh case-local host token. This token carries no measured machine identity and supplies no cross-case join. The original plan records unknown boot ID, namespace IDs and capabilities. The durable attempt-start checkpoint precedes worker execution.

The worker pins a no-follow `/proc` directory, checks procfs filesystem magic, reads the `self` link as a numeric name and opens its own numeric directory and FD directory. Descendant opens use Linux openat2 with beneath, no-symlink and no-cross-mount resolution. A permitted link observation pins the final link itself with O_PATH and O_NOFOLLOW and reads its text through the pin. An ordinary file read first pins and type-checks the inode. The only FD-target reopen uses the worker's own still-open pin through its own pinned proc FD directory. The reopened device and inode must agree. Regular source reads use bounded chunks, EOF or a one-byte lookahead and retain an observed prefix on a later read error. Eight interrupted reads may be retried. Reported file size supplies no EOF assumption. The vendor file also requires an ext-family root filesystem and the fixed component path on that mount.

Source selection excludes cmdline, environments, memory, executable contents, descriptor-referenced files, hardware IDs, credential stores and private keys. A non-socket FD contributes its descriptor number and a successful zero-length filtered observation. Its path is discarded. Acquisition performs no namespace entry, network probes, DNS, packet capture or host configuration changes. Reads can consume CPU, trigger audit or access-time events, affect caches and add the workers themselves to a process view.

The network namespace link and table lookup both use the pinned numeric directory of the executing network worker. Procfs resolves `self` in the mount's PID numbering. The table lookup uses that task's network namespace, which the trusted, single-threaded worker retains throughout acquisition. This guarantee depends on the installed worker and a functioning kernel. A missing or malformed link limits namespace attribution even if the table is readable. If the table is unavailable, any namespace failure remains in the scope reasons. The host worker's namespace record supplies separate context. A link number may be reused after a namespace ends. The link read and table read have distinct intervals, and socket membership and state may change during a table read. [Linux proc network lookup](https://github.com/torvalds/linux/blob/master/fs/proc/proc_net.c) · [Linux namespace switching](https://github.com/torvalds/linux/blob/master/kernel/nsproxy.c)

M08 controls the isolated installed interpreter, cwd, environment, descriptor inheritance, cancellation, wall deadlines, group termination and reap. Workers receive their slot, attempt ID and private output pipe. The coordinator owns store descriptors and all publication names. Worker ceilings include two CPU seconds, 256 MiB virtual address space, 32 open descriptors, zero core size and zero regular-file growth. Same-UID access, stalled kernel I/O and descendants escaping the process group remain containment limits. [Worker contract](M08_Supervision.md)

## Framing, time and identity

Each artifact starts with the seven ASCII bytes `LINVOBS` and byte `01` hexadecimal. Records continue until the artifact ends. All integers are unsigned big-endian. Each header contains a 16-bit source-name length, 8-bit reason index, 32-bit payload length, two 64-bit Unix wall-clock nanosecond endpoints and two 64-bit local monotonic nanosecond endpoints. The next bytes are the bounded ASCII name and exactly the declared payload. The reason index, starting at zero, selects success, permission_denied, source_absent, unsupported_source, read_error, source_changed, byte_limit, record_limit, malformed_input or field_unknown. The positive-length source payload is addressable directly through `Snapshot.resolve(artifact_id, offset, length)`. The versioned decoder exposes offsets for every record, including zero-length observations.

The envelope carries collector-created names, measurement times, diagnostics and enumeration lists. File bytes and admitted link text retain their original spelling independently of that metadata. Enumerations use unique numeric entry spellings joined with LF. Each process batch repeats the same framed PID list, including its reason and original UTC and monotonic intervals. The recorded enumeration digest continues to hash the list payload. Admission, public verification and recovery also compare the full repeated record. `PID/directory` records a failure to open a selected directory. Other per-PID names are `stat.before`, `ns.pid`, `ns.net`, `ns.mnt`, `comm`, `status`, `exe`, `fd.entries`, `fd.NUMBER`, `net.after`, `exe.after` and `stat.after`. The descriptor source locator names the scope and zero-based batch. Its method is `kernel_interface`, completeness describes the finished envelope, and sensitivity is `restricted`. Inner records retain source errors and truncation.

The coordinator validates each worker claim against the received envelope before authorizing admission. The host artifact's checkpoint also publishes the validated boot and namespace fields and effective capability bits (`cap-N`) projected from its payloads. Capabilities require a readable effective mask and agreement between the worker's reported effective UID and the coordinator's UID. Missing or malformed identity stays null. Raw observations remain available even if projection fails. Recovery derives the permitted context from the admitted host claim, then checks that claim against the committed bytes before cleanup. Interrupted transfers confer no identity or observed extent.

Coordinator UTC endpoints use local realtime. Capture duration uses monotonic time from transaction entry through acquisition sealing. The attempt duration spans the start checkpoint, dispatch and cleanup until terminal recording. Each worker record separately brackets its operation. The interval for a failed directory open includes the open attempt. Monotonic order is checked within an envelope. UTC can step backwards. Nanosecond representation describes units, and clock accuracy and synchronization remain unknown.

A pinned process directory and matching pre/post stat PID and start ticks support continuity of that directory during the interval. The identity check reads the state and numeric prefix through field 22 after the closing parenthesis of comm. A mismatch, missing start field, or observed change in executable or network namespace qualifies the batch. The mount's PID numbering, process namespace link, worker namespace and NSpid fields describe different aspects of identity. Preserve their source and interval when interpreting them. Matching endpoints can miss intervening transitions. File reads, descriptor enumeration, link reads and network table acquisition are separate operations. A socket FD can outlive a change of process network namespace. Reuse of PIDs, FD numbers and namespace-local socket inodes precludes a definitive ownership inference from a numeric match.

The decoder checks fixed source names and order, source-specific lengths, generated scalar and enumeration grammar, admissible per-source reasons, and monotonic intervals. UTC endpoints can reverse. An impossible length, generated name, reason/payload combination or non-socket target in an FD record invalidates the envelope. Malformed proc content within the source policy, such as an invalid stat identity, namespace target, socket-prefixed link or table header, retains its observed bytes and limits coverage. An empty readable enumeration and a filtered non-socket descriptor are valid. Empty values where a source identity or content is expected limit coverage. A prefix retained after a file read error retains that reason. Full table rows and proc status semantics belong to M10.

M09-B-R1 retains envelope version 1, the evidence schema, fixed batch indexing and the installed profile version. Tightened conformance checks can reject previously accepted envelopes or claim sets that use impossible source metadata, repeat a different enumeration interval or omit limitations now derived from malformed or empty observations. The verification output adds a live-profile field.

## Admission, coverage and recovery limits

| Boundary | Effective profile ceiling and rationale |
|---|---|
| Source reads | 8 KiB for a small file, 256 B for comm, 128 KiB per network table, 4,095 B for an executable or socket-prefixed FD link, and 49 B for a namespace link. Mount selection inspects up to 128 KiB of input and retains up to 8 KiB of selected lines. Namespace and socket IDs are bounded decimal values. [Linux namespace link implementation](https://github.com/torvalds/linux/blob/master/fs/proc/namespaces.c) |
| Enumeration | Inspect up to 512 directory entries per enumeration, with one lookahead to detect overflow. Select up to 32 PIDs and 16 FDs per PID. Resource limits apply regardless of effective UID. |
| Batch | At most eight selected PIDs and 217 framed records. Each record incurs a 39 B header plus its source name. The largest process record is 8,253 B with a 10-digit PID, and the largest network record is 131,115 B. A synthetic maximum with independently bounded inputs reaches 804,817 B including the envelope header. Construction retains at most 512 KiB of framed batch content and inspects at most one additional bounded PID group before rejecting overflow. The encoder checks size and record count before serializing. Host has one batch, process at most four, network at most one per table. |
| Attempt and run | Five artifact descriptors, eleven manifest attempt/scope/artifact rows and 2 MiB per attempt are outer guards. The source grammar imposes tighter slot-specific limits. The run admits at most 893 framed records and 2,823,168 logical bytes, with operator limits able to reduce admission. |
| Transport and execution | 1,024 B metadata and 16 KiB data frames. Five seconds and 65,536 work units per dispatch, within the inherited 10 s and 131,072-unit default run budget. Lower configuration ceilings still apply. |
| Verification | Admission hashes incrementally and holds one bounded live envelope for content validation. The offline verifier can retain the bounded unique closure. At the profile maximum the logical evidence is under 2.7 MiB, plus Python and verification overhead. Separate publication copies and staging need additional disk capacity. |

The coordinator checkpoints each whole artifact and each independent scope closure. It also checkpoints plan creation, attempt start, terminal outcome and final seal. The host context and its evidence advance together. Byte, record, entry, work, physical and logical checks continue to apply before publication. File and directory synchronization, the post-install authorization deadline, investigation-budgeted checkpoint replacement and no-replace publication follow M09-A-R1. The recovery validator checks the recorded plan, order, identities, allowed dynamic context, historical ceilings, scope progress, digest closure and live frame claims. Current recovery budgets bound traversal, validation, residue and candidate publication. Recovery dispatches no collector. Historical clock accuracy, prior kernel state and source truthfulness cannot be recreated by opening today's host. [Streaming and checkpoint contract](M09A_Acquisition_Infrastructure.md)

When a process batch would exceed 512 KiB, the worker stops the process selector with `byte_limit` before encoding that batch. The unadmitted batch contributes no extent, and earlier committed batches retain their bytes and observed PID counts. An unexpected access or resource failure between batches uses its specific terminal reason. An open selector with committed evidence remains partial. A failure before any admitted extent leaves coverage unknown. A successful scope-close message still requires every selected entry to belong to an admitted batch. Timeout, cancellation and malformed protocol follow their respective supervisor or recovery paths.

| Outcome | Interpretation for this profile |
|---|---|
| Complete selector | All requested acquisitions finished within the visible selector. A completed empty directory records the inspected selector and zero members. The visibility of other namespaces and hidden processes remains unknown. |
| Partial selector | Some observations survived. Individual records and the scope identify denied or missing sources, byte or enumeration ceilings, changes, invalid input or unknown identity. A completed execution can have partial coverage. |
| Unavailable selector | The worker established a reason for zero inspected extent, for example permission_denied or source_absent. A missing table provides no evidence for the absence of sockets. |
| Unknown selector | The slot was unattempted, or interruption or worker failure occurred before an extent could be established. After a committed batch an open scope retains partial coverage. |
| Execution disposition | A valid terminal exchange can yield success even with unavailable selectors. Failure or timeout retains admitted progress and independently closed scopes. The shared execution contract also supports skipped slots. This installed registry has no prerequisite skips. |

## Offline verification

The public reader first checks the manifest schema and general bundle semantics, then reconstructs the state permitted by the installed live profile from the published plan, recorded acquisition ceilings, scope progression and claims. It checks the exact-byte object lengths and digests and rederives each claim from the framed sources. Live scope coverage becomes available after those checks. A snapshot also requires any supplied reference digest to match. The CLI reports `profile_consistency` separately from `integrity` and `authenticity_reference`. A live bundle with intact hashes and conflicting claims can report `integrity=verified` with `profile_consistency=failed`. Unknown live profile versions are unsupported. Reference fixtures retain their existing verification path and CLI fields.

Verification uses the installed, fixed profile and runs offline within the reader's budget. It opens only the bundle and uses no live sources. Recovery additionally checks private checkpoint state, historical accounting and current staging residue before cleanup. Profile consistency establishes internal agreement between the manifest and its evidence. Historical work, elapsed time, source truth and custody require independent evidence.

## Measured qualification

The provisional capture at `b46ed81` used the installed wheel and ran as UID 1000 on Kali Rolling 2026.4, x86-64 Linux 7.2.15+kali-amd64, writing to the established private local ext4 test parent. The harness called the public CLI, sampled worker VmHWM at protocol metadata boundaries and timed checkpoint and publication calls with a monotonic clock. CLI timings exclude interpreter startup. These are single-run measurements.

| Observation | Measured value |
|---|---:|
| PID entries selected for detailed inspection | 32 |
| Framed records / positive-length payload records / records with a source reason | 381 / 156 / 229 |
| Artifacts / unique objects | 10 / 10 |
| Logical / unique physical evidence bytes | 145,925 / 145,925 |
| Manifest / final checkpoint bytes | 12,857 / 13,237 |
| Acquisition interval / collect including publication | 1.249 s / 1.352 s |
| Publication including internal verification / independent verify invocation | 62.1 ms / 44.5 ms |
| Coordinator work units / peak pending file length | 37,128 / 72,236 B |
| Checkpoint commits / cumulative commit time | 25 / 633.3 ms |
| Coordinator VmHWM before / after collect | 35,412 / 35,616 KiB |
| Sampled host / process / network worker VmHWM | 27,572 / 27,656 / 27,448 KiB |
| Complete / partial / unavailable scopes | 5 / 2 / 0 |

All three attempts succeeded. Host coverage recorded permission_denied. Process coverage recorded permission_denied and record_limit. The five network tables were complete for the worker selector. A separate SHA-256 calculation on the published manifest matched verification. The memory values measure whole-process resident high-water marks. Sampling can miss a worker's last allocation after its final frame. The measurement includes interpreter and harness overhead.

A second real capture received SIGINT after writing its first process data frame. The CLI returned 130. Recovery excluded the 16,159-byte pending prefix and published one 2,836-byte host artifact with partial coverage. The process and five network selectors had unknown coverage. Recovery and verification returned 1. Repeat recovery returned existing_synced. The installed synthetic collect, verify, replay and analyze commands all returned 0 for the 82-byte reference capture.

## Regression evidence and remaining limits

The new tests cover fixture-backed collectors, empty enumeration, malformed and missing sources, denied FDs, simulated PID reuse and namespace or executable changes, byte framing and range resolution, entry and record ceilings, forged claims, wrong filesystem types, actual FIFO/socket/symlink rejection, cancellation, timeout disposition, publication faults and interrupted recovery. Targeted boundary cases inspect the durable plan and start checkpoint, deny coordinator source access, interrupt before and after host admission, reject a forged host claim and recover after the fixture namespace source disappears. A separate ordinary-user test read size-zero proc files and observed an actual socket descriptor of a disposable child, then observed its disappearance. The full suite retains the original M08 worker-timeout and M09-A-R1 deadline and publication fault tests.

PID reuse, clock reversal, namespace changes, specific denied paths, malformed procfs content and storage errors were exercised with fixtures or injected faults. The measured host also produced actual permission denials. Qualification does not cover privileged namespace traversal, separately configured hidepid mounts, a hostile kernel, real power loss or quota exhaustion, an independent security audit, or the Debian and Ubuntu VM matrix. General live analysis and competitive performance measurement remain later work. [Full qualification and roadmap](../PROJECT_STATUS.md)

## M09-B-R1 qualification

Synthetic capacity cases exercise 217 records, a 524,288 B envelope, a one-byte overflow, and aggregate overflow before the first commit and after a committed process batch. Other regressions cover the executing network worker's stable, changed-between-workers and unavailable namespace observations, including simultaneous namespace and table failures. Source-policy cases exercise retained malformed bytes, invalid metadata, missing identity, partial read prefixes, reversed UTC and invalid monotonic order. Internally rehashed bundles with forged claims or altered raw objects pass byte-integrity checks and fail profile consistency. Local subprocess peers exercise timeout, cancellation, malformed protocol and resource failure after committing process evidence.

The installed-wheel ordinary-user run verified a 10-object live bundle with five complete network scopes and partial host and process coverage. A real SIGINT after the first process batch and during the next transfer returned 130. Recovery and verification returned 1. Recovery retained the host object and eight observed PIDs from the first process batch, excluded the 15,910-byte uncommitted prefix and returned `existing_synced` on repetition. Synthetic collect, verify, replay and analyze returned 0. [Full R1 qualification](../PROJECT_STATUS.md#m09-b-r1-boundary-review)
