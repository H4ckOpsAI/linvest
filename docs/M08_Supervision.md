# M08 · Supervised reference acquisition

`linvest collect --synthetic --case CASE` runs each eligible reference collector in a fresh local worker. The accepted plan, source epoch, byte streams, artifact descriptors and authentication prerequisite are the M07 reference profile. Replay still requires its exact reference inputs. M08 implements D01–D05 and D08 within this profile. [Blueprint](MASTER_BLUEPRINT.md) · [Persistence](M07_Persistence.md) · [Evidence contract](05_Evidence_Model.md)

## Plan and dispatch

The installed registry binds slot ID, collector ID, version, volatility, priority, prerequisite disposition and required/optional collector IDs. The durable manifest plan owns requested selectors. The slot and version select exactly one bundled implementation and one fixture selector. The coordinator verifies the checkpoint profile and binds the ordered registry to that plan before starting attempts.

The scheduler admits up to 64 slots and 64 declared dependency references per slot. Duplicate slot or collector identities, missing providers and cycles reject the plan before acquisition. Both kinds of edges order providers before consumers. Among eligible slots the scheduler chooses descending volatility, descending priority, then ascending collector ID. A required provider must have a successful execution disposition. Optional failures allow dispatch. Consumers that need evidence coverage must check the scope observations themselves.

The reference process, socket and static acquisitions are independent and authentication has an unavailable permission prerequisite. Their deployment IDs are `fixture.process`, `fixture.socket`, `fixture.static` and `fixture.auth`, all version 1.0.0. Each requests `selected` for its fixture source and demo epoch. There is one active worker. Each invocation has its own pipe, deadline and callback. The M07 internal static retry gets a fresh attempt and preserves its distinct descriptor.

The coordinator commits an attempt ID before dispatch or recording a prerequisite skip. On interruption before dispatching a later slot, the plan supplies its requested scope, a null attempt ID and unknown coverage. The supervisor owns the child handle, pipe, deadline checks and exit disposition. The worker has a slot and attempt ID and can emit only claims about the bundled source. The coordinator owns the transaction, assigns storage identities, decides what was admitted and checkpoints the authoritative outcome.

## Launch and trust

The fixed argv is the current installation's Python executable followed by `-I -B -m linvest.worker SLOT ATTEMPT`. Process creation uses `Popen` with a fresh session, cwd `/`, an empty environment, closed extra descriptors and no shell. Python may initialize its locale environment. Standard input and error point to the null device. Standard output is the private protocol pipe. The executable and installed package, including interpreter startup components, are trusted. Source bytes, IPC and all external evidence documents are untrusted.

The child receives no store path or evidence handle. Installed code and normal OS privileges still let same-UID code access files available to that UID. Worker separation contains ordinary faults. It provides no malicious-code sandbox, network namespace, egress firewall or defense against a hostile kernel or compromised interpreter. The synthetic implementation reads its installed fixture data and opens no network connection. Audit-hook tests cover Python operations in the exercised paths. Native-code egress isolation remains unqualified.

After interpreter and package startup, the worker ignores SIGINT, restores default SIGTERM handling and unblocks both signals. The coordinator owns Ctrl-C and sends group termination signals. Before acquiring the source, the child lowers its soft and hard limits to the lesser of its inherited limits and these ceilings.

| Worker rlimit | Ceiling and effect |
|---|---|
| CPU | 2 CPU seconds per process. The independent reference wall deadline normally expires earlier. |
| AS | 256 MiB virtual address space. Resident and aggregate tree memory are separate quantities. |
| NOFILE | 32 descriptor number ceiling for new descriptors. |
| CORE, FSIZE | Zero core-file allowance and regular-file growth. Pipe output has separate supervisor bounds. |

The coordinator retains its original limits. There is no UID-wide process limit. Rlimits do not bound aggregate descendant count, kernel memory, filesystem reads or all forms of output.

## Protocol v1

The worker writes a sequence of typed frames to stdout. Each header is one ASCII type byte followed by an unsigned 32-bit **big-endian payload length**, then exactly that many octets. Headers and payloads may span reads. The parent requests only the outstanding byte count, bounds the declaration before reading the payload, and checks its deadline throughout.

```text
success = H A D* E T EOF exit(0)
```

| Frame | Required payload and transition |
|---|---|
| H | JSON object with exactly `protocol="linvest/1"`, `attempt`, `collector`, `version`. Values must match the assigned invocation. |
| A | One JSON object with exactly `scope`, `observed`, `length`. The coordinator's reference contract fixes the scope ID, observed extent and integer byte count. Each reference acquisition has one artifact. |
| D | Nonempty opaque bytes. Each frame must fit the outstanding declaration. The total must equal A.length before E. |
| E | Empty payload. This boundary authorizes submission of the completed bytes for admission. |
| T | JSON object with exactly `status="success"`. A zero exit and EOF are also required. |
| F | Empty, fixed resource-exhaustion indication at a frame boundary after H and before T. End the attempt as a failure and dispose of the worker. |

Metadata uses strict UTF-8 JSON, bounded structure and duplicate-key rejection. Comparison preserves integer/boolean distinctions. No optional keys, worker paths or free-text diagnostics exist in v1. Premature EOF, duplicate messages, invalid lengths, out-of-state frames, bytes following T, or exit failure prevent success. Early closure at a header boundary records worker failure. A partial header, partial body or grammar violation records malformed input. Arbitrary D payloads cannot alter framing.

## Admission and accounting

Metadata payloads are capped at 1,024 bytes or the caller's lower document bound. Before launch, the coordinator requires the declared reference length to be an integer between zero and the lesser of 128 evidence bytes and the configured artifact ceiling, inclusive. The current largest artifact is 34 bytes. The reader holds one outstanding frame and one bounded artifact accumulator. Short-lived copies during decoding and admission are bounded by the same sizes. There is no asynchronous application queue. The manifest's 1,024-byte evidence queue ceiling applies to delivery to the coordinator. The Linux transport separately requests a 4,096-byte kernel pipe on the tested 4 KiB-page platform. A writer filling the pipe blocks until the parent reads or closes it.

Before installing any bytes the coordinator checks the reference digest, then M07 revalidates descriptor, observed scope, length, exact-byte hash and remaining capacity while writing. The worker cannot choose a path. A failed transfer before E creates no pending file. Once M07 checkpoints a descriptor it remains committed even if the terminal frame or exit fails. Storage errors abort further admission and unwind the supervisor before M07 attempts an incomplete seal. Recovery starts from the last durable checkpoint.

The manifest caps each attempt at 1,024 evidence bytes, eight records and one second. The profile sends one descriptor per attempted acquisition. Run bytes are capped at 65,536 and caller limits can lower effective ceilings. Deduplication preserves logical charges and reserves the full pending object alongside retained physical bytes. Framing, waiting, checkpointing, closure validation and publication draw on the invocation's shared work/time budget. Schema and JSON structural counters restart per document. Recovery uses its own operational budget and validates historical acquisition ceilings. [M07 accounting](M07_Persistence.md#accounting-and-security-boundary)

## Deadlines, cancellation and termination

The attempt clock starts after the durable start checkpoint and covers launch, IPC, admission, terminal handling, EOF and exit confirmation. A nonblocking read selector waits for at most the remaining attempt time, remaining run time or 50 ms, whichever is shortest. EOF without process exit has a bounded exit wait. Once the coordinator confirms protocol completion and zero exit within the attempt deadline, the attempt clock no longer applies. Success still requires successful cleanup, followed by a cancellation and shared run budget check. The terminal checkpoint and publication use the shared run budget. Ctrl-C and the internal cancellation predicate unwind through cleanup. The CLI defers SIGINT over child creation and cleanup to preserve ownership. A parent crash or SIGKILL bypasses this code.

The supervisor owns the direct child exclusively. It requires default SIGCHLD disposition and assumes no concurrent external waiter. Linux `waitid(WNOWAIT)` observes exit while retaining the leader PID and process-group identity. Cleanup checks ownership, signals the original group with SIGTERM, gives a still-running leader 100 ms, then sends SIGKILL to the group. A leader already exited needs no leader grace period. The parent closes the pipe and gives direct-child reaping 500 ms. Loss of ownership or inability to confirm termination raises an operational diagnostic and stops dispatch. An exited leader with a descendant retaining the pipe still has a bounded IPC wait.

The supervisor reaps the leader. Orphans remaining in its group receive the group signals and are reaped by their OS adopter. The production coordinator does not install itself as a subreaper. This model assumes trusted workers and descendants that stay in the session's original group. Escaping via another process group or session, adversarial fork races, parent death and tasks stuck in uninterruptible kernel waits are outside qualification. The coordinator cannot promise descendant exit acknowledgement, prompt kernel scheduling, bounded process-creation syscalls or a hard wall deadline for synchronous storage I/O. Cleanup has its own bounded waiting allowance after admission stops.

## Outcome and recovery

| Observed condition | Authoritative record |
|---|---|
| Full matching observation, checkpoint, terminal, EOF and zero exit within the attempt deadline, followed by successful cleanup and a valid run budget | Success with the admitted reference extent and complete scope coverage |
| Prerequisite denied or required provider failed | Skipped, unavailable, no artifact, permission_denied or dependency_unavailable |
| Worker failure before admission | Failed, unknown extent, worker_failed, malformed_input or resource_limit |
| Attempt timeout | Timed_out, time_limit, unknown before admission or partial after checkpoint |
| Failure after admission | Failed with partial coverage and preserved descriptor |
| Cancellation or run/storage failure | M07 interruption/recovery or incomplete sealing. Planned but unstarted scopes retain null attempt IDs. |

Unexplained signals carry `worker_failed`. Only identifiable resource failures receive `resource_limit`. Worker-only failures can coexist with a complete, normally finalized plan. Verify exposes the individual coverage rows. Replay accepts only its pinned reference profiles. Synthetic UTC endpoints and durations describe the frozen acquisition epoch. Supervisor timings are measured separately.

## Operator and qualification evidence

Use the M07 capture, verify, replay, analyze and explicit recover commands. The CLI accepts the original lower-limit and interruption options. Plain collect returns 6. Fault scripts live under tests and are excluded from the installed package. [CLI demonstrations](M07_Persistence.md#operator-workflow)

The M08 cases exercise the installed worker launched as a real process and disposable test peers using the same supervisor. They cover frame fragmentation, resource ceilings and allocation refusal, malformed metadata, ordering and binding errors, early and nonzero exits, signal death, absolute waits, cancellation, ignored TERM and retained pipes. A test-only subreaper verifies the orphan's exit signal. A separate integration case injects a required dependency into the reference graph to verify pruning, independent completion, publication and recovery. Startup denial and parent descriptor exhaustion are injected. Device exhaustion, kernel stalls, hostile same-UID containment and the multi-distribution matrix remain unqualified. The final run counts, commands, platform and wheel identity are in [project status](../PROJECT_STATUS.md#m08-implementation-and-qualification).
