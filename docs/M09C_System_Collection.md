# M09-C system collection

## Operator workflow and compatibility

Run as the ordinary account with an existing private case directory on supported
local ext4. `collect --system` opts into restricted system configuration and
authentication acquisition as well as all three volatile collectors.

```sh
linvest collect --system --case "$case_dir" --format json
linvest verify "$case_dir/bundles/$bundle_id" --manifest-sha256 "$digest" --format json
linvest recover --case "$case_dir" "$transaction" --format json
```

The transaction and bundle identifiers appear in collection output. For custody,
obtain the expected digest through a trusted channel. Verification and recovery
read only the case and installed interpretation. A separate machine can verify a
private copy of the published bundle. Recovery accepts a transaction handle and
uses its recorded profile and acquisition limits with the invocation's current
reader ceilings. Original integrity, installed-profile consistency and an
independently matched manifest digest are separate verification results.

| Selection | Installed behavior |
|---|---|
| `--live` | `linux-volatile` 1.0 with unchanged input selectors, envelope and interpretation. |
| `--system` | `linux-system` 1.0 with the same volatile workers and seven additional selectors across six independent collectors. |
| `--synthetic` | Existing fixture profile with exact reference replay and supplied-analysis validation. |
| Plain `collect` | Unavailable, exit 6. |

The selection flags are mutually exclusive. Configuration precedence remains
defaults, environment, configuration file, then CLI. Limits can be lowered
through the existing settings. The new identity requires an installed verifier
or recovery binary that recognizes it. Both live identities use existing
manifest schema 1.0, checkpoint 2 and worker protocol 2. Published verification
returns 0 for a valid complete capture and 1 for a valid incomplete capture,
including recovery of an interrupted transaction. Exit 130 signals collection
interruption. A complete capture can report failed attempts or limited coverage.
Live replay and live supplied-analysis validation remain unsupported.

## Installed source inventory

Nine collector attempts are scheduled with volatile context first, followed by
authentication, accounts, cron, privilege, SSH and units. The seven volatile
selectors retain the [M09-B source and admission contract](M09B_Live_Collection.md).
Each additional selector has an ordered list of fixed paths and an installed
policy digest over its canonical source definitions and local ceilings.
Collector ID/version and profile ID/version bind the interpretation of the
selection rules. There is no runtime path input or plugin discovery.

| Collector and scope | Fixed paths and selection |
|---|---|
| `system-accounts` / `accounts` | `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`. Capture the bounded account and group bytes, file metadata and local NSS configuration. |
| `system-privilege` / `privilege` | `/etc/sudoers` and up to 16 entries in `/etc/sudoers.d`. Capture names and metadata. Ordinary regular files with names matching `[A-Za-z0-9_-]+` are eligible for content. `crontabs` is excluded from this shared member content selector. Sudo include directives remain in original bytes. |
| `system-cron` / `cron` | `/etc/crontab`, `/etc/anacrontab`, up to 16 entries each in `/etc/cron.d`, `/var/spool/cron/crontabs` (Debian-style) and `/var/spool/cron` (flat style). Apply the same bounded filename filter as sudo. Up to 12 entries each in `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly` and `/etc/cron.monthly` supply membership and metadata only. |
| `system-units` / `units` | `/etc/systemd/system` and `/run/systemd/system` (10 selected entries each), `/usr/lib/systemd/system` (12), and `/lib`. Record `/lib` symlink text with a limitation for targets other than `usr/lib` or `/usr/lib`. A real `/lib` directory permits a separate `/lib/systemd/system` inventory (12). |
| `system-ssh` / `ssh` | `/etc/ssh/sshd_config`, up to 16 `*.conf` entries in `/etc/ssh/sshd_config.d`, and `/home`. From a bounded scan of immediate, actual home directories with names matching `[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}`, select up to eight owned by the invoking UID. Check ownership again on the pinned directory and observe only fixed `.ssh/authorized_keys` metadata. |
| `system-auth` / `auth-files` | `/var/log/auth.log` and `/var/log/secure` as bounded suffixes of current files. |
| `system-auth` / `auth-journal` | One invocation of the installed local `/usr/bin/journalctl` query below. |

The units selector reads regular `*.service` and `*.timer` members and records
link text for aliases and masks, including `/dev/null`. Global `service.d` and
`timer.d` plus `*.service.d` and `*.timer.d` directories admit up to two
`*.conf` entries each. Immediate `*.wants` and `*.requires` directories admit
up to two service or timer entries each as enablement link observations.
Other unit kinds, generator paths, vendor precedence resolution, additional
drop-in expansion, user units and runtime state are outside the selection.
Recorded link text is an observation of a directory entry and can point anywhere.
The collector never resolves it.

SSH captures authorized-key existence and stat fields only. It infers neither
account ownership of an effective key nor authorization. Home paths in passwd
and paths in `Include` or `AuthorizedKeysFile` remain source data. The same
rule applies to sudo includes, cron command targets, and systemd command,
credential and environment-file references. Include directives recognized in
admitted sudo or SSH bytes contribute an explicit `field_unknown` gap for
include expansion. This lexical marker is deliberately narrower than an
include parser. NSS, LDAP, Active Directory, effective sudo policy, effective
SSH policy, and runtime service state require additional evidence.

## Access and sensitivity

Workers pin the Linux source root and use descriptor-relative `openat2`
with beneath, no-symlink and no-mount-crossing resolution. The only additional
persistent mount anchor is the immediate real `/run` directory; descendants
stay within that mount. The policy admits ext-family and tmpfs source
superblocks. Fixed source paths may be absent, inaccessible or on unsupported
layouts. `O_PATH` pins inode type before any content open. Regular content
requires a regular inode with exactly one link in the initial stamp. The
worker reopens that pin via its pinned procfs FD directory and compares the
complete stamp before the first read. Directories reopen their checked
descriptor for enumeration. FIFO, socket and device entries supply at most
stat metadata. Metadata-only selectors keep the declared stat fields,
including for a multi-linked regular `authorized_keys`. A symlink in this
selector yields unsupported metadata, with neither its link text nor the
target content. Selected unit symlinks preserve exact link text from the
pinned inode. They carry bytes only on a successful link read, including
when the later pathname comparison reveals a replacement.

Each scan inspects at most 128 directory entries, with one extra fetch as an
overflow probe, and retains up to its selector's member limit. It sorts
selected byte names from the
observed prefix, checks duplicate names, and binds every child observation
to that bounded list. The order the kernel yields before the bound can vary.
Selection depth is fixed. The worker compares the pinned inode before and
after reading and reopens the locator for comparison within the pinned
parent. The final stamp describes the original pinned inode, including
possible ownership, permission, size or link-count changes. A failed final
stat uses the absent-stamp encoding. Children are sampled inside the parent
observation interval. Differences, lost locators, a failed final stat or a
short EOF produce `source_changed`, subject to account withholding below.
A replacement can leave both pinned stamps equal. The verifier accepts exact
bytes from an initially eligible inode after a change or partial read error.
It rejects any content or offset from an initially zero- or multi-linked
file, and any final stamp that claims a different pinned device, inode or
type. A content permission denial before any bytes and an unsupported
initial inode yield metadata only. A failure after bytes were read can
yield the exact prefix with `read_error`. A directory read failure after
membership began keeps the selected list with a limitation, with a child
observation for every retained name. Same stamps leave a race window, and
the pinned mount and directory view can diverge from later host resolution.
Reads can update access time, caches and audit records.
The evidence reader and writer keep their existing independent filesystem rules.

The expanded profile is the explicit opt-in for exact restricted source
bytes. The reader and offline verifier inspect the second colon-delimited
field of each LF-delimited passwd or group line, even on a malformed line
or a partial read. A visible non-marker value, or a nonempty marker prefix
in an unterminated last password field, withholds the entire content span
with `field_unknown`. The marker grammar allows an empty value, `x`, `NP`,
or a run of `!` and `*`. A partial span with a closed marker field can still
be admitted exactly. A complete-sized, decidable but malformed record can
carry its original bytes with `malformed_input` or with the higher-priority
read or change limitation. If a source changes during withholding, the
available stat metadata remains and `field_unknown` retains priority in the
single record reason. A different or missing final stamp also contributes
`source_changed` to scope coverage. Withholding preserves the framing,
locator and available stamps with a zero offset and zero original bytes.
The check is a lexical gate on the captured byte span. It cannot inspect
omitted bytes, recognize secrets in other fields or establish an atomic
file view. The profile excludes shadow and gshadow, private keys and
credential stores, environments, process memory, recursive home collection,
periodic-script bodies, rotation archives, EnvironmentFile contents and
arbitrary referenced files. In-scope configuration and log records can themselves
contain sensitive literals. Raw evidence is classified restricted and remains
local in the private case directory. CLI summaries contain status, counts and
identifiers. Selected bytes are exact. The type, membership, offsets and clock
fields are acquisition metadata and do not purport to be file contents.

## Authentication acquisition

Each plain log uses the size of the initially pinned inode and considers
at most the last 65,536 bytes before that boundary. Within that window it
retains at most the newest 256 LF-delimited segments, counting a final
nonempty fragment. A leading or trailing fragment remains original data.
The record includes the initial size and exact offset of the retained bytes.
A `byte_limit` or `record_limit` indicates the applicable window boundary.
A readable empty file has a successful zero-byte source span. No timestamp
filter applies to plain files. Data appended beyond the initial boundary
and replacement or historical rotation files remain outside selection.
Short reads, truncation and pathname rotation may leave exact partial bytes
from the original inode with `source_changed`, or no payload. Differences
in pinned observations cannot establish that the retained bytes represent
one atomic view.

The worker executes one pinned, regular, root-owned and non-group/world-writable
`/usr/bin/journalctl` with these exact arguments.

```text
--system --no-pager --since=-1h --until=now --lines=257 --reverse
--output=json --output-fields=MESSAGE,_COMM,SYSLOG_IDENTIFIER,_UID
SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 + _COMM=sshd + _COMM=sudo
```

The argument vector selects conventional auth and authpriv facilities or
the two recorded command names, newest first, over the local wall-clock hour.
Journal-controlled entry fields may include generated addressing and time
information. The worker uses a fixed executable path and descriptor,
`no_new_privs`, the existing unprivileged worker group, a null stdin and only
`LC_ALL=C` and `TZ=UTC` in the child environment. It drains separated stdout
and stderr with a selector, caps stdout at 98,304 bytes and 256 segments
and stderr at 4,096 bytes. The monotonic 1.5-second allowance starts after
`Popen` returns, before pipe registration, and is shared by pipe polling and
the normal child wait after EOF. A 257th stdout segment or one byte beyond a
stream ceiling is an overflow probe. Overflow or an expired wait triggers
direct-child SIGKILL and a 100 ms timed reap. If the child is already exited
it is collected without another signal. A confirmed reap preserves the
bounded exact prefixes, actual exit code and explicit flags. If a descendant
keeps a pipe open after the direct child exits, the same polling deadline
still applies. The worker closes both pipes without entering a `Popen`
context manager, which would wait without a timeout on exit. A signal, pipe
or reap failure stops the worker without publishing an unconfirmed utility
result. The coordinator owns the existing group and, on normal exit, fault
or cancellation, sends group SIGTERM and then SIGKILL, with up to 100 ms
between signals when the worker is still running and a 500 ms timed wait
for the worker leader. Unresolved worker cleanup is reported separately.
The coordinator can reap its direct child. Descendants are subject to group
signals and normal OS reparenting. The utility stays in that same group.
The clocks are cooperative around launch, synchronous kernel operations,
scheduling and cleanup. A missing or unsupported executable can leave the
selector unavailable. A completed invocation always leaves at
least `field_unknown` because the command cannot assert comprehensive system
journal access. Stderr or a nonzero exit also contributes `read_error`.
This envelope contains generated command output with provenance, including
the signed process return code, truncation/timeout flags and the separate
exact stream spans. Binary journal files are outside acquisition.

## Framing, coverage and recovery

System artifacts use source format `linvest.linux-system-observations`
version 1 and magic `LINVSYS\x01`. This envelope reuses the volatile
extent header (record name, reason, length, UTC and monotonic endpoints),
with a separate payload grammar. Fixed root locators are in installed plan
order. Each filesystem record carries a network-order relative-name length,
source offset and initial size, two fixed-width stat tuples (device, inode,
mode, link count, UID, GID, size, mtime ns and ctime ns), the name bytes
and the exact data span. Directory membership uses length-prefixed byte
names. The fixed authorized-key locator is implicit in its selector.
Journal records use `result`, `stdout` and `stderr` names and one shared
observation interval. The artifact method `file_read` describes descriptor
reads for the multiplexed envelope, including pipe reads. The selector
policy, record names and result bytes supply controlled utility provenance.
Every raw span has an independently addressable artifact-relative byte
offset. Manifest artifact completeness describes the envelope transfer.
Source completeness follows the individual record extent and issues.

At admission the coordinator bounds the byte and record reservations,
streams and hashes into one private pending file, checks the source-specific
envelope, then checkpoints the descriptor and observed extent before it
accepts scope closure. Workers receive only the installed assignment,
invocation ID and framed pipe. Offline verification reconstructs the
selected plan, provenance and coverage, checks original SHA-256 digests
and rederives each committed source claim. Historical recovery checks the
same claim relation and committed object closure before deleting residue.
The validator checks path grammar, ordered membership closure, representation
and type, byte offsets, timestamps, source-specific limits and issue
consistency. General source semantics belong to M10. Integrity and profile
consistency establish consistency with the bundle and installed policy.
The target kernel, timestamps and original source authenticity remain
unverified. Entirely unobserved selectors retain the worker's scoped failure
claim within the finite reason vocabulary, as in M09-B.

Execution tracks success, failed, timed out and skipped independently of
coverage. New attempts are independent and have no configured skip
prerequisites. A bound or unavailable source can coexist with a successful
attempt. Complete scope coverage means all installed selectors for that
scope completed within their windows without a recorded limitation.
It covers readable emptiness. Partial coverage records usable bytes,
metadata, membership or utility results with limitations. Unavailable
means no usable observation committed after a scoped access failure.
Unknown means the scope was unattempted or stopped before usable admission.
Prior commits survive later source or worker failure. An interrupted
uncommitted prefix is excluded from recovery.

## Resource ceilings

| Boundary | Ceiling and rationale |
|---|---|
| Direct source bytes | 64 KiB per fixed text file or log. 4 KiB per selected directory content file, 4,095 bytes per link, and the fixed journal bounds above. These windows preserve small ordinary configs and constrain hostile oversized sources. |
| Directory inventory | At most 128 inspected entries per directory plus one overflow probe, selected-member caps in the inventory, and at most one systemd expansion below an admitted child directory. |
| Framing | Up to 217 binary records and 512 KiB per artifact, including framing and metadata. New selectors contribute at most 295 framed records combined. The expanded run source-record ceiling is 1,188 including the retained volatile allowance. |
| Artifact admission | One envelope per new scope and up to 17 artifacts per run, with existing volatile batching. The shared ceiling is five artifacts and 11 attempt/frame-scope records per attempt. The largest possible attempt reservation remains 2 MiB. |
| Logical and physical bytes | 4,396,032 bytes per run, including 1.5 MiB for the new source and framing inventory. Physical charge includes all retained unique objects plus the pending reservation. The existing 32 MiB reader ceiling remains in force and operators can lower it. Publication may require a second independent copy and checkpoint metadata under M07 accounting. |
| Work and time | Existing 65,536 charged per-attempt and 131,072 coordinator run work units, up to 5 seconds per attempt and 10 seconds per run. The run budget includes acquisition, checkpointing and publication. Synchronous kernel and storage latency remain cooperative. |
| Buffers and memory | Existing 4 KiB pipe request and 16 KiB payload frames. One pending file and one bounded validation payload in the coordinator. The worker buffers the records for one bounded scope at a time. Existing worker limits are 256 MiB address space, two CPU seconds, 32 descriptors, no core files and no regular file writes. Verification retains at most the current physical closure and bounded document. Historical recovery rereads one bounded payload at a time. |

### Exact system envelope ceilings

Each envelope has 8 magic bytes. Each filesystem observation adds a 39-byte
header, 6-byte record name, 18-byte extent metadata block and two 56-byte
stat slots, for 175 bytes before the relative name and data. A directory
member appears in its parent's payload with a 2-byte length, then again in
its own record. Ordinary member names use up to 255 bytes and home names
use up to 64. A full content member with a 255-byte name therefore costs
`257 + 175 + 255 + 4096 = 4783` bytes, and metadata only costs 687 bytes.
A unit link costs one fewer byte than a full regular member. Each expanded
unit child maximizes size as a directory with two full drop-in members,
`687 + 2 × 4783 = 10253` bytes. An enablement pair of 4095-byte targets
fits within the same maximum. The unmerged layout adds one filesystem
record for `/lib` and the 14-byte relative name `systemd/system` for the
vendor root.

| Scope | Calculation including magic | Maximum bytes | Records |
|---|---|---:|---:|
| Accounts | `8 + 3 × (175 + 65536)` | 197,141 | 3 |
| Privilege | `8 + 2 × 175 + 65536 + 16 × 4783` | 142,422 | 18 |
| Cron | `8 + 9 × 175 + 2 × 65536 + 48 × 4783 + 48 × 687` | 395,215 | 105 |
| Units | `8 + 5 × 175 + 14 + 44 × 10253` | 452,029 | 137 |
| SSH | `8 + 3 × 175 + 65536 + 16 × 4783 + 8 × (66 + 175 + 64)` | 145,037 | 27 |
| Auth files | `8 + 2 × (175 + 65536)` | 131,430 | 2 |
| Auth journal | `8 + 3 × (39 + 6) + 5 + 98304 + 4096` | 102,548 | 3 |
| Total | Seven separate artifacts | 1,565,822 | 295 |

The largest aggregate before encoding retains at most 445,856 bytes of packed
record bodies and 137 record objects for units. This excludes Python object
overhead and temporary buffers. A live file read has a 65,536-byte window and
reads at most 16,384 bytes per syscall. Its immutable copy and any sliced tail
are each bounded by that window. LF and colon splits can produce at most
65,537 elements in one list, with at most a window's worth of segment bytes
per split. Each active enumeration retains only its selected names and at
most one nested unit expansion. The journal holds at most 102,400 stream
bytes before final copies, with reads of up to 16,384 bytes. Encoding then
holds the packed bodies,
encoded record fragments and assembled envelope. Each of the three byte
representations fits within 452,029 bytes, separate from transient allocations
and interpreter overhead. The envelope retains 72,259 bytes of headroom below
512 KiB. Exact-max fixtures exercise all seven scopes. A second unit fixture
uses long enablement link targets and both vendor roots. These inventories
fit without a construction-time aggregate cutoff or a change to the envelope.

No limits imply absence of relevant activity in omitted files, unobserved
directories or older records. Larger inputs, repeated captures, power loss,
quota exhaustion, hostile kernel behavior and Debian or Ubuntu qualification
remain open. The 32-PID and per-process FD ceilings remain material for
volatile context. The 128-entry directory visit, unit-member and two-member
drop-in ceilings can constrain practical investigations.

### R1 coordinator work and recovery

The ordinary-user baseline and corrected capture each committed 50 checkpoint
snapshots, including 16 admissions, 14 scope closures and nine each for
attempt start and terminal records. The largest repeated charge was JSON
framing of snapshots that contained the same installed plan. The coordinator
now frames that exact canonical array once per live capture, then checks
exact byte equality before using its measured node and depth contribution.
All enclosing limits and per-document record and reference counters still
apply. Shared work charges the initial validation and subsequent reuse. The
per-checkpoint historical work comparison retains the full uncached cost.
Framing reports the saved units only when it skips an exact array under
identical limits. The historical check restores those units for that snapshot.
If framing scans the whole snapshot, it reports zero saved units.
Ordinary decode, hash binding, schema, semantic and profile checks still run
on every snapshot. External checkpoints and published evidence use full
framing. The encoder serializes the checkpoint body once and uses the same
bytes for the existing hash and wrapper. The checkpoint and manifest wire
formats, selectors, source limits and default work ceilings are retained.

| Coordinator phase | Baseline 3.11 work | R1 3.14 work |
|---|---:|---:|
| Initial plan and durable checkpoint | 850 | 1,403 |
| Attempt-start checkpoints | 20,899 | 15,931 |
| Artifact admission and its checkpoints | 35,590 | 26,759 |
| Scope closure checkpoints | 33,293 | 25,565 |
| Terminal checkpoints | 22,679 | 17,711 |
| Final seal | 3,384 | 2,832 |
| Dispatch and other | 1,345 | 1,345 |
| Staged evidence closure | 49 | 49 |
| Candidate verification | 3,810 | 3,810 |
| Other publication work | 53 | 53 |
| **Total / default 131,072** | **121,952** | **95,458** |

Within these phase totals, JSON framing accounted for 116,142 and 89,647
units, respectively. Both runs charged 2,456 for structural/schema checks,
1,225 for profile reconstruction, 466 for admission payload records, and
51 for serialized file writes. Checkpoint encoding and manifest semantic
validation have no direct unit charges. Instrumented wall time on these two
runs was 31.35 and 17.48 ms for 51 checkpoint encodes, 5.86 and 6.19 ms for
51 semantic passes, and 42.06 and 41.57 ms for 51 profile reconstructions.
Plan construction took about 0.15 ms in each run. These wall times include
instrumentation and different interpreters. A separate verification charged
3,810 units in both runs, matching the candidate-verification cost.

The controlled minimum with all 14 scopes unavailable and no artifacts used
27,379 units. The expanded source maximum and near-limit volatile workload
used 100,530 units for 17 artifacts, 1,188 framed source records and 4,292,312
logical bytes, including candidate publication and verification. These
controlled workloads supplied fixture frames at the coordinator callbacks
to isolate evidence work. The ordinary-user trials also exercised the real
supervisor and worker pipes. At a 50,000-unit run limit, the same large
fixture failed with `limit.work`. The preceding checkpoint retained 13
objects and no bundle was visible. A too-tight recovery invocation also
failed with `limit.work`. Recovery with the default limits used 10,418 units,
published an incomplete original with all 13 objects (3,157,609 bytes), and
verified it. Repeat recovery confirmed the existing publication.

Work headroom is measured, rather than guaranteed for every admissible run.
Frame fragmentation, worker waits, filesystem conditions, and the number
and contents of accumulated claims affect the budget. Run-budget exhaustion
stops acquisition or publication and reports `limit.work` with the
transaction handle. A stop can leave insufficient budget to record a new
snapshot. Explicit recovery starts a fresh budget, validates the on-disk
checkpoint and rechecks committed objects before cleaning residue. Until
publication is confirmed, a resumed unpublished transaction is reported
incomplete. The recovered manifest can carry `interrupted`; the original
CLI diagnostic identifies work exhaustion. Observed extents and finalized
scopes survive. Unattempted or unfinished scopes retain unknown or partial
coverage as supported by their last committed observations. M14 should
measure transport fragmentation, catch-up and publication headroom on the
distribution and storage matrix. M17 comparisons should record work, time,
workload size, scope coverage and recovery costs alongside artifact counts.

## Qualification

Qualification used UID 1000, x86-64 Kali Rolling, Linux
`7.2.15+kali-amd64`, and the established private local ext4 test parent. No
host configuration was changed. Results below describe this host and invoking
account. The fixture tests separately inject permissions, mount failures,
socket/device modes, log mutations and invalid claims. The selected regular
sources, ordinary-user access and journal execution in the live run were real.

| Measurement | CPython 3.14.10 source | CPython 3.11.15 installed wheel |
|---|---:|---:|
| Collectors and scopes | 9 successful attempts, 14 scopes | 9 successful attempts, 14 scopes |
| Coverage | 6 complete, 7 partial, 1 unavailable, 0 unknown | 6 complete, 7 partial, 1 unavailable, 0 unknown |
| Artifacts and framed records | 16 artifacts, 466 binary source records | 16 artifacts, 466 binary source records |
| Logical and unique physical bytes | 182,794 each | 181,158 each |
| Capture CLI wall time, including publication | 2.457 s | 2.452 s |
| Independent-digest verification CLI wall time | 0.207 s | 0.197 s |
| Coordinator work | 121,953 out of 131,072 units | 121,953 out of 131,072 units |
| Checkpoint frequency and peak pending file | 50 successful commits during the capture, 72,445 B peak pending | 50 successful commits, 71,965 B peak pending |
| Manifest and checkpoint size | 22,852 B and 23,232 B | 22,852 B and 23,232 B |
| Maximum RSS | 39,788 KiB coordinator, 39,276 KiB reaped child maximum, 39,788 KiB verifier via wait4 | 37,932 KiB coordinator, reaped child maximum and verifier |

Accounts and five network scopes completed. Host, process, cron, privilege,
SSH, units and journal scopes were partial. Both plain authentication files
were absent. The journal utility produced a bounded result with a read
limitation and unknown visibility. Source and permission gaps appeared in the
host, process, cron and privilege inventories. SSH also included an
unsupported source and incomplete include coverage. Process, cron and systemd
enumeration hit record bounds. The run consumed 93% of the coordinator work
ceiling. No run timeout, descriptor exhaustion or per-attempt timeout occurred
in this capture. The profile smoke separately verified volatile captures with 10 objects and
143,831 logical bytes on 3.14.10 and 143,304 on 3.11.15. M09-B's comparison run
reported 25 checkpoints, roughly 37,128 work units and 1.352 seconds with
its smaller workload and different source visibility. The two runs had different workloads.

A real SIGINT was delivered at an instrumented units-transfer boundary after
the coordinator wrote one fragment on each Python version. Capture, recovery, verify and repeat
recovery returned `130/1/1/1`. Recovery verified 15 committed objects, excluded
the 15,115-byte uncommitted prefix, and returned `existing_synced` on repeat.
Synthetic collect, verify, replay and supplied-analysis validation returned
`0/0/0/0`.

The M09-C baseline CPython 3.14.10 full suite passed 583 tests in 79.18 seconds with zero skips,
including all 542 baseline cases and 41 M09-C cases. The separate M09-C run
passed all 41 cases in 2.25 seconds on the established ext4 parent. Ruff lint,
format and security checks and strict mypy passed. All eight frozen checksums
and the independent canonical payload comparison passed. Offline lock,
locked environment sync and both dependency checks passed. The offline wheel
build used the established pinned setuptools 80.9.0 with build isolation
disabled because the isolated offline cache was previously unavailable.


The baseline isolated CPython 3.11.15 suite passed 583 tests in 77.56 seconds with
zero skips from `/tmp`, with `PYTHONPATH` unset, `python -I` and pytest source
`pythonpath` disabled. All 32 package members matched the wheel, checkout and
installed copy byte for byte. Fresh offline reinstall and dependency check
passed. Installed public verification succeeded with Python audit hooks
denying socket and process-execution events. Both human and JSON verification
returned 0. Plain collect, live replay and live supplied-analysis validation
returned 6, 4 and 4 respectively. The tested wheel SHA-256 is
`897b2b8292603f6115ee9b2eee3660f7df6204fe13b068e579c6a488231c548a`.

### M09-C-R1 ordinary-user demonstrations

The source and installed-wheel captures each admitted 16 artifacts and 466
source records across 14 scopes. Each reported six complete, seven partial
and one unavailable scope. Independent-digest verification confirmed
integrity and installed profile consistency. Logical and physical bytes
were 182,623 in the source capture and 183,223 in the wheel capture. The
instrumented captures including publication took 2.621 and 2.562 seconds.
Each used 95,458 coordinator work units, 50 checkpoint commits and a
73,099-byte peak pending file. Volatile capture and verification passed.
Synthetic collect, verify, replay and supplied-analysis validation all
returned zero.

On each interpreter, a real SIGINT sent during a units transfer produced
exit 130. Recovery, verification and repeat recovery returned `1/1/1`.
Recovery confirmed 15 committed objects and excluded a 15,115-byte pending
prefix. Repeat recovery returned `existing_synced`. The demonstrations used
UID 1000 with zero effective capabilities on the established private ext4
parent, and reported only aggregate values. Temporary host evidence was
kept outside the checkout.

### M09-C-R1 regression and distribution gates

The full CPython 3.14.10 source suite passed 623 cases in 89.93 seconds.
A qualification-only change replaced the journal group's `pidfd_open` probe
with a pinned proc directory because the 3.11 interpreter build lacks that
Python API. Both revised cleanup probes passed on 3.14.10. The full isolated
CPython 3.11.15 installed-wheel suite passed 623 cases in 89.35 seconds using
`python -I -m pytest -q -ra -o pythonpath= /home/kali/linvest/tests` from
`/tmp` with `PYTHONPATH` unset. The suites retained the 583 baseline cases
and had zero skips.

Ruff lint, format and security checks, strict mypy, all eight frozen fixture
checksums and the independent `jq -cS` canonical payload comparison passed.
Offline lock, locked sync and both environment dependency checks passed.
The offline build used `--no-build-isolation` with pinned setuptools 80.9.0
because the isolated cache could not resolve that pin. The 3.11 environment
was refreshed by offline reinstall. All 32 package files matched the wheel,
installation and checkout. The wheel SHA-256 is
`67899a196d5efb0ca0374a8a150e39c9e1e3783b29076664d77e367b7df0f395`.

### Acceptance and remaining work

- [x] Explicit expanded CLI selection, installed policy binding and approved volatile and synthetic compatibility.
- [x] Six new independent collectors with positive, empty, missing, denied, malformed and bounded synthetic cases across the source inventory.
- [x] Restricted source access, exact byte extents, journal stream identity and coverage reasons.
- [x] Offline live verification, rehashed claim rejection and historical recovery without source access.
- [x] Ordinary-user operational qualification, SIGINT recovery, both regression suites, static gates and offline package checks.
- [x] M09-C-R1 source, journal, capacity, account-field and coordinator work review with rehashed evidence, saturated inventory and recovery regressions.
- [ ] Maintainer acceptance, external containment review, additional Linux images and workload and storage qualification beyond the measured runs.
