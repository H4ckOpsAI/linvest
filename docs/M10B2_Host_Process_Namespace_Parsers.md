# M10-B2 · Host, process and namespace normalization

The public `normalize` command produces a private normalized 1.1 dataset from
a reverified live original. It reuses the installed Linux volatile format 1
and original evidence 1.0. The original snapshot provides the only parser
input. Synthetic originals default to normalized 1.0. Select
`--normalized-version 1.0` to regenerate the historical live product with
the historical parser registry and ceilings. The Python entry point accepts
`version="1.0"` or `version="1.1"`.

```sh
linvest normalize --case "$CASE" "$BUNDLE_ID" --manifest-sha256 "$DIGEST" --format json
```

## Installed source coverage

All selectors in this table are from `linvest.linux-observations` format
`1`. The source name includes the decimal `PID/` prefix in the `visible`
scope. The normalized selector strips that prefix for dispatch. The
`ns.net` selector also occurs unprefixed in each network scope. Artifact
scope and the full source name preserve the distinction between its subjects.

| Installed name or pattern | Acquired format | Parser and observation kind |
|---|---|---|
| `boot.id` | Kernel boot UUID bytes | `linux.boot` → `host.boot` |
| `kernel.release` | Kernel release bytes, optional LF | `linux.kernel_release` → `host.kernel_release` |
| `kernel.arch` | Filesystem-encoded uname machine value | `linux.kernel_arch` → `host.architecture` |
| `os-release` | Vendor `/usr/lib/os-release` bytes | `linux.os_release` → `host.distribution` |
| `uptime` | Two decimal values from `/proc/uptime` | `linux.uptime` → `host.uptime` |
| `worker.pid` | Collector-generated decimal getpid value | `linux.worker_pid` → `worker.pid` |
| `worker.euid` | Collector-generated decimal geteuid value | `linux.worker_euid` → `worker.euid` |
| `worker.status` | Host worker proc status | `linux.status` → `process.status` |
| `worker.ns.pid`, `worker.ns.net`, `worker.ns.mnt` | Host worker namespace link bytes | `linux.namespace` → `namespace.link` |
| `proc.pid1.ns.pid` | Link from PID 1 in this procfs view | `linux.namespace` → `namespace.link` |
| `proc.self` | Decimal target of procfs self link | `linux.proc_self` → `proc.self` |
| `proc.mountinfo` | Selected LF-delimited `/proc` mountinfo lines | `linux.mountinfo` → `proc.mount` |
| `proc.flags` | Collector-generated decimal fstatvfs flags | `linux.proc_flags` → `proc.mount_flags` |
| `pid.entries` | Collector-generated, LF-separated PID selection repeated in each admitted batch | `linux.pid_entries` → `process.enumeration` |
| `PID/stat.before`, `PID/stat.after` | Proc stat samples | `linux.stat_sample` → `process.stat` |
| `PID/status` | Proc status sample | `linux.status` → `process.status` |
| `PID/comm` | Comm bytes with one kernel LF terminator | `linux.comm` → `process.comm` |
| `PID/exe`, `PID/exe.after` | Literal executable link targets | `linux.exe_link` → `process.executable_link` |
| `PID/ns.pid`, `PID/ns.net`, `PID/ns.mnt`, `PID/net.after` | Target PID directory namespace link samples | `linux.namespace` → `namespace.link` |
| `ns.net` in `tcp`, `tcp6`, `udp`, `udp6`, `unix` | Network worker namespace link per table acquisition | `linux.namespace` → `namespace.link` |
| `PID/directory` | Failed directory-open marker with reason and interval | `unavailable`, expressed in the source row |
| `PID/fd.entries`, `PID/fd.NUMBER` | Generated descriptor selection and filtered link observations | `unsupported` when available, reserved for M10-B3 |
| `tcp`, `tcp6`, `udp`, `udp6`, `unix` | Exact socket table bytes | `unsupported` when available, reserved for M10-B3 |

Available unsupported sources carry their original spans, intervals and
reasons. Unavailable frames and absent artifacts carry the established
acquisition dispositions. `linvest.linux-system-observations` format 1
keeps `linux.passwd` v1.1 for `/etc/passwd` and `linux.syslog_time` v1.1
for `/var/log/auth.log` and `/var/log/secure`. Other system selectors remain
outside this milestone. [Installed acquisition profile](M09B_Live_Collection.md)

## Fields and grammars

| Observation | Fields and wire representation |
|---|---|
| `host.boot` | `boot_id`, lower-case UUID string. This is the existing 1.0 kind. |
| `host.kernel_release`, `host.architecture` | `release` and `architecture`, respectively, as strings. |
| `host.distribution` | Optional strings `os_id`, `id_like`, `name`, `pretty_name`, `version`, `version_id`, `version_codename`, `build_id`, `variant`, `variant_id`, `image_id`, `image_version`. |
| `host.uptime` | `uptime_seconds` and `idle_seconds`, exact nonnegative decimal strings. |
| `worker.pid`, `worker.euid`, `proc.self` | `pid`, `effective_uid` and `pid`, respectively, as integers. Each retains its own numbering and sampling context. |
| `proc.mount_flags` | `flags`, exact unsigned 64-bit decimal spelling. |
| `proc.mount` | Integer `mount_id` and `parent_mount_id`. Literal strings `device`, `root`, `mount_point`, `mount_options`, `filesystem`, `mount_source`, `super_options`. When present, superblock `hidepid` and `subset` strings and integer `visibility_gid`. |
| `process.enumeration` | `selected_pids`, an ordered integer array backed by the entire collector list. |
| `process.stat` | `pid`, `comm`, `state`, `parent_pid`, `process_group_id`, `session_id`, `start_ticks` from Linux fields 1–6 and 22. IDs are integers and ticks are unsigned 64-bit decimal strings. |
| `process.status` | `name`, `state`, optional `state_description`. Integer `pid`, `parent_pid`, `thread_group_id`, `threads`. Each of `uid` and `gid` has `_real`, `_effective`, `_saved` and `_filesystem` integer fields. Optional integer arrays `namespace_pids`, `namespace_thread_group_ids`, `namespace_process_group_ids`, `namespace_session_ids` retain the kernel order. Optional `cap_inheritable`, `cap_permitted`, `cap_effective`, `cap_bounding`, `cap_ambient` preserve observed hexadecimal masks. Optional integers `no_new_privs`, `seccomp`, `seccomp_filters` preserve the sampled values. |
| `process.comm` | `comm`, excluding precisely one terminal LF. |
| `process.executable_link` | `target`, the full observed link string. A separately referenced `deleted_marker` is emitted for a literal trailing ` (deleted)`. |
| `namespace.link` | `namespace_type` and positive unsigned 32-bit integer `namespace_id`, from a matching `pid:[ID]`, `net:[ID]` or `mnt:[ID]` link. |

The distribution grammar recognizes assignments, blank lines, comments,
unquoted tokens and one single- or double-quoted value. It applies bounded
shell-style literal unescaping, validates UTF-8 and checks selected
identifier/version alphabets. It rejects expansion, commands, continuations
and concatenated quoting. Duplicate selected keys withhold the value. A
vendor field describes the acquired file and its provenance. Local override
configuration and effective host identity are outside that observation.
[os-release specification](https://www.freedesktop.org/software/systemd/man/latest/os-release.html)

Stat uses the last closing parenthesis followed by a space, after the
verified source PID prefix. The comm bytes inside can contain spaces,
parentheses and newlines. The numeric prefix anchors column 22. The parser
validates selected numeric ranges and treats other numeric columns as
uninterpreted. Status preserves the rendered name and state description
independently of comm and the stat state. The four credential slots are
positionally parsed only when all four tokens are delimited. Unknown status
keys, including memory and signal information, remain available in the raw
record. [proc_pid_stat(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) · [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)

Mount rows preserve the worker-view declarations and kernel escape
spellings. The optional mountinfo tags remain uninterpreted. Recorded
visibility options describe that line's mount view. Multiple matching mount
lines stay separate and retain their common interval. A completed
enumeration covers the acquired selection in that view. Its scope claim
records selected and enumerated counts, limits and successful batches.
[proc_pid_mountinfo(5)](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html) · [Kernel procfs mount options](https://cdn.kernel.org/doc/html/latest/filesystems/proc.html)

## Acquisition identity and time

`source_index` identifies one verified frame in a sorted artifact.
`sources[i].payload` identifies the acquisition artifact ID and extent.
`metadata_offset` addresses the volatile frame header and `name_bytes`
specifies the length of the collector-generated name directly before the
payload. Parent PID values taken from stat or status have lexical field
references. The sampled directory PID in a source name is transport metadata
with its own extent. Worker-generated numeric values and lists have
positive payload references and retain their collector-generated provenance.
A shared object digest can support multiple distinct acquisitions.

Every substantive row has a positive raw reference within that frame.
Field references address the actual spelling, including leading zeroes,
quotes and escapes prior to transformation. For example, in the independent
B2 vector `process_group_id=42` resolves to the four bytes `0042` at offset
22 in the stat sample. The status `Tgid` and `Pid` tokens both resolve to
`42` at offsets 47 and 55 respectively. An escaped distribution
`PRETTY_NAME` resolves to its quoted expression. Non-UTF-8 names and link
targets use reversible byte-to-code-point mapping with
`"encoding":"latin-1"`. A present empty token uses its lexical delimiters
as support where the value has zero bytes. [Independent field vectors](../tests/fixtures/normalized-b2-fields.golden.json)

The interval records realtime start and end and monotonic start and end in
nanoseconds. Realtime can step backwards. Uptime reports the two proc
quantities numerically as exact decimal strings in seconds. Idle time is
aggregate processor idle time and can exceed uptime. Stat start ticks retain
their Linux boot-relative unit. The source inventory supplies no tick
frequency or justified absolute event timestamp conversion.
[proc_uptime(5)](https://man7.org/linux/man-pages/man5/proc_uptime.5.html)

A PID and start tick can contribute to an identity candidate in the
appropriate capture, PID view and time context. Namespace IDs are sampled
link identifiers that can recur after teardown or across captures. The
PID-1 namespace probe, worker links, procfs self link, NSpid hierarchy and
target process links describe distinct subjects or views. Before/after
stat, exe and net observations retain their own offsets and intervals. A
verified `source_changed` stat-after sample preserves the second valid
record as partial. Different executable and net samples preserve both
values and the original scope's change reason. Reads can race with exit,
reuse, namespace changes, access changes and task state changes between
samples. Executable target text describes the readlink result, with its
literal suffix if present. Process fields and capability/seccomp values
supply observations for later investigation under their original scope.

## Partial sources and runtime validation

Acquisition coverage stays on the copied scope ledger. Interpretation is
recorded independently in each source row. A failure-marked scalar cannot
supply a complete value. Status projection uses LF-terminated kernel
lines and retains an unterminated suffix in a diagnostic even when the
frame reports success. Vendor assignments can end at a confirmed EOF.
After a read failure only their LF-terminated prefix supplies values.
The stat start-tick token needs a trailing delimiter. A complete enumeration can legitimately
be empty. A failed enumeration with an admitted list retains the selected
IDs and its acquisition reason. A failed directory or link can have zero
bytes and a precise scope/source reason. Optional fields absent from a
sample are omitted. Missing essential status fields carry null and
`absent`. Invalid numerics, duplicates, unsupported state values and
malformed tokens carry null, a bounded reason and a positive raw extent
when bytes are available. Unrecognized syntax is represented by a bounded
diagnostic where applicable. Parser failures and callback contract
violations have distinct dispositions. Shared resource failures abort the
invocation.

Normalized 1.1 and registry 1.1 retain the envelope, manifest binding and
coverage conventions from 1.0. Each new parser descriptor is version
`1.0`. `linux.stat_sample` produces the new `process.stat` kind. The
historical `linux.stat` 1.0 and its `process.identity_candidate` kind
remain in the 1.0 registry with their original meanings. The boot, fixture,
passwd and syslog parsers retain their existing component versions.
Normalized 1.1 imports shared shapes from the installed 1.0 schema. Original,
analysis and checkpoint contracts remain version 1.0.

Before private publication, the producer checks canonical structural limits
and validates with the installed schema. A separate semantic pass checks
the source binding, subject, record boundaries and full field projection
from the immutable input, including the exact field reference, value,
encoding and reason. Parser selection binds the verified source format,
version, selector and source type. Object bytes and immutable frame views
are reused. The observation identifier binds the exact manifest digest,
parser and version, kind and artifact-relative record extent. Canonical
ordering and effective limits bind reproducible bytes and payload digest.
The existing no-replace publisher retains retry and post-rename durability
semantics.

## Capacity and qualification

Normalized 1.1 allows 98,304 JSON nodes and 196,608 total work units.
The 1 MiB metadata, 2,048 row, 8,192 reference, 24 depth and 4,096 string
bounds and ten-second cooperative deadline still apply. Original
verification independently spends at most 131,072 work units and uses the
65,536-node input limit, subject to lower operator limits. Verification
charges the same invocation-wide work balance and shares the deadline.
The old node and shared-work ceilings independently reject the dense
combined workload. Higher output limits apply only to normalization 1.1.
Explicit lower caps remain effective. Oversized output terminates before
publication and exposes a stable limit reason.

### Controlled maximums

The maximum-byte combined fixture has 1,188 frames and 4,292,312 original
bytes, including malformed and restricted sources. The dense fixtures
provide all 32 selected PIDs with valid stat, comm, status, executable and
namespace records. Each dense variant has 64 stat samples, 33 status samples
including the worker, 32 comms, 64 executable links, 137 namespace links and
four independently attributable enumeration frames. The combined dense
variant adds the 295-frame system fixture. Measurements include
verification through synced publication. References count the source
extents plus positive observation, field and diagnostic references. Rows
count sources, observations and diagnostics.

| Fixture | Frames | Original bytes | Observations | Fields | References | Total rows | JSON nodes | Output bytes | Work |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Dense volatile | 893 | 80,226 | 345 | 1,814 | 3,052 | 1,238 | 68,237 | 693,521 | 145,412 |
| Dense combined | 1,188 | 1,646,048 | 345 | 1,814 | 3,350 | 1,536 | 80,604 | 837,241 | 175,071 |
| Maximum-byte combined | 1,188 | 4,292,312 | 140 | 529 | 2,052 | 1,523 | 61,199 | 950,575 | 143,198 |

| Fixture | Elapsed (s) | Schema (s) | Semantics (s) | Traced peak (bytes) | Process peak RSS (KiB) |
|---|---:|---:|---:|---:|---:|
| Dense volatile | 9.085 | 7.744 | 0.208 | 4,479,121 | 60,760 |
| Dense combined | 5.368 | 4.440 | 0.131 | 6,962,638 | 64,984 |
| Maximum-byte combined | 6.209 | 4.959 | 0.132 | 8,551,946 | 82,712 |

These Python 3.14.10 runs used `tracemalloc` and timed validation
independently. Dense combined ran in isolation after one traced run
concurrent with regression testing reached the ten-second deadline.
The other timings include concurrent load. Peak RSS is a whole-interpreter
high-water mark. The maximum-byte test also exercised historical 1.0 output
and exhaustion while retaining the prior product.

Dense combined left 21,537 work units and 17,700 JSON nodes. The
maximum-byte output left 98,001 metadata bytes. Dense volatile produced
340 parsed, four partial and 549 unsupported sources. Dense combined
produced 340 parsed, four partial, 841 unsupported and three parser record-byte limit
interpretations from the existing system parsers. The maximum-byte fixture
produced 140 parsed, 32 partial, 160 malformed, 12 unavailable, 841
unsupported and three parser record-byte limit interpretations. There were zero
parser failures in these fixtures. Reproduce with
`LINVEST_MEASURE_B2=1`, the private ext4 test parent, and
`.venv/bin/python -m pytest -qs tests/test_normal_linux.py tests/test_system.py -k 'maximum_valid_process_population or (test_system_work_budget_and_explicit_recovery and maximum)'`.

### Ordinary-user operation

One installed-wheel capture per profile ran on Kali Rolling 2026.4 x86-64,
Linux 7.2.15+kali-amd64 on the established private ext4 parent as UID 1000
with zero effective capabilities. A separate numeric proc-directory count
bracketed capture. Those counts describe the visible view at two other
instants. The worker admitted the 32 selected entries in each case, with
`record_limit` retained. Capture, digest-bound verification and
audit-filtered normalization returned 0 for both profiles.

| Profile 1.0 | Visible before / after | Selected | Artifacts / frames | Original bytes | Parsed | Partial | Malformed | Unavailable | Unsupported | Failed | Limit |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `linux-volatile` | 289 / 289 | 32 | 10 / 381 | 142,720 | 147 | 4 | 0 | 225 | 5 | 0 | 0 |
| `linux-system` | 289 / 292 | 32 | 16 / 466 | 186,602 | 148 | 4 | 0 | 232 | 82 | 0 | 0 |

The volatile scope ledger contained five complete and two partial scopes.
The system ledger contained six complete, seven partial and one unavailable
scope. Permission denials affected 225 volatile and 229 system source rows.
The system profile also recorded two `source_absent` and one
`unsupported_source` rows. The unavailable scopes and record-limit
coverage survived without invented observations.

Each profile produced 151 B2 observations. There were 64 stat, 33 status,
32 comm, eight namespace and four enumeration observations, plus one each
for boot, release, architecture, distribution, uptime, worker PID, worker
EUID, proc self, proc mount and proc mount flags. The system profile also
produced 74 account observations with the existing parser.

| Profile | Fields | References | JSON nodes | Output bytes | Work |
|---|---:|---:|---:|---:|---:|
| `linux-volatile` | 1,416 | 1,948 | 39,086 | 401,832 | 84,450 |
| `linux-system` | 1,638 | 2,329 | 47,565 | 494,997 | 104,744 |

| Profile and interpreter | Elapsed (s) | Schema (s) | Semantics (s) | Traced peak (bytes) | Peak RSS (KiB) |
|---|---:|---:|---:|---:|---:|
| Volatile · 3.14.10 source | 4.502 | 3.648 | 0.094 | 3,279,432 | 39,908 |
| Volatile · 3.11.15 wheel | 5.766 | 4.489 | 0.160 | 4,632,520 | 41,960 |
| System · 3.14.10 source | 6.641 | 5.298 | 0.133 | 3,844,962 | 41,156 |
| System · 3.11.15 wheel | 9.025 | 7.434 | 0.232 | 5,703,947 | 43,596 |

A per-invocation seccomp filter denied socket creation and use and blocked
fork, clone and exec syscalls. Direct socket and exec probes returned
`EPERM`. Python audit hooks denied the corresponding network and process
APIs throughout CLI import and execution. Both interpreters produced
identical normalized bytes for each original. Independent `jq -cS`
encoding matched each payload digest. Original bytes, file timestamps,
identities, modes and sizes were preserved. Products were private with
0700 directories and 0600 files. Explicit 1.0 regeneration matched a
separate checkout of `b75093d` on both live inputs. The historical 8,451-byte
synthetic golden matched under the same denials on both interpreters.
Installed synthetic collect, verify, replay and analyze all returned 0.

The timing measurements include instrumentation and other host load.
Budgets remain cooperative around schema traversal and kernel I/O.
Qualification is specific to this host, its procfs visibility and
the measured fixture populations. The retained metadata, row, reference,
node and work ceilings can still bind on different mixtures of valid data.

### Regression and package qualification

| Gate | Result |
|---|---|
| CPython 3.14.10 source | `.venv/bin/python -m pytest -q -ra` passed 767 cases in 209.13 s, with zero skips. |
| CPython 3.11.15 installed wheel | `python -I -m pytest -q -ra -o pythonpath=` with the checkout test directory from `/tmp` passed 767 cases in 163.97 s, with zero skips. |
| Baseline regression | Collected node IDs include all 723 from `b75093d` and 44 additions. Existing 1.0 assertions run through the explicit historical entry point where their expected version matters. |
| Static and frozen products | Ruff lint, format and security rules, strict mypy on 30 modules and Draft 2020-12 schema checks passed. All eight frozen checksums, `jq -cS .payload analysis.json` against the independent canonical vector, the historical normalized golden and the independent B2 field and span vectors passed. |
| Offline environment and packaging | `uv lock --check --offline`, `uv sync --locked --offline --check` and both `uv pip check --offline` checks passed. The offline setuptools 80.9.0 wheel build used `--no-build-isolation`. Offline reinstall and 39 wheel/source/installation member comparisons passed. |
| Publication safety | Shared budget exhaustion, invalid generated products, pre-rename cleanup and retry, and the post-rename sync-unconfirmed outcome passed. |

Wheel SHA-256 `0b7b4c2f6434f98754ebddc564eefd354746bda7f04256f529eb7a4d8358b897`.

## M10-B2-R1 projection completeness

Review baseline `b73c35f` accepted a candidate that removed one valid
`proc.mountinfo` row while keeping the source `parsed`. It also accepted
omitted, substituted and duplicated diagnostics, and a candidate that
replaced a valid row with an invented parser failure. The reproductions
mutated the generated candidate before the normal production validation
and publication gates.

The semantic pass now walks every B2 source's record boundaries from the
verified immutable bytes. Each successful record must match one
observation with the same extent and complete field projection. Each
malformed, incomplete, limited or partially interpreted record must match
its expected diagnostic codes and exact extents. The pass consumes each
source's observations and diagnostics in record order, rejects any
unmatched row and recomputes the interpretation status. An empty
observation set remains valid for empty, unavailable or wholly failed
sources when supported by the source and its outcomes.

The producer records actual recoverable callback and parser-contract
failures separately from the wire candidate. Entries identify the verified
source index, exact record extent and stable failure code. Each entry is
bounded by an emitted diagnostic subject to the existing admission budget.
Validation consumes these entries without re-invoking the failed callback.
Another valid record in the same source remains publishable with
`partial` status. Shared work or time exhaustion still aborts the
invocation. The regression suite exercises pre-publication exhaustion in
both the callback and projection pass, prior product preservation and
byte-identical retry.

Candidate indexes hold references to the rows admitted by the existing
row and reference budgets. On replay, each B2 source is segmented once
and each eligible segment is interpreted at most once by the installed
grammar. Replay charges shared work for every segment, including skipped
and malformed ones. The validator checks consistency between the
producer's output, its recorded runtime outcomes and its verified
snapshot. Acquisition completeness, evidence authenticity and the
correctness of the installed grammar require separate evidence.
Normalized versions, grammars, historical 1.0 behavior, fixtures and
resource ceilings retain their existing definitions.

### Matched capacity measurements

Each pair normalized the same generated original from the review baseline
and R1 in separate CPython 3.14.10 processes on private ext4. The products
matched byte-for-byte in all three pairs. Observation, field, reference,
row and node counts also matched. Traced elapsed time covers verification
through publication. RSS is the interpreter's peak resident memory. These
are single-run comparisons under tracing.

| Fixture | Frames | Observations / fields / refs | Output bytes | Semantic work before → after | Total work before → after |
|---|---:|---:|---:|---:|---:|
| Dense volatile, 32 valid PIDs | 893 | 345 / 1,814 / 3,052 | 693,520 | 1,615 → 1,615 | 145,412 → 145,412 |
| Dense combined, 32 valid PIDs | 1,188 | 345 / 1,814 / 3,350 | 837,839 | 1,913 → 1,913 | 175,071 → 175,071 |
| Maximum-byte combined | 1,188 | 140 / 529 / 2,052 | 952,913 | 4,675 → 5,923 | 143,198 → 144,446 |

| Fixture | Elapsed (s) | Schema (s) | Semantics (s) | Traced peak (bytes) | Peak RSS (KiB) |
|---|---:|---:|---:|---:|---:|
| Dense volatile | 4.909 → 4.884 | 4.064 → 4.097 | 0.139 → 0.129 | 4,600,383 → 4,612,796 | 40,824 → 40,480 |
| Dense combined | 5.997 → 5.880 | 4.922 → 4.824 | 0.154 → 0.141 | 7,098,505 → 7,099,443 | 43,004 → 43,180 |
| Maximum-byte combined | 4.188 → 4.292 | 3.301 → 3.391 | 0.096 → 0.091 | 8,850,196 → 8,847,828 | 45,512 → 45,692 |

The maximum-byte case charged an additional 1,248 units for skipped
or malformed B2 extents previously outside semantic replay. Dense
combined remained the largest work consumer and left 21,537 units
under the existing ceiling. The benchmarks cover the qualified fixtures
and one host with a cooperative deadline.

### R1 regression and packaging

The private ext4 qualification ran 781 cases on CPython 3.14.10 source
(`pytest -q -ra`, 199.44 s) and 781 on the CPython 3.11.15
installed wheel (isolated mode from `/tmp`, source `pythonpath` disabled,
190.25 s), with zero skips. Collection preserved all 767 baseline cases
and added 14. The new cases reject candidate mutations before publication,
exercise recoverable failures within one multi-record source and verify
exhaustion, prior output preservation and successful retry.

Ruff lint, formatting and security rules, strict mypy on 30 modules and
both normalized schema checks passed. All eight historical checksums,
the independent canonical analysis comparison and B2 byte-span vectors
passed. Both interpreters produced the historical 8,451-byte normalized
1.0 golden under kernel and Python network and process-execution denials.
Installed synthetic collect, verify, replay and analyze each returned 0.

Offline lock, locked sync in check mode and both dependency checks passed.
The offline build used pinned setuptools 80.9.0 with `--no-build-isolation`.
Offline reinstall and 39 wheel/source/installation member comparisons
passed. Wheel SHA-256
`80ce4b30da277ff3b57407edaf26706a7309d1f28408c4753475eecc5fb6d146`.

## Recommended M10-B3 scope

Parse the installed TCP, UDP and Unix table rows, descriptor selections and
socket-link tokens with bounded lexical provenance. Keep per-table worker
namespace context and individual process, FD and namespace intervals.
Measure header and row variants, valid dense tables, descriptor churn,
truncation and missing or changed namespace samples under mixed B2/B3
inventories. Defer socket ownership and contradiction evaluation to M11.
