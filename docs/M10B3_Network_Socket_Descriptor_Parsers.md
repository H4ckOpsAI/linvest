# M10-B3 network, socket and descriptor normalization

Normalized 1.2 is available through `linvest normalize --normalized-version
1.2 --case CASE BUNDLE` and the corresponding Python `normalize(...,
version="1.2")` entry point. Omission retains the existing live 1.1 and
synthetic 1.0 defaults. Both historical versions remain explicitly
selectable. The normalized 1.2 registry inherits the 1.1 descriptors and
adds seven installed components at parser version 1.0. Products are
restricted and bound to the original manifest SHA-256.

## Installed source coverage

The installed `linux-volatile` and `linux-system` 1.0 profiles include the
same volatile transport. Linux x86-64 is the installed platform. Volatile
artifacts use source format `linvest.linux-observations`, version `1`,
and begin with `LINVOBS\x01`. A record carries a big-endian `!HB I QQQQ`
header, an ASCII frame name and a byte payload. The header records the
name length, reason index, payload length, UTC interval and monotonic
interval. Original verification checks the complete frame inventory, scope,
sequence, acquisition claims and each admitted extent before dispatch.

| Acquisition scope | Verified frame name | Installed component | Observation kind |
|---|---|---|---|
| `tcp` | `tcp` | `linux.tcp` | `socket.tcp4` |
| `tcp6` | `tcp6` | `linux.tcp6` | `socket.tcp6` |
| `udp` | `udp` | `linux.udp` | `socket.udp4` |
| `udp6` | `udp6` | `linux.udp6` | `socket.udp6` |
| `unix` | `unix` | `linux.unix` | `socket.unix` |
| `visible` | `PID/fd.entries` | `linux.fd_entries` | `descriptor.enumeration` |
| `visible` | `PID/fd.N` | `linux.fd_link` | `descriptor.link` |
| Each table scope | `ns.net` preceding the table | `linux.namespace` | `namespace.link` |
| `visible` | `PID/ns.net`, `PID/net.after` | `linux.namespace` | `namespace.link` |
| `visible` | `PID/stat.before`, `PID/stat.after` | `linux.stat_sample` | `process.stat` |
| `context` | `worker.ns.net` | `linux.namespace` | `namespace.link` |

New dispatch checks the exact source format, version, usable volatile
source type, acquisition scope and frame name. A table's frame name equals
its scope. The installed descriptor pattern `fd.<number>` is a registry
marker. It routes only a verified `PID/fd.N` in `visible`, where PID is
one to ten decimal digits starting with 1–9 and N is canonical decimal
zero or one to ten digits starting with 1–9. The interpreted descriptor
range is 0 to 2,147,483,647. A lexically admitted out-of-range selector
receives a diagnostic supported by the frame metadata. The registry is
closed to external callbacks and the collector is unchanged.

A network table artifact samples the pinned worker's `ns.net` and then
the table. A target process can have independent before and after samples,
so interpretation preserves the artifact, attempt, scope, frame name and
both timestamps for every sample. For example, the process directory
encoded in `42/fd.0` identifies a sampled directory reference within that
acquisition. The `stat` samples carry independent start ticks. Source
reasons and scope coverage preserve observed change and access failures.
An inode value can recur across table namespaces, captures and descriptors.
M11 owns any join, ownership conclusion, contradiction evaluation or
detection. Each observation's ID binds the manifest, installed parser
version, kind and exact record coordinates.

## TCP and UDP grammar

The kind encodes protocol and family. The supported LF-terminated
headers declare `sl local_address rem_address st tx_queue rx_queue tr
tm->when retrnsmt uid timeout inode`. `remote_address` is another installed
kernel spelling. UDP also admits the `ref pointer drops` header suffix.
Horizontal spaces and tabs can separate columns. Data rows combine
`address:port`, `tx_queue:rx_queue` and `tr:tm->when` tokens. The schema
requires the core through inode and the parser admits a bounded suffix
of kernel numeric or pointer-display tokens, including the shorter TCP
request and TIME_WAIT rows. It checks the slot, timer, retransmit and
timeout columns to establish layout. Their values and the trailing
columns remain available in the original.

| Fields | Type and exact span |
|---|---|
| `local_address`, `remote_address` | Canonical IP text, backed by the 8 or 32 hexadecimal address digits. Reverse bytes inside each 32-bit rendered word while preserving the order of the four IPv6 words. |
| `local_port`, `remote_port` | Unsigned integer 0–65,535, backed by four hexadecimal digits each. |
| `state_code`, `state` | Unsigned byte and protocol-specific label, both backed by the same two hexadecimal digits. TCP maps 1–12 to the kernel TCP states. UDP maps 1 to `connected` and 7 to `unconnected` for datagram peer association. Other codes are `unknown`. |
| `tx_queue`, `rx_queue` | Unsigned 32-bit integer from each eight-digit hexadecimal token. These are the quantities rendered by the applicable table implementation. Their meaning varies with protocol and state, including TCP listening and UDP memory accounting. |
| `uid` | Unsigned 32-bit integer from the observed decimal UID, in the reader's proc rendering context. |
| `socket_inode` | Canonical unsigned 64-bit decimal string. A table can render zero. The value uses a string to preserve the full range through the signed-64-bit JSON integer boundary. |

Address text uses canonical dotted IPv4 and lower-case compressed IPv6,
with explicit dotted-quad notation for IPv4-mapped IPv6. The conversion
uses the installed x86-64 proc representation and requires no name
resolution, network I/O or service databases.
[Linux TCP proc documentation](https://docs.kernel.org/6.12/networking/proc_net_tcp.html) ·
[TCP IPv4](https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_ipv4.c) ·
[TCP IPv6](https://github.com/torvalds/linux/blob/master/net/ipv6/tcp_ipv6.c) ·
[UDP IPv4](https://github.com/torvalds/linux/blob/master/net/ipv4/udp.c) ·
[UDP IPv6 header](https://github.com/torvalds/linux/blob/master/include/net/transp_v6.h) ·
[TCP state constants](https://github.com/torvalds/linux/blob/master/include/net/tcp_states.h) ·
[Datagram connect](https://github.com/torvalds/linux/blob/master/net/ipv4/datagram.c)

## Unix-domain grammar

The header declares `Num RefCount Protocol Flags Type St Inode Path`.
The row admits the 8–16 digit hexadecimal slot display, required zero
protocol column, unsigned 32-bit hexadecimal `reference_count` and
`flags`, unsigned 16-bit `type_code`, unsigned byte `state_code` and
unsigned 64-bit decimal `socket_inode`. The `socket_type` label maps 1,
2 and 5 to stream, datagram and seqpacket. The `state` label uses the
Unix socket state enumeration, whose 0–4 values render as free,
unconnected, connecting, connected and disconnecting. Unknown codes
retain their numeric values. Slot and pointer displays remain in raw
evidence.

When the inode ends the row, `address_kind` and `path` are absent. A lone
separator yields `address_kind: empty` with a one-byte delimiter citation.
After one separator the entire suffix is the displayed path, including
leading and trailing whitespace. Its derived text uses UTF-8 where valid
and reversible Latin-1 with an explicit encoding label otherwise. An
initial `@` yields the rendering category `displayed_abstract`.
The kernel substitutes `@` for NUL bytes and a filesystem path can itself
begin with `@`. Other displayed paths yield `filesystem`. Paths are
values for offline interpretation and remain unopened.

Procfs can emit unescaped LF inside a displayed address of up to 108
bytes. The renderer emits a separate LF after the record. Where a
captured LF can belong to either an address or a record terminator,
affected physical spans receive `ambiguous_record` diagnostics.
Interpretation continues at independently supported sibling boundaries.
The complete rendered bytes remain resolvable in the original.
[Linux Unix table renderer](https://github.com/torvalds/linux/blob/master/net/unix/af_unix.c) ·
[Linux Unix address layout](https://github.com/torvalds/linux/blob/master/include/uapi/linux/un.h)

## Descriptor projections and exact bytes

`selected_descriptors` is an ordered integer array supported by the whole
LF-separated enumeration payload. It preserves the collector's selection
order and up to 16 entries for each of the 32 selected process positions.
A restricted list is partial. An empty successful list is empty. An empty
`record_limit` list stays partial. Acquisition failures carry their
original reason and interval.

A successful positive link must be exactly `socket:[INODE]` with a
canonical positive unsigned 64-bit decimal inode. Its observation cites
the payload and `socket_inode` cites the digits alone. PID and descriptor
number come from the independently verified frame name. The name extent
starts at `payload.offset - name_bytes`. The header begins at
`metadata_offset`.

A successful zero-byte link yields `disposition: filtered`. The
observation and disposition both cite the verified header and frame name
as one positive metadata extent. Its flags, size and name establish a
successful frame for this descriptor with payload length zero. The
payload extent itself remains zero. An acquisition failure yields
`unavailable` and a malformed link yields a bounded diagnostic.
Non-socket target paths and file types are outside the observation.

Independent golden vectors pin examples including these record-relative
spans. The complete vector file covers descriptors, IPv4, IPv6, Unix
paths and exact field boundaries.
[`normalized-b3-fields.golden.json`](../tests/fixtures/normalized-b3-fields.golden.json)

| Record | Exact input and span | Derived value |
|---|---|---|
| TCP4 local address | `0100007F`, offset 5, length 8 | `127.0.0.1` |
| TCP6 local address | `B80D012078563412F0DEBC9A04030201`, offset 5, length 32 | `2001:db8:1234:5678:9abc:def0:102:304` |
| TCP6 peer | `0000000000000000FFFF00000100007F`, offset 43, length 32 | `::ffff:127.0.0.1` |
| FD zero socket link | `18446744073709551615`, offset 8, length 20 | `18446744073709551615` |
| Descriptor selection | `4\x0a0\x0a2\x0a1\x0a3`, offset 0, length 9 | `[4,0,2,1,3]` |
| Filtered descriptor | Frame header plus `42/fd.2`, length 46 | `filtered` |

## Record completeness and publication

A bounded header pass admits the table layout before row parsing.
A complete header alone represents a valid empty table. A missing,
incomplete or malformed header has a distinct source outcome. An
invalid header gates its remaining extent, which receives a diagnostic.
Rows require LF boundaries and have a 512-byte admission bound. A
truncated table emits complete defensible matches and a precise diagnostic
for an incomplete tail. A source with an acquisition limitation cannot
be fully interpreted. A header is a structural record and contributes
zero observations.

The trusted projection validator replays the admitted record boundaries,
field transforms, exact references, diagnostics and interpretation
status against immutable evidence. It compares the emitted observation
and diagnostic streams by source and record order. It preserves valid
siblings after installed callback failures and consults the independent
runtime failure ledger for those precise record coordinates. Exhaustion
of the shared work, memory or time policy rejects the candidate.
Regression mutations delete, duplicate, reorder and transplant rows,
substitute lexical spans or a decoded value, convert failures into other
diagnostics, add a header observation, alter filtered metadata and
invent a runtime failure. Exhaustion and publication injections preserve
an earlier product and the original. A pre-rename interruption is
cleaned up and a confirmed-visible post-rename failure preserves the
complete new product with the existing sync-unconfirmed disposition.

## Capacity policy and measurements

1.2 reuses the verified immutable snapshot and source descriptors and
selects the installed schema branch by kind. It uses the established
structural and schema work reservations, single canonical envelope and
independent semantic replay. Exact field references and existing
publication remain in the same shape. No schema validation pass was
removed. The assembly and semantic passes count the same aggregate rows
and references independently. All phases share the original monotonic
deadline and work balance. Operator configuration can lower any bound.
Original verification applies the lower original limits to the same
invocation and all acquisition bounds retain their historical settings.

| Normalization limit | 1.1 | 1.2 | Basis |
|---|---:|---:|---|
| Aggregate derived rows | 2,048 | 3,584 | 2,880 on the dense valid combined workload |
| Reference extents | 8,192 | 16,384 | 12,758 on the dense valid combined workload |
| Canonical JSON nodes | 98,304 | 245,760 | 217,042 with fields and field references counted individually |
| Metadata bytes | 1,048,576 | 2,621,440 | 2,212,299 in the measured dense valid envelope |
| Shared work units | 196,608 | 524,288 | 453,669 in the same workload, including original verification |
| Depth, string characters and cooperative seconds | 24 / 4,096 / 10 | 24 / 4,096 / 10 | Existing limits |

Derived memory is bounded by the row and node ceilings, one bounded
record per callback, the admitted row byte total, the manifest comparison
copy and canonical serialization buffers. The original can retain up to
32 MiB of physical objects, plus the in-flight artifact subject to its
per-artifact ceiling. Python object allocation, schema and encoding
scratch space contribute to the interpreter RSS. The table measurements
are process RSS high-water marks and timings are cooperative. The
envelope can exhaust its policy on larger valid input mixes.

| Synthetic workload | Original bytes | Sources / observations / diagnostics | Output bytes | Work | Nodes | References | Elapsed | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Dense combined, 512 socket links and 800 socket rows | 1,741,931 | 1,188 / 1,689 / 3 | 2,212,299 | 453,669 | 217,042 | 12,758 | 4.424 s | 73,436 KiB |
| Dense combined, mixed descriptor outcomes and 800 socket rows | 1,741,067 | 1,188 / 1,593 / 35 | 2,183,100 | 448,317 | 214,500 | 12,598 | 5.890 s | 88,348 KiB |
| Approved maximum-byte combined, evaluated as 1.1 | 4,292,312 | 1,188 / 140 / 195 | 955,241 | 144,447 | 61,199 | 2,052 | 1.532 s | 88,348 KiB |
| Same maximum-byte original, evaluated as 1.2 | 4,292,312 | 1,188 / 172 / 717 | 1,052,422 | 175,908 | 69,671 | 2,638 | 2.461 s | 88,348 KiB |

The mixed run includes 384 socket links, 32 filtered descriptors,
64 unavailable link sources and 32 malformed links. Both dense runs
use all 32 processes and 16 positions per process. The independent
truncation test fills the 128 KiB TCP acquisition, retaining two
complete duplicate-valued rows with distinct evidence coordinates and
accounting for the long partial tail. The 3,300 valid table-row input
with a dense descriptor population is admitted as an original and
rejected at `limit.references` in the measured run. Lower operator
limits on the dense valid fixture independently rejected at 2,200 rows,
6,500 references, 100,000 nodes, 1,200,000 metadata bytes and 220,000
work units. Publication tests verify retry determinism and earlier-product
retention.

Historical requalification exercised the approved dense volatile and
combined B2 fixtures. The 1.1 dense volatile case used 145,412 work
units, 68,237 nodes and 3,052 references. The 1.1 dense combined case
used 175,071 work units, 80,604 nodes and 3,350 references. Each published
345 observations. Byte sizes on these fixture re-creations include the
individual acquisition metadata.

## Ordinary-user qualification and limits

Kali Rolling 2026.4, Linux 7.2.15+kali-amd64, ext4, UID 1000 and zero
effective capabilities. The two public profiles were captured with
controlled loopback and Unix sockets open. The fixture used only loopback
TCP and UDP endpoints and local Unix addresses. Normalization ran in
separate interpreters with seccomp denying socket, send, fork, clone and
exec operations and Python audit hooks denying the corresponding APIs.
Direct socket and exec probes returned `EPERM`. Capture, digest-bound
verification and normalization returned 0 on both profiles.

| Profile | TCP4 physical / interpreted | TCP6 | UDP4 | UDP6 | Unix | Descriptor positions / interpreted | Table namespaces |
|---|---:|---:|---:|---:|---:|---:|---:|
| `linux-volatile` | 24 / 24 | 5 / 5 | 11 / 11 | 2 / 2 | 1,109 / 476 | 0 / 0 | 5 / 5 |
| `linux-system` | 25 / 25 | 6 / 6 | 15 / 15 | 2 / 2 | 1,117 / 479 | 0 / 0 | 5 / 5 |

The Unix table accounted for 633 and 638 ambiguous physical lines,
respectively. All 32 selected target processes per profile had
unavailable FD enumeration and before/after network namespace sources
due to permissions. Both worker context namespace samples parsed.
The volatile profile had 225 unavailable frames. The system profile had
232 unavailable frames, including 229 permission denials, two absent
sources and one unsupported source. Its journal scope was unavailable.
Both profiles preserve complete, partial and unavailable coverage in
their original scopes as applicable. Physical-line counts are counts of
the installed textual rendering.

| Profile | Original bytes | Artifacts / frames | 1.2 bytes | Work | Nodes | References | Elapsed 3.14 / 3.11 | Peak RSS 3.14 / 3.11 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `linux-volatile` | 152,943 | 10 / 381 | 1,126,128 | 235,450 | 112,191 | 7,091 | 4.337 / 4.647 s | 41,020 / 40,504 KiB |
| `linux-system` | 200,701 | 16 / 466 | 1,232,519 | 258,452 | 121,994 | 7,565 | 5.197 / 5.756 s | 41,900 / 41,496 KiB |

Both 1.2 envelopes matched byte-for-byte across the interpreters.
Independent `jq -cS` reconstruction matched each payload digest and
envelope. Both historical versions regenerated the exact bytes produced
by a separate source extraction of `a416cdc` on the same originals.
The 8,451-byte normalized 1.0 golden also matched under execution denial.
The original bytes and file metadata were unchanged and the products
used private directory and file modes.

The ordinary-user controlled process qualification supplied one explicit
PID selection to the coordinator in a private harness. The installed
collector sampled the process's real procfs records, including a local
socket pair and a duplicated descriptor. Both denied interpreters
published identical 780,846-byte outputs. All 16 selected descriptor
positions were interpreted, with three socket links over two distinct
inode values and 13 filtered links. The target's before and after
network namespace samples were available. The 92,517-byte original
normalized in 5.218 and 3.849
seconds, respectively, at 39,496 and 38,736 KiB peak RSS. The product
used 164,787 work units, 78,260 nodes and 5,306 references.

## Static and package qualification

The CPython 3.14.10 source suite passed all 832 cases in 477.33 seconds.
The isolated CPython 3.11.15 installed-wheel suite passed all 832 cases
in 308.26 seconds with source pythonpath disabled. Both runs used the
private ext4 test parent and had zero skips. Collection preserved all
781 approved test IDs and added 51 cases. Under concurrent qualification
the wheel reached the ten-second shared deadline in a dense mix.

Ruff lint, format and security rules and strict mypy passed on 31
package modules. All six installed schemas passed the Draft 2020-12
schema check. All eight frozen checksums and the independent canonical
analysis comparison passed. The normalized field/span golden and
canonical 1.2 comparisons were exercised through public production
and installed validation.

Offline lock, locked environment and installed dependency checks
passed. The isolated CPython 3.11.15 environment reused the previously
qualified offline dependency installation because its CPython 3.11
mypy wheel was absent from the local download cache. The offline
wheel build used pinned setuptools 80.9.0 with `--no-build-isolation`.
Offline reinstall and comparisons across the wheel, source and
installation matched all 41 package members. Wheel SHA-256
`b97e51b4ffdacc7b89d0ad87c6e5b36c8a76ce2ba51ad5baad60a1996d55a3cb`.

Reproduce the synthetic workloads with the private ext4
`LINVEST_TEST_EXT_PARENT` and
`.venv/bin/python -m pytest -qs tests/test_normal_network.py tests/test_system.py -k 'test_normal_network or (test_system_work_budget_and_explicit_recovery and maximum)'`.
The established B2 recheck uses
`.venv/bin/python -m pytest -qs tests/test_normal_linux.py -k maximum_valid_process_population`.

## M10-B3-R1 resource policy and Unix boundaries

The review baseline `cbcbaae` accepted a `Normalization12Limits()`
object through the Python API for explicit and automatically selected
live 1.1. A synthetic live original reached source enumeration and
candidate construction with 524,288 work units, 245,760 nodes and
3,584 rows. It then rejected the candidate with `schema.invalid` at
`config.metadata_bytes.maximum`. Explicit 1.0 followed the original
admission budget and published at its historical limits.

The CLI and Python entry points select one ceiling by version. A
caller-supplied object is checked by numeric field against that
ceiling before the original is opened. An excessive value produces
`config.limit_value` with the field location. Cross-version objects
with individually admissible values and explicit lower limits are
accepted. The selected built-in policy establishes the budget and
effective product configuration. Automatic version selection starts
with the 1.1 ceiling. A verified synthetic original selects 1.0 and
continues under the original admission budget, retaining historical
automatic regeneration. Original verification uses the lower input
policy and charges the same invocation work balance and deadline.
Resource ceilings and schemas retain their approved values.

An ordinary short-path pair can have the same complete byte rendering
as one socket row whose address incorporates LF and the second row's
entire display. This holds for filesystem-looking, abstract-looking
and non-UTF-8 displays. Record-shaped text inside an address can
therefore continue ambiguity into the next bounded window. Physical
line counts describe LF-delimited spans. Normalized record counts
include only independently supported rows under the installed grammar.

The corrected projection bounds each possible continuation by the
last reachable LF within the address limit. A raw NUL ends the window
because the Linux renderer substitutes `@` for NUL. A candidate
prefix with an inode above the unsigned 64-bit range cannot begin
another address. At restricted EOF a continuation remains possible
only if the captured address can fit in 108 bytes. This includes a
read cutoff immediately after an LF that could be part of the address.
The lookahead needs at most 109 address bytes plus a bounded prefix
match. It leaves the byte projection and diagnostics in source order.
[Linux renderer, v6.12](https://github.com/torvalds/linux/blob/v6.12/net/unix/af_unix.c#L3218-L3256) ·
[Linux filesystem address length, v6.12](https://github.com/torvalds/linux/blob/v6.12/net/unix/af_unix.c#L341-L361)

| Paired synthetic case | Review baseline | Corrected projection |
|---|---|---|
| Adjacent short filesystem rows | Two ambiguous spans | Two ambiguous spans |
| Raw NUL in the middle row | Three ambiguous spans | Two supported rows and one malformed span |
| Out-of-range inode before a valid row | Two ambiguous spans | One supported row and one malformed span |
| Restricted cutoff immediately after an address LF | One shortened candidate | One ambiguous span |
| Restricted continuation at 108 possible address bytes | Ambiguous first span and incomplete tail | Ambiguous first span and incomplete tail |
| Restricted continuation at 109 possible address bytes | Ambiguous first span and incomplete tail | One supported row and incomplete tail |

The independent renderer sweep enumerates 216 combinations of three
records and tests every byte cutoff after the header. Every admitted
span must match a complete record from the known rendering. Public
regressions additionally resolve the exact diagnostic and observation
bytes, retain valid records following overlapping ambiguity, and
verify digest-bound deterministic replay and original preservation.
Conservative ambiguity remains when bytes support multiple renderings
or an apparent continuation could be a malformed sibling. The
corrected first-release 1.2 registry keeps its installed component
identifiers and observation IDs for equally supported records.

### R1 workload and qualification results

The source suite requalified the original dense B2 workloads, both
dense B3 inventories with 512 selected descriptor positions, and
the 4,292,312-byte combined original. Aggregate rows, JSON nodes and
reference counts matched the B3 review measurements. Capture metadata
varied between fixture realizations. Shared work differed by at most
one unit on these matched workload shapes.

| Workload on CPython 3.14.10 | Output bytes | Aggregate rows | Nodes | References | Work | Elapsed |
|---|---:|---:|---:|---:|---:|---:|
| Dense volatile 1.1 | 693,520 | 1,238 | 68,237 | 3,052 | 145,412 | 1.277 s |
| Dense combined 1.1 | 838,451 | 1,536 | 80,604 | 3,350 | 175,071 | 1.607 s |
| Dense valid 1.2, 512 socket links | 2,210,835 | 2,880 | 217,042 | 12,758 | 453,668 | 4.450 s |
| Dense mixed 1.2, 512 selected positions | 2,183,470 | 2,816 | 214,500 | 12,598 | 448,318 | 6.330 s |
| Maximum-byte original 1.2 | 1,052,416 | 2,077 | 69,671 | 2,638 | 175,908 | 1.430 s |

Focused qualification passed 27 cases. The full CPython 3.14.10
source suite passed 858 in 265.26 seconds. The isolated CPython 3.11.15
installed wheel passed 858 in 274.55 seconds with source pythonpath
disabled. Both full runs had zero skips, preserving all 832 baseline
cases and adding 26. The wheel requalified the same row, node and
reference counts and used 453,669, 448,318 and 175,908 work units on
the dense valid, dense mixed and maximum-byte 1.2 cases, respectively.
Ruff lint, format and security rules and strict
mypy passed. Six installed schemas and eight historical frozen
checksums passed with the independent canonical analysis comparison.
The offline lock, existing environments and dependency checks passed.
Pinned setuptools 80.9.0 built the wheel offline and all 41 members
matched the wheel, source and installation. Wheel SHA-256
`91a935a72a1ca2c846e719bdb8ad52027a520b8f4348468869409cf04e9136a4`.

One passive ordinary-user `linux-volatile` original in the established
Kali ext4 environment provided a matched comparison. Kernel and
Python denials covered network and process execution during
normalization. The review baseline and both corrected interpreters
produced identical 1.2 bytes, with 486 established Unix records and
634 ambiguity diagnostics across 1,120 physical data lines. The
1,125,826-byte product used 235,594 work units, 112,255 nodes and
7,095 references. Corrected source and wheel runs took 2.551 and
2.832 seconds at 41,296 and 41,932 KiB peak RSS, respectively. The
same original regenerated byte-identical 1.0 and 1.1 products against
approved main `a416cdc`. Independent `jq -cS` canonical encoding
matched each payload digest and envelope. Original bytes and file
metadata were preserved.

## M10-C boundary

Keep authentication and system parsing grounded in the already installed
file, directory, journal and metadata transports. Give each newly
interpreted grammar positive, empty, restricted and malformed inputs.
Preserve conflicting account records, timestamps with unknown year or
zone, read offsets, permission and rotation gaps, and exact lexical
spans. Qualify the combined B2/B3/C record density before selecting
additional resource policy. Preserve the original verifier ceilings.
M11 can then evaluate scoped identity, timing, coverage and relationship
indexes with replayable evidence.
