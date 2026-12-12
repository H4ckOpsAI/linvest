# M10-C system configuration and authentication normalization

Normalized 1.3 adds lexical declarations, sampled filesystem metadata and
authentication observations from the installed `linux-system` 1.0 profile.
The public command is `linvest normalize --case CASE --normalized-version 1.3
BUNDLE_ID`. The Python API accepts `version="1.3"`. The operation verifies
the original first and publishes a separate restricted dataset. Acquisition
coverage and interpretation status are independent inputs to downstream work.

## Installed source matrix

All system parsers bind to `linvest.linux-system-observations` format version
`1`. Dispatch requires the installed scope, selector, transport source type
and member selection. The original verifier binds this envelope to the
installed collector and profile. Parser component versions for the new
kinds are `1.0`. The `linux.` prefix plus the kind gives the component ID.

| Scope | Installed root and selection | Normalized 1.3 projection |
|---|---|---|
| `accounts` | `/etc/passwd` and `/etc/group`, `account`, single-link regular file | `account.declaration` and `group.declaration`, respectively. Original credential markers are gated at acquisition and verification. |
| `accounts` | `/etc/nsswitch.conf`, `config`, single-link regular file | `identity.nss`. |
| `privilege` | `/etc/sudoers`, `config` | `sudo.declaration` for admitted regular text. |
| `privilege` | `/etc/sudoers.d`, `sudoers.d` | Directory membership metadata, `member` regular text for conventional names, and `metadata` for ignored name forms. |
| `cron` | `/etc/crontab`, `config` | `cron.declaration` with system crontab grammar. |
| `cron` | `/etc/anacrontab`, `config` | `cron.declaration` with anacron grammar. |
| `cron` | `/etc/cron.d`, `cron.d` | Directory and ignored names retained as metadata. Selected regular `member` text uses system crontab grammar. |
| `cron` | `/var/spool/cron/crontabs` and `/var/spool/cron`, `cron.d` | Directory and ignored names retained as metadata. Selected regular `member` text uses user crontab grammar. The `crontabs` directory under the latter is a separate root selector. |
| `cron` | `/etc/cron.hourly`, `/etc/cron.daily`, `/etc/cron.weekly`, `/etc/cron.monthly`, `membership` | Directory metadata and `cron.periodic_member` for each selected child with a sample. |
| `units` | `/etc/systemd/system`, `/run/systemd/system`, `/usr/lib/systemd/system`, `unit` | Root inventory metadata or literal link. A regular `unit-member` carries admitted `.service` or `.timer` text. A `drop-in` directory carries selected regular `.conf` members. Both text selections use `systemd.declaration`. An `enablement` directory carries selected `unit-link` names. Admitted symlink targets on unit, unit-member, drop-in, enablement and unit-link selections use `systemd.link`. |
| `units` | `/lib`, `legacy` | Literal root target when acquired. A sampled directory instead has one fixed `systemd/system` child and the same selection rules under that child. Only the acquired bytes of legacy link targets are interpreted. |
| `ssh` | `/etc/ssh/sshd_config`, `config` | `ssh.declaration` for admitted regular text. |
| `ssh` | `/etc/ssh/sshd_config.d`, `sshd.d` | Directory metadata and `ssh.declaration` for selected regular `.conf` members. |
| `ssh` | `/home`, `own-homes` | Directory metadata for the worker's selected home names. Each `authorized-key-stat` child represents the installed fixed `.ssh/authorized_keys` locator in that selected home. A regular-file sample gives `ssh.authorized_keys_stat`. |
| `auth-files` | `/var/log/auth.log` and `/var/log/secure`, `auth-tail` | `authentication.file` in admitted complete LF-terminated records. |
| `auth-journal` | `/usr/bin/journalctl`, `journal`, frame `result` | `journal.result` when the admitted result bytes exist. |
| `auth-journal` | Same selector, frame `stdout` | `journal.entry` for bounded complete Journal JSON records, including complete siblings in partial results. |
| `auth-journal` | Same selector, frame `stderr` | Metadata disposition with exact stream extent. Stderr text stays in its original. |

The account, config, auth-tail, journal and member bounds come from the
installed inventory. Directory selection is bounded and omits names outside
the installed filters. Unit-shaped objects without admitted text or link
bytes, denied content reads, nonregular or disallowed linked files, source
absences and withheld account files are unavailable for that parser. Sampled
metadata can still be present. An unavailable journal result makes its two
associated streams unavailable. If acquisition admitted no artifact for a
scope, the coverage entry accounts for that absence. Directory inventories,
ignored names, the legacy transit directory and stderr are recognized
transport elements with the `metadata` disposition. An admitted source
without a matching parser otherwise uses `unsupported`. Volatile sources
continue using the installed 1.2 projection.

## Filesystem and frame identity

`name` on a filesystem source is the fixed root selector. For a selected
child, `selector` incorporates the verified selection type. An acquired unit
symlink appends `::link` to distinguish its parser from regular unit text.
The source's `frame_ref` covers the full binary frame, including transport
header and transport name, under its actual artifact ID. The `payload`
ref gives the admitted raw content, membership stream or literal link
extent and can have length zero.

The filesystem object identifies four independent pieces of source metadata.

| Property | Value and exact support |
|---|---|
| `header_ref` | The positive 18-byte big-endian source header `!HQQ`. The fields are `name_bytes`, `file_offset` and `open_size`, in order. File offset and open size are decimal strings in filesystem sources and represent unsigned 64-bit values. |
| `member` | Positive extent of the exact frame name bytes for a child, with decoded `value` and explicit `encoding`. UTF-8 is preferred and Latin-1 gives a reversible one-byte mapping when the bytes are invalid UTF-8. A root frame has no relative member. |
| `parent_member_ref` | Positive extent of the same name bytes inside the verified parent's length-prefixed membership payload. `parent_metadata_offset` locates the parent frame body within the same artifact. The fixed legacy transition carries a child name and parent offset, with no membership-list ref. |
| `before` and `after` | Separate positive 56-byte samples using `!QQIIIIQqq`. In order these give `device`, `inode`, `mode`, `links`, `uid`, `gid`, `size`, `mtime_ns` and `ctime_ns`. Device, inode and size are decimal strings. Other values are integers. An absent sample is null. |

Build a member identity using the artifact, root selector and verified parent
chain. The fixed legacy transition and authorized-key locator have their
special meanings from the acquisition policy. The authorized-key source name
is the selected home name. It supplies neither a runtime account identity
nor the key-file contents. Keep a source's `reason` and interval with its
metadata. The interval order is acquisition wall start, wall end, monotonic
start and monotonic end in nanoseconds. The two stamps are samples. When
they agree, the interval can still contain changes. Device and inode values
remain local to those acquisition observations.

## Field and record contract

Every observation carries the parser-bound observation ID, source index and
positive raw reference. Unless the table states otherwise, fields are
strings with exact source spelling. Reversible bytes use `encoding:
"latin-1"` only when UTF-8 decoding fails. Numeric declarations represented
as integers still cite the original digits. An absent optional column,
invalid value or withheld value retains its respective omission or
field-specific reason. An empty assignment cites its delimiter and adjacent
assignment spacing. The acquisition copy is authoritative for full
record text and grammar beyond these projections.

| Observation kind | Exact fields |
|---|---|
| `account.declaration` | `name`, decimal `uid` and `gid` as unsigned 32-bit integers, and nonempty `gecos`, `home`, `shell` declarations. Empty numeric columns are `absent`. Out-of-range, nondecimal and overlong IDs are `invalid_integer`. |
| `group.declaration` | `name`, decimal `gid` under the same limit, and `members` when a nonempty comma-separated list is present. The list stays lexical and ordered, including repeated members. |
| `identity.nss` | `database` and optional `services`. Services and bracketed modifiers remain one exact ordered lexical expression. |
| `sudo.declaration` | `declaration` class from `rule`, `defaults`, `alias`, `include`, `includedir`, `continued` or `unresolved`. Depending on class and supported boundary, `users`, `hosts`, `run_as`, `modifiers`, `command`, `alias_type`, `alias` and `body` cite their literal subranges. |
| `cron.declaration` | `schedule`, `user` for system jobs, and `command`. Anacron instead gives `period`, `delay`, `job` and `command`. Assignments give `environment_name` and the lexical `environment_value` for `SHELL`, `PATH`, `TZ`, `CRON_TZ`, `RANDOM_DELAY` or `START_HOURS_RANGE`. |
| `cron.periodic_member` | Integer `sampled_mode` supported by the four mode bytes in the before stamp. The associated source identifies the member and both samples. |
| `systemd.declaration` | `section` for a section occurrence. Otherwise `directive` and, for admitted directive values, `value` as the literal RHS. A directive's optional `context_ref` cites the preceding local section boundary. |
| `systemd.link` | Literal `target` supported by acquired link bytes. A link under `.wants` or `.requires` retains its parent directory identity. |
| `ssh.declaration` | `directive` with observed case and an optional lexical `value`. The optional `context_ref` cites the preceding local `Match` boundary. |
| `ssh.authorized_keys_stat` | Integer `sampled_mode` supported by the four mode bytes in the before stamp. A zero-byte acquired payload is expected, including for a zero-size key file. |
| `authentication.file` | `local_timestamp` or `offset_timestamp`, plus `host`, `program` and optional `pid_token` for supported headers. Message-specific fields are `event`, `method`, `user`, `address`, `port`, `remote_host`, `pam_module`, `pam_service`, `session_uid`, `target_user` and `command_token` as supported. |
| `journal.entry` | `realtime_usec`, `monotonic_usec`, `boot_id`, `cursor`, `program`, `identifier`, `observed_uid`, `message` from the admitted journal keys. `disposition=no_admitted_fields` accounts for an otherwise well-formed record with none. |
| `journal.result` | Signed integer `exit_code` and integer `flags`. Flags retain the bit values, with 1 for timeout, 2 for stdout byte limit, 4 for stderr byte limit and 8 for record limit. |

### Accounts, identity resolution and sudo

Duplicate and conflicting declarations remain separate ordered records. The
installed verifier withholds whole account/group payloads when it encounters
a nonadmitted credential field. For NSS, an ASCII database designation
precedes service names and optional bracketed status actions. The supported
statuses are `SUCCESS`, `NOTFOUND`, `UNAVAIL` and `TRYAGAIN`, with optional
negation. The supported action words are `return`, `continue` and `merge`.
Unknown clauses receive a diagnostic on a bounded span. The declarations
describe observed configuration and can refer to accounts outside the local
files.

Sudo user and host lists allow simple selectors, including group tokens,
numeric selectors, aliases and negation. Run-as parentheses, recognized tag
tokens and simple restriction assignments precede the command. The command
field preserves lexical negation, list spelling, escaping, quoting and
arguments when the boundaries are defensible. Defaults bodies retain scoped
prefixes and option spelling. Simple user, host, run-as and command aliases
retain the alias type, alias and RHS. Include and includedir occurrences
produce an `unresolved_include` diagnostic at the target. Unresolved
compound rules, continuations and ambiguous punctuation get partial
declarations or bounded diagnostics. Order, aliases, negation, Defaults
scopes and include coverage remain separate inputs for any later
authorization model.

### Scheduling, unit and SSH declarations

System and user cron grammars are selected by the verified root. Spool
membership identifies a selected filename. The parser preserves five-slot
schedules with bounded numeric ranges, lists and steps, recognized month and
day abbreviations, and supported special tokens. Anacron period, delay
and identifier remain lexical. Commands preserve backslashes, literal
comments, percent signs and the bytes after a percent sign. No scheduler,
shell or timezone expansion occurs. Periodic directory children are
metadata observations of selected names.

Unit sections are kept in source order. Repeated assignments and empty
RHS spellings preserve the evidence a consumer needs to evaluate reset
semantics for a particular directive. The installed allowlist includes
descriptions, dependencies, service execution, user and group, working
directory, restart and service type, timer schedules and install directives.
Environment and credential-related directives establish directive presence.
Their values and any files they may refer to stay outside the projection.
Unknown keys, unknown sections and logical continuations receive bounded
diagnostics. Continuation lines remain part of the preceding logical
record, including intervening comment lines in units. Unit drops, runtime
roots and link targets describe the captured inventory and retain the boundaries
needed for later analysis. Effective precedence and runtime unit state
require additional evidence. [systemd unit syntax](https://www.freedesktop.org/software/systemd/man/latest/systemd.syntax.html)

The SSH parser records authentication and root-login options, access
allow/deny lists, listen and port directives, authorized key file and
helper declarations, Include, and Match. Keyword recognition is
case-insensitive. Values retain spelling, including quoted and escaped
forms. Match establishes a lexical block boundary inside one file. Lines
before any local boundary have no `context_ref`, including those inside
acquired include members. The scope inherited by such a file depends on
the unexpanded include chain. Unresolved includes and unsupported syntax
have explicit diagnostics. [OpenSSH daemon configuration](https://man.openbsd.org/sshd_config.5)

### Authentication file and journal times

Traditional syslog records preserve the exact month, day and clock token
as an incomplete local time. The parser checks calendar and clock bounds
without supplying a year or zone. The offset-bearing rsyslog-style header
admits RFC 3339 date/time spelling with an explicit offset or `Z` and
optional fractional seconds. It preserves that token without computing a
new timestamp, including the unknown-offset spelling `-00:00`. A valid timestamp with an unsupported header retains the
timestamp and a diagnostic. Full RFC 5424 envelopes and other vendor
variants remain outside this grammar. The acquisition interval is a
separate source property. Explicit normalized 1.0, 1.1 and 1.2 regenerate the
historical `authentication.local_time` observations and their established
partial-tail behavior.

File event classes cover SSH failed or accepted authentication messages,
invalid users, PAM session opening and closing, a bounded PAM authentication
failure template, and sudo command messages. Peers and ports come from
matched templates with bounded values. For sudo command messages the
command token supports identification of the observed command declaration.
Arguments remain in the original. A recognized header with an unmatched
message has `event=unrecognized`. An invalid supported header or malformed
peer data yields diagnostics. A record-limited suffix that begins beyond
the initial byte-window boundary starts after a selected LF. At the initial
nonzero byte-window boundary the first fragment has uncertain framing and is
skipped with a diagnostic. An unterminated final log record has an explicit
`incomplete_line` diagnostic. Complete siblings remain usable if the source
changed or a read failed. Earlier files, rotated copies and data beyond the
initial open size remain outside the acquisition.

Journal stdout uses LF-delimited JSON without invoking journalctl at
normalization time. The fixed collector output fields are `MESSAGE`,
`_COMM`, `SYSLOG_IDENTIFIER`, `_UID`. The installed parser also admits
`__CURSOR`, `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP` and
`_BOOT_ID`. Realtime and monotonic tokens are observed decimal microseconds.
The former uses the journal's epoch and the latter its boot clock. The
monotonic value is scoped by the sampled boot ID when present. JSON
`null` is represented as `unavailable_value` with a positive value ref.
Absent keys remain absent. Repeated field and binary-array spellings are
preserved as JSON value text with `encoding="journal-json"`. Array
values remain ambiguous for consumers expecting one scalar. Exact refs
include the JSON string quotes or array delimiters. Duplicate decoded key
names, invalid UTF-8, unpaired surrogates and malformed records reject that
individual record. Unknown keys leave the first unsupported-key diagnostic
and preserve understood siblings in the record. Field, depth and byte
limits apply before nested interpretation. [Journal JSON format](https://systemd.io/JOURNAL_JSON_FORMAT/) [journalctl output fields](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) [journal timestamp fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)

Stdout retains emitted stream order. Its interpretation is partial even
when the command exits successfully. The result code, four flag bits,
stderr extent, original acquisition reasons and visibility uncertainty
remain distinct. An unterminated tail receives a bounded diagnostic even
if its bytes form a JSON object. Subsequent correlations must treat log
text and journal record fields as observed input.

## Projection and compatibility

Publication applies the installed schema and independently replays every
projected system source against the verified snapshot. The replay checks
record admission and boundary, section or Match context, exact field
transforms and spans, diagnostic order and source interpretation. It
matches encountered runtime callback outcomes to a separate in-memory
ledger. A candidate cannot supply its own ledger. Framing accounts for
recognized comments, blank lines, metadata and unavailable sources.
Recoverable callback failures retain semantically valid siblings. Resource
exhaustion aborts the publication. Original artifacts remain in place
and retry uses the same verified inputs.

1.3 is explicit. Automatic live 1.1 and automatic synthetic 1.0 remain in
use. Historical registries, schemas and ceilings remain available through
the existing version flags. Normalized 1.3 replaces the two historical
system text projections with the richer declaration and file-event kinds.
It retains the B2/B3 projection for volatile sources. Schema validation
checks the wire structure. Semantic replay binds the exact permitted fields
for each kind to its installed parser, source and record. Normalization
keeps arbitrary configuration and log values private. In particular, only
the documented environment fields are projected and private stderr and
authorized-key contents do not appear in the product.

### Independent fixture checks

The golden test resolves refs through the independently verified original
snapshot. It compares the UID value 12 against the exact four bytes
`0012`, and resolves `a\xff.conf` both in the child frame metadata and in
the parent membership list. It independently unpacks the transport header,
18-byte filesystem header, and both 56-byte stat stamps. It also resolves
an empty key-file payload separately from its positive mode reference,
a systemd empty assignment to `=`, and SSH's local context to the complete
preceding Match line. Authentication vectors cite the exact traditional
token `Feb 29 12:34:56` and the offset-bearing
`2026-12-12T01:02:03.123456+05:30` token. A journal realtime observation with
value `000123` resolves to the JSON token `"000123"`, retaining its quotes
and leading zeroes.

Projection mutations remove and duplicate observations, alter or omit a
diagnostic, invent a callback failure, substitute timestamp values and
references, replace a Match context, substitute a metadata mode ref,
and change the nested member, parent offset, frame extent or sampled
stamp ref. Each corrupted candidate is rejected before publication.
The change-sample regression supplies different authenticated frame stamp
bytes to the verified path and checks that complete sibling records
survive while the uncertain tail is cited separately. Additional cases
exercise duplicate decoded journal keys, malformed JSON bytes, a bounded
mixed array, file byte and record windows, blocked credentials, lower
operator limits and pre-publication failure. Retry preserves original
content and earlier normalized products.

## Resource policy and qualification

The 1.3 derived ceilings are 819,200 shared work units, 393,216 JSON nodes,
4 MiB metadata, 4,608 aggregate rows and 24,576 references. The string,
nesting and cooperative time bounds remain 4,096 characters, 24 levels
and ten seconds. Configuration can lower each ceiling. Original verification
uses its installed lower ceilings within the shared work and time budget.
The larger derived policy accounts for the dense B2/B3/C combination
including the chosen provenance shape, rather than a larger acquisition
allowance. Metadata sources add refs for received headers, stamps and
nested identity. Journal lines admit up to 24 KiB, 32 object fields,
64 repeated entries per field and 4,096 bytes per binary array within that
line. JSON array spellings longer than the field ceiling retain a diagnostic
and the original byte range. Config and file-event grammars admit 4 KiB
records, including continuations.

### Synthetic workloads

The table reports CPython 3.14.10 elapsed time under the installed deadline.
References include transport extents, metadata, field and context refs.
Peak RSS is the process high-water mark during the source suite.

| Workload | Original bytes | Output bytes | Work | Nodes | Refs | Rows | Elapsed / schema / semantics (s) | Peak RSS (KiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Valid system, 295 frames | 138,162 | 1,501,333 | 302,349 | 144,983 | 9,116 | 1,509 | 2.958 / 2.577 / 0.090 | 99,792 |
| Dense valid B2/B3/C | 308,505 | 3,503,555 | 710,927 | 343,606 | 21,351 | 4,032 | 7.250 / 6.412 / 0.197 | 99,792 |
| Maximum-size system, malformed bodies | 1,646,446 | 1,438,958 | 288,487 | 130,672 | 6,468 | 2,328 | 2.884 / 2.442 / 0.104 | 112,332 |
| Exact maximum-byte B2/B3/C original | 4,292,312 | 1,449,035 | 251,972 | 102,181 | 4,668 | 2,325 | 2.155 / 1.797 / 0.080 | 112,332 |

The installed-wheel suite exercised the same workload shapes. The two
suites generate separate originals, so timestamp, ID and stamp spellings
can change output byte counts. Row, reference and node counts matched.

| Workload | Wheel output bytes | Work | Elapsed / schema / semantics (s) | Peak RSS (KiB) |
|---|---:|---:|---:|---:|
| Valid system, 295 frames | 1,500,858 | 302,349 | 3.105 / 2.714 / 0.084 | 92,164 |
| Dense valid B2/B3/C | 3,501,894 | 710,926 | 7.466 / 6.622 / 0.206 | 92,164 |
| Maximum-size system, malformed bodies | 1,439,005 | 288,487 | 3.132 / 2.699 / 0.098 | 108,864 |
| Exact maximum-byte B2/B3/C original | 1,449,029 | 251,972 | 2.410 / 2.011 / 0.090 | 108,864 |

The dense combination includes 220 account and 160 group declarations,
256 authentication-file events, 150 journal entries, 800 socket rows and
512 socket links, plus all tested configuration families. The separate
295-frame valid system fixture saturates the selected inventory. The
maximum-byte fixture also runs the approved 1.1 and 1.2 regenerations over
the same 4,292,312-byte original. Malformed maximum-byte inputs and dense
valid inputs have separate result counts and timing.

The dense combination leaves 108,273 work units, 49,610 nodes, 3,225
references, 576 rows and 690,749 output bytes under the 1.3 ceilings. It
uses 7.250 seconds of the ten-second cooperative deadline. The
normalized input fits for this measured shape. M11 needs a separate
budget for its indexes, correlations, rule evaluations and outputs. Lower
operator ceilings for work, references, metadata, nodes and rows reject the oversized candidate and preserve published products.
A separately admitted 506,914-byte original with 2,600 passwd lines and
2,000 socket rows reaches `limit.references` under the installed 1.3 policy.
The invocation publishes nothing and leaves the verified original intact.

Separate synthetic runs with one-frame `tracemalloc` measured peak traced
allocation. Tracing perturbs elapsed time. The measurement harness extended
its wall deadline only for these allocation runs and retained the installed
numeric ceilings and schema and semantic gates. It used the installed
ten-second deadline for the acceptance measurements above.

| Workload | Peak traced bytes |
|---|---:|
| Valid system, 295 frames | 8,207,335 |
| Dense valid B2/B3/C | 22,535,936 |
| Maximum-size system, malformed bodies | 10,717,356 |
| Exact maximum-byte B2/B3/C original | 11,174,241 |

### Ordinary-user run

The installed CPython 3.11.15 wheel acquired 198,575 original bytes with
UID 1000 and zero effective capabilities on the established Kali Rolling
2026.4 x86-64 ext4 parent, running Linux 7.2.15+kali-amd64. Both Python
versions normalized that original under kernel seccomp and Python audit-hook denial of socket and process execution.
The verification matched an independently computed manifest digest.
The 1.3 products were byte-identical at 1,521,624 bytes. Independent
`jq -cS` encoding matched the payload and full canonical wire. Original
file content, identities, modes, sizes and timestamps were preserved.

There were six complete acquisition scopes, seven partial and one
unavailable. The normalized dataset contains 466 sources and 1,092
observations, with 695 diagnostics. There were 85 admitted system frames.
Account and group files and NSS parsed. The plain auth files were absent.
The journal result admitted 18 complete records under partial visibility.
The two sudo selectors encountered permission denial on the main file and
the selected member content. Cron hit a directory record limit, the
anacrontab was absent, and the nested user spool had an access denial.
The systemd inventory had record limits in the local and vendor directories.
SSH had incomplete include coverage and an unsupported member. The selected
authorized-key file was absent. The per-selector counts include selected child frames. Neither auth-file
selector had an admitted frame for this original.

| Fixed selector | Actual counts by interpretation status |
|---|---|
| `/etc/anacrontab` | 1 unavailable / source_absent |
| `/etc/cron.d` | 1 empty, 2 metadata, 5 parsed |
| `/etc/cron.daily` | 1 metadata / record_limit, 12 parsed |
| `/etc/cron.hourly` | 1 metadata, 1 parsed |
| `/etc/cron.monthly` | 1 metadata, 2 parsed |
| `/etc/cron.weekly` | 1 metadata, 5 parsed |
| `/etc/crontab` | 1 parsed |
| `/etc/group` | 1 parsed |
| `/etc/nsswitch.conf` | 1 parsed |
| `/etc/passwd` | 1 parsed |
| `/etc/ssh/sshd_config` | 1 partial |
| `/etc/ssh/sshd_config.d` | 1 metadata, 1 unavailable / unsupported_source |
| `/etc/sudoers` | 1 unavailable / permission_denied |
| `/etc/sudoers.d` | 1 metadata, 2 unavailable / permission_denied |
| `/etc/systemd/system` | 4 metadata, 3 metadata / record_limit, 10 parsed |
| `/home` | 1 metadata, 1 unavailable / source_absent |
| `/lib` | 1 partial |
| `/run/systemd/system` | 1 metadata |
| `/usr/lib/systemd/system` | 1 metadata, 1 metadata / record_limit, 5 parsed, 7 partial |
| `/var/spool/cron` | 2 metadata |
| `/var/spool/cron/crontabs` | 1 unavailable / permission_denied |
| `journal.result` | 1 parsed |
| `journal.stderr` | 1 metadata |
| `journal.stdout` | 1 partial |


| Observation kind | Count | Observation kind | Count |
|---|---:|---|---:|
| `account.declaration` | 74 | `group.declaration` | 108 |
| `identity.nss` | 12 | `sudo.declaration` | 0 |
| `cron.declaration` | 15 | `cron.periodic_member` | 20 |
| `systemd.declaration` | 161 | `systemd.link` | 10 |
| `ssh.declaration` | 7 | `ssh.authorized_keys_stat` | 0 |
| `authentication.file` | 0 | `journal.entry` | 18 |
| `journal.result` | 1 | `namespace.link` | 8 |
| `host.architecture` | 1 | `host.boot` | 1 |
| `host.distribution` | 1 | `host.kernel_release` | 1 |
| `host.uptime` | 1 | `proc.mount` | 1 |
| `proc.mount_flags` | 1 | `proc.self` | 1 |
| `process.comm` | 32 | `process.enumeration` | 4 |
| `process.stat` | 64 | `process.status` | 33 |
| `socket.tcp4` | 17 | `socket.tcp6` | 2 |
| `socket.udp4` | 12 | `socket.unix` | 484 |
| `worker.euid` | 1 | `worker.pid` | 1 |

Offline 1.3 normalization used 313,717 work units and 148,533 JSON nodes.
CPython 3.14.10 took 3.22 s with 2.79 s in schema validation, 0.070 s in
semantic validation and 43,896 KiB peak RSS. CPython 3.11.15 took 3.48 s
with 3.04 s in schema validation, 0.081 s in semantic validation and
42,296 KiB peak RSS. The measurement harness performed an extra node count.
Independent historical regeneration on this original matched `84d7084`
at 307,391 bytes for 1.0, 496,805 for 1.1 and 1,212,624 for 1.2. Controlled
fixed-source fixtures cover the ordinary-user access and visibility gaps.

## Distribution and static checks

The CPython 3.14.10 source suite ran all 881 cases in 362.45 seconds with
zero skips. The collected IDs retain all 858 tests from the approved
baseline and add 23. The isolated CPython 3.11.15 installed-wheel suite also
passed all 881 cases with zero skips in 346.77 seconds. It ran outside
the checkout with `python -I`, `PYTHONPATH` unset and pytest's source
`pythonpath` disabled. Historical B2 dense volatile and combined work
charges were 145,412 and 175,071. Historical B3 dense valid and mixed
charges were 453,668 and 448,318. The dense valid 1.2 product retained
217,042 nodes, 12,758 refs and 2,880 rows. The exact maximum original
requalified at 144,447 work units under 1.1 and 175,908 under 1.2. These
runs used the original historical fixtures and substantive assertions.

Ruff 0.17.6 lint, format and security rules passed. Strict mypy 1.20.2
passed on all 33 source modules. All seven installed Draft 2020-12
schemas checked successfully. The eight frozen fixture checksums matched.
Independent canonical JSON checks matched the frozen analysis payload,
the frozen normalized product and the paired ordinary-user products.

The lock, offline locked sync check and both installed dependency checks
passed. The offline wheel used pinned setuptools 80.9.0 without build
isolation. Offline reinstall and byte-for-byte comparison of all 44
wheel, source and installed package members passed. Wheel SHA-256
`a6ad7700cb27dd251f151468062dadbe21ef635aa7977f9c3ec956c4b70e058b`.

## Changed files

| Area | Files and diff scope |
|---|---|
| System and authentication grammars | `src/linvest/normal_system.py` and `src/linvest/normal_auth.py` add the installed lexical, metadata and event parsers. |
| Parser dispatch and replay | `normal_parsers.py`, `normal_linux.py`, `normal_sources.py` and `normal_contract.py` bind the new registry, source metadata and projection checks. All are under `src/linvest/`. |
| Entry points, limits and schema | `cli.py`, `normalize.py`, `contract.py` and `schemas/normalized-1.3.json` under `src/linvest/` install the explicit contract and version-specific ceilings. |
| Qualification | `tests/test_normal_system.py` adds 23 cases. `tests/test_system.py` extends the existing exact maximum-byte fixture through 1.3. |
| Project records | `PROJECT_STATUS.md`, `docs/MASTER_BLUEPRINT.md` and this document capture the contract, measurements and review boundary. |

## M10-C-R1 journal and lexical boundary review

The maintainer authorized these corrections on review baseline
`e465d14`, with approved main at `84d7084`.

### R1 journal disposition

The reported loss of usable stdout did not reproduce. The installed
`source_claim()` requires all three payloads to be empty when the result
frame carries an acquisition reason. Both stream frames must have empty
reason fields and the same capture interval as the result. A reason-only
journal claim is unusable, so the worker sends coverage and the coordinator
admits no artifact for that scope. Production-path normalization confirmed
unavailable coverage with no source frame or journal observation. A
synthetic original rehashed with a result acquisition reason and retained
stdout failed original verification with `system.journal` before
normalization could publish.

When the worker admits a result, its payload contains the exit code and
flags, and the result frame reason is empty. A nonzero exit or stderr bytes
contribute `read_error` to acquisition coverage. Timeout and truncation
contribute their separate coverage reasons. These are independent of the
empty stream acquisition reasons. The result and its flags have exact
field refs, and stderr has metadata and a transport extent. An admitted
empty stdout still has its own extent and partial visibility. Complete LF
records in nonempty stdout retain their exact record and field refs. A final
fragment carries `incomplete_line`, including when its bytes alone form
valid JSON. Acquisition coverage retains `field_unknown` for each admitted journal result.
The reviewed scanner, journal registry, source classification and original
verification already implement this separation. They remain as installed.

The regression vectors exercise nonzero exit, success with stderr, an empty
success result, timeout, each stream byte limit, the record limit and a
concurrent stdout-byte and record limit. That combined flag pair can retain
a stdout payload shorter than 98,304 bytes because the worker cuts the
overflow buffer back to 256 complete LF records. Invalid reason and stream
combinations are checked at original admission. Candidate mutations of
journal flags, acquisition reason, a complete observation and a tail
diagnostic are independently rejected. Retry reproduces the prior product
and leaves the original intact.

### R2 configuration boundaries

Three baseline cases reproduced configuration defects. Inline comments
could bypass sudoers' raw NUL validation, and the continuation fallback
could turn a NUL-bearing logical record into a partial declaration. SSH
already rejected NUL in substantive lines. Its full-line comment path
bypassed that check. Sudoers digit comments could produce unresolved
declarations, and a comment-ending backslash or a doubled terminal
backslash could swallow the following declaration.

The shared lexical scanner checks the whole bounded SSH or sudoers record
for raw NUL before interpreting the comment delimiter. The sudoers
continuation fallback applies the same gate. A bounded full-line comment
containing NUL produces an exact `malformed_input` diagnostic, with no
declaration. Clean standalone comments and whitespace-only records are
recognized non-observations. Bytes after a clean comment boundary are
uninterpreted, including quotes and escape characters. Quoted and escaped
hashes before the boundary retain their exact spelling. A leading numeric
hash is a selector only where the supported rule grammar or a numeric
continuation supplies that lexical context. The parser retains numeric
tokens in supported user, run-as, alias and scoped Defaults positions.
Hash-comment text in the command position stays outside the command
field. Include and includedir keep their existing unresolved diagnostics.
[Sudoers file format](https://manpages.debian.org/bookworm/sudo/sudoers.5.en.html)

For sudoers, only an active terminal backslash joins the next LF record.
Comment backslashes and escaped backslash pairs leave that next record
independent. An actual logical continuation remains one bounded record
with a partial disposition. Its separately acquired valid siblings remain
eligible. The selector token already admits literal negation, so the scanner
uses that token without a redundant optional-negation match. Systemd continuation semantics retain their earlier behavior.
The corrections apply to the 1.3 lexical projection without changing its
wire shape or limits. They leave complex aliases, include ordering,
conditional policy and effective authorization for later analysis.

### R1 qualification

The focused suite passed 20 cases, including independent reference and
projection mutations, a rehashed original, and deterministic retry.
On the matched synthetic original with both a timed-out journal and a
NUL-bearing sudoers declaration, corrected source and wheel produced
identical bytes. Historical 1.0, 1.1 and 1.2 also matched the review
baseline byte for byte. The 1.3 journal observations matched the review
baseline, while the corrected sudoers record produced a diagnostic in
place of the row. The paired invocations verified the original digest,
matched independent canonical encoding and ran with kernel and Python
network and process-execution denial. Original content and metadata
remained intact.

The matched dense B2/B3/C original produced the same 3,504,456 bytes on
both revisions with 710,833 work units and 343,561 nodes. It completed in
6.957 s on the review baseline and 6.838 s on the corrected source under
the same cooperative deadline. The corrected scope used 5.897 s of schema
validation and 0.197 s of semantic validation. These are single matched
runs. On the mixed lexical and journal fixture, replacing the invalid
declaration with a diagnostic reduced the node count by 60 and work by
120 units. The 1.3 ceilings and the original verifier ceilings are the
existing policies.

The final CPython 3.14.10 source suite passed 901 cases in 454.00 s and the
isolated CPython 3.11.15 installed-wheel suite passed 901 cases in 469.67 s.
Both had zero skips and retained all 881 baseline test IDs. The suites
ran concurrently on distinct physical cores on the established private
Kali ext4 environment. The wheel suite used `python -I`, unset
`PYTHONPATH`, and disabled the pytest source path. The original
verification, work, schema and ten-second cooperative limits applied
throughout the workload runs.

| 1.3 workload | Interpreter | Output bytes | Work | Nodes | Refs | Rows | Elapsed / schema / semantics (s) |
|---|---|---:|---:|---:|---:|---:|---:|
| Dense B2/B3/C | 3.14.10 source | 3,503,932 | 710,927 | 343,606 | 21,351 | 4,032 | 8.408 / 7.402 / 0.270 |
| Dense B2/B3/C | 3.11.15 wheel | 3,503,207 | 710,927 | 343,606 | 21,351 | 4,032 | 9.477 / 8.351 / 0.262 |
| Exact maximum-byte original, 4,292,312 bytes | 3.14.10 source | 1,449,084 | 251,972 | 102,181 | 4,668 | 2,325 | 2.673 / 2.223 / 0.109 |
| Exact maximum-byte original, 4,292,312 bytes | 3.11.15 wheel | 1,448,982 | 251,972 | 102,181 | 4,668 | 2,325 | 2.482 / 2.091 / 0.095 |

These workload runs use independently generated originals. The matched
replay above holds the original constant. The dense wheel run approached
the deadline under the concurrent qualification workload. Peak suite RSS
during the dense and maximum-byte 1.3 measurements was 98,772 and
112,564 KiB on source, and 91,732 and 110,672 KiB on the wheel. The
approved B2/B3 workload and exhaustion cases, original preservation and
publication retry passed in both suites.

Ruff lint, format and security rules and strict mypy passed. All seven
source and installed schemas, the eight frozen checksums and
independent canonical analysis and normalization checks passed.
Offline lock, locked sync and both installed dependency checks passed.
Pinned setuptools 80.9.0 built the wheel offline without build
isolation. Offline reinstall matched all 44 source, wheel and installed
package files. Wheel SHA-256
`a775dd1db6768381a39be94b5631710fc710566d420d5b99c31aaedfd5158c44`.

The review changes are in `src/linvest/normal_system.py`,
`tests/test_normal_system_review.py`, this specification and
`PROJECT_STATUS.md`.

## M11 input prerequisites

Use a verified original and its manifest digest as the input binding.
Select the expected normalized registry and require its schema and
validated interpretation before indexing observations. Index by kind,
verified source extent and source-local ordering. Model source visibility
and the required fields as prerequisites for each proposed join or
evaluation. Keep file selectors, sampled owners and scope identities
separate. Require matching boot or namespace context for applicable volatile
joins and explicit clock treatment for time-window evaluation. Traditional
syslog time needs independent year and zone context. Partial or ambiguous
identity cannot support an exclusive join. Keep declaration order and
conditional context separate from any later policy evaluator. Bind the
normalized payload digest, parser registry, effective configuration and
ruleset identity to each evaluation run. Treat unmet source or identity
prerequisites as `not_evaluated`, preserving the reason and supporting refs.
Budget M11 indexes, references and outputs separately from the normalized
JSON product.
Apply case disclosure controls before rendering or transferring derived text.
