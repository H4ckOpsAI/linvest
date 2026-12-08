# M05-B verification API

A caller selects one published child of a trusted directory. Verification returns the original manifest digest, integrity, capture state, scope coverage, and the independent digest comparison separately. M06 can map the disposition to a CLI exit code. M07 can use the same reader on a sealed candidate. Downstream analysis consumes a successful in-memory snapshot.

## Use the package

Python 3.11 is the minimum in project metadata. Install the locked development environment with `uv sync --locked`. Use `uv sync --locked --offline` with a populated cache. Runtime dependencies are jsonschema and its local reference registry, referencing. The lock includes transitive versions, distribution hashes and development tools. The build backend is pinned in pyproject.toml.

This example runs with `.venv/bin/python` from the repository root. Its only inputs are checked-in synthetic files. The parent descriptor belongs to the caller.

```python
import os
from pathlib import Path
from linvest import Limits, validate_analysis, verify_bundle

fixtures = Path("tests/fixtures")
parent = os.open(fixtures, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    result = verify_bundle(
        parent,
        "bundle-demo",
        expected_manifest_sha256="3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1",
    )
finally:
    os.close(parent)

if result.snapshot is None:
    raise ValueError(result.disposition, result.diagnostics)
assert result.snapshot.resolve("p", 0, 2) == b"41"
with (fixtures / "analysis.json").open("rb") as stream:
    data = stream.read(Limits().metadata_bytes + 1)
analysis = validate_analysis(result.snapshot, data)
assert analysis.disposition == "valid"
```

The analysis API accepts immutable bytes. An application supplying bytes from untrusted media owns safe acquisition of that separate input and should bound the read as above. Pass the snapshot returned by the verifier. Python objects supplied by the calling program are inside the trust boundary.

| Result field | Values and meaning |
|---|---|
| Original disposition | `valid_complete`, `valid_incomplete`, `unsupported` or `invalid`. Either valid disposition supplies a snapshot. |
| Analysis disposition | `valid`, `invalid` or `unsupported`. The analysis binds one bundle ID, capture ID and exact manifest digest. |
| Structure | `valid` after the local schema accepts the document, `invalid` for decoding/schema violations, `unchecked` when verification stops before that decision. Semantic errors can follow structural success. |
| Integrity | `verified` after the entire manifest/object closure passes, `failed` on a detected membership, length or digest failure, `unchecked` when that check could not finish. |
| Capture and coverage | `capture_state` and immutable `Coverage` rows are available after original verification. Rows are ordered by slot, attempt and scope. Each keeps the execution status, coverage, limitations and scope reasons. Unattempted slots have a null attempt, unknown coverage and the capture cause. Requested and observed selectors, notes and all acquisition metadata remain in the exact manifest bytes. |
| Independent reference | `not_supplied`, `unchecked`, `matched` or `mismatch`. A mismatch with an intact bundle preserves the internal verification result and withholds the snapshot. Authenticate the reference through an independent channel. |
| Diagnostics | A tuple containing the first failure. Branch on `code`. Prefixes include `limit.`, `json.`, `schema.`, `semantic.`, `filesystem.`, `integrity.`, `unsupported.`, `input.`, `reference.` and `analysis.`. The optional location string identifies a trusted field or schema path. |
| Accounting | `physical_bytes` counts each distinct blob once. `logical_bytes` counts each acquisition descriptor in full. Both exclude manifest bytes. Unknown state and counts use Python `None`. |

`Snapshot.resolve(artifact_id, offset, length)` returns a read-only memoryview. Empty extents at EOF are valid. Unknown IDs raise KeyError and invalid ranges raise ValueError. The immutable artifact index retains acquisition ID, parent attempt, scope, locator, sensitivity and digest. Dropping the snapshot releases its in-memory byte storage when associated views are also released.

## Package and wire contract

| Package member | Responsibility |
|---|---|
| `__init__.py`, `py.typed` | Public functions, result classes, limits and package typing marker |
| `contract.py`, `schemas/` | Bounded strict decoding, resource admission, trusted Draft 2020-12 schemas, canonical payload bytes |
| `filesystem.py` | Linux descriptor resolution, bounded directory closure, regular-file snapshots and streaming hash |
| `original.py`, `reader.py` | Cross-record original semantics, coverage, verification outcomes and snapshot access |
| `derived.py` | Envelope binding, usable coverage, typed lineage, byte extents, evaluation and finding checks |

The schema documents specify required fields, optional fields, closed record shapes, enums, integer ranges and ID syntax. The directory protocol and original schema pair is `1.0/1.0` with format `linvest.evidence`. Derived envelopes declare evidence and derived schema versions `1.0/1.0`. Both profiles support an empty required-feature set. Validation chooses one installed schema by API entry point. All references resolve in a local registry. Source formats and component version strings describe provenance. Reading a component ID, digest or locator never loads it.

- All JSON numbers are signed 64-bit integers. Lengths, offsets, counts and durations are nonnegative. UTF-8 is strict. Duplicate keys, BOMs, unpaired surrogates, decimal and exponent forms, and nonfinite tokens fail validation. UTC timestamps use calendar dates, a literal Z and at most nine fractional digits. Leap-second spelling is allowed at a UTC month end. Chronology and real leap-second occurrence are acquisition claims.
- Plan arrays retain declared order. Retry targets must already exist in the attempts array and belong to the same slot. This makes cycles impossible. Each terminal attempt describes every requested selector. A completed empty enumeration records its actual selector and integer count zero. A count alone cannot identify an observed selector or extent. Skips allow unavailable or unknown coverage with no observed extent or artifacts. Cause lists are sorted, distinct stable codes. Truncated artifacts require a source offset and reason. Binary stdout and stderr use separate descriptors with executable, sanitized arguments, exit disposition and matching stream in `method_metadata`.
- Source selectors, effective configuration, normalized attribute maps and rule parameters are bounded, inert JSON. Named stage records have closed outer shapes. The `payload` contains parsed records, diagnostics, entities, observables, relationships, evaluations and findings. Component declarations carry ID, version and SHA-256. Fixture components share the digest of their declarative source in components.txt. The envelope records configuration and ruleset parameters outside the deterministic payload.
- Typed identifiers resolve within their record family. Scope references use `slot_id`, `attempt_id` and `scope_id`. A null attempt identifies an unattempted planned selector. Raw references use acquisition ID plus a half-open byte extent. Empty ranges may represent empty observations or supplement other citations. Each definitive relationship needs positive-length byte support on both endpoints. Each finding needs positive-length byte support, including supporting lineage for every relationship it references. Findings bind a matched evaluation with the same subject and rule/version. Each guidance item repeats its finding ID and citations.
- The v1 process key includes capture, boot, PID namespace, PID and start ticks. The socket key includes capture, boot, network namespace and stable socket cookie. A host key includes capture and host. Unknown measurements in field, identity, attribute or observable value data have a `field_reasons` map keyed by JSON Pointer relative to the record. Nullable metadata such as a dimensionless observable's unit is defined by its schema. Definitive relationships require resolved endpoint identities.
- Each evaluation declares its required scopes and minimum usable coverage. A partial minimum explicitly permits usable positive observations in that scope. Diagnostics about parse loss or policy limits declare `usable_coverage`. This can narrow the original coverage. Insufficient coverage preserves the original and derived causes in a `not_evaluated` outcome. A synthetic analysis that cites restricted input inherits restricted sensitivity. The current conservative handling level applies to the complete input snapshot.
- `deterministic_bytes(payload)` serializes an already validated payload with compact sorted object keys, UTF-8 literal Unicode and a final LF. Arrays retain producer order. The fixture freezes source observations in process, socket and static order and supplies the corresponding ordered derived arrays. Fresh invocation IDs, component bindings and the manifest hash live in the envelope. Verification checks supporting records and extents. Future parsers and rules own the substantive truth of transformations, predicate evaluation and stable ordering of newly generated records.
- V1.0 admits `direct` and `limited` strengths when the rest of the finding validates. `corroborated` is reserved in the schema and rejected with `analysis.corroboration`. Locators, different byte sequences, attempt IDs, collector metadata and free-text rationale lack a trusted binding to independent observations of the same claim. Producers must supply a justified admissible strength. The verifier preserves the submitted analysis bytes and rejects unsupported classification.

The authoritative logical model and the original example are in the [evidence specification](05_Evidence_Model.md). The executable schemas are [manifest](../src/linvest/schemas/manifest-1.0.json), [analysis](../src/linvest/schemas/analysis-1.0.json) and [common definitions](../src/linvest/schemas/common-1.0.json).

### Execution, coverage and artifact completeness

| Record combination | V1.0 interpretation |
|---|---|
| Successful attempt, partial coverage, complete artifact | The attempt retained a whole scoped object while other parts of the selector remained unobserved. |
| Complete coverage, truncated artifact | The collector inspected the selector and retained a bounded subset of an artifact. The truncation needs its own source offset and reason. |
| Failed or timed-out attempt, complete coverage | A selector was fully observed before failure or timeout. The attempt preserves its failure reason. |
| Unknown coverage with a complete or unknown artifact | The reader can verify the stored bytes while the extent of scope coverage remains unknown. Any observed selectors reported here describe only established local observations. |
| Unavailable coverage after an attempted command, complete stderr artifact | The command's diagnostic stream can be intact while the requested source is unreadable. Stderr confers zero scope coverage and cannot satisfy an evaluation's usable-coverage requirement for that scope. |

Complete and partial coverage require a reported selector or extent. Unavailable coverage means no observed extent, and its only permitted artifact is a separately labeled `binary_stderr` stream from an attempted invocation. A skipped attempt has no observed extents or artifacts. An artifact's presence, its byte length and a successful digest check convey no additional scope coverage.

## Reader budgets

These are per-call admissibility ceilings for the initial in-memory implementation. A trusted caller can lower positive integer ceilings through `Limits`. The capture's own context limits describe acquisition. They grant no extra reader capacity.

| Resource | Default maximum | Basis and enforcement |
|---|---:|---|
| Manifest or analysis metadata | 1 MiB each | Bounds decoding workspace. File size is checked before reading, and bytes are bounded before UTF-8 decoding. |
| Artifact | 8 MiB | Supports small observations and bounds transient copies. Each read requests up to 64 KiB followed by a one-byte EOF probe. |
| Physical bytes | 32 MiB | Bounds retained immutable blob storage per snapshot. Distinct digests are charged before object reads. |
| Logical bytes | 64 MiB | Bounds deduplication amplification. Original descriptors count separately. Each occurrence of a derived byte extent, including guidance, is charged again in analysis. |
| Directory entries | 1,024 | Counts all entries visited across the fixed three directories. Names admitted by the reader are static or 64 lowercase hex characters. The root ID is at most 64 ASCII characters. |
| Records | 2,048 | Caps each array during framing and aggregate contract rows before schema traversal. These include requested/observed scope-result rows, component parser declarations, diagnostics, requirements and guidance. Individual observed selector arrays are also width-limited. |
| String length | 4,096 Unicode scalar values | Bounds keys as well as values. Framing bounds escaped string token bytes before scalar decoding. IDs have a tighter 64-character syntax. |
| Nesting and nodes | 24 levels, 65,536 nodes | Counts containers, keys and primitive values before constructing the document tree. |
| Typed links | 8,192 | Caps aggregate references before schema validation, including raw extents, stage links and compound scope references. |
| Work and elapsed time | 131,072 work units, 10 seconds | Charges framing tokens, admitted rows, reads, directory entries and lineage comparisons. Larger expansions are charged before traversal. The deadline uses a monotonic clock and is checked before returning success. |
| Numeric bounds | −2⁶³ through 2⁶³−1 | Decimal digit and value checks precede document decoding. Extents use checked remaining-length arithmetic. |

A snapshot occupies retained artifact bytes plus bounded manifest, JSON, hashing and index overhead. The work, depth, string and node ceilings also bound metadata expansion. Process RSS depends on the interpreter and concurrent callers. Callers own the number and lifetime of concurrent snapshots.

## Filesystem and trust assumptions

The verification system supplies a trustworthy Linux kernel, local filesystem, process descriptor table and genuine /proc/self/fd. The caller pins an operator-controlled parent and keeps it open for the call. The current reader admits the x86-64 Linux ABI on ext-family or tmpfs mounts. It rejects unsupported filesystem types and unavailable security primitives. This narrows initial qualification exposure to local regular-file semantics.

1. Every evidence lookup uses openat2 with BENEATH, NO_SYMLINKS and NO_XDEV. The last flag includes bind mounts. The bundle ID must be one canonical component. Each lookup uses a single component relative to its pinned parent descriptor. The verifier enumerates `raw` before opening `sha256` through that descriptor, then enumerates `sha256` and opens digest-named blobs through its descriptor.
2. Directories open with O_DIRECTORY. Files first open with O_PATH, which pins the inode without activating a device. The verifier checks regular type and single link, opens its own pinned descriptor through procfs with O_NONBLOCK and O_NOATIME, then compares descriptor metadata before consuming bytes. Lack of permission for O_NOATIME fails closed. Enumeration and reads are read-only.
3. The reader checks exact member closure, file length, EOF, SHA-256 and changes to file or directory metadata. It copies the verified byte sequences into immutable memory and publishes the snapshot to the caller only after every required check succeeds. Metadata checks are observations at specific points in the call. The caller needs exclusive control over the verification tree to prevent concurrent writers. Derived consumers operate on the retained bytes.
4. Matching a trusted independent digest binds the snapshot to that reference. Host honesty, collector behavior, event timing, signature authority and chain of custody require separate evidence. A caller controlling this Python process or its kernel is outside the reader's trust model.

The elapsed budget is cooperative. The reader rejects an overdue operation when control returns. A synchronous kernel call on stalled storage can delay its return beyond the deadline. Use responsive, trusted local storage for this implementation. Hard wall-time containment requires separately qualified supervision. Named distribution qualification, same-device bind-mount fixture execution and production crash/durability fault injection remain open.

### Verify a transferred bundle

1. Retain the received original under case custody. Use read-only source media or an approved acquisition and transfer mechanism when source metadata must be preserved. Where available, obtain the sender's manifest SHA-256 over a separate trusted channel.
2. As the ordinary account that will run verification, create a fresh `0700` case parent outside the checkout on supported local storage. Receive the bundle into new `0700` directories and create each member as a new single-link regular file with mode `0600` owned by that account. Preserve the bundle ID, layout, exact manifest and object bytes. Use a bounded, trusted transfer procedure for the admitted closure. Reject unexpected members and links at intake. Avoid recursive copying or archive extraction from untrusted paths and preserve the received original without changing its ownership or modes.
3. Ensure transfer is finished and the copy has no concurrent writer. Pin the private parent and call `verify_bundle` with the bundle ID and independent digest when available. Record the source, transfer, receipt and verification outcome according to case policy. A matching digest binds the copy to the independently supplied manifest. The verifier returns `filesystem.access` if a required directory or file open is denied, including `O_NOATIME` denial. Obtain an appropriate verifier-owned copy through the case transfer process. Verify as the owning account without elevation or a fallback that can update access times.

## Synthetic oracle and reproduction

The three literal byte sequences, lengths and fixed SHA-256 names come from M05-A. Each has one LF terminator. The manifest and analysis were prepared as static data independently of the reader. SHA256SUMS freezes the exact files with the system sha256sum utility. The compact payload was prepared with `jq -cS .payload tests/fixtures/analysis.json`. The Markdown vector records the future renderer expectation. No parser, rule or report generator runs in this milestone.

Run the following from the checkout with the locked development environment installed.

```sh
.venv/bin/pytest -q
.venv/bin/ruff check .
.venv/bin/ruff check --select S src/linvest
.venv/bin/ruff format --check .
.venv/bin/mypy
(cd tests/fixtures && sha256sum -c SHA256SUMS)
uv lock --check --offline
uv sync --check --locked --offline
uv pip check --python .venv/bin/python
```

The fixture suite covers public pre/post-publication visibility using a private temporary tree. M07 owns checkpoint recovery, no-replace publication, directory sync ordering and storage-failure qualification.

## M05-B-R1 independent review

| Finding | Correction and regression evidence |
|---|---|
| R1 · Independence | Replay accepts admissible `direct` and `limited` findings and rejects `corroborated` with distinct fixture slots, byte-identical retries under a different locator, and aliased retries with changed bytes. |
| R2 · Empty references | A verified empty artifact resolves through parsed and diagnostic lineage. Supplementary empty EOF citations validate. Empty-only findings, empty-only relationship endpoint support and findings citing a relationship solely through empty ranges are rejected. |
| R3 · Pinned directory access | Tests replace `raw` and `raw/sha256` after enumeration and observe subsequent child opens through the original inode. The verifier refuses the changed tree, closes its descriptors and succeeds on retry after restoring the original tree. A same-length blob mutation during a read is detected by the metadata check. The suite exercises the existing mount, link, type, length and digest protections. These tests establish descriptor consistency and rejection of the observed mutations. |
| R4 · Coverage consistency | Tests cover valid mixed execution, coverage and artifact states, reject a bare count as an extent, and distinguish attempted stderr capture from ordinary artifacts in unavailable scopes. Analysis still reports insufficient coverage for the unavailable scope. |
| R5 · Transferred ownership | A synthetic transfer to a fresh verifier-owned private tree validates with a matching independently obtained fixture digest. File and directory ownership and mode assertions run as the verifier UID. Injected `EPERM` at both directory and file opens confirms the fail-closed path with `O_NOATIME`. The foreign-owner denial cases are fault injections. |
| R6 · Nested unresolved identity | Endpoint validation now uses the validated field-reason paths to identify nulls at any depth in the identity. Tests reject a definitive edge with a nested unknown identity and accept the same unknown value in attributes. |

All 188 tests passed without skips on CPython 3.14.10, Kali Rolling 2026.4, Linux 7.2.15+kali-amd64 on x86-64. Temporary test trees were on tmpfs and the suite exercised a real cross-mount rejection. Ruff lint, format and `S` checks passed. Strict mypy passed for six source modules with the Python 3.11 target. All eight frozen checksums and the independent `jq -cS` payload comparison matched. `uv lock --check --offline`, `uv sync --check --locked --offline` and `uv pip check` passed in the existing local environment.

The maintainer accepted the R1 profile amendment and merged M05-B at `f6c9be3`. The final compatibility run passed 188 tests in 3.54 seconds on CPython 3.11.15 using the revised installed wheel with source pythonpath disabled. Live foreign-UID denial, same-device bind mounts and the distribution qualification matrix remain open. Filesystem checks rely on a trusted verification kernel and media. Internal validation cannot establish source independence, host honesty or chain of custody. [Blueprint amendment](MASTER_BLUEPRINT.md#m05-b-r1-verifier-profile-amendment) · [Project status](../PROJECT_STATUS.md)
