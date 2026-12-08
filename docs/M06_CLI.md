# M06 · Public CLI and configuration

Both entry points use the same parser. Substitute `python -m linvest` for `linvest` in any example.

```text
linvest --help
linvest --version
linvest verify BUNDLE [--manifest-sha256 HEX] [--format {human,json}]
                      [--config FILE] [--limit-NAME N ...]
linvest analyze BUNDLE --analysis FILE [--manifest-sha256 HEX]
                       [--format {human,json}] [--config FILE] [--limit-NAME N ...]
linvest collect
```

- `verify` checks the original bundle closure using the installed M05-B verifier. `BUNDLE` is a directory path whose last component is its canonical bundle ID. The optional `HEX` is an independently obtained, 64-character lowercase manifest SHA-256.
- `analyze` validates supplied derived JSON against the immutable snapshot produced by successful original verification. Validation checks the supplied records and their bindings. Analysis generation, parsers, rule execution and general-purpose replay are future work. If original verification fails, analysis acquisition and validation are skipped.
- `collect` reports unavailable and exits 6. It performs no acquisition. Both help and version exit 0. Use `linvest COMMAND --help` for command options.

## Configuration version 1

Precedence is built-in defaults → supported environment variables → explicitly selected JSON file → CLI arguments. Each limit is merged independently. Every supplied supported value must be valid even if a later layer overrides it. Unknown environment variables are ignored. Use `--config FILE` to select a file. Configuration has no discovery, remote loader, executable extensions or value interpolation. Paths and the independent digest are explicit CLI arguments.

```json
{"version":1,"output":"json","limits":{"metadata_bytes":65536,"seconds":5}}
```

`version` is the required JSON integer `1` in a configuration file. `output` is optional and accepts `human` (default) or `json`. Its environment variable is `LINVEST_OUTPUT` and its CLI flag is `--format`. `limits` is an optional object. Every limit is a JSON integer in the range 1 through its ceiling. The ceiling is also its built-in default. Environment and CLI limits accept one to nine ASCII decimal digits.

| Field under `limits` | Environment variable | CLI flag | Ceiling |
|---|---|---|---:|
| `metadata_bytes` | `LINVEST_LIMIT_METADATA_BYTES` | `--limit-metadata-bytes` | 1,048,576 |
| `artifact_bytes` | `LINVEST_LIMIT_ARTIFACT_BYTES` | `--limit-artifact-bytes` | 8,388,608 |
| `physical_bytes` | `LINVEST_LIMIT_PHYSICAL_BYTES` | `--limit-physical-bytes` | 33,554,432 |
| `logical_bytes` | `LINVEST_LIMIT_LOGICAL_BYTES` | `--limit-logical-bytes` | 67,108,864 |
| `directory_entries` | `LINVEST_LIMIT_DIRECTORY_ENTRIES` | `--limit-directory-entries` | 1,024 |
| `records` | `LINVEST_LIMIT_RECORDS` | `--limit-records` | 2,048 |
| `string_chars` | `LINVEST_LIMIT_STRING_CHARS` | `--limit-string-chars` | 4,096 |
| `depth` | `LINVEST_LIMIT_DEPTH` | `--limit-depth` | 24 |
| `references` | `LINVEST_LIMIT_REFERENCES` | `--limit-references` | 8,192 |
| `nodes` | `LINVEST_LIMIT_NODES` | `--limit-nodes` | 65,536 |
| `work` | `LINVEST_LIMIT_WORK` | `--limit-work` | 131,072 |
| `seconds` | `LINVEST_LIMIT_SECONDS` | `--limit-seconds` | 10 |

Limit semantics are defined in the [reader specification](M05B_Verification.md#reader-budgets). Configuration itself uses an independent maximum of 4,096 file bytes, two container levels, 64 framed nodes, 64 Unicode scalar values per string and at most 15 accepted named fields across the two objects. The decoder rejects duplicate keys, malformed JSON or UTF-8, and unsupported numeric forms. The configuration loader rejects unknown keys, version mismatches and invalid value types and ranges. Verification and filesystem protections are mandatory.

## Stable exit codes

| Code | Meaning |
|---:|---|
| 0 | Complete capture verified, and supplied analysis validated if requested. Help and version also succeed. |
| 1 | Incomplete capture verified, and supplied analysis validated if requested. |
| 2 | Invalid usage or configuration, including a malformed digest argument, disallowed path syntax or inaccessible selected configuration file. |
| 3 | Invalid or integrity-failed evidence, rejected evidence path or file type, reader limit rejection, or rejected supplied analysis. |
| 4 | Unsupported evidence or analysis format or required feature, or unsupported platform, local filesystem or required secure-open primitive. |
| 5 | Internally verified original with a mismatched independent reference. |
| 6 | Unavailable command. |
| 7 | Operational failure, including evidence or analysis access denial, I/O error, missing selected bundle parent or analysis file, or result write failure. |
| 130 | User interruption. |

If a reference mismatch appears alongside an earlier internal verification failure, the exit code follows that internal failure. The result retains the reference status. A missing child under an established bundle parent is an original verifier failure and exits 3. Usage and configuration errors occur before bundle verification. Acquisition errors for the supplied analysis are reported in its analysis result; its diagnostic can determine a non-success exit even when the original verified.

## Result schema and streams

`--format json` emits one UTF-8 JSON object plus LF to stdout for a verification result. Human mode presents the same original dispositions and scope coverage as text. Help and version also use stdout. Usage and configuration errors, collection unavailability and interruptions report to stderr before a result is available. Operational failures also emit a concise stderr message. An operational failure with an available result includes structured diagnostics on stdout. Machine consumers should check both the exit code and whether a result was produced.

| JSON key | Contract in output schema `1.0` |
|---|---|
| `schema_version`, `command` | `"1.0"` and `verify` or `analyze`. |
| `disposition` | Original `valid_complete`, `valid_incomplete`, `invalid` or `unsupported`. |
| `structure`, `integrity` | M05-B states. Structure is `valid`, `invalid` or `unchecked`. Integrity is `verified`, `failed` or `unchecked`. |
| `capture_state`, `manifest_sha256` | Capture state and exact manifest SHA-256. Each is independently nullable. |
| `authenticity_reference` | `not_supplied`, `unchecked`, `matched` or `mismatch`. |
| `physical_bytes`, `logical_bytes` | Total bytes per unique raw blob and per raw acquisition respectively. Both totals exclude the manifest and are null until known. |
| `coverage` | Ordered rows with `slot_id`, nullable `attempt_id`, `scope_id`, `coverage`, nullable `attempt_status`, `reasons` and `limitation_count`. Empty when no coverage rows are available. Original verification state distinguishes unavailable coverage data from a verified empty set. |
| `diagnostics` | Original diagnostic rows with stable `code` and a `location` string, empty when there is no location. An empty list means no original diagnostic was emitted. |
| `analysis` | Null for verify or skipped analysis. Otherwise an object with `disposition` (`valid`, `invalid`, `unsupported` or `unchecked` on acquisition failure), `structure` and `diagnostics` using the original diagnostic shape. |

Output omits snapshots, raw bytes, source locators, host and capture identifiers, selectors, free-text limitations and arbitrary metadata. Coverage IDs and reason codes identify the checked scope and its gaps. Successful verification establishes consistency of the admitted bytes and, when matched, agreement with the supplied reference. Host trust, source truth and custody require independent evidence. A complete capture can still have unavailable scopes.

## Trusted storage selection

Use responsive, operator-controlled local storage and prevent concurrent writers. An absolute path anchors at the process root and a relative path at the actual working directory. The CLI pins each ancestor using descriptor-relative, directory-only, no-follow opens and keeps the last parent descriptor for the verifier. The operator may select storage reached across mounts before that parent. Ancestor symlinks, including magic links, fail. Use a direct path, with no `..` or trailing slash. Relative paths assume the actual working directory is trusted.

The canonical bundle ID alone reaches the verifier. Within that parent boundary, M05-B uses `openat2` with no mount crossing, no symlinks and resolution beneath the pinned directory. Membership, canonical names, file type, single links, lengths, digests and metadata consistency remain enforced. Config and analysis paths independently pin their parents. Their final files use the same safe regular-file reader with bounded size, exact EOF and metadata checks. Final paths are read with fail-closed `O_NOATIME`; denied reads have no fallback or elevation. Use verifier-owned transferred copies when required by permissions. [M05-B transfer procedure](M05B_Verification.md#verify-a-transferred-bundle)

Evidence reading requires Linux x86-64, the supported ext-family or tmpfs parent filesystem, `openat2` and genuine `/proc/self/fd`. The deadline is cooperative during synchronous kernel I/O. The CLI does not contact network services or emit telemetry. Storage, operating system and distribution qualification remain bounded by measured configurations.

## Synthetic examples

Run from the checkout with Linvest installed in the active environment.

```sh
linvest verify tests/fixtures/bundle-demo
linvest verify tests/fixtures/bundle-demo --format json \
  --manifest-sha256 3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1
linvest analyze tests/fixtures/bundle-demo --analysis tests/fixtures/analysis.json
```

Human output for the first command begins with the following lines and also includes the process, socket and static coverage rows.

```text
disposition: valid_complete
structure: valid
integrity: verified
capture_state: complete
authenticity_reference: not_supplied
manifest_sha256: 3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1
physical_bytes: 82
logical_bytes: 82
coverage auth/aa/selected: unavailable, attempt skipped, reasons permission_denied, limitations 1
```

A copy with a modified artifact of the same length yields the following JSON result, shown formatted for readability.

```json
{
  "schema_version": "1.0",
  "command": "verify",
  "disposition": "invalid",
  "structure": "valid",
  "integrity": "failed",
  "capture_state": null,
  "authenticity_reference": "not_supplied",
  "manifest_sha256": "3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1",
  "physical_bytes": null,
  "logical_bytes": null,
  "coverage": [],
  "diagnostics": [{"code": "integrity.digest", "location": ""}],
  "analysis": null
}
```
