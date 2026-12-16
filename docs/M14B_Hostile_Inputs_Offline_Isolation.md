# M14-B · Hostile synthetic inputs and offline isolation

The maintainer authorized local prequalification from clean `main` at
`ed59c3d0e834137649886473bba732b8582d4a94` on
`review/m14b-hostile-inputs-offline-isolation`. The scope is the deterministic
workflow and its existing public entry points under D01–D11.

## Scope and fixture provenance

- `verify`, `analyze` and reference `replay` exercise original evidence and
  supplied Analysis 1.0. Original admission checks bounded wire data, bundle
  closure, object integrity, provenance and byte support. Supplied legacy
  analysis is checked structurally and semantically. See the
  [evidence model](05_Evidence_Model.md), [verification profile](M05B_Verification.md),
  [CLI contract](M06_CLI.md) and [persistence profile](M07_Persistence.md).
- `normalize` regenerates normalized 1.0–1.3. Investigation, correlation,
  Detection 1.0 and Report 1.0 use installed policy and bounded exact replay
  of their required products. A regenerated hash alone does not establish
  equivalence. See [normalization](M10A_Normalization_Foundation.md),
  [investigation](M11A_Investigation_Contracts_Identity.md),
  [correlation](M11B_Relationships_Contradictions_Coverage.md),
  [detection](M11C_Deterministic_Detection_Findings.md) and
  [reporting](M13_Investigation_Reporting.md).
- Use private copies of the hand-authored `bundle-demo` and supplied analysis,
  the independently specified interruption variant, and the frozen
  `m14a-mixed` original. Their provenance and pin authority are documented
  in [M14-A](M14A_Historical_Replay.md). Alter only disposable copies.
  The report presentation and parser regressions use the repository's
  generated synthetic acquisition frames and fixture dispatcher. Publication
  fault injection operates only on private synthetic outputs.

## Expected dispositions and coverage

| Case | Expected result | Qualification evidence |
| --- | --- | --- |
| Original object digest or attempt binding fails | Exit 3. `integrity.digest` or `semantic.attempt`. No admitted original or derived publication. | Existing verifier matrices. New CLI matrix checks `verify`, `replay` and `normalize` and the case state after each call. |
| Unsupported original version | Exit 4, `unsupported.version`. `verify` reports `unsupported`. | Existing original/analysis version and required-feature mutations. New CLI matrix checks the producer commands as well. |
| Malformed or oversized metadata | Exit 3, `json.syntax` or `limit.metadata` for the selected cases. An oversized original is rejected before decode. | Existing wire/size boundary tests and new CLI matrix. |
| Invalid reference extent | `analyze` exits 3 with `reference.range` and invalid analysis even when original integrity is verified. Modified normalized references fail exact replay with `investigation.normalized_mismatch`. | New public `analyze` check, existing analysis and normalized mutations, and M14-A reference-resolution checks. |
| Wrong upstream binding or substituted report | Exit 3, `detection.product_mismatch` or `report.product_mismatch` for these opaque inputs. | Existing rehashed upstream, cross-capture and policy-binding regressions. New CLI test validates the rehashed wrong detection and passes it to report generation. It also checks validation of an altered Markdown file paired with genuine JSON. |
| Malformed, incomplete, empty or unavailable observation | Preserve supported rows and scoped diagnostics, including `malformed_input`, `record_byte_limit` and `invalid_field` in the selected parser vector. Withhold dependent evaluations as `not_evaluated` where prerequisites fail. | Existing grammar, synthetic NUL/valid-sibling, detection and report presentation regressions. The report vector checks `selected_directory_executable_sources_missing`, source linkage and withheld support. |
| Untrusted presentation text | Render bounded literal text, escape tested display controls and retain resolvable original bytes. | Existing report presentation assertions rerun with the offline audit hook. Qualification covers generated JSON and Markdown bytes. |
| Disallowed object or traversal | Selected symlink and FIFO cases exit 3 with `filesystem.link` or `filesystem.file_type`. Kernel cross-mount open returns `EXDEV`. | New CLI checks for symlink/FIFO. Existing hardlink and directory rejection, simulated character/block/socket type and permission denial, and pre-existing mount-boundary regression. |
| Report interruption before atomic rename | Exit 130 with `interrupted`, no handle and no visible or residual staged product. | New public CLI check after the second file write, plus existing renderer/write/sync fault regressions. |
| Report interruption after atomic rename | Exit 7, `publication.visible_sync_unconfirmed`, complete private format set and returned handle. Retry has a distinct handle and identical bytes. | The CLI check inspects and snapshots the first publication before retry. Both publications match the historical pins. The retry preserves the first publication and prior inputs. Existing regressions exercise equivalent errors at upstream stages. |

Case-command rejections in the matrix return `unconfirmed` without a
publication handle. The validation of supplied analysis uses its own
disposition alongside the original verification result. Neither should be
interpreted simply from the original capture state. The original admission
matrix omits a separate digest reference to isolate internal diagnostics.
The frozen replay and mixed-product controls use their pinned references
where supported by the public interface.

## Offline observation and qualification limits

The existing verifier subprocess installs a CPython audit hook before CLI
startup. The synthetic lifecycle regression uses a related guard and admits
only its explicitly expected bundled workers during collection. Existing
wire and normalization tests guard selected Python socket and subprocess
entry points. M14-B reuses the audit-denial pattern in the pytest interpreter
for `verify`, supplied `analyze`, reference `replay`, normalization 1.0–1.3,
investigation and correlation generation/validation, and detection and report
generation/validation. It also covers the selected rejection and publication
paths and the fixture-dispatched report presentation regression. Synthetic
audit events verify that denial is active. The expected trace contains zero
socket or process-launch/exec events after the canaries are cleared.

The M14-B hook starts after test imports. Its event coverage is limited to
audited CPython operations. Native calls, activity before installation,
independent observers and external Markdown/HTML clients are outside this
measurement. The existing test-runner sandbox, Python guards and offline
package commands supply no independent evidence of OS-level isolation for
the qualified application. A formal run requires an approved disposable VM
with independently enforced network isolation and process controls,
independent activity observations, a restricted-account lane and controlled
synthetic filesystem cases. Record the enforced policy and actual activity
for that run. Local checks use existing mount boundaries. Same-device bind mounts,
device activation, genuine restricted-account access, a hostile kernel,
external renderers, abrupt process death and power-loss durability remain
outside this local run. Later M14 stages retain storage and pressure gates.

## Local acceptance and reproduction

1. Run the same focused selection sequentially on checkout source and an
   isolated offline-installed wheel. Use unprivileged Kali x86-64, an
   owner-only ext4 writer parent outside the checkout and private pytest
   reader directories on the pre-existing temporary mount. Use installed
   policies and the M14-A parameter choices for historical replay.
2. Enforce the expected outcomes above. A rejected case must retain the same
   member names and prior regular-file bytes, inodes, modes, atime and mtime.
   Immediately after the report post-rename fault, check that the complete
   private format set is the only addition and that all prior files are
   preserved. After retry, require only one further complete publication
   and compare the first publication's file stamps to their pre-retry
   values. Snapshot reads use `O_NOATIME`. Directory timestamps, the
   metadata of special objects and persistence across host failure are
   outside these assertions.
3. Match both historical replay payloads, all nine mixed output pins and
   the existing immutable reference inventory in both lanes. Preserve the
   frozen corpus, historical expectations, schemas and ceilings. Verify the
   eight historical fixture checksums.
4. Record the actual filesystem, runtime, import origin, focused results,
   audit scope and any failed or blocked formal gate in
   [project status](../PROJECT_STATUS.md#m14-b-local-prequalification).

Follow the [M14-A wheel installation and provenance method](M14A_Historical_Replay.md#reproduction).
Use `LINVEST_M14A_LANE=source` or `wheel`, `LINVEST_M14A_PYTHON` and
`LINVEST_TEST_EXT_PARENT` as specified there. Invoke `python -m pytest` in
the checkout for source and `python -I -m pytest -o pythonpath=` from a
private directory outside the checkout for the wheel. Unset `PYTHONPATH`
for the wheel and use absolute pytest node paths. Both lanes use
`-q -ra -rP --tb=short -p no:cacheprovider` and the following selection,
including the existing parameter variants. Use a new private pytest
temporary parent for each qualification session.

```text
tests/test_m14b.py
tests/test_m14a.py
tests/test_cli.py::test_analyze_validation
tests/test_cli.py::test_read_only_with_socket_and_child_process_audit_denial
tests/test_persistence.py::test_cli_offline_lifecycle
tests/test_wire.py::test_hostile_wire_through_api
tests/test_wire.py::test_metadata_boundary_before_decode
tests/test_wire.py::test_no_bundle_directed_lookup_or_execution
tests/test_filesystem.py::test_no_symlinks
tests/test_filesystem.py::test_hardlink
tests/test_filesystem.py::test_special_objects
tests/test_filesystem.py::test_no_activation_of_nonregular_inode
tests/test_filesystem.py::test_cross_mount_to_private_temp_tree
tests/test_filesystem.py::test_no_read_fallback_when_noatime_permission_is_denied
tests/test_filesystem.py::test_unexpected_missing_and_tampered
tests/test_original.py::test_manifest_rejection
tests/test_derived.py::test_bad_analysis
tests/test_normalize.py::test_system_offline
tests/test_normalize.py::test_unknown_profile_and_source_version
tests/test_normalize.py::test_malformed_grammars
tests/test_normalize.py::test_retry_publication_failure_and_retry
tests/test_normalize.py::test_normalized_post_rename_failure_keeps_complete_visible_product
tests/test_normal_system_review.py::test_review_configuration_nul_is_diagnostic_with_valid_sibling
tests/test_investigation.py::test_normalized_rehash_is_insufficient
tests/test_investigation.py::test_revalidate_each_product
tests/test_correlation.py::test_rehashed_mutations_and_cross_capture
tests/test_detection.py::test_empty_unavailable_parameter_and_mutations
tests/test_detection.py::test_finding_lineage_mutations
tests/test_detection.py::test_cli_and_publication
tests/test_report.py::test_invalid_input_and_atomic_publication
```

## R1 review corrections

- R1-01 checks format membership, owner-only modes, pinned bytes and case
  preservation immediately after the injected post-rename interruption.
  After retry it checks the additional complete publication and compares
  the earlier file snapshots for bytes, inode, mode, atime and mtime. Exact
  case membership at both checkpoints detects unintended outputs and
  staging residue. The initial result remains `visible_sync_unconfirmed`.
- R1-02 places audit-hook registration, canaries and the end-of-scope
  event assertion under the fixture's cleanup. Cleanup deactivates the
  registered callback. Synthetic audit-event probes cover registration
  and canary failures, assertion failures and normal completion. The
  measurement remains limited to application-level CPython audit events.

Both focused lanes and their fixture lifecycle probes passed in local
prequalification. The recorded results include import provenance and the
remaining qualification gates. [R1 run record](../PROJECT_STATUS.md#m14-b-r1-review-corrections)
