# M14-A · Historical replay and evidence references

The maintainer authorized M14-A from integrated M13-R1 at
`cb558882fca660ee0f9e07c868206f61627f4b73` on
`review/m14a-historical-replay`. This specification exercises D01–D11 and
the existing historical analysis, normalization, investigation, correlation,
detection and reporting contracts. The roadmap in [project status](../PROJECT_STATUS.md)
records the other M14 stages. The case writer requires a private, admitted
persistent filesystem. The qualification target for this stage is an approved
disposable Kali x86-64 VM on local ext4. A run on the development host is
local prequalification.

## Corpus and oracle

| Case | Frozen identity and content | Required result |
| --- | --- | --- |
| Historical complete | Existing `bundle-demo`, investigation `case-demo`, capture `cap-demo`, manifest SHA-256 `3919b713b4439581a219e140b3be60a1dd7541582e5b1021085a9eb100b73ab1`. Three objects and 82 bytes. The existing [checksums](../tests/fixtures/SHA256SUMS) cover the original and hand-authored analysis. | Verify exits 0 with a matching digest reference. Replay yields the frozen payload `feecb37c4bad4c41bdd8c07ad623620c761decc6b968b6f4024c2b186539970a`. Auth was skipped and unavailable. Both supplied and replayed analysis validate. |
| Historical incomplete | Same three objects and identities in a separate private case. Apply the specified interruption variant by omitting the final auth attempt, marking the original incomplete with `interrupted`, and clearing the end time and duration. Canonical manifest SHA-256 `ec0e229fb73958d0d53a9f1b8cba9e2c2a672756fedb28d9292626df2654fd20`. | Verify, replay and analysis validation exit 1 with admitted incomplete results. Auth is unattempted and unknown. Replay payload SHA-256 is `a2ba9f6ebd7c74884d2745277701297f6e3702f521b0d345ecfe143165757d2f`, derived by editing the hand-authored expectation's auth requirement and reasons. |
| Mixed Report 1.0 | [Frozen manifest](../tests/fixtures/m14a-mixed/manifest.json), SHA-256 `af5b0bc41a81e3f5e2e552afa90839849805ba541484eeb87a7c3cfc04cb5de0`. Bundle `bundle-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, capture `cap-403a37f8633186001a736d6cd0801513`, case identity `case-4d0e19d2178f4b0cbc1a4a424ebddbb7`. The manifest pins every object by SHA-256 and length. Fourteen objects total 13,811 bytes. | Verify exits 0 with a matching reference and verified profile. Normalized 1.0–1.3, investigation 1.0, correlation 1.0, Detection 1.0 with engine 1.1, and both Report 1.0 formats meet the [historical byte counts and SHA-256 digests](../tests/fixtures/m14a-expected.json). |

The mixed case freezes one capture of the existing seeded report vector.
Its construction reused `system_tree`, `scenario(seeded=True)`, the
synthetic host, process and network samples from `test_controlled_report`,
and the fixture dispatcher with the public writer. The temporary source
tree contained test bytes and its metadata. No live host profile was run
to acquire this corpus. Each replay copies the checked-in bytes into a fresh
private case and restores 0700 directories and 0600 files. Reacquisition
would assign fresh acquisition identities and clocks.

The output pins come from the historical revisions in
`m14a-expected.json`. Source archives of those revisions ran on CPython
3.14.10 against the exact same mixed original. The pin for each stage came
from that stage's named revision, with the historical 1.3 bytes compared
across all five revisions and the Detection 1.0 bytes also compared at the
report revision. The pre-existing `payload.golden.json`,
`normalized*.golden.json` and `report-m13-golden.json` carry independent
semantic and presentation expectations. Historical byte pins and semantic
expectations are both required for acceptance.

## Acceptance criteria

1. Check the frozen original bytes, matching manifest reference, capture
   disposition and coverage. Exercise `verify`, `replay` and `analyze`
   for both historical variants. The allocated analysis handle can differ
   between replays. Its envelope must match the independently expected
   envelope after substituting that handle.
2. Run `normalize` for each explicitly selected version. Use the public
   `investigate`, `validate_investigation`, `correlate` and
   `validate_correlation` package interfaces. Use the public CLI for
   detection and report generation and validation, and the detection
   package validator for the bound detection bytes. Pass the independent
   manifest hash at every entry point that accepts it.
3. Use the installed version-specific default limits, no config file or
   limit environment overrides, JSON CLI results, TCP review port 31337
   and both report formats. The mixed products bind the complete effective
   policy in the canonical bytes. Normalized 1.0–1.3 use 10 cooperative
   seconds each and work ceilings of 131,072, 196,608, 524,288 and 819,200
   respectively. Retain the existing validation and publication limits.
4. On both source and isolated installed-wheel lanes, match all nine
   historical SHA-256 and size pins, independently recompute the canonical
   JSON bytes and payload identifiers, and verify the manifest and derived
   digest chain. Compare the selected fixed bytes across lanes using the
   common historical SHA-256 pins.
5. Traverse all raw byte-reference occurrences in the eight mixed JSON
   products, checking artifact identity and bounds. Independently walk
   M09-B/C frame headers and check normalized 1.3 source payload spans,
   filesystem metadata and parent member references against the wire.
   Bind the investigation and report source frames to that inventory.
   Check normalized 1.3 observation, field and diagnostic references and
   report observation, context and evidence references against their
   sources. Check evidence role links to the referenced observation,
   field or source span, exact report excerpts and positive finding and
   endpoint support. These checks establish structural association.
   Semantic checks use literal bytes and roles for both sides of all seven
   contradictions, four representative rules and the factored socket group.
   Preserve its 16 descriptor members and one table member as one ambiguous
   group with 16 logical alternatives and zero expanded pairs. Check eight
   complete and six partial scopes against the manifest, and retain the
   report's 18 matches, seven scoped negatives and 23 withheld evaluations.
6. Preserve original and existing derived files across the workflow.
   Compare exact contents, inode, mode, atime and mtime with no-atime reads.
   Verify that validation creates no extra product. Report the actual
   runtime, mount, commands and results. The VM run and Guardian review
   are required before formal acceptance.

### Reference inventory

| Mixed JSON product | Raw byte-reference occurrences |
| --- | ---: |
| Normalized 1.0 | 127 |
| Normalized 1.1 | 276 |
| Normalized 1.2 | 321 |
| Normalized 1.3 | 649 |
| Investigation 1.0 | 97 |
| Correlation 1.0 | 221 |
| Detection 1.0 | 87 |
| Report 1.0 JSON | 741 |
| **Total** | **2,519** |

An occurrence is one JSON object with exactly `artifact_id`, `offset`
and `length`, including repeated references within and across products.
The total covers the mixed JSON products and excludes Markdown labels and
the separate historical complete and incomplete cases. The earlier
normalized versions are checked for traversal, bounds and pinned bytes.
The deeper source and role checks use normalized 1.3 and the downstream
indexes. The 87 distinct normalized 1.3 observation IDs also appear in
the report observation index. They are a separate inventory from raw
reference occurrences.

## Reproduction

Use an existing owner-only ext4 directory outside the checkout as
`LINVEST_TEST_EXT_PARENT`. The tests allocate disposable subdirectories.
Run the source and wheel suites sequentially. Use the offline lock and a
known compatible Python 3.11 environment, and install the wheel without
dependency resolution into a separate environment. Preserve the wheel hash.
Set `repo` to the absolute checkout path and `wheel_python` to the absolute
virtual-environment executable used for installation. The explicit lane
checks run in the pytest process and record the interpreter, resolved
executable, environment prefix and Linvest import path. The wheel lane
requires isolated mode, an empty pytest source path, an external working
directory, and an import that matches the selected environment's installed
distribution. Ordinary regression runs may omit the lane variables.

```sh
uv build --offline --no-build-isolation --python .venv/bin/python --wheel --out-dir "$wheel_dir"
uv pip install --offline --no-deps --reinstall --python "$wheel_python" "$wheel_file"
uv pip check --offline --python "$wheel_python"

source_python="$repo/.venv/bin/python"
LINVEST_M14A_LANE=source LINVEST_M14A_PYTHON="$source_python" \
  LINVEST_TEST_EXT_PARENT="$ext4_parent" "$source_python" -m pytest -q -ra -rP tests/test_m14a.py
(cd /tmp && env -u PYTHONPATH LINVEST_TEST_EXT_PARENT="$ext4_parent" \
  LINVEST_M14A_LANE=wheel LINVEST_M14A_PYTHON="$wheel_python" \
  "$wheel_python" -I -m pytest -o pythonpath= -q -ra -rP "$repo/tests/test_m14a.py")
(cd "$repo/tests/fixtures" && sha256sum -c SHA256SUMS)
```

For pin provenance, use `git archive <revision> src` to stage the historical
package and set `PYTHONPATH` to that archive's `src`. In a new private
case per revision, copy the mixed original under `bundles/<bundle_id>`.
Run the stage's corresponding commands or package interfaces above, starting
with normalized 1.3 for downstream products. Use the operational result to
locate the case-local file and hash the whole file with SHA-256. The M10-C
revision provides all four historical normalized versions. These are
read-only Git operations. A pin mismatch requires investigation and
maintainer disposition before any expectation changes.

See [project status](../PROJECT_STATUS.md) for the actual run record.

## R1 review disposition

- R1-01 added independent frame and filesystem span checks, source and
  observation index joins, and role-to-span assertions. Literal semantic
  checks remain scoped to the cases listed in the acceptance criteria.
- R1-02 added an explicit import provenance check in each qualification
  lane. A negative control that preloaded the checkout package in the
  isolated wheel interpreter failed at the installed import-path check.
- R1-03 promoted the inventory to exact per-product, aggregate, and
  observation ID assertions. Both lanes reproduced 2,519 occurrences.

The R1 runs are local prequalification. The approved disposable Kali VM
run and independent review of the corrections remain open.

## Existing targeted regressions

The recorded focused run added the following existing pytest nodes to
`tests/test_m14a.py` in each lane. The selections include their normal
parameter variants.

```text
tests/test_original.py::test_reference_capture_and_golden_replay
tests/test_original.py::test_incomplete_replay
tests/test_persistence.py::test_cli_offline_lifecycle
tests/test_persistence.py::test_unattempted_auth_replay
tests/test_persistence.py::test_replay_golden_and_original_preservation
tests/test_normalize.py::test_golden_cli
tests/test_normal_linux.py::test_public_b2_golden_and_distinct_captures
tests/test_normal_network.py::test_public_network_golden_and_isolated_identity
tests/test_normal_system.py::test_c_public_golden_and_exact_support
tests/test_investigation.py::test_samples
tests/test_correlation.py::test_public_golden
tests/test_detection.py::test_controlled_findings
tests/test_report.py::test_controlled_report
tests/test_report.py::test_empty_report_inventory_budget
tests/test_report.py::test_empty_markdown_positions_use_ascii
```
