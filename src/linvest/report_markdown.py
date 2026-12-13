"""Restricted, deterministic investigation presentation from the canonical model."""

import json
from collections import Counter

from .contract import Budget, Document, require


def literal(value: object, limit: int = 140) -> str:
    """A one-line data span. Entity syntax, delimiters and non-ASCII are inert."""
    text = (
        value
        if isinstance(value, str)
        else json.dumps(value, ensure_ascii=True, sort_keys=True)
    )
    # Encode delimiters even inside code spans for GFM tables and downstream tooling.
    escaped = "".join(
        c if " " <= c <= "~" and c not in "`|<>&\\" else f"\\u{{{ord(c):04x}}}"
        for c in text[:limit]
    )
    if len(text) > limit:
        escaped += " [display shortened]"
    return "`" + (escaped or "(empty)") + "`"


def _positions(prefix: str, values: list[int]) -> str:
    shown = ", ".join(f"{prefix}{i}" for i in values[:8])
    if len(values) > 8:
        shown += f", plus {len(values) - 8} in the index"
    return shown or "(none)"


def _raw(row: Document) -> str:
    ref = row["raw_ref"]
    return (
        f"{literal(ref['artifact_id'])} at offset {ref['offset']}, "
        f"{ref['length']} bytes ({literal(row['role'])}, S{row['source']})"
    )


def markdown(
    report: Document, digest: str, budget: Budget, line_limit: int, byte_limit: int
) -> bytes:
    output = bytearray()
    lines = 0

    def add(line: str = "") -> None:
        nonlocal lines
        data = line.encode("ascii")
        budget.tick(1 + len(data) // 64)
        lines += 1
        require(lines <= line_limit, "report.markdown_lines")
        require(len(output) + len(data) + 1 <= byte_limit, "limit.metadata")
        output.extend(data)
        output.append(10)

    def heading(title: str) -> None:
        add()
        add(title)
        add()

    def label(name: str, value: object) -> None:
        add(f"- **{name}** {literal(value)}")

    investigation = report["investigation"]
    acquisition = investigation["acquisition"]
    summary = report["summary"]
    indexes = report["indexes"]
    evaluations = report["evaluations"]
    budget.tick(len(evaluations))
    by_id = {row["evaluation_id"]: (i, row) for i, row in enumerate(evaluations)}

    add("# Linux investigation report")
    add()
    add("Restricted case material")
    heading("## Investigation identification")
    for key, label_name in (
        ("investigation_id", "Investigation"),
        ("bundle_id", "Bundle"),
        ("capture_id", "Capture"),
        ("capture_state", "Capture state"),
        ("capture_reasons", "Capture reasons"),
        ("authenticity_reference", "Independent manifest reference"),
        ("acquisition_identity", "Acquisition identity"),
    ):
        label(label_name, investigation[key])
    label("Original manifest SHA-256", report["bindings"]["manifest_sha256"])
    label("Detection analysis ID", report["bindings"]["detection_analysis_id"])
    label(
        "Acquisition profile",
        f"{acquisition['profile_id']} {acquisition['profile_version']}",
    )
    label(
        "Acquisition window (UTC)",
        [acquisition["started_utc"], acquisition["ended_utc"]],
    )
    label("Reported acquisition access", acquisition["access"])

    heading("## Executive summary")
    add("| Finding severity | Count | Evaluation outcome | Count |")
    add("| --- | ---: | --- | ---: |")
    for severity, status in zip(
        ("informational", "low", "medium"),
        ("matched", "not_matched", "not_evaluated"),
        strict=True,
    ):
        add(
            f"| {severity.title()} | {summary['findings'][severity]} | {literal(status)} | {summary['outcomes'][status]} |"
        )
    add()
    add(
        "Scope coverage: "
        + ", ".join(
            f"{name} {summary['coverage'].get(name, 0)}"
            for name in ("complete", "partial", "unavailable", "unknown")
        )
        + "."
    )
    for item in report["limitations"]:
        # Fixed installed prose is ASCII and has no Markdown control content.
        add("- " + item)

    heading("## Findings")
    if not report["findings"]:
        add("The installed rules produced zero findings for the evaluated evidence.")
    shown: dict[tuple[str, int], Document] = {}
    guidance: dict[str, Document] = {}
    for finding in report["findings"]:
        position, evaluation = by_id[finding["evaluation_id"]]
        rule = finding["rule_id"]
        guidance[rule] = finding["guidance"]
        heading(f"### {finding['severity'].title()} | {finding['title']}")
        label("Finding ID", finding["finding_id"])
        label("Rule", f"{rule} {finding['rule_version']}")
        label("Category", finding["category"])
        add(f"- **Evaluation** V{position} {literal(finding['evaluation_id'])}")
        add("- **Observed claim** " + finding["claim"])
        add("- **Severity rationale** " + finding["severity_rationale"])
        subject = evaluation["subject"]
        add("- **Subject** " + literal(subject))
        add("- **Acquisition scopes** " + _positions("Q", evaluation["scopes"]))
        if subject["kind"] == "observation":
            source = indexes["sources"][subject["source"]]
            add(
                f"- **Source** S{subject['source']} {literal(source['name'])} "
                f"({literal(source['selector'])}, {literal(source['interpretation'])})"
            )
        if evaluation["relationships"]:
            add("- **Relationships** " + _positions("R", evaluation["relationships"]))
            if subject["kind"] == "relationship":
                edge = indexes["relationships"][subject["position"]]
                context = edge["context"]
                if "pair_count" in context:
                    left = edge["left"]["support"]
                    right = edge["right"]["support"]
                    add(
                        f"- **Candidate group** {context['pair_count']} logical alternatives. "
                        f"Descriptor endpoint set G{left}, table endpoint set G{right}. "
                        f"Sampled directory S{context['directory_source']}, table S{context['table_source']}. "
                        f"Protocol {literal(context['protocol'])}, inode token {literal(context['inode'])}."
                    )
                    add(
                        "- **Attribution dependencies** "
                        + _positions("L", edge["eligibility"])
                    )
        if evaluation["contradictions"]:
            add(
                "- **Conflicting evidence** "
                + _positions("X", evaluation["contradictions"])
            )
        for key, prefix, table in (
            ("support", "D", "detection_evidence"),
            ("correlation_support", "C", "correlation_evidence"),
        ):
            if evaluation[key]:
                add("- **Supporting bytes** " + _positions(prefix, evaluation[key]))
            for i in evaluation[key][:8]:
                if len(shown) < 64:
                    shown.setdefault((prefix, i), indexes[table][i])
        if evaluation["correlation_predicate_support"]:
            add(
                "- **Predicate support groups** "
                + _positions("G", evaluation["correlation_predicate_support"])
            )
        unresolved = []
        for number in evaluation["dependencies"]:
            budget.tick()
            dependency = indexes["detection_dependencies"][number]
            if dependency["state"] != "satisfied":
                unresolved.append(number)
        if unresolved:
            add(
                "- **Unresolved acquisition or interpretation context** "
                + _positions("B", unresolved)
            )
        add(
            "- **Uncertainty and explicit nonclaims** "
            + " ".join(finding["uncertainty"])
        )
        add("- **Plausible alternatives** " + " ".join(finding["alternatives"]))
        add("- **Human verification** See guidance for " + literal(rule) + ".")

    heading("## Coverage and uncertainty")
    add(
        "Scope identifiers Q address the requested selector and the observed scope in the evidence index."
    )
    add()
    add("| Scope | Collector slot | Execution | Coverage | Limitations and reasons |")
    add("| --- | --- | --- | --- | --- |")
    for i, scope in enumerate(indexes["scopes"]):
        add(
            f"| Q{i} {literal(scope['scope_id'])} | {literal(scope['slot_id'])} | "
            f"{literal(scope['attempt_status'])} | {literal(scope['coverage'])} | "
            f"{literal(scope['limitations'] + scope['reasons'])} |"
        )
    add()
    statuses: Counter[str] = Counter()
    for source in indexes["sources"]:
        budget.tick()
        statuses[source["interpretation"]] += 1
    label("Source interpretation counts", dict(statuses))
    states: Counter[str] = Counter()
    for row in indexes["detection_dependencies"]:
        budget.tick()
        if row["axis"] == "required_field":
            states[row["state"]] += 1
    label("Distinct required-field assessment rows by state", dict(states))
    if acquisition["limitations"]:
        label("Acquisition limitations", acquisition["limitations"])
    add(
        "The source index retains parser support, acquisition restrictions and exact source frames. "
        "Evaluation dependencies retain required field availability. A scope citation may have no byte extent."
    )

    heading("## Detection outcomes")
    add("| Installed rule | Matched | Not matched | Withheld |")
    add("| --- | ---: | ---: | ---: |")
    for rule, counts in sorted(summary["by_rule"].items()):
        add(
            f"| {literal(rule)} | {counts['matched']} | {counts['not_matched']} | {counts['not_evaluated']} |"
        )
    if summary["blocking_reasons"]:
        heading("### Blocking reasons")
        add(
            "Counts are per affected evaluation. One evaluation can have multiple reasons."
        )
        add()
        for reason, count in sorted(summary["blocking_reasons"].items()):
            add(f"- {literal(reason)} ({count})")
    directory_gaps = False
    for i, evaluation in enumerate(evaluations):
        if evaluation["status"] != "not_evaluated":
            continue
        for position in evaluation["blocking_dependencies"]:
            budget.tick()
            if (
                "selected_directory_executable_sources_missing"
                not in indexes["detection_dependencies"][position]["reasons"]
            ):
                continue
            if not directory_gaps:
                heading(
                    "### Selected process directories with unavailable executable evidence"
                )
                directory_gaps = True
            source_id = evaluation["subject"]["position"]
            source = indexes["sources"][source_id]
            process_id = source["process"]
            if process_id is None:
                process_context = ""
            else:
                enumeration = indexes["processes"][process_id]["enumeration"]
                process_context = f", P{process_id}, selection source S{enumeration}"
            add(
                f"- V{i} {literal(evaluation['rule_id'])}, S{source_id} "
                f"{literal(source['name'])}, Q{source['scope']}{process_context}, dependency B{position}."
            )
    add()
    add(
        "The canonical JSON retains every evaluation, including each scoped negative and each withheld row."
    )

    heading("## Relationships and contradictions")
    relationships: Counter[str] = Counter()
    pairs = 0
    for row in indexes["relationships"]:
        budget.tick()
        relationships[row["disposition"]] += 1
        pairs += row["context"].get("pair_count", 0)
    label("Relationship dispositions", dict(relationships))
    add(
        f"- **Socket alternatives** {pairs} logical alternatives in factored endpoint sets. "
        "The endpoint and predicate groups remain in the evidence index."
    )
    for i, row in enumerate(indexes["contradictions"]):
        add(
            f"- **X{i}** {literal(row['kind'])}, {literal(row['claim'])}. "
            f"{literal(row['reason'])}. Effect {literal(row['effect'])}."
        )
        for side in ("left", "right"):
            offset = row[side]
            add(
                f"  - {side.title()} C{offset} "
                + _raw(indexes["correlation_evidence"][offset])
            )
    add()
    add(
        "The relationship context preserves sampled changes separately from incompatible identity claims "
        "and from acquisition inconsistencies."
    )

    heading("## Evidence inventory")
    for collector in report["inventory"]["collectors"]:
        add(
            f"- Collector {literal(collector['collector_id'])} version {literal(collector['collector_version'])}, "
            f"slot {literal(collector['slot_id'])}."
        )
    if report["inventory"]["parsers"]:
        add()
        add("Installed parsers used by acquired sources")
        add()
        for parser in report["inventory"]["parsers"]:
            add(f"- {literal(parser['id'])} version {literal(parser['version'])}.")
    add()
    add("Verified original artifacts")
    add()
    for entry in report["inventory"]["artifacts"]:
        add(
            f"- {literal(entry['artifact_id'])} {literal(entry['source_format'])}, "
            f"{entry['length']} bytes, SHA-256 {literal(entry['sha256'])}. "
            f"Acquisition {literal(entry['attempt_id'])} / {literal(entry['scope_id'])}, "
            f"{literal(entry['method'])}, {literal(entry['completeness'])}."
        )
    if shown:
        heading("### Selected exact byte citations")
        for (prefix, i), row in sorted(shown.items()):
            excerpt = row["excerpt"]
            suffix = ""
            if excerpt is not None:
                display = bytes.fromhex(excerpt["hex"]).decode(
                    "utf-8", errors="backslashreplace"
                )
                suffix = (
                    " Prefix "
                    + literal(display)
                    + (" (excerpt truncated)." if excerpt["truncated"] else ".")
                )
            add(f"- **{prefix}{i}** " + _raw(row) + "." + suffix)

    heading("## Investigation guidance")
    for rule, item in sorted(guidance.items()):
        add("- " + literal(rule))
        add("  - **Verify** " + item["verify"])
        add("  - **Additional evidence** " + item["additional_evidence"])
    if not guidance:
        add("No finding-linked verification guidance applies.")

    heading("## Reproducibility and citation definitions")
    label("Report ID", digest)
    label("Report model", report["version"])
    for name, value in sorted(report["renderers"].items()):
        label(name, value)
    for key, value in sorted(report["bindings"].items()):
        label(key.replace("_", " "), value)
    label("Rule registry", report["registry"]["id"])
    label("Effective rule parameters", report["registry"]["effective_parameters"])
    heading("### Effective processing limits")
    configuration = report["configuration"]
    detection = configuration["detection"]
    correlation = detection["upstream"]
    investigation_policy = correlation["identity"]
    add("| Phase | Effective configuration |")
    add("| --- | --- |")
    for name, values in (
        ("Normalization replay", investigation_policy["normalization"]),
        ("Investigation", investigation_policy["investigation"]),
        ("Correlation", correlation["processing"]),
        ("Relationship grouping", correlation["relationships"]),
        ("Detection", detection["processing"]),
        ("Rule evaluation", detection["evaluation"]),
        ("Reporting", configuration["report"]),
    ):
        # These maps have fixed, installed keys and bounded integral values.
        cells = ", ".join(f"{key}={value}" for key, value in sorted(values.items()))
        add(f"| {name} | {literal(cells, limit=1024)} |")

    add()
    add(
        "D and C address detection and correlation byte references. G addresses an ordered correlation "
        "support group. R and X address relationships and contradictions. V addresses evaluations. "
        "B and L address detection dependencies and correlation eligibility. Q, S and P address scopes, "
        "normalized source positions and process sample groups. Positions are zero-based."
    )
    add()
    add(
        "A raw extent is an artifact ID and a half-open byte range in the verified original. "
        "A frame may document an acquisition failure. A source name, displayed prefix or interpreted "
        "value is presentation data. Excerpt shortening is independent of acquisition truncation."
    )
    add()
    add(
        "This Markdown summarizes indexed detail and shows up to 64 selected byte citations. "
        "Consult the canonical JSON for full inventories, endpoint sets, coverage selectors and configuration. "
        "For a Markdown-only product, reconstruct the same model from the bound inputs."
    )
    add()
    add(
        "Run the case-local report validation command with the same original, normalized and detection "
        "selections, effective configuration, independent reference option and format selection. "
        "Validation regenerates the canonical model and compares the published files byte for byte."
    )
    return bytes(output)
