"""Generate and validate restricted investigation reports by exact reconstruction."""

import json
import re
from dataclasses import asdict, dataclass, field
from hashlib import sha256

from . import detection, storage
from .contract import (
    Budget,
    Document,
    Limits,
    check_canonical_values,
    decode,
    require,
    validate_schema,
)
from .filesystem import Entries, directory, read_regular
from .normal_parsers import C_PARSERS
from .replay import Replay, publish_report
from .report_evidence import Citations
from .report_markdown import markdown

RENDERERS = {
    "json": "linvest.report.json.1.0",
    "markdown": "linvest.report.markdown.1.0",
}
FILES = {
    "json": ("report.json",),
    "markdown": ("report.md",),
    "both": ("report.json", "report.md"),
}
LIMITATIONS = (
    "Coverage applies to sampled scopes. Collector success and completed evaluation do not establish host visibility.",
    "Manifest verification establishes consistency of the supplied evidence chain. Acquisition identity, custody and source truth remain unestablished.",
    "Findings describe scoped observations. Incident status and overall host risk remain unassessed.",
    "A shared inode supplies a possible association. Ownership, connection attribution and activity counts remain unestablished.",
    "Sampled declarations and metadata leave effective policy, authorization and execution unresolved.",
)


@dataclass(frozen=True, slots=True)
class ReportLimits(Limits):
    metadata_bytes: int = 16 << 20
    records: int = 65536
    references: int = 393216
    nodes: int = 1572864
    work: int = 4194304
    seconds: int = 15
    excerpt_bytes: int = 32
    markdown_lines: int = 65536


@dataclass(frozen=True, slots=True)
class ReportPolicy:
    upstream: detection.DetectionPolicy = field(
        default_factory=detection.DetectionPolicy
    )
    processing: ReportLimits = field(default_factory=ReportLimits)

    def __post_init__(self) -> None:
        require(
            type(self.upstream) is detection.DetectionPolicy
            and type(self.processing) is ReportLimits,
            "config.limit_value",
        )


@dataclass(frozen=True, slots=True)
class ReportPublication(Replay):
    report_sha256: str
    formats: tuple[str, ...]


def _canonical(payload: Document, budget: Budget) -> bytes:
    """Use the installed encoding with incremental byte admission."""
    encoder = json.JSONEncoder(
        sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )
    output = bytearray()
    for number, part in enumerate(encoder.iterencode(payload)):
        if number % 256 == 0:
            budget.tick(256)
        output.extend(part.encode("utf-8"))
        # Reserve the fixed envelope and final newlines.
        require(len(output) + 95 <= budget.limits.metadata_bytes, "limit.metadata")
    output.extend(b"\n")
    return bytes(output)


def _construct(
    product: detection.Detection,
    payload: Document,
    cor: Document,
    expected: str | None,
    limits: ReportLimits,
    budget: Budget,
) -> tuple[Document, str, bytes]:
    index = product.upstream.index
    manifest = decode(
        index.snapshot.manifest_bytes, budget.phase(limits.for_original())
    )
    citations = Citations(index, budget, limits.excerpt_bytes)
    indexes = citations.indexes(payload, cor)
    parsers = {
        parser.identifier: parser.descriptor()["component"]
        for parser in C_PARSERS.values()
    }
    parser_ids = sorted({s.parser_id for s in index.sources if s.parser_id is not None})
    budget.rows(
        len(manifest["artifacts"])
        + len(manifest["attempts"])
        + len(parser_ids)
        + len(payload["registry"]["rules"])
    )
    report = {
        "format": "linvest.report",
        "version": "1.0",
        "sensitivity": "restricted",
        "renderers": RENDERERS,
        "bindings": {
            **{
                key: payload[key]
                for key in (
                    "manifest_sha256",
                    "normalized_sha256",
                    "normalized_version",
                    "identity_analysis_id",
                    "identity_version",
                    "identity_engine",
                    "admission_policy",
                    "relationship_policy",
                    "correlation_analysis_id",
                    "correlation_version",
                    "correlation_engine",
                    "ruleset_sha256",
                )
            },
            "detection_analysis_id": product.analysis_id,
            "original_version": manifest["format_version"],
            "normalized_registry_version": payload["normalized_version"],
            "detection_version": payload["version"],
            "detection_engine": payload["engine"],
        },
        "configuration": {"detection": payload["config"], "report": asdict(limits)},
        "investigation": {
            "investigation_id": manifest["investigation_id"],
            "bundle_id": payload["bundle_id"],
            "capture_id": payload["capture_id"],
            "capture_state": payload["capture_state"],
            "capture_reasons": manifest["reasons"],
            "acquisition": manifest["context"],
            "authenticity_reference": "matched"
            if expected is not None
            else "not_supplied",
            "acquisition_identity": "unestablished",
        },
        "inventory": {
            "artifacts": [
                {key: value for key, value in row.items() if key != "path"}
                for row in manifest["artifacts"]
            ],
            "collectors": [
                {
                    key: row[key]
                    for key in ("slot_id", "collector_id", "collector_version")
                }
                for row in manifest["plan"]
            ],
            "parsers": [parsers[key] for key in parser_ids],
        },
        "summary": payload["summary"],
        "evaluation_policy_status": payload["evaluation"],
        "limitations": list(LIMITATIONS),
        "registry": payload["registry"],
        "findings": payload["findings"],
        "evaluations": payload["evaluations"],
        "indexes": indexes,
        "presentation": {
            "excerpt_encoding": "hex",
            "excerpt_max_bytes": limits.excerpt_bytes,
            "excerpt_selection": "observation_linked_raw_prefix",
            "markdown_evidence_detail": "bounded_inline_and_index_references",
            "markdown_evaluation_detail": "counts_reasons_and_selected_directory_gaps",
            "expanded_socket_pairs": 0,
        },
    }
    envelope = {"payload": report, "report_id": "0" * 64}
    check_canonical_values(envelope, budget)
    validate_schema(envelope, "report", budget)
    canonical = _canonical(report, budget)
    digest = sha256(canonical).hexdigest()
    wire = (
        b'{"payload":'
        + canonical[:-1]
        + b',"report_id":"'
        + digest.encode("ascii")
        + b'"}\n'
    )
    require(len(wire) <= limits.metadata_bytes, "limit.metadata")
    budget.tick(1 + len(wire) // 4096)
    return report, digest, wire


def _run(
    case: int,
    bundle: str,
    normalized: str,
    detection_handle: str,
    *,
    formats: str,
    validation: str | None,
    expected: str | None,
    policy: ReportPolicy,
) -> ReportPublication:
    require(
        type(policy) is ReportPolicy and type(formats) is str and formats in FILES,
        "config.report_format",
    )
    require(type(detection_handle) is str, "report.detection_handle")
    files = FILES[formats]
    if validation is not None:
        require(
            re.fullmatch(r"report-[a-f0-9]{32}", validation) is not None,
            "report.handle",
        )
    product, _, payload, correlation = detection._run(
        case, bundle, normalized, policy.upstream, expected, detection_handle
    )
    limits = policy.processing
    budget = Budget(limits)
    report, digest, wire = _construct(
        product, payload, correlation, expected, limits, budget
    )
    outputs = {}
    if "report.json" in files:
        outputs["report.json"] = wire
    if "report.md" in files:
        outputs["report.md"] = markdown(
            report,
            digest,
            budget,
            limits.markdown_lines,
            limits.metadata_bytes - sum(map(len, outputs.values())),
        )
    result = ReportPublication(
        validation if validation is not None else "report-" + storage.token(),
        product.upstream.index.snapshot.manifest_sha256,
        "report_valid" if validation is not None else "reported",
        product.upstream.index.capture_state,
        digest,
        files,
    )
    if validation is None:
        publish_report(case, result, outputs, budget)
    else:
        with (
            storage.folder(case, "analyses") as root,
            directory(root, validation) as selected,
        ):
            storage.private(selected, folder=True)
            Entries(limits.directory_entries).check(selected, set(files), budget)
            for filename, data in outputs.items():
                # Compare in-place against the new rendering without retaining supplied bytes.
                offset = 0

                def compare(chunk: bytes, data: bytes = data) -> None:
                    nonlocal offset
                    require(data.startswith(chunk, offset), "report.product_mismatch")
                    offset += len(chunk)

                read_regular(
                    selected,
                    filename,
                    budget,
                    private=True,
                    retain=False,
                    consume=compare,
                )
                require(offset == len(data), "report.product_mismatch")
            budget.tick(0)
    return result


def report(
    case: int,
    bundle: str,
    normalized: str,
    detection_handle: str,
    *,
    formats: str = "both",
    expected_manifest_sha256: str | None = None,
    policy: ReportPolicy = ReportPolicy(),
) -> ReportPublication:
    """Publish exactly the requested renders from admitted case-local products."""
    return _run(
        case,
        bundle,
        normalized,
        detection_handle,
        formats=formats,
        validation=None,
        expected=expected_manifest_sha256,
        policy=policy,
    )


def validate_report(
    case: int,
    bundle: str,
    normalized: str,
    detection_handle: str,
    report_handle: str,
    *,
    formats: str = "both",
    expected_manifest_sha256: str | None = None,
    policy: ReportPolicy = ReportPolicy(),
) -> ReportPublication:
    """Regenerate report bytes and check the exact supplied publication membership."""
    require(type(report_handle) is str, "report.handle")
    return _run(
        case,
        bundle,
        normalized,
        detection_handle,
        formats=formats,
        validation=report_handle,
        expected=expected_manifest_sha256,
        policy=policy,
    )
