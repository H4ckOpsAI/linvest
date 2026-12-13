"""Public CLI for offline verification and supplied analysis validation."""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict
from enum import IntEnum
from importlib.metadata import version
from typing import NoReturn

from . import (
    AnalysisValidation,
    Diagnostic,
    Verification,
    persistence,
    storage,
    synthetic,
    validate_analysis,
    verify_bundle,
)
from .cli_paths import read_selected, selected_parent
from .config import LIMIT_NAMES, Config, load_config
from .contract import DEFAULT_LIMITS, Normalization13Limits, Rejected, require
from .correlation import CorrelationPolicy
from .detection import DetectionLimits, DetectionPolicy, detect, validate_detection
from .investigation import Policy
from .live_profile import LIVE
from .normalize import normalization_ceiling, normalize
from .replay import ReplayPublicationError, replay
from .report import ReportLimits, ReportPolicy, report, validate_report
from .system_profile import SYSTEM


class Exit(IntEnum):
    COMPLETE = 0
    INCOMPLETE = 1
    USAGE = 2
    INVALID = 3
    UNSUPPORTED = 4
    REFERENCE_MISMATCH = 5
    UNAVAILABLE = 6
    OPERATIONAL = 7
    INTERRUPTED = 130


class _Parser(argparse.ArgumentParser):
    def __init__(self, **kwargs: object) -> None:
        super().__init__(allow_abbrev=False, **kwargs)  # type: ignore[arg-type]
        self.color = False

    def error(self, message: str) -> NoReturn:
        # argparse messages can contain untrusted argument values or paths.
        self.print_usage(sys.stderr)
        self.exit(Exit.USAGE, "linvest: invalid arguments; see --help\n")


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="linvest", description="Offline Linvest evidence verification"
    )
    parser.add_argument(
        "--version", action="version", version=f"linvest {version('linvest')}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="verify an evidence bundle directory")
    analyze = commands.add_parser(
        "analyze", help="validate supplied analysis against a bundle"
    )
    analyze.description = "Validate supplied analysis against a verified bundle. This command performs validation only."
    analyze.add_argument(
        "--analysis", required=True, metavar="FILE", help="supplied analysis JSON"
    )
    collect = commands.add_parser(
        "collect", help="capture an explicitly selected installed profile"
    )
    mode = collect.add_mutually_exclusive_group()
    mode.add_argument("--synthetic", action="store_true")
    mode.add_argument(
        "--live", action="store_true", help="acquire restricted local Linux evidence"
    )
    mode.add_argument(
        "--system",
        action="store_true",
        help="acquire volatile and restricted system/authentication evidence",
    )
    collect.add_argument("--case", help="existing private case directory")
    collect.add_argument(
        "--interrupt-at",
        choices=(*synthetic.SLOTS, "before-auth", *(c.slot for c in SYSTEM.collectors)),
    )
    recover = commands.add_parser(
        "recover", help="explicitly recover an acquisition transaction"
    )
    recover.add_argument("--case", required=True)
    recover.add_argument("transaction", metavar="TRANSACTION")
    generate = commands.add_parser(
        "replay", help="produce the reference synthetic analysis"
    )
    generate.add_argument("--case", required=True)
    generate.add_argument("bundle_id", metavar="BUNDLE_ID")
    normal = commands.add_parser(
        "normalize", help="normalize a verified original offline"
    )
    normal.add_argument("--case", required=True)
    normal.add_argument("bundle_id", metavar="BUNDLE_ID")
    normal.add_argument("--manifest-sha256", metavar="HEX")
    normal.add_argument("--normalized-version", choices=("1.0", "1.1", "1.2", "1.3"))
    detection = commands.add_parser(
        "detect", help="evaluate or validate installed investigation rules"
    )
    reporting = commands.add_parser(
        "report", help="render or validate a restricted investigation report"
    )
    reporting.add_argument("--detection", required=True, metavar="HANDLE")
    reporting.add_argument(
        "--report-formats", choices=("json", "markdown", "both"), default="both"
    )
    reporting.add_argument(
        "--report-work",
        type=int,
        metavar="N",
        help="lower the reporting-stage work ceiling",
    )
    for command in (detection, reporting):
        command.add_argument("--case", required=True)
        command.add_argument("bundle_id", metavar="BUNDLE_ID")
        command.add_argument("--normalized", required=True, metavar="HANDLE")
        command.add_argument(
            "--validate", metavar="HANDLE", help="validate a case-local product"
        )
        command.add_argument("--manifest-sha256", metavar="HEX")
        command.add_argument(
            "--tcp-review-port", type=int, metavar="PORT", default=31337
        )
        command.add_argument(
            "--detection-work",
            type=int,
            metavar="N",
            help="lower the detection-stage work ceiling",
        )
    for command in (verify, analyze):
        command.add_argument(
            "bundle", metavar="BUNDLE", help="path to the bundle directory"
        )
        command.add_argument(
            "--manifest-sha256", metavar="HEX", help="independent manifest SHA-256"
        )
    for command in (
        verify,
        analyze,
        collect,
        recover,
        generate,
        normal,
        detection,
        reporting,
    ):
        command.add_argument(
            "--format", dest="output", choices=("human", "json"), help="result format"
        )
        command.add_argument(
            "--config", metavar="FILE", help="explicit JSON configuration file"
        )
        for name in LIMIT_NAMES:
            command.add_argument(
                "--limit-" + name.replace("_", "-"),
                dest=name,
                metavar="N",
                help="lower the reader ceiling for " + name.replace("_", " "),
            )
    return parser


def _safe(text: str) -> str:
    return text.encode("unicode_escape").decode("ascii")


def _diagnostic_text(diagnostic: Diagnostic) -> str:
    location = f" ({_safe(diagnostic.location)})" if diagnostic.location else ""
    return _safe(diagnostic.code) + location


def _path_diagnostic(error: OSError) -> Diagnostic:
    code = {
        errno.ELOOP: "filesystem.link",
        errno.ENOTDIR: "path.unsafe_component",
        errno.EXDEV: "filesystem.mount_or_escape",
        errno.ENOENT: "path.missing",
        errno.EACCES: "filesystem.access",
        errno.EPERM: "filesystem.access",
    }.get(error.errno or 0, "filesystem.io")
    return Diagnostic(code, "")


def _failure(diagnostic: Diagnostic) -> Exit:
    code = diagnostic.code
    if code == "filesystem.unsupported" or code.startswith("unsupported."):
        return Exit.UNSUPPORTED
    if code == "reference.digest_mismatch":
        return Exit.REFERENCE_MISMATCH
    if code in ("filesystem.access", "filesystem.io", "path.missing"):
        return Exit.OPERATIONAL
    if code == "path.syntax":
        return Exit.USAGE
    return Exit.INVALID


def _original_exit(result: Verification) -> Exit:
    if result.disposition == "valid_complete":
        return Exit.COMPLETE
    if result.disposition == "valid_incomplete":
        return Exit.INCOMPLETE
    return _failure(result.diagnostics[0])


def _analysis_result(
    args: argparse.Namespace, config: Config, original: Verification
) -> AnalysisValidation | None:
    if args.command != "analyze" or original.snapshot is None:
        return None
    if original.snapshot.mode == "live":
        return AnalysisValidation(
            "unsupported", "unchecked", (Diagnostic("unsupported.live_analysis", ""),)
        )
    try:
        data = read_selected(args.analysis, config.limits)
    except Rejected as error:
        return AnalysisValidation("unchecked", "unchecked", (error.diagnostic,))
    except OSError as error:
        return AnalysisValidation("unchecked", "unchecked", (_path_diagnostic(error),))
    return validate_analysis(original.snapshot, data, limits=config.limits)


def _render(
    command: str,
    config: Config,
    result: Verification,
    analysis: AnalysisValidation | None,
) -> str:
    # Coverage IDs and reason codes are bounded by the wire contract. Free-text
    # limitations can contain sensitive metadata. Publish only their count.
    coverage = [
        {
            "slot_id": row.slot_id,
            "attempt_id": row.attempt_id,
            "scope_id": row.scope_id,
            "coverage": row.coverage,
            "attempt_status": row.attempt_status,
            "reasons": row.reasons,
            "limitation_count": len(row.limitations),
        }
        for row in result.coverage
    ]
    summary = {
        "disposition": result.disposition,
        "structure": result.structure,
        "integrity": result.integrity,
        "capture_state": result.capture_state,
        "authenticity_reference": result.authenticity_reference,
        "manifest_sha256": result.manifest_sha256,
        "physical_bytes": result.physical_bytes,
        "logical_bytes": result.logical_bytes,
    }
    if result.profile_consistency != "not_applicable":
        summary["profile_consistency"] = result.profile_consistency
    if config.output == "json":
        return (
            json.dumps(
                {
                    "schema_version": "1.0",
                    "command": command,
                    **summary,
                    "coverage": coverage,
                    "diagnostics": [asdict(item) for item in result.diagnostics],
                    "analysis": asdict(analysis) if analysis is not None else None,
                },
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        )

    lines = [
        f"{key}: {_safe(str(value)) if value is not None else 'unknown'}"
        for key, value in summary.items()
    ]
    for row in result.coverage:
        attempt = row.attempt_id or "unattempted"
        status = row.attempt_status or "unknown"
        reasons = ", ".join(row.reasons) or "none"
        lines.append(
            "coverage "
            + _safe(
                f"{row.slot_id}/{attempt}/{row.scope_id}: {row.coverage}, "
                f"attempt {status}, reasons {reasons}, limitations {len(row.limitations)}"
            )
        )
    lines.extend("diagnostic: " + _diagnostic_text(item) for item in result.diagnostics)
    if command == "analyze":
        lines.append(
            "analysis validation: "
            + (analysis.disposition if analysis else "unchecked")
        )
        if analysis is not None:
            lines.extend(
                "analysis diagnostic: " + _diagnostic_text(item)
                for item in analysis.diagnostics
            )
    return "\n".join(lines) + "\n"


def _run(argv: Sequence[str] | None) -> Exit:
    args = _parser().parse_args(argv)
    if args.command == "collect" and not (args.synthetic or args.live or args.system):
        print("linvest: collection is unavailable", file=sys.stderr)
        return Exit.UNAVAILABLE
    try:
        digest = getattr(args, "manifest_sha256", None)
        require(
            digest is None or re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
            "reference.digest_format",
        )
        defaults = (
            normalization_ceiling(args.normalized_version)
            if args.command == "normalize"
            else Normalization13Limits()
            if args.command in ("detect", "report")
            else DEFAULT_LIMITS
        )
        config = load_config(
            os.environ,
            path=args.config,
            defaults=defaults,
            output=args.output,
            limits={
                name: vars(args)[name]
                for name in LIMIT_NAMES
                if vars(args)[name] is not None
            },
        )
    except Rejected as error:
        print("linvest: " + _diagnostic_text(error.diagnostic), file=sys.stderr)
        if error.diagnostic.code == "filesystem.unsupported":
            return Exit.UNSUPPORTED
        return Exit.USAGE
    except OSError as error:
        print(
            "linvest: configuration: " + _diagnostic_text(_path_diagnostic(error)),
            file=sys.stderr,
        )
        return Exit.USAGE

    detection_policy = None
    report_policy = None
    if args.command in ("detect", "report"):
        try:
            processing = DetectionLimits(
                work=DetectionLimits().work
                if args.detection_work is None
                else args.detection_work
            )
            detection_policy = DetectionPolicy(
                upstream=CorrelationPolicy(
                    identity=Policy(
                        normalization=Normalization13Limits(**asdict(config.limits))
                    )
                ),
                processing=processing,
                tcp_review_port=args.tcp_review_port,
            )
            if args.command == "report":
                report_policy = ReportPolicy(
                    upstream=detection_policy,
                    processing=ReportLimits(
                        work=ReportLimits().work
                        if args.report_work is None
                        else args.report_work
                    ),
                )
        except (ValueError, Rejected):
            print("linvest: config.limit_value", file=sys.stderr)
            return Exit.USAGE
    if args.command in (
        "collect",
        "recover",
        "replay",
        "normalize",
        "detect",
        "report",
    ):
        return _case_command(args, config, detection_policy, report_policy)

    try:
        with selected_parent(args.bundle) as (parent, name):
            result = verify_bundle(
                parent, name, expected_manifest_sha256=digest, limits=config.limits
            )
    except Rejected as error:
        result = _selection_failure(error.diagnostic, digest)
    except OSError as error:
        result = _selection_failure(_path_diagnostic(error), digest)

    analysis = _analysis_result(args, config, result)
    status = _original_exit(result)
    if analysis is not None and analysis.disposition != "valid":
        status = _failure(analysis.diagnostics[0])

    # Write exact UTF-8 and handle short writes without buffering a broken pipe
    # until interpreter shutdown, which would change the exit status.
    _write_stdout(_render(args.command, config, result, analysis))
    if status == Exit.OPERATIONAL:
        print(
            "linvest: verification could not finish due to an operational error",
            file=sys.stderr,
        )
    return status


def _write_stdout(text: str) -> None:
    pending = memoryview(text.encode("utf-8"))
    while pending:
        written = os.write(sys.stdout.fileno(), pending)
        if written == 0:
            raise OSError("stdout write made no progress")
        pending = pending[written:]


def _case_command(
    args: argparse.Namespace,
    config: Config,
    detection_policy: DetectionPolicy | None = None,
    report_policy: ReportPolicy | None = None,
) -> Exit:
    if not args.case:
        print("linvest: capture requires --case", file=sys.stderr)
        return Exit.USAGE
    stage = (
        storage.token()
        if args.command == "collect"
        else getattr(args, "transaction", None)
    )
    if stage is not None and persistence.HEX.fullmatch(stage) is None:
        print("linvest: invalid transaction handle", file=sys.stderr)
        return Exit.USAGE
    result: dict[str, object] = {
        "schema_version": "1.0",
        "command": args.command,
        "synthetic": args.synthetic if args.command == "collect" else None,
    }
    live_profile = (
        SYSTEM
        if getattr(args, "system", False)
        else LIVE
        if getattr(args, "live", False)
        else None
    )
    if args.command == "collect" and args.interrupt_at:
        slots = (
            tuple(c.slot for c in live_profile.collectors)
            if live_profile is not None
            else (*synthetic.SLOTS, "before-auth")
        )
        if args.interrupt_at not in slots:
            print("linvest: invalid interruption slot", file=sys.stderr)
            return Exit.USAGE
    if stage is not None:
        result["transaction"] = stage
    try:
        with (
            selected_parent(args.case) as (parent, name),
            storage.case_directory(parent, name) as case,
        ):
            if report_policy is not None:
                inputs = (case, args.bundle_id, args.normalized, args.detection)
                if args.validate is None:
                    report_result = report(
                        *inputs,
                        formats=args.report_formats,
                        policy=report_policy,
                        expected_manifest_sha256=args.manifest_sha256,
                    )
                else:
                    report_result = validate_report(
                        *inputs,
                        args.validate,
                        formats=args.report_formats,
                        policy=report_policy,
                        expected_manifest_sha256=args.manifest_sha256,
                    )
                result.update(asdict(report_result))
            elif detection_policy is not None:
                selected = (case, args.bundle_id, args.normalized)
                if args.validate is None:
                    publication, detection = detect(
                        *selected,
                        policy=detection_policy,
                        expected_manifest_sha256=args.manifest_sha256,
                    )
                    result.update(asdict(publication))
                else:
                    detection = validate_detection(
                        *selected,
                        args.validate,
                        policy=detection_policy,
                        expected_manifest_sha256=args.manifest_sha256,
                    )
                    result.update(
                        analysis_id=args.validate,
                        manifest_sha256=detection.upstream.index.snapshot.manifest_sha256,
                        capture_state=detection.upstream.index.capture_state,
                        disposition="detection_valid",
                    )
                result.update(
                    evaluation_sha256=detection.analysis_id,
                    summary=detection.summary,
                    authenticity_reference="matched"
                    if args.manifest_sha256
                    else "not_supplied",
                )
                if config.output == "human":
                    result["summary"] = {
                        key: detection.summary[key]
                        for key in (
                            "outcomes",
                            "findings",
                            "coverage",
                            "blocking_reasons",
                        )
                    }
            elif args.command == "normalize":
                result.update(
                    asdict(
                        normalize(
                            case,
                            args.bundle_id,
                            config.limits,
                            args.manifest_sha256,
                            version=args.normalized_version,
                        )
                    )
                )
                result["authenticity_reference"] = (
                    "matched" if args.manifest_sha256 else "not_supplied"
                )
            elif args.command == "replay":
                result.update(
                    asdict(replay(case, args.bundle_id, config.limits)), synthetic=True
                )
            elif args.command == "recover":
                result.update(
                    asdict(persistence.recover(case, args.transaction, config.limits))
                )
            elif live_profile is not None:
                result.update(
                    asdict(
                        persistence.capture_stream(
                            case,
                            str(stage),
                            config.limits,
                            profile=live_profile,
                            interrupt_at=args.interrupt_at,
                        )
                    )
                )
            else:
                result.update(
                    asdict(
                        persistence.capture(
                            case,
                            str(stage),
                            config.limits,
                            interrupt_at=args.interrupt_at,
                        )
                    )
                )
        status = (
            Exit.INCOMPLETE
            if result.get("capture_state") == "incomplete"
            else Exit.COMPLETE
        )
    except (OSError, Rejected, KeyboardInterrupt) as exc:
        if isinstance(exc, ReplayPublicationError):
            result.update(asdict(exc.result))
            if args.command == "replay":
                result["synthetic"] = True
        if isinstance(exc, KeyboardInterrupt):
            code, status = "interrupted", Exit.INTERRUPTED
        elif isinstance(exc, Rejected):
            code = exc.diagnostic.code
            if code == "unsupported.live_replay":
                result["synthetic"] = False
            status = (
                Exit.OPERATIONAL
                if code.startswith(("publication.", "supervisor."))
                else _failure(exc.diagnostic)
            )
        else:
            code = {
                errno.ENOSPC: "storage_full",
                errno.EDQUOT: "storage_full",
                errno.EEXIST: "publication.collision",
                errno.EAGAIN: "transaction.busy",
            }.get(exc.errno or 0, _path_diagnostic(exc).code)
            status = Exit.OPERATIONAL
        result.update(
            disposition={
                "publication.visible_sync_unconfirmed": "visible_sync_unconfirmed",
                "publication.synced_deadline": "published_synced",
            }.get(code, result.get("disposition", "unconfirmed")),
            diagnostic=code,
        )
        print("linvest: " + code, file=sys.stderr)
    data = (
        json.dumps(result)
        if config.output == "json"
        else "\n".join(f"{key}: {value}" for key, value in result.items())
    )
    _write_stdout(data + "\n")
    return status


def _selection_failure(diagnostic: Diagnostic, digest: str | None) -> Verification:
    return Verification(
        disposition="unsupported"
        if _failure(diagnostic) == Exit.UNSUPPORTED
        else "invalid",
        authenticity_reference="unchecked" if digest is not None else "not_supplied",
        diagnostics=(diagnostic,),
    )


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _run(argv)
    except KeyboardInterrupt:
        print("linvest: interrupted", file=sys.stderr)
        return Exit.INTERRUPTED
    except OSError:
        print("linvest: operational failure", file=sys.stderr)
        return Exit.OPERATIONAL
