from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Sequence

from . import __version__
from .models import Confidence, Finding, ScanOptions
from .remediation import RemediationError, apply_remediation, preview_remediation
from .scanner import SecretScanner


_SIZE_PATTERN = re.compile(r"^(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|KIB|MIB|GIB)?$", re.IGNORECASE)
_SIZE_FACTORS = {
    "B": 1,
    "KB": 1000,
    "MB": 1000**2,
    "GB": 1000**3,
    "KIB": 1024,
    "MIB": 1024**2,
    "GIB": 1024**3,
}


def parse_size(value: str) -> int:
    match = _SIZE_PATTERN.fullmatch(value.strip())
    if match is None:
        raise argparse.ArgumentTypeError("size must look like 512KB, 2MiB, or 1048576")
    amount = float(match.group(1))
    unit = (match.group(2) or "B").upper()
    result = int(amount * _SIZE_FACTORS[unit])
    if result < 1:
        raise argparse.ArgumentTypeError("size must be greater than zero")
    return result


def parse_worker_count(value: str) -> int:
    if value == "headroom":
        return -1
    try:
        workers = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("workers must be headroom or a non-negative integer") from None
    if workers < 0:
        raise argparse.ArgumentTypeError("workers must be zero (automatic) or greater")
    return workers


def parse_read_worker_count(value: str) -> int:
    try:
        workers = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("read workers must be a non-negative integer") from None
    if workers < 0:
        raise argparse.ArgumentTypeError("read workers must be zero (automatic) or greater")
    return workers


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--recursive",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Recursively scan directories (default: enabled).",
    )
    parser.add_argument("--include", action="append", default=[], metavar="GLOB")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Include common noise directories such as .git and node_modules.",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links while preventing directory loops.",
    )
    parser.add_argument("--max-size", type=parse_size, default=2 * 1024 * 1024, metavar="SIZE")
    parser.add_argument(
        "--workers",
        type=parse_worker_count,
        default=0,
        metavar="N",
        help="Detector processes (0=auto up to 8; headroom=leave 20%% CPUs free; 1=sequential).",
    )
    parser.add_argument(
        "--read-workers",
        type=parse_read_worker_count,
        default=0,
        metavar="N",
        help="Concurrent file reads (0=auto up to 4; 1=sequential).",
    )
    parser.add_argument(
        "--confidence",
        choices=("low", "medium", "high"),
        default="low",
        help="Minimum finding confidence to report.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsweep",
        description="Inventory likely plaintext secrets without modifying scanned files.",
    )
    parser.add_argument("--version", action="version", version=f"SecretSweep {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Scan a file or directory without modifying it.")
    scan.add_argument("path", type=Path)
    _add_scan_options(scan)
    scan.add_argument("--format", choices=("table", "json"), default="table")
    scan.add_argument("--output", type=Path, help="Create a safe export file; existing files are never overwritten.")
    scan.add_argument(
        "--mask",
        action="store_true",
        default=True,
        help="Keep finding previews masked (always enabled; raw secret output is not supported).",
    )
    scan.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="none",
        help="Return exit status 1 when a finding meets this confidence threshold.",
    )
    scan.add_argument("--quiet", action="store_true", help="Suppress progress and scan log messages.")

    mask = commands.add_parser(
        "mask",
        aliases=("remediate",),
        help="Preview or explicitly mask one reviewed finding in place.",
    )
    mask.add_argument("path", type=Path)
    _add_scan_options(mask)
    mask.add_argument("--finding", required=True, metavar="ID", help="Finding ID from a scan, such as F000001.")
    action = mask.add_mutually_exclusive_group()
    action.add_argument("--dry-run", action="store_true", help="Preview only (the default).")
    action.add_argument("--apply", action="store_true", help="Apply the selected redaction after confirmation.")
    mask.add_argument(
        "--confirm",
        action="store_true",
        help="Confirm an apply operation in a non-interactive session.",
    )
    mask.add_argument(
        "--backup",
        action="store_true",
        help="Create an original-file backup before --apply (contains the unmasked secret).",
    )
    mask.add_argument("--quiet", action="store_true", help="Suppress progress and scan log messages.")
    return parser


def _scan_options(arguments: argparse.Namespace) -> ScanOptions:
    return ScanOptions(
        paths=(arguments.path,),
        recursive=arguments.recursive,
        include=tuple(arguments.include),
        exclude=tuple(arguments.exclude),
        use_default_excludes=not arguments.no_default_excludes,
        follow_symlinks=arguments.follow_symlinks,
        max_file_size=arguments.max_size,
        minimum_confidence=Confidence[arguments.confidence.upper()],
        workers=arguments.workers,
        read_workers=arguments.read_workers,
    )


def _terminal_safe(value: str) -> str:
    return "".join(character if character.isprintable() else f"\\x{ord(character):02x}" for character in value)


def _log_callback(quiet: bool):
    if quiet:
        return lambda _message: None
    return lambda message: print(_terminal_safe(message), file=sys.stderr)


def _finding_table(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No findings."
    lines = ["ID        | CONFIDENCE | TYPE                              | LOCATION | PREVIEW"]
    lines.append("----------+------------+-----------------------------------+----------+-----------------------------")
    for finding in findings:
        location = f"{finding.file_path}:{finding.line_number}"
        lines.append(
            f"{finding.finding_id} | {finding.confidence.value:<10} | "
            f"{finding.secret_type:<33.33} | {_terminal_safe(location)} | {finding.masked_preview}"
        )
    return "\n".join(lines)


def _json_report(summary) -> str:
    data = {
        "summary": {
            "files_discovered": summary.files_discovered,
            "files_scanned": summary.files_scanned,
            "files_skipped": summary.files_skipped,
            "errors": summary.errors,
            "cancelled": summary.cancelled,
        },
        "findings": [finding.to_dict() for finding in summary.findings],
    }
    return json.dumps(data, indent=2, ensure_ascii=True) + "\n"


def _create_export(path: Path, contents: str) -> None:
    try:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(contents)
    except FileExistsError:
        raise OSError("export target already exists; choose a new path") from None


def _run_scan(arguments: argparse.Namespace) -> int:
    scanner = SecretScanner()
    summary = scanner.scan(
        _scan_options(arguments),
        on_log=_log_callback(arguments.quiet),
    )
    rendered = _json_report(summary) if arguments.format == "json" else _finding_table(summary.findings) + "\n"
    if arguments.output is not None:
        try:
            _create_export(arguments.output, rendered)
        except OSError as error:
            print(f"Could not export report: {error}", file=sys.stderr)
            return 2
        print(f"Wrote masked report to {_terminal_safe(str(arguments.output))}")
    else:
        sys.stdout.write(rendered)
    if summary.errors:
        print(f"Scan completed with {summary.errors} access or read errors.", file=sys.stderr)
        return 2
    if arguments.fail_on != "none":
        threshold = Confidence[arguments.fail_on.upper()].rank
        if any(item.confidence.rank >= threshold for item in summary.findings):
            return 1
    return 0


def _run_mask(arguments: argparse.Namespace) -> int:
    scanner = SecretScanner()
    summary = scanner.scan(
        _scan_options(arguments),
        on_log=_log_callback(arguments.quiet),
    )
    print(_finding_table(summary.findings), file=sys.stderr)
    finding = next(
        (item for item in summary.findings if item.finding_id.casefold() == arguments.finding.casefold()),
        None,
    )
    if finding is None:
        print(f"Finding {arguments.finding!r} is not present in this scan.", file=sys.stderr)
        return 2
    try:
        preview = preview_remediation(finding, scanner)
    except RemediationError as error:
        print(f"Cannot prepare remediation: {error}", file=sys.stderr)
        return 2

    print(f"\nFile: {_terminal_safe(preview.file_path)}")
    print(f"Finding: {preview.finding_id} | {preview.secret_type} | {preview.location}")
    print(f"Before (masked): {preview.before}")
    print(f"After: {preview.after}")
    if arguments.apply:
        print(
            "An original-file backup will be created."
            if arguments.backup else "No backup will be created; this change cannot be undone by SecretSweep."
        )
    if not arguments.apply:
        print("Dry run complete; no file was modified.")
        return 0

    if not arguments.confirm and sys.stdin.isatty():
        answer = input("Type REDACT to confirm this exact change: ").strip()
        if answer != "REDACT":
            print("Confirmation did not match; no file was modified.", file=sys.stderr)
            return 2
    elif not arguments.confirm:
        print("Non-interactive modification requires --confirm; no file was modified.", file=sys.stderr)
        return 2

    try:
        result = apply_remediation(
            finding,
            scanner,
            dry_run=False,
            confirmed=True,
            create_backup=arguments.backup,
        )
    except RemediationError as error:
        print(f"Remediation refused: {error}", file=sys.stderr)
        return 2
    print(result.message)
    if result.backup_path:
        print(f"Backup: {_terminal_safe(result.backup_path)}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    if arguments.command == "scan":
        return _run_scan(arguments)
    return _run_mask(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
