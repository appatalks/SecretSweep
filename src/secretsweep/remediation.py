from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import TYPE_CHECKING
import unicodedata

from .models import Finding
from .textio import TextDocument, UnsafeTextError, decode_text

if TYPE_CHECKING:
    from .scanner import SecretScanner


REDACTION = "[REDACTED_BY_SECRETSWEEP]"
UNQUOTED_REDACTION = "REDACTED_BY_SECRETSWEEP"
MAX_REMEDIATION_SIZE = 64 * 1024 * 1024
SUPPORTED_SUFFIXES = frozenset(
    {
        ".adoc",
        ".asc",
        ".bash",
        ".bat",
        ".c",
        ".cc",
        ".cfg",
        ".cjs",
        ".cmd",
        ".conf",
        ".config",
        ".cpp",
        ".cs",
        ".csv",
        ".cts",
        ".css",
        ".dart",
        ".env",
        ".fish",
        ".go",
        ".gradle",
        ".h",
        ".hcl",
        ".hpp",
        ".htm",
        ".html",
        ".ini",
        ".java",
        ".js",
        ".jsx",
        ".json",
        ".key",
        ".kt",
        ".kts",
        ".less",
        ".log",
        ".lua",
        ".md",
        ".mjs",
        ".mts",
        ".nix",
        ".pem",
        ".php",
        ".pl",
        ".properties",
        ".proto",
        ".ps1",
        ".psd1",
        ".psm1",
        ".py",
        ".rb",
        ".rst",
        ".rs",
        ".scss",
        ".sh",
        ".sql",
        ".svelte",
        ".swift",
        ".tf",
        ".tfvars",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".vue",
        ".xml",
        ".yaml",
        ".yml",
        ".zsh",
    }
)
SUPPORTED_FILENAMES = frozenset({
    ".bashrc", ".git-credentials", ".gitconfig", ".netrc", ".npmrc", ".profile",
    ".pypirc", ".yarnrc", ".zshrc", "containerfile", "credentials", "dockerfile",
    "gemfile", "justfile", "makefile", "procfile", "rakefile", "vagrantfile",
})


class RemediationError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class RemediationPreview:
    finding_id: str
    file_path: str
    secret_type: str
    location: str
    before: str
    after: str


@dataclass(frozen=True, slots=True)
class RemediationResult:
    changed: bool
    dry_run: bool
    backup_path: str | None
    message: str


@dataclass(frozen=True, slots=True)
class BulkRemediationPlan:
    findings: tuple[Finding, ...] = field(repr=False)
    previews: tuple[RemediationPreview, ...]
    file_count: int
    finding_count: int


@dataclass(frozen=True, slots=True)
class BulkRemediationResult:
    changed: bool
    file_count: int
    finding_count: int
    backup_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _PreparedChange:
    path: Path
    original_data: bytes
    updated_data: bytes
    metadata: os.stat_result
    replacement_preview: str


def _is_supported_path(path: Path) -> bool:
    return path.name.casefold() in SUPPORTED_FILENAMES or path.suffix.casefold() in SUPPORTED_SUFFIXES or path.name.casefold().startswith(".env")


def masking_unavailable_reason(finding: Finding) -> str | None:
    if not finding.remediable:
        return "This finding is not safe for automatic masking."
    path = Path(finding.file_path)
    if not _is_supported_path(path) and (path.suffix or finding.secret_type != "Private key"):
        return "This file format is not enabled for safe inline masking."
    return None


def _is_supported_finding(path: Path, finding: Finding, document: TextDocument) -> bool:
    if _is_supported_path(path):
        return True
    if path.suffix or finding.secret_type != "Private key":
        return False
    value = document.text[finding.start_offset : finding.end_offset]
    return re.fullmatch(
        r"-----BEGIN (?P<label>(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY)-----"
        r"[\s\S]+-----END (?P=label)-----",
        value,
    ) is not None


def _open_nofollow(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags)


def _read_target(path: Path) -> tuple[bytes, os.stat_result]:
    try:
        initial = path.lstat()
    except OSError as error:
        raise RemediationError(f"Cannot inspect target ({type(error).__name__}).") from None
    if stat.S_ISLNK(initial.st_mode):
        raise RemediationError("Symbolic links cannot be remediated safely.")
    if not stat.S_ISREG(initial.st_mode):
        raise RemediationError("Only regular files can be remediated.")
    try:
        descriptor = _open_nofollow(path)
    except OSError as error:
        raise RemediationError(f"Cannot open target safely ({type(error).__name__}).") from None
    try:
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise RemediationError("Only regular files can be remediated.")
            if before.st_size > MAX_REMEDIATION_SIZE:
                raise RemediationError("File exceeds the safe remediation size limit.")
            data = stream.read(MAX_REMEDIATION_SIZE + 1)
            after = os.fstat(stream.fileno())
    except OSError as error:
        raise RemediationError(f"Cannot read target ({type(error).__name__}).") from None
    if len(data) > MAX_REMEDIATION_SIZE:
        raise RemediationError("File exceeds the safe remediation size limit.")
    if _metadata_changed(before, after):
        raise RemediationError("File changed while it was being verified.")
    return data, before


def _metadata_changed(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    )


def _replacement_for(path: Path, document: TextDocument, start: int, end: int) -> str:
    value = document.text[start:end]
    quote_before = document.text[start - 1] if start > 0 else ""
    quote_after = document.text[end] if end < len(document.text) else ""
    is_quoted = quote_before in ("'", '"') and quote_after == quote_before
    placeholder = REDACTION if is_quoted else UNQUOTED_REDACTION
    if path.suffix.casefold() in {".yaml", ".yml"} and not is_quoted:
        placeholder = UNQUOTED_REDACTION
    line_breaks = "".join(
        document.text[index : index + 2] if document.text[index : index + 2] == "\r\n" else document.text[index]
        for index in range(start, end)
        if document.text[index] in "\r\n"
        and not (document.text[index] == "\n" and index > start and document.text[index - 1] == "\r")
    )
    return placeholder + line_breaks


def _verified_target(
    finding: Finding, scanner: SecretScanner
) -> tuple[bytes, os.stat_result, TextDocument]:
    path = Path(finding.file_path)
    data, metadata = _read_target(path)
    if scanner._fingerprint(data) != finding._file_signature:
        raise RemediationError("File changed after the scan; run a fresh scan before remediation.")
    try:
        document = decode_text(data)
    except (UnicodeDecodeError, UnsafeTextError):
        raise RemediationError("File is binary or uses an unsupported text encoding.") from None
    if not (0 <= finding.start_offset < finding.end_offset <= len(document.text)):
        raise RemediationError("Finding location is no longer valid; run a fresh scan.")
    value = document.text[finding.start_offset : finding.end_offset]
    normalized = unicodedata.normalize("NFC", value.strip())
    if scanner._fingerprint(normalized.encode("utf-8")) != finding._verification_token:
        raise RemediationError("Finding no longer matches the scanned value.")
    return data, metadata, document


def read_verified_value(finding: Finding, scanner: SecretScanner) -> str:
    _, _, document = _verified_target(finding, scanner)
    return document.text[finding.start_offset : finding.end_offset]


def _prepare(finding: Finding, scanner: SecretScanner) -> _PreparedChange:
    reason = masking_unavailable_reason(finding)
    if reason is not None:
        raise RemediationError(reason)
    path = Path(finding.file_path)
    data, metadata, document = _verified_target(finding, scanner)
    if not _is_supported_finding(path, finding, document):
        raise RemediationError("This file format is not enabled for safe inline masking.")
    replacement = _replacement_for(path, document, finding.start_offset, finding.end_offset)
    updated_text = (
        document.text[: finding.start_offset]
        + replacement
        + document.text[finding.end_offset :]
    )
    return _PreparedChange(
        path,
        data,
        document.encode(updated_text),
        metadata,
        replacement,
    )


def preview_remediation(finding: Finding, scanner: SecretScanner) -> RemediationPreview:
    prepared = _prepare(finding, scanner)
    before = finding.masked_preview or "[REDACTED]"
    return RemediationPreview(
        finding_id=finding.finding_id,
        file_path=finding.file_path,
        secret_type=finding.secret_type,
        location=finding.approximate_location,
        before=before,
        after=prepared.replacement_preview,
    )


def _prepare_bulk(
    findings: tuple[Finding, ...], scanner: SecretScanner
) -> tuple[tuple[_PreparedChange, ...], tuple[RemediationPreview, ...]]:
    if not findings:
        raise RemediationError("Select at least one finding before masking.")
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.file_path, []).append(finding)

    prepared = []
    previews = []
    for path_string, group in groups.items():
        path = Path(path_string)
        if any(not finding.remediable for finding in group):
            raise RemediationError(f"A finding in {path} is not safe for automatic masking.")
        data, metadata, document = _verified_target(group[0], scanner)
        if any(not _is_supported_finding(path, finding, document) for finding in group):
            raise RemediationError(f"File format is not enabled for safe masking: {path}.")
        offsets = sorted(group, key=lambda finding: finding.start_offset)
        for index, finding in enumerate(offsets):
            if finding._file_signature != group[0]._file_signature:
                raise RemediationError(f"Findings in {path} refer to different scans; rescan before masking.")
            if not (0 <= finding.start_offset < finding.end_offset <= len(document.text)):
                raise RemediationError(f"A finding in {path} is outside the verified file; rescan before masking.")
            value = document.text[finding.start_offset : finding.end_offset]
            normalized = unicodedata.normalize("NFC", value.strip())
            if scanner._fingerprint(normalized.encode("utf-8")) != finding._verification_token:
                raise RemediationError(f"A finding in {path} no longer matches; rescan before masking.")
            if index and offsets[index - 1].end_offset > finding.start_offset:
                raise RemediationError(f"Overlapping findings in {path} cannot be masked safely.")

        text = document.text
        for finding in reversed(offsets):
            replacement = _replacement_for(path, document, finding.start_offset, finding.end_offset)
            text = text[:finding.start_offset] + replacement + text[finding.end_offset:]
            previews.append(RemediationPreview(
                finding.finding_id, finding.file_path, finding.secret_type,
                finding.approximate_location, finding.masked_preview, replacement,
            ))
        try:
            updated = document.encode(text)
        except (UnicodeError, ValueError) as error:
            raise RemediationError(f"Cannot encode replacement for {path} ({type(error).__name__}).") from None
        prepared.append(_PreparedChange(path, data, updated, metadata, REDACTION))
    return tuple(prepared), tuple(previews)


def preview_bulk_remediation(
    findings: list[Finding] | tuple[Finding, ...], scanner: SecretScanner
) -> BulkRemediationPlan:
    selected = tuple(findings)
    prepared, previews = _prepare_bulk(selected, scanner)
    return BulkRemediationPlan(selected, previews, len(prepared), len(selected))


def apply_bulk_remediation(
    plan: BulkRemediationPlan, scanner: SecretScanner, *,
    dry_run: bool = False, confirmed: bool = False, create_backup: bool = False,
) -> BulkRemediationResult:
    if not dry_run and not confirmed:
        raise RemediationError("Explicit confirmation is required before modifying any files.")
    prepared, _ = _prepare_bulk(plan.findings, scanner)
    if len(prepared) != plan.file_count or len(plan.findings) != plan.finding_count:
        raise RemediationError("The selection changed; preview the bulk operation again.")
    if dry_run:
        return BulkRemediationResult(False, plan.file_count, plan.finding_count, ())

    backups = (
        tuple(str(_create_backup(change.path, change.original_data, change.metadata)) for change in prepared)
        if create_backup else ()
    )
    changed = 0
    try:
        for change in prepared:
            _atomic_replace(change, scanner)
            changed += 1
    except Exception as error:
        recovery = (
            "Original-file backups were preserved; inspect them before retrying."
            if create_backup else "No backups were created; inspect changed files before retrying."
        )
        raise RemediationError(
            f"Bulk mask stopped ({type(error).__name__}): {changed} of {len(prepared)} files "
            f"were changed. {recovery}"
        ) from None
    return BulkRemediationResult(True, plan.file_count, plan.finding_count, backups)


def _create_backup(path: Path, data: bytes, metadata: os.stat_result) -> Path:
    base = Path(f"{path}.secretsweep.bak")
    attempt = 0
    while True:
        backup = base if attempt == 0 else Path(f"{base}.{attempt}")
        attempt += 1
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            descriptor = os.open(backup, flags, 0o600)
            break
        except FileExistsError:
            continue
        except OSError as error:
            raise RemediationError(f"Could not create backup ({type(error).__name__}).") from None
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), stat.S_IMODE(metadata.st_mode))
            if hasattr(os, "fchown"):
                try:
                    os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
                except PermissionError:
                    pass
        os.utime(backup, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
    except OSError as error:
        try:
            backup.unlink(missing_ok=True)
        except OSError:
            pass
        raise RemediationError(f"Could not complete backup ({type(error).__name__}).") from None
    return backup


def _verify_unchanged(path: Path, prepared: _PreparedChange, scanner: SecretScanner) -> None:
    try:
        current_metadata = path.lstat()
    except OSError as error:
        raise RemediationError(f"Target changed before replacement ({type(error).__name__}).") from None
    if stat.S_ISLNK(current_metadata.st_mode) or not stat.S_ISREG(current_metadata.st_mode):
        raise RemediationError("Target is no longer a regular file.")
    if _metadata_changed(prepared.metadata, current_metadata):
        raise RemediationError("Target changed before replacement; no modification was made.")
    current_data, _ = _read_target(path)
    if scanner._fingerprint(current_data) != scanner._fingerprint(prepared.original_data):
        raise RemediationError("Target content changed before replacement; no modification was made.")


def _atomic_replace(prepared: _PreparedChange, scanner: SecretScanner) -> None:
    path = prepared.path
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.secretsweep-",
        dir=path.parent,
    )
    try:
        os.fchmod(descriptor, stat.S_IMODE(prepared.metadata.st_mode))
        if hasattr(os, "fchown"):
            try:
                os.fchown(descriptor, prepared.metadata.st_uid, prepared.metadata.st_gid)
            except PermissionError:
                pass
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(prepared.updated_data)
            stream.flush()
            os.fsync(stream.fileno())
        os.utime(
            temporary_name,
            ns=(prepared.metadata.st_atime_ns, prepared.metadata.st_mtime_ns),
        )
        _verify_unchanged(path, prepared, scanner)
        os.replace(temporary_name, path)
        try:
            directory_descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
        except OSError:
            pass
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def apply_remediation(
    finding: Finding,
    scanner: SecretScanner,
    *,
    dry_run: bool = True,
    confirmed: bool = False,
    create_backup: bool = False,
) -> RemediationResult:
    if not dry_run and not confirmed:
        raise RemediationError("Explicit confirmation is required before modifying a file.")
    prepared = _prepare(finding, scanner)
    if dry_run:
        return RemediationResult(
            changed=False,
            dry_run=True,
            backup_path=None,
            message="Dry run complete; file was not modified.",
        )

    backup = None
    if create_backup:
        backup = _create_backup(prepared.path, prepared.original_data, prepared.metadata)
    try:
        _atomic_replace(prepared, scanner)
    except Exception as error:
        raise RemediationError(str(error)) from None
    return RemediationResult(
        changed=True,
        dry_run=False,
        backup_path=str(backup) if backup else None,
        message="Selected finding was masked in place.",
    )
