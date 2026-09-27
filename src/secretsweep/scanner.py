from __future__ import annotations

from collections import deque
from concurrent.futures import Future, ProcessPoolExecutor, ThreadPoolExecutor, TimeoutError as FutureTimeout
import fnmatch
import hashlib
import hmac
from itertools import chain
import math
import multiprocessing
import os
import pickle
from pathlib import Path
import secrets
import stat
import threading
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from .detectors import DEFAULT_DETECTORS, Detector, masked_preview, resolve_overlaps
from .models import (
    Confidence,
    Finding,
    ScanOptions,
    ScanProgress,
    ScanSummary,
    Detection,
)
from .textio import TextDocument, UnsafeTextError, decode_text


DEFAULT_EXCLUDED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        "coverage",
    }
)


@dataclass(frozen=True, slots=True)
class _AnalysisJob:
    path: Path
    source: str
    document: TextDocument
    file_size: int
    file_signature: str


@dataclass(frozen=True, slots=True)
class _ReadResult:
    job: _AnalysisJob | None = None
    message: str | None = None
    error: bool = False


_PROCESS_DETECTORS: tuple[Detector, ...] = DEFAULT_DETECTORS


def resolve_worker_count(workers: int, available: int | None = None) -> int:
    if available is None:
        process_cpu_count = getattr(os, "process_cpu_count", None)
        available = (process_cpu_count() if process_cpu_count is not None else None) or os.cpu_count() or 1
    if workers == -1:
        return max(1, math.floor(available * 0.8))
    return workers or min(available, 8)


def _initialize_process_worker(detectors: tuple[Detector, ...]) -> None:
    global _PROCESS_DETECTORS
    _PROCESS_DETECTORS = detectors


def _detect_text(text: str, detectors: tuple[Detector, ...]) -> list[Detection]:
    return resolve_overlaps(
        detection
        for detector in detectors
        for detection in detector.detect(text)
        if detection.start >= 0
        and detection.end <= len(text)
        and detection.start < detection.end
    )


def _detect_text_in_process(text: str) -> list[Detection]:
    return _detect_text(text, _PROCESS_DETECTORS)


class ScanControl:
    def __init__(self) -> None:
        self._cancelled = threading.Event()
        self._resumed = threading.Event()
        self._resumed.set()

    def pause(self) -> None:
        self._resumed.clear()

    def resume(self) -> None:
        self._resumed.set()

    def cancel(self) -> None:
        self._cancelled.set()
        self._resumed.set()

    @property
    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def checkpoint(self) -> bool:
        while not self._resumed.wait(0.1):
            if self._cancelled.is_set():
                return False
        return not self._cancelled.is_set()


class SecretScanner:
    def __init__(
        self,
        detectors: tuple[Detector, ...] = DEFAULT_DETECTORS,
        fingerprint_key: bytes | None = None,
    ) -> None:
        self._detectors = detectors
        self._fixed_fingerprint_key = fingerprint_key is not None
        self._fingerprint_key = fingerprint_key if fingerprint_key is not None else secrets.token_bytes(32)

    def scan(
        self,
        options: ScanOptions,
        control: ScanControl | None = None,
        on_finding: Callable[[Finding], None] | None = None,
        on_progress: Callable[[ScanProgress], None] | None = None,
        on_log: Callable[[str], None] | None = None,
        *,
        reuse_fingerprint_key: bool = False,
    ) -> ScanSummary:
        if not self._fixed_fingerprint_key and not reuse_fingerprint_key:
            self._fingerprint_key = secrets.token_bytes(32)
        control = control or ScanControl()
        summary = ScanSummary()
        next_id = 1

        def log(message: str) -> None:
            if on_log is not None:
                on_log(message)

        def issue(message: str, *, error: bool = False) -> None:
            if error:
                summary.errors += 1
            else:
                summary.files_skipped += 1
            log(message)

        def progress(current_path: str = "") -> None:
            if on_progress is not None:
                on_progress(
                    ScanProgress(
                        files_discovered=summary.files_discovered,
                        files_scanned=summary.files_scanned,
                        files_skipped=summary.files_skipped,
                        findings=len(summary.findings),
                        current_path=current_path,
                    )
                )

        worker_count = resolve_worker_count(options.workers)
        read_count = options.read_workers or min(os.cpu_count() or 1, 4)
        read_limit = min(read_count * 2, 16, max(1, (32 * 1024 * 1024) // options.max_file_size))
        parallel = worker_count > 1
        if parallel:
            try:
                pickle.dumps(self._detectors)
            except Exception:
                parallel = False
                log("Custom detectors cannot be shared with worker processes; using sequential detection.")

        executor: ProcessPoolExecutor | None = None
        read_executor: ThreadPoolExecutor | None = None
        first_job: _AnalysisJob | None = None
        pending: deque[tuple[_AnalysisJob, Future[list[Detection]]]] = deque()
        pending_reads: deque[tuple[Path, Future[_ReadResult]]] = deque()
        pending_limit = max(2, min(worker_count * 2, 32))

        def process_job(job: _AnalysisJob, detections: list[Detection]) -> None:
            nonlocal next_id
            if control.cancelled:
                summary.cancelled = True
                return
            summary.files_scanned += 1
            previous_start = 0
            current_line = 1
            for detection in detections:
                if control.cancelled:
                    summary.cancelled = True
                    break
                if detection.confidence.rank < options.minimum_confidence.rank:
                    continue
                value = job.document.text[detection.start : detection.end]
                normalized = unicodedata.normalize("NFC", value.strip())
                if not normalized:
                    continue
                token = self._fingerprint(normalized.encode("utf-8"))
                line_number = current_line + job.document.text.count("\n", previous_start, detection.start)
                previous_start = detection.start
                current_line = line_number
                line_start = job.document.text.rfind("\n", 0, detection.start) + 1
                start_column = detection.start - line_start + 1
                end_line_number = line_number + job.document.text.count("\n", detection.start, detection.end)
                if end_line_number == line_number:
                    end_column = max(start_column, detection.end - line_start)
                    location = f"line {line_number}, columns {start_column}-{end_column}"
                else:
                    location = f"line {line_number}, column {start_column} through line {end_line_number}"
                finding = Finding(
                    finding_id=f"F{next_id:06d}",
                    file_path=str(job.path),
                    source=job.source,
                    line_number=line_number,
                    secret_type=detection.secret_type,
                    confidence=detection.confidence,
                    detector=detection.detector,
                    explanation=detection.explanation,
                    approximate_location=location,
                    masked_preview=masked_preview(value, detection),
                    file_size_bytes=job.file_size,
                    fingerprint=token,
                    start_offset=detection.start,
                    end_offset=detection.end,
                    _verification_token=token,
                    _file_signature=job.file_signature,
                    remediable=detection.remediable,
                )
                summary.findings.append(finding)
                next_id += 1
                log(
                    f"Found {finding.secret_type} in {job.path}:{finding.line_number} "
                    f"({finding.confidence.value} confidence)."
                )
                if on_finding is not None:
                    on_finding(finding)
            progress(str(job.path))

        def process_locally(job: _AnalysisJob) -> None:
            try:
                detections = _detect_text(job.document.text, self._detectors)
            except Exception as error:
                issue(f"Could not analyze {job.path} ({type(error).__name__}).", error=True)
                progress(str(job.path))
                return
            process_job(job, detections)

        def process_next_pending() -> None:
            job, future = pending.popleft()
            while not control.cancelled:
                try:
                    detections = future.result(timeout=0.1)
                    break
                except FutureTimeout:
                    continue
                except Exception as error:
                    log(
                        f"Worker analysis failed for {job.path} ({type(error).__name__}); "
                        "retrying locally."
                    )
                    try:
                        detections = _detect_text(job.document.text, self._detectors)
                    except Exception as error:
                        issue(f"Could not analyze {job.path} ({type(error).__name__}).", error=True)
                        progress(str(job.path))
                        return
                    break
            else:
                summary.cancelled = True
                future.cancel()
                return
            process_job(job, detections)

        def queue_job(job: _AnalysisJob) -> None:
            nonlocal executor, first_job, parallel
            if not parallel:
                process_locally(job)
                return
            if executor is None:
                if first_job is None:
                    first_job = job
                    return
                try:
                    executor = ProcessPoolExecutor(
                        max_workers=worker_count,
                        mp_context=multiprocessing.get_context("spawn"),
                        initializer=_initialize_process_worker,
                        initargs=(self._detectors,),
                    )
                    first_future = executor.submit(_detect_text_in_process, first_job.document.text)
                    second_future = executor.submit(_detect_text_in_process, job.document.text)
                except Exception as error:
                    if executor is not None:
                        executor.shutdown(wait=True, cancel_futures=True)
                        executor = None
                    log(f"Parallel analysis unavailable ({type(error).__name__}); using sequential detection.")
                    parallel = False
                    process_locally(first_job)
                    process_locally(job)
                    first_job = None
                    return
                pending.append((first_job, first_future))
                pending.append((job, second_future))
                first_job = None
                log(f"Analyzing files with {worker_count} worker processes.")
            else:
                try:
                    pending.append((job, executor.submit(_detect_text_in_process, job.document.text)))
                except Exception as error:
                    log(f"Parallel analysis unavailable ({type(error).__name__}); using sequential detection.")
                    parallel = False
                    process_locally(job)
            if len(pending) >= pending_limit:
                process_next_pending()

        log("Reviewing filesystem targets before analysis.")
        target_iterator = self._iter_files(options, issue, control)
        reviewed: list[tuple[Path, str]] = []
        review_limit = min(256, max(32, worker_count * 4))
        for _ in range(review_limit):
            if not control.checkpoint():
                summary.cancelled = True
                break
            try:
                reviewed.append(next(target_iterator))
            except StopIteration:
                break
        if control.cancelled:
            summary.cancelled = True
        if not summary.cancelled:
            log(f"Reviewed {len(reviewed)} initial targets; scanning with bounded discovery.")

        def handle_read(path: Path, result: _ReadResult) -> None:
            if control.cancelled:
                summary.cancelled = True
                return
            if result.message is not None:
                issue(result.message, error=result.error)
                progress(str(path))
            elif result.job is not None:
                queue_job(result.job)

        def process_next_read() -> None:
            path, future = pending_reads.popleft()
            while not control.cancelled:
                try:
                    result = future.result(timeout=0.1)
                    break
                except FutureTimeout:
                    continue
                except Exception as error:
                    result = _ReadResult(message=f"Could not read {path} ({type(error).__name__}).", error=True)
                    break
            else:
                summary.cancelled = True
                future.cancel()
                return
            handle_read(path, result)

        try:
            if read_limit > 1:
                read_executor = ThreadPoolExecutor(max_workers=min(read_count, read_limit))
            for path, source in chain(reviewed, target_iterator) if not summary.cancelled else ():
                if not control.checkpoint():
                    summary.cancelled = True
                    break
                summary.files_discovered += 1
                progress(str(path))
                if control.cancelled:
                    summary.cancelled = True
                    break
                if read_executor is None:
                    handle_read(path, self._read_target(path, source, options.max_file_size))
                else:
                    pending_reads.append(
                        (path, read_executor.submit(self._read_target, path, source, options.max_file_size))
                    )
                    if len(pending_reads) >= read_limit:
                        process_next_read()
                if summary.cancelled:
                    break

            if control.cancelled:
                summary.cancelled = True
            if not summary.cancelled:
                while pending_reads and not summary.cancelled:
                    process_next_read()
            if summary.cancelled:
                for _, future in pending_reads:
                    future.cancel()
                pending_reads.clear()
                for _, future in pending:
                    future.cancel()
                pending.clear()
            else:
                if first_job is not None:
                    process_locally(first_job)
                while pending:
                    if control.cancelled:
                        summary.cancelled = True
                        for _, future in pending:
                            future.cancel()
                        pending.clear()
                        break
                    process_next_pending()
        finally:
            if read_executor is not None:
                read_executor.shutdown(wait=not summary.cancelled, cancel_futures=True)
            if executor is not None:
                executor.shutdown(wait=not summary.cancelled, cancel_futures=True)

        fingerprint_paths: dict[str, set[str]] = {}
        for finding in summary.findings:
            fingerprint_paths.setdefault(finding.fingerprint, set()).add(finding.file_path)
        for finding in summary.findings:
            finding.matching_file_count = len(fingerprint_paths[finding.fingerprint])

        if not summary.cancelled:
            log(
                f"Scan complete: {summary.files_scanned} files inspected, "
                f"{len(summary.findings)} findings, {summary.files_skipped} skipped."
            )
        else:
            log("Scan cancelled; no files were modified.")
        progress()
        return summary

    def _fingerprint(self, value: bytes) -> str:
        return hmac.new(self._fingerprint_key, value, hashlib.sha256).hexdigest()

    def _read_target(self, path: Path, source: str, max_file_size: int) -> _ReadResult:
        try:
            with self._open_regular_file(path) as stream:
                before = os.fstat(stream.fileno())
                if before.st_size > max_file_size:
                    return _ReadResult(message=f"Skipped {path} (file exceeds the configured size limit).")
                data = stream.read(max_file_size + 1)
                after = os.fstat(stream.fileno())
        except PermissionError:
            return _ReadResult(message=f"Could not read {path} (permission denied).", error=True)
        except FileNotFoundError:
            return _ReadResult(message=f"Skipped {path} (file disappeared before it could be read).")
        except OSError as error:
            return _ReadResult(message=f"Could not read {path} ({type(error).__name__}).", error=True)

        if len(data) > max_file_size:
            return _ReadResult(message=f"Skipped {path} (file grew beyond the configured size limit).")
        if self._changed_during_read(before, after):
            return _ReadResult(message=f"Skipped {path} (file changed while it was being scanned).")
        try:
            document = decode_text(data)
        except (UnicodeDecodeError, UnsafeTextError):
            return _ReadResult(message=f"Skipped {path} (binary or unsupported text encoding).")
        return _ReadResult(job=_AnalysisJob(path, source, document, len(data), self._fingerprint(data)))

    @staticmethod
    def _changed_during_read(before: os.stat_result, after: os.stat_result) -> bool:
        return (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ino != after.st_ino
            or before.st_dev != after.st_dev
        )

    @staticmethod
    def _open_regular_file(path: Path):
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path, flags)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise OSError("not a regular file")
            return os.fdopen(descriptor, "rb")
        except Exception:
            os.close(descriptor)
            raise

    def _iter_files(
        self,
        options: ScanOptions,
        issue: Callable[..., None],
        control: ScanControl | None = None,
    ) -> Iterator[tuple[Path, str]]:
        for root in options.paths:
            if control is not None and not control.checkpoint():
                return
            source = str(root)
            try:
                root_metadata = root.lstat()
            except PermissionError:
                issue(f"Could not access {root} (permission denied).", error=True)
                continue
            except FileNotFoundError:
                issue(f"Could not access {root} (path does not exist).", error=True)
                continue
            except OSError as error:
                issue(f"Could not access {root} ({type(error).__name__}).", error=True)
                continue

            if stat.S_ISLNK(root_metadata.st_mode) and not options.follow_symlinks:
                issue(f"Skipped {root} (symbolic links are disabled).")
                continue
            try:
                effective_metadata = root.stat() if stat.S_ISLNK(root_metadata.st_mode) else root_metadata
            except OSError as error:
                issue(f"Could not access {root} ({type(error).__name__}).", error=True)
                continue

            if stat.S_ISREG(effective_metadata.st_mode):
                if not self._is_excluded(root.name, root.name, False, options):
                    if self._is_included(root.name, root.name, options):
                        yield root, source
                continue
            if not stat.S_ISDIR(effective_metadata.st_mode):
                issue(f"Skipped {root} (not a regular file or directory).")
                continue
            if self._is_excluded(root.name, root.name, True, options):
                issue(f"Skipped {root} (excluded by scan settings).")
                continue

            stack = [root]
            visited_directories: set[tuple[int, int]] = set()
            while stack:
                if control is not None and not control.checkpoint():
                    return
                if not options.recursive and stack[0] != root:
                    break
                directory = stack.pop()
                try:
                    metadata = directory.stat()
                    identity = (metadata.st_dev, metadata.st_ino)
                    if identity in visited_directories:
                        issue(f"Skipped {directory} (symbolic-link loop detected).")
                        continue
                    visited_directories.add(identity)
                    with os.scandir(directory) as entries:
                        ordered_entries = sorted(entries, key=lambda entry: entry.name.casefold())
                except PermissionError:
                    issue(f"Could not inspect {directory} (permission denied).", error=True)
                    continue
                except OSError as error:
                    issue(f"Could not inspect {directory} ({type(error).__name__}).", error=True)
                    continue

                child_directories = []
                for entry in ordered_entries:
                    if control is not None and not control.checkpoint():
                        return
                    child = Path(entry.path)
                    try:
                        is_link = entry.is_symlink()
                        if is_link and not options.follow_symlinks:
                            continue
                        is_directory = entry.is_dir(follow_symlinks=options.follow_symlinks)
                        relative = child.relative_to(root).as_posix()
                        if self._is_excluded(relative, entry.name, is_directory, options):
                            continue
                        if is_directory:
                            if options.recursive:
                                child_directories.append(child)
                            continue
                        if entry.is_file(follow_symlinks=options.follow_symlinks) and self._is_included(
                            relative, entry.name, options
                        ):
                            yield child, source
                    except PermissionError:
                        issue(f"Could not inspect {child} (permission denied).", error=True)
                    except OSError as error:
                        issue(f"Could not inspect {child} ({type(error).__name__}).", error=True)
                stack.extend(reversed(child_directories))

    @staticmethod
    def _pattern_matches(relative: str, name: str, pattern: str) -> bool:
        normalized = pattern.rstrip("/")
        return (
            fnmatch.fnmatchcase(relative, normalized)
            or fnmatch.fnmatchcase(name, normalized)
            or fnmatch.fnmatchcase(relative, f"{normalized}/**")
        )

    @classmethod
    def _is_excluded(
        cls,
        relative: str,
        name: str,
        is_directory: bool,
        options: ScanOptions,
    ) -> bool:
        if options.use_default_excludes and is_directory and name in DEFAULT_EXCLUDED_DIRECTORIES:
            return True
        return any(cls._pattern_matches(relative, name, pattern) for pattern in options.exclude)

    @classmethod
    def _is_included(cls, relative: str, name: str, options: ScanOptions) -> bool:
        return not options.include or any(
            cls._pattern_matches(relative, name, pattern) for pattern in options.include
        )
