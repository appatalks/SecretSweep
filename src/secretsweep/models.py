from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @property
    def rank(self) -> int:
        return {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}[self]


class ReviewState(str, Enum):
    CONFIRMED = "Confirmed secret"
    FALSE_POSITIVE = "False positive"
    RETAINED = "Intentionally retained"
    NEEDS_REVIEW = "Needs review"


@dataclass(frozen=True, slots=True)
class ScanOptions:
    paths: tuple[Path, ...]
    recursive: bool = True
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    use_default_excludes: bool = True
    follow_symlinks: bool = False
    max_file_size: int = 2 * 1024 * 1024
    minimum_confidence: Confidence = Confidence.LOW
    workers: int = 0
    read_workers: int = 0

    def __post_init__(self) -> None:
        if self.max_file_size < 1:
            raise ValueError("max_file_size must be greater than zero")
        if self.workers < -1:
            raise ValueError("workers must be -1 (20% headroom), zero (automatic), or greater")
        if self.read_workers < 0:
            raise ValueError("read_workers must be zero (automatic) or greater")


@dataclass(frozen=True, slots=True)
class Detection:
    start: int
    end: int
    secret_type: str
    confidence: Confidence
    detector: str
    explanation: str
    preview_prefix: int = 0
    preview_suffix: int = 0
    redact_entire: bool = True
    priority: int = 0
    remediable: bool = True


@dataclass(slots=True)
class Finding:
    finding_id: str
    file_path: str
    source: str
    line_number: int
    secret_type: str
    confidence: Confidence
    detector: str
    explanation: str
    approximate_location: str
    masked_preview: str
    file_size_bytes: int
    fingerprint: str
    start_offset: int = field(repr=False)
    end_offset: int = field(repr=False)
    _verification_token: str = field(repr=False)
    _file_signature: str = field(repr=False)
    matching_file_count: int = 1
    remediable: bool = True
    review_state: ReviewState = ReviewState.NEEDS_REVIEW

    def to_dict(self) -> dict[str, str | int | bool]:
        return {
            "id": self.finding_id,
            "file_path": self.file_path,
            "source": self.source,
            "line_number": self.line_number,
            "secret_type": self.secret_type,
            "confidence": self.confidence.value,
            "detector": self.detector,
            "explanation": self.explanation,
            "approximate_location": self.approximate_location,
            "masked_preview": self.masked_preview,
            "file_size_bytes": self.file_size_bytes,
            "fingerprint": self.fingerprint,
            "fingerprint_scope": "current scan only",
            "matching_file_count": self.matching_file_count,
            "remediable": self.remediable,
            "review_state": self.review_state.value,
        }


@dataclass(frozen=True, slots=True)
class ScanProgress:
    files_discovered: int
    files_scanned: int
    files_skipped: int
    findings: int
    current_path: str = ""


@dataclass(slots=True)
class ScanSummary:
    findings: list[Finding] = field(default_factory=list)
    files_discovered: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    errors: int = 0
    cancelled: bool = False
