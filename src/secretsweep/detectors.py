from __future__ import annotations

from bisect import bisect_left
from collections import Counter
import math
import re
from typing import Iterable, Protocol

from .models import Confidence, Detection


class Detector(Protocol):
    def detect(self, text: str) -> Iterable[Detection]: ...


class PrivateKeyDetector:
    name = "private-key-marker"
    _begin = re.compile(
        r"-----BEGIN (?P<label>(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY)-----"
    )
    _end = re.compile(
        r"-----END (?P<label>(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY)-----"
    )

    def detect(self, text: str) -> Iterable[Detection]:
        for start_match in self._begin.finditer(text):
            end_match = self._end.search(text, start_match.end())
            complete = end_match is not None and start_match.group("label") == end_match.group("label")
            yield Detection(
                start=start_match.start(),
                end=end_match.end() if complete and end_match else start_match.end(),
                secret_type="Private key",
                confidence=Confidence.HIGH if complete else Confidence.MEDIUM,
                detector=self.name,
                explanation=(
                    "Text matches a private-key block marker."
                    if complete
                    else "Private-key header found, but the block is incomplete; automatic masking is disabled."
                ),
                priority=120,
                remediable=complete,
            )


class KnownTokenDetector:
    name = "known-token-format"
    _patterns = (
        (
            "GitHub token",
            re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b"),
            "High",
            "String matches a recognized GitHub token prefix and length pattern.",
            8,
        ),
        (
            "AWS access key ID",
            re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
            "Medium",
            "String matches an AWS access key identifier; an ID alone is not a secret access key.",
            8,
        ),
        (
            "Google API key",
            re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
            "High",
            "String matches the format of a Google API key.",
            8,
        ),
        (
            "Stripe secret key",
            re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
            "High",
            "String matches a Stripe secret or restricted-key format.",
            8,
        ),
        (
            "Slack token",
            re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            "High",
            "String matches a Slack token prefix and structure.",
            8,
        ),
        (
            "JSON Web Token",
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
            ),
            "Medium",
            "String has the three-part structure of a JSON Web Token.",
            8,
        ),
    )

    def detect(self, text: str) -> Iterable[Detection]:
        for secret_type, pattern, confidence, explanation, visible in self._patterns:
            level = Confidence[confidence.upper()]
            for match in pattern.finditer(text):
                yield Detection(
                    start=match.start(),
                    end=match.end(),
                    secret_type=secret_type,
                    confidence=level,
                    detector=self.name,
                    explanation=explanation,
                    preview_prefix=visible,
                    redact_entire=False,
                    priority=100,
                )


class DatabaseUrlDetector:
    name = "database-url"
    _placeholders = frozenset({
        "change_me", "changeme", "example", "password", "replace_me",
        "secret", "test", "your_password",
    })
    _pattern = re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://"
        r"[^:/@\s]+:(?P<password>[^@\s]+)@",
        re.IGNORECASE,
    )

    def detect(self, text: str) -> Iterable[Detection]:
        for match in self._pattern.finditer(text):
            start, end = match.span("password")
            placeholder = match.group("password").casefold() in self._placeholders
            yield Detection(
                start=start,
                end=end,
                secret_type="Database connection password",
                confidence=Confidence.LOW if placeholder else Confidence.HIGH,
                detector=self.name,
                explanation=(
                    "A placeholder-like password appears in a database URL; review before acting."
                    if placeholder else "Password appears in the credential portion of a database URL."
                ),
                preview_prefix=2,
                preview_suffix=2,
                redact_entire=False,
                priority=105,
            )


class BearerTokenDetector:
    name = "bearer-token"
    _placeholder_prefixes = ("example", "sample", "dummy", "placeholder", "changeme", "your_")
    _pattern = re.compile(
        r"\bBearer[ \t]+(?P<token>[A-Za-z0-9._~+/-]{8,}={0,2})",
        re.IGNORECASE,
    )
    _authorization = re.compile(r"(?:^|[ \t])Authorization[ \t]*:[ \t]*$", re.IGNORECASE)

    def detect(self, text: str) -> Iterable[Detection]:
        for match in self._pattern.finditer(text):
            start, end = match.span("token")
            placeholder = match.group("token").casefold().startswith(self._placeholder_prefixes)
            line_start = text.rfind("\n", 0, match.start()) + 1
            is_header = self._authorization.search(text[line_start : match.start()]) is not None
            if placeholder:
                confidence = Confidence.LOW
                explanation = "A placeholder-like bearer value needs review before acting."
            elif is_header:
                confidence = Confidence.HIGH
                explanation = "A credential-like value appears in an Authorization Bearer header."
            else:
                confidence = Confidence.MEDIUM
                explanation = "A bearer-like value appears without an Authorization header."
            yield Detection(
                start=start,
                end=end,
                secret_type="Bearer token",
                confidence=confidence,
                detector=self.name,
                explanation=explanation,
                preview_prefix=4,
                preview_suffix=2,
                redact_entire=False,
                priority=110,
            )


class CredentialAssignmentDetector:
    name = "credential-assignment"
    _key = (
        r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
        r"client[_-]?secret|private[_-]?key|credential|db[_-]?pass(?:word)?|"
        r"database[_-]?password|auth(?:orization)?[_-]?token"
    )
    _pattern = re.compile(
        rf"(?P<key>\b(?:[A-Za-z][A-Za-z0-9]*[_-])*(?:{_key})\b)\s*(?:=|:)\s*(?:"
        rf'"(?P<double>[^"\r\n]{{1,512}})"|'
        rf"'(?P<single>[^'\r\n]{{1,512}})'|"
        rf"(?P<plain>[^\s#;,]{{1,512}}))",
        re.IGNORECASE,
    )
    _placeholders = {
        "change_me",
        "changeme",
        "example",
        "example_key",
        "none",
        "null",
        "password",
        "redacted",
        "replace_me",
        "todo",
        "undefined",
        "your_password",
        "your_token",
    }

    def detect(self, text: str) -> Iterable[Detection]:
        for match in self._pattern.finditer(text):
            group_name = next(
                name for name in ("double", "single", "plain") if match.group(name) is not None
            )
            value = match.group(group_name)
            normalized = value.strip().casefold()
            if (
                not normalized
                or normalized in self._placeholders
                or normalized.strip("[]") == "redacted_by_secretsweep"
                or normalized.startswith(("${", "{{", "<"))
                or re.fullmatch(r"\*+", normalized)
            ):
                continue
            key = match.group("key").casefold()
            start, end = match.span(group_name)
            secret_type = "Password" if any(token in key for token in ("pass", "pwd")) else "Credential"
            yield Detection(
                start=start,
                end=end,
                secret_type=secret_type,
                confidence=Confidence.MEDIUM,
                detector=self.name,
                explanation=f"Value is assigned to a field named '{key}'.",
                preview_prefix=4,
                preview_suffix=3,
                redact_entire=False,
                priority=80,
            )


class EntropyDetector:
    name = "high-entropy"
    _token = re.compile(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{20,256}(?![A-Za-z0-9_+/=-])")
    _assignment_prefix = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
    _context = re.compile(
        r"(?<![A-Za-z])(?:password|passwd|secret|token|credential|api[_-]?key|"
        r"access[_-]?key|private[_-]?key|authorization|connection[_-]?string|dsn)(?![A-Za-z])",
        re.IGNORECASE,
    )
    _non_secret_context = re.compile(
        r"(?<![A-Za-z])(?:checksum|digest|hash|integrity|etag|uuid|commit|build[_-]?id)(?![A-Za-z])",
        re.IGNORECASE,
    )

    @staticmethod
    def _entropy(value: str) -> float:
        counts = Counter(value)
        length = len(value)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())

    def detect(self, text: str) -> Iterable[Detection]:
        offset = 0
        for line in text.splitlines(keepends=True):
            content = line.rstrip("\r\n")
            has_context = self._context.search(content) is not None
            for match in self._token.finditer(content):
                value = match.group(0)
                start = match.start()
                assignment = self._assignment_prefix.match(value)
                if assignment and value[assignment.end():].strip("="):
                    if self._non_secret_context.search(assignment.group(0)[:-1]):
                        continue
                    start += assignment.end()
                    value = value[assignment.end():]
                if len(value) < 20:
                    continue
                if value.casefold().split("=", 1)[-1] == "redacted_by_secretsweep":
                    continue
                entropy = self._entropy(value)
                if entropy < 3.5:
                    continue
                if not has_context and (
                    len(value) < 32
                    or entropy < 4.5
                    or re.fullmatch(r"[0-9a-fA-F]{32,128}", value)
                    or self._non_secret_context.search(content)
                ):
                    continue
                confidence = Confidence.MEDIUM if has_context else Confidence.LOW
                explanation = (
                    "High-entropy value appears on a credential-related line."
                    if has_context
                    else "Value has high character entropy and a credential-like shape."
                )
                yield Detection(
                    start=offset + start,
                    end=offset + match.end(),
                    secret_type="Credential-like high-entropy value",
                    confidence=confidence,
                    detector=self.name,
                    explanation=explanation,
                    preview_prefix=2 if has_context else 4,
                    preview_suffix=2 if has_context else 0,
                    redact_entire=False,
                    priority=30,
                )
            offset += len(line)


def resolve_overlaps(detections: Iterable[Detection]) -> list[Detection]:
    ordered = sorted(
        detections,
        key=lambda item: (-item.confidence.rank, -item.priority, item.start - item.end, item.start),
    )
    selected: list[Detection] = []
    starts: list[int] = []
    for detection in ordered:
        index = bisect_left(starts, detection.start)
        if index and selected[index - 1].end > detection.start:
            continue
        if index < len(selected) and selected[index].start < detection.end:
            continue
        starts.insert(index, detection.start)
        selected.insert(index, detection)
    return selected


def masked_preview(value: str, detection: Detection) -> str:
    if detection.redact_entire or len(value) < 8:
        return "[REDACTED]"
    if len(value) < 16:
        visible = min(2, detection.preview_prefix)
        return value[:visible] + ("*" * (len(value) - visible))
    visible_ends = detection.preview_prefix + detection.preview_suffix
    if len(value) <= visible_ends + 4:
        return "[REDACTED]"
    prefix = value[: detection.preview_prefix] if detection.preview_prefix else ""
    suffix = value[-detection.preview_suffix :] if detection.preview_suffix else ""
    hidden = min(24, max(8, len(value) - visible_ends))
    return prefix + ("*" * hidden) + suffix


DEFAULT_DETECTORS: tuple[Detector, ...] = (
    PrivateKeyDetector(),
    KnownTokenDetector(),
    DatabaseUrlDetector(),
    BearerTokenDetector(),
    CredentialAssignmentDetector(),
    EntropyDetector(),
)
