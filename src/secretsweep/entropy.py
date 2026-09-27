from __future__ import annotations

from collections import Counter
import math
import re
from typing import Iterable

from .models import Confidence, Detection


class EntropyDetector:
    name = "high-entropy"
    _token = re.compile(r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{20,256}(?![A-Za-z0-9_+/=-])")
    _assignment_prefix = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
    _field_before_value = re.compile(r"(?P<key>\b[A-Za-z_][A-Za-z0-9_-]*)\s*(?:=|:)\s*['\"]?$")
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
                if (
                    re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", value)
                    and re.match(r"\s*(?:=|:)", content[match.end():])
                ):
                    continue
                field = self._field_before_value.search(content[max(0, start - 128):start])
                if field and self._non_secret_context.search(field.group("key")):
                    continue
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