from __future__ import annotations

from dataclasses import dataclass
import unicodedata


class UnsafeTextError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TextDocument:
    text: str
    encoding: str
    bom: bytes = b""

    def encode(self, text: str) -> bytes:
        return self.bom + text.encode(self.encoding, errors="strict")


def decode_text(data: bytes) -> TextDocument:
    if data.startswith(b"\x00\x00\xfe\xff"):
        return TextDocument(data[4:].decode("utf-32-be"), "utf-32-be", data[:4])
    if data.startswith(b"\xff\xfe\x00\x00"):
        return TextDocument(data[4:].decode("utf-32-le"), "utf-32-le", data[:4])
    if data.startswith(b"\xfe\xff"):
        return TextDocument(data[2:].decode("utf-16-be"), "utf-16-be", data[:2])
    if data.startswith(b"\xff\xfe"):
        return TextDocument(data[2:].decode("utf-16-le"), "utf-16-le", data[:2])
    if data.startswith(b"\xef\xbb\xbf"):
        return TextDocument(data[3:].decode("utf-8"), "utf-8", data[:3])

    if b"\x00" in data:
        raise UnsafeTextError("NUL bytes indicate binary or unsupported text")

    try:
        return TextDocument(data.decode("utf-8"), "utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
        disallowed_controls = sum(
            1
            for character in text
            if unicodedata.category(character) == "Cc" and character not in "\n\r\t\f"
        )
        if disallowed_controls > max(1, len(text) // 100):
            raise UnsafeTextError("control characters indicate binary or unsupported text")
        return TextDocument(text, "latin-1")
