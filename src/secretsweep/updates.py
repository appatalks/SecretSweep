"""Validate published release tags before offering an installed-package update."""

from __future__ import annotations

import json
import re


RELEASE_API = "https://api.github.com/repos/appatalks/SecretSweep/releases/latest"
RELEASE_REPOSITORY = "https://github.com/appatalks/SecretSweep.git"
_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")


def newer_release(payload: bytes, installed_version: str) -> str | None:
    release = json.loads(payload)
    if not isinstance(release, dict):
        raise ValueError("Invalid release response")
    tag = release.get("tag_name")
    match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
    if match is None or release.get("draft") or release.get("prerelease"):
        raise ValueError("Unsupported release tag")
    available = tuple(int(part) for part in match.groups())
    installed = tuple(int(part) for part in installed_version.split("."))
    return tag if available > installed else None


def install_arguments(tag: str) -> list[str]:
    if _TAG.fullmatch(tag) is None:
        raise ValueError("Unsupported release tag")
    return [
        "-m", "pip", "install", "--upgrade",
        f"secretsweep[gui] @ git+{RELEASE_REPOSITORY}@{tag}",
    ]