"""Shared filesystem helpers: safe filenames and atomic writes."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]+")
_RESERVED_NAMES = {
    "con",
    "prn",
    "aux",
    "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def safe_slug(
    value: str | None, fallback: str = "subject", max_length: int = 80
) -> str:
    """Return a filesystem-safe name derived from untrusted user input.

    Prevents path traversal (``../``), separators and characters that are
    invalid or reserved on Windows, so a username can never choose the path.
    """
    slug = _SAFE_CHARS.sub("_", (value or "").strip()).strip("._")
    slug = slug[:max_length].strip("._")
    if not slug:
        return fallback
    if slug.split(".")[0].lower() in _RESERVED_NAMES:
        slug = f"_{slug}"
    return slug


def subject_key(value: str) -> str:
    """Return the identity key for a username: trimmed and case-folded.

    Usernames are case-insensitive on the platforms this pipeline scans, so
    ``JaneDoe`` and ``janedoe`` are one subject when comparing runs or building
    a history series.
    """
    return value.strip().casefold()


def write_text_atomic(path: str | Path, text: str) -> Path:
    """Write text to ``path`` atomically so readers never see a partial file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return target


def write_json_atomic(path: str | Path, data: Any) -> Path:
    """Serialize ``data`` as indented JSON and write it atomically."""
    return write_text_atomic(path, json.dumps(data, indent=4))


def read_json(path: str | Path) -> dict[str, Any]:
    """Load a JSON object, raising ValueError when the file is not one."""
    loaded: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"{path} did not contain a JSON object")
    return loaded
