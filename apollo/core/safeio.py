"""Filesystem safety: every write goes through SafeWriter.

Fixes the path-traversal class of bugs (unsanitized db/table/file names used
to escape the output directory). Absolute paths, '..' segments, separators
and control characters are neutralized or rejected.
"""

from __future__ import annotations

import re
from pathlib import Path


class PathEscapeError(Exception):
    pass


_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str, max_len: int = 120) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", name).strip("._") or "file"
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    return cleaned[:max_len]


class SafeWriter:
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def resolve(self, relative: str) -> Path:
        candidate = (self.root / relative).resolve()
        if not candidate.is_relative_to(self.root):
            raise PathEscapeError(f"Refusing to write outside output dir: {relative!r}")
        return candidate

    def write_text(self, relative: str, content: str) -> Path:
        path = self.resolve(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_bytes(self, relative: str, content: bytes) -> Path:
        path = self.resolve(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path
