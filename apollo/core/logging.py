"""Structured logging for Apollo.

Every module logs through this. No bare excepts anywhere in the codebase:
errors are caught specifically and logged with tracebacks.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

_FORMAT = "%(asctime)s | %(levelname)-7s | %(name)-18s | %(message)s"
_configured = False


def setup_logging(level: str = "INFO", log_file: Path | None = None) -> logging.Logger:
    global _configured
    root = logging.getLogger("apollo")
    if _configured:
        return root
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(_FORMAT, datefmt="%H:%M:%S"))
    root.addHandler(handler)
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter(_FORMAT))
        root.addHandler(fh)
    _configured = True
    return root


def get_logger(name: str) -> logging.Logger:
    if not _configured:
        setup_logging()
    return logging.getLogger(f"apollo.{name}")
