"""Data models: findings, evidence, scan summary.

Honesty contract: every Finding carries `verified`, `confidence` and real
`evidence` (request/response proof). Modules MUST NOT report a finding they
cannot substantiate, and MUST NOT fabricate data of any kind.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}
SEVERITY_TO_SARIF = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


@dataclass
class Evidence:
    """Concrete proof attached to a finding."""

    request_method: str = "GET"
    request_url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    response_status: int | None = None
    response_excerpt: str | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    timing_seconds: float | None = None
    extra: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class Finding:
    module: str
    title: str
    type: str
    severity: Severity
    url: str
    param: str | None = None
    method: str = "GET"
    payload: str | None = None
    description: str = ""
    remediation: str = ""
    cwe: str | None = None
    confidence: float = 1.0  # 0..1 — how sure the detector is
    verified: bool = True  # False => heuristic only, needs manual review
    evidence: Evidence = field(default_factory=Evidence)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def dedup_key(self) -> str:
        raw = f"{self.type}|{self.url}|{self.param}|{self.payload}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, object]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> "Finding":
        d = dict(d)
        d["severity"] = Severity(d.get("severity", "medium"))
        if isinstance(d.get("evidence"), dict):
            d["evidence"] = Evidence(**d["evidence"])
        return cls(**d)


@dataclass
class ScanSummary:
    target: str
    started_at: str
    finished_at: str | None = None
    modules_run: list[str] = field(default_factory=list)
    modules_skipped: list[dict[str, str]] = field(default_factory=list)
    requests_sent: int = 0
    findings_count: int = 0
    counts_by_severity: dict[str, int] = field(default_factory=dict)
    exit_code: int = 0
    notes: list[str] = field(default_factory=list)

    def finalize(self, findings: list[Finding]) -> None:
        self.finished_at = datetime.now(timezone.utc).isoformat()
        self.findings_count = len(findings)
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        self.counts_by_severity = counts
        high_risk = counts.get("critical", 0) + counts.get("high", 0)
        medium = counts.get("medium", 0)
        if high_risk:
            self.exit_code = 2
        elif medium:
            self.exit_code = 1
        else:
            self.exit_code = 0

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


def exit_code_meaning(code: int) -> str:
    return {
        0: "no medium-or-worse findings",
        1: "medium severity findings present",
        2: "high or critical findings present",
        3: "runtime error during scan",
        4: "usage/configuration error",
    }.get(code, "unknown")
