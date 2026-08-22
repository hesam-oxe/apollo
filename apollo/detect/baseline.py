"""Baseline-diff detection engine.

Replaces substring-only detectors with differential oracles:
  * measure per-parameter baseline behavior (status / normalized length /
    latency) across repeated requests,
  * classify a response by its DELTA from that baseline,
  * match high-precision DBMS error signatures as corroboration.

This is the honesty layer: a finding needs a measurable difference, not a
keyword that happens to appear on the page.
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Sequence

SendFn = Callable[..., Awaitable["Observation"]]


@dataclass(frozen=True)
class Observation:
    status: int | None
    body: str | None
    elapsed: float

    def to_evidence(self):
        from apollo.core.models import Evidence

        return Evidence(
            response_status=self.status,
            response_excerpt=(self.body or "")[:2000],
            timing_seconds=round(self.elapsed, 4),
        )


def normalize_body(body: str | None) -> str:
    """Collapse volatile content (digits, whitespace) so dynamic pages diff cleanly."""
    if not body:
        return ""
    text = re.sub(r"\d+", "N", body)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


@dataclass
class Baseline:
    statuses: set[int] = field(default_factory=set)
    norm_lengths: list[int] = field(default_factory=list)
    latencies: list[float] = field(default_factory=list)

    @property
    def stable(self) -> bool:
        return len(set(self.norm_lengths)) <= 1

    @property
    def median_latency(self) -> float:
        return statistics.median(self.latencies) if self.latencies else 0.0

    @property
    def latency_jitter(self) -> float:
        if len(self.latencies) < 2:
            return 0.5
        spread = max(self.latencies) - min(self.latencies)
        return max(spread, statistics.pstdev(self.latencies), 0.05)


async def measure_baseline(
    send: SendFn,
    url: str,
    *,
    param: str | None = None,
    method: str = "GET",
    data: dict[str, str] | None = None,
    samples: int = 3,
) -> Baseline:
    base_data = dict(data or {})
    bl = Baseline()
    for _ in range(max(1, samples)):
        obs = await send(url, param=param, value=base_data.get(param, ""), method=method, extra=base_data)
        if obs.status is not None:
            bl.statuses.add(obs.status)
        bl.norm_lengths.append(len(normalize_body(obs.body)))
        bl.latencies.append(obs.elapsed)
    return bl


@dataclass(frozen=True)
class ErrorSignature:
    dbms: str
    pattern: re.Pattern[str]


_DBMS_ERROR_SIGNATURES: tuple[ErrorSignature, ...] = (
    ErrorSignature("MySQL", re.compile(r"you have an error in your sql syntax", re.I)),
    ErrorSignature("MySQL", re.compile(r"warning\s*:\s*mysql[ai]?_", re.I)),
    ErrorSignature("MySQL", re.compile(r"mysqli?_fetch\(\)", re.I)),
    ErrorSignature("MariaDB", re.compile(r"mariadb server version", re.I)),
    ErrorSignature("PostgreSQL", re.compile(r"pg_query\(\)|postgresql.*error|valid postgresql result", re.I)),
    ErrorSignature("MSSQL", re.compile(r"microsoft ole db provider for sql server", re.I)),
    ErrorSignature("MSSQL", re.compile(r"unclosed quotation mark after the character string", re.I)),
    ErrorSignature("MSSQL", re.compile(r"odbc sql server driver", re.I)),
    ErrorSignature("SQLite", re.compile(r"sqlite3?\.(operationalerror|databaseerror)|unrecognized token", re.I)),
    ErrorSignature("Oracle", re.compile(r"\bORA-\d{5}\b")),
)


def match_dbms_error(body: str | None) -> str | None:
    if not body:
        return None
    for sig in _DBMS_ERROR_SIGNATURES:
        if sig.pattern.search(body):
            return sig.dbms
    return None


def reflected(body: str | None, marker: str) -> bool:
    """Raw (unencoded) reflection of an exact unique marker."""
    return bool(marker) and bool(body) and marker in body


def boolean_signal(true_obs: Observation, false_obs: Observation, baseline: Baseline) -> bool:
    """TRUE/FALSE payload pair produced a real, non-noise difference."""
    lt = len(normalize_body(true_obs.body))
    lf = len(normalize_body(false_obs.body))
    if true_obs.status != false_obs.status:
        return True
    if not baseline.norm_lengths:
        return False
    reference = statistics.median(baseline.norm_lengths)
    floor = max(40, int(reference * 0.2))
    diff = abs(lt - lf)
    one_matches_ref = any(abs(x - reference) <= floor // 2 for x in (lt, lf))
    return diff >= floor and one_matches_ref


def time_signal(obs: Observation, baseline: Baseline, expected_delay: float) -> bool:
    """Elapsed matches an injected sleep, given measured jitter.

    Fixes Shahin's bug where threshold was hardcoded TIMEOUT+5 (never true).
    """
    lower = baseline.median_latency + expected_delay * 0.6
    upper = baseline.median_latency + expected_delay * 3 + 2.0
    noise_ok = baseline.latency_jitter < expected_delay * 0.8
    return noise_ok and lower <= obs.elapsed <= upper


def content_signature(obs: Observation, signatures: Sequence[str]) -> str | None:
    """Return first matching precise signature (e.g. 'root:x:0:0:')."""
    if not obs.body:
        return None
    low = obs.body.lower()
    for sig in signatures:
        if sig.lower() in low:
            return sig
    return None


def delta_from_baseline(obs: Observation, baseline: Baseline) -> dict[str, object]:
    nl = len(normalize_body(obs.body))
    ref = statistics.median(baseline.norm_lengths) if baseline.norm_lengths else 0
    return {
        "status": obs.status,
        "norm_length": nl,
        "baseline_length": ref,
        "length_ratio": round(nl / ref, 3) if ref else None,
        "latency": round(obs.elapsed, 4),
        "baseline_latency": round(baseline.median_latency, 4),
        "stable_baseline": baseline.stable,
    }
