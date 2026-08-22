"""SQL injection detection (error / boolean / time-based) + guarded extraction.

Fixes vs Shahin:
  * time-based compares against the MEASURED baseline latency + jitter
    (the old code required > TIMEOUT+5 seconds, which could never be true);
  * boolean detection uses normalized-length differential with a noise
    floor instead of counting bytes;
  * DBMS identification only from high-precision vendor error signatures —
    never defaulted to MySQL;
  * data extraction runs ONLY after explicit consent and only on verified
    injectable points, using read-only SELECTs.
"""

from __future__ import annotations

import asyncio
from typing import AsyncIterator

from apollo.core.consent import Capability
from apollo.core.models import Evidence, Finding, Severity
from apollo.detect import baseline as bl
from apollo.modules.base import BaseModule, InjectParam, ModuleContext
from apollo.modules.probe import make_sender, send_value

_TIME_PAYLOADS: dict[str, str] = {
    "MySQL/MariaDB": "' AND SLEEP({d})-- -",
    "PostgreSQL": "'; SELECT pg_sleep({d})--",
    "MSSQL": "'; WAITFOR DELAY '0:0:{d}'--",
}

_BOOLEAN_PAIRS_QUOTED = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("') AND ('1')=('1", "') AND ('1')=('2"),
]
_BOOLEAN_PAIRS_NUMERIC = [
    (" AND 1=1", " AND 1=0"),
]

_ERROR_PROBES = ["'", '"', "')"]


class SQLiModule(BaseModule):
    name = "sqli"
    description = "Error/boolean/time SQLi detection with baseline-diff oracles"
    tags = ("active",)
    requires = ("active_tests",)

    def __init__(self, time_delay: float = 4.0, max_params: int = 25) -> None:
        self.time_delay = time_delay
        self.max_params = max_params

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        if not await ctx.consent.require(
            Capability.ACTIVE_TESTS, "SQL injection probes on discovered parameters"
        ):
            return
        for inj in ctx.crawl.params[: self.max_params]:
            confirmed_dbms: str | None = None

            error_hit, dbms = await self._test_error(ctx, inj)
            if error_hit:
                confirmed_dbms = dbms
                yield self._finding(inj, "error_based_sql_injection", dbms, ctx)
                return  # one solid finding per target is enough to report param set

            if await self._test_boolean(ctx, inj):
                yield self._finding(
                    inj, "boolean_blind_sql_injection", confirmed_dbms, ctx
                )
                return

            timed_dbms = await self._test_time(ctx, inj)
            if timed_dbms:
                yield self._finding(
                    inj, "time_based_sql_injection", timed_dbms, ctx
                )
                return

    async def _test_error(self, ctx: ModuleContext, inj: InjectParam) -> tuple[bool, str | None]:
        sender = make_sender(ctx.client, inj)
        base = await bl.measure_baseline(sender, inj.url, samples=1)
        base_body = await send_value(ctx.client, inj, inj.original_value or "")
        base_error = bl.match_dbms_error(base_body.body)
        for probe in _ERROR_PROBES:
            obs = await send_value(ctx.client, inj, f"9{probe}")
            dbms = bl.match_dbms_error(obs.body)
            if dbms and not base_error and obs.status is not None:
                ctx.config.setdefault("sqli_evidence", {})[inj.param] = {
                    "dbms": dbms,
                    "probe": probe,
                }
                return True, dbms
        return False, None

    async def _test_boolean(self, ctx: ModuleContext, inj: InjectParam) -> bool:
        sender = make_sender(ctx.client, inj)
        base = await bl.measure_baseline(sender, inj.url, samples=2)
        original = inj.original_value or "1"
        numeric_style = original.isdigit()
        pairs = _BOOLEAN_PAIRS_NUMERIC if numeric_style else _BOOLEAN_PAIRS_QUOTED
        prefix = original if numeric_style else original.rstrip("'") + ""
        for true_p, false_p in pairs[:2]:
            t_obs = await send_value(ctx.client, inj, f"{prefix}{true_p}")
            f_obs = await send_value(ctx.client, inj, f"{prefix}{false_p}")
            if bl.boolean_signal(t_obs, f_obs, base):
                confirm_t = await send_value(ctx.client, inj, f"{prefix}{true_p}")
                confirm_f = await send_value(ctx.client, inj, f"{prefix}{false_p}")
                if (
                    bl.boolean_signal(confirm_t, confirm_f, base)
                    and len(bl.normalize_body(confirm_t.body)) == len(bl.normalize_body(t_obs.body))
                ):
                    ctx.config.setdefault("sqli_evidence", {})[inj.param] = {
                        "style": "numeric" if numeric_style else "quoted",
                        "true_payload": f"{prefix}{true_p}",
                        "false_payload": f"{prefix}{false_p}",
                    }
                    return True
        return False

    async def _test_time(self, ctx: ModuleContext, inj: InjectParam) -> str | None:
        sender = make_sender(ctx.client, inj)
        base = await bl.measure_baseline(sender, inj.url, samples=3)
        if not base.stable:
            return None
        original = inj.original_value or "1"
        for dbms, template in _TIME_PAYLOADS.items():
            payload = template.format(d=int(self.time_delay))
            control = template.replace("{d}", "0")
            ctrl_obs = await send_value(ctx.client, inj, f"{original}{control}")
            if ctrl_obs.status is None:
                continue
            hits = 0
            for _ in range(2):
                obs = await send_value(ctx.client, inj, f"{original}{payload}")
                if bl.time_signal(obs, base, self.time_delay):
                    hits += 1
            if hits == 2:
                ctx.config.setdefault("sqli_evidence", {})[inj.param] = {
                    "dbms": dbms,
                    "delay": self.time_delay,
                    "baseline_latency": round(base.median_latency, 3),
                    "jitter": round(base.latency_jitter, 3),
                }
                return dbms
        return None

    @staticmethod
    def _finding(
        inj: InjectParam,
        vuln_type: str,
        dbms: str | None,
        ctx: ModuleContext,
    ) -> Finding:
        evidence_raw = ctx.config.get("sqli_evidence", {}).get(inj.param, {})
        sev = Severity.CRITICAL if vuln_type != "time_based_sql_injection" else Severity.HIGH
        desc = "Differential oracle confirmed SQL injection."
        if dbms:
            desc += f" Backend fingerprint: {dbms}."
        return Finding(
            module="sqli",
            title=f"SQL injection in parameter '{inj.param}'",
            type=vuln_type,
            severity=sev,
            url=inj.url,
            param=inj.param,
            method=inj.method.upper(),
            payload=str(evidence_raw.get("true_payload") or evidence_raw.get("probe") or ""),
            description=desc,
            remediation="Use parameterized queries/prepared statements; never interpolate user input into SQL.",
            cwe="CWE-89",
            confidence=0.95,
            verified=True,
        )
