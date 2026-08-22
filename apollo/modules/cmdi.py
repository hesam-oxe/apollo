"""OS command injection detection via unique-marker echo + timing fallback.

Only benign probes are sent (echo/sleep). No destructive commands, ever.
"""

from __future__ import annotations

from typing import AsyncIterator

from apollo.core.consent import Capability
from apollo.core.models import Finding, Severity
from apollo.detect import baseline as bl
from apollo.modules.base import BaseModule, InjectParam, ModuleContext, make_marker
from apollo.modules.probe import make_sender, send_value

_UNIX_SYNTAXES = [
    "; echo {m}",
    "| echo {m}",
    "&& echo {m}",
    "`echo {m}`",
    "$(echo {m})",
]
_WINDOWS_SYNTAXES = [
    "& echo {m}",
    "| echo {m}",
    "&& echo {m}",
]


class CMDIModule(BaseModule):
    name = "cmdi"
    description = "Command injection via marker echo (benign probes only)"
    tags = ("active",)
    requires = ("active_tests",)

    def __init__(self, max_params: int = 20) -> None:
        self.max_params = max_params

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        if not await ctx.consent.require(
            Capability.ACTIVE_TESTS, "command-injection marker probes"
        ):
            return
        for inj in ctx.crawl.params[: self.max_params]:
            async for finding in self._test_param(ctx, inj):
                yield finding

    async def _test_param(self, ctx: ModuleContext, inj: InjectParam) -> AsyncIterator[Finding]:
        marker = make_marker("apc")
        base_obs = await send_value(ctx.client, inj, inj.original_value or "")
        if base_obs.status is None:
            return

        for syntax in _UNIX_SYNTAXES + _WINDOWS_SYNTAXES:
            payload = syntax.format(m=marker)
            obs = await send_value(ctx.client, inj, f"{inj.original_value or ''}{payload}")
            if obs.status is None or obs.body is None:
                continue
            if bl.reflected(obs.body, marker) and not bl.reflected(base_obs.body, marker):
                yield Finding(
                    module=self.name,
                    title=f"OS command injection in parameter '{inj.param}'",
                    type="os_command_injection",
                    severity=Severity.CRITICAL,
                    url=inj.url,
                    param=inj.param,
                    method=inj.method.upper(),
                    payload=payload,
                    description=(
                        "Unique marker echoed back after command-separator injection; "
                        f"syntax: {syntax.split()[0]!r}. Only benign `echo` was executed."
                    ),
                    remediation="Avoid shell invocation with user input; use argument-vector APIs and allowlists.",
                    cwe="CWE-78",
                    confidence=0.95,
                    verified=True,
                    evidence=obs.to_evidence(),
                )
                return

        sender = make_sender(ctx.client, inj)
        base = await bl.measure_baseline(sender, inj.url, samples=3)
        if base.stable and base.latency_jitter < 1.0:
            obs = await send_value(ctx.client, inj, f"; sleep 4")
            if bl.time_signal(obs, base, 4.0):
                yield Finding(
                    module=self.name,
                    title=f"Probable blind command injection (timing) in '{inj.param}'",
                    type="blind_command_injection",
                    severity=Severity.HIGH,
                    url=inj.url,
                    param=inj.param,
                    method=inj.method.upper(),
                    payload="; sleep 4",
                    description=(
                        f"Response delayed ~4s beyond baseline "
                        f"({base.median_latency:.2f}s ± {base.latency_jitter:.2f}s). "
                        "Timing oracle — verify manually."
                    ),
                    cwe="CWE-78",
                    confidence=0.6,
                    verified=False,
                    evidence=obs.to_evidence(),
                )
