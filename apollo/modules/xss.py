"""XSS detection with reflection-context analysis.

Honesty rules:
  * A unique marker is injected; only RAW (unencoded) reflection counts as a
    verified finding.
  * Context is determined by parsing the surrounding HTML; the follow-up
    probe is context-appropriate, and the exact payload string must come back
    unmodified for `verified=True`.
  * Encoded reflections are reported as INFO (defense working), not High.
"""

from __future__ import annotations

import html
from typing import AsyncIterator

from bs4 import BeautifulSoup

from apollo.core.consent import Capability
from apollo.core.models import Evidence, Finding, Severity
from apollo.modules.base import BaseModule, InjectParam, ModuleContext, make_marker
from apollo.modules.probe import send_value


def _reflection_context(body: str, marker: str) -> str | None:
    """Return 'text' | 'attribute' | 'script' | 'comment' | None."""
    idx = body.find(marker)
    if idx == -1:
        return None
    before = body[max(0, idx - 200):idx]
    if "<!--" in before and "-->" not in before.split("<!--")[-1]:
        return "comment"
    if re_script_open(before) and "</script" not in before.split("<script")[-1]:
        return "script"
    tail = body[idx + len(marker): idx + len(marker) + 20]
    if tail.startswith('"') or tail.startswith("'") or before.endswith("="):
        return "attribute"
    return "text"


def re_script_open(fragment: str) -> bool:
    return fragment.lower().rfind("<script") > fragment.lower().rfind("</script")


_CONTEXT_PROBES = {
    "text": '"><img src=x onerror={marker}>',
    "attribute": '" onerror="{marker}" x="',
    "script": "';{marker};//",
    "comment": "-->{marker}",
}


class XSSModule(BaseModule):
    name = "xss"
    description = "Reflected XSS via unique-marker context analysis"
    tags = ("active",)
    requires = ("active_tests",)

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        if not await ctx.consent.require(
            Capability.ACTIVE_TESTS, "XSS reflection probes on discovered parameters"
        ):
            return
        params: list[InjectParam] = list(ctx.crawl.params)[:60]
        for inj in params:
            async for finding in self._test_param(ctx, inj):
                yield finding

    async def _test_param(self, ctx: ModuleContext, inj: InjectParam) -> AsyncIterator[Finding]:
        marker = make_marker("apxm")
        obs = await send_value(ctx.client, inj, f"<{marker}>")
        if obs.body is None:
            return
        raw_reflected = marker in obs.body
        encoded_present = html.escape(f"<{marker}>") in obs.body

        if not raw_reflected and not encoded_present:
            return

        if not raw_reflected:
            yield Finding(
                module=self.name,
                title=f"Input reflected but HTML-encoded ({inj.param})",
                type="xss_encoded_reflection",
                severity=Severity.INFO,
                url=inj.url,
                param=inj.param,
                description="Marker reflected after encoding — output escaping appears effective.",
                confidence=1.0,
                verified=True,
            )
            return

        context = _reflection_context(obs.body, marker)
        probe_template = _CONTEXT_PROBES.get(context, _CONTEXT_PROBES["text"])
        exec_marker = make_marker("apxx")
        probe_payload = probe_template.format(marker=exec_marker)

        verify_obs = await send_value(ctx.client, inj, probe_payload)
        success = bool(verify_obs.body) and probe_payload in verify_obs.body

        yield Finding(
            module=self.name,
            title=f"Reflected XSS in parameter '{inj.param}' ({context} context)",
            type="xss_reflected",
            severity=Severity.HIGH,
            url=inj.url,
            param=inj.param,
            method=inj.method.upper(),
            payload=probe_payload,
            description=(
                "Raw reflection confirmed in "
                f"{context} context with an executable-shaped payload."
                if success
                else "Raw reflection present; context probe did not echo verbatim — manual review advised."
            ),
            remediation=(
                "Context-aware output encoding (HTML entity/attr/JS), "
                "CSP with nonces, avoid inserting user data into script bodies."
            ),
            cwe="CWE-79",
            confidence=0.95 if success else 0.5,
            verified=success,
            evidence=verify_obs.to_evidence(),
        )
