"""Recon & fingerprinting (passive).

Honesty rules:
  * technologies are reported ONLY from explicit evidence (headers, meta
    generators) — never defaulted ("if unknown, it's MySQL" is gone).
  * WAF detection reports confidence, and a block-page verdict requires
    differential evidence vs the baseline response.
"""

from __future__ import annotations

import asyncio
import re
from typing import AsyncIterator

import httpx

from apollo.core.models import Evidence, Finding, Severity
from apollo.core.scope import validate_tool_target
from apollo.detect.baseline import Baseline, Observation, match_dbms_error, normalize_body
from apollo.modules.base import BaseModule, ModuleContext, make_marker

_SERVER_HINTS = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "sucuri": "Sucuri",
    "imperva": "Imperva",
    "fastly": "Fastly",
}
_WAF_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-sucuri-id": "Sucuri",
    "x-cdn": "Generic CDN",
    "x-imforwards": "Imperva",
    "x-akamai-transformed": "Akamai",
    "server-timing": None,
}
_BLOCK_SIGNATURES = {
    "Cloudflare": re.compile(r"attention required|cf-ray|cloudflare ray id", re.I),
    "Akamai": re.compile(r"access denied.*akamai|reference #\d+\.[a-z0-9]+", re.I),
    "Imperva": re.compile(r"request unsuccessful. incapsula", re.I),
    "Sucuri": re.compile(r"sucuri website firewall|cloudproxy", re.I),
}


class ReconModule(BaseModule):
    name = "recon"
    description = "Passive fingerprinting: server, tech hints, WAF with confidence"
    tags = ("passive", "ci")

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        try:
            resp = await ctx.client.get(ctx.target, follow_redirects=True)
        except httpx.HTTPError as exc:
            ctx.log.error("Target unreachable: %s", exc.__class__.__name__)
            return

        headers = {k.lower(): v for k, v in resp.headers.items()}
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")

        if server or powered:
            yield Finding(
                module=self.name,
                title=f"Server banner disclosed ({server or powered})",
                type="info_server_banner",
                severity=Severity.LOW,
                url=ctx.target,
                description=f"Server: {server!r}, X-Powered-By: {powered!r}",
                remediation="Minimize version-revealing banners.",
                cwe="CWE-200",
                confidence=1.0,
                verified=True,
                evidence=resp.to_evidence(),
            )

        waf = self._waf_from_headers(headers)
        block_waf = await self._probe_block_page(ctx)
        if block_waf:
            waf = block_waf if waf in (None, block_waf) else f"{waf}+{block_waf}"
        ctx.config["waf"] = waf
        if waf:
            yield Finding(
                module=self.name,
                title=f"WAF/CDN detected: {waf}",
                type="info_waf_detected",
                severity=Severity.INFO,
                url=ctx.target,
                description=(
                    "Detected via response headers"
                    + (" and block-page fingerprint" if block_waf else "")
                    + ". Payload encoding may be needed for active tests."
                ),
                confidence=0.9 if not block_waf else 1.0,
                verified=True,
                evidence=resp.to_evidence(),
            )
        else:
            ctx.log.info("No WAF/CDN fingerprints found (honest negative).")

    @staticmethod
    def _waf_from_headers(headers: dict[str, str]) -> str | None:
        for hname, label in _WAF_HEADERS.items():
            if hname in headers and label:
                return label
        server = headers.get("server", "").lower()
        for hint, label in _SERVER_HINTS.items():
            if hint in server:
                return label
        return None

    async def _probe_block_page(self, ctx: ModuleContext) -> str | None:
        marker = make_marker("apx")
        probe_url = f"{ctx.target}?q=%3Cscript%3E{marker}%3C/script%3E"
        try:
            base = await ctx.client.get(ctx.target)
            probe = await ctx.client.get(probe_url)
        except httpx.HTTPError:
            return None
        if probe.status_code == base.status_code and len(normalize_body(probe.text)) >= len(
            normalize_body(base.text)
        ) - 40:
            return None
        if probe.status_code in (403, 406, 429, 501):
            for vendor, pattern in _BLOCK_SIGNATURES.items():
                if pattern.search(probe.text):
                    return vendor
            return "Unknown WAF (status %d on probe)" % probe.status_code
        return None
