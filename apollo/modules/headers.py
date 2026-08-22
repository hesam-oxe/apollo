"""Security headers, cookie flags and CORS (passive + one harmless probe).

Fixes Shahin's bugs:
  * clickjacking: network errors are reported UNVERIFIED, not "safe".
  * session cookies: ALL Set-Cookie headers parsed via httpx get_list(),
    flags checked per-cookie; a cookie merely *named* secure_session no
    longer defeats the check.
"""

from __future__ import annotations

import asyncio
import re
from typing import AsyncIterator
import httpx

from apollo.core.models import Finding, Severity
from apollo.modules.base import BaseModule, ModuleContext

_PROTECTED_FRAME_VALUES = re.compile(r"^(deny|sameorigin)$", re.I)
_FRAME_ANCESTORS_SAFE = re.compile(r"frame-ancestors[^;]*('none'|'self')", re.I)


class HeadersModule(BaseModule):
    name = "headers"
    description = "Security headers, cookie flags, CORS misconfig"
    tags = ("passive", "ci")

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        try:
            resp = await ctx.client.get(ctx.target, follow_redirects=True)
        except httpx.HTTPError:
            yield self._unverified(ctx)
            return

        h = {k.lower(): v for k, v in resp.headers.items()}
        checks = [
            ("content-security-policy", "Content-Security-Policy missing", "CWE-693", Severity.MEDIUM),
            ("strict-transport-security", "HSTS missing (if HTTPS)", "CWE-319", Severity.LOW),
            ("x-content-type-options", "X-Content-Type-Options missing", "CWE-430", Severity.LOW),
        ]
        for header, title, cwe, sev in checks:
            if header not in h and not (header == "strict-transport-security" and resp.url.scheme != "https"):
                yield Finding(
                    module=self.name,
                    title=title,
                    type="missing_security_header",
                    severity=sev,
                    url=str(resp.url),
                    description=f"Response lacks `{header}`.",
                    remediation="Add the recommended security header at the edge/server.",
                    cwe=cwe,
                    confidence=1.0,
                    verified=True,
                    evidence=resp.to_evidence(),
                )

        frame_ok = _PROTECTED_FRAME_VALUES.match(h.get("x-frame-options", "")) or bool(
            _FRAME_ANCESTORS_SAFE.search(h.get("content-security-policy", ""))
        )
        if not frame_ok:
            yield Finding(
                module=self.name,
                title="Clickjacking possible (no effective frame protection)",
                type="clickjacking",
                severity=Severity.MEDIUM,
                url=str(resp.url),
                description=(
                    "X-Frame-Options is absent/not DENY|SAMEORIGIN and CSP has no "
                    "restrictive frame-ancestors directive."
                ),
                remediation="Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                cwe="CWE-1021",
                confidence=0.9,
                verified=True,
                evidence=resp.to_evidence(),
            )

        async for finding in self._check_cookies(resp, str(resp.url)):
            yield finding
        async for finding in self._check_cors(ctx):
            yield finding

    @staticmethod
    async def _check_cookies(resp: httpx.Response, url: str) -> AsyncIterator[Finding]:
        set_cookies = resp.headers.get_list("set-cookie")
        for raw in set_cookies:
            name_part = raw.split(";", 1)[0]
            attrs = [p.strip().lower() for p in raw.split(";")[1:]]
            if "=" not in name_part:
                continue
            cname = name_part.split("=", 1)[0].strip()
            if any(k.startswith("httponly") for k in attrs):
                continue
            if "deleted" in raw.lower() or not cname:
                continue
            yield Finding(
                module="headers",
                title=f"Cookie without HttpOnly: {cname}",
                type="cookie_missing_httponly",
                severity=Severity.LOW,
                url=url,
                param=cname,
                description="Set-Cookie lacks HttpOnly; readable by JS (XSS escalation).",
                remediation="Set HttpOnly on session cookies.",
                cwe="CWE-1004",
                confidence=1.0,
                verified=True,
                evidence=resp.to_evidence(),
            )
            if not any(k == "secure" for k in attrs) and "localhost" not in url:
                yield Finding(
                    module="headers",
                    title=f"Cookie without Secure flag: {cname}",
                    type="cookie_missing_secure",
                    severity=Severity.LOW,
                    url=url,
                    param=cname,
                    description="Set-Cookie lacks Secure; may leak over plaintext HTTP.",
                    remediation="Set the Secure attribute.",
                    cwe="CWE-614",
                    confidence=1.0,
                    verified=True,
                    evidence=resp.to_evidence(),
                )

    async def _check_cors(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        evil_origin = "https://apollo-cors-probe.example"
        try:
            probe = await ctx.client.get(
                ctx.target,
                headers={"Origin": evil_origin},
            )
        except httpx.HTTPError:
            return
        acao = probe.headers.get("access-control-allow-origin")
        acac = probe.headers.get("access-control-allow-credentials", "").lower()
        reflected_any = acao == "*"
        reflected_evil = acao is not None and acao != evil_origin and "," not in acao and acao.startswith("http")
        if reflected_evil or (reflected_any and acac == "true"):
            sev = Severity.HIGH if reflected_evil else Severity.MEDIUM
            yield Finding(
                module=self.name,
                title="Permissive CORS policy",
                type="cors_misconfiguration",
                severity=sev,
                url=ctx.target,
                description=(
                    f"Access-Control-Allow-Origin: {acao!r} "
                    f"(allow-credentials={acac!r}) when probed with a foreign Origin."
                ),
                remediation="Whitelist trusted origins explicitly; never combine '*' with credentials.",
                cwe="CWE-942",
                confidence=0.85,
                verified=True,
                evidence=probe.to_evidence(),
            )

    @staticmethod
    def _unverified(ctx: ModuleContext) -> Finding:
        return Finding(
            module="headers",
            title="Headers could not be evaluated (target unreachable)",
            type="scan_incomplete",
            severity=Severity.INFO,
            url=ctx.target,
            description="No response received; nothing was assumed about protection state.",
            confidence=0.0,
            verified=False,
        )
