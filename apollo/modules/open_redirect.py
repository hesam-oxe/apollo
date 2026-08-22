"""Open redirect detection — precise Location-header verification.

Fixes Shahin's mislabeling (open redirect was reported as IDOR) and its
'200 or 302 means vulnerable' heuristic.
"""

from __future__ import annotations

from typing import AsyncIterator
from urllib.parse import urlparse

from apollo.core.consent import Capability
from apollo.core.models import Finding, Severity
from apollo.modules.base import BaseModule, ModuleContext


_PAYLOADS = [
    "//apollo-redirect-test.example",
    "https://apollo-redirect-test.example/",
    "/\\apollo-redirect-test.example",
    "https:apollo-redirect-test.example",
]


class OpenRedirectModule(BaseModule):
    name = "open_redirect"
    description = "Open redirect via strict Location-host comparison"
    tags = ("active",)
    requires = ("active_tests",)

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        if not await ctx.consent.require(
            Capability.ACTIVE_TESTS, "open-redirect probes"
        ):
            return
        target_host = (urlparse(ctx.target).hostname or "").lower()
        params = ctx.crawl.params[:30]
        for inj in params:
            for payload in _PAYLOADS:
                try:
                    resp = await ctx.client.get(
                        inj.url,
                        params={inj.param: payload},
                        follow_redirects=False,
                    )
                except Exception as exc:  # noqa: BLE001
                    ctx.log.debug("redirect probe error: %s", exc.__class__.__name__)
                    continue
                if resp.status_code not in (301, 302, 303, 307, 308):
                    continue
                location = resp.headers.get("location", "")
                loc_parsed = urlparse(location)
                loc_host = (loc_parsed.hostname or "").lower()
                if not loc_host:
                    continue
                if target_host and loc_host == target_host:
                    continue
                yield Finding(
                    module=self.name,
                    title=f"Open redirect in parameter '{inj.param}'",
                    type="open_redirect",
                    severity=Severity.MEDIUM,
                    url=inj.url,
                    param=inj.param,
                    method=inj.method.upper(),
                    payload=payload,
                    description=f"30x redirects to foreign host {loc_host!r} (Location: {location!r}).",
                    remediation="Validate redirect targets against an allowlist of trusted hosts/paths.",
                    cwe="CWE-601",
                    confidence=1.0,
                    verified=True,
                    evidence=resp.to_evidence(),
                )
                break
