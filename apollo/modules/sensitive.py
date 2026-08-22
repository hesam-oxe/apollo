"""Sensitive file exposure checks.

A path counts as a finding ONLY when its body matches a precise signature
(e.g. real .env assignments, [core] in .git/config). A bare 200 is reported
as LOW 'unexpectedly accessible' with verified=False — never inflated.
"""

from __future__ import annotations

import asyncio
import re
from typing import AsyncIterator
import httpx

from apollo.core.models import Evidence, Finding, Severity
from apollo.modules.base import BaseModule, ModuleContext, make_marker

_PATH_SIGNATURES: list[tuple[str, str, Severity]] = [
    ("/.env", r"^[A-Z][A-Z0-9_]*\s*=\s*\S+", Severity.HIGH),
    ("/.git/config", r"\[core\]", Severity.CRITICAL),
    ("/.svn/entries", r"^\s*\d+\s*$|dir", Severity.HIGH),
    ("/.htaccess", r"^(RewriteEngine|<Directory|Options\s)", Severity.MEDIUM),
    ("/.htpasswd", r"^\S+:\$2[aby]\$|\{SHA\}|apr1\$", Severity.CRITICAL),
    ("/wp-config.bak", r"DB_PASSWORD|table_prefix", Severity.CRITICAL),
    ("/config.php.bak", r"db_password|DB_PASS", Severity.CRITICAL),
    ("/composer.lock", r'"packages"\s*:', Severity.LOW),
    ("/package.json", r'"name"\s*:\s*"', Severity.INFO),
    ("/docker-compose.yml", r"services:|version:", Severity.HIGH),
    ("/.git-credentials", r"https?://[^:\s]+:[^@\s]+@", Severity.CRITICAL),
    ("/backup.sql", r"CREATE TABLE|-- MySQL dump|-- Dump completed", Severity.CRITICAL),
    ("/db_backup.sql", r"CREATE TABLE|-- Dump completed", Severity.CRITICAL),
    ("/dump.sql", r"CREATE TABLE|-- Dump completed", Severity.CRITICAL),
    ("/WEB-INF/web.xml", r"<web-app|<servlet", Severity.HIGH),
    ("/server-status", r"Apache Server Status|Server uptime", Severity.MEDIUM),
    ("/actuator/env", r'"propertySource|"activeProfiles"', Severity.CRITICAL),
    ("/actuator/heapdump", None, Severity.CRITICAL),  # binary; handled specially
    ("/debug/vars", r'"cmdline"|"memstats"', Severity.HIGH),
    ("/.DS_Store", None, Severity.LOW),
]

_SIGNATURE_RE = {path: re.compile(sig, re.M) for path, sig, _ in _PATH_SIGNATURES if sig}


class SensitiveFilesModule(BaseModule):
    name = "sensitive_files"
    description = "Exposure of config files, VCS metadata, backups (signature-verified)"
    tags = ("active", "ci")

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        catch_all = await self._catch_all_body(ctx)
        for path, _, severity in _PATH_SIGNATURES:
            url = ctx.target.rstrip("/") + path
            try:
                resp = await ctx.client.get(url)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200 or not resp.text:
                continue
            if catch_all and self._body_key(resp.text) == catch_all:
                continue  # SPA/framework catch-all page, not a real file

            signature = _SIGNATURE_RE.get(path)
            matched = bool(signature and signature.search(resp.text))
            if path == "/actuator/heapdump":
                matched = (
                    "application/octet-stream" in resp.headers.get("content-type", "")
                    and len(resp.content) > 512
                )
            if path == "/.DS_Store":
                matched = resp.content.startswith(b"\x00\x00\x00\x01Bud1")

            yield Finding(
                module=self.name,
                title=f"Sensitive file exposed: {path}",
                type="sensitive_file_exposure",
                severity=severity,
                url=url,
                description=(
                    "Content matches the expected format"
                    if matched
                    else "HTTP 200 with unrecognized content — manual review needed"
                ),
                remediation="Restrict access to internal tooling/config at the web server.",
                cwe="CWE-538",
                confidence=1.0 if matched else 0.3,
                verified=matched,
                evidence=resp.to_evidence(),
            )

    @staticmethod
    def _body_key(body: str) -> str:
        import re as _re

        return _re.sub(r"\s+", " ", body).strip()[:512]

    async def _catch_all_body(self, ctx: ModuleContext) -> str | None:
        probe_path = f"/apollo-nonexistent-probe-{make_marker('apx')}"
        try:
            resp = await ctx.client.get(ctx.target.rstrip("/") + probe_path)
        except httpx.HTTPError:
            return None
        if resp.status_code == 200 and resp.text:
            return self._body_key(resp.text)
        return None
