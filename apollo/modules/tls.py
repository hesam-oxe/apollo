"""TLS posture check (passive, CI-friendly): protocol version + cert expiry."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import AsyncIterator
from urllib.parse import urlparse

from apollo.core.models import Finding, Severity
from apollo.modules.base import BaseModule, ModuleContext

_MIN_OK_PROTOCOL = "TLSv1.2"


class TLSModule(BaseModule):
    name = "tls"
    description = "TLS protocol version and certificate expiry"
    tags = ("passive", "ci")

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        parsed = urlparse(ctx.target)
        if parsed.scheme != "https":
            return
        host = parsed.hostname or ""
        port = parsed.port or 443
        result = await asyncio.to_thread(self._probe, host, port)
        if result is None:
            return
        protocol, not_after = result

        if protocol is not None and self._protocol_rank(protocol) < self._protocol_rank(_MIN_OK_PROTOCOL):
            yield Finding(
                module=self.name,
                title=f"Outdated TLS version negotiated ({protocol})",
                type="weak_tls_version",
                severity=Severity.HIGH,
                url=ctx.target,
                description=f"Server negotiates {protocol}; minimum acceptable is TLS 1.2.",
                remediation="Disable TLS 1.0/1.1 and SSLv3.",
                cwe="CWE-327",
                confidence=1.0,
                verified=True,
            )

        if not_after is not None:
            days_left = (not_after - datetime.now(timezone.utc)).days
            if days_left < 0:
                yield Finding(
                    module=self.name,
                    title="TLS certificate EXPIRED",
                    type="expired_certificate",
                    severity=Severity.CRITICAL,
                    url=ctx.target,
                    description=f"Certificate expired {-days_left} day(s) ago.",
                    cwe="CWE-298",
                    confidence=1.0,
                    verified=True,
                )
            elif days_left <= 14:
                yield Finding(
                    module=self.name,
                    title=f"TLS certificate expires in {days_left} day(s)",
                    type="certificate_expiring",
                    severity=Severity.LOW,
                    url=ctx.target,
                    confidence=1.0,
                    verified=True,
                )

    @staticmethod
    def _protocol_rank(protocol: str) -> int:
        order = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        try:
            return order.index(protocol)
        except ValueError:
            return len(order)

    @staticmethod
    def _probe(host: str, port: int) -> tuple[str | None, datetime | None] | None:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    protocol = tls.version()
                    cert = tls.getpeercert() or {}
                    not_after = None
                    raw_not_after = cert.get("notAfter")
                    if raw_not_after:
                        try:
                            not_after = parsedate_to_datetime(raw_not_after)
                        except (TypeError, ValueError):
                            not_after = None
                    return (protocol, not_after)
        except (OSError, ssl.SSLError, ValueError):
            return None
