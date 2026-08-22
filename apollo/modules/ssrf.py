"""SSRF detection using a LOCAL callback listener — no third-party callbacks.

Proof model: the target server is asked to fetch http://127.0.0.1:<port>/
apollo-hit/<token> on the SCANNER's host. A hit on our listener is direct,
honest evidence of server-side request execution. Cloud-metadata probing
exists but requires the dedicated METADATA_PROBES capability and is off
by default.
"""

from __future__ import annotations

import asyncio
from typing import AsyncIterator

from apollo.core.consent import Capability
from apollo.core.models import Finding, Severity
from apollo.modules.base import BaseModule, ModuleContext, make_marker


class HitListener:
    def __init__(self) -> None:
        self.hits: list[str] = []
        self.server: asyncio.AbstractServer | None = None
        self.port: int | None = None

    async def start(self) -> None:
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
                first_line = data.decode(errors="replace").splitlines()[0] if data else ""
                self.hits.append(first_line)
                writer.write(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
                await writer.drain()
            except (asyncio.TimeoutError, ConnectionError):
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass

        self.server = await asyncio.start_server(handle, "0.0.0.0", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()


class SSRFModule(BaseModule):
    name = "ssrf"
    description = "SSRF via local-callback proof (no third-party services)"
    tags = ("active",)
    requires = ("active_tests",)

    def __init__(self, wait_seconds: float = 6.0) -> None:
        self.wait_seconds = wait_seconds

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        allowed = await ctx.consent.require(
            Capability.ACTIVE_TESTS, "SSRF callback probes"
        )
        if not allowed:
            return

        listener = HitListener()
        try:
            await listener.start()
        except OSError as exc:
            ctx.log.warning("Could not start SSRF listener: %s", exc)
            return

        try:
            token = make_marker("apsrf")
            payloads = [
                f"http://127.0.0.1:{listener.port}/apollo-hit/{token}",
                f"http://localhost:{listener.port}/apollo-hit/{token}",
                f"http://[::1]:{listener.port}/apollo-hit/{token}",
            ]
            for inj in ctx.crawl.params[:25]:
                for payload in payloads:
                    try:
                        await ctx.client.get(inj.url, params={inj.param: payload})
                    except Exception as exc:  # noqa: BLE001 - target may hang/refuse
                        ctx.log.debug("ssrf probe error: %s", exc.__class__.__name__)

                deadline = asyncio.get_running_loop().time() + 1.5
                while asyncio.get_running_loop().time() < deadline:
                    if any(token in h for h in listener.hits):
                        yield Finding(
                            module=self.name,
                            title=f"SSRF confirmed via local callback ('{inj.param}')",
                            type="ssrf_confirmed",
                            severity=Severity.CRITICAL,
                            url=inj.url,
                            param=inj.param,
                            method=inj.method.upper(),
                            payload=payloads[0],
                            description=(
                                "Target fetched an attacker-chosen URL on the scanner host; "
                                f"listener received {len(listener.hits)} hit(s)."
                            ),
                            remediation="Egress-filter server requests; allowlist destinations; resolve DNS yourself and pin IPs.",
                            cwe="CWE-918",
                            confidence=1.0,
                            verified=True,
                        )
                        break
                    await asyncio.sleep(0.25)

            async for finding in self._metadata_probes(ctx):
                yield finding
        finally:
            await listener.stop()

    async def _metadata_probes(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        if not await ctx.consent.require(
            Capability.METADATA_PROBES,
            "cloud metadata endpoints (169.254.169.254 etc.) via discovered parameters",
        ):
            return
        probes = [
            ("http://169.254.169.254/latest/meta-data/", "ami-id"),
            ("http://metadata.google.internal/computeMetadata/v1/", "Metadata-Flavor"),
        ]
        for inj in ctx.crawl.params[:10]:
            for payload, signature in probes:
                try:
                    resp = await ctx.client.get(inj.url, params={inj.param: payload}, timeout=6.0)
                except Exception:  # noqa: BLE001
                    continue
                if resp.status_code == 200 and signature.lower() in resp.text.lower():
                    yield Finding(
                        module=self.name,
                        title=f"Cloud metadata reachable via SSRF ('{inj.param}')",
                        type="ssrf_cloud_metadata",
                        severity=Severity.CRITICAL,
                        url=inj.url,
                        param=inj.param,
                        payload=payload,
                        description="Instance credentials/metadata may be exposed to the attacker.",
                        remediation="IMDSv2/session tokens; block link-local egress from app tier.",
                        cwe="CWE-918",
                        confidence=0.9,
                        verified=True,
                        evidence=resp.to_evidence(),
                    )
                    return
