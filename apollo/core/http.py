"""Scope-enforced async HTTP client.

Every request Apollo sends flows through HttpClient.request():
  * URL must be inside the declared Scope (else ScopeViolation)
  * per-host rate limit + global concurrency gate
  * response wrapped with an honest elapsed-time measurement
TLS verification is ON by default; disabling it is loud and logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from apollo.core.logging import get_logger
from apollo.core.models import Evidence
from apollo.core.ratelimit import ConcurrencyGate, HostRateLimiter, RequestStats
from apollo.core.scope import Scope

log = get_logger("http")

DEFAULT_UA = "Apollo/1.0.0 (+authorized security scanning; contact: operator)"


@dataclass
class TimedResponse:
    """Wraps httpx.Response with a trustworthy elapsed time."""

    response: httpx.Response
    elapsed: float = 0.0
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None

    def __getattr__(self, item: str) -> Any:
        return getattr(self.response, item)

    @property
    def ok_status(self) -> bool:
        return 200 <= self.status_code < 300

    def to_evidence(self) -> Evidence:
        return Evidence(
            request_method=self.request.method if self.request else "GET",
            request_url=str(self.url),
            request_headers=dict(self.request_headers),
            request_body=self.request_body,
            response_status=self.status_code,
            response_excerpt=(self.text or "")[:2000],
            response_headers=dict(self.headers),
            timing_seconds=round(self.elapsed, 4),
        )


class HttpClient:
    def __init__(
        self,
        scope: Scope,
        *,
        timeout: float = 15.0,
        verify_tls: bool = True,
        max_concurrency: int = 20,
        rate_per_host: float = 10.0,
        user_agent: str = DEFAULT_UA,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.scope = scope
        self.verify_tls = verify_tls
        if not verify_tls:
            log.warning("TLS VERIFICATION DISABLED (--insecure-tls). Results may be MITM-tampered.")
        headers = {"User-Agent": user_agent, "Accept-Language": "en-US,en;q=0.9"}
        if extra_headers:
            headers.update(extra_headers)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            verify=verify_tls,
            follow_redirects=False,
            limits=httpx.Limits(
                max_connections=max_concurrency,
                max_keepalive_connections=max(4, max_concurrency // 2),
            ),
            headers=headers,
        )
        self.limiter = HostRateLimiter(rate_per_host)
        self.gate = ConcurrencyGate(max_concurrency)
        self.stats = RequestStats()

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | str | None = None,
        json_body: Any | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = False,
        timeout: float | None = None,
        skip_rate_limit: bool = False,
    ) -> TimedResponse:
        self.scope.enforce(url)
        host = urlparse(url).hostname or ""
        req_headers = {k.lower(): v for k, v in (headers or {}).items()}
        body_str = None
        if isinstance(data, dict):
            body_str = "&".join(f"{k}={v}" for k, v in data.items())
        elif isinstance(data, str):
            body_str = data

        if not skip_rate_limit:
            await self.limiter.acquire(host)
        async with self.gate.semaphore:
            kwargs: dict[str, Any] = {
                "params": params,
                "headers": req_headers,
                "follow_redirects": follow_redirects,
            }
            if json_body is not None:
                kwargs["json"] = json_body
            elif data is not None:
                kwargs["data"] = data
            if timeout is not None:
                kwargs["timeout"] = timeout
            loop = __import__("asyncio").get_running_loop()
            t0 = loop.time()
            error = False
            try:
                resp = await self._client.request(method.upper(), url, **kwargs)
            except httpx.HTTPError as exc:
                error = True
                raise
            finally:
                elapsed = loop.time() - t0
                status = getattr(resp, "status_code", None) if not error else None
                self.stats.record(status, elapsed, error)
        return TimedResponse(resp, elapsed, req_headers, body_str)

    def get(self, url: str, **kw: Any) -> Any:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> Any:
        return self.request("POST", url, **kw)

    @property
    def cookies(self) -> dict[str, str]:
        return {name: value for name, value in self._client.cookies.items()}

    def set_cookies(self, jar: dict[str, str], domain: str) -> None:
        for name, value in jar.items():
            self._client.cookies.set(name, value, domain=domain)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "HttpClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()
