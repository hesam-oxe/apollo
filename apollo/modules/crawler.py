"""Smart crawler: same-scope BFS, forms, JS endpoints, OpenAPI discovery."""

from __future__ import annotations

import asyncio
import re
from collections import deque
from typing import AsyncIterator
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from httpx import HTTPError

from apollo.core.logging import get_logger
from apollo.core.scope import Scope
from apollo.modules.base import CrawlResult, InjectParam, LoginForm

log = get_logger("crawler")

_JS_URL_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax))\(\s*['"`]([^'"`]+)['"`]""",
)
_SPEC_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json", "/v3/api-docs")


class SmartCrawler:
    def __init__(
        self,
        client,
        scope: Scope,
        *,
        max_pages: int = 40,
        max_depth: int = 4,
        honor_robots: bool = True,
    ) -> None:
        self.client = client
        self.scope = scope
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.honor_robots = honor_robots

    async def _fetch_disallow(self, base: str) -> set[str]:
        disallowed: set[str] = set()
        if not self.honor_robots:
            return disallowed
        try:
            resp = await self.client.get(urljoin(base, "/robots.txt"), timeout=8.0)
            if resp.status_code == 200 and "disallow" in resp.text.lower():
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            disallowed.add(path)
        except (HTTPError, asyncio.TimeoutError):
            pass
        return disallowed

    @staticmethod
    def _extract_forms(soup: BeautifulSoup, page_url: str) -> list[LoginForm]:
        forms: list[LoginForm] = []
        for form in soup.find_all("form"):
            action = urljoin(page_url, form.get("action") or page_url)
            method = (form.get("method") or "GET").upper()
            fields: dict[str, str] = {}
            user_field = pass_field = None
            for inp in form.find_all(["input", "textarea"]):
                name = inp.get("name")
                if not name:
                    continue
                ftype = (inp.get("type") or "text").lower()
                if ftype in ("submit", "button", "image"):
                    continue
                value = inp.get("value") or ""
                fields[name] = value
                lname = name.lower()
                if ftype == "password":
                    pass_field = name
                elif any(k in lname for k in ("user", "email", "login", "account")):
                    user_field = name
            if pass_field:
                forms.append(
                    LoginForm(
                        action_url=action,
                        method=method,
                        fields=fields,
                        user_field=user_field,
                        pass_field=pass_field,
                    )
                )
        return forms

    async def _try_openapi(self, origin: str) -> list[dict[str, object]]:
        for spec_path in _SPEC_PATHS:
            url = origin + spec_path
            try:
                resp = await self.client.get(url, timeout=8.0)
            except (HTTPError, asyncio.TimeoutError):
                continue
            if resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except ValueError:
                continue
            paths = data.get("paths") if isinstance(data, dict) else None
            if not isinstance(paths, dict):
                continue
            endpoints: list[dict[str, object]] = []
            for path, methods in list(paths.items())[:100]:
                if not isinstance(methods, dict):
                    continue
                params = []
                for method_def in methods.values():
                    if isinstance(method_def, dict):
                        for p in method_def.get("parameters", []) or []:
                            if isinstance(p, dict) and p.get("name"):
                                params.append(str(p["name"]))
                endpoints.append({"url": urljoin(origin, path), "params": params})
            log.info("OpenAPI spec found at %s (%d paths)", url, len(endpoints))
            return endpoints
        return []

    def _parse_page(self, html: str, page_url: str, result: CrawlResult) -> set[str]:
        links: set[str] = set()
        soup = BeautifulSoup(html, "html.parser")

        for a in soup.find_all("a", href=True):
            absolute = urljoin(page_url, a["href"].split("#")[0])
            links.add(absolute)

        for form in self._extract_forms(soup, page_url):
            result.forms.append(form)

        for script in soup.find_all("script", src=False):
            text = script.string or ""
            for rel in _JS_URL_RE.findall(text):
                links.add(urljoin(page_url, rel))

        parsed = urlparse(page_url)
        for pair in filter(None, parsed.query.split("&")):
            key, _, value = pair.partition("=")
            if key:
                result.params.append(
                    InjectParam(
                        url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                        param=key,
                        original_value=value,
                    )
                )
        return links

    async def crawl(self, start_url: str) -> CrawlResult:
        result = CrawlResult()
        target_host = urlparse(start_url).hostname
        disallowed = await self._fetch_disallow(start_url)

        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        seen: set[str] = {start_url}

        while queue and len(result.pages) < self.max_pages:
            url, depth = queue.popleft()
            if depth > self.max_depth:
                continue
            path_only = urlparse(url).path or "/"
            if any(path_only.startswith(d.rstrip("*")) for d in disallowed):
                continue
            try:
                resp = await self.client.get(url, timeout=12.0)
            except (HTTPError, asyncio.TimeoutError) as exc:
                log.debug("crawl skip %s: %s", url, exc.__class__.__name__)
                continue
            if resp.status_code >= 400 or "text/html" not in (resp.headers.get("content-type", "")):
                continue
            result.pages.append(url)
            body = resp.text

            server = resp.headers.get("server", "")
            powered = resp.headers.get("x-powered-by", "")
            if server:
                result.technologies["server"] = server
            if powered:
                result.technologies["x-powered-by"] = powered

            new_links = self._parse_page(body, str(resp.url), result)
            for link in new_links:
                norm = link.split("?")[0].rstrip("/") or link
                if norm in seen:
                    continue
                seen.add(norm)
                host = urlparse(link).hostname
                if host != target_host or not self.scope.check(link):
                    continue
                queue.append((link, depth + 1))

        origin = f"{urlparse(start_url).scheme}://{urlparse(start_url).netloc}"
        result.api_endpoints = await self._try_openapi(origin)

        deduped: dict[tuple[str, str], InjectParam] = {}
        for p in reversed(result.params):
            deduped[(p.url, p.param)] = p
        result.params = list(reversed(list(deduped.values())))

        log.info(
            "Crawl done: %d pages, %d forms, %d query params, %d api endpoints",
            len(result.pages), len(result.forms), len(result.params), len(result.api_endpoints),
        )
        return result


async def run(ctx) -> AsyncIterator[object]:
    crawler = SmartCrawler(
        ctx.client,
        ctx.scope,
        max_pages=int(ctx.config.get("max_pages", 40)),
    )
    ctx.crawl = await crawler.crawl(ctx.target)
    return
    yield  # pragma: no cover
