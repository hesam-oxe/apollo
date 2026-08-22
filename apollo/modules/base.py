"""Module framework.

Every scanner module is a BaseModule: declares its capabilities, yields
Findings through an async generator. The orchestrator owns consent, scope
and output; modules never write files or send unscoped requests.
"""

from __future__ import annotations

import string
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import AsyncIterator

from apollo.core.consent import Capability, ConsentManager
from apollo.core.http import HttpClient
from apollo.core.logging import get_logger
from apollo.core.safeio import SafeWriter
from apollo.core.scope import Scope

MARKER_ALPHABET = string.ascii_lowercase + string.digits


def make_marker(prefix: str) -> str:
    import random

    rand = "".join(random.choice(MARKER_ALPHABET) for _ in range(8))
    return f"{prefix}{rand}"


@dataclass
class InjectParam:
    """A discovered injectable point."""

    url: str
    param: str
    method: str = "GET"
    original_value: str = ""
    extra_data: dict[str, str] = field(default_factory=dict)


@dataclass
class LoginForm:
    action_url: str
    method: str = "POST"
    fields: dict[str, str] = field(default_factory=dict)
    user_field: str | None = None
    pass_field: str | None = None


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)
    forms: list[LoginForm] = field(default_factory=list)
    params: list[InjectParam] = field(default_factory=list)
    api_endpoints: list[dict[str, object]] = field(default_factory=list)
    technologies: dict[str, str] = field(default_factory=dict)

    def merge(self, other: "CrawlResult") -> None:
        self.pages.extend(other.pages)
        self.forms.extend(other.forms)
        self.params.extend(other.params)
        self.api_endpoints.extend(other.api_endpoints)
        self.technologies.update(other.technologies)


class ModuleContext:
    def __init__(
        self,
        client: HttpClient,
        target: str,
        scope: Scope,
        consent: ConsentManager,
        writer: SafeWriter,
        crawl: CrawlResult | None = None,
        config: dict[str, object] | None = None,
    ) -> None:
        self.client = client
        self.target = target
        self.scope = scope
        self.consent = consent
        self.writer = writer
        self.crawl = crawl or CrawlResult()
        self.config = config or {}
        self.log = get_logger("modules")


class BaseModule(ABC):
    name: str = "base"
    description: str = ""
    tags: tuple[str, ...] = ("passive",)
    requires: tuple[Capability, ...] = ()

    @abstractmethod
    async def run(self, ctx: ModuleContext) -> AsyncIterator["object"]:
        yield  # pragma: no cover


def finding_from(**kwargs: object) -> "object":
    from apollo.core.models import Finding

    return Finding(**kwargs)  # type: ignore[arg-type]


ALL_CAPABILITY_FLAGS_HINT = "--allow-active-tests / --allow-auth-tests / --allow-data-extraction"
