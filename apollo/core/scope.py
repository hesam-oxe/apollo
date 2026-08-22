"""Scope enforcement.

Every HTTP request Apollo makes goes through the scope layer. Out-of-scope
requests raise ScopeViolation and are impossible by construction.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


class ScopeViolation(Exception):
    def __init__(self, url: str):
        self.url = url
        super().__init__(f"URL is out of scope: {url}")


class UnsafeTargetError(Exception):
    pass


# Hosts that must never be a direct scan target unless explicitly allowed
# (cloud metadata endpoints are only reachable as SSRF probes with consent).
PROTECTED_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
}

_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


@dataclass(frozen=True)
class ScopeRule:
    """A single allowed-host pattern.

    Patterns:
      example.com        -> exactly example.com (any port)
      *.example.com      -> any subdomain of example.com (not the apex)
    """

    pattern: str

    @property
    def host(self) -> str:
        return self.pattern.lower().lstrip("*").lstrip(".")

    def matches(self, host: str) -> bool:
        h = (host or "").lower()
        p = self.pattern.lower()
        if p.startswith("*."):
            return h.endswith("." + self.host) and h != self.host
        return h == p


@dataclass
class Scope:
    rules: list[ScopeRule] = field(default_factory=list)
    allow_protected_hosts: bool = False

    @classmethod
    def from_strings(cls, entries: list[str]) -> "Scope":
        rules: list[ScopeRule] = []
        for entry in entries:
            for part in entry.split(","):
                part = part.strip().lower()
                if not part:
                    continue
                if "://" in part:
                    host = urlparse(part).hostname
                    if not host:
                        raise ValueError(f"Invalid scope entry: {part}")
                    part = host
                if part.startswith("*."):
                    wildcard, bare = "*.", part[2:]
                else:
                    wildcard, bare = "", part
                if not _HOST_RE.match(bare) or bare.startswith("-"):
                    raise ValueError(f"Unsafe scope pattern: {part}")
                rules.append(ScopeRule(pattern=wildcard + bare))
        return cls(rules=rules)

    def add_target(self, target_url: str) -> None:
        host = urlparse(target_url).hostname
        if host and not any(r.matches(host) for r in self.rules):
            self.rules.append(ScopeRule(pattern=host))

    def contains_host(self, host: str | None) -> bool:
        if not host:
            return False
        h = host.lower()
        if not self.allow_protected_hosts and h in PROTECTED_HOSTS:
            return False
        return any(r.matches(h) for r in self.rules)

    def check(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        return self.contains_host(parsed.hostname)

    def enforce(self, url: str) -> None:
        if not self.check(url):
            raise ScopeViolation(url)


def validate_tool_target(target_url: str) -> str:
    """Return a strictly validated hostname/IP safe to pass to external tools.

    Prevents argument injection (e.g. targets like '-oG/etc/cron.d/x').
    """
    parsed = urlparse(
        target_url if "://" in target_url else "https://" + target_url
    )
    host = parsed.hostname
    if not host or not _HOST_RE.match(host) or host.startswith("-") or ".." in host:
        raise UnsafeTargetError(f"Refusing unsafe tool target: {target_url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "." not in host and host != "localhost":
            raise UnsafeTargetError(f"Refusing ambiguous host: {host!r}") from None
    return host


def validate_target_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("Empty target")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme: {parsed.scheme!r}")
    if not parsed.hostname or not _HOST_RE.match(parsed.hostname):
        raise ValueError(f"Invalid hostname in target: {raw!r}")
    return raw
