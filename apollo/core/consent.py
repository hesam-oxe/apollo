"""Explicit consent system.

Nothing beyond passive, non-intrusive checks runs without the operator's
informed consent. Consent is granted either interactively (typed y/N, plus a
confirmation phrase for sensitive categories) or explicitly via CLI flags.
There is NO bypass parameter: destructive categories do not exist in Apollo
at all — anti-forensics, persistence implants and destructive payloads were
removed from this codebase by design.
"""

from __future__ import annotations

import asyncio
from enum import Enum

from apollo.core.logging import get_logger

log = get_logger("consent")


class Capability(str, Enum):
    PASSIVE = "passive"  # read-only checks against in-scope targets
    ACTIVE_TESTS = "active_tests"  # send probe payloads (XSS/SQLi/CMDI/etc.)
    AUTH_TESTS = "auth_tests"  # test login forms with provided credentials
    DATA_EXTRACTION = "data_extraction"  # extract DB version/user on confirmed SQLi
    EXTERNAL_TOOLS = "external_tools"  # run nmap/sqlmap binaries
    METADATA_PROBES = "metadata_probes"  # SSRF probes at cloud metadata IPs


_CAPABILITY_FLAGS: dict[Capability, str] = {
    Capability.ACTIVE_TESTS: "--allow-active-tests",
    Capability.AUTH_TESTS: "--allow-auth-tests",
    Capability.DATA_EXTRACTION: "--allow-data-extraction",
    Capability.EXTERNAL_TOOLS: "--allow-external-tools",
    Capability.METADATA_PROBES: "--allow-metadata-probes",
}

_PHRASES: dict[Capability, str] = {
    Capability.AUTH_TESTS: "AUTH-TESTS",
    Capability.METADATA_PROBES: "METADATA-PROBE",
}


class ConsentManager:
    def __init__(
        self,
        granted: set[Capability] | None = None,
        interactive: bool = True,
    ) -> None:
        self._granted: set[Capability] = {Capability.PASSIVE}
        self._granted.update(granted or set())
        self.interactive = interactive
        self._asked: dict[Capability, bool] = {}

    def grant(self, cap: Capability) -> None:
        self._granted.add(cap)

    def granted(self, cap: Capability) -> bool:
        return cap in self._granted

    @property
    def flag_hint(self) -> str:
        return ", ".join(sorted(_CAPABILITY_FLAGS.values()))

    async def require(self, cap: Capability, action: str) -> bool:
        """Return True if `action` may proceed under capability `cap`."""
        if cap is Capability.PASSIVE or self.granted(cap):
            return True

        if not self.interactive:
            log.warning(
                "Skipping %s: capability %s not granted "
                "(non-interactive mode; enable via %s)",
                action,
                cap.value,
                _CAPABILITY_FLAGS.get(cap, "flags"),
            )
            self._asked[cap] = False
            return False

        if self._asked.get(cap) is False:
            return False

        allowed = await self._prompt(cap, action)
        if allowed:
            self.grant(cap)
            self._asked[cap] = True
        else:
            self._asked[cap] = False
        return allowed

    async def _prompt(self, cap: Capability, action: str) -> bool:
        print()
        print(f"  CONSENT REQUIRED [{cap.value}]")
        print(f"  Action : {action}")
        print("  This sends active requests to an authorized target.")
        answer = await asyncio.to_thread(
            input, f"  Proceed? [y/N] ({_CAPABILITY_FLAGS.get(cap)} to pre-approve): "
        )
        if answer.strip().lower() != "y":
            return False
        phrase = _PHRASES.get(cap)
        if phrase:
            typed = await asyncio.to_thread(input, f'  Type "{phrase}" to confirm: ')
            if typed.strip() != phrase:
                print("  Confirmation phrase mismatch — denied.")
                return False
        return True
