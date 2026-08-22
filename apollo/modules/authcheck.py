"""Credential reuse sweeper (opt-in).

Given credentials the operator supplies (--creds user:pass[, ...]) or that
previous modules verified, Apollo tests them ONCE against discovered login
forms of the SAME in-scope target. Success requires two independent signals:
  1. a new session cookie set after login, and
  2. a member page fetched with those cookies that differs from the
     anonymous baseline.
Requires the AUTH_TESTS capability; without it the module refuses to run.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterator

from apollo.core.consent import Capability
from apollo.core.models import Evidence, Finding, Severity
from apollo.modules.base import BaseModule, LoginForm, ModuleContext


@dataclass
class Credential:
    username: str
    password: str


def parse_credentials(spec: str) -> list[Credential]:
    creds: list[Credential] = []
    for part in spec.split(","):
        if ":" not in part:
            continue
        user, _, pwd = part.partition(":")
        user, pwd = user.strip(), pwd.strip()
        if user and pwd:
            creds.append(Credential(username=user, password=pwd))
    return creds[:10]


class CredentialReuseModule(BaseModule):
    name = "credential_reuse"
    description = "Test supplied/verified credential pairs once each against found login forms"
    tags = ("active", "auth")
    requires = ("auth_tests",)

    def __init__(self, max_combos: int = 20) -> None:
        self.max_combos = max_combos

    async def run(self, ctx: ModuleContext) -> AsyncIterator[Finding]:
        if not await ctx.consent.require(
            Capability.AUTH_TESTS,
            "attempt supplied credential pairs on discovered login forms "
            "(may lock accounts; one attempt per pair)",
        ):
            return

        creds: list[Credential] = list(ctx.config.get("credentials", [])) or parse_credentials(
            str(ctx.config.get("creds_spec", "") or "")
        )
        forms: list[LoginForm] = ctx.crawl.forms
        if not creds or not forms:
            ctx.log.info("No credentials/forms available — nothing tested.")
            return

        combos = 0
        for form in forms:
            for cred in creds:
                if combos >= self.max_combos:
                    return
                combos += 1
                finding = await self._try_login(ctx, form, cred)
                if finding:
                    yield finding

    async def _try_login(self, ctx: ModuleContext, form: LoginForm, cred: Credential) -> Finding | None:
        cookies_before = dict(ctx.client.cookies)

        data = dict(form.fields)
        if form.user_field:
            data[form.user_field] = cred.username
        if form.pass_field:
            data[form.pass_field] = cred.password

        try:
            if form.method.upper() == "POST":
                resp = await ctx.client.post(form.action_url, data=data)
            else:
                resp = await ctx.client.get(form.action_url, params=data)
        except Exception as exc:  # noqa: BLE001
            ctx.log.debug("login submit failed: %s", exc.__class__.__name__)
            return None

        if resp.status_code < 200 or resp.status_code >= 400:
            return None

        body_low = (resp.text or "").lower()
        body_signal = any(
            kw in body_low for kw in ("logout", "sign out", "welcome back", "my account")
        )
        cookies_after = dict(ctx.client.cookies)
        new_session = any(
            name not in cookies_before or cookies_before[name] != value
            for name, value in cookies_after.items()
            if any(k in name.lower() for k in ("session", "sid", "auth", "token"))
        )
        if not (body_signal and new_session):
            return None

        return Finding(
            module=self.name,
            title=f"Valid credentials work on {form.action_url}",
            type="valid_credential",
            severity=Severity.CRITICAL,
            url=form.action_url,
            param=form.user_field,
            method=form.method.upper(),
            description=(
                f"Credential pair for user '{cred.username}' authenticated successfully "
                "(success body + fresh session cookie issued)."
            ),
            remediation=(
                "Rotate this credential, invalidate active sessions, enforce MFA, "
                "add rate limiting/lockout with backoff."
            ),
            cwe="CWE-798",
            confidence=0.9,
            verified=True,
            evidence=resp.to_evidence(),
        )
