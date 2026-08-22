import asyncio

import pytest

from apollo.core.consent import Capability, ConsentManager
from apollo.core.http import HttpClient
from apollo.core.models import Severity
from apollo.core.safeio import SafeWriter
from apollo.core.scope import Scope, ScopeViolation
from apollo.modules.base import InjectParam, ModuleContext
from apollo.modules.sqli import SQLiModule


class FakeClient:
    """Scriptable client: callable(param_value) -> (status, body, sleep)."""

    def __init__(self, script):
        self.script = script
        self.calls = []

    async def get(self, url, params=None, **kw):
        value = (params or {}).get("q", "")
        status, body, sleep = self.script(value)
        await asyncio.sleep(sleep)
        self.calls.append(value)

        T = type(
            "T",
            (),
            {
                "status_code": status,
                "text": body,
                "content": body.encode(),
                "headers": {},
                "elapsed": sleep,
            },
        )
        resp = T()
        resp.url = url

        def _ev():
            return {}

        resp.to_evidence = _ev
        return resp


def _ctx(client) -> ModuleContext:
    inj = InjectParam(url="http://fake/x", param="q", original_value="1")
    crawl = type("C", (), {"params": [inj], "forms": [], "pages": []})()
    scope = Scope.from_strings(["fake"])
    consent = ConsentManager(granted={Capability.ACTIVE_TESTS}, interactive=False)
    writer = SafeWriter("/tmp/opencode/apollo-test-out")
    return ModuleContext(client, "http://fake/", scope, consent, writer, crawl, {})


async def collect(client, module):
    out = []
    async for f in module.run(_ctx(client)):
        out.append(f)
    return out


def test_sqli_time_based_detected_with_honest_baseline():
    module = SQLiModule(time_delay=1)
    d = module.time_delay

    def script(value):
        if "SLEEP(0)" in value or "pg_sleep(0)" in value or "DELAY '0:0:0'" in value:
            return 200, "ok", 0.0
        if "SLEEP" in value or "pg_sleep" in value or "WAITFOR" in value:
            return 200, "ok", d * 0.8
        return 200, "ok", 0.01

    findings = asyncio.run(collect(FakeClient(script), module))
    assert findings, "expected a time-based SQLi finding"
    assert findings[0].type == "time_based_sql_injection"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].verified is True


def test_sqli_no_finding_on_flat_app():
    client = FakeClient(lambda v: (200, "static page content", 0.0))
    module = SQLiModule(time_delay=0.5)
    findings = asyncio.run(collect(client, module))
    assert findings == []


def test_sqli_error_based_via_vendor_signature():
    def script(value):
        if value.startswith("9"):
            return 200, "You have an error in your SQL syntax near '9''", 0.0
        return 200, "normal page", 0.0

    module = SQLiModule()
    findings = asyncio.run(collect(FakeClient(script), module))
    assert findings and findings[0].type == "error_based_sql_injection"


def test_out_of_scope_request_impossible():
    async def go():
        scope = Scope.from_strings(["allowed.example"])
        async with HttpClient(scope) as client:
            with pytest.raises(ScopeViolation):
                await client.get("https://evil.example/")

    asyncio.run(go())
