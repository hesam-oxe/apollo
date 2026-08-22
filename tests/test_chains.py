from apollo.core.models import Evidence, Finding, Severity
from apollo.reporting.chains import plan_chains


def _f(type_: str, verified: bool = True) -> Finding:
    return Finding(
        module="test",
        title=f"t-{type_}",
        type=type_,
        severity=Severity.HIGH,
        url="https://x.example/",
        verified=verified,
        evidence=Evidence(request_url="https://x.example/"),
    )


def test_chain_planned_for_traversal():
    plans = plan_chains([_f("path_traversal")])
    assert plans and plans[0]["possible_followups"]
    assert all("NOT execute" in p["policy"] for p in plans)


def test_unverified_findings_not_chained():
    assert plan_chains([_f("ssrf_confirmed", verified=False)]) == []
