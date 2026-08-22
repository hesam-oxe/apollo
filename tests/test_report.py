import json

from apollo.core.models import Evidence, Finding, Severity
from apollo.core.safeio import SafeWriter
from apollo.reporting.generator import ReportGenerator
from apollo.reporting.poc import generate_poc


def _finding_with_evil_payload() -> Finding:
    evil_url = "https://target.example/?q=<script>alert('XSS')</script>"
    return Finding(
        module="xss",
        title="Reflected XSS in parameter 'q'",
        type="xss_reflected",
        severity=Severity.HIGH,
        url=evil_url,
        param="q",
        payload="<img src=x onerror=alert(1)>",
        description="Marker <script>alert(1)</script> reflected raw.",
        verified=True,
        evidence=Evidence(
            request_method="GET",
            request_url=evil_url,
            response_status=200,
            response_excerpt="<div><img src=x onerror=alert(1)></div>",
        ),
    )


def test_report_escapes_malicious_finding_data(tmp_path):
    w = SafeWriter(tmp_path / "out")
    findings = [_finding_with_evil_payload()]
    paths = ReportGenerator(w).generate_all(findings, _summary())
    html = open(paths["html"], encoding="utf-8").read()
    assert "<script>alert('XSS')</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html


def test_json_and_sarif_written(tmp_path):
    w = SafeWriter(tmp_path / "out")
    paths = ReportGenerator(w).generate_all([_finding_with_evil_payload()], _summary())
    data = json.loads(open(paths["json"], encoding="utf-8").read())
    sarif = json.loads(open(paths["sarif"], encoding="utf-8").read())
    assert data["findings"][0]["verified"] is True
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["level"] == "error"


def test_unverified_findings_get_no_poc():
    f = _finding_with_evil_payload()
    f.verified = False
    assert generate_poc(f) is None


def _summary():
    from apollo.core.models import ScanSummary

    s = ScanSummary(target="https://target.example", started_at="2026-01-01T00:00:00Z")
    s.finalize([_finding_with_evil_payload()])
    return s
