"""PoC generator: every verified finding gets a reproducible artifact.

Produces a curl command and a python-httpx snippet from the stored evidence.
No exploit payloads are invented — the exact probe that produced the
evidence is reproduced.
"""

from __future__ import annotations

import json
import shlex

from apollo.core.models import Evidence, Finding


def _curl_for(evidence: Evidence) -> str:
    method = evidence.request_method or "GET"
    url = evidence.request_url or ""
    parts = ["curl", "-skS", "-X", method]
    for key, value in (evidence.request_headers or {}).items():
        if key.lower() in ("host", "content-length"):
            continue
        parts += ["-H", f"{key}: {value}"]
    if evidence.request_body:
        parts += ["--data-raw", evidence.request_body]
    if "?" not in url and evidence.extra.get("query"):
        url = f"{url}?{evidence.extra['query']}"
    parts.append(url)
    return shlex.join(parts)


def _python_for(finding: Finding) -> str:
    evidence = finding.evidence
    params = {}
    if finding.param and finding.payload:
        params[finding.param] = finding.payload
    snippet = {
        "method": evidence.request_method or "GET",
        "url": evidence.request_url,
        "params": params,
    }
    body = (
        "import httpx\n"
        f"resp = httpx.request(\n{json.dumps(snippet, indent=4)},\n"
        "    verify=True,\n)\n"
        "print(resp.status_code, len(resp.text))\n"
    )
    return body


def generate_poc(finding: Finding) -> dict[str, str] | None:
    if not finding.verified:
        return None
    return {
        "curl": _curl_for(finding.evidence),
        "python": _python_for(finding),
        "note": "Reproduce against an authorized instance only.",
    }


def attach_pocs(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        poc = generate_poc(f)
        if poc:
            f.evidence.extra["poc"] = poc
    return findings
