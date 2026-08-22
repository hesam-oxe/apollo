"""Unified report generator.

* HTML via Jinja2 with autoescape FORCED ON (fixes stored-XSS-in-report).
  No CDN scripts: fully self-contained, so report contents never leave the
  analyst's machine.
* JSON (findings + summary) and SARIF 2.1.0 for CI pipelines.
* Optional passphrase encryption of the JSON export (PBKDF2HMAC + Fernet).
"""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from apollo.core.crypto import encrypt_json
from apollo.core.models import Finding, ScanSummary, SEVERITY_TO_SARIF, Severity
from apollo.core.safeio import SafeWriter
from apollo.reporting.chains import plan_chains
from apollo.reporting.poc import attach_pocs

import apollo

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(("html", "xml", "j2")),
        trim_blocks=True,
        lstrip_blocks=True,
    )


class ReportGenerator:
    def __init__(self, writer: SafeWriter):
        self.writer = writer

    def generate_all(
        self,
        findings: list[Finding],
        summary: ScanSummary,
        *,
        encrypt_passphrase: str | None = None,
    ) -> dict[str, str]:
        attach_pocs(findings)
        paths: dict[str, str] = {}
        paths["html"] = self._write_html(findings, summary)
        paths["json"] = self._write_json(findings, summary, encrypt_passphrase)
        paths["sarif"] = self._write_sarif(findings, summary)
        return paths

    def _write_html(self, findings: list[Finding], summary: ScanSummary) -> str:
        template = _env().get_template("report.html.j2")
        html = template.render(
            version=apollo.__version__,
            author=apollo.__author__,
            tagline=apollo.__tagline_fa__,
            summary=summary,
            findings=findings,
            chains=plan_chains(findings),
            severity_order=["critical", "high", "medium", "low", "info"],
        )
        path = self.writer.write_text("report.html", html)
        return str(path)

    def _write_json(
        self,
        findings: list[Finding],
        summary: ScanSummary,
        encrypt_passphrase: str | None,
    ) -> str:
        payload = {
            "tool": {"name": "Apollo", "version": apollo.__version__, "author": apollo.__author__},
            "summary": json.loads(summary.to_json()),
            "findings": [f.to_dict() for f in findings],
        }
        if encrypt_passphrase:
            path = self.writer.write_text(
                "findings.json.enc", encrypt_json(payload, encrypt_passphrase) + "\n"
            )
        else:
            path = self.writer.write_text(
                "findings.json", json.dumps(payload, indent=2, default=str)
            )
        return str(path)

    def _write_sarif(self, findings: list[Finding], summary: ScanSummary) -> str:
        rules, results, rule_index = [], [], {}
        for f in findings:
            if f.type not in rule_index:
                rule_index[f.type] = f"APL{len(rule_index):03d}"
                rules.append(
                    {
                        "id": rule_index[f.type],
                        "name": f.type,
                        "shortDescription": {"text": f.title},
                        "properties": {"tags": ["security", f"apollo.{f.module}"]},
                    }
                )
            results.append(
                {
                    "ruleId": rule_index[f.type],
                    "level": SEVERITY_TO_SARIF.get(f.severity, "note"),
                    "message": {
                        "text": (
                            f"{f.title} — {f.description} "
                            f"(verified={f.verified}, confidence={f.confidence:.0%})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.url},
                            }
                        }
                    ],
                    "properties": {
                        "severity": f.severity.value,
                        "param": f.param,
                        "verified": f.verified,
                    },
                }
            )
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Apollo",
                            "version": apollo.__version__,
                            "informationUri": "https://example.invalid/apollo",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
        path = self.writer.write_text("findings.sarif", json.dumps(sarif, indent=2))
        return str(path)
