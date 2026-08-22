"""Exploit-chain planner — ADVISORY ONLY.

Maps confirmed findings to possible follow-up techniques and the module
that could verify each. Apollo never auto-executes chains; this produces a
plan for the operator to review.
"""

from __future__ import annotations

from dataclasses import dataclass

from apollo.core.models import Finding


@dataclass(frozen=True)
class ChainStep:
    from_type: str
    technique: str
    verifier_module: str | None
    requires_consent: str


CHAIN_GRAPH: dict[str, tuple[ChainStep, ...]] = {
    "path_traversal": (
        ChainStep("path_traversal", "Read application config for hardcoded secrets", "sensitive_files", "active_tests"),
        ChainStep("path_traversal", "Log-file poisoning toward RCE (verify log readability first)", None, "active_tests"),
    ),
    "lfi_php_filter": (
        ChainStep("lfi_php_filter", "Enumerate app source for debug endpoints", None, "active_tests"),
    ),
    "ssrf_confirmed": (
        ChainStep("ssrf_confirmed", "Internal service discovery on loopback ports", None, "active_tests"),
        ChainStep("ssrf_confirmed", "Cloud metadata credential exposure", "ssrf", "metadata_probes"),
    ),
    "valid_credential": (
        ChainStep("valid_credential", "Session replay across same-org apps (with authorization)", None, "auth_tests"),
    ),
    "boolean_blind_sql_injection": (
        ChainStep("boolean_blind_sql_injection", "DB version/user extraction (read-only)", "sqli", "data_extraction"),
    ),
    "time_based_sql_injection": (
        ChainStep("time_based_sql_injection", "Slow boolean oracle via conditional sleeps", None, "data_extraction"),
    ),
    "error_based_sql_injection": (
        ChainStep("error_based_sql_injection", "UNION extraction of version()/database() (read-only)", None, "data_extraction"),
    ),
}


def plan_chains(findings: list[Finding]) -> list[dict[str, object]]:
    plans: list[dict[str, object]] = []
    for f in findings:
        if not f.verified:
            continue
        steps = CHAIN_GRAPH.get(f.type, ())
        if not steps:
            continue
        plans.append(
            {
                "finding_id": f.id,
                "finding_title": f.title,
                "possible_followups": [
                    {
                        "technique": s.technique,
                        "verifier_module": s.verifier_module,
                        "requires_consent": s.requires_consent,
                    }
                    for s in steps
                ],
                "policy": "Apollo will NOT execute these automatically; operator decides.",
            }
        )
    return plans
