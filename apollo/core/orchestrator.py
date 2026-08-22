"""Scan orchestrator: wires scope, consent, client, modules and reporting."""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlparse

import apollo
from apollo.core.consent import Capability, ConsentManager
from apollo.core.http import HttpClient
from apollo.core.logging import get_logger, setup_logging
from apollo.core.models import Finding, ScanSummary, Severity
from apollo.core.safeio import SafeWriter
from apollo.core.scope import Scope, validate_target_url
from apollo.modules import (
    authcheck,
    cmdi,
    headers,
    lfi,
    open_redirect,
    recon,
    sensitive,
    sqli,
    ssrf,
    tls,
    xss,
)
from apollo.modules.crawler import SmartCrawler
from apollo.reporting.generator import ReportGenerator

log = get_logger("orchestrator")

MODULES = [
    recon.ReconModule(),
    headers.HeadersModule(),
    tls.TLSModule(),
    sensitive.SensitiveFilesModule(),
    open_redirect.OpenRedirectModule(),
    cmdi.CMDIModule(),
    lfi.LFIModule(),
    ssrf.SSRFModule(),
    xss.XSSModule(),
    sqli.SQLiModule(),
    authcheck.CredentialReuseModule(),
]

PASSIVE_MODULES = [m for m in MODULES if "passive" in m.tags]


def module_registry() -> dict[str, object]:
    return {m.name: m for m in MODULES}


class ApolloScan:
    def __init__(self, options: dict) -> None:
        self.options = options
        self.logger = setup_logging(
            level=str(options.get("log_level", "INFO")),
        )

    async def run(self) -> tuple[list[Finding], ScanSummary]:
        target = validate_target_url(str(self.options["target"]))
        scope_entries = list(self.options.get("scope", []) or [])
        scope = Scope.from_strings(scope_entries or [])
        scope.add_target(target)
        if self.options.get("allow_protected_hosts"):
            scope.allow_protected_hosts = True

        interactive = not bool(self.options.get("non_interactive"))
        granted = {
            cap
            for cap in (
                Capability.ACTIVE_TESTS,
                Capability.AUTH_TESTS,
                Capability.DATA_EXTRACTION,
                Capability.EXTERNAL_TOOLS,
                Capability.METADATA_PROBES,
            )
            if self.options.get(_flag_for(cap))
        }
        consent = ConsentManager(granted=granted, interactive=interactive)

        ci_mode = bool(self.options.get("ci"))
        if ci_mode:
            log.info("CI mode: only passive/CI-safe modules will run.")

        host = urlparse(target).hostname or "target"
        out_root = str(self.options.get("output_dir") or f"apollo_results/{host}")
        writer = SafeWriter(out_root)

        started_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        summary = ScanSummary(target=target, started_at=started_iso)
        findings: list[Finding] = []
        seen_keys: set[str] = set()

        async with HttpClient(
            scope,
            timeout=float(self.options.get("timeout", 15.0)),
            verify_tls=not bool(self.options.get("insecure_tls")),
            max_concurrency=int(self.options.get("concurrency", 20)),
            rate_per_host=float(self.options.get("rate", 10.0)),
        ) as client:
            crawl_result = None
            try:
                crawler = SmartCrawler(client, scope, max_pages=int(self.options.get("max_pages", 40)))
                crawl_result = await crawler.crawl(target)
                log.info(
                    "crawl: %d pages, %d params, %d forms",
                    len(crawl_result.pages), len(crawl_result.params), len(crawl_result.forms),
                )
            except Exception as exc:  # noqa: BLE001
                log.error("crawler failed (%s); continuing with root URL only", exc.__class__.__name__)

            for module in MODULES:
                if ci_mode and "ci" not in module.tags:
                    summary.modules_skipped.append(
                        {"module": module.name, "reason": "ci mode: active module skipped"}
                    )
                    continue
                missing = [cap.value for cap in module.requires if not consent.granted(cap)]
                if missing:
                    summary.modules_skipped.append(
                        {"module": module.name, "reason": f"capability not granted: {','.join(missing)}"}
                    )
                    continue
                ctx = _make_ctx(client, target, scope, consent, writer, crawl_result, self.options)
                log.info("▶ module %s (%s)", module.name, ",".join(module.tags))
                t0 = time.monotonic()
                count_before = len(findings)
                try:
                    async for finding in module.run(ctx):
                        if isinstance(finding, Finding):
                            findings.append(finding)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 — one broken module must not kill the scan
                    log.exception("module %s failed: %s", module.name, exc.__class__.__name__)
                log.info(
                    "◀ module %s done in %.1fs (%d new)",
                    module.name, time.monotonic() - t0, len(findings) - count_before,
                )
                summary.modules_run.append(module.name)
            summary.requests_sent = client.stats.sent

        deduped: list[Finding] = []
        for f in sorted(findings, key=lambda x: Severity(x.severity).value):
            if f.dedup_key in seen_keys:
                continue
            seen_keys.add(f.dedup_key)
            deduped.append(f)

        summary.notes.append(f"modules run: {', '.join(summary.modules_run)}")
        if summary.modules_skipped:
            summary.notes.append("skipped: " + "; ".join(f"{s['module']} ({s['reason']})" for s in summary.modules_skipped))

        summary.finalize(deduped)
        report_paths = ReportGenerator(writer).generate_all(
            deduped,
            summary,
            encrypt_passphrase=self.options.get("encrypt_passphrase"),
        )
        log.info("reports written: %s", ", ".join(report_paths.values()))
        log.info(
            "done: %d findings | exit code %d",
            len(deduped), summary.exit_code,
        )
        return deduped, summary


def _flag_for(cap: Capability) -> str:
    return {
        Capability.ACTIVE_TESTS: "allow_active_tests",
        Capability.AUTH_TESTS: "allow_auth_tests",
        Capability.DATA_EXTRACTION: "allow_data_extraction",
        Capability.EXTERNAL_TOOLS: "allow_external_tools",
        Capability.METADATA_PROBES: "allow_metadata_probes",
    }[cap]


def _make_ctx(client, target, scope, consent, writer, crawl_result, options: dict):
    from apollo.modules.base import ModuleContext

    config = dict(options.get("module_config", {}) or {})
    if options.get("creds_spec"):
        config["creds_spec"] = str(options["creds_spec"])
    return ModuleContext(
        client=client,
        target=target,
        scope=scope,
        consent=consent,
        writer=writer,
        crawl=crawl_result,
        config=config,
    )
