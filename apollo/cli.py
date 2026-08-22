"""Apollo CLI.

Exit codes:
  0 — no medium-or-worse findings
  1 — medium severity findings present
  2 — high or critical findings present
  3 — runtime error
  4 — usage/configuration error
"""

from __future__ import annotations

import argparse
import asyncio
import sys

import apollo
from apollo.core.banner import print_banner
from apollo.core.logging import get_logger

log = get_logger("cli")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apollo",
        description=f"Apollo v{apollo.__version__} — {apollo.__tagline_en__} ({apollo.__tagline_fa__})",
    )
    sub = parser.add_subparsers(dest="command")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--scope", action="append", default=[],
                       help="Additional allowed host patterns (*.example.com). Target is always in scope.")
        p.add_argument("--output-dir", help="Output directory (default: apollo_results/<host>)")
        p.add_argument("--timeout", type=float, default=15.0)
        p.add_argument("--concurrency", type=int, default=20)
        p.add_argument("--rate", type=float, default=10.0, help="Requests/second per host")
        p.add_argument("--max-pages", type=int, default=40)
        p.add_argument("--insecure-tls", action="store_true",
                       help="Disable TLS verification (NOT recommended; logged loudly)")
        p.add_argument("--non-interactive", action="store_true",
                       help="Never prompt; ungranted capabilities are skipped")
        p.add_argument("--log-level", default="INFO")

    consent_g = lambda p: (
        p.add_argument("--allow-active-tests", action="store_true"),
        p.add_argument("--allow-auth-tests", action="store_true"),
        p.add_argument("--allow-data-extraction", action="store_true"),
        p.add_argument("--allow-external-tools", action="store_true"),
        p.add_argument("--allow-metadata-probes", action="store_true"),
    )

    scan = sub.add_parser("scan", help="Full scan: crawl + all modules")
    scan.add_argument("target", help="Target URL, e.g. https://app.example.com")
    common(scan)
    consent_g(scan)
    scan.add_argument("--ci", action="store_true", help="CI mode: passive checks only, SARIF output")
    scan.add_argument("--creds", default="", help="user:pass pairs to test on found logins (requires --allow-auth-tests)")
    scan.add_argument("--encrypt-passphrase", default=None,
                      help="Passphrase to encrypt the JSON report (PBKDF2+Fernet)")

    crawl = sub.add_parser("crawl", help="Crawl only; print discovered surface as JSON")
    crawl.add_argument("target")
    common(crawl)

    sub.add_parser("modules", help="List available modules and their requirements")

    doctor = sub.add_parser("doctor", help="Environment/self-check")
    sub.add_parser("version", help="Print version")

    serve = sub.add_parser("serve", help="Start the REST API server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8400)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv if argv is not None else sys.argv[1:])
    print_banner()

    if not getattr(args, "command", None):
        print("Use 'apollo --help' for usage.")
        return 4

    try:
        if args.command == "version":
            print(f"apollo {apollo.__version__} by {apollo.__author__}")
            return 0

        if args.command == "modules":
            from apollo.core.orchestrator import MODULES

            for m in MODULES:
                reqs = ",".join(m.requires) or "-"
                print(f"{m.name:18} [{','.join(m.tags):16}] requires: {reqs:20} {m.description}")
            return 0

        if args.command == "crawl":
            return asyncio.run(_crawl_only(args))

        if args.command == "doctor":
            return _doctor()

        if args.command == "serve":
            from apollo.api.server import run_server

            run_server(args.host, args.port)
            return 0

        if args.command == "scan":
            from apollo.core.orchestrator import ApolloScan

            options = {
                "target": args.target,
                "scope": list(args.scope),
                "output_dir": args.output_dir,
                "timeout": args.timeout,
                "concurrency": args.concurrency,
                "rate": args.rate,
                "max_pages": args.max_pages,
                "insecure_tls": args.insecure_tls,
                "non_interactive": args.non_interactive,
                "log_level": args.log_level,
                "ci": args.ci,
                "creds_spec": args.creds,
                "encrypt_passphrase": args.encrypt_passphrase,
                "allow_active_tests": args.allow_active_tests,
                "allow_auth_tests": args.allow_auth_tests,
                "allow_data_extraction": args.allow_data_extraction,
                "allow_external_tools": args.allow_external_tools,
                "allow_metadata_probes": args.allow_metadata_probes,
            }
            findings, summary = asyncio.run(ApolloScan(options).run())
            print(summary.to_json())
            return summary.exit_code
        return 4
    except KeyboardInterrupt:
        print("\nInterrupted — no partial results were fabricated; rerun to complete a scan.")
        return 130
    except Exception as exc:  # noqa: BLE001
        log.exception("fatal: %s", exc.__class__.__name__)
        return 3


async def _crawl_only(args) -> int:
    from urllib.parse import urlparse

    from apollo.core.http import HttpClient
    from apollo.core.scope import Scope, validate_target_url
    from apollo.modules.crawler import SmartCrawler

    target = validate_target_url(args.target)
    scope = Scope.from_strings(list(args.scope))
    scope.add_target(target)
    async with HttpClient(scope, timeout=args.timeout) as client:
        crawler = SmartCrawler(client, scope, max_pages=args.max_pages)
        result = await crawler.crawl(target)
    payload = {
        "pages": result.pages,
        "forms": [vars(f) for f in result.forms],
        "params": [vars(p) for p in result.params],
        "api_endpoints": result.api_endpoints,
        "technologies": result.technologies,
    }
    import json

    print(json.dumps(payload, indent=2, default=str))
    return 0


def _doctor() -> int:
    ok = True
    for name in ("httpx", "jinja2", "bs4"):
        try:
            __import__(name)
            print(f"[ok] {name}")
        except ImportError:
            ok = False
            print(f"[missing] {name}")
    try:
        import fastapi  # noqa: F401

        print("[ok] fastapi (REST API available)")
    except ImportError:
        print("[opt] fastapi not installed — 'apollo serve' unavailable (pip install apollo-pentest[api])")
    try:
        import rich  # noqa: F401

        print("[ok] rich")
    except ImportError:
        print("[opt] rich not installed — plain console output")
    print("safety core: scope-enforced client, consent manager, safe writer — present")
    return 0 if ok else 3


if __name__ == "__main__":
    raise SystemExit(main())
