"""REST API (optional dependency: pip install apollo-pentest[api]).

Endpoints:
  POST /api/scans            start a scan (JSON body mirrors CLI options)
  GET  /api/scans            list scans
  GET  /api/scans/{id}       scan summary
  GET  /api/scans/{id}/findings   findings JSON

Safety: API-driven scans are always non-interactive; capabilities must be
granted explicitly in the request payload. Destructive categories do not
exist anywhere in Apollo.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from apollo.core.logging import get_logger

log = get_logger("api")


def create_app() -> Any:
    try:
        from fastapi import FastAPI, HTTPException
        from pydantic import BaseModel, Field
    except ImportError as exc:
        raise SystemExit(
            "fastapi/uvicorn not installed. Run: pip install 'apollo-pentest[api]'"
        ) from exc

    from apollo.core.models import Finding, ScanSummary
    from apollo.core.orchestrator import ApolloScan

    app = FastAPI(title="Apollo API", version="1.0.0")
    _scans: dict[str, dict[str, Any]] = {}

    class ScanRequest(BaseModel):
        target: str
        scope: list[str] = Field(default_factory=list)
        allow_active_tests: bool = False
        allow_auth_tests: bool = False
        allow_data_extraction: bool = False
        allow_metadata_probes: bool = False
        ci: bool = True
        max_pages: int = 20
        rate: float = 5.0

    def _record(scan_id: str) -> dict[str, Any]:
        return _scans.setdefault(scan_id, {"status": "queued", "summary": None, "findings": []})

    async def _execute(scan_id: str, options: dict) -> None:
        record = _record(scan_id)
        record["status"] = "running"
        try:
            findings: list[Finding]
            summary: ScanSummary
            findings, summary = await ApolloScan(options).run()
            record["status"] = "completed"
            record["summary"] = summary.to_json()
            record["findings"] = [f.to_dict() for f in findings]
        except Exception as exc:  # noqa: BLE001
            log.exception("scan %s failed", scan_id)
            record["status"] = "failed"
            record["error"] = str(exc)

    @app.post("/api/scans")
    async def start_scan(req: ScanRequest) -> dict:
        scan_id = uuid.uuid4().hex[:12]
        options = {
            "target": req.target,
            "scope": req.scope,
            "ci": req.ci,
            "max_pages": req.max_pages,
            "rate": req.rate,
            "non_interactive": True,
            "allow_active_tests": req.allow_active_tests,
            "allow_auth_tests": req.allow_auth_tests,
            "allow_data_extraction": req.allow_data_extraction,
            "allow_metadata_probes": req.allow_metadata_probes,
        }
        _record(scan_id)
        record = _scans[scan_id]
        record["task"] = asyncio.get_running_loop().create_task(_execute(scan_id, options))
        return {"id": scan_id, "status": "queued"}

    @app.get("/api/scans")
    async def list_scans() -> list[dict]:
        return [{"id": sid, "status": rec["status"]} for sid, rec in _scans.items()]

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict:
        if scan_id not in _scans:
            raise HTTPException(status_code=404, detail="unknown scan id")
        return {"id": scan_id, **{k: v for k, v in _scans[scan_id].items() if k != "findings"}}

    @app.get("/api/scans/{scan_id}/findings")
    async def get_findings(scan_id: str) -> list[dict]:
        if scan_id not in _scans:
            raise HTTPException(status_code=404, detail="unknown scan id")
        return _scans[scan_id]["findings"]

    return app


def run_server(host: str, port: int) -> None:
    try:
        import uvicorn
    except ImportError as exc:
        raise SystemExit("uvicorn not installed: pip install 'apollo-pentest[api]'") from exc
    uvicorn.run(create_app(), host=host, port=port)


app = None


def get_app() -> Any:
    global app
    if app is None:
        app = create_app()
    return app


if __name__ == "__main__":
    run_server("127.0.0.1", 8400)
