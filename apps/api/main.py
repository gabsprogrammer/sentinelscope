"""
SentinelScope - FastAPI REST API
Provides HTTP endpoints for scanning, reporting, and dashboard access.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel
from sqlmodel import select

from packages.common.allowlist import AllowlistManager
from packages.common.config import settings
from packages.common.database import init_db, get_session, DBScan, DBFinding, DBTarget
from packages.common.logging import get_logger
from packages.common.models import ScanResult
from packages.core.scanner import Scanner
from packages.core.target_intake import TargetIntakeError
from packages.reporting.generator import ReportGenerator

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    logger.info("🛡️ SentinelScope API starting...")
    init_db()
    settings.resolved_reports_dir.mkdir(parents=True, exist_ok=True)
    Path("data").mkdir(exist_ok=True)
    yield
    logger.info("SentinelScope API shutting down.")


app = FastAPI(
    title="SentinelScope API",
    description=(
        "Defensive security auditing and triage platform for authorized web applications. "
        "This tool performs only passive analysis on authorized targets."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.api_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Request / Response Models ───────────────────────────────────────
class TargetRequest(BaseModel):
    domain: str
    authorized: bool = True
    notes: str = ""

class URLScanRequest(BaseModel):
    url: str

class CodeScanRequest(BaseModel):
    path: str

class ScanSummary(BaseModel):
    id: str
    scan_type: str
    target: str
    status: str
    risk_score: float
    total_findings: int
    duration_seconds: float
    started_at: str

class DashboardSummary(BaseModel):
    total_scans: int
    total_findings: int
    avg_risk_score: float
    scans_by_type: dict[str, int]
    findings_by_severity: dict[str, int]
    recent_scans: list[ScanSummary]


# ─── Health ──────────────────────────────────────────────────────────
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "SentinelScope API",
        "version": "0.1.0",
        "disclaimer": "Defensive security tool for authorized targets only.",
    }


# ─── Targets ─────────────────────────────────────────────────────────
@app.post("/targets", tags=["Targets"])
async def add_target(request: TargetRequest):
    """Add a domain to the authorized targets list."""
    allowlist = AllowlistManager()
    success = allowlist.add_domain(request.domain)
    if not success:
        raise HTTPException(status_code=400, detail=f"Invalid domain: {request.domain}")

    with get_session() as session:
        existing = session.exec(
            select(DBTarget).where(DBTarget.domain == request.domain.lower())
        ).first()
        if not existing:
            target = DBTarget(
                domain=request.domain.lower(),
                authorized=request.authorized,
                notes=request.notes,
            )
            session.add(target)
            session.commit()

    return {"status": "ok", "domain": request.domain, "authorized": True}


@app.get("/targets", tags=["Targets"])
async def list_targets():
    """List all authorized target domains."""
    allowlist = AllowlistManager()
    return {"domains": allowlist.list_domains(), "count": allowlist.count}


# ─── Scans ───────────────────────────────────────────────────────────
@app.post("/scans/url", tags=["Scans"])
async def scan_url(request: URLScanRequest):
    """Start a URL scan on an authorized target."""
    scanner = Scanner()
    try:
        result = await scanner.scan_url(request.url)
    except TargetIntakeError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")

    # Generate reports
    reporter = ReportGenerator()
    report_paths = reporter.generate_all(result)

    return {
        "scan_id": result.id,
        "status": result.status.value,
        "risk_score": result.risk_score,
        "total_findings": result.total_findings,
        "findings_by_severity": result.findings_by_severity,
        "duration_seconds": result.duration_seconds,
        "reports": {k: str(v) for k, v in report_paths.items()},
    }


@app.post("/scans/code", tags=["Scans"])
async def scan_code(request: CodeScanRequest):
    """Start a SAST scan on local code."""
    scanner = Scanner()
    try:
        result = await scanner.scan_code(request.path)
    except TargetIntakeError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")

    reporter = ReportGenerator()
    report_paths = reporter.generate_all(result)

    return {
        "scan_id": result.id,
        "status": result.status.value,
        "risk_score": result.risk_score,
        "total_findings": result.total_findings,
        "findings_by_severity": result.findings_by_severity,
        "duration_seconds": result.duration_seconds,
        "reports": {k: str(v) for k, v in report_paths.items()},
    }


@app.get("/scans", tags=["Scans"])
async def list_scans(limit: int = 20):
    """List recent scans."""
    with get_session() as session:
        scans = session.exec(
            select(DBScan).order_by(DBScan.started_at.desc()).limit(limit)  # type: ignore
        ).all()
        return [
            ScanSummary(
                id=s.id,
                scan_type=s.scan_type,
                target=s.target_url or s.target_path or "",
                status=s.status,
                risk_score=s.risk_score,
                total_findings=s.total_findings,
                duration_seconds=s.duration_seconds,
                started_at=s.started_at.isoformat() if s.started_at else "",
            )
            for s in scans
        ]


@app.get("/scans/{scan_id}", tags=["Scans"])
async def get_scan(scan_id: str):
    """Get full scan results by ID."""
    with get_session() as session:
        scan = session.get(DBScan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        if scan.result_json:
            return json.loads(scan.result_json)
        return {"id": scan.id, "status": scan.status}


@app.get("/scans/{scan_id}/report", tags=["Scans"])
async def get_scan_report(scan_id: str, format: str = "html"):
    """Get the report for a scan."""
    reports_dir = settings.resolved_reports_dir
    ext_map = {"html": ".html", "json": ".json", "md": ".md", "markdown": ".md"}
    ext = ext_map.get(format, ".html")
    report_path = reports_dir / f"report_{scan_id[:8]}{ext}"

    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")

    if ext == ".html":
        return HTMLResponse(content=report_path.read_text(encoding="utf-8"))
    return FileResponse(str(report_path))


# ─── Findings ────────────────────────────────────────────────────────
@app.get("/findings", tags=["Findings"])
async def list_findings(
    scan_id: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    limit: int = 50,
):
    """List findings with optional filters."""
    with get_session() as session:
        query = select(DBFinding)
        if scan_id:
            query = query.where(DBFinding.scan_id == scan_id)
        if severity:
            query = query.where(DBFinding.severity == severity)
        if category:
            query = query.where(DBFinding.category == category)
        query = query.limit(limit)
        findings = session.exec(query).all()
        return [
            {
                "id": f.id,
                "scan_id": f.scan_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "location": f.location,
                "cwe": f.cwe,
                "owasp": f.owasp,
            }
            for f in findings
        ]


# ─── Dashboard ───────────────────────────────────────────────────────
@app.get("/dashboard/summary", tags=["Dashboard"])
async def dashboard_summary():
    """Get dashboard summary statistics."""
    with get_session() as session:
        scans = session.exec(select(DBScan)).all()
        findings = session.exec(select(DBFinding)).all()

        total_scans = len(scans)
        total_findings = len(findings)
        avg_score = sum(s.risk_score for s in scans) / max(1, total_scans)

        scans_by_type: dict[str, int] = {}
        for s in scans:
            scans_by_type[s.scan_type] = scans_by_type.get(s.scan_type, 0) + 1

        findings_by_severity: dict[str, int] = {}
        for f in findings:
            findings_by_severity[f.severity] = findings_by_severity.get(f.severity, 0) + 1

        recent = sorted(scans, key=lambda x: x.started_at or "", reverse=True)[:5]

        return DashboardSummary(
            total_scans=total_scans,
            total_findings=total_findings,
            avg_risk_score=round(avg_score, 1),
            scans_by_type=scans_by_type,
            findings_by_severity=findings_by_severity,
            recent_scans=[
                ScanSummary(
                    id=s.id,
                    scan_type=s.scan_type,
                    target=s.target_url or s.target_path or "",
                    status=s.status,
                    risk_score=s.risk_score,
                    total_findings=s.total_findings,
                    duration_seconds=s.duration_seconds,
                    started_at=s.started_at.isoformat() if s.started_at else "",
                )
                for s in recent
            ],
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=settings.api_host, port=settings.api_port)
