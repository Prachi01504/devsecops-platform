"""Main FastAPI application with API routes, persistence, and static frontend."""

from contextlib import asynccontextmanager
import os
import shutil
import tempfile
import time
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.ai_service import enrich_findings, summarize_scan
from backend.config import settings
from backend.database import get_db, init_db
from backend.git_service import clone_public_repo, extract_zip_safely
from backend.models import Finding, Project, Scan
from backend.report_service import build_html_report, build_json_report
from backend.scanner.engine import scan_directory
from backend.schemas import (
    CategoryCount,
    FindingOut,
    HealthOut,
    RepoScanRequest,
    ScanDetailOut,
    ScanOut,
    StatsOut,
    TrendPoint,
)
from backend.security_gate import evaluate_security_gate

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database tables on startup."""
    init_db()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="Simple Shift-Left DevSecOps & Automated Code Auditing Platform",
    version="1.0.0",
    lifespan=lifespan,
)


def _scan_to_out(scan: Scan) -> ScanOut:
    """Convert a Scan ORM instance into a ScanOut Pydantic schema."""
    return ScanOut(
        id=scan.id,
        project_id=scan.project_id,
        project_name=scan.project.name if scan.project else "Unknown",
        source_type=scan.project.source_type if scan.project else "",
        source_url=scan.project.source_url if scan.project else None,
        status=scan.status,
        score=scan.score,
        gate_status=scan.gate_status,
        gate_reason=scan.gate_reason,
        summary=scan.summary,
        total_findings=scan.total_findings,
        critical=scan.critical,
        high=scan.high,
        medium=scan.medium,
        low=scan.low,
        info=scan.info,
        duration_sec=scan.duration_sec,
        created_at=scan.created_at,
    )


def _execute_and_save_scan(
    db: Session,
    project_name: str,
    source_type: str,
    source_url: Optional[str],
    target_dir: str,
) -> ScanDetailOut:
    """Run the audit engine, AI enrichment, and gate, then persist results in SQLite."""
    start = time.monotonic()
    raw_findings = scan_directory(target_dir)
    gate_result = evaluate_security_gate(raw_findings)
    enriched = enrich_findings(raw_findings)
    summary = summarize_scan(enriched, gate_result)
    duration = round(time.monotonic() - start, 2)

    project = Project(name=project_name, source_type=source_type, source_url=source_url)
    db.add(project)
    db.flush()

    counts = gate_result["counts"]
    scan = Scan(
        project_id=project.id,
        status="COMPLETED",
        score=gate_result["score"],
        gate_status=gate_result["status"],
        gate_reason=gate_result["reason"],
        summary=summary,
        total_findings=len(enriched),
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
        info=counts["INFO"],
        duration_sec=duration,
    )
    db.add(scan)
    db.flush()

    finding_rows: List[Finding] = []
    for item in enriched:
        row = Finding(
            scan_id=scan.id,
            rule_id=item["rule_id"],
            title=item["title"],
            category=item["category"],
            severity=item["severity"],
            file_path=item["file_path"],
            line_no=item["line_no"],
            snippet=item["snippet"],
            explanation=item["explanation"],
            risk_priority=item["risk_priority"],
            fix_suggestion=item["fix_suggestion"],
            secure_example=item["secure_code_example"],
            ai_generated=bool(item.get("ai_generated", False)),
        )
        db.add(row)
        finding_rows.append(row)

    db.commit()
    db.refresh(scan)

    base = _scan_to_out(scan)
    return ScanDetailOut(
        **base.model_dump(),
        findings=[FindingOut.model_validate(r) for r in finding_rows],
    )


@app.get("/api/health", response_model=HealthOut, tags=["System"])
def health_check() -> HealthOut:
    """Return service health status for monitoring and readiness checks."""
    return HealthOut(status="ok", app=settings.APP_NAME)


@app.post("/api/scans/upload", response_model=ScanDetailOut, tags=["Scans"])
async def scan_uploaded_zip(
    file: UploadFile = File(...),
    project_name: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
) -> ScanDetailOut:
    """Accept a .zip project archive, scan it safely, and store results."""
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip files are supported.")

    zip_bytes = await file.read()
    clean_name = (project_name or "").strip() or os.path.splitext(filename)[0]
    temp_dir = tempfile.mkdtemp(prefix="devsec_zip_")

    try:
        extract_zip_safely(zip_bytes, temp_dir)
        return _execute_and_save_scan(db, clean_name, "zip", None, temp_dir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=408, detail=str(exc)) from exc
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.post("/api/scans/repo", response_model=ScanDetailOut, tags=["Scans"])
def scan_git_repo(
    payload: RepoScanRequest,
    db: Session = Depends(get_db),
) -> ScanDetailOut:
    """Clone a public HTTPS Git repository into a temporary folder and scan it."""
    url = payload.repo_url.strip()
    derived_name = url.rstrip("/").split("/")[-1].removesuffix(".git") or "git-project"
    clean_name = (payload.project_name or "").strip() or derived_name
    temp_dir = tempfile.mkdtemp(prefix="devsec_git_")

    try:
        clone_public_repo(url, temp_dir)
        return _execute_and_save_scan(db, clean_name, "git", url, temp_dir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=408, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.get("/api/scans", response_model=List[ScanOut], tags=["Scans"])
def list_scans(
    project: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[ScanOut]:
    """List all scans ordered newest first, optionally filtered by project name."""
    query = db.query(Scan).join(Project)
    if project and project.strip():
        query = query.filter(Project.name.ilike(f"%{project.strip()}%"))
    scans = query.order_by(Scan.created_at.desc(), Scan.id.desc()).all()
    return [_scan_to_out(s) for s in scans]


@app.get("/api/scans/{scan_id}", response_model=ScanDetailOut, tags=["Scans"])
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanDetailOut:
    """Get full details and findings for a specific scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    base = _scan_to_out(scan)
    return ScanDetailOut(
        **base.model_dump(),
        findings=[FindingOut.model_validate(f) for f in scan.findings],
    )


@app.delete("/api/scans/{scan_id}", tags=["Scans"])
def delete_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Delete a scan and all associated findings."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    db.delete(scan)
    db.commit()
    return {"deleted": True, "scan_id": scan_id}


@app.get("/api/scans/{scan_id}/findings", response_model=List[FindingOut], tags=["Scans"])
def get_scan_findings(
    scan_id: int,
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> List[FindingOut]:
    """List findings for a scan with optional severity and category filters."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    query = db.query(Finding).filter(Finding.scan_id == scan_id)
    if severity and severity.strip():
        query = query.filter(Finding.severity == severity.strip().upper())
    if category and category.strip():
        query = query.filter(Finding.category == category.strip())
    return [FindingOut.model_validate(f) for f in query.all()]


@app.get("/api/scans/{scan_id}/report.json", tags=["Reports"])
def download_json_report(scan_id: int, db: Session = Depends(get_db)) -> JSONResponse:
    """Download the scan report as a JSON attachment."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    report_data = build_json_report(scan, scan.findings)
    return JSONResponse(
        content=report_data,
        headers={"Content-Disposition": f'attachment; filename="security-report-{scan_id}.json"'},
    )


@app.get("/api/scans/{scan_id}/report.html", tags=["Reports"])
def download_html_report(scan_id: int, db: Session = Depends(get_db)) -> HTMLResponse:
    """Download the scan report as a standalone HTML attachment."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    html_content = build_html_report(scan, scan.findings)
    return HTMLResponse(
        content=html_content,
        headers={"Content-Disposition": f'attachment; filename="security-report-{scan_id}.html"'},
    )


@app.get("/api/stats", response_model=StatsOut, tags=["Dashboard"])
def get_dashboard_stats(db: Session = Depends(get_db)) -> StatsOut:
    """Aggregate summary metrics and chart datasets for the dashboard."""
    scans = db.query(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()).all()
    total_scans = len(scans)
    total_findings = sum(s.total_findings for s in scans)
    critical_count = sum(s.critical for s in scans)
    blocked_builds = sum(1 for s in scans if s.gate_status == "BLOCK")

    severity_counts = {
        "CRITICAL": sum(s.critical for s in scans),
        "HIGH": sum(s.high for s in scans),
        "MEDIUM": sum(s.medium for s in scans),
        "LOW": sum(s.low for s in scans),
        "INFO": sum(s.info for s in scans),
    }

    # Last 10 scans in chronological order for score trend chart
    trend_scans = list(reversed(scans[:10]))
    trend = [
        TrendPoint(
            scan_id=s.id,
            label=f"#{s.id} {(s.project.name if s.project else '')[:12]}",
            score=s.score,
            gate_status=s.gate_status,
        )
        for s in trend_scans
    ]

    cat_rows = (
        db.query(Finding.category, func.count(Finding.id).label("cnt"))
        .group_by(Finding.category)
        .order_by(func.count(Finding.id).desc())
        .limit(5)
        .all()
    )
    top_categories = [CategoryCount(category=row[0], count=row[1]) for row in cat_rows]
    recent_scans = [_scan_to_out(s) for s in scans[:5]]

    return StatsOut(
        total_scans=total_scans,
        total_findings=total_findings,
        critical_count=critical_count,
        blocked_builds=blocked_builds,
        severity_counts=severity_counts,
        trend=trend,
        top_categories=top_categories,
        recent_scans=recent_scans,
    )


if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
