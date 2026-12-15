"""Pydantic schemas for request validation and API responses."""

from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, ConfigDict


class RepoScanRequest(BaseModel):
    """Request payload for scanning a public Git repository."""

    repo_url: str
    project_name: Optional[str] = None


class FindingOut(BaseModel):
    """Serialized security finding returned to the UI and API clients."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    rule_id: str
    title: str
    category: str
    severity: str
    file_path: str
    line_no: int
    snippet: str
    explanation: str
    risk_priority: str
    fix_suggestion: str
    secure_example: str
    ai_generated: bool


class ScanOut(BaseModel):
    """Summary of a single scan with project metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    project_name: str = ""
    source_type: str = ""
    source_url: Optional[str] = None
    status: str
    score: int
    gate_status: str
    gate_reason: str
    summary: str
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    duration_sec: float
    created_at: datetime


class ScanDetailOut(ScanOut):
    """Full scan details including all discovered findings."""

    findings: List[FindingOut] = []


class CategoryCount(BaseModel):
    """Aggregated finding count per category for dashboard bar chart."""

    category: str
    count: int


class TrendPoint(BaseModel):
    """Score trend data point for dashboard line chart."""

    scan_id: int
    label: str
    score: int
    gate_status: str


class StatsOut(BaseModel):
    """Dashboard summary metrics and chart datasets."""

    total_scans: int
    total_findings: int
    critical_count: int
    blocked_builds: int
    severity_counts: Dict[str, int]
    trend: List[TrendPoint]
    top_categories: List[CategoryCount]
    recent_scans: List[ScanOut]


class HealthOut(BaseModel):
    """Health check response."""

    status: str
    app: str
