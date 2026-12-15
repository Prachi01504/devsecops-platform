"""SQLAlchemy ORM models for projects, scans, and findings."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from backend.database import Base


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


class Project(Base):
    """Represents a scanned codebase (uploaded ZIP or public Git repository)."""

    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False, index=True)
    source_type = Column(String(50), nullable=False)  # "zip" or "git"
    source_url = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    scans = relationship("Scan", back_populates="project", cascade="all, delete-orphan")


class Scan(Base):
    """Represents one execution of the audit engine on a project."""

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    status = Column(String(50), default="COMPLETED", nullable=False)
    score = Column(Integer, default=100, nullable=False)
    gate_status = Column(String(20), nullable=False)  # PASS, WARNING, BLOCK
    gate_reason = Column(Text, nullable=False)
    summary = Column(Text, nullable=False)
    total_findings = Column(Integer, default=0, nullable=False)
    critical = Column(Integer, default=0, nullable=False)
    high = Column(Integer, default=0, nullable=False)
    medium = Column(Integer, default=0, nullable=False)
    low = Column(Integer, default=0, nullable=False)
    info = Column(Integer, default=0, nullable=False)
    duration_sec = Column(Float, default=0.0, nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)

    project = relationship("Project", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    """Represents a single security, dependency, or quality issue found in a scan."""

    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False, index=True)
    rule_id = Column(String(50), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    category = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    file_path = Column(String(500), nullable=False)
    line_no = Column(Integer, default=1, nullable=False)
    snippet = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    risk_priority = Column(String(100), nullable=False)
    fix_suggestion = Column(Text, nullable=False)
    secure_example = Column(Text, nullable=False)
    ai_generated = Column(Boolean, default=False, nullable=False)

    scan = relationship("Scan", back_populates="findings")
