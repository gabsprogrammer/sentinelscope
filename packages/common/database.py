"""
SentinelScope - Database Models and Engine
SQLModel-based ORM for persisting scans, findings, and targets.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, SQLModel, create_engine, Session, select

from packages.common.config import settings


# ─── Database Table Models ───────────────────────────────────────────
class DBTarget(SQLModel, table=True):
    """Authorized target record."""

    __tablename__ = "targets"

    id: int | None = Field(default=None, primary_key=True)
    domain: str = Field(index=True, unique=True)
    authorized: bool = Field(default=True)
    notes: str = Field(default="")
    added_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DBScan(SQLModel, table=True):
    """Scan execution record."""

    __tablename__ = "scans"

    id: str = Field(primary_key=True)
    scan_type: str  # "url" or "code"
    target_url: str | None = None
    target_path: str | None = None
    domain: str | None = None
    status: str = "pending"
    risk_score: float = 0.0
    total_findings: int = 0
    findings_by_severity: str = "{}"  # JSON string
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    result_json: str | None = None  # Full ScanResult as JSON


class DBFinding(SQLModel, table=True):
    """Individual finding record."""

    __tablename__ = "findings"

    id: str = Field(primary_key=True)
    scan_id: str = Field(index=True)
    title: str
    description: str
    evidence: str = ""
    location: str = ""
    severity: str = "info"
    confidence: str = "medium"
    category: str = "configuration"
    recommendation: str = ""
    cwe: str | None = None
    owasp: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ─── Engine & Session ────────────────────────────────────────────────
_engine = None


def get_engine():
    """Get or create the SQLModel engine."""
    global _engine
    if _engine is None:
        db_url = settings.resolved_database_url
        connect_args = {}
        if db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
        _engine = create_engine(db_url, echo=settings.debug, connect_args=connect_args)
    return _engine


def init_db() -> None:
    """Create all database tables if they don't exist."""
    engine = get_engine()
    SQLModel.metadata.create_all(engine)


def get_session() -> Session:
    """Get a new database session."""
    return Session(get_engine())
