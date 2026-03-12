"""
SentinelScope - Domain Models
Core data models used across all modules.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


# ─── Enums ───────────────────────────────────────────────────────────
class ScanType(str, Enum):
    URL = "url"
    CODE = "code"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    CERTAIN = "certain"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingCategory(str, Enum):
    CONFIGURATION = "configuration"
    EXPOSURE = "exposure"
    VULNERABILITY = "vulnerability"
    SECRET = "secret"
    DEPENDENCY = "dependency"
    FRONTEND = "frontend"
    BACKEND = "backend"
    AI_INDICATOR = "ai_indicator"


# Alias for backward compatibility
Category = FindingCategory


class AIConfidenceLevel(str, Enum):
    PROBABLE = "probable"
    POSSIBLE = "possible"
    WEAK_INDICATOR = "weak_indicator"
    INCONCLUSIVE = "inconclusive"


# ─── Core Models ─────────────────────────────────────────────────────
class Finding(BaseModel):
    """A single security or compliance finding."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    title: str
    description: str
    evidence: str = ""
    location: str = ""
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.MEDIUM
    category: FindingCategory = FindingCategory.CONFIGURATION
    recommendation: str = ""
    cwe: str | None = None
    owasp: str | None = None
    owasp_asvs: str | None = None

    @property
    def severity_score(self) -> int:
        """Numeric score for severity (used in risk calculation)."""
        return {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 0}[self.severity.value]

    @property
    def confidence_multiplier(self) -> float:
        """Confidence multiplier for weighted scoring."""
        return {"certain": 1.0, "high": 1.0, "medium": 0.7, "low": 0.4}[self.confidence.value]


class AIIndicator(BaseModel):
    """An indicator of AI/LLM usage detected in the target."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    indicator_type: str  # e.g., "sdk_string", "endpoint_naming", "ui_element"
    description: str
    evidence: str
    location: str = ""
    confidence_level: AIConfidenceLevel = AIConfidenceLevel.INCONCLUSIVE
    weight: float = 0.0  # 0.0 to 1.0


class TechnologyFingerprint(BaseModel):
    """A detected technology or framework."""

    name: str
    version: str | None = None
    category: str = ""  # e.g., "framework", "library", "server", "cms"
    confidence: Confidence = Confidence.MEDIUM
    evidence: str = ""


class SecurityHeader(BaseModel):
    """Analysis result for a security header."""

    name: str
    present: bool
    value: str | None = None
    is_secure: bool = False
    notes: str = ""


class CookieAnalysis(BaseModel):
    """Analysis result for a cookie."""

    name: str
    secure: bool = False
    httponly: bool = False
    samesite: str | None = None
    issues: list[str] = Field(default_factory=list)


class EndpointInfo(BaseModel):
    """A publicly discovered endpoint."""

    url: str
    source: str = ""  # where it was found (e.g., "js_bundle", "html_link", "sitemap")
    method: str = "GET"


# ─── Scan Models ─────────────────────────────────────────────────────
class ScanTarget(BaseModel):
    """Target for a scan."""

    url: str | None = None
    local_path: str | None = None
    scan_type: ScanType
    domain: str | None = None


class ReconResult(BaseModel):
    """Results from passive web reconnaissance."""

    status_code: int | None = None
    redirects: list[str] = Field(default_factory=list)
    response_headers: dict[str, str] = Field(default_factory=dict)
    security_headers: list[SecurityHeader] = Field(default_factory=list)
    cookies: list[CookieAnalysis] = Field(default_factory=list)
    tls_info: dict[str, str] = Field(default_factory=dict)
    meta_tags: dict[str, str] = Field(default_factory=dict)
    robots_txt: str | None = None
    sitemap_urls: list[str] = Field(default_factory=list)
    technologies: list[TechnologyFingerprint] = Field(default_factory=list)
    scripts: list[str] = Field(default_factory=list)
    endpoints: list[EndpointInfo] = Field(default_factory=list)
    forms: list[dict[str, str]] = Field(default_factory=list)
    title: str | None = None
    page_size_bytes: int | None = None


class SASTResult(BaseModel):
    """Results from static analysis of local code."""

    language: str
    files_scanned: int = 0
    findings: list[Finding] = Field(default_factory=list)
    scan_duration_seconds: float = 0.0


class ScanResult(BaseModel):
    """Complete result of a scan execution."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scan_type: ScanType
    target: ScanTarget
    status: ScanStatus = ScanStatus.PENDING
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0

    # Results by module
    recon: ReconResult | None = None
    ai_indicators: list[AIIndicator] = Field(default_factory=list)
    security_findings: list[Finding] = Field(default_factory=list)
    sast_results: list[SASTResult] = Field(default_factory=list)

    # Aggregated
    risk_score: float = 0.0
    total_findings: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)

    # Metadata
    tool_version: str = "0.1.0"
    disclaimer: str = (
        "SentinelScope is a defensive auditing tool for authorized targets only. "
        "Results are heuristic and require human validation. "
        "This tool does not perform exploitation or active attacks."
    )

    @property
    def all_findings(self) -> list[Finding]:
        """Consolidate all findings from all modules."""
        findings = list(self.security_findings)
        for sast in self.sast_results:
            findings.extend(sast.findings)
        return findings
