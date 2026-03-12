"""
SentinelScope - Scanner Orchestrator
Coordinates all analysis modules for a complete scan.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from packages.common.allowlist import AllowlistManager
from packages.common.database import get_session, init_db, DBScan, DBFinding
from packages.common.logging import get_logger
from packages.common.models import (
    ScanResult,
    ScanStatus,
    ScanTarget,
    ScanType,
)
from packages.core.ai_detector import AIFootprintDetector
from packages.core.passive_recon import PassiveRecon
from packages.core.risk_scorer import RiskScorer
from packages.core.security_analyzer import SecurityPostureAnalyzer
from packages.core.target_intake import TargetIntake, TargetIntakeError
from packages.core.practical_exploiter import PracticalExploiter
from packages.core.cloudflare_bypasser import CloudflareBypasser

logger = get_logger(__name__)


class Scanner:
    """
    Main scan orchestrator that coordinates all analysis modules.
    
    Flow for URL scans:
    1. Target intake (validate allowlist, normalize URL)
    2. Passive reconnaissance
    3. AI footprint detection
    4. Security posture analysis
    5. Risk scoring
    6. Persist results
    
    Flow for code scans:
    1. Target intake (validate path)
    2. Python SAST (if .py files found)
    3. JavaScript SAST (if .js/.ts files found)
    4. Risk scoring
    5. Persist results
    """

    def __init__(self) -> None:
        self.allowlist = AllowlistManager()
        self.intake = TargetIntake(self.allowlist)
        self.recon = PassiveRecon()
        self.ai_detector = AIFootprintDetector()
        self.security_analyzer = SecurityPostureAnalyzer()
        self.risk_scorer = RiskScorer()
        self.practical_exploiter = PracticalExploiter()
        self.cloudflare_bypasser = CloudflareBypasser()
        init_db()

    async def scan_url(self, url: str) -> ScanResult:
        """
        Execute a full URL scan on an authorized target.
        
        Args:
            url: URL to scan (must be in allowlist).
            
        Returns:
            Complete ScanResult with all findings.
            
        Raises:
            TargetIntakeError: If the URL is not authorized.
        """
        result = ScanResult(scan_type=ScanType.URL, target=ScanTarget(url=url, scan_type=ScanType.URL))
        result.status = ScanStatus.RUNNING
        start_time = time.time()

        try:
            # Step 1: Validate target
            logger.info("═" * 60)
            logger.info("Starting URL scan: %s", url)
            logger.info("═" * 60)

            target = await self.intake.process_url(url)
            result.target = target

            # Step 2: Passive Recon
            logger.info("▶ Running passive reconnaissance...")
            recon_result = await self.recon.analyze(url)
            result.recon = recon_result

            # Step 3: AI Footprint Detection
            logger.info("▶ Running AI footprint detection...")
            ai_indicators = self.ai_detector.analyze(recon_result)
            result.ai_indicators = ai_indicators

            # Step 4: Security Posture Analysis
            logger.info("▶ Running security posture analysis...")
            security_findings = await self.security_analyzer.analyze(url, recon_result)
            result.security_findings = security_findings

            # Step 5: Risk Scoring
            logger.info("▶ Calculating risk score...")
            all_findings = result.all_findings
            result.risk_score = self.risk_scorer.calculate(all_findings, ai_indicators)
            result.total_findings = len(all_findings)
            result.findings_by_severity = self.risk_scorer.summarize_by_severity(all_findings)

            result.status = ScanStatus.COMPLETED
            logger.info(
                "✅ Scan complete. Score: %.1f, Findings: %d",
                result.risk_score,
                result.total_findings,
            )

        except TargetIntakeError as e:
            result.status = ScanStatus.FAILED
            logger.error("Scan blocked: %s", str(e))
            raise
        except Exception as e:
            result.status = ScanStatus.FAILED
            logger.error("Scan failed: %s", str(e))
            raise
        finally:
            result.completed_at = datetime.now(timezone.utc)
            result.duration_seconds = round(time.time() - start_time, 2)
            self._persist_result(result)

        return result

    async def scan_code(self, path: str) -> ScanResult:
        """
        Execute a SAST scan on local code.
        
        Args:
            path: Path to directory or file to analyze.
            
        Returns:
            Complete ScanResult with SAST findings.
        """
        result = ScanResult(
            scan_type=ScanType.CODE,
            target=ScanTarget(local_path=path, scan_type=ScanType.CODE),
        )
        result.status = ScanStatus.RUNNING
        start_time = time.time()

        try:
            logger.info("═" * 60)
            logger.info("Starting code scan: %s", path)
            logger.info("═" * 60)

            # Validate path
            target = self.intake.process_local_path(path)
            result.target = target

            # Import SAST engines
            from packages.rules_python.engine import PythonSASTEngine
            from packages.rules_js.engine import JavaScriptSASTEngine

            # Run Python SAST
            logger.info("▶ Running Python SAST...")
            py_engine = PythonSASTEngine()
            py_result = py_engine.analyze(path)
            if py_result.files_scanned > 0:
                result.sast_results.append(py_result)

            # Run JavaScript/TypeScript SAST
            logger.info("▶ Running JavaScript/TypeScript SAST...")
            js_engine = JavaScriptSASTEngine()
            js_result = js_engine.analyze(path)
            if js_result.files_scanned > 0:
                result.sast_results.append(js_result)

            # Risk scoring
            all_findings = result.all_findings
            result.risk_score = self.risk_scorer.calculate(all_findings)
            result.total_findings = len(all_findings)
            result.findings_by_severity = self.risk_scorer.summarize_by_severity(all_findings)

            result.status = ScanStatus.COMPLETED
            logger.info(
                "✅ Code scan complete. Score: %.1f, Findings: %d",
                result.risk_score,
                result.total_findings,
            )

        except TargetIntakeError as e:
            result.status = ScanStatus.FAILED
            logger.error("Scan blocked: %s", str(e))
            raise
        except Exception as e:
            result.status = ScanStatus.FAILED
            logger.error("Scan failed: %s", str(e), exc_info=True)
            raise
        finally:
            result.completed_at = datetime.now(timezone.utc)
            result.duration_seconds = round(time.time() - start_time, 2)
            self._persist_result(result)

        return result

    def _persist_result(self, result: ScanResult) -> None:
        """Save scan result to database."""
        try:
            with get_session() as session:
                db_scan = DBScan(
                    id=result.id,
                    scan_type=result.scan_type.value,
                    target_url=result.target.url,
                    target_path=result.target.local_path,
                    domain=result.target.domain,
                    status=result.status.value,
                    risk_score=result.risk_score,
                    total_findings=result.total_findings,
                    findings_by_severity=json.dumps(result.findings_by_severity),
                    started_at=result.started_at,
                    completed_at=result.completed_at,
                    duration_seconds=result.duration_seconds,
                    result_json=result.model_dump_json(),
                )
                session.add(db_scan)

                for finding in result.all_findings:
                    db_finding = DBFinding(
                        id=finding.id,
                        scan_id=result.id,
                        title=finding.title,
                        description=finding.description,
                        evidence=finding.evidence,
                        location=finding.location,
                        severity=finding.severity.value,
                        confidence=finding.confidence.value,
                        category=finding.category.value,
                        recommendation=finding.recommendation,
                        cwe=finding.cwe,
                        owasp=finding.owasp,
                    )
                    session.add(db_finding)

                session.commit()
                logger.info("Scan result persisted: %s", result.id)
        except Exception as e:
            logger.error("Failed to persist scan result: %s", str(e))
