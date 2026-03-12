"""
SentinelScope - Risk Scoring Engine
Calculates a composite risk score (0-100) from findings.
"""

from __future__ import annotations

from packages.common.logging import get_logger
from packages.common.models import Finding, AIIndicator, Severity, Confidence

logger = get_logger(__name__)

# Severity weights for score calculation
SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

# Confidence multipliers
CONFIDENCE_MULTIPLIERS = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}

# Category base weights (some categories contribute more to risk)
CATEGORY_WEIGHTS = {
    "secret": 1.5,
    "exposure": 1.3,
    "configuration": 1.0,
    "backend": 1.2,
    "frontend": 0.9,
    "dependency": 1.1,
    "ai_indicator": 0.5,
}


class RiskScorer:
    """
    Calculates a composite risk score from security findings.
    
    The score reflects both the severity of findings and the confidence
    in their accuracy. Separates "finding confidence" from "potential impact".
    
    Score Interpretation:
    - 0-20: Low risk - Minor or no findings
    - 21-40: Moderate risk - Some configuration issues
    - 41-60: Elevated risk - Notable security concerns
    - 61-80: High risk - Significant vulnerabilities or exposures
    - 81-100: Critical risk - Severe security issues
    """

    @staticmethod
    def calculate(findings: list[Finding], ai_indicators: list[AIIndicator] | None = None) -> float:
        """
        Calculate a composite risk score.
        
        Args:
            findings: List of security findings.
            ai_indicators: Optional list of AI indicators (low weight in risk).
            
        Returns:
            Risk score from 0.0 to 100.0.
        """
        if not findings:
            return 0.0

        total_weighted_score = 0.0

        for finding in findings:
            base = SEVERITY_WEIGHTS.get(finding.severity, 0)
            confidence_mult = CONFIDENCE_MULTIPLIERS.get(finding.confidence, 0.5)
            category_mult = CATEGORY_WEIGHTS.get(finding.category.value, 1.0)
            total_weighted_score += base * confidence_mult * category_mult

        # AI indicators add a small amount to the score
        if ai_indicators:
            ai_score = sum(ind.weight * 2 for ind in ai_indicators)
            total_weighted_score += min(ai_score, 10)  # Cap AI contribution

        # Normalize to 0-100 with diminishing returns
        # Using a logarithmic-like curve so the score doesn't linearly increase
        import math
        raw_score = total_weighted_score
        # Scale factor: ~50 points of raw score = ~50 risk score
        normalized = 100 * (1 - math.exp(-raw_score / 80))
        score = min(100.0, max(0.0, round(normalized, 1)))

        logger.info(
            "Risk score calculated: %.1f (from %d findings, raw=%.1f)",
            score, len(findings), raw_score,
        )
        return score

    @staticmethod
    def summarize_by_severity(findings: list[Finding]) -> dict[str, int]:
        """Count findings by severity level."""
        summary: dict[str, int] = {}
        for finding in findings:
            key = finding.severity.value
            summary[key] = summary.get(key, 0) + 1
        return summary

    @staticmethod
    def get_risk_label(score: float) -> str:
        """Get a human-readable risk label."""
        if score <= 20:
            return "Low"
        elif score <= 40:
            return "Moderate"
        elif score <= 60:
            return "Elevated"
        elif score <= 80:
            return "High"
        else:
            return "Critical"

    @staticmethod
    def get_risk_color(score: float) -> str:
        """Get a color code for the risk level."""
        if score <= 20:
            return "#22c55e"  # green
        elif score <= 40:
            return "#eab308"  # yellow
        elif score <= 60:
            return "#f97316"  # orange
        elif score <= 80:
            return "#ef4444"  # red
        else:
            return "#dc2626"  # dark red
