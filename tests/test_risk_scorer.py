"""
SentinelScope - Risk Scorer Tests
"""

import pytest

from packages.common.models import Finding, Severity, Confidence, FindingCategory, AIIndicator, AIConfidenceLevel
from packages.core.risk_scorer import RiskScorer


class TestRiskScorer:
    def test_zero_for_no_findings(self):
        assert RiskScorer.calculate([]) == 0.0

    def test_higher_for_critical(self):
        critical = [Finding(
            title="Critical Bug", description="Bad",
            severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            category=FindingCategory.SECRET,
        )]
        info = [Finding(
            title="Info", description="FYI",
            severity=Severity.INFO, confidence=Confidence.LOW,
            category=FindingCategory.CONFIGURATION,
        )]
        assert RiskScorer.calculate(critical) > RiskScorer.calculate(info)

    def test_score_range(self):
        findings = [
            Finding(title=f"Finding {i}", description="test",
                    severity=sev, confidence=Confidence.HIGH,
                    category=FindingCategory.CONFIGURATION)
            for i, sev in enumerate([Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM])
        ]
        score = RiskScorer.calculate(findings)
        assert 0 <= score <= 100

    def test_confidence_affects_score(self):
        high_conf = [Finding(
            title="Test", description="test",
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            category=FindingCategory.SECRET,
        )]
        low_conf = [Finding(
            title="Test", description="test",
            severity=Severity.HIGH, confidence=Confidence.LOW,
            category=FindingCategory.SECRET,
        )]
        assert RiskScorer.calculate(high_conf) > RiskScorer.calculate(low_conf)

    def test_ai_indicators_add_small_amount(self):
        findings = [Finding(
            title="Test", description="test",
            severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
        )]
        ai_indicators = [AIIndicator(
            indicator_type="sdk_string", description="OpenAI found",
            evidence="openai", weight=0.8,
            confidence_level=AIConfidenceLevel.PROBABLE,
        )]
        without_ai = RiskScorer.calculate(findings)
        with_ai = RiskScorer.calculate(findings, ai_indicators)
        assert with_ai >= without_ai

    def test_severity_summary(self):
        findings = [
            Finding(title="C", description="", severity=Severity.CRITICAL),
            Finding(title="H", description="", severity=Severity.HIGH),
            Finding(title="H2", description="", severity=Severity.HIGH),
            Finding(title="M", description="", severity=Severity.MEDIUM),
        ]
        summary = RiskScorer.summarize_by_severity(findings)
        assert summary["critical"] == 1
        assert summary["high"] == 2
        assert summary["medium"] == 1

    def test_risk_labels(self):
        assert RiskScorer.get_risk_label(10) == "Low"
        assert RiskScorer.get_risk_label(30) == "Moderate"
        assert RiskScorer.get_risk_label(50) == "Elevated"
        assert RiskScorer.get_risk_label(70) == "High"
        assert RiskScorer.get_risk_label(90) == "Critical"

    def test_risk_colors(self):
        assert "#22c55e" == RiskScorer.get_risk_color(10)  # green
        assert "#ef4444" == RiskScorer.get_risk_color(70)  # red
