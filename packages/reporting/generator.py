"""
SentinelScope - Report Generator
Generates reports in JSON, Markdown, and HTML formats.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from packages.common.config import settings
from packages.common.logging import get_logger
from packages.common.models import ScanResult
from packages.core.risk_scorer import RiskScorer

logger = get_logger(__name__)


class ReportGenerator:
    """
    Generates formatted reports from scan results.
    
    Supports:
    - JSON: Machine-readable format for integration
    - Markdown: Human-readable format for GitHub/documentation
    - HTML: Styled report for browser viewing
    """

    def __init__(self, output_dir: Path | None = None) -> None:
        self.output_dir = output_dir or settings.resolved_reports_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.template_dir = Path(__file__).parent / "templates"

    def generate_all(self, result: ScanResult) -> dict[str, Path]:
        """Generate reports in all formats."""
        paths = {}
        paths["json"] = self.generate_json(result)
        paths["markdown"] = self.generate_markdown(result)
        paths["html"] = self.generate_html(result)
        logger.info("All reports generated in: %s", self.output_dir)
        return paths

    def generate_json(self, result: ScanResult) -> Path:
        """Generate a JSON report."""
        out_path = self.output_dir / f"report_{result.id[:8]}.json"
        data = json.loads(result.model_dump_json())
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        logger.info("JSON report saved: %s", out_path)
        return out_path

    def generate_markdown(self, result: ScanResult) -> Path:
        """Generate a Markdown report."""
        out_path = self.output_dir / f"report_{result.id[:8]}.md"
        risk_label = RiskScorer.get_risk_label(result.risk_score)

        lines = [
            f"# 🛡️ SentinelScope Security Report",
            "",
            f"> **Scan ID:** `{result.id}`  ",
            f"> **Type:** {result.scan_type.value.upper()}  ",
            f"> **Target:** `{result.target.url or result.target.local_path}`  ",
            f"> **Date:** {result.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            f"> **Duration:** {result.duration_seconds}s  ",
            f"> **Status:** {result.status.value}  ",
            "",
            f"## Risk Score: {result.risk_score:.1f}/100 ({risk_label})",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]

        for sev in ["critical", "high", "medium", "low", "info"]:
            count = result.findings_by_severity.get(sev, 0)
            emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}.get(sev, "")
            lines.append(f"| {emoji} {sev.capitalize()} | {count} |")

        lines.append("")

        # Recon summary
        if result.recon:
            lines.extend([
                "## 🔍 Reconnaissance Summary",
                "",
                f"- **Status Code:** {result.recon.status_code}",
                f"- **Title:** {result.recon.title or 'N/A'}",
                f"- **Technologies:** {', '.join(t.name for t in result.recon.technologies) or 'None detected'}",
                f"- **Scripts Found:** {len(result.recon.scripts)}",
                f"- **Endpoints Found:** {len(result.recon.endpoints)}",
                f"- **Forms Found:** {len(result.recon.forms)}",
                f"- **HTTPS:** {result.recon.tls_info.get('uses_https', 'N/A')}",
                "",
            ])

        # AI Indicators
        if result.ai_indicators:
            lines.extend([
                "## 🤖 AI/LLM Footprint Indicators",
                "",
                "| Confidence | Type | Description |",
                "|------------|------|-------------|",
            ])
            for ind in result.ai_indicators:
                confidence_emoji = {
                    "probable": "🟢",
                    "possible": "🟡",
                    "weak_indicator": "🔵",
                    "inconclusive": "⚪",
                }.get(ind.confidence_level.value, "")
                lines.append(
                    f"| {confidence_emoji} {ind.confidence_level.value} | {ind.indicator_type} | {ind.description} |"
                )
            lines.append("")
            lines.append("> ⚠️ AI indicators are heuristic-based and require human validation. No absolute claims are made.")
            lines.append("")

        # Findings
        all_findings = result.all_findings
        if all_findings:
            lines.extend(["## 📋 Security Findings", ""])
            for i, f in enumerate(all_findings, 1):
                severity_emoji = {
                    "critical": "🔴", "high": "🟠", "medium": "🟡",
                    "low": "🔵", "info": "⚪"
                }.get(f.severity.value, "")
                lines.extend([
                    f"### {i}. {severity_emoji} {f.title}",
                    "",
                    f"- **Severity:** {f.severity.value.upper()} | **Confidence:** {f.confidence.value}",
                    f"- **Category:** {f.category.value}",
                    f"- **Location:** `{f.location}`",
                ])
                if f.cwe:
                    lines.append(f"- **CWE:** {f.cwe}")
                if f.owasp:
                    lines.append(f"- **OWASP:** {f.owasp}")
                lines.extend([
                    "",
                    f"**Description:** {f.description}",
                    "",
                    f"**Evidence:** `{f.evidence[:200]}`",
                    "",
                    f"**Recommendation:** {f.recommendation}",
                    "",
                    "---",
                    "",
                ])

        # SAST Results
        for sast in result.sast_results:
            lines.extend([
                f"## 📝 SAST Results ({sast.language.upper()})",
                "",
                f"- **Files Scanned:** {sast.files_scanned}",
                f"- **Findings:** {len(sast.findings)}",
                f"- **Duration:** {sast.scan_duration_seconds}s",
                "",
            ])

        # Disclaimer
        lines.extend([
            "---",
            "",
            "## ⚖️ Disclaimer",
            "",
            f"*{result.disclaimer}*",
            "",
            f"*Report generated by SentinelScope v{result.tool_version}*",
        ])

        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        logger.info("Markdown report saved: %s", out_path)
        return out_path

    def generate_html(self, result: ScanResult) -> Path:
        """Generate a styled HTML report."""
        out_path = self.output_dir / f"report_{result.id[:8]}.html"

        env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=select_autoescape(["html"]),
        )

        try:
            template = env.get_template("report.html.j2")
        except Exception:
            logger.warning("HTML template not found, using inline template")
            template = env.from_string(INLINE_HTML_TEMPLATE)

        risk_label = RiskScorer.get_risk_label(result.risk_score)
        risk_color = RiskScorer.get_risk_color(result.risk_score)

        html = template.render(
            result=result,
            risk_label=risk_label,
            risk_color=risk_color,
            all_findings=result.all_findings,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )

        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html)

        logger.info("HTML report saved: %s", out_path)
        return out_path


# Inline HTML template as a fallback (also written to templates/report.html.j2)
INLINE_HTML_TEMPLATE = """<!-- Inline template fallback -->
<!DOCTYPE html><html><head><title>SentinelScope Report</title></head>
<body><h1>SentinelScope Report</h1><p>See JSON or Markdown reports for full details.</p></body></html>
"""
