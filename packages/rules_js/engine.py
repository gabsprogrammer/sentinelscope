"""
SentinelScope - JavaScript/TypeScript SAST Engine
Analyzes JS/TS source code using pattern matching to detect security issues.

This engine NEVER executes the target code. Analysis is purely static.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from packages.common.logging import get_logger
from packages.common.models import Finding, SASTResult
from packages.rules_js.rules import JS_RULES, JSRule

logger = get_logger(__name__)

SKIP_DIRS = {
    "node_modules", ".next", "dist", "build", ".cache",
    ".git", "coverage", ".nyc_output", "vendor", "__pycache__",
}

JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


class JavaScriptSASTEngine:
    """
    Static analysis engine for JavaScript and TypeScript code.
    
    Uses regex-based pattern matching for security analysis.
    Never imports or executes the target code.
    """

    def __init__(self, rules: list[JSRule] | None = None) -> None:
        self.rules = rules or JS_RULES

    def analyze(self, path: str) -> SASTResult:
        """
        Analyze JavaScript/TypeScript files at the given path.
        
        Args:
            path: File or directory path to analyze.
            
        Returns:
            SASTResult with all findings.
        """
        start_time = time.time()
        findings: list[Finding] = []
        files_scanned = 0

        target = Path(path)
        if target.is_file():
            js_files = [target] if target.suffix in JS_EXTENSIONS else []
        else:
            js_files = self._collect_js_files(target)

        for file_path in js_files:
            try:
                file_findings = self._analyze_file(file_path)
                findings.extend(file_findings)
                files_scanned += 1
            except Exception as e:
                logger.warning("Failed to analyze %s: %s", file_path, str(e))

        duration = round(time.time() - start_time, 2)
        logger.info(
            "JavaScript SAST complete: %d files scanned, %d findings in %.2fs",
            files_scanned, len(findings), duration,
        )

        return SASTResult(
            language="javascript",
            files_scanned=files_scanned,
            findings=findings,
            scan_duration_seconds=duration,
        )

    def _analyze_file(self, file_path: Path) -> list[Finding]:
        """Analyze a single JavaScript/TypeScript file."""
        findings = []

        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            logger.warning("Cannot read file %s: %s", file_path, str(e))
            return findings

        # Limit file size to prevent memory issues with large bundles
        if len(source) > 2_000_000:  # 2MB limit
            logger.debug("Skipping large file: %s (%d bytes)", file_path, len(source))
            return findings

        for rule in self.rules:
            rule_findings = rule.check(source, str(file_path))
            findings.extend(rule_findings)

        return findings

    @staticmethod
    def _collect_js_files(directory: Path) -> list[Path]:
        """Collect all JS/TS files in a directory, skipping excluded dirs."""
        js_files = []
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for f in files:
                fp = Path(f)
                if fp.suffix in JS_EXTENSIONS:
                    js_files.append(Path(root) / f)
        return js_files
