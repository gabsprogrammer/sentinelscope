"""
SentinelScope - Python SAST Engine
Analyzes Python source code using the ast module to detect security issues.

This engine NEVER executes the target code. Analysis is purely static.
"""

from __future__ import annotations

import ast
import os
import time
from pathlib import Path

from packages.common.logging import get_logger
from packages.common.models import (
    Finding,
    SASTResult,
    Severity,
    Confidence,
    FindingCategory,
)
from packages.rules_python.rules import PYTHON_RULES, PythonRule

logger = get_logger(__name__)

# Directories to skip during analysis
SKIP_DIRS = {
    "__pycache__", ".venv", "venv", "env", ".env", "node_modules",
    ".git", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".eggs", "*.egg-info",
}


class PythonSASTEngine:
    """
    Static analysis engine for Python code.
    
    Uses Python's built-in ast module to parse and analyze source files.
    Never imports or executes the target code.
    """

    def __init__(self, rules: list[PythonRule] | None = None) -> None:
        self.rules = rules or PYTHON_RULES

    def analyze(self, path: str) -> SASTResult:
        """
        Analyze Python files at the given path.
        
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
            py_files = [target] if target.suffix == ".py" else []
        else:
            py_files = self._collect_python_files(target)

        for file_path in py_files:
            try:
                file_findings = self._analyze_file(file_path)
                findings.extend(file_findings)
                files_scanned += 1
            except Exception as e:
                logger.warning("Failed to analyze %s: %s", file_path, str(e))

        duration = round(time.time() - start_time, 2)
        logger.info(
            "Python SAST complete: %d files scanned, %d findings in %.2fs",
            files_scanned, len(findings), duration,
        )

        return SASTResult(
            language="python",
            files_scanned=files_scanned,
            findings=findings,
            scan_duration_seconds=duration,
        )

    def _analyze_file(self, file_path: Path) -> list[Finding]:
        """Analyze a single Python file."""
        findings = []

        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            logger.warning("Cannot read file %s: %s", file_path, str(e))
            return findings

        # Parse AST
        try:
            tree = ast.parse(source, filename=str(file_path))
        except SyntaxError as e:
            logger.debug("Syntax error in %s: %s", file_path, str(e))
            return findings

        # Run each rule
        for rule in self.rules:
            rule_findings = rule.check(tree, source, str(file_path))
            findings.extend(rule_findings)

        return findings

    @staticmethod
    def _collect_python_files(directory: Path) -> list[Path]:
        """Collect all Python files in a directory, skipping excluded dirs."""
        py_files = []
        for root, dirs, files in os.walk(directory):
            # Skip excluded directories
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info")]
            for f in files:
                if f.endswith(".py"):
                    py_files.append(Path(root) / f)
        return py_files
