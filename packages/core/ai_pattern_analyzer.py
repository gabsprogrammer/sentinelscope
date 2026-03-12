"""
SentinelScope - Advanced AI Pattern Analyzer
Detects patterns of AI-generated code and weak logic
"""

from __future__ import annotations

import re
from typing import Dict, List
import logging

logger = logging.getLogger(__name__)


class AIPatternAnalyzer:
    """
    Advanced analyzer for detecting AI-generated code patterns and weak logic.
    Identifies common mistakes made by AI and generic developers.
    """

    def __init__(self):
        self.ai_indicators = []
        self.weak_logic_patterns = []

    def analyze_python_code(self, code: str) -> Dict:
        """Analyze Python code for AI patterns and weak logic"""
        findings = {
            "ai_patterns": [],
            "weak_logic": [],
            "generic_patterns": [],
        }

        # AI-generated code patterns
        ai_patterns = [
            (r"try:\s*\n\s*.*\s*except:\s*pass", "Bare except clause (AI pattern)"),
            (r"if\s+\w+\s*==\s*True:", "Redundant boolean comparison"),
            (r"for\s+\w+\s+in\s+range\(len\(", "Inefficient iteration"),
            (r"import\s+\*", "Wildcard imports (AI pattern)"),
            (r"eval\(|exec\(", "Dynamic code execution (DANGEROUS)"),
            (r"pickle\.load|yaml\.load", "Unsafe deserialization"),
            (r"os\.system\(|subprocess\.call", "Shell execution"),
        ]

        for pattern, description in ai_patterns:
            if re.search(pattern, code):
                findings["ai_patterns"].append(description)

        # Weak logic patterns
        weak_patterns = [
            (r"password\s*==\s*['\"].*['\"]", "Hardcoded password"),
            (r"secret\s*=\s*['\"].*['\"]", "Hardcoded secret"),
            (r"api_key\s*=\s*['\"].*['\"]", "Hardcoded API key"),
            (r"if\s+\w+:", "Incomplete condition check"),
            (r"return\s+None", "Explicit None return (could be implicit)"),
        ]

        for pattern, description in weak_patterns:
            if re.search(pattern, code):
                findings["weak_logic"].append(description)

        # Generic patterns
        generic_patterns = [
            (r"def\s+\w+\(self\):\s*pass", "Empty method"),
            (r"class\s+\w+:\s*pass", "Empty class"),
            (r"#\s*TODO|#\s*FIXME", "Incomplete implementation"),
        ]

        for pattern, description in generic_patterns:
            if re.search(pattern, code):
                findings["generic_patterns"].append(description)

        return findings

    def analyze_javascript_code(self, code: str) -> Dict:
        """Analyze JavaScript code for AI patterns and weak logic"""
        findings = {
            "ai_patterns": [],
            "weak_logic": [],
            "generic_patterns": [],
        }

        # AI-generated code patterns
        ai_patterns = [
            (r"try\s*\{.*\}\s*catch\s*\(\w*\)\s*\{\}", "Empty catch block"),
            (r"if\s*\(\w+\s*===\s*true\)", "Redundant boolean comparison"),
            (r"for\s*\(\w+\s*=\s*0;\s*\w+\s*<\s*\w+\.length", "Inefficient loop"),
            (r"eval\(|new\s+Function\(", "Dynamic code execution (DANGEROUS)"),
            (r"innerHTML\s*=", "Unsafe DOM manipulation"),
            (r"document\.write\(", "Deprecated document.write"),
        ]

        for pattern, description in ai_patterns:
            if re.search(pattern, code):
                findings["ai_patterns"].append(description)

        # Weak logic patterns
        weak_patterns = [
            (r"password\s*[:=]\s*['\"].*['\"]", "Hardcoded password"),
            (r"token\s*[:=]\s*['\"].*['\"]", "Hardcoded token"),
            (r"api_key\s*[:=]\s*['\"].*['\"]", "Hardcoded API key"),
            (r"localStorage\.setItem\(['\"].*['\"],\s*password", "Password in localStorage"),
        ]

        for pattern, description in weak_patterns:
            if re.search(pattern, code):
                findings["weak_logic"].append(description)

        # Generic patterns
        generic_patterns = [
            (r"function\s+\w+\(\)\s*\{\}", "Empty function"),
            (r"//\s*TODO|//\s*FIXME", "Incomplete implementation"),
            (r"console\.log\(", "Debug logging left in code"),
        ]

        for pattern, description in generic_patterns:
            if re.search(pattern, code):
                findings["generic_patterns"].append(description)

        return findings

    def detect_ai_generated_patterns(self, code: str, language: str = "python") -> List[str]:
        """Detect if code appears to be AI-generated"""
        patterns = []

        # Common AI-generated code indicators
        if language == "python":
            if re.search(r"try:\s*\n\s*.*\s*except:\s*pass", code):
                patterns.append("Bare except clause (typical AI pattern)")
            if re.search(r"if\s+\w+\s*==\s*True:", code):
                patterns.append("Redundant boolean comparison (AI pattern)")
            if re.search(r"for\s+\w+\s+in\s+range\(len\(", code):
                patterns.append("Inefficient iteration (AI pattern)")

        elif language == "javascript":
            if re.search(r"try\s*\{.*\}\s*catch\s*\(\w*\)\s*\{\}", code):
                patterns.append("Empty catch block (AI pattern)")
            if re.search(r"if\s*\(\w+\s*===\s*true\)", code):
                patterns.append("Redundant boolean comparison (AI pattern)")

        return patterns

    def analyze_code_quality(self, code: str) -> Dict:
        """Analyze overall code quality"""
        metrics = {
            "lines_of_code": len(code.split("\n")),
            "comment_ratio": len(re.findall(r"#|//", code)) / max(1, len(code.split("\n"))),
            "function_count": len(re.findall(r"def\s+\w+|function\s+\w+", code)),
            "class_count": len(re.findall(r"class\s+\w+", code)),
            "error_handling_ratio": len(re.findall(r"try|except|catch", code)) / max(1, len(code.split("\n"))),
        }

        return metrics
