"""
SentinelScope - Business Logic Analyzer
Detects flaws in business logic and application workflows
"""

from __future__ import annotations

import re
from typing import Dict, List
import logging

logger = logging.getLogger(__name__)


class BusinessLogicAnalyzer:
    """
    Analyzer for detecting business logic flaws and workflow vulnerabilities.
    Identifies common mistakes in payment processing, access control, and workflows.
    """

    def __init__(self):
        self.findings = []

    def analyze_payment_logic(self, code: str) -> List[Dict]:
        """Analyze payment processing logic for vulnerabilities"""
        findings = []

        # Price manipulation patterns
        price_patterns = [
            (r"price\s*=\s*request\.\w+\[.*\]", "Price taken directly from user input"),
            (r"amount\s*=\s*\$_GET\[|amount\s*=\s*\$_POST\[", "Amount from GET/POST"),
            (r"discount\s*=\s*\d+\s*\*\s*\d+", "Discount calculation without validation"),
            (r"total\s*=\s*price\s*-\s*discount", "Total calculation without bounds checking"),
        ]

        for pattern, description in price_patterns:
            if re.search(pattern, code):
                findings.append({
                    "type": "Price Manipulation",
                    "description": description,
                    "severity": "HIGH",
                    "impact": "User could manipulate prices or discounts"
                })

        return findings

    def analyze_access_control(self, code: str) -> List[Dict]:
        """Analyze access control logic for vulnerabilities"""
        findings = []

        # Access control patterns
        access_patterns = [
            (r"if\s+\w+\s*==\s*admin", "Simple string comparison for admin check"),
            (r"if\s+role\s*==\s*['\"]admin['\"]", "Weak role checking"),
            (r"if\s+\w+\.\w+\s*==\s*True", "Boolean flag for access control"),
            (r"if\s+\w+_id\s*==\s*user_id", "IDOR vulnerability pattern"),
        ]

        for pattern, description in access_patterns:
            if re.search(pattern, code):
                findings.append({
                    "type": "Access Control Flaw",
                    "description": description,
                    "severity": "HIGH",
                    "impact": "Unauthorized access to resources"
                })

        return findings

    def analyze_authentication(self, code: str) -> List[Dict]:
        """Analyze authentication logic for vulnerabilities"""
        findings = []

        # Authentication patterns
        auth_patterns = [
            (r"password\s*==\s*['\"].*['\"]", "Hardcoded password"),
            (r"if\s+username\s*and\s+password", "Incomplete authentication check"),
            (r"session\[.*\]\s*=\s*True", "Simple session flag"),
            (r"token\s*=\s*\w+_id", "Weak token generation"),
        ]

        for pattern, description in auth_patterns:
            if re.search(pattern, code):
                findings.append({
                    "type": "Authentication Flaw",
                    "description": description,
                    "severity": "CRITICAL",
                    "impact": "Unauthorized authentication bypass"
                })

        return findings

    def analyze_workflow_logic(self, code: str) -> List[Dict]:
        """Analyze workflow logic for race conditions and state issues"""
        findings = []

        # Workflow patterns
        workflow_patterns = [
            (r"if\s+\w+\.status\s*==\s*['\"]pending['\"]", "Race condition in status check"),
            (r"update\s+\w+\s+set\s+\w+\s*=\s*\w+", "Unprotected database update"),
            (r"delete\s+from\s+\w+\s+where", "Unprotected database delete"),
        ]

        for pattern, description in workflow_patterns:
            if re.search(pattern, code):
                findings.append({
                    "type": "Workflow Logic Flaw",
                    "description": description,
                    "severity": "MEDIUM",
                    "impact": "Race conditions or state inconsistency"
                })

        return findings

    def analyze_data_validation(self, code: str) -> List[Dict]:
        """Analyze data validation logic"""
        findings = []

        # Validation patterns
        validation_patterns = [
            (r"if\s+\w+:", "Incomplete validation"),
            (r"if\s+len\(\w+\)\s*>\s*0:", "Weak validation"),
            (r"if\s+\w+\s*!=\s*None:", "Incomplete null check"),
        ]

        for pattern, description in validation_patterns:
            if re.search(pattern, code):
                findings.append({
                    "type": "Data Validation Flaw",
                    "description": description,
                    "severity": "MEDIUM",
                    "impact": "Invalid data could be processed"
                })

        return findings

    def analyze_error_handling(self, code: str) -> List[Dict]:
        """Analyze error handling logic"""
        findings = []

        # Error handling patterns
        error_patterns = [
            (r"except:\s*pass", "Bare except clause"),
            (r"catch\s*\(\w*\)\s*\{\}", "Empty catch block"),
            (r"except\s+Exception:", "Catching generic exception"),
        ]

        for pattern, description in error_patterns:
            if re.search(pattern, code):
                findings.append({
                    "type": "Error Handling Flaw",
                    "description": description,
                    "severity": "LOW",
                    "impact": "Errors could be silently ignored"
                })

        return findings

    def run_all_analysis(self, code: str) -> Dict:
        """Run all business logic analysis"""
        logger.info("🔍 Analisando lógica de negócio...")

        all_findings = {
            "payment_logic": self.analyze_payment_logic(code),
            "access_control": self.analyze_access_control(code),
            "authentication": self.analyze_authentication(code),
            "workflow_logic": self.analyze_workflow_logic(code),
            "data_validation": self.analyze_data_validation(code),
            "error_handling": self.analyze_error_handling(code),
        }

        total_findings = sum(len(v) for v in all_findings.values())
        logger.info(f"✅ Análise completa: {total_findings} problemas encontrados")

        return all_findings
