"""
SentinelScope - JavaScript/TypeScript SAST Rules
Security rules for JavaScript and TypeScript source code analysis.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any

from packages.common.models import Finding, Severity, Confidence, FindingCategory


class JSRule(ABC):
    """Base class for JavaScript/TypeScript SAST rules."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    cwe: str | None = None
    owasp: str | None = None
    description: str = ""
    recommendation: str = ""

    @abstractmethod
    def check(self, source: str, filepath: str) -> list[Finding]:
        """Run the rule against source code."""
        ...

    def _make_finding(self, filepath: str, line: int, evidence: str = "", **kwargs: Any) -> Finding:
        return Finding(
            title=self.title,
            description=kwargs.get("description", self.description),
            evidence=evidence,
            location=f"{filepath}:{line}",
            severity=self.severity,
            confidence=self.confidence,
            category=self.category,
            recommendation=kwargs.get("recommendation", self.recommendation),
            cwe=self.cwe,
            owasp=self.owasp,
        )

    def _scan_lines(self, source: str, filepath: str, patterns: list[str], max_findings: int = 10) -> list[Finding]:
        """Utility: scan source lines for regex patterns."""
        findings = []
        for i, line in enumerate(source.split("\n"), 1):
            if len(findings) >= max_findings:
                break
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Line {i}: {stripped[:120]}",
                    ))
                    break
        return findings


# ─── Rule Implementations ───────────────────────────────────────────

class EvalRule(JSRule):
    rule_id = "JS001"
    title = "Use of eval() or Function Constructor"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.FRONTEND
    cwe = "CWE-95"
    owasp = "A03:2021 - Injection"
    description = "eval() and new Function() execute arbitrary code and can lead to code injection."
    recommendation = "Avoid eval and Function constructor. Use JSON.parse() for data, or restructure logic."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""\beval\s*\(""",
            r"""\bnew\s+Function\s*\(""",
            r"""\bsetTimeout\s*\(\s*['"`]""",
            r"""\bsetInterval\s*\(\s*['"`]""",
        ])


class InnerHTMLRule(JSRule):
    rule_id = "JS002"
    title = "Dangerous Use of innerHTML"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.FRONTEND
    cwe = "CWE-79"
    owasp = "A03:2021 - Injection"
    description = "Setting innerHTML with dynamic content can lead to DOM-based XSS."
    recommendation = "Use textContent, innerText, or DOM APIs. Use DOMPurify if HTML insertion is needed."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""\.innerHTML\s*=(?!=)""",
            r"""\.outerHTML\s*=(?!=)""",
            r"""document\.write\s*\(""",
            r"""document\.writeln\s*\(""",
            r"""dangerouslySetInnerHTML""",
        ])


class DOMXSSRule(JSRule):
    rule_id = "JS003"
    title = "DOM-Based XSS Sink"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.FRONTEND
    cwe = "CWE-79"
    owasp = "A03:2021 - Injection"
    description = "DOM manipulation with user-controlled data can lead to XSS."
    recommendation = "Sanitize all user input before DOM insertion. Use frameworks that auto-escape output."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""location\s*=\s*(?!['"]https?://)""",
            r"""location\.href\s*=\s*(?!['"]https?://)""",
            r"""location\.replace\s*\((?!['"]https?://)""",
            r"""\.insertAdjacentHTML\s*\(""",
            r"""\.src\s*=\s*(?!['"]https?://).*(?:location|document|window)""",
        ])


class PostMessageRule(JSRule):
    rule_id = "JS004"
    title = "Insecure postMessage Usage"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.FRONTEND
    cwe = "CWE-346"
    owasp = "A01:2021 - Broken Access Control"
    description = "postMessage without origin verification or with '*' target allows cross-origin attacks."
    recommendation = "Always verify event.origin in message handlers. Never use '*' as targetOrigin."

    def check(self, source: str, filepath: str) -> list[Finding]:
        findings = self._scan_lines(source, filepath, [
            r"""\.postMessage\s*\([^)]*['"`]\*['"`]\s*\)""",
        ])
        # Check for addEventListener without origin check
        lines = source.split("\n")
        for i, line in enumerate(lines, 1):
            if "addEventListener" in line and "message" in line:
                # Look in nearby lines for origin check
                context = "\n".join(lines[max(0, i-2):min(len(lines), i+15)])
                if "origin" not in context.lower():
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Message listener without apparent origin check at line {i}",
                    ))
        return findings


class LocalStorageSecretsRule(JSRule):
    rule_id = "JS005"
    title = "Sensitive Data in localStorage/sessionStorage"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.FRONTEND
    cwe = "CWE-922"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "Storing tokens, passwords, or sensitive data in browser storage exposes them to XSS attacks."
    recommendation = "Use httpOnly cookies for authentication tokens. Never store passwords client-side."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"`](?:.*token|.*key|.*secret|.*password|.*auth|.*jwt|.*session)""",
            r"""(?:localStorage|sessionStorage)\[['"`](?:.*token|.*key|.*secret|.*password|.*auth|.*jwt)""",
        ])


class HardcodedSecretsJSRule(JSRule):
    rule_id = "JS006"
    title = "Hardcoded Secret in Frontend Code"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    cwe = "CWE-798"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "API keys, secrets, or tokens hardcoded in frontend JavaScript."
    recommendation = "Use environment variables and server-side proxying for secrets."

    def check(self, source: str, filepath: str) -> list[Finding]:
        findings = []
        patterns = [
            (r"""(?:api[_-]?key|apikey)\s*[:=]\s*['"`]([^'"`\s]{10,})['"`]""", "API Key"),
            (r"""(?:secret|password|passwd)\s*[:=]\s*['"`]([^'"`\s]{6,})['"`]""", "Secret"),
            (r"""(?:access[_-]?token|auth[_-]?token|bearer)\s*[:=]\s*['"`]([^'"`\s]{10,})['"`]""", "Token"),
            (r"""sk_(?:live|test)_[a-zA-Z0-9]{20,}""", "Stripe Key"),
            (r"""(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}""", "GitHub Token"),
            (r"""AIza[a-zA-Z0-9_-]{35}""", "Google API Key"),
            (r"""-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----""", "Private Key"),
        ]
        for i, line in enumerate(source.split("\n"), 1):
            if line.strip().startswith("//"):
                continue
            for pattern, secret_type in patterns:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Potential {secret_type} at line {i}",
                        description=f"Potential hardcoded {secret_type} found in frontend code.",
                    ))
                    break
            if len(findings) >= 15:
                break
        return findings


class FetchInsecureRule(JSRule):
    rule_id = "JS007"
    title = "Insecure Fetch/Axios Configuration"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.FRONTEND
    cwe = "CWE-319"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "HTTP requests to unencrypted endpoints or with disabled security checks."
    recommendation = "Use HTTPS for all API requests. Include CSRF tokens and proper credentials handling."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""fetch\s*\(\s*['"`]http://(?!localhost|127\.0\.0\.1)""",
            r"""axios\.\w+\s*\(\s*['"`]http://(?!localhost|127\.0\.0\.1)""",
            r"""credentials\s*:\s*['"`]include['"`]""",
            r"""mode\s*:\s*['"`]no-cors['"`]""",
        ])


class CSPBypassRule(JSRule):
    rule_id = "JS008"
    title = "Potential CSP Bypass Pattern"
    severity = Severity.MEDIUM
    confidence = Confidence.LOW
    category = FindingCategory.FRONTEND
    cwe = "CWE-693"
    owasp = "A05:2021 - Security Misconfiguration"
    description = "Code patterns that may indicate CSP bypass techniques."
    recommendation = "Review CSP policy and ensure inline scripts are properly managed."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""document\.createElement\s*\(\s*['"`]script['"`]\s*\)""",
            r"""\.appendChild.*script""",
            r"""import\s*\(.*\+""",
            r"""Blob\s*\(\s*\[.*script""",
        ])


class NPMScriptRule(JSRule):
    rule_id = "JS009"
    title = "Suspicious npm Script"
    severity = Severity.MEDIUM
    confidence = Confidence.LOW
    category = FindingCategory.DEPENDENCY
    cwe = "CWE-506"
    owasp = "A08:2021 - Software and Data Integrity Failures"
    description = "npm scripts that execute potentially dangerous commands."
    recommendation = "Review npm scripts in package.json for any malicious or dangerous commands."

    def check(self, source: str, filepath: str) -> list[Finding]:
        if not filepath.endswith("package.json"):
            return []
        findings = []
        patterns = [
            r"""(?:pre|post)?install.*(?:curl|wget|powershell|cmd\s*\/c|bash\s+-c)""",
            r"""(?:pre|post)?install.*(?:eval|exec|node\s+-e)""",
            r"""&&\s*(?:rm\s+-rf|del\s+\/[fq])""",
        ]
        for i, line in enumerate(source.split("\n"), 1):
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Suspicious npm script at line {i}",
                    ))
                    break
        return findings


class ExpressInsecureRule(JSRule):
    rule_id = "JS010"
    title = "Insecure Express.js Configuration"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-16"
    owasp = "A05:2021 - Security Misconfiguration"
    description = "Express.js app with insecure configuration (disabled security features)."
    recommendation = "Use helmet middleware, disable x-powered-by, configure CORS properly."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""app\.disable\s*\(\s*['"]etag['"]\s*\)""",
            r"""trust\s*proxy.*true""",
            r"""app\.use\s*\(\s*express\.static\s*\(\s*['"]\/""",
        ])


class HelmetMissingRule(JSRule):
    rule_id = "JS011"
    title = "Missing Helmet in Express App"
    severity = Severity.MEDIUM
    confidence = Confidence.LOW
    category = FindingCategory.CONFIGURATION
    cwe = "CWE-693"
    owasp = "A05:2021 - Security Misconfiguration"
    description = "Express.js application without helmet middleware for security headers."
    recommendation = "Install and use helmet: app.use(helmet())"

    def check(self, source: str, filepath: str) -> list[Finding]:
        # Only check files that look like Express apps
        if "express()" not in source and "express.Router" not in source:
            return []
        if "helmet" not in source.lower():
            return [self._make_finding(
                filepath, 1,
                evidence="Express app found without helmet import/usage",
            )]
        return []


class CORSPermissiveJSRule(JSRule):
    rule_id = "JS012"
    title = "Permissive CORS Configuration"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.CONFIGURATION
    cwe = "CWE-942"
    owasp = "A05:2021 - Security Misconfiguration"
    description = "CORS configured to allow all origins."
    recommendation = "Restrict CORS origins to specific trusted domains."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""cors\s*\(\s*\)""",
            r"""origin\s*:\s*['"`]\*['"`]""",
            r"""origin\s*:\s*true""",
            r"""Access-Control-Allow-Origin.*\*""",
        ])


class JWTWeakJSRule(JSRule):
    rule_id = "JS013"
    title = "Weak JWT Handling"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-347"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "JWT with weak algorithm, disabled verification, or secret in code."
    recommendation = "Use strong algorithms (RS256). Verify tokens server-side. Store secrets in env vars."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""algorithm.*['"]none['"]""",
            r"""verify\s*:\s*false""",
            r"""ignoreExpiration\s*:\s*true""",
            r"""jwt\.sign\s*\(.*['"`][a-zA-Z0-9]{4,}['"`]""",
        ])


class InsecureUploadJSRule(JSRule):
    rule_id = "JS014"
    title = "Insecure File Upload Handling"
    severity = Severity.MEDIUM
    confidence = Confidence.LOW
    category = FindingCategory.BACKEND
    cwe = "CWE-434"
    owasp = "A04:2021 - Insecure Design"
    description = "File upload handling without apparent type or size validation."
    recommendation = "Validate file type, size, and content. Use allowlists for file extensions."

    def check(self, source: str, filepath: str) -> list[Finding]:
        findings = []
        if re.search(r"multer|formidable|busboy|express-fileupload", source):
            # Check if there's file type validation
            if not re.search(r"(?:fileFilter|mimetype|extension|allowedTypes|accept)", source, re.IGNORECASE):
                findings.append(self._make_finding(
                    filepath, 1,
                    evidence="File upload middleware without apparent file type validation",
                ))
        return findings


class TemplateInjectionRule(JSRule):
    rule_id = "JS015"
    title = "Potential Template Injection"
    severity = Severity.HIGH
    confidence = Confidence.LOW
    category = FindingCategory.BACKEND
    cwe = "CWE-94"
    owasp = "A03:2021 - Injection"
    description = "Template rendering with user-controlled input may lead to SSTI."
    recommendation = "Never pass user input directly to template engines. Use auto-escaping."

    def check(self, source: str, filepath: str) -> list[Finding]:
        return self._scan_lines(source, filepath, [
            r"""\.render\s*\(\s*(?:req\.(?:body|query|params)|.*\+\s*req)""",
            r"""template\s*\(\s*(?:req\.body|req\.query)""",
            r"""ejs\.render\s*\(\s*(?:req\.body|req\.query)""",
        ])


class RegexDOSRule(JSRule):
    rule_id = "JS016"
    title = "Potential Regular Expression DoS (ReDoS)"
    severity = Severity.LOW
    confidence = Confidence.LOW
    category = FindingCategory.BACKEND
    cwe = "CWE-1333"
    owasp = "A06:2021 - Vulnerable and Outdated Components"
    description = "Complex regex patterns may be vulnerable to catastrophic backtracking."
    recommendation = "Test regex patterns for ReDoS. Use atomic groups or possessive quantifiers."

    def check(self, source: str, filepath: str) -> list[Finding]:
        findings = []
        # Look for potentially dangerous regex patterns
        regex_pattern = r"""(?:new\s+RegExp|\/(?:[^\/]|\\.)+\/[gimsuy]*)\s*"""
        for i, line in enumerate(source.split("\n"), 1):
            if len(findings) >= 5:
                break
            match = re.search(regex_pattern, line)
            if match:
                regex_str = match.group(0)
                # Check for nested quantifiers (common ReDoS pattern)
                if re.search(r"""(?:\+|\*)\s*(?:\+|\*)""", regex_str):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Nested quantifiers in regex at line {i}",
                    ))
        return findings


# ─── Rule Registry ──────────────────────────────────────────────────
JS_RULES: list[JSRule] = [
    EvalRule(),
    InnerHTMLRule(),
    DOMXSSRule(),
    PostMessageRule(),
    LocalStorageSecretsRule(),
    HardcodedSecretsJSRule(),
    FetchInsecureRule(),
    CSPBypassRule(),
    NPMScriptRule(),
    ExpressInsecureRule(),
    HelmetMissingRule(),
    CORSPermissiveJSRule(),
    JWTWeakJSRule(),
    InsecureUploadJSRule(),
    TemplateInjectionRule(),
    RegexDOSRule(),
]
