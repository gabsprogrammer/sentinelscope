"""
SentinelScope - Python SAST Rules
Security rules for Python source code analysis.

Each rule is an AST visitor that detects specific security antipatterns.
"""

from __future__ import annotations

import ast
import re
from abc import ABC, abstractmethod
from typing import Any

from packages.common.models import Finding, Severity, Confidence, FindingCategory


class PythonRule(ABC):
    """Base class for Python SAST rules."""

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
    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        """Run the rule against an AST tree."""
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


# ─── Rule Implementations ───────────────────────────────────────────

class EvalExecRule(PythonRule):
    rule_id = "PY001"
    title = "Use of eval() or exec()"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.BACKEND
    cwe = "CWE-95"
    owasp = "A03:2021 - Injection"
    description = "eval() and exec() execute arbitrary code and can lead to code injection if user input is passed."
    recommendation = "Avoid eval/exec. Use ast.literal_eval() for safe evaluation of literals, or redesign the logic."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
                    findings.append(self._make_finding(
                        filepath, node.lineno,
                        evidence=f"Call to {func.id}() at line {node.lineno}",
                    ))
        return findings


class SubprocessRule(PythonRule):
    rule_id = "PY002"
    title = "Subprocess Call Without shell=False"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-78"
    owasp = "A03:2021 - Injection"
    description = "subprocess calls with shell=True or unsanitized input can lead to command injection."
    recommendation = "Use subprocess with shell=False and pass arguments as a list. Never pass user input directly."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        subprocess_funcs = {"call", "run", "Popen", "check_output", "check_call"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = self._get_call_name(node)
                if any(func_name.endswith(f".{sf}") or func_name == sf for sf in subprocess_funcs):
                    if any(func_name.startswith(p) for p in ("subprocess.", "os.system", "os.popen")):
                        # Check if shell=True
                        for kw in node.keywords:
                            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                findings.append(self._make_finding(
                                    filepath, node.lineno,
                                    evidence=f"subprocess call with shell=True at line {node.lineno}",
                                ))
                                break
                if func_name in ("os.system", "os.popen"):
                    findings.append(self._make_finding(
                        filepath, node.lineno,
                        evidence=f"{func_name}() call at line {node.lineno}",
                    ))
        return findings

    @staticmethod
    def _get_call_name(node: ast.Call) -> str:
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            return node.func.attr
        elif isinstance(node.func, ast.Name):
            return node.func.id
        return ""


class PickleRule(PythonRule):
    rule_id = "PY003"
    title = "Insecure Deserialization with pickle"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.BACKEND
    cwe = "CWE-502"
    owasp = "A08:2021 - Software and Data Integrity Failures"
    description = "pickle.loads/load can execute arbitrary code during deserialization."
    recommendation = "Use JSON or other safe serialization formats. If pickle is required, use hmac verification."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = self._get_func_name(node)
                if name in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
                            "shelve.open", "marshal.loads", "marshal.load"):
                    findings.append(self._make_finding(
                        filepath, node.lineno,
                        evidence=f"{name}() at line {node.lineno}",
                    ))
        return findings

    @staticmethod
    def _get_func_name(node: ast.Call) -> str:
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return ""


class YamlLoadRule(PythonRule):
    rule_id = "PY004"
    title = "Insecure YAML Loading"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.BACKEND
    cwe = "CWE-502"
    owasp = "A08:2021 - Software and Data Integrity Failures"
    description = "yaml.load() without Loader=SafeLoader can execute arbitrary Python code."
    recommendation = "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    if node.func.value.id == "yaml" and node.func.attr == "load":
                        has_safe_loader = any(
                            kw.arg == "Loader" and "safe" in ast.dump(kw.value).lower()
                            for kw in node.keywords
                        )
                        if not has_safe_loader:
                            findings.append(self._make_finding(
                                filepath, node.lineno,
                                evidence=f"yaml.load() without SafeLoader at line {node.lineno}",
                            ))
        return findings


class HardcodedSecretRule(PythonRule):
    rule_id = "PY005"
    title = "Hardcoded Secret or Credential"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    cwe = "CWE-798"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "Hardcoded passwords, API keys, or tokens found in source code."
    recommendation = "Move secrets to environment variables or a secrets manager."

    SECRET_PATTERNS = [
        (r"""(?:password|passwd|pwd|secret|api[_-]?key|token|auth)\s*=\s*['"]([^'"]{6,})['"]""", "Assignment"),
        (r"""(?:PASSWORD|SECRET|API_KEY|TOKEN|AUTH)\s*=\s*['"]([^'"]{6,})['"]""", "Constant"),
    ]

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(source.split("\n"), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for pattern, _ in self.SECRET_PATTERNS:
                match = re.search(pattern, line, re.IGNORECASE)
                if match:
                    value = match.group(1)
                    # Filter out obvious non-secrets
                    if value.lower() in ("none", "null", "true", "false", "test", "example", "changeme", "placeholder"):
                        continue
                    sanitized = value[:4] + "..." + value[-2:] if len(value) > 6 else "****"
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Potential secret: {sanitized} at line {i}",
                    ))
                    break  # One finding per line
        return findings


class SQLInjectionRule(PythonRule):
    rule_id = "PY006"
    title = "Potential SQL Injection (String Concatenation)"
    severity = Severity.CRITICAL
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-89"
    owasp = "A03:2021 - Injection"
    description = "SQL queries built using string formatting or concatenation may be vulnerable to SQL injection."
    recommendation = "Use parameterized queries or ORM methods. Never concatenate user input into SQL strings."

    SQL_PATTERNS = [
        r"""(?:execute|cursor\.execute)\s*\(\s*(?:f['\"]|['\"].*%|.*\.format\()""",
        r"""(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)\s+.*(?:\+\s*\w+|%[sd]|\.format\(|{.*})""",
    ]

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(source.split("\n"), 1):
            for pattern in self.SQL_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"SQL string construction at line {i}: {line.strip()[:100]}",
                    ))
                    break
        return findings


class TLSVerifyRule(PythonRule):
    rule_id = "PY007"
    title = "TLS Certificate Verification Disabled"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.CONFIGURATION
    cwe = "CWE-295"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "Disabling TLS certificate verification makes connections vulnerable to MITM attacks."
    recommendation = "Never set verify=False in production. Use proper certificate management."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        findings.append(self._make_finding(
                            filepath, node.lineno,
                            evidence=f"verify=False at line {node.lineno}",
                        ))
        return findings


class PathTraversalRule(PythonRule):
    rule_id = "PY008"
    title = "Potential Path Traversal"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-22"
    owasp = "A01:2021 - Broken Access Control"
    description = "File operations with user-controlled paths may allow path traversal attacks."
    recommendation = "Validate and sanitize file paths. Use os.path.realpath() and check against an allowed base directory."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        dangerous_funcs = {"open", "os.path.join"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    func_name = f"{node.func.value.id}.{node.func.attr}"

                if func_name in dangerous_funcs:
                    # Check if any argument uses f-string or format
                    for arg in node.args:
                        if isinstance(arg, ast.JoinedStr):  # f-string
                            findings.append(self._make_finding(
                                filepath, node.lineno,
                                evidence=f"{func_name}() with f-string path at line {node.lineno}",
                            ))
                        elif isinstance(arg, ast.Call) and hasattr(arg.func, 'attr') and arg.func.attr == 'format':
                            findings.append(self._make_finding(
                                filepath, node.lineno,
                                evidence=f"{func_name}() with .format() path at line {node.lineno}",
                            ))
        return findings


class SSRFSinkRule(PythonRule):
    rule_id = "PY009"
    title = "Potential SSRF Sink"
    severity = Severity.HIGH
    confidence = Confidence.LOW
    category = FindingCategory.BACKEND
    cwe = "CWE-918"
    owasp = "A10:2021 - Server-Side Request Forgery"
    description = "HTTP request functions called with potentially user-controlled URLs."
    recommendation = "Validate and restrict URLs to allowed schemes and hosts. Use an allowlist for external requests."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        http_funcs = {
            "requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch",
            "httpx.get", "httpx.post", "urllib.request.urlopen", "urlopen",
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    func_name = f"{node.func.value.id}.{node.func.attr}"
                elif isinstance(node.func, ast.Name):
                    func_name = node.func.id

                if func_name in http_funcs and node.args:
                    first_arg = node.args[0]
                    # Flag if argument is not a constant string
                    if not isinstance(first_arg, ast.Constant):
                        findings.append(self._make_finding(
                            filepath, node.lineno,
                            evidence=f"{func_name}() with dynamic URL at line {node.lineno}",
                        ))
        return findings


class DebugModeRule(PythonRule):
    rule_id = "PY010"
    title = "Debug Mode Enabled"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.CONFIGURATION
    cwe = "CWE-215"
    owasp = "A05:2021 - Security Misconfiguration"
    description = "Debug mode enabled in framework configuration."
    recommendation = "Set DEBUG=False for production deployments."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        patterns = [
            r"""DEBUG\s*=\s*True""",
            r"""app\.debug\s*=\s*True""",
            r"""app\.run\(.*debug\s*=\s*True""",
            r"""FLASK_DEBUG\s*=\s*['"]?1['"]?""",
        ]
        for i, line in enumerate(source.split("\n"), 1):
            for pattern in patterns:
                if re.search(pattern, line):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Debug mode enabled at line {i}: {line.strip()[:80]}",
                    ))
                    break
        return findings


class CORSPermissiveRule(PythonRule):
    rule_id = "PY011"
    title = "Permissive CORS Configuration"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.CONFIGURATION
    cwe = "CWE-942"
    owasp = "A05:2021 - Security Misconfiguration"
    description = "CORS configured to allow all origins ('*') which may expose the API to cross-site attacks."
    recommendation = "Restrict CORS origins to specific trusted domains."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        patterns = [
            r"""allow_origins\s*=\s*\[['"]?\*['"]?\]""",
            r"""CORS_ALLOW_ALL_ORIGINS\s*=\s*True""",
            r"""CORS_ORIGIN_ALLOW_ALL\s*=\s*True""",
            r"""Access-Control-Allow-Origin.*\*""",
            r"""cors\(.*origin.*\*""",
        ]
        for i, line in enumerate(source.split("\n"), 1):
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Permissive CORS at line {i}: {line.strip()[:80]}",
                    ))
                    break
        return findings


class JWTWeakRule(PythonRule):
    rule_id = "PY012"
    title = "Weak JWT Configuration"
    severity = Severity.HIGH
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-347"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "JWT configured with weak algorithms or disabled verification."
    recommendation = "Use strong JWT algorithms (RS256, ES256). Never disable signature verification."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        patterns = [
            (r"""algorithms?\s*=\s*\[?['"]none['"]""", "JWT algorithm set to 'none'"),
            (r"""verify\s*=\s*False""", "JWT verification disabled"),
            (r"""algorithms?\s*=\s*\[?['"]HS256['"]""", "JWT using HS256 (consider RS256 for production)"),
            (r"""options\s*=\s*{.*'verify_signature'\s*:\s*False""", "JWT signature verification disabled"),
        ]
        for i, line in enumerate(source.split("\n"), 1):
            for pattern, desc in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"{desc} at line {i}",
                        description=desc,
                    ))
                    break
        return findings


class InsecureUploadRule(PythonRule):
    rule_id = "PY013"
    title = "Potentially Insecure File Upload"
    severity = Severity.MEDIUM
    confidence = Confidence.LOW
    category = FindingCategory.BACKEND
    cwe = "CWE-434"
    owasp = "A04:2021 - Insecure Design"
    description = "File upload handling without apparent validation of file type, size, or content."
    recommendation = "Validate file extension, MIME type, and size. Store in safe location outside web root."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        patterns = [
            r"""\.save\(\s*(?:os\.path\.join|f['\"]|.*filename)""",
            r"""UploadFile""",
            r"""FileField""",
            r"""request\.files""",
        ]
        for i, line in enumerate(source.split("\n"), 1):
            for pattern in patterns:
                if re.search(pattern, line):
                    # Check if there's validation nearby (simple heuristic)
                    context = source.split("\n")[max(0, i-5):i+5]
                    has_validation = any(
                        re.search(r"(?:allowed|valid|check|verify|extension|mime|content.type|size)", ctx, re.IGNORECASE)
                        for ctx in context
                    )
                    if not has_validation:
                        findings.append(self._make_finding(
                            filepath, i,
                            evidence=f"File upload without apparent validation at line {i}",
                        ))
                    break
        return findings


class SensitiveLoggingRule(PythonRule):
    rule_id = "PY014"
    title = "Logging of Sensitive Data"
    severity = Severity.MEDIUM
    confidence = Confidence.LOW
    category = FindingCategory.BACKEND
    cwe = "CWE-532"
    owasp = "A09:2021 - Security Logging and Monitoring Failures"
    description = "Sensitive data (passwords, tokens) may be logged."
    recommendation = "Never log sensitive data. Use redaction or masking for log output."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        log_pattern = r"""(?:logger?\.|logging\.)(?:info|debug|warning|error|critical)\s*\(.*(?:password|token|secret|key|credential|ssn|credit)"""
        for i, line in enumerate(source.split("\n"), 1):
            if re.search(log_pattern, line, re.IGNORECASE):
                findings.append(self._make_finding(
                    filepath, i,
                    evidence=f"Potential sensitive data logging at line {i}",
                ))
        return findings


class InsecureDeserializationRule(PythonRule):
    rule_id = "PY015"
    title = "Insecure Deserialization"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.BACKEND
    cwe = "CWE-502"
    owasp = "A08:2021 - Software and Data Integrity Failures"
    description = "Use of insecure deserialization functions that can execute arbitrary code."
    recommendation = "Use JSON for data serialization. If pickle/marshal is needed, verify data integrity with HMAC."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        patterns = [
            r"""jsonpickle\.decode""",
            r"""dill\.loads?""",
            r"""cloudpickle\.loads?""",
            r"""torch\.load\s*\(""",
        ]
        for i, line in enumerate(source.split("\n"), 1):
            for pattern in patterns:
                if re.search(pattern, line):
                    findings.append(self._make_finding(
                        filepath, i,
                        evidence=f"Insecure deserialization at line {i}: {line.strip()[:80]}",
                    ))
                    break
        return findings


class ExcessivePermissionsRule(PythonRule):
    rule_id = "PY016"
    title = "Excessive File Permissions"
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    category = FindingCategory.CONFIGURATION
    cwe = "CWE-732"
    owasp = "A01:2021 - Broken Access Control"
    description = "File created with overly permissive permissions (world-readable/writable)."
    recommendation = "Use restricted permissions (e.g., 0o600 or 0o644) for sensitive files."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    func_name = f"{node.func.value.id}.{node.func.attr}"

                if func_name == "os.chmod":
                    for arg in node.args[1:]:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, int):
                            if arg.value & 0o002:  # World-writable
                                findings.append(self._make_finding(
                                    filepath, node.lineno,
                                    evidence=f"os.chmod with world-writable permissions at line {node.lineno}",
                                ))
        return findings


class RequestsInsecureRule(PythonRule):
    rule_id = "PY017"
    title = "Insecure requests Usage"
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.BACKEND
    cwe = "CWE-319"
    owasp = "A02:2021 - Cryptographic Failures"
    description = "HTTP requests made with insecure configuration or to HTTP endpoints."
    recommendation = "Use HTTPS URLs and enable certificate verification."

    def check(self, tree: ast.AST, source: str, filepath: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(source.split("\n"), 1):
            if re.search(r"""requests\.\w+\s*\(\s*['"]http://""", line):
                findings.append(self._make_finding(
                    filepath, i,
                    evidence=f"HTTP request to unencrypted endpoint at line {i}",
                ))
        return findings


# ─── Rule Registry ──────────────────────────────────────────────────
PYTHON_RULES: list[PythonRule] = [
    EvalExecRule(),
    SubprocessRule(),
    PickleRule(),
    YamlLoadRule(),
    HardcodedSecretRule(),
    SQLInjectionRule(),
    TLSVerifyRule(),
    PathTraversalRule(),
    SSRFSinkRule(),
    DebugModeRule(),
    CORSPermissiveRule(),
    JWTWeakRule(),
    InsecureUploadRule(),
    SensitiveLoggingRule(),
    InsecureDeserializationRule(),
    ExcessivePermissionsRule(),
    RequestsInsecureRule(),
]
