"""
SentinelScope - Security Posture Analyzer
Evaluates security configuration and identifies misconfigurations.

All checks are passive and based on publicly observable information.
No exploitation, brute force, or active testing is performed.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse, urljoin

import httpx

from packages.common.config import settings
from packages.common.logging import get_logger
from packages.common.models import (
    Finding,
    ReconResult,
    Severity,
    Confidence,
    FindingCategory,
)

logger = get_logger(__name__)

# Common exposed files to check (only GET, no brute force)
EXPOSED_FILE_PATHS = [
    ("/.env", "Environment configuration file"),
    ("/.git/HEAD", "Git repository metadata"),
    ("/.git/config", "Git configuration"),
    ("/debug", "Debug endpoint"),
    ("/.DS_Store", "macOS directory metadata"),
    ("/phpinfo.php", "PHP info page"),
    ("/server-status", "Apache server status"),
    ("/elmah.axd", "ASP.NET error log"),
    ("/.well-known/security.txt", "Security contact info"),
    ("/wp-config.php.bak", "WordPress config backup"),
    ("/config.json", "Configuration file"),
    ("/config.yaml", "Configuration file"),
    ("/config.yml", "Configuration file"),
    ("/.dockerenv", "Docker environment indicator"),
    ("/manifest.json", "Web app manifest"),
    ("/package.json", "Node.js package manifest"),
    ("/composer.json", "PHP Composer manifest"),
    ("/.htaccess", "Apache configuration"),
    ("/web.config", "IIS configuration"),
    ("/crossdomain.xml", "Flash cross-domain policy"),
]

# Patterns for secrets in JavaScript
SECRET_PATTERNS = [
    (r"""(?:api[_-]?key|apikey)\s*[:=]\s*['"`]([^'"`\s]{10,})['"`]""", "API Key"),
    (r"""(?:secret|password|passwd|pwd)\s*[:=]\s*['"`]([^'"`\s]{6,})['"`]""", "Secret/Password"),
    (r"""(?:access[_-]?token|auth[_-]?token)\s*[:=]\s*['"`]([^'"`\s]{10,})['"`]""", "Access Token"),
    (r"""(?:aws[_-]?access|AWS_ACCESS)\s*[:=]\s*['"`]([A-Z0-9]{16,})['"`]""", "AWS Key"),
    (r"""(?:firebase|FIREBASE)\s*[:=]?\s*['"`]([A-Za-z0-9\-_]{20,})['"`]""", "Firebase Key"),
    (r"""(?:stripe|STRIPE)\s*[:=]?\s*['"`](sk_[a-zA-Z0-9_]{20,})['"`]""", "Stripe Secret Key"),
    (r"""(?:private[_-]?key)\s*[:=]\s*['"`]([^'"`\s]{10,})['"`]""", "Private Key"),
    (r"""(?:BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY)""", "PEM Private Key"),
    (r"""(?:ghp_[a-zA-Z0-9]{36})""", "GitHub Personal Access Token"),
    (r"""(?:glpat-[a-zA-Z0-9_\-]{20,})""", "GitLab Access Token"),
]

# Patterns for internal URLs leaked in bundles
INTERNAL_URL_PATTERNS = [
    r"""['"`](https?://(?:192\.168|10\.|172\.(?:1[6-9]|2\d|3[01]))[^'"`\s]*)['"`]""",
    r"""['"`](https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)[^'"`\s]*)['"`]""",
    r"""['"`](https?://[^'"`\s]*\.(?:internal|local|intranet|corp|private)[^'"`\s]*)['"`]""",
    r"""['"`](https?://[^'"`\s]*\.(?:staging|dev|test|qa|sandbox)[^'"`\s]*)['"`]""",
]


class SecurityPostureAnalyzer:
    """
    Analyzes the security posture of a web application based on
    publicly observable information.
    
    This analyzer:
    - Checks security header configuration
    - Identifies cookie security issues
    - Detects exposed sensitive files (linked/publicly accessible, no brute force)
    - Finds hardcoded secrets in public JavaScript
    - Identifies leaked internal URLs
    - Checks for sourcemap exposure
    - Evaluates form protections
    - All checks are passive and non-intrusive
    """

    def __init__(self) -> None:
        self.timeout = settings.scan_timeout
        self.user_agent = settings.scan_user_agent
        self.rate_limit = settings.scan_rate_limit

    async def analyze(self, url: str, recon: ReconResult) -> list[Finding]:
        """
        Perform security posture analysis on recon results.
        
        Args:
            url: The target URL.
            recon: Results from passive reconnaissance.
            
        Returns:
            List of security findings.
        """
        findings: list[Finding] = []

        # 1. Security Headers Analysis
        findings.extend(self._check_security_headers(recon))

        # 2. Cookie Security
        findings.extend(self._check_cookies(recon))

        # 3. HTTPS / TLS
        findings.extend(self._check_tls(url, recon))

        # 4. Exposed Sensitive Files
        exposed = await self._check_exposed_files(url)
        findings.extend(exposed)

        # 5. Secrets in JavaScript
        findings.extend(await self._check_js_secrets(url, recon))

        # 6. Internal URLs in Bundles
        findings.extend(self._check_internal_urls(recon))

        # 7. Sourcemap Exposure
        findings.extend(await self._check_sourcemaps(url, recon))

        # 8. Form Security
        findings.extend(self._check_forms(recon))

        # 9. Debug Mode Indicators
        findings.extend(self._check_debug_indicators(recon))

        # 10. Admin Panels (only from public links, no brute force)
        findings.extend(self._check_admin_panels(recon))

        logger.info("Security analysis complete: %d findings", len(findings))
        return findings

    def _check_security_headers(self, recon: ReconResult) -> list[Finding]:
        """Generate findings for missing or misconfigured security headers."""
        findings = []
        header_severity = {
            "Content-Security-Policy": Severity.HIGH,
            "Strict-Transport-Security": Severity.HIGH,
            "X-Content-Type-Options": Severity.MEDIUM,
            "X-Frame-Options": Severity.MEDIUM,
            "Referrer-Policy": Severity.LOW,
            "Permissions-Policy": Severity.LOW,
            "Cross-Origin-Opener-Policy": Severity.LOW,
            "Cross-Origin-Resource-Policy": Severity.LOW,
            "Cross-Origin-Embedder-Policy": Severity.INFO,
        }
        header_cwe = {
            "Content-Security-Policy": "CWE-693",
            "Strict-Transport-Security": "CWE-319",
            "X-Content-Type-Options": "CWE-16",
            "X-Frame-Options": "CWE-1021",
            "Referrer-Policy": "CWE-200",
        }

        for sh in recon.security_headers:
            if not sh.present:
                findings.append(Finding(
                    title=f"Missing Security Header: {sh.name}",
                    description=(
                        f"The security header '{sh.name}' is not present in the response. "
                        f"This header helps protect against common web attacks."
                    ),
                    evidence=f"Header '{sh.name}' was not found in the response headers.",
                    location="HTTP Response Headers",
                    severity=header_severity.get(sh.name, Severity.LOW),
                    confidence=Confidence.HIGH,
                    category=FindingCategory.CONFIGURATION,
                    recommendation=f"Add the '{sh.name}' header with appropriate values.",
                    cwe=header_cwe.get(sh.name),
                    owasp="A05:2021 - Security Misconfiguration",
                ))
            elif not sh.is_secure:
                findings.append(Finding(
                    title=f"Weak Security Header Configuration: {sh.name}",
                    description=(
                        f"The header '{sh.name}' is present but may not be "
                        f"configured securely: {sh.notes}"
                    ),
                    evidence=f"{sh.name}: {sh.value}",
                    location="HTTP Response Headers",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.CONFIGURATION,
                    recommendation=f"Review and strengthen the '{sh.name}' header configuration.",
                    cwe=header_cwe.get(sh.name),
                    owasp="A05:2021 - Security Misconfiguration",
                ))

        return findings

    def _check_cookies(self, recon: ReconResult) -> list[Finding]:
        """Check cookie security flags."""
        findings = []
        for cookie in recon.cookies:
            if cookie.issues:
                findings.append(Finding(
                    title=f"Insecure Cookie: {cookie.name}",
                    description=(
                        f"Cookie '{cookie.name}' has security issues: "
                        f"{'; '.join(cookie.issues)}"
                    ),
                    evidence=(
                        f"Cookie: {cookie.name}, Secure={cookie.secure}, "
                        f"HttpOnly={cookie.httponly}, SameSite={cookie.samesite}"
                    ),
                    location="HTTP Cookies",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.CONFIGURATION,
                    recommendation=(
                        f"Set appropriate flags for cookie '{cookie.name}': "
                        f"Secure, HttpOnly, SameSite=Lax or Strict."
                    ),
                    cwe="CWE-614",
                    owasp="A05:2021 - Security Misconfiguration",
                ))
        return findings

    def _check_tls(self, url: str, recon: ReconResult) -> list[Finding]:
        """Check TLS/HTTPS usage."""
        findings = []
        if not url.startswith("https://"):
            findings.append(Finding(
                title="No HTTPS Encryption",
                description="The target URL uses HTTP instead of HTTPS, meaning traffic is unencrypted.",
                evidence=f"URL scheme: {urlparse(url).scheme}",
                location=url,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                category=FindingCategory.CONFIGURATION,
                recommendation="Enable HTTPS with a valid TLS certificate.",
                cwe="CWE-319",
                owasp="A02:2021 - Cryptographic Failures",
            ))
        return findings

    async def _check_exposed_files(self, url: str) -> list[Finding]:
        """Check for commonly exposed sensitive files (passive, no brute force)."""
        findings = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port and parsed.port not in (80, 443):
            base += f":{parsed.port}"

        async with httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent},
            follow_redirects=False,
            verify=True,
        ) as client:
            for path, desc in EXPOSED_FILE_PATHS:
                try:
                    await asyncio.sleep(self.rate_limit)
                    response = await client.head(base + path)
                    if response.status_code == 200:
                        # Verify it's not a generic 200 (soft 404)
                        content_type = response.headers.get("content-type", "")
                        content_length = int(response.headers.get("content-length", "0"))
                        if content_length > 0 and "text/html" not in content_type:
                            findings.append(Finding(
                                title=f"Exposed Sensitive File: {path}",
                                description=(
                                    f"{desc} is publicly accessible at {base}{path}. "
                                    f"This may leak sensitive configuration or internal information."
                                ),
                                evidence=(
                                    f"HTTP {response.status_code} at {base}{path}, "
                                    f"Content-Type: {content_type}, Size: {content_length}B"
                                ),
                                location=f"{base}{path}",
                                severity=Severity.HIGH if ".env" in path or "secret" in path.lower() else Severity.MEDIUM,
                                confidence=Confidence.MEDIUM,
                                category=FindingCategory.EXPOSURE,
                                recommendation=f"Restrict access to {path} or remove it from the web root.",
                                cwe="CWE-538",
                                owasp="A05:2021 - Security Misconfiguration",
                            ))
                except (httpx.TimeoutException, httpx.ConnectError):
                    continue
                except Exception:
                    continue

        return findings

    async def _check_js_secrets(self, url: str, recon: ReconResult) -> list[Finding]:
        """Check for hardcoded secrets in publicly accessible JavaScript files."""
        findings = []

        async with httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent},
            verify=True,
        ) as client:
            for script_url in recon.scripts[:20]:  # Limit to first 20 scripts
                try:
                    await asyncio.sleep(self.rate_limit)
                    if not script_url.startswith(("http://", "https://")):
                        script_url = urljoin(url, script_url)
                    resp = await client.get(script_url)
                    if resp.status_code != 200:
                        continue
                    js_content = resp.text[:500000]  # Limit to 500KB

                    for pattern, secret_type in SECRET_PATTERNS:
                        matches = re.findall(pattern, js_content, re.IGNORECASE)
                        if matches:
                            # Sanitize the evidence (don't show full secrets)
                            sanitized = [m[:8] + "..." + m[-4:] if len(m) > 12 else m[:4] + "..." for m in matches[:3]]
                            findings.append(Finding(
                                title=f"Potential Hardcoded {secret_type} in JavaScript",
                                description=(
                                    f"A pattern matching a {secret_type} was found in a public "
                                    f"JavaScript file. This could be an actual secret or a false positive."
                                ),
                                evidence=(
                                    f"Pattern found in: {script_url}\n"
                                    f"Sanitized matches: {', '.join(sanitized)}"
                                ),
                                location=script_url,
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                category=FindingCategory.SECRET,
                                recommendation=(
                                    "Verify if this is an actual secret. If so, rotate it immediately "
                                    "and move it to server-side environment variables."
                                ),
                                cwe="CWE-798",
                                owasp="A02:2021 - Cryptographic Failures",
                            ))
                except Exception:
                    continue

        return findings

    def _check_internal_urls(self, recon: ReconResult) -> list[Finding]:
        """Check for internal/private URLs leaked in JavaScript bundles."""
        findings = []
        all_content = " ".join(recon.scripts) + " ".join(ep.url for ep in recon.endpoints)

        for pattern in INTERNAL_URL_PATTERNS:
            matches = re.findall(pattern, all_content, re.IGNORECASE)
            if matches:
                unique = list(set(matches))[:5]
                findings.append(Finding(
                    title="Internal URLs Leaked in Public Assets",
                    description=(
                        "Internal or development URLs were found in publicly accessible "
                        "JavaScript bundles or HTML content."
                    ),
                    evidence=f"Internal URLs found: {', '.join(unique)}",
                    location="JavaScript bundles / HTML",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.EXPOSURE,
                    recommendation="Remove internal URLs from client-side code and build artifacts.",
                    cwe="CWE-200",
                    owasp="A01:2021 - Broken Access Control",
                ))
                break

        return findings

    async def _check_sourcemaps(self, url: str, recon: ReconResult) -> list[Finding]:
        """Check if JavaScript source maps are publicly accessible."""
        findings = []

        async with httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent},
            verify=True,
        ) as client:
            for script_url in recon.scripts[:10]:
                map_url = script_url + ".map"
                try:
                    await asyncio.sleep(self.rate_limit)
                    if not map_url.startswith(("http://", "https://")):
                        map_url = urljoin(url, map_url)
                    resp = await client.head(map_url)
                    if resp.status_code == 200:
                        findings.append(Finding(
                            title="JavaScript Source Map Exposed",
                            description=(
                                "A JavaScript source map file is publicly accessible. "
                                "Source maps can reveal original source code, comments, "
                                "and internal logic."
                            ),
                            evidence=f"Source map accessible at: {map_url}",
                            location=map_url,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            category=FindingCategory.EXPOSURE,
                            recommendation="Disable source maps in production builds or restrict access.",
                            cwe="CWE-540",
                            owasp="A05:2021 - Security Misconfiguration",
                        ))
                        break  # One finding is enough
                except Exception:
                    continue

        return findings

    def _check_forms(self, recon: ReconResult) -> list[Finding]:
        """Check form security (CSRF tokens, sensitive fields)."""
        findings = []
        for form in recon.forms:
            # Check for CSRF
            if form.get("method", "GET").upper() == "POST" and form.get("has_csrf_token") == "False":
                findings.append(Finding(
                    title="Form Without CSRF Token",
                    description=(
                        f"A POST form was found without an apparent CSRF token. "
                        f"Action: {form.get('action', 'unknown')}"
                    ),
                    evidence=f"Form: action={form.get('action')}, method={form.get('method')}, inputs={form.get('inputs')}",
                    location=form.get("action", "unknown"),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.FRONTEND,
                    recommendation="Add CSRF protection to all state-changing forms.",
                    cwe="CWE-352",
                    owasp="A01:2021 - Broken Access Control",
                ))

            # Check for password fields on HTTP
            inputs_str = form.get("inputs", "").lower()
            if "password" in inputs_str:
                findings.append(Finding(
                    title="Password Field Detected in Form",
                    description="A form with a password input field was detected. Ensure secure handling.",
                    evidence=f"Form with password field: {form.get('action', 'unknown')}",
                    location=form.get("action", "unknown"),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    category=FindingCategory.FRONTEND,
                    recommendation="Ensure password fields are on HTTPS pages with autocomplete=off for sensitive forms.",
                ))

        return findings

    def _check_debug_indicators(self, recon: ReconResult) -> list[Finding]:
        """Check for debug mode indicators in the frontend."""
        findings = []
        debug_patterns = [
            (r"DEBUG\s*[:=]\s*[Tt]rue", "DEBUG flag set to True"),
            (r"debug[\-_]?mode\s*[:=]\s*[Tt]rue", "Debug mode enabled"),
            (r"console\.(?:log|debug|warn|error)\s*\(", None),  # Skip, too common
            (r"sourceMappingURL", "Source mapping URL present"),
            (r"\/\/\s*TODO|\/\/\s*FIXME|\/\/\s*HACK|\/\/\s*XXX", None),  # Development comments
            (r"(?:django|flask|express).*debug", "Framework debug mode indicator"),
            (r"stack[\-_]?trace", "Stack trace exposure"),
            (r"Traceback\s*\(most\s*recent", "Python traceback exposed"),
        ]

        headers_str = " ".join(f"{k}:{v}" for k, v in recon.response_headers.items())
        meta_str = " ".join(f"{k}:{v}" for k, v in recon.meta_tags.items())
        content = headers_str + " " + meta_str

        for pattern, description in debug_patterns:
            if description and re.search(pattern, content, re.IGNORECASE):
                findings.append(Finding(
                    title="Debug Mode Indicator Detected",
                    description=f"Indicator of debug mode: {description}",
                    evidence=f"Pattern matched: {pattern}",
                    location="Response headers / meta tags",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.CONFIGURATION,
                    recommendation="Ensure debug mode is disabled in production.",
                    cwe="CWE-215",
                    owasp="A05:2021 - Security Misconfiguration",
                ))

        return findings

    def _check_admin_panels(self, recon: ReconResult) -> list[Finding]:
        """
        Check for admin panels found via public links ONLY.
        NO brute force or directory enumeration.
        """
        findings = []
        admin_patterns = [
            r"/admin",
            r"/dashboard",
            r"/wp-admin",
            r"/administrator",
            r"/manage",
            r"/control[_-]?panel",
            r"/cms",
            r"/backend",
            r"/portal",
        ]

        # Only check endpoints that were discovered passively
        for endpoint in recon.endpoints:
            for pattern in admin_patterns:
                if re.search(pattern, endpoint.url, re.IGNORECASE):
                    findings.append(Finding(
                        title="Admin Panel Reference Found in Public Assets",
                        description=(
                            f"A reference to what appears to be an admin panel was found "
                            f"in publicly accessible content: {endpoint.url}"
                        ),
                        evidence=f"Endpoint: {endpoint.url}, found in: {endpoint.source}",
                        location=endpoint.url,
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        category=FindingCategory.EXPOSURE,
                        recommendation=(
                            "Verify that admin panels are properly secured with "
                            "authentication, authorization, and IP restrictions."
                        ),
                        cwe="CWE-200",
                        owasp="A01:2021 - Broken Access Control",
                    ))
                    break

        return findings


# Required import for async
import asyncio
