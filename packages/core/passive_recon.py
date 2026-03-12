"""
SentinelScope - Passive Web Reconnaissance Module
Collects publicly visible information from authorized web targets.

All operations are passive and non-intrusive:
- Standard GET/HEAD requests only
- Respects rate limits
- No authentication attempts
- No form submissions
- No brute force or fuzzing
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from packages.common.config import settings
from packages.common.logging import get_logger
from packages.common.models import (
    CookieAnalysis,
    EndpointInfo,
    ReconResult,
    SecurityHeader,
    TechnologyFingerprint,
    Confidence,
)

logger = get_logger(__name__)

# Technology signatures for passive fingerprinting
TECH_SIGNATURES: list[dict] = [
    # Frameworks
    {"name": "React", "category": "framework", "patterns": [r"react(?:\.production|\.development|dom)", r"__NEXT_DATA__", r"_reactRootContainer"]},
    {"name": "Next.js", "category": "framework", "patterns": [r"__NEXT_DATA__", r"/_next/static", r"next/dist"]},
    {"name": "Vue.js", "category": "framework", "patterns": [r"vue(?:\.runtime|\.global|\.esm)", r"__vue__", r"v-cloak"]},
    {"name": "Nuxt.js", "category": "framework", "patterns": [r"__NUXT__", r"/_nuxt/"]},
    {"name": "Angular", "category": "framework", "patterns": [r"ng-version", r"angular(?:\.min)?\.js", r"ng-app"]},
    {"name": "Svelte", "category": "framework", "patterns": [r"__svelte", r"svelte(?:kit)?"]},
    {"name": "jQuery", "category": "library", "patterns": [r"jquery(?:\.min)?\.js", r"jQuery"]},
    {"name": "Bootstrap", "category": "library", "patterns": [r"bootstrap(?:\.min)?\.(?:js|css)", r"bootstrap-"]},
    {"name": "Tailwind CSS", "category": "library", "patterns": [r"tailwindcss", r"tailwind\.config"]},
    # Servers
    {"name": "Nginx", "category": "server", "header": "server", "patterns": [r"nginx"]},
    {"name": "Apache", "category": "server", "header": "server", "patterns": [r"apache"]},
    {"name": "Express", "category": "server", "header": "x-powered-by", "patterns": [r"express"]},
    # CMS / Platforms
    {"name": "WordPress", "category": "cms", "patterns": [r"wp-content", r"wp-includes", r"wordpress"]},
    {"name": "Django", "category": "framework", "patterns": [r"csrfmiddlewaretoken", r"__admin_media_prefix__", r"django"]},
    {"name": "Flask", "category": "framework", "patterns": [r"flask", r"werkzeug"]},
    {"name": "FastAPI", "category": "framework", "patterns": [r"fastapi", r"/docs#", r"/openapi\.json"]},
    {"name": "Rails", "category": "framework", "patterns": [r"rails", r"csrf-token", r"turbolinks"]},
    {"name": "Laravel", "category": "framework", "patterns": [r"laravel", r"XSRF-TOKEN"]},
    # Analytics & Services
    {"name": "Google Analytics", "category": "analytics", "patterns": [r"google-analytics\.com", r"gtag", r"UA-\d+"]},
    {"name": "Google Tag Manager", "category": "analytics", "patterns": [r"googletagmanager\.com", r"GTM-"]},
    {"name": "Cloudflare", "category": "cdn", "header": "server", "patterns": [r"cloudflare"]},
    {"name": "Vercel", "category": "platform", "header": "x-vercel-id", "patterns": [r"vercel"]},
]


class PassiveRecon:
    """
    Performs passive reconnaissance on authorized web targets.
    
    Collects only publicly visible information using standard HTTP requests.
    Never attempts authentication, form submission, or active exploitation.
    """

    def __init__(self) -> None:
        self.timeout = settings.scan_timeout
        self.user_agent = settings.scan_user_agent
        self.rate_limit = settings.scan_rate_limit

    async def analyze(self, url: str) -> ReconResult:
        """
        Perform full passive recon on a URL.
        
        Args:
            url: Authorized target URL to analyze.
            
        Returns:
            ReconResult with all collected information.
        """
        logger.info("Starting passive reconnaissance on: %s", url)
        result = ReconResult()

        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent},
            verify=True,
        ) as client:
            # Main page request
            try:
                response = await client.get(url)
                result.status_code = response.status_code
                result.response_headers = dict(response.headers)
                result.redirects = [str(r.url) for r in response.history]
                result.page_size_bytes = len(response.content)

                # Parse HTML
                html = response.text
                soup = BeautifulSoup(html, "lxml")

                # Collect data from the response
                result.title = self._extract_title(soup)
                result.security_headers = self._analyze_security_headers(response.headers)
                result.cookies = self._analyze_cookies(response)
                result.meta_tags = self._extract_meta_tags(soup)
                result.scripts = self._extract_scripts(soup, url)
                result.forms = self._extract_forms(soup)
                result.technologies = self._fingerprint_technologies(
                    response.headers, html, soup
                )
                result.endpoints = self._extract_endpoints(html, url)
                result.tls_info = self._check_tls(url)

            except httpx.TimeoutException:
                logger.warning("Timeout connecting to %s", url)
                return result
            except httpx.ConnectError as e:
                logger.warning("Connection error for %s: %s", url, str(e))
                return result

            # Fetch robots.txt
            await asyncio.sleep(self.rate_limit)
            result.robots_txt = await self._fetch_robots_txt(client, url)

            # Fetch sitemap
            await asyncio.sleep(self.rate_limit)
            result.sitemap_urls = await self._fetch_sitemap(client, url)

        logger.info(
            "Recon complete: status=%s, techs=%d, scripts=%d, endpoints=%d",
            result.status_code,
            len(result.technologies),
            len(result.scripts),
            len(result.endpoints),
        )
        return result

    def _analyze_security_headers(self, headers: httpx.Headers) -> list[SecurityHeader]:
        """Analyze the presence and quality of security headers."""
        checks = [
            ("Content-Security-Policy", self._evaluate_csp),
            ("Strict-Transport-Security", self._evaluate_hsts),
            ("X-Content-Type-Options", self._evaluate_xcto),
            ("X-Frame-Options", self._evaluate_xfo),
            ("Referrer-Policy", self._evaluate_referrer_policy),
            ("Permissions-Policy", self._evaluate_permissions_policy),
            ("Cross-Origin-Opener-Policy", self._evaluate_generic_present),
            ("Cross-Origin-Resource-Policy", self._evaluate_generic_present),
            ("Cross-Origin-Embedder-Policy", self._evaluate_generic_present),
        ]

        results = []
        for header_name, evaluator in checks:
            value = headers.get(header_name)
            present = value is not None
            is_secure, notes = evaluator(value) if present else (False, "Header is missing")
            results.append(SecurityHeader(
                name=header_name,
                present=present,
                value=value,
                is_secure=is_secure,
                notes=notes,
            ))
        return results

    @staticmethod
    def _evaluate_csp(value: str) -> tuple[bool, str]:
        issues = []
        if "unsafe-inline" in value:
            issues.append("Contains 'unsafe-inline'")
        if "unsafe-eval" in value:
            issues.append("Contains 'unsafe-eval'")
        if "*" in value.split():
            issues.append("Contains wildcard '*' source")
        if "default-src" not in value and "script-src" not in value:
            issues.append("Missing default-src and script-src directives")
        if not issues:
            return True, "CSP is configured and looks reasonable"
        return False, "; ".join(issues)

    @staticmethod
    def _evaluate_hsts(value: str) -> tuple[bool, str]:
        if "max-age" not in value.lower():
            return False, "Missing max-age directive"
        match = re.search(r"max-age=(\d+)", value, re.IGNORECASE)
        if match:
            age = int(match.group(1))
            if age < 31536000:
                return False, f"max-age={age} is less than recommended 31536000 (1 year)"
        if "includesubdomains" not in value.lower():
            return False, "Missing includeSubDomains"
        return True, "HSTS is properly configured"

    @staticmethod
    def _evaluate_xcto(value: str) -> tuple[bool, str]:
        if value.lower().strip() == "nosniff":
            return True, "Correctly set to 'nosniff'"
        return False, f"Unexpected value: {value}"

    @staticmethod
    def _evaluate_xfo(value: str) -> tuple[bool, str]:
        v = value.lower().strip()
        if v in ("deny", "sameorigin"):
            return True, f"Set to '{v}'"
        return False, f"Value '{value}' may not provide adequate protection"

    @staticmethod
    def _evaluate_referrer_policy(value: str) -> tuple[bool, str]:
        secure_values = {
            "no-referrer", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "no-referrer-when-downgrade",
        }
        if value.lower().strip() in secure_values:
            return True, f"Set to '{value}'"
        return False, f"Value '{value}' may leak referrer information"

    @staticmethod
    def _evaluate_permissions_policy(value: str) -> tuple[bool, str]:
        if value.strip():
            return True, "Permissions-Policy is configured"
        return False, "Empty Permissions-Policy header"

    @staticmethod
    def _evaluate_generic_present(value: str) -> tuple[bool, str]:
        if value and value.strip():
            return True, f"Present with value: {value}"
        return False, "Header present but empty"

    def _analyze_cookies(self, response: httpx.Response) -> list[CookieAnalysis]:
        """Analyze cookie security flags."""
        cookies = []
        for cookie in response.cookies.jar:
            issues = []
            secure = cookie.secure if hasattr(cookie, 'secure') else False
            # Check common cookie attributes from Set-Cookie header
            set_cookie_headers = response.headers.get_list("set-cookie")
            httponly = False
            samesite = None

            for sc in set_cookie_headers:
                if cookie.name.lower() in sc.lower():
                    if "httponly" in sc.lower():
                        httponly = True
                    if "samesite" in sc.lower():
                        match = re.search(r"samesite=(\w+)", sc, re.IGNORECASE)
                        if match:
                            samesite = match.group(1)
                    if "secure" in sc.lower():
                        secure = True
                    break

            if not secure:
                issues.append("Missing Secure flag")
            if not httponly:
                issues.append("Missing HttpOnly flag")
            if not samesite or samesite.lower() == "none":
                issues.append(f"SameSite is '{samesite or 'not set'}' - consider Lax or Strict")

            cookies.append(CookieAnalysis(
                name=cookie.name,
                secure=secure,
                httponly=httponly,
                samesite=samesite,
                issues=issues,
            ))
        return cookies

    @staticmethod
    def _extract_title(soup: BeautifulSoup) -> str | None:
        tag = soup.find("title")
        return tag.get_text(strip=True) if tag else None

    @staticmethod
    def _extract_meta_tags(soup: BeautifulSoup) -> dict[str, str]:
        """Extract relevant meta tags."""
        metas = {}
        for tag in soup.find_all("meta"):
            name = tag.get("name") or tag.get("property") or tag.get("http-equiv")
            content = tag.get("content")
            if name and content:
                metas[str(name).lower()] = str(content)
        return metas

    @staticmethod
    def _extract_scripts(soup: BeautifulSoup, base_url: str) -> list[str]:
        """Extract script sources."""
        scripts = []
        for tag in soup.find_all("script", src=True):
            src = tag["src"]
            if src.startswith(("http://", "https://", "//")):
                scripts.append(src if not src.startswith("//") else f"https:{src}")
            elif src.startswith("/"):
                scripts.append(urljoin(base_url, src))
            else:
                scripts.append(urljoin(base_url, src))
        return scripts[:50]  # Limit to avoid excessive collection

    @staticmethod
    def _extract_forms(soup: BeautifulSoup) -> list[dict[str, str]]:
        """Extract publicly visible forms (without interacting with them)."""
        forms = []
        for form in soup.find_all("form"):
            form_info = {
                "action": form.get("action", ""),
                "method": form.get("method", "GET").upper(),
                "id": form.get("id", ""),
            }
            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                input_type = inp.get("type", "text")
                input_name = inp.get("name", "")
                if input_name:
                    inputs.append(f"{input_name}({input_type})")
            form_info["inputs"] = ", ".join(inputs)

            # Check for CSRF token
            csrf_found = any(
                "csrf" in (inp.get("name", "") + inp.get("id", "")).lower()
                for inp in form.find_all("input", type="hidden")
            )
            form_info["has_csrf_token"] = str(csrf_found)
            forms.append(form_info)
        return forms

    def _fingerprint_technologies(
        self, headers: httpx.Headers, html: str, soup: BeautifulSoup
    ) -> list[TechnologyFingerprint]:
        """Detect technologies from response headers and HTML content."""
        detected = []
        html_lower = html.lower()

        for sig in TECH_SIGNATURES:
            found = False
            evidence = ""

            # Check headers if applicable
            if "header" in sig:
                header_val = headers.get(sig["header"], "")
                for pattern in sig["patterns"]:
                    if re.search(pattern, header_val, re.IGNORECASE):
                        found = True
                        evidence = f"Header {sig['header']}: {header_val}"
                        break

            # Check HTML/JS content
            if not found:
                for pattern in sig["patterns"]:
                    match = re.search(pattern, html_lower)
                    if match:
                        found = True
                        start = max(0, match.start() - 20)
                        end = min(len(html_lower), match.end() + 20)
                        evidence = f"...{html_lower[start:end]}..."
                        break

            if found:
                # Try to extract version
                version = None
                for pattern in sig["patterns"]:
                    ver_match = re.search(
                        pattern + r"[/-]?v?(\d+\.\d+(?:\.\d+)?)", html, re.IGNORECASE
                    )
                    if ver_match:
                        version = ver_match.group(1)
                        break

                detected.append(TechnologyFingerprint(
                    name=sig["name"],
                    version=version,
                    category=sig["category"],
                    confidence=Confidence.HIGH if "header" in sig else Confidence.MEDIUM,
                    evidence=evidence[:200],
                ))

        return detected

    @staticmethod
    def _extract_endpoints(html: str, base_url: str) -> list[EndpointInfo]:
        """Extract potential API endpoints from JavaScript and HTML."""
        endpoints = []
        seen = set()

        # Find URLs in JS strings
        patterns = [
            r"""(?:fetch|axios|XMLHttpRequest|\.ajax)\s*\(\s*['"`]([^'"`\s]+)['"`]""",
            r"""['"`](\/api\/[^'"`\s]+)['"`]""",
            r"""['"`](\/v\d+\/[^'"`\s]+)['"`]""",
            r"""['"`](https?:\/\/[^'"`\s]+\/api\/[^'"`\s]*)['"`]""",
            r"""url:\s*['"`]([^'"`\s]+)['"`]""",
            r"""endpoint:\s*['"`]([^'"`\s]+)['"`]""",
            r"""href=["'](\/?[a-z][a-z0-9\-_\/]*\.(?:json|xml|yaml|txt))["']""",
        ]

        for pattern in patterns:
            for match in re.finditer(pattern, html, re.IGNORECASE):
                ep = match.group(1)
                if ep not in seen and len(ep) < 200:
                    seen.add(ep)
                    endpoints.append(EndpointInfo(
                        url=ep,
                        source="js_bundle" if "fetch" in pattern else "html",
                    ))

        return endpoints[:100]  # Limit

    @staticmethod
    def _check_tls(url: str) -> dict[str, str]:
        """Basic TLS observation."""
        parsed = urlparse(url)
        return {
            "uses_https": str(parsed.scheme == "https"),
            "scheme": parsed.scheme,
        }

    async def _fetch_robots_txt(self, client: httpx.AsyncClient, url: str) -> str | None:
        """Fetch robots.txt if accessible."""
        try:
            parsed = urlparse(url)
            robots_url = f"{parsed.scheme}://{parsed.hostname}/robots.txt"
            response = await client.get(robots_url)
            if response.status_code == 200 and "text" in response.headers.get("content-type", ""):
                return response.text[:5000]  # Limit size
        except Exception:
            pass
        return None

    async def _fetch_sitemap(self, client: httpx.AsyncClient, url: str) -> list[str]:
        """Fetch and parse sitemap.xml if accessible."""
        try:
            parsed = urlparse(url)
            sitemap_url = f"{parsed.scheme}://{parsed.hostname}/sitemap.xml"
            response = await client.get(sitemap_url)
            if response.status_code == 200:
                # Extract URLs from sitemap
                urls = re.findall(r"<loc>(.*?)</loc>", response.text)
                return urls[:100]  # Limit
        except Exception:
            pass
        return []
