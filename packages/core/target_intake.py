"""
SentinelScope - Target Intake Module
Validates, normalizes, and prepares scan targets.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from urllib.parse import urlparse, urljoin

import httpx

from packages.common.allowlist import AllowlistManager
from packages.common.config import settings
from packages.common.logging import get_logger
from packages.common.models import ScanTarget, ScanType

logger = get_logger(__name__)


class TargetIntakeError(Exception):
    """Raised when target validation fails."""


class TargetIntake:
    """
    Validates and normalizes scan targets.
    
    For URL targets: validates against allowlist, normalizes URL, checks accessibility.
    For local code targets: validates path exists and contains analyzable files.
    """

    def __init__(self, allowlist: AllowlistManager | None = None) -> None:
        self.allowlist = allowlist or AllowlistManager()

    async def process_url(self, url: str) -> ScanTarget:
        """
        Validate and prepare a URL target for scanning.
        
        Args:
            url: The target URL to analyze.
            
        Returns:
            ScanTarget with normalized URL and metadata.
            
        Raises:
            TargetIntakeError: If the URL is invalid or not authorized.
        """
        # Normalize URL
        url = self._normalize_url(url)
        parsed = urlparse(url)
        domain = parsed.hostname

        if not domain:
            raise TargetIntakeError(f"Invalid URL: cannot extract domain from '{url}'")

        # ─── CRITICAL: Allowlist check ───
        if not self.allowlist.is_authorized(url):
            raise TargetIntakeError(
                f"🚫 Domain '{domain}' is NOT in the authorized allowlist.\n"
                f"   SentinelScope only scans authorized targets.\n"
                f"   To authorize this domain, run:\n"
                f"   sentinelscope allowlist add {domain}"
            )

        logger.info("✅ Domain '%s' is authorized for scanning.", domain)

        return ScanTarget(
            url=url,
            scan_type=ScanType.URL,
            domain=domain,
        )

    def process_local_path(self, path: str) -> ScanTarget:
        """
        Validate and prepare a local code path for SAST analysis.
        
        Args:
            path: Path to the local directory or file to analyze.
            
        Returns:
            ScanTarget with validated path.
            
        Raises:
            TargetIntakeError: If the path is invalid.
        """
        p = Path(path).resolve()

        if not p.exists():
            raise TargetIntakeError(f"Path does not exist: {p}")

        if p.is_file() and p.suffix not in (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
            raise TargetIntakeError(
                f"Unsupported file type: {p.suffix}. "
                "Supported: .py, .js, .ts, .jsx, .tsx, .mjs, .cjs"
            )

        if p.is_dir():
            # Check if directory contains any analyzable files
            extensions = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
            has_files = any(
                f.suffix in extensions
                for f in p.rglob("*")
                if f.is_file() and "node_modules" not in str(f) and ".venv" not in str(f)
            )
            if not has_files:
                raise TargetIntakeError(
                    f"No analyzable Python or JavaScript/TypeScript files found in: {p}"
                )

        logger.info("✅ Local target validated: %s", p)

        return ScanTarget(
            local_path=str(p),
            scan_type=ScanType.CODE,
        )

    @staticmethod
    def _normalize_url(url: str) -> str:
        """Normalize a URL, adding protocol if missing."""
        url = url.strip()
        if not url:
            raise TargetIntakeError("URL cannot be empty.")

        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        parsed = urlparse(url)
        if not parsed.hostname:
            raise TargetIntakeError(f"Invalid URL: '{url}'")

        # Rebuild clean URL
        scheme = parsed.scheme or "https"
        host = parsed.hostname
        port = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
        path = parsed.path or "/"

        return f"{scheme}://{host}{port}{path}"
