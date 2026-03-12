"""
SentinelScope - Domain Allowlist Manager
Enforces that only authorized domains can be scanned remotely.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from packages.common.config import settings
from packages.common.logging import get_logger

logger = get_logger(__name__)


class AllowlistManager:
    """
    Manages the domain allowlist for authorized remote scanning.
    
    Only domains explicitly listed in the allowlist file are permitted
    for remote analysis. This is a critical security control.
    """

    def __init__(self, allowlist_path: Path | None = None) -> None:
        self.allowlist_path = allowlist_path or settings.resolved_allowlist_path
        self._domains: set[str] = set()
        self._load()

    def _load(self) -> None:
        """Load domains from the allowlist file."""
        self._domains = set()
        if not self.allowlist_path.exists():
            logger.warning(
                "Allowlist file not found at %s. No remote targets authorized.",
                self.allowlist_path,
            )
            return

        with open(self.allowlist_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    # Normalize: lowercase, strip protocol if accidentally included
                    domain = self._normalize_domain(line)
                    if domain:
                        self._domains.add(domain)

        logger.info("Loaded %d authorized domains from allowlist.", len(self._domains))

    @staticmethod
    def _normalize_domain(raw: str) -> str | None:
        """Normalize a domain entry, stripping protocol and path."""
        raw = raw.strip().lower()
        if not raw:
            return None
        # Remove protocol if present
        if "://" in raw:
            parsed = urlparse(raw)
            raw = parsed.hostname or ""
        # Remove port
        raw = raw.split(":")[0]
        # Basic domain validation
        if not re.match(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$", raw):
            if raw not in ("localhost",):
                return None
        return raw

    def is_authorized(self, url: str) -> bool:
        """
        Check if a URL's domain is in the allowlist.
        
        Args:
            url: The URL to check (must include protocol).
            
        Returns:
            True if the domain is authorized, False otherwise.
        """
        try:
            parsed = urlparse(url)
            domain = (parsed.hostname or "").lower()
        except Exception:
            logger.warning("Failed to parse URL: %s", url)
            return False

        if not domain:
            return False

        # Check exact match
        if domain in self._domains:
            return True

        # Check if it's a subdomain of an authorized domain
        for allowed in self._domains:
            if domain.endswith(f".{allowed}"):
                return True

        logger.warning(
            "Domain '%s' is NOT in the allowlist. Scan blocked. "
            "Add it with: sentinelscope allowlist add %s",
            domain,
            domain,
        )
        return False

    def add_domain(self, domain: str) -> bool:
        """
        Add a domain to the allowlist.
        
        Args:
            domain: Domain to authorize (e.g., 'example.com').
            
        Returns:
            True if added successfully, False if invalid or already present.
        """
        normalized = self._normalize_domain(domain)
        if not normalized:
            logger.error("Invalid domain: %s", domain)
            return False

        if normalized in self._domains:
            logger.info("Domain '%s' is already in the allowlist.", normalized)
            return True

        self._domains.add(normalized)

        # Persist to file
        with open(self.allowlist_path, "a", encoding="utf-8") as f:
            f.write(f"\n{normalized}")

        logger.info("Domain '%s' added to allowlist.", normalized)
        return True

    def remove_domain(self, domain: str) -> bool:
        """Remove a domain from the allowlist."""
        normalized = self._normalize_domain(domain)
        if not normalized or normalized not in self._domains:
            return False

        self._domains.discard(normalized)

        # Rewrite file
        lines = []
        if self.allowlist_path.exists():
            with open(self.allowlist_path, "r", encoding="utf-8") as f:
                for line in f:
                    stripped = line.strip().lower()
                    if stripped != normalized:
                        lines.append(line)

        with open(self.allowlist_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        logger.info("Domain '%s' removed from allowlist.", normalized)
        return True

    def list_domains(self) -> list[str]:
        """Return a sorted list of authorized domains."""
        return sorted(self._domains)

    def reload(self) -> None:
        """Reload the allowlist from disk."""
        self._load()

    @property
    def count(self) -> int:
        """Number of authorized domains."""
        return len(self._domains)
