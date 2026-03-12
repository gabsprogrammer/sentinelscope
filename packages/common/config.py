"""
SentinelScope - Application Configuration
Loads settings from environment variables and .env file.
"""

from __future__ import annotations

import os
from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application-wide settings loaded from environment or .env file."""

    # Application
    app_name: str = "SentinelScope"
    app_env: str = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Database
    database_url: str = "sqlite:///./data/sentinelscope.db"

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_cors_origins: list[str] = Field(
        default=["http://localhost:5173", "http://localhost:3000"]
    )

    # Scanner
    scan_timeout: int = 30
    scan_max_retries: int = 2
    scan_rate_limit: float = 2.0  # seconds between requests
    scan_respect_robots_txt: bool = True
    scan_user_agent: str = "SentinelScope/0.1.0 (Defensive Security Audit Tool)"

    # Reporting
    reports_dir: str = "./reports"
    screenshots_enabled: bool = False

    # Paths
    base_dir: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent.parent)
    allowlist_path: str = "authorized_targets.txt"

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
        "extra": "ignore",
    }

    @property
    def resolved_allowlist_path(self) -> Path:
        """Get the full path to the allowlist file."""
        p = Path(self.allowlist_path)
        if p.is_absolute():
            return p
        return self.base_dir / p

    @property
    def resolved_reports_dir(self) -> Path:
        """Get the full path to the reports directory."""
        p = Path(self.reports_dir)
        if p.is_absolute():
            return p
        return self.base_dir / p

    @property
    def resolved_database_url(self) -> str:
        """Get the database URL, resolving relative paths."""
        if self.database_url.startswith("sqlite:///./"):
            rel = self.database_url.replace("sqlite:///./", "")
            full_path = self.base_dir / rel
            full_path.parent.mkdir(parents=True, exist_ok=True)
            return f"sqlite:///{full_path}"
        return self.database_url


# Global settings instance
settings = Settings()
