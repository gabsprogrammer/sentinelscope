"""
SentinelScope - Structured Logging
Provides consistent, structured logging across all modules.
"""

from __future__ import annotations

import logging
import sys
from packages.common.config import settings


LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_configured = False


def setup_logging() -> None:
    """Configure application-wide logging."""
    global _configured
    if _configured:
        return

    level = getattr(logging, settings.log_level.upper(), logging.INFO)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))

    root_logger = logging.getLogger("sentinelscope")
    root_logger.setLevel(level)
    root_logger.addHandler(handler)
    root_logger.propagate = False

    _configured = True


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger instance with the SentinelScope namespace.
    
    Args:
        name: Module name (typically __name__).
        
    Returns:
        Configured logger instance.
    """
    setup_logging()
    if not name.startswith("sentinelscope."):
        name = f"sentinelscope.{name}"
    return logging.getLogger(name)
