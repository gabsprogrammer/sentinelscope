"""
SentinelScope - Allowlist Tests
Tests for the domain allowlist manager.
"""

import tempfile
from pathlib import Path

import pytest

from packages.common.allowlist import AllowlistManager


@pytest.fixture
def allowlist_file(tmp_path: Path) -> Path:
    """Create a temporary allowlist file."""
    f = tmp_path / "allowlist.txt"
    f.write_text(
        "# Test allowlist\n"
        "example.com\n"
        "app.mycompany.com\n"
        "localhost\n"
        "127.0.0.1\n"
    )
    return f


@pytest.fixture
def manager(allowlist_file: Path) -> AllowlistManager:
    """Create an AllowlistManager with test data."""
    return AllowlistManager(allowlist_path=allowlist_file)


class TestAllowlistManager:
    def test_loads_domains(self, manager: AllowlistManager):
        """Domains are loaded from the allowlist file."""
        assert manager.count == 4
        assert "example.com" in manager.list_domains()
        assert "localhost" in manager.list_domains()

    def test_authorized_domain(self, manager: AllowlistManager):
        """Authorized domains pass validation."""
        assert manager.is_authorized("https://example.com")
        assert manager.is_authorized("https://example.com/path")
        assert manager.is_authorized("http://localhost:8000/test")

    def test_unauthorized_domain(self, manager: AllowlistManager):
        """Unauthorized domains are rejected."""
        assert not manager.is_authorized("https://evil.com")
        assert not manager.is_authorized("https://notallowed.org/page")
        assert not manager.is_authorized("https://hacker.example.net")

    def test_subdomain_authorized(self, manager: AllowlistManager):
        """Subdomains of authorized domains are allowed."""
        assert manager.is_authorized("https://sub.example.com")
        assert manager.is_authorized("https://deep.sub.example.com/path")

    def test_add_domain(self, manager: AllowlistManager, allowlist_file: Path):
        """Adding a domain works and persists."""
        assert manager.add_domain("newsite.com")
        assert manager.is_authorized("https://newsite.com")
        # Verify persistence
        content = allowlist_file.read_text()
        assert "newsite.com" in content

    def test_add_duplicate(self, manager: AllowlistManager):
        """Adding an existing domain is idempotent."""
        assert manager.add_domain("example.com")
        assert manager.count == 4  # No duplicate

    def test_add_invalid(self, manager: AllowlistManager):
        """Invalid domains are rejected."""
        assert not manager.add_domain("")
        assert not manager.add_domain("   ")

    def test_remove_domain(self, manager: AllowlistManager):
        """Removing a domain works."""
        assert manager.remove_domain("example.com")
        assert not manager.is_authorized("https://example.com")
        assert manager.count == 3

    def test_remove_nonexistent(self, manager: AllowlistManager):
        """Removing a non-existent domain returns False."""
        assert not manager.remove_domain("doesnotexist.com")

    def test_normalization(self, manager: AllowlistManager):
        """Domain normalization handles edge cases."""
        mgr = AllowlistManager.__new__(AllowlistManager)
        assert mgr._normalize_domain("EXAMPLE.COM") == "example.com"
        assert mgr._normalize_domain("https://example.com/path") == "example.com"
        assert mgr._normalize_domain("  example.com  ") == "example.com"
        assert mgr._normalize_domain("example.com:443") == "example.com"

    def test_empty_url(self, manager: AllowlistManager):
        """Empty or invalid URLs are rejected."""
        assert not manager.is_authorized("")
        assert not manager.is_authorized("not-a-url")

    def test_reload(self, manager: AllowlistManager, allowlist_file: Path):
        """Reloading picks up file changes."""
        allowlist_file.write_text("newdomain.com\n")
        manager.reload()
        assert manager.count == 1
        assert manager.is_authorized("https://newdomain.com")

    def test_missing_file(self, tmp_path: Path):
        """Manager handles missing allowlist file gracefully."""
        mgr = AllowlistManager(allowlist_path=tmp_path / "nonexistent.txt")
        assert mgr.count == 0
        assert not mgr.is_authorized("https://anything.com")
