"""
SentinelScope - API Integration Tests
Tests for the FastAPI REST endpoints.
"""

import pytest
from fastapi.testclient import TestClient

from apps.api.main import app


@pytest.fixture
def client():
    return TestClient(app)


class TestHealthEndpoint:
    def test_health_check(self, client: TestClient):
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "SentinelScope API"
        assert "disclaimer" in data

class TestTargetsEndpoints:
    def test_list_targets(self, client: TestClient):
        response = client.get("/targets")
        assert response.status_code == 200
        data = response.json()
        assert "domains" in data
        assert "count" in data

class TestScansEndpoints:
    def test_scan_unauthorized_url(self, client: TestClient):
        response = client.post("/scans/url", json={"url": "https://unauthorized-evil-site.com"})
        assert response.status_code == 403

    def test_list_scans(self, client: TestClient):
        response = client.get("/scans")
        assert response.status_code == 200

    def test_get_nonexistent_scan(self, client: TestClient):
        response = client.get("/scans/nonexistent-id")
        assert response.status_code == 404

class TestFindingsEndpoint:
    def test_list_findings(self, client: TestClient):
        response = client.get("/findings")
        assert response.status_code == 200

class TestDashboardEndpoint:
    def test_dashboard_summary(self, client: TestClient):
        response = client.get("/dashboard/summary")
        assert response.status_code == 200
        data = response.json()
        assert "total_scans" in data
        assert "total_findings" in data
        assert "avg_risk_score" in data
