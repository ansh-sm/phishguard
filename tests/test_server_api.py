"""
Integration tests for PhishGuard FastAPI Server & Endpoints.
"""

from pathlib import Path
import pytest
from httpx import ASGITransport, AsyncClient

from phishguard.server.app import app


@pytest.fixture
def samples_dir() -> Path:
    return Path(__file__).parent.parent / "samples"


@pytest.mark.asyncio
async def test_health_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": "test-key"}) as client:
        resp = await client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert "engine" in data


@pytest.mark.asyncio
async def test_dashboard_ui_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": "test-key"}) as client:
        resp = await client.get("/")
        assert resp.status_code == 200
        assert "<!DOCTYPE html>" in resp.text
        assert "PhishGuard SOC" in resp.text


@pytest.mark.asyncio
async def test_api_scan_upload(samples_dir: Path):
    eml_file = samples_dir / "phishing_account_alert.eml"
    assert eml_file.exists()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": "test-key"}) as client:
        files = {"file": ("phishing_account_alert.eml", eml_file.read_bytes(), "message/rfc822")}
        resp = await client.post("/api/scan?offline=true", files=files)
        assert resp.status_code == 200
        data = resp.json()
        assert "scan_id" in data
        assert data["verdict"] == "MALICIOUS"
        assert data["score"]["total_score"] >= 60.0


@pytest.mark.asyncio
async def test_api_scan_builtin_sample():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": "test-key"}) as client:
        resp = await client.post("/api/scan-sample/phishing_account_alert")
        assert resp.status_code == 200
        data = resp.json()
        assert data["verdict"] == "MALICIOUS"

        resp_bad = await client.post("/api/scan-sample/not_a_real_sample")
        assert resp_bad.status_code == 404


@pytest.mark.asyncio
async def test_api_scan_raw_and_preview():
    raw_eml = "From: Security <alert@paypa1-update.com>\r\nSubject: Urgent Action Required\r\n\r\nVerify your account now."
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"X-API-Key": "test-key"}) as client:
        resp = await client.post("/api/scan-raw", json={"raw_email": raw_eml, "offline": True})
        assert resp.status_code == 200
        scan_id = resp.json()["scan_id"]

        prev = await client.get(f"/api/preview/{scan_id}")
        assert prev.status_code == 200
        assert "Verify your account now." in prev.json()["plain_body"]


@pytest.mark.asyncio
async def test_public_demo_sample_works_without_api_key():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post("/api/scan-sample/phishing_account_alert")
        assert resp.status_code == 200
        assert resp.json()["verdict"] == "MALICIOUS"
