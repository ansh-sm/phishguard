"""Unit, CLI, and REST API tests for PhishGuard System Diagnostics (phishguard doctor)."""

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from phishguard import __version__
from phishguard.cli import app
from phishguard.diagnostics import SystemDiagnostics, SystemHealthReport
from phishguard.server.app import app as fastapi_app

runner = CliRunner()
client = TestClient(fastapi_app, headers={"X-API-Key": "test-key"})


def test_diagnostics_run_all_healthy():
    """Verify SystemDiagnostics reports HEALTHY across all core subsystems."""
    report = SystemDiagnostics.run_all()
    assert isinstance(report, SystemHealthReport)
    assert report.version == __version__
    assert report.overall_status == "HEALTHY"
    assert len(report.checks) == 5
    assert all(c.status == "PASS" for c in report.checks)


def test_cli_doctor_rich_and_json():
    """Verify CLI 'doctor' renders readiness table and JSON output."""
    res_rich = runner.invoke(app, ["doctor"])
    assert res_rich.exit_code == 0
    assert "PhishGuard SOC Platform Diagnostics" in res_rich.output
    assert "HEALTHY" in res_rich.output

    res_json = runner.invoke(app, ["doctor", "--json"])
    assert res_json.exit_code == 0
    assert '"overall_status": "HEALTHY"' in res_json.output


def test_api_doctor_endpoint():
    """Verify GET /api/doctor returns SystemHealthReport JSON."""
    resp = client.get("/api/doctor")
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_status"] == "HEALTHY"
    assert data["version"] == __version__
    assert len(data["checks"]) == 5


def test_cli_version_v1():
    """Verify CLI version matches v1.0.0 release."""
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0
    assert "1.0.0" in res.output
