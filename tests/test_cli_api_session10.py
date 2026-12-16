"""Automated CLI and REST API integration tests for Session 10 (Benchmark & SOAR Orchestrator)."""

from pathlib import Path
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from phishguard.cli import app
from phishguard.server.app import app as fastapi_app

runner = CliRunner()
client = TestClient(fastapi_app, headers={"X-API-Key": "test-key"})


def test_cli_benchmark_run_and_markdown_export(tmp_path):
    """Verify CLI 'benchmark run' prints KPIs and exports Markdown report."""
    out_md = tmp_path / "benchmark_report.md"
    res = runner.invoke(
        app,
        ["benchmark", "run", "--corpus", "samples", "--no-synthetic", "--output", str(out_md)],
    )
    assert res.exit_code == 0
    assert "PhishGuard Golden Corpus Benchmark" in res.output
    assert "F1-Score" in res.output
    assert out_md.exists()
    assert "## 2. Confusion Matrix" in out_md.read_text(encoding="utf-8")


def test_cli_orchestrate_dry_run_json():
    """Verify CLI 'orchestrate' dry-run outputs valid JSON audit trail."""
    res = runner.invoke(
        app,
        ["orchestrate", "samples/phishing_account_alert.eml", "--json"],
    )
    assert res.exit_code == 0
    assert '"dry_run": true' in res.output
    assert '"overall_status": "DRY_RUN_COMPLETE"' in res.output
    assert '"steps": [' in res.output


def test_api_benchmark_run_endpoint():
    """Verify POST /api/benchmark/run returns JSON metrics and Markdown option."""
    resp_json = client.post("/api/benchmark/run?include_synthetic=false")
    assert resp_json.status_code == 200
    data = resp_json.json()
    assert data["total_samples"] >= 5
    assert "confusion_matrix" in data
    assert "latency" in data

    resp_md = client.post("/api/benchmark/run?include_synthetic=false&format=markdown")
    assert resp_md.status_code == 200
    assert "# PhishGuard SOC Detection Benchmark Report" in resp_md.text


def test_api_orchestrate_endpoint():
    """Verify POST /api/orchestrate executes SOAR dry-run playbook on uploaded .eml."""
    eml_bytes = Path("samples/phishing_account_alert.eml").read_bytes()
    resp = client.post(
        "/api/orchestrate?dry_run=true",
        files={"file": ("phishing_account_alert.eml", eml_bytes, "message/rfc822")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["dry_run"] is True
    assert data["overall_status"] == "DRY_RUN_COMPLETE"
    assert len(data["steps"]) == 5
