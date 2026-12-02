"""Unit and integration tests for PhishGuard Autonomous SOAR Playbook Orchestrator."""

import asyncio
from pathlib import Path

from phishguard.cases import CaseManager, CaseStatus
from phishguard.cli import _run_analysis
from phishguard.parser.eml_parser import EmlParser
from phishguard.soar import ResponsePolicy, SoarOrchestrator


def test_soar_orchestrator_dry_run_malicious_email():
    """Verify dry-run orchestration simulates case creation, IOC quarantine, and remediation."""
    parser = EmlParser()
    parsed = parser.parse_file(Path("samples/phishing_account_alert.eml"))
    scan_result = asyncio.run(_run_analysis(parsed, offline=True))

    orchestrator = SoarOrchestrator()
    policy = ResponsePolicy(dry_run=True, min_score_for_case=30.0, min_score_for_quarantine=50.0)
    res = orchestrator.execute(scan_result, policy=policy, parsed_email=parsed)

    assert res.dry_run is True
    assert res.overall_status == "DRY_RUN_COMPLETE"
    assert res.case_id is not None and res.case_id.startswith("CASE-DRYRUN-")
    assert res.ai_intent is not None
    assert res.remediation_actions_count > 0
    assert len(res.steps) == 5


def test_soar_orchestrator_live_execution_creates_and_contains_case(tmp_path):
    """Verify live execution creates a persisted SOC case and quarantines IOCs."""
    parser = EmlParser()
    parsed = parser.parse_file(Path("samples/phishing_account_alert.eml"))
    scan_result = asyncio.run(_run_analysis(parsed, offline=True))

    db_path = tmp_path / "test_soar_cases.db"
    case_mgr = CaseManager(db_path=db_path)
    orchestrator = SoarOrchestrator(case_manager=case_mgr)

    policy = ResponsePolicy(
        dry_run=False,
        min_score_for_case=20.0,
        min_score_for_quarantine=40.0,
        assigned_analyst="soar-bot",
    )
    res = orchestrator.execute(scan_result, policy=policy, parsed_email=parsed)

    assert res.dry_run is False
    assert res.overall_status == "CONTAINED"
    assert res.case_id is not None and res.case_id.startswith("CASE-")
    assert len(res.quarantined_iocs) >= 1

    saved_case = case_mgr.get_case(res.case_id)
    assert saved_case is not None
    assert saved_case.status == CaseStatus.CONTAINED
    assert saved_case.assigned_analyst == "soar-bot"


def test_soar_orchestrator_skips_benign_email():
    """Verify benign emails below policy thresholds skip case creation and quarantine."""
    parser = EmlParser()
    parsed = parser.parse_file(Path("samples/benign_newsletter.eml"))
    scan_result = asyncio.run(_run_analysis(parsed, offline=True))

    orchestrator = SoarOrchestrator()
    policy = ResponsePolicy(dry_run=False, min_score_for_case=40.0, min_score_for_quarantine=65.0)
    res = orchestrator.execute(scan_result, policy=policy, parsed_email=parsed)

    assert res.case_id is None
    assert res.quarantined_iocs == []
    assert res.remediation_actions_count == 0
    assert res.overall_status == "MONITORED"
