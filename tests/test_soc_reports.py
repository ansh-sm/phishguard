"""Automated unit tests for SOC Shift Handoff dossiers and CISO Executive Threat Briefings."""

from phishguard.reporters.executive import (
    CisoExecutiveBriefing,
    ExecutiveReporter,
    ShiftHandoffReport,
)


def test_shift_handoff_generation_and_metrics():
    """Verify compilation of operational SOC shift handoff document."""
    report = ExecutiveReporter.generate_shift_handoff(
        outgoing_analyst="Alice-Senior-Analyst",
        incoming_analyst="Bob-Incoming-Lead",
        shift_name="Bravo Shift (16:00 - 00:00 UTC)",
    )

    assert isinstance(report, ShiftHandoffReport)
    assert report.outgoing_analyst == "Alice-Senior-Analyst"
    assert report.incoming_analyst == "Bob-Incoming-Lead"
    assert report.shift_name == "Bravo Shift (16:00 - 00:00 UTC)"
    assert len(report.handover_checklist) >= 3
    assert len(report.operational_notes) >= 2


def test_shift_handoff_markdown_export():
    """Verify formatted Markdown output for SOC shift transition."""
    report = ExecutiveReporter.generate_shift_handoff(
        outgoing_analyst="Analyst-1",
        incoming_analyst="Analyst-2",
        shift_name="Alpha Shift",
    )

    md = ExecutiveReporter.export_shift_handoff_markdown(report)
    assert "# 🛡️ SOC Shift Handoff Briefing: Alpha Shift" in md
    assert "Analyst-1" in md
    assert "Analyst-2" in md
    assert "| **Total Processed Ingestion** |" in md
    assert "| **Confirmed Malicious Threats** |" in md
    assert "- [ ]" in md


def test_ciso_briefing_generation_and_financials():
    """Verify CISO briefing metrics, threat categorization, and financial loss avoidance."""
    briefing = ExecutiveReporter.generate_ciso_briefing(period="Last 30 Days")

    assert isinstance(briefing, CisoExecutiveBriefing)
    assert briefing.reporting_period == "Last 30 Days"
    assert briefing.threat_posture in ("NORMAL", "ELEVATED", "HIGH", "CRITICAL")
    assert briefing.overall_risk_index >= 0.0
    assert briefing.prevented_financial_exposure_usd > 0.0
    assert "Credential Harvesting" in briefing.top_threat_categories
    assert len(briefing.strategic_recommendations) >= 3


def test_ciso_briefing_markdown_export():
    """Verify formatted Markdown output for CISO board briefing."""
    briefing = ExecutiveReporter.generate_ciso_briefing(period="Quarterly Q4")

    md = ExecutiveReporter.export_ciso_briefing_markdown(briefing)
    assert "# 🏛️ CISO Cybersecurity Executive Briefing" in md
    assert "Quarterly Q4" in md
    assert "Avoided Financial Exposure" in md
    assert "| Threat Vector | Intercepted Incidents |" in md
    assert "Strategic Security Recommendations" in md
