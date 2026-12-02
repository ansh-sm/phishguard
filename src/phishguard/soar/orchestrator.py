"""
Autonomous Policy-Driven SOAR Playbook Orchestrator for PhishGuard SOC.
Coordinates cognitive triage, case creation, IOC containment, and multi-platform remediation.
"""

from datetime import datetime, timezone
from typing import Optional
import uuid

from phishguard.ai import AiTriageEngine
from phishguard.cases import CaseManager, CaseStatus
from phishguard.models.report import ScanResult
from phishguard.parser.eml_parser import ParsedEmail
from phishguard.soar.generator import RemediationEngine
from phishguard.soar.models import (
    OrchestratorActionStep,
    PlatformType,
    PlaybookExecutionResult,
    ResponsePolicy,
)


class SoarOrchestrator:
    """
    Executes policy-driven autonomous incident response playbooks on analyzed emails.
    Supports both safe Dry-Run simulation and Live Execution with CaseManager persistence.
    """

    def __init__(
        self,
        remediation_engine: Optional[RemediationEngine] = None,
        case_manager: Optional[CaseManager] = None,
    ) -> None:
        self.remediation_engine = remediation_engine or RemediationEngine()
        self.case_manager = case_manager

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    def execute(
        self,
        scan_result: ScanResult,
        policy: Optional[ResponsePolicy] = None,
        parsed_email: Optional[ParsedEmail] = None,
    ) -> PlaybookExecutionResult:
        """Evaluate ScanResult against ResponsePolicy and execute autonomous SOAR steps."""
        pol = policy or ResponsePolicy()
        score = scan_result.total_score
        sender = scan_result.metadata.from_email or "unknown@unknown"
        subject = scan_result.metadata.subject or "(No Subject)"

        steps: list[OrchestratorActionStep] = []
        step_idx = 1

        def add_step(name: str, status: str, target: str, detail: str) -> None:
            nonlocal step_idx
            steps.append(
                OrchestratorActionStep(
                    step_id=step_idx,
                    action_name=name,
                    status=status,
                    target=target,
                    detail=detail,
                    timestamp=self._now_iso(),
                )
            )
            step_idx += 1

        # Step 1: AI Cognitive Intent Enrichment
        ai_intent_str: Optional[str] = None
        if parsed_email is not None:
            triage = AiTriageEngine.triage_email(parsed_email, provider="offline")
            ai_intent_str = triage.primary_intent.value
            add_step(
                "Cognitive Intent Enrichment",
                "EXECUTED",
                scan_result.scan_id,
                f"Classified intent as {ai_intent_str} (Urgency: {triage.urgency_score:.2f})",
            )
        else:
            add_step(
                "Cognitive Intent Enrichment",
                "SKIPPED",
                scan_result.scan_id,
                "Raw ParsedEmail not supplied; using heuristic verdict only.",
            )

        # Step 2: Policy Threshold Gate
        add_step(
            "Response Policy Evaluation",
            "EXECUTED",
            pol.policy_name,
            (
                f"Score={score:.1f} | Case>={pol.min_score_for_case:.0f} | "
                f"Remediation>={pol.min_score_for_remediation:.0f} | "
                f"Quarantine>={pol.min_score_for_quarantine:.0f}"
            ),
        )

        # Step 3: Automated SOC Case Creation
        case_id: Optional[str] = None
        created_case = None
        if pol.auto_create_case and score >= pol.min_score_for_case:
            if pol.dry_run:
                case_id = f"CASE-DRYRUN-{uuid.uuid4().hex[:6].upper()}"
                add_step(
                    "Open SOC Incident Case",
                    "DRY_RUN",
                    case_id,
                    f"Simulated case creation assigned to {pol.assigned_analyst}.",
                )
            else:
                mgr = self.case_manager or CaseManager()
                created_case = mgr.create_case_from_scan(
                    scan_result, assigned_analyst=pol.assigned_analyst
                )
                case_id = created_case.case_id
                mgr.add_note(
                    case_id,
                    pol.assigned_analyst,
                    f"Autonomous SOAR Orchestrator opened case under policy '{pol.policy_name}'.",
                )
                add_step(
                    "Open SOC Incident Case",
                    "EXECUTED",
                    case_id,
                    f"Created live case {case_id} ({created_case.severity.value}) assigned to {pol.assigned_analyst}.",
                )
        else:
            add_step(
                "Open SOC Incident Case",
                "SKIPPED",
                "CaseManager",
                f"Score {score:.1f} below case threshold {pol.min_score_for_case:.1f}.",
            )

        # Step 4: Automated IOC Quarantine & Containment
        quarantined_iocs: list[str] = []
        candidate_iocs = [
            u.defanged_url for u in scan_result.urls if u.risk_score > 0
        ] + [
            a.sha256 for a in scan_result.attachments if a.risk_score > 0 and a.sha256
        ]
        if scan_result.metadata.from_domain and score >= pol.min_score_for_quarantine:
            candidate_iocs.append(scan_result.metadata.from_domain)

        # Deduplicate preserving order
        seen_iocs: set[str] = set()
        unique_iocs = []
        for val in candidate_iocs:
            if val and val not in seen_iocs:
                seen_iocs.add(val)
                unique_iocs.append(val)

        if pol.auto_quarantine_iocs and score >= pol.min_score_for_quarantine and unique_iocs:
            quarantined_iocs = unique_iocs
            if pol.dry_run:
                add_step(
                    "Quarantine Malicious IOCs",
                    "DRY_RUN",
                    f"{len(quarantined_iocs)} IOCs",
                    f"Simulated quarantine for: {', '.join(quarantined_iocs[:4])}",
                )
            else:
                mgr = self.case_manager or CaseManager()
                if created_case is not None and case_id is not None:
                    for ioc in created_case.iocs:
                        mgr.update_ioc_status(case_id, ioc.value, "QUARANTINED")
                    mgr.update_case(
                        case_id,
                        status=CaseStatus.CONTAINED,
                        containment_status="AUTO_CONTAINED",
                    )
                add_step(
                    "Quarantine Malicious IOCs",
                    "EXECUTED",
                    f"{len(quarantined_iocs)} IOCs",
                    f"Marked {len(quarantined_iocs)} IOCs as QUARANTINED and transitioned case to CONTAINED.",
                )
        else:
            add_step(
                "Quarantine Malicious IOCs",
                "SKIPPED",
                "IOC Containment",
                f"Score {score:.1f} below quarantine threshold {pol.min_score_for_quarantine:.1f} or no suspicious IOCs.",
            )

        # Step 5: Multi-Platform SOAR Remediation Package Generation
        remediation_count = 0
        if pol.auto_generate_remediation and score >= pol.min_score_for_remediation:
            pkg = self.remediation_engine.generate_package(
                scan_result, platforms=[PlatformType.ALL]
            )
            remediation_count = len(pkg.actions)
            add_step(
                "Generate Multi-Platform Containment Scripts",
                "DRY_RUN" if pol.dry_run else "EXECUTED",
                "M365 / GAM / EDR / Firewall",
                f"Generated {remediation_count} executable remediation actions across enterprise control planes.",
            )
        else:
            add_step(
                "Generate Multi-Platform Containment Scripts",
                "SKIPPED",
                "RemediationEngine",
                f"Score {score:.1f} below remediation threshold {pol.min_score_for_remediation:.1f}.",
            )

        if pol.dry_run:
            overall_status = "DRY_RUN_COMPLETE"
        elif quarantined_iocs:
            overall_status = "CONTAINED"
        elif case_id:
            overall_status = "TRIAGED"
        else:
            overall_status = "MONITORED"

        return PlaybookExecutionResult(
            execution_id=f"SOAR-{uuid.uuid4().hex[:8].upper()}",
            timestamp=self._now_iso(),
            policy_name=pol.policy_name,
            dry_run=pol.dry_run,
            scan_id=scan_result.scan_id,
            subject=subject,
            sender_email=sender,
            phish_score=round(score, 2),
            verdict=scan_result.verdict.value,
            severity=scan_result.severity.value,
            ai_intent=ai_intent_str,
            case_id=case_id,
            remediation_actions_count=remediation_count,
            quarantined_iocs=quarantined_iocs,
            steps=steps,
            overall_status=overall_status,
        )
