"""
Data models for SOAR automated containment and incident response playbooks.
"""

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class PlatformType(str, Enum):
    M365 = "m365"
    GOOGLE_WORKSPACE = "google"
    EDR_HUNTING = "edr"
    PERIMETER_FIREWALL = "firewall"
    ALL = "all"


class RemediationAction(BaseModel):
    """An individual actionable script or configuration snippet for SOC triage."""
    name: str = Field(description="Action title (e.g., 'Purge Mailbox Search', 'Defender KQL')")
    platform: PlatformType = Field(description="Target enterprise infrastructure platform")
    category: str = Field(description="Action category: 'purge', 'blocklist', 'hunting', 'sinkhole'")
    language: str = Field(description="Script language: 'powershell', 'bash', 'kql', 'cisco', 'json'")
    description: str = Field(description="Analyst explanation of what the command achieves")
    code: str = Field(description="Copy-paste ready executable commands or configuration")


class RemediationPackage(BaseModel):
    """Consolidated SOC incident response package across enterprise control planes."""
    scan_id: str
    timestamp: str
    verdict: str
    severity: str
    target_subject: str
    sender_email: str
    sender_domain: str
    originating_ip: Optional[str] = None
    malicious_urls: list[str] = Field(default_factory=list)
    attachment_hashes: list[str] = Field(default_factory=list)
    actions: list[RemediationAction] = Field(default_factory=list)


class ResponsePolicy(BaseModel):
    """Policy thresholds governing autonomous SOAR playbook execution."""
    policy_name: str = "Enterprise Default Tier-2/3 Policy"
    min_score_for_case: float = 40.0
    min_score_for_quarantine: float = 65.0
    min_score_for_remediation: float = 50.0
    auto_create_case: bool = True
    auto_quarantine_iocs: bool = True
    auto_generate_remediation: bool = True
    dry_run: bool = True
    assigned_analyst: str = "soar-automation"


class OrchestratorActionStep(BaseModel):
    """Single audited step executed or simulated during SOAR orchestration."""
    step_id: int
    action_name: str
    status: str = Field(description="EXECUTED, DRY_RUN, SKIPPED, or FAILED")
    target: str
    detail: str
    timestamp: str


class PlaybookExecutionResult(BaseModel):
    """Full execution audit trail for an autonomous SOAR orchestration run."""
    execution_id: str
    timestamp: str
    policy_name: str
    dry_run: bool
    scan_id: str
    subject: str
    sender_email: str
    phish_score: float
    verdict: str
    severity: str
    ai_intent: Optional[str] = None
    case_id: Optional[str] = None
    remediation_actions_count: int = 0
    quarantined_iocs: list[str] = Field(default_factory=list)
    steps: list[OrchestratorActionStep] = Field(default_factory=list)
    overall_status: str = Field(description="CONTAINED, TRIAGED, MONITORED, or DRY_RUN_COMPLETE")
