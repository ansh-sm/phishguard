"""
Platform Diagnostics & Operational Readiness Engine for PhishGuard SOC.
"""

from datetime import datetime, timezone
import importlib
from pathlib import Path
import platform
import sys
from typing import Optional
from pydantic import BaseModel, Field

from phishguard import __version__
from phishguard.cases import CaseManager
from phishguard.feeds import ThreatFeedRepository
from phishguard.rules.engine import RuleEngine
from phishguard.storage.database import IncidentDatabase


class DiagnosticCheck(BaseModel):
    """Result of an individual subsystem readiness check."""
    component: str
    status: str = Field(description="PASS, WARN, or FAIL")
    detail: str


class SystemHealthReport(BaseModel):
    """Consolidated platform diagnostics report."""
    version: str
    timestamp: str
    python_version: str
    platform: str
    overall_status: str = Field(description="HEALTHY, DEGRADED, or UNHEALTHY")
    checks: list[DiagnosticCheck] = Field(default_factory=list)


class SystemDiagnostics:
    """Runs non-destructive readiness checks across PhishGuard SOC subsystems."""

    REQUIRED_PACKAGES = [
        "pydantic",
        "fastapi",
        "httpx",
        "dnspython",
        "yaml",
        "rich",
        "typer",
        "bs4",
    ]

    @classmethod
    def run_all(
        cls,
        rules_dir: Optional[Path] = Path("rules"),
        samples_dir: Optional[Path] = Path("samples"),
    ) -> SystemHealthReport:
        checks: list[DiagnosticCheck] = []

        # 1. Python Runtime
        py_ok = sys.version_info >= (3, 11)
        checks.append(
            DiagnosticCheck(
                component="Python Runtime",
                status="PASS" if py_ok else "FAIL",
                detail=f"Python {platform.python_version()} ({'supported' if py_ok else 'requires >=3.11'})",
            )
        )

        # 2. Core Dependencies
        missing: list[str] = []
        for pkg in cls.REQUIRED_PACKAGES:
            mod_name = "dns" if pkg == "dnspython" else pkg
            try:
                importlib.import_module(mod_name)
            except ImportError:
                missing.append(pkg)

        checks.append(
            DiagnosticCheck(
                component="Core Dependencies",
                status="PASS" if not missing else "FAIL",
                detail="All required packages installed" if not missing else f"Missing: {', '.join(missing)}",
            )
        )

        # 3. YAML Detection Rules
        if rules_dir and rules_dir.is_dir():
            try:
                engine = RuleEngine.from_directory(str(rules_dir))
                rule_count = len(engine.rules)
                checks.append(
                    DiagnosticCheck(
                        component="YAML Detection Rules",
                        status="PASS" if rule_count > 0 else "WARN",
                        detail=f"Loaded {rule_count} rules from {rules_dir}",
                    )
                )
            except Exception as exc:
                checks.append(
                    DiagnosticCheck(
                        component="YAML Detection Rules",
                        status="FAIL",
                        detail=f"Failed loading rules: {exc}",
                    )
                )
        else:
            checks.append(
                DiagnosticCheck(
                    component="YAML Detection Rules",
                    status="WARN",
                    detail=f"Rules directory not found: {rules_dir}",
                )
            )

        # 4. Golden Corpus Samples
        if samples_dir and samples_dir.is_dir():
            eml_count = len(list(samples_dir.glob("*.eml")))
            checks.append(
                DiagnosticCheck(
                    component="Golden Sample Corpus",
                    status="PASS" if eml_count > 0 else "WARN",
                    detail=f"Found {eml_count} .eml samples in {samples_dir}",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    component="Golden Sample Corpus",
                    status="WARN",
                    detail=f"Samples directory not found: {samples_dir}",
                )
            )

        # 5. SQLite WAL Storage Subsystems
        try:
            db = IncidentDatabase()
            stats = db.get_telemetry_stats()
            cases = CaseManager()
            case_count = len(cases.list_cases(limit=1000))
            feeds = ThreatFeedRepository()
            feed_stats = feeds.get_stats()
            checks.append(
                DiagnosticCheck(
                    component="SQLite WAL Repositories",
                    status="PASS",
                    detail=(
                        f"Incidents={stats.get('total_incidents', 0)}, "
                        f"Cases={case_count}, "
                        f"FeedIndicators={feed_stats.get('total_indicators', 0)}"
                    ),
                )
            )
        except Exception as exc:
            checks.append(
                DiagnosticCheck(
                    component="SQLite WAL Repositories",
                    status="FAIL",
                    detail=f"Storage initialization error: {exc}",
                )
            )

        statuses = {c.status for c in checks}
        if "FAIL" in statuses:
            overall = "UNHEALTHY"
        elif "WARN" in statuses:
            overall = "DEGRADED"
        else:
            overall = "HEALTHY"

        return SystemHealthReport(
            version=__version__,
            timestamp=datetime.now(timezone.utc).isoformat(),
            python_version=platform.python_version(),
            platform=platform.platform(),
            overall_status=overall,
            checks=checks,
        )
