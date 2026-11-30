"""Blocklist export engine for network security appliances, firewalls, DNS and IDS/IPS."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Optional

from phishguard.feeds.models import (
    BlocklistFormat,
    IndicatorType,
    ThreatIndicator,
)


class BlocklistExporter:
    """Exports normalized threat indicators into enterprise security ecosystem formats."""

    @classmethod
    def export_rpz(
        cls,
        indicators: list[ThreatIndicator],
        origin_domain: str = "rpz.phishguard.internal",
        action: str = "CNAME .",
    ) -> str:
        """
        Generate a BIND9 / Unbound DNS Response Policy Zone (RPZ) file.
        DNS servers rewrite malicious domain queries to NXDOMAIN (CNAME .) or a walled-garden sinkhole.
        """
        now = datetime.now(timezone.utc).strftime("%Y%m%d01")
        header = [
            f"; PhishGuard SOC BIND9 Response Policy Zone (RPZ) Export",
            f"; Generated: {datetime.now(timezone.utc).isoformat()}",
            f"; Total Indicators: {len(indicators)}",
            f"$TTL 300",
            f"@ IN SOA localhost. root.localhost. (",
            f"    {now} ; Serial",
            f"    1h         ; Refresh",
            f"    15m        ; Retry",
            f"    30d        ; Expire",
            f"    2h         ; Negative Response TTL",
            f")",
            f"  IN NS  localhost.",
            "",
        ]

        seen_domains = set()
        zone_records = []

        for ind in indicators:
            if ind.indicator_type == IndicatorType.DOMAIN:
                dom = ind.value.lower().strip()
                if dom and dom not in seen_domains:
                    seen_domains.add(dom)
                    zone_records.append(f"{dom} {action}")
                    zone_records.append(f"*.{dom} {action}")

        return "\n".join(header + zone_records) + "\n"

    @classmethod
    def export_snort_suricata(
        cls,
        indicators: list[ThreatIndicator],
        base_sid: int = 1000000,
    ) -> str:
        """Generate Snort / Suricata NIDS rule definitions."""
        lines = [
            f"# PhishGuard SOC Snort / Suricata Rule Export",
            f"# Generated: {datetime.now(timezone.utc).isoformat()}",
            f"# Total Rules: {len(indicators)}",
            "",
        ]

        sid = base_sid
        for ind in indicators:
            sid += 1
            threat_name = ind.threat_type.replace('"', '')
            if ind.indicator_type == IndicatorType.DOMAIN:
                rule = (
                    f'alert http $HOME_NET any -> $EXTERNAL_NET any '
                    f'(msg:"PHISHGUARD - Phishing Domain detected: {ind.value}"; '
                    f'http.host; content:"{ind.value}"; nocase; endswith; '
                    f'classtype:trojan-activity; sid:{sid}; rev:1;)'
                )
                lines.append(rule)
            elif ind.indicator_type == IndicatorType.IP:
                rule = (
                    f'alert ip $HOME_NET any -> {ind.value} any '
                    f'(msg:"PHISHGUARD - Malicious Traffic to Known Phishing Host: {ind.value}"; '
                    f'classtype:trojan-activity; sid:{sid}; rev:1;)'
                )
                lines.append(rule)
            elif ind.indicator_type == IndicatorType.URL:
                # HTTP uri inspection
                rule = (
                    f'alert http $HOME_NET any -> $EXTERNAL_NET any '
                    f'(msg:"PHISHGUARD - Phishing URL destination: {threat_name}"; '
                    f'http.uri; content:"{ind.value[:80]}"; nocase; '
                    f'classtype:trojan-activity; sid:{sid}; rev:1;)'
                )
                lines.append(rule)

        return "\n".join(lines) + "\n"

    @classmethod
    def export_edl(
        cls,
        indicators: list[ThreatIndicator],
        indicator_type: Optional[IndicatorType] = None,
    ) -> str:
        """
        Generate Palo Alto Networks / Fortinet External Dynamic List (EDL).
        Flat text file format with one validated artifact per line.
        """
        lines = [
            f"# PhishGuard SOC External Dynamic List (EDL)",
            f"# Generated: {datetime.now(timezone.utc).isoformat()}",
            "",
        ]

        seen = set()
        for ind in indicators:
            if indicator_type and ind.indicator_type != indicator_type:
                continue
            val = ind.value.strip()
            if val and val not in seen:
                seen.add(val)
                lines.append(val)

        return "\n".join(lines) + "\n"

    @classmethod
    def export_misp(
        cls,
        indicators: list[ThreatIndicator],
        event_title: str = "PhishGuard SOC Threat Intelligence Export",
    ) -> str:
        """Generate MISP (Malware Information Sharing Platform) compatible JSON structure."""
        now = datetime.now(timezone.utc).isoformat()
        attributes = []

        type_mapping = {
            IndicatorType.DOMAIN: "domain",
            IndicatorType.URL: "url",
            IndicatorType.IP: "ip-dst",
            IndicatorType.HASH_SHA256: "sha256",
        }

        for ind in indicators:
            misp_type = type_mapping.get(ind.indicator_type, "other")
            attributes.append(
                {
                    "type": misp_type,
                    "category": "Network activity" if ind.indicator_type in (IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.IP) else "Payload delivery",
                    "value": ind.value,
                    "to_ids": True,
                    "comment": f"Source: {ind.source.value} | Threat: {ind.threat_type}",
                    "Tag": [{"name": t} for t in ind.tags],
                }
            )

        misp_event = {
            "Event": {
                "info": event_title,
                "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                "threat_level_id": "2",  # Medium/High
                "analysis": "2",        # Completed
                "distribution": "0",    # Your organisation only
                "timestamp": now,
                "Attribute": attributes,
            }
        }

        return json.dumps(misp_event, indent=2)

    @classmethod
    def export(
        cls,
        indicators: list[ThreatIndicator],
        format_type: BlocklistFormat,
    ) -> str:
        """Universal export dispatcher."""
        if format_type == BlocklistFormat.RPZ:
            return cls.export_rpz(indicators)
        elif format_type == BlocklistFormat.SNORT:
            return cls.export_snort_suricata(indicators)
        elif format_type == BlocklistFormat.EDL_IP:
            return cls.export_edl(indicators, indicator_type=IndicatorType.IP)
        elif format_type == BlocklistFormat.EDL_URL:
            return cls.export_edl(indicators, indicator_type=IndicatorType.URL)
        elif format_type == BlocklistFormat.MISP:
            return cls.export_misp(indicators)
        else:
            return cls.export_edl(indicators)
