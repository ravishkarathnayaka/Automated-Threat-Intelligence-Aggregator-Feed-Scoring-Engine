"""Sophos Firewall / XGS Third-Party Threat Feed exporter."""

from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class SophosXGExporter:
    """Exports malicious IPs, domains, and URLs for Sophos Firewall XGS Third-Party Threat Feeds."""

    @classmethod
    def export_threat_feed(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        indicator_filter: str = "all",
        min_score: float = 75.0,
    ) -> str:
        """Generates Sophos XGS Active Threat Response external feed text payload."""
        lines: List[str] = [
            "# Sophos Firewall XGS Third-Party Threat Feed (SENTINEL CTI)",
        ]

        for item in indicators:
            if isinstance(item, dict):
                norm_val = item.get("normalized_value") or item.get("value", "")
                ioc_type = item.get("type", "").lower()
                score = float(item.get("confidence_score", 0.0))
                is_whitelisted = bool(item.get("is_whitelisted", False))
            elif isinstance(item, IndicatorRead):
                norm_val = item.normalized_value
                ioc_type = item.type.value.lower()
                score = float(item.confidence_score)
                is_whitelisted = bool(item.is_whitelisted)
            else:
                norm_val = str(item.normalized_value)
                ioc_type = str(item.type).lower()
                score = float(item.confidence_score)
                is_whitelisted = bool(item.is_whitelisted)

            if is_whitelisted or score < min_score or not norm_val:
                continue

            if indicator_filter == "all" or ioc_type == indicator_filter:
                if ioc_type in ("ipv4", "ipv6", "domain", "url"):
                    lines.append(norm_val)

        return "\n".join(lines)
