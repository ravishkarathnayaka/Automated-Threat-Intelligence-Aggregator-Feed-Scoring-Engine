"""HAProxy Edge Load Balancer ACL / Map file exporter."""

from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class HAProxyACLExporter:
    """Exports malicious IPs and domains into HAProxy ACL map files for layer-4/7 drop enforcement."""

    @classmethod
    def export_acl_map(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        min_score: float = 75.0,
    ) -> str:
        """Generates HAProxy map file lines (`<indicator> deny_score_<score>`)."""
        lines: List[str] = [
            "# SENTINEL CTI Engine - HAProxy ACL Map",
            "# Usage: http-request deny if { src -f /etc/haproxy/sentinel_block.map }",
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

            if ioc_type in ("ipv4", "ipv6", "domain"):
                lines.append(f"{norm_val} deny_cti_score_{int(round(score))}")

        return "\n".join(lines)
