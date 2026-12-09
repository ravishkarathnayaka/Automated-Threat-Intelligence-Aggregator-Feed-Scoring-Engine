"""NGINX ngx_http_geo_module & IP deny blocklist configuration exporter."""

from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class NginxGeoDenyExporter:
    """Exports malicious IP indicators into NGINX geo map and deny configuration directives."""

    @classmethod
    def export_nginx_geo_conf(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        variable_name: str = "$sentinel_threat_block",
        min_score: float = 75.0,
    ) -> str:
        """Generates an NGINX geo block setting `$sentinel_threat_block 1;` for malicious IPs."""
        lines: List[str] = [
            "# SENTINEL CTI Engine - NGINX Geo Perimeter Blocklist",
            f"geo {variable_name} {{",
            "    default 0;",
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

            if ioc_type == "ipv4":
                cidr = norm_val if "/" in norm_val else f"{norm_val}/32"
                lines.append(f"    {cidr} 1; # score={score:.1f}")
            elif ioc_type == "ipv6":
                cidr = norm_val if "/" in norm_val else f"{norm_val}/128"
                lines.append(f"    {cidr} 1; # score={score:.1f}")

        lines.append("}")
        return "\n".join(lines)
