"""Akamai Edge Network Lists / App & API Protector JSON exporter."""

import json
from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class AkamaiAppSecExporter:
    """Exports threat IP indicators into Akamai Network Lists API v2 JSON format."""

    @classmethod
    def export_network_list_json(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        list_name: str = "SENTINEL_CTI_BLOCKLIST",
        min_score: float = 75.0,
    ) -> str:
        """Generates Akamai Network List IP/CIDR JSON payload."""
        ip_list: List[str] = []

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
                ip_list.append(norm_val if "/" in norm_val else f"{norm_val}/32")
            elif ioc_type == "ipv6":
                ip_list.append(norm_val if "/" in norm_val else f"{norm_val}/128")

        payload = {
            "name": list_name,
            "type": "IP",
            "description": "Automated high-confidence threat intelligence blocklist from SENTINEL CTI",
            "elementCount": len(ip_list),
            "list": ip_list,
        }
        return json.dumps(payload, indent=2)
