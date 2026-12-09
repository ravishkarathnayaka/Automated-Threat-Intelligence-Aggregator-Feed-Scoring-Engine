"""Imperva Cloud WAF / Incapsula ACL Policy JSON exporter."""

import json
from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class ImpervaWAFExporter:
    """Exports malicious IP and URL indicators into Imperva Cloud WAF ACL policy JSON payloads."""

    @classmethod
    def export_waf_policy_json(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        policy_name: str = "Sentinel-Imperva-Threat-ACL",
        min_score: float = 75.0,
    ) -> str:
        """Generates Imperva Cloud WAF IP and URL block policy JSON."""
        ips: List[str] = []
        urls: List[str] = []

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

            if ioc_type in ("ipv4", "ipv6"):
                ips.append(norm_val)
            elif ioc_type in ("url", "domain"):
                urls.append(norm_val)

        payload = {
            "name": policy_name,
            "policyType": "ACL",
            "enabled": True,
            "policySettings": [
                {
                    "settingsAction": "BLOCK",
                    "policySettingType": "IP",
                    "data": {"ips": ips},
                },
                {
                    "settingsAction": "BLOCK",
                    "policySettingType": "URL",
                    "data": {"urls": [{"pattern": "CONTAINS", "url": u} for u in urls]},
                },
            ],
        }
        return json.dumps(payload, indent=2)
