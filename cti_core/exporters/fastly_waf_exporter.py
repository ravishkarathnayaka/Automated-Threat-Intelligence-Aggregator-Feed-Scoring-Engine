"""Fastly Next-Gen WAF / Signal Sciences Edge ACL JSON exporter."""

import json
from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class FastlyWAFExporter:
    """Exports high-confidence IP indicators into Fastly Next-Gen WAF Edge ACL JSON payloads."""

    @classmethod
    def export_acl_json(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        acl_name: str = "sentinel_threat_blocklist",
        min_score: float = 75.0,
    ) -> str:
        """Generates Fastly Edge ACL batch update JSON payload."""
        entries: List[Dict[str, Any]] = []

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
                ip_part, subnet = (norm_val.split("/", 1) if "/" in norm_val else (norm_val, "32" if ioc_type == "ipv4" else "128"))
                entries.append(
                    {
                        "op": "create",
                        "ip": ip_part,
                        "subnet": int(subnet),
                        "negated": False,
                        "comment": f"SENTINEL-CTI confidence={score:.1f}",
                    }
                )

        payload = {
            "acl_name": acl_name,
            "platform": "fastly_ngwaf",
            "total_entries": len(entries),
            "entries": entries,
        }
        return json.dumps(payload, indent=2)
