"""Sumo Logic Cloud SIEM Enterprise (CSE) Match List JSON exporter."""

import json
from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class SumoLogicCSEExporter:
    """Exports threat indicators into Sumo Logic Cloud SIEM Match List API JSON format."""

    @classmethod
    def export_match_list_json(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        list_name: str = "sentinel_cti_match_list",
        target_column: str = "SrcIp",
        min_score: float = 75.0,
    ) -> str:
        """Generates Sumo Logic CSE Match List items JSON payload."""
        items: List[Dict[str, Any]] = []

        for item in indicators:
            if isinstance(item, dict):
                norm_val = item.get("normalized_value") or item.get("value", "")
                score = float(item.get("confidence_score", 0.0))
                is_whitelisted = bool(item.get("is_whitelisted", False))
            elif isinstance(item, IndicatorRead):
                norm_val = item.normalized_value
                score = float(item.confidence_score)
                is_whitelisted = bool(item.is_whitelisted)
            else:
                norm_val = str(item.normalized_value)
                score = float(item.confidence_score)
                is_whitelisted = bool(item.is_whitelisted)

            if is_whitelisted or score < min_score or not norm_val:
                continue

            items.append(
                {
                    "active": True,
                    "description": f"SENTINEL CTI score={score:.1f}",
                    "value": norm_val,
                }
            )

        payload = {
            "name": list_name,
            "targetColumn": target_column,
            "defaultTtlHours": 168,
            "items": items,
        }
        return json.dumps(payload, indent=2)
