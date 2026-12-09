"""Google Security Operations (Chronicle SIEM) Reference List exporter."""

from typing import Any, Dict, Iterable, List, Union

from cti_core.models.indicator import IndicatorModel, IndicatorRead


class ChronicleSIEMExporter:
    """Exports indicators into Google Chronicle SIEM Reference List syntax for YARA-L UDM rules."""

    @classmethod
    def export_reference_list(
        cls,
        indicators: Iterable[Union[IndicatorModel, IndicatorRead, Dict[str, Any]]],
        list_name: str = "sentinel_high_risk_iocs",
        min_score: float = 75.0,
    ) -> str:
        """Generates a Google Chronicle Reference List formatted payload with metadata header."""
        lines: List[str] = [
            f"// Google Security Operations (Chronicle) Reference List: {list_name}",
            "// YARA-L Usage: $e.target.ip in %sentinel_high_risk_iocs",
        ]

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

            lines.append(norm_val)

        return "\n".join(lines)
