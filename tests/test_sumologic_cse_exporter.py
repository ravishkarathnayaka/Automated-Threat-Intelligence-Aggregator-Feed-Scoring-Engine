"""Unit tests for Sumo Logic CSE Match List exporter."""

import json

from cti_core.exporters.sumologic_cse_exporter import SumoLogicCSEExporter


def test_sumologic_cse_match_list():
    indicators = [
        {"normalized_value": "203.0.113.44", "type": "ipv4", "confidence_score": 91.0, "is_whitelisted": False},
        {"normalized_value": "8.8.4.4", "type": "ipv4", "confidence_score": 99.0, "is_whitelisted": True},
    ]

    output = SumoLogicCSEExporter.export_match_list_json(indicators, list_name="cti_ips", min_score=75.0)
    data = json.loads(output)

    assert data["name"] == "cti_ips"
    assert data["targetColumn"] == "SrcIp"
    assert len(data["items"]) == 1
    assert data["items"][0]["value"] == "203.0.113.44"
