"""Unit tests for Akamai AppSec Network List exporter."""

import json

from cti_core.exporters.akamai_appsec_exporter import AkamaiAppSecExporter


def test_akamai_appsec_exporter_generates_network_list():
    indicators = [
        {"normalized_value": "198.51.100.22", "type": "ipv4", "confidence_score": 91.5, "is_whitelisted": False},
        {"normalized_value": "203.0.113.0/24", "type": "ipv4", "confidence_score": 85.0, "is_whitelisted": False},
        {"normalized_value": "1.1.1.1", "type": "ipv4", "confidence_score": 99.0, "is_whitelisted": True},
    ]

    output = AkamaiAppSecExporter.export_network_list_json(indicators, list_name="CORP_BLOCK", min_score=80.0)
    data = json.loads(output)

    assert data["name"] == "CORP_BLOCK"
    assert data["type"] == "IP"
    assert data["elementCount"] == 2
    assert "198.51.100.22/32" in data["list"]
    assert "203.0.113.0/24" in data["list"]
