"""Unit tests for Sophos Firewall XGS Third-Party Threat Feed exporter."""

from cti_core.exporters.sophos_xg_exporter import SophosXGExporter


def test_sophos_xg_threat_feed():
    indicators = [
        {"normalized_value": "192.0.2.15", "type": "ipv4", "confidence_score": 87.0, "is_whitelisted": False},
        {"normalized_value": "phish-drop.example.net", "type": "domain", "confidence_score": 85.0, "is_whitelisted": False},
        {"normalized_value": "192.0.2.16", "type": "ipv4", "confidence_score": 60.0, "is_whitelisted": False},
    ]

    output = SophosXGExporter.export_threat_feed(indicators, indicator_filter="all", min_score=75.0)
    assert "192.0.2.15" in output
    assert "phish-drop.example.net" in output
    assert "192.0.2.16" not in output

    ip_only = SophosXGExporter.export_threat_feed(indicators, indicator_filter="ipv4", min_score=75.0)
    assert "192.0.2.15" in ip_only
    assert "phish-drop.example.net" not in ip_only
