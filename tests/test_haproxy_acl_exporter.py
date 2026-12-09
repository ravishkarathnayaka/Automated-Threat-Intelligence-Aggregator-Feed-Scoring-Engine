"""Unit tests for HAProxy ACL Map exporter."""

from cti_core.exporters.haproxy_acl_exporter import HAProxyACLExporter


def test_haproxy_acl_map_generation():
    indicators = [
        {"normalized_value": "192.0.2.55", "type": "ipv4", "confidence_score": 88.4, "is_whitelisted": False},
        {"normalized_value": "c2-drop.evil.net", "type": "domain", "confidence_score": 94.6, "is_whitelisted": False},
        {"normalized_value": "192.0.2.99", "type": "ipv4", "confidence_score": 50.0, "is_whitelisted": False},
    ]

    output = HAProxyACLExporter.export_acl_map(indicators, min_score=75.0)
    assert "# SENTINEL CTI Engine - HAProxy ACL Map" in output
    assert "192.0.2.55 deny_cti_score_88" in output
    assert "c2-drop.evil.net deny_cti_score_95" in output
    assert "192.0.2.99" not in output
