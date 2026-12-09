"""Unit tests for Fastly Next-Gen WAF Edge ACL exporter."""

import json

from cti_core.exporters.fastly_waf_exporter import FastlyWAFExporter


def test_fastly_waf_exporter_filters_and_formats():
    indicators = [
        {"normalized_value": "203.0.113.10", "type": "ipv4", "confidence_score": 92.0, "is_whitelisted": False},
        {"normalized_value": "2001:db8::42", "type": "ipv6", "confidence_score": 88.0, "is_whitelisted": False},
        {"normalized_value": "198.51.100.5", "type": "ipv4", "confidence_score": 40.0, "is_whitelisted": False},
        {"normalized_value": "8.8.8.8", "type": "ipv4", "confidence_score": 99.0, "is_whitelisted": True},
        {"normalized_value": "evil.example.com", "type": "domain", "confidence_score": 95.0, "is_whitelisted": False},
    ]

    output = FastlyWAFExporter.export_acl_json(indicators, acl_name="edge_block", min_score=75.0)
    data = json.loads(output)

    assert data["acl_name"] == "edge_block"
    assert data["platform"] == "fastly_ngwaf"
    assert data["total_entries"] == 2
    assert data["entries"][0]["ip"] == "203.0.113.10"
    assert data["entries"][0]["subnet"] == 32
    assert data["entries"][1]["ip"] == "2001:db8::42"
    assert data["entries"][1]["subnet"] == 128
