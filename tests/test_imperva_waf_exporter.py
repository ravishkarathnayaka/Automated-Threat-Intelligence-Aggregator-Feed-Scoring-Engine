"""Unit tests for Imperva Cloud WAF policy exporter."""

import json

from cti_core.exporters.imperva_waf_exporter import ImpervaWAFExporter


def test_imperva_waf_policy_json():
    indicators = [
        {"normalized_value": "203.0.113.88", "type": "ipv4", "confidence_score": 95.0, "is_whitelisted": False},
        {"normalized_value": "malicious-login.bad.org", "type": "domain", "confidence_score": 86.0, "is_whitelisted": False},
        {"normalized_value": "203.0.113.1", "type": "ipv4", "confidence_score": 30.0, "is_whitelisted": False},
    ]

    output = ImpervaWAFExporter.export_waf_policy_json(indicators, policy_name="Edge-ACL", min_score=75.0)
    data = json.loads(output)

    assert data["name"] == "Edge-ACL"
    assert data["policyType"] == "ACL"
    assert data["policySettings"][0]["data"]["ips"] == ["203.0.113.88"]
    assert data["policySettings"][1]["data"]["urls"][0]["url"] == "malicious-login.bad.org"
