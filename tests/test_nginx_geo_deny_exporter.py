"""Unit tests for NGINX Geo Deny configuration exporter."""

from cti_core.exporters.nginx_geo_deny_exporter import NginxGeoDenyExporter


def test_nginx_geo_deny_exporter():
    indicators = [
        {"normalized_value": "198.51.100.77", "type": "ipv4", "confidence_score": 90.0, "is_whitelisted": False},
        {"normalized_value": "2001:db8::99", "type": "ipv6", "confidence_score": 82.0, "is_whitelisted": False},
        {"normalized_value": "198.51.100.1", "type": "ipv4", "confidence_score": 99.0, "is_whitelisted": True},
    ]

    conf = NginxGeoDenyExporter.export_nginx_geo_conf(indicators, min_score=80.0)
    assert "geo $sentinel_threat_block {" in conf
    assert "default 0;" in conf
    assert "198.51.100.77/32 1;" in conf
    assert "2001:db8::99/128 1;" in conf
    assert "198.51.100.1" not in conf
