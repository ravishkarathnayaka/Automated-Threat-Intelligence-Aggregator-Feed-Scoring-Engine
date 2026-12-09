"""Unit tests for Google Chronicle SIEM Reference List exporter."""

from cti_core.exporters.chronicle_siem_exporter import ChronicleSIEMExporter


def test_chronicle_siem_reference_list():
    indicators = [
        {"normalized_value": "198.51.100.14", "type": "ipv4", "confidence_score": 89.0, "is_whitelisted": False},
        {"normalized_value": "apt-c2.example.org", "type": "domain", "confidence_score": 93.0, "is_whitelisted": False},
        {"normalized_value": "198.51.100.99", "type": "ipv4", "confidence_score": 20.0, "is_whitelisted": False},
    ]

    output = ChronicleSIEMExporter.export_reference_list(indicators, list_name="prod_block_ref", min_score=80.0)
    assert "Reference List: prod_block_ref" in output
    assert "198.51.100.14" in output
    assert "apt-c2.example.org" in output
    assert "198.51.100.99" not in output
