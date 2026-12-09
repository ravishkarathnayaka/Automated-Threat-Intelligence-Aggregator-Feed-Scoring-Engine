"""Unit tests for DNSSECValidationProcessor."""

from cti_core.processors.dnssec_validation_processor import DNSSECValidationProcessor


def test_dnssec_validation_states():
    anomalous, pen, desc = DNSSECValidationProcessor.evaluate("bogus", "ecdsap256sha256", True)
    assert anomalous is True
    assert pen == 35.0
    assert "bogus" in desc

    anomalous, pen, desc = DNSSECValidationProcessor.evaluate("insecure", None, has_ds_record=True)
    assert anomalous is True
    assert pen == 28.0
    assert "downgrade" in desc

    anomalous, pen, desc = DNSSECValidationProcessor.evaluate("secure", "rsasha1", True)
    assert anomalous is True
    assert pen == 18.0

    anomalous, pen, desc = DNSSECValidationProcessor.evaluate("secure", "ed25519", True)
    assert anomalous is False
    assert pen == 0.0
