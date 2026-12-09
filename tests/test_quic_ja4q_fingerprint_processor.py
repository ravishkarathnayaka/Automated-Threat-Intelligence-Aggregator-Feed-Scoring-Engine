"""Unit tests for QUIC JA4Q fingerprint processor."""

from cti_core.processors.quic_ja4q_fingerprint_processor import JA4QFingerprintProcessor


def test_ja4q_malicious_and_benign():
    assert JA4QFingerprintProcessor.is_valid_ja4q("q13_h3_8f1a2b3c4d5e_9a0b1c2d3e4f") is True
    assert JA4QFingerprintProcessor.is_valid_ja4q("not_a_ja4q") is False

    penalty, desc = JA4QFingerprintProcessor.evaluate("q13_h3_8f1a2b3c4d5e_9a0b1c2d3e4f")
    assert penalty == 35.0
    assert "Sliver" in desc

    draft_pen, draft_desc = JA4QFingerprintProcessor.evaluate("q29_h3_1234567890ab_fedcba098765")
    assert draft_pen == 15.0
    assert "draft_quic" in draft_desc

    benign_pen, _ = JA4QFingerprintProcessor.evaluate("q13_h3_abcdef123456_123456abcdef")
    assert benign_pen == 0.0
