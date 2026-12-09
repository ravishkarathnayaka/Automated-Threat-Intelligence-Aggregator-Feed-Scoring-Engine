"""Unit tests for StegoLSBPayloadDetector."""

from cti_core.processors.stego_lsb_payload_detector import StegoLSBPayloadDetector


def test_stego_lsb_detector():
    # Synthetic equalized PoV stream (equal counts of 2k and 2k+1)
    stego_bytes = []
    for k in range(20, 40):
        stego_bytes.extend([2 * k, 2 * k + 1] * 4)

    detected, pen, desc = StegoLSBPayloadDetector.evaluate(stego_bytes)
    assert detected is True
    assert pen == 30.0
    assert "steganography" in desc

    # Skewed natural distribution
    natural_bytes = [10] * 40 + [12] * 30 + [14] * 20 + [15] * 2
    detected, pen, _ = StegoLSBPayloadDetector.evaluate(natural_bytes)
    assert detected is False
    assert pen == 0.0
