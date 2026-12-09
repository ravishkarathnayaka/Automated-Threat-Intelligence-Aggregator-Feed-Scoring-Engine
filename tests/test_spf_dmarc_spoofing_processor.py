"""Unit tests for SPFDMARCSpoofingProcessor."""

from cti_core.processors.spf_dmarc_spoofing_processor import SPFDMARCSpoofingProcessor


def test_spf_dmarc_evaluation():
    risk, pen, desc = SPFDMARCSpoofingProcessor.evaluate("v=spf1 +all", "v=DMARC1; p=none")
    assert risk is True
    assert pen == 35.0

    risk, pen, desc = SPFDMARCSpoofingProcessor.evaluate(None, None)
    assert risk is True
    assert pen == 25.0

    risk, pen, desc = SPFDMARCSpoofingProcessor.evaluate("v=spf1 include:_spf.corp.com -all", "v=DMARC1; p=reject; rua=mailto:sec@corp.com")
    assert risk is False
    assert pen == 0.0
