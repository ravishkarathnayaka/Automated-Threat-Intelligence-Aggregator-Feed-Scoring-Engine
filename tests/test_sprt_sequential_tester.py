"""Unit tests for SPRTSequentialTester."""

from cti_core.scoring.sprt_sequential_tester import SPRTSequentialTester


def test_sprt_fast_confirmation_and_dismissal():
    res_mal = SPRTSequentialTester.evaluate_stream([1, 1, 1, 1])
    assert res_mal["decision"] == "ACCEPT_MALICIOUS_H1"
    assert res_mal["samples_evaluated"] <= 3

    res_benign = SPRTSequentialTester.evaluate_stream([0, 0, 0, 0, 0])
    assert res_benign["decision"] == "ACCEPT_BENIGN_H0"
    assert res_benign["samples_evaluated"] <= 4
