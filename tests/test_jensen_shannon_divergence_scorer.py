"""Unit tests for JensenShannonDivergenceScorer."""

from cti_core.scoring.jensen_shannon_divergence_scorer import JensenShannonDivergenceScorer


def test_jsd_identical_and_divergent_distributions():
    same = JensenShannonDivergenceScorer.evaluate([0.4, 0.3, 0.3], [0.4, 0.3, 0.3])
    assert same["js_divergence"] < 1e-6
    assert same["is_drifted"] is False

    shifted = JensenShannonDivergenceScorer.evaluate([0.85, 0.10, 0.05], [0.05, 0.15, 0.80])
    assert shifted["js_distance"] > 0.5
    assert shifted["is_drifted"] is True
    assert "regime_shift" in shifted["classification"]
