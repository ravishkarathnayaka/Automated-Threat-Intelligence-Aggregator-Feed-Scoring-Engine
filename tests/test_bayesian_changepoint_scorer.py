"""Unit tests for BayesianChangepointScorer."""

from cti_core.scoring.bayesian_changepoint_scorer import BayesianChangepointScorer


def test_bayesian_changepoint_detects_step_jump():
    # Steady baseline ~30 followed by sudden critical jump to 98
    series = [30.0, 31.0, 29.0, 30.5, 31.2, 29.8, 98.0]
    res = BayesianChangepointScorer.detect(series, hazard_rate=0.05)

    assert res["is_changepoint"] is True
    assert res["changepoint_probability"] > 0.5
    assert res["map_run_length"] == 0


def test_bayesian_changepoint_stable_series():
    series = [40.0, 41.0, 39.5, 40.5, 40.2, 39.8]
    res = BayesianChangepointScorer.detect(series, hazard_rate=0.05)
    assert res["is_changepoint"] is False
    assert res["map_run_length"] >= 4
