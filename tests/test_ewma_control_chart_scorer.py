"""Unit tests for EWMAControlChartScorer."""

from cti_core.scoring.ewma_control_chart_scorer import EWMAControlChartScorer


def test_ewma_control_chart_surge_detection():
    surge = EWMAControlChartScorer.evaluate([52.0, 58.0, 74.0, 88.0, 95.0, 96.0], target_mean=50.0, baseline_std=8.0)
    assert surge["out_of_control"] is True
    assert surge["breach_direction"] == "UPPER_SURGE"
    assert surge["latest_ewma"] > surge["ucl"]

    stable = EWMAControlChartScorer.evaluate([49.0, 51.0, 50.5, 48.5, 52.0], target_mean=50.0, baseline_std=8.0)
    assert stable["out_of_control"] is False
    assert stable["breach_direction"] == "NONE"
