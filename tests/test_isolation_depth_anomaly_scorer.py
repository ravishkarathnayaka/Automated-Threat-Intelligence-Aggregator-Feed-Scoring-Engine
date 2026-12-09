"""Unit tests for IsolationDepthAnomalyScorer."""

from cti_core.scoring.isolation_depth_anomaly_scorer import IsolationDepthAnomalyScorer


def test_isolation_depth_anomaly_scoring():
    # Very short isolation paths => strong outlier/anomaly
    anom = IsolationDepthAnomalyScorer.score_path_lengths([2.0, 2.5, 3.0, 2.0], sample_size=256)
    assert anom["is_anomaly"] is True
    assert anom["isolation_score"] > 0.75

    # Deep paths => normal clustered point
    norm = IsolationDepthAnomalyScorer.score_path_lengths([14.0, 15.0, 13.5, 16.0], sample_size=256)
    assert norm["is_anomaly"] is False
    assert norm["isolation_score"] < 0.45
