"""Unit tests for HuberRobustAggregator."""

from cti_core.scoring.huber_robust_aggregator import HuberRobustAggregator


def test_huber_robust_resists_poisoned_feed():
    # 5 feeds report ~90, 1 poisoned feed reports 5.0
    scores = [89.0, 91.0, 90.0, 92.0, 88.0, 5.0]
    res = HuberRobustAggregator.aggregate(scores, delta=10.0)

    assert res["outlier_count"] == 1
    assert res["robust_score"] > 84.0
    assert res["robust_score"] > res["arithmetic_mean"]


def test_huber_empty_input():
    res = HuberRobustAggregator.aggregate([])
    assert res["robust_score"] == 0.0
    assert res["outlier_count"] == 0
