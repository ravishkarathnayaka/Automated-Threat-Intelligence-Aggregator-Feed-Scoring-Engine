"""Unit tests for ShapleyFeedAttribution."""

from cti_core.scoring.shapley_feed_attribution import ShapleyFeedAttribution


def test_shapley_feed_attribution_efficiency_axiom():
    feeds = {"cisa_kev": 0.90, "abuseipdb": 0.60, "community_list": 0.30}
    res = ShapleyFeedAttribution.compute_attributions(feeds)

    shap = res["shapley_values"]
    assert shap["cisa_kev"] > shap["abuseipdb"] > shap["community_list"]
    # Efficiency axiom: sum of Shapley values equals grand coalition value
    assert abs(sum(shap.values()) - res["joint_confidence"]) < 0.05
