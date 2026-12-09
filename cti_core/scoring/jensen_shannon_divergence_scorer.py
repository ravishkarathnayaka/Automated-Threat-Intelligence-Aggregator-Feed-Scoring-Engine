"""Symmetric bounded Jensen-Shannon Divergence evaluator for threat feed distribution drift."""

import math
from typing import Dict, List


class JensenShannonDivergenceScorer:
    """Computes base-2 Jensen-Shannon Divergence (JSD) and JS Distance between probability vectors."""

    @classmethod
    def _normalize(cls, dist: List[float]) -> List[float]:
        eps = 1e-12
        clamped = [max(0.0, float(v)) + eps for v in dist]
        total = sum(clamped)
        return [v / total for v in clamped]

    @classmethod
    def evaluate(
        cls,
        p_dist: List[float],
        q_dist: List[float],
        drift_threshold: float = 0.25,
    ) -> Dict[str, object]:
        """Computes JSD(P || Q) in [0, 1] and JS distance sqrt(JSD).

        Args:
            p_dist: Baseline non-negative distribution vector.
            q_dist: Observed non-negative distribution vector.
            drift_threshold: JS distance threshold flagging significant distribution shift.
        """
        if not p_dist or not q_dist or len(p_dist) != len(q_dist):
            return {
                "js_divergence": 0.0,
                "js_distance": 0.0,
                "is_drifted": False,
                "classification": "invalid_or_mismatched_distributions",
            }

        p = cls._normalize(p_dist)
        q = cls._normalize(q_dist)
        m = [0.5 * (pi + qi) for pi, qi in zip(p, q)]

        kl_pm = sum(pi * math.log2(pi / mi) for pi, mi in zip(p, m))
        kl_qm = sum(qi * math.log2(qi / mi) for qi, mi in zip(q, m))
        jsd = max(0.0, min(1.0, 0.5 * (kl_pm + kl_qm)))
        js_dist = math.sqrt(jsd)
        drifted = js_dist >= drift_threshold

        classification = "significant_threat_regime_shift" if drifted else "stable_threat_distribution"
        return {
            "js_divergence": round(jsd, 6),
            "js_distance": round(js_dist, 6),
            "is_drifted": drifted,
            "classification": classification,
        }
