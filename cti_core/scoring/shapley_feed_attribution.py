"""Cooperative Game-Theory Shapley Value Attribution for Multi-Feed Threat Scoring."""

import math
from itertools import combinations
from typing import Dict, List


class ShapleyFeedAttribution:
    """Computes exact Shapley values attributing a joint threat confidence score across reporting feeds."""

    @classmethod
    def _coalition_value(cls, weights: List[float]) -> float:
        """Noisy-OR coalition confidence value v(S) = 1 - prod(1 - w_i) scaled to [0, 100]."""
        if not weights:
            return 0.0
        survival = 1.0
        for w in weights:
            clamped = max(0.0, min(0.9999, float(w)))
            survival *= (1.0 - clamped)
        return (1.0 - survival) * 100.0

    @classmethod
    def compute_attributions(cls, feed_reliabilities: Dict[str, float]) -> Dict[str, object]:
        """Calculates exact Shapley contribution per feed under Noisy-OR threat fusion.

        Args:
            feed_reliabilities: Mapping of feed_name -> reliability probability in [0, 1].
        """
        feeds = list(feed_reliabilities.keys())
        n = len(feeds)
        if n == 0:
            return {"joint_confidence": 0.0, "shapley_values": {}}

        # Cap exact enumeration safely at 10 feeds
        if n > 10:
            feeds = sorted(feeds, key=lambda k: feed_reliabilities[k], reverse=True)[:10]
            n = len(feeds)

        fact_n = math.factorial(n)
        shapley: Dict[str, float] = {f: 0.0 for f in feeds}

        for i, feed in enumerate(feeds):
            others = [f for f in feeds if f != feed]
            for r in range(len(others) + 1):
                weight_factor = (math.factorial(r) * math.factorial(n - r - 1)) / fact_n
                for subset in combinations(others, r):
                    v_without = cls._coalition_value([feed_reliabilities[f] for f in subset])
                    v_with = cls._coalition_value([feed_reliabilities[f] for f in subset] + [feed_reliabilities[feed]])
                    shapley[feed] += weight_factor * (v_with - v_without)

        joint = cls._coalition_value([feed_reliabilities[f] for f in feeds])
        return {
            "joint_confidence": round(joint, 2),
            "shapley_values": {k: round(v, 2) for k, v in shapley.items()},
        }
