"""Isolation Forest Path-Length Anomaly Depth Scorer (`s(x, n) = 2^(-E(h(x))/c(n))`)."""

import math
from typing import Dict, List


class IsolationDepthAnomalyScorer:
    """Computes normalized Isolation Forest anomaly scores from average tree isolation path lengths."""

    EULER_MASCHERONI = 0.5772156649

    @classmethod
    def expected_bst_path_length(cls, sample_size: int) -> float:
        """Computes average path length c(n) of unsuccessful search in a Binary Search Tree."""
        if sample_size <= 1:
            return 0.0
        if sample_size == 2:
            return 1.0
        harmonic = math.log(sample_size - 1) + cls.EULER_MASCHERONI
        return (2.0 * harmonic) - (2.0 * (sample_size - 1) / sample_size)

    @classmethod
    def score_path_lengths(
        cls,
        path_lengths: List[float],
        sample_size: int = 256,
        anomaly_threshold: float = 0.65,
    ) -> Dict[str, object]:
        """Computes anomaly score s(x, n) in [0, 1] and maps it to a 0-100 risk score."""
        if not path_lengths or sample_size <= 1:
            return {
                "mean_path_length": 0.0,
                "expected_c_n": 0.0,
                "isolation_score": 0.0,
                "risk_score_100": 0.0,
                "is_anomaly": False,
            }

        mean_h = sum(float(h) for h in path_lengths) / len(path_lengths)
        c_n = cls.expected_bst_path_length(sample_size)
        iso_score = 2.0 ** (-mean_h / max(1e-9, c_n))
        iso_score = max(0.0, min(1.0, iso_score))

        return {
            "mean_path_length": round(mean_h, 4),
            "expected_c_n": round(c_n, 4),
            "isolation_score": round(iso_score, 4),
            "risk_score_100": round(iso_score * 100.0, 2),
            "is_anomaly": iso_score >= anomaly_threshold,
        }
