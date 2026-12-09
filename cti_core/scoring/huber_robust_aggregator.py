"""Huber M-Estimator outlier-resistant multi-feed consensus aggregator."""

from typing import Dict, List


class HuberRobustAggregator:
    """Computes Huber M-estimator consensus score via Iteratively Reweighted Least Squares (IRLS)."""

    @classmethod
    def aggregate(
        cls,
        scores: List[float],
        delta: float = 10.0,
        max_iter: int = 30,
        tol: float = 1e-4,
    ) -> Dict[str, object]:
        """Aggregates noisy/poisoned feed scores into a robust Huber location estimate.

        Args:
            scores: List of feed confidence scores (0-100).
            delta: Huber transition threshold between quadratic (L2) and linear (L1) loss.
            max_iter: Maximum IRLS iterations.
            tol: Convergence tolerance.

        Returns:
            Dict with robust_score, arithmetic_mean, outlier_count, iterations.
        """
        if not scores:
            return {
                "robust_score": 0.0,
                "arithmetic_mean": 0.0,
                "outlier_count": 0,
                "iterations": 0,
            }

        vals = [max(0.0, min(100.0, float(s))) for s in scores]
        n = len(vals)
        mean_val = sum(vals) / n
        if n == 1:
            return {
                "robust_score": round(vals[0], 2),
                "arithmetic_mean": round(vals[0], 2),
                "outlier_count": 0,
                "iterations": 1,
            }

        sorted_vals = sorted(vals)
        mu = sorted_vals[n // 2] if n % 2 == 1 else 0.5 * (sorted_vals[n // 2 - 1] + sorted_vals[n // 2])
        iters = 0

        for iters in range(1, max_iter + 1):
            weights = []
            for x in vals:
                r = abs(x - mu)
                w = 1.0 if r <= delta else delta / r
                weights.append(w)
            w_sum = sum(weights)
            new_mu = sum(w * x for w, x in zip(weights, vals)) / max(1e-12, w_sum)
            if abs(new_mu - mu) < tol:
                mu = new_mu
                break
            mu = new_mu

        outliers = sum(1 for x in vals if abs(x - mu) > delta)
        return {
            "robust_score": round(mu, 2),
            "arithmetic_mean": round(mean_val, 2),
            "outlier_count": outliers,
            "iterations": iters,
        }
