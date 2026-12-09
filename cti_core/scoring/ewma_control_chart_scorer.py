"""Exponentially Weighted Moving Average (EWMA) Statistical Process Control Chart Scorer."""

import math
from typing import Dict, List


class EWMAControlChartScorer:
    """Detects sustained threat volume or score surges using EWMA Upper/Lower Control Limits."""

    @classmethod
    def evaluate(
        cls,
        series: List[float],
        target_mean: float = 50.0,
        baseline_std: float = 10.0,
        smoothing_lambda: float = 0.25,
        control_width_l: float = 3.0,
    ) -> Dict[str, object]:
        """Computes EWMA statistic z_t and exact time-varying UCL/LCL boundaries."""
        if not series:
            return {
                "latest_ewma": target_mean,
                "ucl": target_mean,
                "lcl": target_mean,
                "out_of_control": False,
                "breach_direction": "NONE",
            }

        lam = max(0.01, min(0.99, float(smoothing_lambda)))
        z = float(target_mean)
        t = 0
        for x in series:
            t += 1
            z = lam * float(x) + (1.0 - lam) * z

        variance_factor = (lam / (2.0 - lam)) * (1.0 - (1.0 - lam) ** (2 * t))
        sigma_z = baseline_std * math.sqrt(max(0.0, variance_factor))
        ucl = target_mean + control_width_l * sigma_z
        lcl = target_mean - control_width_l * sigma_z

        direction = "NONE"
        if z > ucl:
            direction = "UPPER_SURGE"
        elif z < lcl:
            direction = "LOWER_DROP"

        return {
            "latest_ewma": round(z, 4),
            "ucl": round(ucl, 4),
            "lcl": round(lcl, 4),
            "out_of_control": direction != "NONE",
            "breach_direction": direction,
        }
