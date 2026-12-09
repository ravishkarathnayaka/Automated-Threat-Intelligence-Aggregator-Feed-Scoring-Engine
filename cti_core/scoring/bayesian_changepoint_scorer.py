"""Online Bayesian Changepoint Detection (Adams & MacKay Run-Length Posterior)."""

import math
from typing import Dict, List


class BayesianChangepointScorer:
    """Computes online changepoint probability for sudden threat sighting regime shifts."""

    @classmethod
    def _gaussian_pdf(cls, x: float, mean: float, variance: float) -> float:
        var = max(1e-6, variance)
        coeff = 1.0 / math.sqrt(2.0 * math.pi * var)
        exponent = -0.5 * ((x - mean) ** 2) / var
        return max(1e-300, coeff * math.exp(max(-700.0, exponent)))

    @classmethod
    def detect(
        cls,
        observations: List[float],
        hazard_rate: float = 0.05,
        prior_mean: float = 40.0,
        prior_var: float = 100.0,
        obs_var: float = 25.0,
        alert_threshold: float = 0.45,
    ) -> Dict[str, object]:
        """Runs exact conjugate Normal-Normal Bayesian Online Changepoint Detection (BOCPD)."""
        if not observations:
            return {
                "changepoint_probability": 0.0,
                "map_run_length": 0,
                "is_changepoint": False,
            }

        h = max(1e-4, min(0.99, float(hazard_rate)))
        run_probs = [1.0]
        means = [float(prior_mean)]
        variances = [float(prior_var)]

        latest_cp_prob = 0.0

        for x in observations:
            x_val = float(x)
            pred_probs = [
                cls._gaussian_pdf(x_val, m, v + obs_var)
                for m, v in zip(means, variances)
            ]

            growth_probs = [rp * pp * (1.0 - h) for rp, pp in zip(run_probs, pred_probs)]
            cp_prob = sum(rp * pp * h for rp, pp in zip(run_probs, pred_probs))

            new_run_probs = [cp_prob] + growth_probs
            norm = sum(new_run_probs)
            if norm <= 0.0:
                new_run_probs = [1.0] + [0.0] * len(growth_probs)
            else:
                new_run_probs = [p / norm for p in new_run_probs]

            # Update conjugate Normal posterior params for each run length
            new_means = [float(prior_mean)]
            new_vars = [float(prior_var)]
            for m, v in zip(means, variances):
                prec_prior = 1.0 / max(1e-6, v)
                prec_obs = 1.0 / max(1e-6, obs_var)
                post_var = 1.0 / (prec_prior + prec_obs)
                post_mean = post_var * (prec_prior * m + prec_obs * x_val)
                new_means.append(post_mean)
                new_vars.append(post_var)

            run_probs = new_run_probs
            means = new_means
            variances = new_vars
            latest_cp_prob = run_probs[0]

        map_rl = max(range(len(run_probs)), key=lambda idx: run_probs[idx])
        return {
            "changepoint_probability": round(latest_cp_prob, 4),
            "map_run_length": int(map_rl),
            "is_changepoint": latest_cp_prob >= alert_threshold or map_rl == 0,
        }
