"""Wald's Sequential Probability Ratio Test (SPRT) for rapid IOC confirmation or dismissal."""

import math
from typing import Dict, List


class SPRTSequentialTester:
    """Evaluates sequential binary feed verdicts (1=malicious, 0=benign) using Wald's SPRT boundaries."""

    @classmethod
    def evaluate_stream(
        cls,
        observations: List[int],
        p0_benign: float = 0.10,
        p1_malicious: float = 0.75,
        alpha: float = 0.05,
        beta: float = 0.05,
    ) -> Dict[str, object]:
        """Computes cumulative log-likelihood ratio against Wald upper/lower decision thresholds.

        Args:
            observations: Sequence of binary alerts (1=malicious sighting, 0=benign sighting).
            p0_benign: False alarm rate under H0 (benign indicator).
            p1_malicious: True positive sighting rate under H1 (malicious indicator).
            alpha: Type I error tolerance (false positive probability).
            beta: Type II error tolerance (false negative probability).
        """
        upper_bound = math.log((1.0 - beta) / max(1e-9, alpha))
        lower_bound = math.log(max(1e-9, beta) / (1.0 - alpha))

        llr = 0.0
        decision = "CONTINUE_SAMPLING"
        decided_at = 0

        log_hit = math.log(p1_malicious / p0_benign)
        log_miss = math.log((1.0 - p1_malicious) / (1.0 - p0_benign))

        for idx, obs in enumerate(observations, start=1):
            llr += log_hit if int(obs) == 1 else log_miss
            if llr >= upper_bound:
                decision = "ACCEPT_MALICIOUS_H1"
                decided_at = idx
                break
            if llr <= lower_bound:
                decision = "ACCEPT_BENIGN_H0"
                decided_at = idx
                break

        return {
            "decision": decision,
            "log_likelihood_ratio": round(llr, 4),
            "upper_threshold": round(upper_bound, 4),
            "lower_threshold": round(lower_bound, 4),
            "samples_evaluated": decided_at if decided_at > 0 else len(observations),
        }
