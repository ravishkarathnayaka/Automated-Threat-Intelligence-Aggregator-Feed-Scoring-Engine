# Robust Statistics, Sequential Hypothesis Testing & Game-Theoretic Attribution (v5.0.0)

**SENTINEL CTI Engine v5.0.0** introduces mathematically rigorous models resistant to feed poisoning, non-stationary attack surges, and multi-feed attribution opacity.

---

## 1. Huber M-Estimator Robust Feed Consensus (`HuberRobustAggregator`)
Defends multi-feed confidence aggregation against compromised or poisoned OSINT feeds using Iteratively Reweighted Least Squares (IRLS):
$$\psi_\delta(r) = \begin{cases} r & |r| \le \delta \\ \delta \cdot \operatorname{sign}(r) & |r| > \delta \end{cases}$$
- **API**: `POST /api/v1/scoring/huber-consensus`
- **CLI**: `cti-cli huber-score "90,91,89,92,5"`

## 2. Symmetric Jensen-Shannon Divergence (`JensenShannonDivergenceScorer`)
Provides a bounded, symmetric metric in $[0, 1]$ for measuring distribution shifts across threat categories:
$$\operatorname{JSD}(P \parallel Q) = \frac{1}{2} D_{\mathrm{KL}}(P \parallel M) + \frac{1}{2} D_{\mathrm{KL}}(Q \parallel M), \quad M = \frac{1}{2}(P + Q)$$
- **API**: `POST /api/v1/scoring/jensen-shannon`
- **CLI**: `cti-cli js-drift "0.8,0.1,0.1" "0.1,0.1,0.8"`

## 3. Wald Sequential Probability Ratio Test (`SPRTSequentialTester`)
Minimizes expected sample count required to confirm (`ACCEPT_MALICIOUS_H1`) or dismiss (`ACCEPT_BENIGN_H0`) an indicator under Type I ($\alpha$) and Type II ($\beta$) error guarantees.
- **API**: `POST /api/v1/scoring/sprt`
- **CLI**: `cti-cli sprt "1,1,1,1"`

## 4. Cooperative Game-Theory Shapley Attribution (`ShapleyFeedAttribution`)
Decomposes joint Noisy-OR threat confidence $v(S) = 1 - \prod_{i \in S}(1 - w_i)$ into exact marginal Shapley contributions $\phi_i(v)$ satisfying efficiency, symmetry, and null-player axioms.
- **API**: `POST /api/v1/scoring/shapley-attribution`
- **CLI**: `cti-cli shapley "cisa_kev=0.9,abuseipdb=0.6,urlhaus=0.7"`

## 5. Isolation Depth, EWMA Control Charts & Online Bayesian Changepoints
- **`IsolationDepthAnomalyScorer`**: Computes $s(x, n) = 2^{-E(h(x))/c(n)}$ isolation anomaly scores.
- **`EWMAControlChartScorer`**: Tracks time-varying UCL/LCL boundaries to detect sustained threat volume surges.
- **`BayesianChangepointScorer`**: Implements conjugate Normal-Normal Bayesian Online Changepoint Detection (BOCPD) run-length posteriors.
