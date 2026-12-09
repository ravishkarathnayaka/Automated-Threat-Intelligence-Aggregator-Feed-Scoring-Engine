"""FastAPI router for querying, creating, and inspecting Indicators of Compromise (IoCs)."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cti_core.database import get_db_session
from cti_core.models.indicator import (
    ConfidenceTier,
    IndicatorCreate,
    IndicatorModel,
    IndicatorRead,
    ScoreBreakdown,
    SourceMetadata,
)
from cti_core.pipeline import CTIPipeline, global_pipeline
from cti_core.scoring.beta_distribution_scorer import BetaDistributionScorer
from cti_core.scoring.dirichlet_multinomial_scorer import DirichletMultinomialScorer
from cti_core.scoring.dempster_shafer_scorer import DempsterShaferScorer
from cti_core.scoring.hawkes_process_intensity import HawkesProcessIntensityModel
from cti_core.scoring.wasserstein_drift_evaluator import WassersteinDriftEvaluator
from cti_core.scoring.huber_robust_aggregator import HuberRobustAggregator
from cti_core.scoring.jensen_shannon_divergence_scorer import JensenShannonDivergenceScorer
from cti_core.scoring.sprt_sequential_tester import SPRTSequentialTester
from cti_core.scoring.shapley_feed_attribution import ShapleyFeedAttribution
from cti_core.processors.beacon_jitter_analyzer import BeaconJitterAnalyzer
from cti_core.scoring.kalman_confidence_filter import KalmanConfidenceFilter
from cti_core.scoring.markov_threat_state import MarkovThreatStateModel, ThreatState
from cti_core.scoring.pagerank_threat_graph import PageRankThreatGraph
from cti_core.scoring.weibull_reliability_model import WeibullReliabilityModel

router = APIRouter(prefix="/api/v1", tags=["Indicators"])


def model_to_read_schema(ind: IndicatorModel) -> IndicatorRead:
    """Convert an IndicatorModel ORM object to an IndicatorRead Pydantic model."""
    score_breakdown_dict: Dict[str, Any] = ind.score_breakdown or {}  # type: ignore
    score_obj = ScoreBreakdown(**score_breakdown_dict) if score_breakdown_dict else None

    # Derive tier
    score_val = float(ind.confidence_score)  # type: ignore
    tier = ConfidenceTier.LOW
    if score_val >= 85.0:
        tier = ConfidenceTier.CRITICAL
    elif score_val >= 70.0:
        tier = ConfidenceTier.HIGH
    elif score_val >= 40.0:
        tier = ConfidenceTier.MEDIUM

    sources = [
        SourceMetadata(
            source_name=str(s.source_name),
            confidence=float(s.confidence) if s.confidence is not None else None,  # type: ignore
            reported_at=s.reported_at,
            reference_url=str(s.reference_url) if s.reference_url is not None else None,
            raw_tags=list(s.raw_tags or []),
        )
        for s in (ind.sources or [])
    ]

    return IndicatorRead(
        id=str(ind.id),
        value=str(ind.value),
        normalized_value=str(ind.normalized_value),
        type=ind.type,  # type: ignore
        confidence_score=score_val,
        confidence_tier=tier,
        severity=ind.severity,  # type: ignore
        tags=list(ind.tags or []),
        is_whitelisted=bool(ind.is_whitelisted),
        whitelist_reason=str(ind.whitelist_reason) if ind.whitelist_reason is not None else None,
        first_seen=ind.first_seen,  # type: ignore
        last_seen=ind.last_seen,  # type: ignore
        sources=sources,
        enrichment=dict(ind.enrichment_data or {}),
        score_breakdown=score_obj,
        created_at=ind.created_at,  # type: ignore
        updated_at=ind.updated_at,  # type: ignore
    )


@router.get(
    "/indicators",
    response_model=List[IndicatorRead],
    summary="Query Indicators of Compromise",
    description="Search indicators by type, minimum/maximum score, tag, or keyword with pagination.",
)
async def list_indicators(
    type: Optional[str] = Query(None, description="Indicator type: ip, ipv4, ipv6, domain, url, hash, md5, sha1, sha256, cve"),
    min_score: Optional[float] = Query(None, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    max_score: Optional[float] = Query(None, ge=0.0, le=100.0, description="Maximum confidence score threshold"),
    tag: Optional[str] = Query(None, description="Tag to filter by (e.g. cobalt-strike, c2, scanner)"),
    search: Optional[str] = Query(None, description="Partial search query on indicator value"),
    is_whitelisted: Optional[bool] = Query(None, description="Filter by whitelisted status"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum records to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    session: AsyncSession = Depends(get_db_session),
) -> List[IndicatorRead]:
    """Retrieve filtered IoCs from the database."""
    stmt = select(IndicatorModel)

    if type:
        t = type.lower()
        if t == "ip":
            stmt = stmt.where(IndicatorModel.type.in_(["ipv4", "ipv6"]))
        elif t == "hash":
            stmt = stmt.where(IndicatorModel.type.in_(["md5", "sha1", "sha256"]))
        else:
            stmt = stmt.where(IndicatorModel.type == t)

    if min_score is not None:
        stmt = stmt.where(IndicatorModel.confidence_score >= min_score)

    if max_score is not None:
        stmt = stmt.where(IndicatorModel.confidence_score <= max_score)

    if is_whitelisted is not None:
        stmt = stmt.where(IndicatorModel.is_whitelisted == is_whitelisted)

    if search:
        stmt = stmt.where(IndicatorModel.value.ilike(f"%{search}%"))

    stmt = stmt.order_by(IndicatorModel.confidence_score.desc()).limit(limit).offset(offset)
    result = await session.execute(stmt)
    records = result.scalars().all()

    # Tag post-filter for JSON array field
    if tag:
        tag_lower = tag.lower()
        records = [r for r in records if any(tag_lower == t.lower() for t in list(r.tags or []))]

    return [model_to_read_schema(r) for r in records]


@router.post(
    "/indicators",
    response_model=IndicatorRead,
    status_code=status.HTTP_201_CREATED,
    summary="Submit and Score Indicator",
    description="Manually submit an IoC for automated normalization, enrichment, scoring, and storage.",
)
async def create_indicator(
    payload: IndicatorCreate,
    session: AsyncSession = Depends(get_db_session),
) -> IndicatorRead:
    """Ingest, normalize, enrich, score, and persist a single indicator."""
    raw_dict = {
        "value": payload.value,
        "type": payload.type.value if payload.type else None,
        "source": payload.source_name,
        "severity": payload.severity.value,
        "tags": payload.tags,
        "reference_url": payload.reference_url,
        "reported_at": payload.reported_at.isoformat() if payload.reported_at else None,
    }

    pipeline = CTIPipeline()
    processed = await pipeline.process_and_score([raw_dict])
    if not processed:
        raise HTTPException(status_code=400, detail="Invalid indicator format or unable to normalize.")

    await pipeline.persist_to_database(session, processed)

    # Fetch newly saved indicator
    stmt = select(IndicatorModel).where(
        IndicatorModel.type == processed[0]["type"],
        IndicatorModel.normalized_value == processed[0]["normalized_value"],
    )
    res = await session.execute(stmt)
    record = res.scalars().first()
    if not record:
        raise HTTPException(status_code=500, detail="Failed to retrieve persisted indicator.")

    return model_to_read_schema(record)


@router.post(
    "/indicators/bulk",
    response_model=Dict[str, Any],
    status_code=status.HTTP_201_CREATED,
    summary="Bulk Ingest Indicators",
    description="Batch submit multiple IoCs for automated normalization, deduplication, scoring, and storage.",
)
async def create_indicators_bulk(
    payload: List[IndicatorCreate],
    session: AsyncSession = Depends(get_db_session),
) -> Dict[str, Any]:
    """Ingest, normalize, enrich, score, and persist multiple indicators in a single batch."""
    if not payload:
        raise HTTPException(status_code=400, detail="Payload list cannot be empty.")

    raw_dicts = [
        {
            "value": item.value,
            "type": item.type.value if item.type else None,
            "source": item.source_name,
            "severity": item.severity.value,
            "tags": item.tags,
            "reference_url": item.reference_url,
            "reported_at": item.reported_at.isoformat() if item.reported_at else None,
        }
        for item in payload
    ]

    pipeline = CTIPipeline()
    processed = await pipeline.process_and_score(raw_dicts)
    if processed:
        await pipeline.persist_to_database(session, processed)

    return {
        "status": "success",
        "submitted": len(payload),
        "processed": len(processed),
        "message": f"Successfully processed and scored {len(processed)} indicators.",
    }


@router.get(
    "/stats",
    summary="Get Indicator Database Statistics",
    description="Aggregate metrics on stored indicators including tier distribution, type breakdown, and whitelist counts.",
)
async def get_indicator_stats(
    session: AsyncSession = Depends(get_db_session),
) -> Dict[str, Any]:
    """Return high-level operational statistics for SOC dashboard."""
    # Total count
    total_res = await session.execute(select(func.count(IndicatorModel.id)))
    total_count = total_res.scalar() or 0

    # Whitelisted count
    wl_res = await session.execute(
        select(func.count(IndicatorModel.id)).where(IndicatorModel.is_whitelisted.is_(True))
    )
    whitelisted_count = wl_res.scalar() or 0

    # Type breakdown
    type_res = await session.execute(
        select(IndicatorModel.type, func.count(IndicatorModel.id)).group_by(IndicatorModel.type)
    )
    type_counts = {str(row[0]): int(row[1]) for row in type_res.all()}

    # Average confidence score
    avg_res = await session.execute(select(func.avg(IndicatorModel.confidence_score)))
    avg_score = avg_res.scalar() or 0.0

    # Severity distribution
    sev_res = await session.execute(
        select(IndicatorModel.severity, func.count(IndicatorModel.id)).group_by(IndicatorModel.severity)
    )
    severity_counts = {str(row[0]): int(row[1]) for row in sev_res.all()}

    return {
        "total_indicators": total_count,
        "whitelisted_indicators": whitelisted_count,
        "active_threat_indicators": total_count - whitelisted_count,
        "average_confidence_score": round(float(avg_score), 2),
        "indicators_by_type": type_counts,
        "indicators_by_severity": severity_counts,
    }


@router.get(
    "/indicators/types/summary",
    summary="Get Indicator Taxonomy Breakdown Summary",
    description="Detailed operational taxonomy breakdown per IoC type including average confidence and whitelist rates.",
)
async def get_indicator_types_summary(
    session: AsyncSession = Depends(get_db_session),
) -> Dict[str, Any]:
    """Return metrics aggregated per indicator type."""
    stmt = (
        select(
            IndicatorModel.type,
            func.count(IndicatorModel.id).label("total"),
            func.avg(IndicatorModel.confidence_score).label("avg_score"),
            func.max(IndicatorModel.confidence_score).label("max_score"),
            func.sum(case((IndicatorModel.is_whitelisted.is_(True), 1), else_=0)).label("whitelisted"),
        )
        .group_by(IndicatorModel.type)
        .order_by(func.count(IndicatorModel.id).desc())
    )
    result = await session.execute(stmt)
    rows = result.all()

    breakdown = {}
    for r in rows:
        ioc_type = str(r[0])
        total = int(r[1])
        avg_score = round(float(r[2] or 0.0), 2)
        max_score = round(float(r[3] or 0.0), 2)
        whitelisted = int(r[4] or 0)
        breakdown[ioc_type] = {
            "total": total,
            "active": total - whitelisted,
            "whitelisted": whitelisted,
            "avg_confidence": avg_score,
            "max_confidence": max_score,
        }

    return {"summary": breakdown}


@router.get(
    "/indicators/{value:path}",
    response_model=IndicatorRead,
    summary="Get Indicator Details",
    description="Retrieve deep metadata, enrichment results, and mathematical score breakdown for an IoC.",
)
async def get_indicator_by_value(
    value: str,
    session: AsyncSession = Depends(get_db_session),
) -> IndicatorRead:
    """Look up an indicator by raw or normalized value."""
    stmt = select(IndicatorModel).where(
        (IndicatorModel.value == value) | (IndicatorModel.normalized_value == value)
    )
    result = await session.execute(stmt)
    record = result.scalars().first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Indicator '{value}' not found.")

    return model_to_read_schema(record)


@router.post(
    "/pipeline/run",
    summary="Trigger Ingestion Pipeline",
    description="Execute an automated ingestion, normalization, enrichment, and scoring cycle.",
)
async def run_pipeline_cycle(
    live: bool = Query(False, description="Whether to query live external feeds (requires internet/API keys)"),
    session: AsyncSession = Depends(get_db_session),
) -> Dict[str, Any]:
    """Execute pipeline ingestion cycle."""
    result = await global_pipeline.run_pipeline(session, use_live=live)
    return result


class SimulationRequest(BaseModel):
    initial_score: float = Field(80.0, ge=0.0, le=100.0)
    ioc_type: str = Field("ipv4", description="Indicator type (ipv4, domain, url, sha256)")
    age_days: float = Field(7.0, ge=0.0, description="Age in days for Weibull survival decay")
    measurements: List[float] = Field(default_factory=lambda: [70.0, 75.0, 85.0, 90.0], description="Sequential sensor scores for Kalman filtering")
    current_state: str = Field("active", description="Current Markov threat state (dormant, active, monitored, remediated)")


class SimulationResponse(BaseModel):
    weibull_decayed_score: float
    weibull_survival_prob: float
    kalman_filtered_score: float
    kalman_variance: float
    markov_next_probabilities: Dict[str, float]


@router.post(
    "/scoring/simulate",
    response_model=SimulationResponse,
    summary="Simulate Mathematical Threat State & Reliability Models",
    description="Run Weibull survival decay, Kalman filter score convergence, and Markov state transition predictions.",
)
async def simulate_scoring(payload: SimulationRequest) -> SimulationResponse:
    """Run mathematical scoring models simulation."""
    decayed = WeibullReliabilityModel.calculate_weibull_decayed_score(
        initial_score=payload.initial_score,
        age_days=payload.age_days,
        ioc_type=payload.ioc_type,
    )
    survival = WeibullReliabilityModel.survival_probability(
        age_days=payload.age_days,
        ioc_type=payload.ioc_type,
    )

    kf = KalmanConfidenceFilter(initial_confidence=payload.initial_score)
    final_score = payload.initial_score
    var = 100.0
    for m in payload.measurements:
        final_score, var = kf.update(m)

    try:
        st = ThreatState(payload.current_state.lower())
    except ValueError:
        st = ThreatState.ACTIVE
    probs = MarkovThreatStateModel.step_probability(st)
    str_probs = {k.value: v for k, v in probs.items()}

    return SimulationResponse(
        weibull_decayed_score=decayed,
        weibull_survival_prob=round(survival, 4),
        kalman_filtered_score=final_score,
        kalman_variance=var,
        markov_next_probabilities=str_probs,
    )


class BetaScoringRequest(BaseModel):
    malicious_count: int = Field(5, ge=0, description="Count of corroborating malicious reports")
    benign_count: int = Field(0, ge=0, description="Count of benign/whitelist counter-evidence reports")
    prior_alpha: float = Field(1.0, ge=0.1, description="Prior Beta alpha parameter")
    prior_beta: float = Field(4.0, ge=0.1, description="Prior Beta beta parameter")


class BetaScoringResponse(BaseModel):
    alpha: float
    beta: float
    posterior_probability: float
    epistemic_variance: float
    confidence_score: float


@router.post(
    "/scoring/beta-distribution",
    response_model=BetaScoringResponse,
    summary="Compute Beta-Binomial Bayesian Threat Confidence",
    description="Calculate exact posterior mean and epistemic variance from evidence counts.",
)
async def compute_beta_distribution(payload: BetaScoringRequest) -> BetaScoringResponse:
    """Calculate conjugate Beta posterior threat score."""
    res = BetaDistributionScorer.calculate_score(
        malicious_count=payload.malicious_count,
        benign_count=payload.benign_count,
        prior_alpha=payload.prior_alpha,
        prior_beta=payload.prior_beta,
    )
    return BetaScoringResponse(**res)


class PageRankRequest(BaseModel):
    edges: List[List[str]] = Field(
        default_factory=lambda: [["198.51.100.1", "c2-domain.com"], ["198.51.100.1", "apt-hash"]],
        description="Graph edges representing co-occurrence [[source, target], ...]",
    )
    damping: float = Field(0.85, ge=0.1, le=0.99)


class PageRankResponse(BaseModel):
    rankings: Dict[str, float]
    node_count: int
    edge_count: int


@router.post(
    "/scoring/pagerank",
    response_model=PageRankResponse,
    summary="Compute Threat Graph PageRank Centrality",
    description="Calculate eigenvector centrality and hub influence across indicator co-occurrence edges.",
)
async def compute_pagerank(payload: PageRankRequest) -> PageRankResponse:
    """Calculate PageRank graph centrality."""
    edge_tuples = [(e[0], e[1]) for e in payload.edges if len(e) >= 2]
    ranks = PageRankThreatGraph.compute_pagerank(edge_tuples, damping=payload.damping)
    return PageRankResponse(
        rankings=ranks,
        node_count=len(ranks),
        edge_count=len(edge_tuples),
    )


class DirichletRequest(BaseModel):
    observations: Dict[str, int] = Field(
        default_factory=lambda: {"c2": 20, "malware": 10, "benign": 1},
        description="Observed category counts for indicator",
    )
    prior_alphas: Optional[Dict[str, float]] = None


class DirichletResponse(BaseModel):
    probabilities: Dict[str, float]
    variances: Dict[str, float]
    dominant_category: str
    entropy: float
    composite_threat_score: float


@router.post(
    "/scoring/dirichlet",
    response_model=DirichletResponse,
    summary="Compute Dirichlet-Multinomial Threat Categorization",
    description="Calculate multi-category posterior probabilities, variances, entropy, and composite threat score.",
)
async def compute_dirichlet(payload: DirichletRequest) -> DirichletResponse:
    """Calculate Dirichlet-Multinomial posterior threat distribution."""
    res = DirichletMultinomialScorer.classify(
        observations=payload.observations,
        prior_alphas=payload.prior_alphas,
    )
    return DirichletResponse(**res)


class JitterAnalysisRequest(BaseModel):
    timestamps: List[float] = Field(
        default_factory=lambda: [100.0, 160.0, 220.0, 280.0, 340.0],
        description="Ascending sequence of epoch timestamps in seconds",
    )


class JitterAnalysisResponse(BaseModel):
    is_beacon: bool
    coefficient_of_variation: float
    risk_penalty: float
    classification: str


@router.post(
    "/scoring/jitter-analysis",
    response_model=JitterAnalysisResponse,
    summary="Analyze C2 Beacon Regularity and Jitter",
    description="Detect periodic Cobalt Strike / C2 beaconing using coefficient of variation over connection timestamps.",
)
async def analyze_beacon_jitter(payload: JitterAnalysisRequest) -> JitterAnalysisResponse:
    """Analyze connection intervals for C2 beaconing patterns."""
    is_beacon, cv, penalty, classification = BeaconJitterAnalyzer.analyze_intervals(payload.timestamps)
    return JitterAnalysisResponse(
        is_beacon=is_beacon,
        coefficient_of_variation=cv,
        risk_penalty=penalty,
        classification=classification,
    )


class DempsterShaferRequest(BaseModel):
    masses: List[Dict[str, float]] = Field(
        default_factory=lambda: [
            {"malicious": 0.75, "benign": 0.05, "uncertain": 0.20},
            {"malicious": 0.80, "benign": 0.05, "uncertain": 0.15},
        ],
        description="List of Basic Probability Assignments (malicious, benign, uncertain)",
    )


class DempsterShaferResponse(BaseModel):
    belief_malicious: float
    plausibility_malicious: float
    uncertainty_interval: float
    conflict_k: float
    composite_score: float


@router.post(
    "/scoring/dempster-shafer",
    response_model=DempsterShaferResponse,
    summary="Compute Dempster-Shafer Multi-Feed Evidence Fusion",
    description="Fuse uncertain threat feed assertions using Dempster's Rule of Combination to compute Belief, Plausibility, and Pignistic score.",
)
async def compute_dempster_shafer(payload: DempsterShaferRequest) -> DempsterShaferResponse:
    """Calculate Dempster-Shafer belief and plausibility interval."""
    res = DempsterShaferScorer.fuse_evidence(payload.masses)
    return DempsterShaferResponse(**res)


class HawkesRequest(BaseModel):
    timestamps: List[float] = Field(
        default_factory=lambda: [9.1, 9.4, 9.6, 9.8, 10.0],
        description="Ascending sequence of sighting timestamps",
    )
    evaluation_time: float = Field(10.0, description="Evaluation timestamp t")
    baseline_mu: float = Field(0.10, ge=0.01, le=5.0)
    excitation_alpha: float = Field(0.85, ge=0.05, le=5.0)
    decay_beta: float = Field(1.20, ge=0.10, le=10.0)


class HawkesResponse(BaseModel):
    intensity_lambda: float
    branching_ratio: float
    risk_boost: float
    regime: str


@router.post(
    "/scoring/hawkes-intensity",
    response_model=HawkesResponse,
    summary="Compute Hawkes Self-Exciting Campaign Intensity",
    description="Calculate conditional intensity and branching ratio of clustered APT or botnet sightings.",
)
async def compute_hawkes_intensity(payload: HawkesRequest) -> HawkesResponse:
    """Calculate Hawkes self-exciting point process intensity."""
    lam, br, boost, regime = HawkesProcessIntensityModel.compute_intensity(
        event_timestamps=payload.timestamps,
        evaluation_time=payload.evaluation_time,
        baseline_mu=payload.baseline_mu,
        excitation_alpha=payload.excitation_alpha,
        decay_beta=payload.decay_beta,
    )
    return HawkesResponse(
        intensity_lambda=lam,
        branching_ratio=br,
        risk_boost=boost,
        regime=regime,
    )


class WassersteinDriftRequest(BaseModel):
    baseline_scores: List[float] = Field(
        default_factory=lambda: [70.0, 72.0, 75.0, 78.0, 80.0],
        description="Reference window confidence scores",
    )
    current_scores: List[float] = Field(
        default_factory=lambda: [88.0, 91.0, 93.0, 95.0, 96.0],
        description="Current window confidence scores",
    )


class WassersteinDriftResponse(BaseModel):
    w1_distance: float
    is_drifted: bool
    classification: str


@router.post(
    "/scoring/wasserstein-drift",
    response_model=WassersteinDriftResponse,
    summary="Evaluate 1-Wasserstein Feed Distribution Drift",
    description="Compute exact 1-D Earth Mover's Distance (W1) between reference and current feed confidence distributions.",
)
async def compute_wasserstein_drift(payload: WassersteinDriftRequest) -> WassersteinDriftResponse:
    """Calculate 1-Wasserstein distribution drift."""
    w1, drifted, classification = WassersteinDriftEvaluator.compute_w1_distance(
        payload.baseline_scores,
        payload.current_scores,
    )
    return WassersteinDriftResponse(
        w1_distance=w1,
        is_drifted=drifted,
        classification=classification,
    )

class HuberConsensusRequest(BaseModel):
    scores: List[float] = Field(
        default_factory=lambda: [88.0, 91.0, 89.5, 90.0, 12.0],
        description="Feed confidence scores to aggregate robustly",
    )
    delta: float = Field(10.0, ge=1.0, le=50.0)


class HuberConsensusResponse(BaseModel):
    robust_score: float
    arithmetic_mean: float
    outlier_count: int
    iterations: int


@router.post(
    "/scoring/huber-consensus",
    response_model=HuberConsensusResponse,
    summary="Compute Huber M-Estimator Robust Feed Consensus",
    description="Compute outlier-resistant multi-feed consensus confidence score via IRLS Huber estimation.",
)
async def compute_huber_consensus(payload: HuberConsensusRequest) -> HuberConsensusResponse:
    """Calculate outlier-resistant Huber consensus score."""
    res = HuberRobustAggregator.aggregate(payload.scores, delta=payload.delta)
    return HuberConsensusResponse(**res)


class JensenShannonRequest(BaseModel):
    p_dist: List[float] = Field(default_factory=lambda: [0.7, 0.2, 0.1])
    q_dist: List[float] = Field(default_factory=lambda: [0.1, 0.3, 0.6])
    drift_threshold: float = Field(0.25, ge=0.01, le=1.0)


class JensenShannonResponse(BaseModel):
    js_divergence: float
    js_distance: float
    is_drifted: bool
    classification: str


@router.post(
    "/scoring/jensen-shannon",
    response_model=JensenShannonResponse,
    summary="Evaluate Symmetric Jensen-Shannon Distribution Drift",
    description="Compute bounded base-2 Jensen-Shannon Divergence and Distance between threat distributions.",
)
async def compute_jensen_shannon(payload: JensenShannonRequest) -> JensenShannonResponse:
    """Calculate Jensen-Shannon divergence and drift flag."""
    res = JensenShannonDivergenceScorer.evaluate(
        payload.p_dist,
        payload.q_dist,
        drift_threshold=payload.drift_threshold,
    )
    return JensenShannonResponse(**res)


class SPRTRequest(BaseModel):
    observations: List[int] = Field(default_factory=lambda: [1, 1, 1, 0, 1])
    p0_benign: float = Field(0.10, ge=0.01, le=0.49)
    p1_malicious: float = Field(0.75, ge=0.51, le=0.99)
    alpha: float = Field(0.05, ge=0.001, le=0.25)
    beta: float = Field(0.05, ge=0.001, le=0.25)


class SPRTResponse(BaseModel):
    decision: str
    log_likelihood_ratio: float
    upper_threshold: float
    lower_threshold: float
    samples_evaluated: int


@router.post(
    "/scoring/sprt",
    response_model=SPRTResponse,
    summary="Run Wald Sequential Probability Ratio Test (SPRT)",
    description="Evaluate sequential indicator alerts against Wald stopping boundaries for early confirmation or dismissal.",
)
async def compute_sprt(payload: SPRTRequest) -> SPRTResponse:
    """Run Wald SPRT sequential hypothesis test."""
    res = SPRTSequentialTester.evaluate_stream(
        payload.observations,
        p0_benign=payload.p0_benign,
        p1_malicious=payload.p1_malicious,
        alpha=payload.alpha,
        beta=payload.beta,
    )
    return SPRTResponse(**res)


class ShapleyAttributionRequest(BaseModel):
    feed_reliabilities: Dict[str, float] = Field(
        default_factory=lambda: {"cisa_kev": 0.90, "abuseipdb": 0.65, "urlhaus": 0.70},
        description="Mapping of reporting feed names to reliability probabilities [0, 1]",
    )


class ShapleyAttributionResponse(BaseModel):
    joint_confidence: float
    shapley_values: Dict[str, float]


@router.post(
    "/scoring/shapley-attribution",
    response_model=ShapleyAttributionResponse,
    summary="Compute Game-Theoretic Shapley Feed Attribution",
    description="Compute exact Shapley values decomposing joint Noisy-OR threat confidence across reporting feeds.",
)
async def compute_shapley_attribution(payload: ShapleyAttributionRequest) -> ShapleyAttributionResponse:
    """Calculate exact Shapley feed attributions."""
    res = ShapleyFeedAttribution.compute_attributions(payload.feed_reliabilities)
    return ShapleyAttributionResponse(**res)