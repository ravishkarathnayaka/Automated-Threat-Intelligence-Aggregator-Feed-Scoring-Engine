"""Integration tests for v7 (v5.0) robust statistical and game-theoretic scoring endpoints."""

import pytest
from httpx import ASGITransport, AsyncClient

from api.main import app


@pytest.mark.asyncio
async def test_huber_consensus_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post("/api/v1/scoring/huber-consensus", json={"scores": [90, 92, 91, 89, 5], "delta": 10.0})
        assert res.status_code == 200
        data = res.json()
        assert data["outlier_count"] == 1
        assert data["robust_score"] > 84.0


@pytest.mark.asyncio
async def test_jensen_shannon_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post("/api/v1/scoring/jensen-shannon", json={"p_dist": [0.8, 0.1, 0.1], "q_dist": [0.1, 0.1, 0.8]})
        assert res.status_code == 200
        data = res.json()
        assert data["is_drifted"] is True


@pytest.mark.asyncio
async def test_sprt_and_shapley_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        sprt = await client.post("/api/v1/scoring/sprt", json={"observations": [1, 1, 1, 1]})
        assert sprt.status_code == 200
        assert sprt.json()["decision"] == "ACCEPT_MALICIOUS_H1"

        shap = await client.post(
            "/api/v1/scoring/shapley-attribution",
            json={"feed_reliabilities": {"cisa_kev": 0.9, "abuseipdb": 0.5}},
        )
        assert shap.status_code == 200
        sdata = shap.json()
        assert sdata["shapley_values"]["cisa_kev"] > sdata["shapley_values"]["abuseipdb"]
