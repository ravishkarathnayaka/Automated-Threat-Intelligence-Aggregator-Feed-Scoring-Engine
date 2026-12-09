"""Integration tests for v7 (v5.0) Edge CDN WAF and SIEM export API endpoints."""

import pytest
from httpx import ASGITransport, AsyncClient

from api.main import app
from cti_core.database import AsyncSessionLocal, init_db
from cti_core.pipeline import global_pipeline


@pytest.fixture(scope="module", autouse=True)
async def setup_test_db():
    await init_db()
    async with AsyncSessionLocal() as session:
        await global_pipeline.run_pipeline(session, use_live=False, skip_enrichment=True)


@pytest.mark.asyncio
async def test_fastly_waf_export_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get("/api/v1/export/fastly-waf.json?min_score=50")
        assert res.status_code == 200
        data = res.json()
        assert data["platform"] == "fastly_ngwaf"
        assert "entries" in data


@pytest.mark.asyncio
async def test_akamai_appsec_export_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get("/api/v1/export/akamai-appsec.json?min_score=50")
        assert res.status_code == 200
        data = res.json()
        assert data["type"] == "IP"
        assert "list" in data


@pytest.mark.asyncio
async def test_haproxy_and_nginx_export_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ha = await client.get("/api/v1/export/haproxy-acl.map?min_score=50")
        assert ha.status_code == 200
        assert "HAProxy ACL Map" in ha.text

        ng = await client.get("/api/v1/export/nginx-geo.conf?min_score=50")
        assert ng.status_code == 200
        assert "geo $sentinel_threat_block" in ng.text


@pytest.mark.asyncio
async def test_imperva_and_chronicle_export_api():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        imp = await client.get("/api/v1/export/imperva-waf.json?min_score=50")
        assert imp.status_code == 200
        assert imp.json()["policyType"] == "ACL"

        chr_res = await client.get("/api/v1/export/chronicle-siem.txt?min_score=50")
        assert chr_res.status_code == 200
        assert "Reference List" in chr_res.text
