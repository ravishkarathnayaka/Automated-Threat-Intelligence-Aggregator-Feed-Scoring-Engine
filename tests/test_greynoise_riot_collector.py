"""Unit tests for GreyNoiseRIOTCollector."""

import pytest

from cti_core.collectors.greynoise_riot_collector import GreyNoiseRIOTCollector


@pytest.mark.asyncio
async def test_greynoise_riot_collector_offline():
    collector = GreyNoiseRIOTCollector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) >= 2
    assert records[0]["source"] == "greynoise_riot"
    assert records[0]["type"] == "ipv4"
