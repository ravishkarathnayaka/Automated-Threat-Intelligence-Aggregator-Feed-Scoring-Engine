"""Unit tests for PulsediveIOCCollector."""

import pytest

from cti_core.collectors.pulsedive_ioc_collector import PulsediveIOCCollector


@pytest.mark.asyncio
async def test_pulsedive_ioc_collector_offline():
    collector = PulsediveIOCCollector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) >= 2
    assert records[0]["source"] == "pulsedive_ioc"
    assert records[0]["type"] == "domain"
