"""Unit tests for CleanMXPhishingCollector."""

import pytest

from cti_core.collectors.cleanmx_phishing_collector import CleanMXPhishingCollector


@pytest.mark.asyncio
async def test_cleanmx_phishing_collector_offline():
    collector = CleanMXPhishingCollector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) == 2
    assert records[0]["source"] == "cleanmx_phishing"
    assert records[0]["type"] == "url"
