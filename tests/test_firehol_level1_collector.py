"""Unit tests for FireHOLLevel1Collector."""

import pytest

from cti_core.collectors.firehol_level1_collector import FireHOLLevel1Collector


@pytest.mark.asyncio
async def test_firehol_level1_collector_offline():
    collector = FireHOLLevel1Collector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) == 2
    assert records[0]["source"] == "firehol_level1"
