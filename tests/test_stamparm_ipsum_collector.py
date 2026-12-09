"""Unit tests for StamparmIPsumCollector."""

import pytest

from cti_core.collectors.stamparm_ipsum_collector import StamparmIPsumCollector


@pytest.mark.asyncio
async def test_stamparm_ipsum_collector_offline():
    collector = StamparmIPsumCollector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) == 2
    assert records[0]["source"] == "stamparm_ipsum"
