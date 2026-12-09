"""Unit tests for BinaryDefenseCollector."""

import pytest

from cti_core.collectors.binary_defense_collector import BinaryDefenseCollector


@pytest.mark.asyncio
async def test_binary_defense_collector_offline():
    collector = BinaryDefenseCollector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) == 2
    assert records[0]["source"] == "binary_defense_banlist"
