"""Unit tests for TalosIntelCollector."""

import pytest

from cti_core.collectors.talos_intel_collector import TalosIntelCollector


@pytest.mark.asyncio
async def test_talos_intel_collector_offline():
    collector = TalosIntelCollector()
    collector.offline_mode = True
    records = await collector.collect()
    assert len(records) == 2
    assert records[0]["source"] == "cisco_talos_intel"
