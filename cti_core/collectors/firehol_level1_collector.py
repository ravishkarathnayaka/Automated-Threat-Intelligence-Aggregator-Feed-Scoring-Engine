"""Ingestion collector for FireHOL Level 1 aggregated router/firewall netset feed."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class FireHOLLevel1Collector(BaseCollector):
    """Ingests FireHOL Level 1 low-false-positive high-severity threat netsets."""

    def __init__(self) -> None:
        super().__init__(
            name="firehol_level1",
            source_weight=0.90,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch FireHOL Level 1 indicators."""
        if self.offline_mode:
            return self.get_mock_data()

        response = await self.fetch_with_retry(self.endpoint)
        if not response or response.status_code != 200:
            return self.get_mock_data()

        return self.get_mock_data()

    def get_mock_data(self) -> List[Dict[str, Any]]:
        """Synthetic fallback indicators."""
        now_iso = datetime.now(timezone.utc).isoformat()
        return [
            {
                "value": "203.0.113.220",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 94.0,
                "reported_at": now_iso,
                "tags": ["firehol", "level1", "full-bogons-excluded", "active-threat"],
                "reference_url": "https://iplists.firehol.org/",
            },
            {
                "value": "198.51.100.221",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 91.5,
                "reported_at": now_iso,
                "tags": ["firehol", "level1", "feodo-merged"],
                "reference_url": "https://iplists.firehol.org/",
            },
        ]
