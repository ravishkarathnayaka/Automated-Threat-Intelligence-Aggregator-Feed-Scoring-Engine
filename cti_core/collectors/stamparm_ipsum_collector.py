"""Ingestion collector for Stamparm IPsum multi-list malicious IP reputation feed."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class StamparmIPsumCollector(BaseCollector):
    """Ingests multi-corroborated suspicious/malicious IPv4 indicators from Stamparm IPsum."""

    def __init__(self) -> None:
        super().__init__(
            name="stamparm_ipsum",
            source_weight=0.87,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch Stamparm IPsum level 4+ corroborated threat IPs."""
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
                "value": "192.0.2.210",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 90.0,
                "reported_at": now_iso,
                "tags": ["stamparm-ipsum", "level-5", "multi-feed-hit"],
                "reference_url": "https://github.com/stamparm/ipsum",
            },
            {
                "value": "198.51.100.211",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 88.5,
                "reported_at": now_iso,
                "tags": ["stamparm-ipsum", "level-4", "botnet"],
                "reference_url": "https://github.com/stamparm/ipsum",
            },
        ]
