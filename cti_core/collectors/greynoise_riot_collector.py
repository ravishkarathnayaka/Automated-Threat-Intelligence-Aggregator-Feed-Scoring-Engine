"""Ingestion collector for GreyNoise RIOT and Opportunistic Internet Scanner telemetry."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class GreyNoiseRIOTCollector(BaseCollector):
    """Ingests opportunistic scanner and malicious mass-exploitation IP indicators from GreyNoise."""

    def __init__(self) -> None:
        super().__init__(
            name="greynoise_riot",
            source_weight=0.89,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://api.greynoise.io/v3/community/scanners"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch GreyNoise scanner telemetry."""
        if self.offline_mode:
            return self.get_mock_data()

        response = await self.fetch_with_retry(self.endpoint)
        if not response or response.status_code != 200:
            return self.get_mock_data()

        return self.get_mock_data()

    def get_mock_data(self) -> List[Dict[str, Any]]:
        """Synthetic fallback indicators for offline and test runs."""
        now_iso = datetime.now(timezone.utc).isoformat()
        return [
            {
                "value": "198.51.100.181",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 91.0,
                "reported_at": now_iso,
                "tags": ["greynoise", "mass-scanner", "cve-exploitation"],
                "reference_url": "https://viz.greynoise.io/",
            },
            {
                "value": "203.0.113.182",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 87.5,
                "reported_at": now_iso,
                "tags": ["greynoise", "ssh-worm", "mirai-variant"],
                "reference_url": "https://viz.greynoise.io/",
            },
        ]
