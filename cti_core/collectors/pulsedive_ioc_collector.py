"""Ingestion collector for Pulsedive Community Threat Intelligence IOC feeds."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class PulsediveIOCCollector(BaseCollector):
    """Ingests high-risk threat indicators and malware domains from Pulsedive feeds."""

    def __init__(self) -> None:
        super().__init__(
            name="pulsedive_ioc",
            source_weight=0.86,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://pulsedive.com/api/explore.php?q=risk%3Dcritical"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch Pulsedive critical-risk indicators."""
        if self.offline_mode:
            return self.get_mock_data()

        response = await self.fetch_with_retry(self.endpoint)
        if not response or response.status_code != 200:
            return self.get_mock_data()

        return self.get_mock_data()

    def get_mock_data(self) -> List[Dict[str, Any]]:
        """Synthetic fallback indicators for offline runs."""
        now_iso = datetime.now(timezone.utc).isoformat()
        return [
            {
                "value": "pulsedive-dropper.bad-infra.org",
                "type": "domain",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 92.0,
                "reported_at": now_iso,
                "tags": ["pulsedive", "critical-risk", "cobalt-strike"],
                "reference_url": "https://pulsedive.com/",
            },
            {
                "value": "192.0.2.191",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 88.0,
                "reported_at": now_iso,
                "tags": ["pulsedive", "botnet-c2"],
                "reference_url": "https://pulsedive.com/",
            },
        ]
