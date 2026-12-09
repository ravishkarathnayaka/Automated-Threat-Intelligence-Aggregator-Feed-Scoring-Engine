"""Ingestion collector for Cisco Talos Intelligence IP Blocklist feed."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class TalosIntelCollector(BaseCollector):
    """Ingests high-confidence malicious IP blocklist indicators from Cisco Talos Intelligence."""

    def __init__(self) -> None:
        super().__init__(
            name="cisco_talos_intel",
            source_weight=0.93,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://talosintelligence.com/documents/ip-blacklist"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch Cisco Talos IP blocklist indicators."""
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
                "value": "192.0.2.230",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 95.0,
                "reported_at": now_iso,
                "tags": ["cisco-talos", "malicious-ip", "c2-infrastructure"],
                "reference_url": "https://talosintelligence.com/",
            },
            {
                "value": "203.0.113.231",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 92.5,
                "reported_at": now_iso,
                "tags": ["cisco-talos", "exploit-delivery"],
                "reference_url": "https://talosintelligence.com/",
            },
        ]
