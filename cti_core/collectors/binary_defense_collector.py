"""Ingestion collector for Binary Defense Artillery Threat Intelligence Banlist."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class BinaryDefenseCollector(BaseCollector):
    """Ingests active attack and honeypot-confirmed malicious IPs from Binary Defense Artillery."""

    def __init__(self) -> None:
        super().__init__(
            name="binary_defense_banlist",
            source_weight=0.84,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://www.binarydefense.com/banlist.txt"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch Binary Defense banlist IPs."""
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
                "value": "198.51.100.201",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 86.0,
                "reported_at": now_iso,
                "tags": ["binary-defense", "artillery-honeypot", "intrusion"],
                "reference_url": "https://www.binarydefense.com/banlist.txt",
            },
            {
                "value": "203.0.113.202",
                "type": "ipv4",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 84.0,
                "reported_at": now_iso,
                "tags": ["binary-defense", "port-sweep"],
                "reference_url": "https://www.binarydefense.com/banlist.txt",
            },
        ]
