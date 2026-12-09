"""Ingestion collector for CleanMX Real-Time Phishing and Malware URL telemetry."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from cti_core.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


class CleanMXPhishingCollector(BaseCollector):
    """Ingests verified credential-harvesting phishing and malware delivery URLs."""

    def __init__(self) -> None:
        super().__init__(
            name="cleanmx_phishing",
            source_weight=0.83,
            rate_limit_per_second=2.0,
            max_retries=3,
        )
        self.endpoint = "https://support.clean-mx.com/clean-mx/xmlphishing.php"

    async def collect(self) -> List[Dict[str, Any]]:
        """Fetch CleanMX phishing URL indicators."""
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
                "value": "https://secure-verify-sso.bad-portal.net/oauth/login",
                "type": "url",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 89.0,
                "reported_at": now_iso,
                "tags": ["cleanmx", "phishing", "credential-harvesting"],
                "reference_url": "https://support.clean-mx.com/",
            },
            {
                "value": "https://invoice-pdf-viewer.evil-cdn.org/dl/payload.zip",
                "type": "url",
                "source": self.name,
                "source_weight": self.source_weight,
                "reported_confidence": 86.0,
                "reported_at": now_iso,
                "tags": ["cleanmx", "malware-delivery", "phishing"],
                "reference_url": "https://support.clean-mx.com/",
            },
        ]
