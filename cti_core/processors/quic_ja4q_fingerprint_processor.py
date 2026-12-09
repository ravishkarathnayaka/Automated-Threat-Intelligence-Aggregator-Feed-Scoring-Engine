"""HTTP/3 QUIC Initial packet transport fingerprint (JA4Q) analyzer."""

import re
from typing import Dict, Optional, Tuple


class JA4QFingerprintProcessor:
    """Evaluates QUIC Initial packet transport fingerprints to detect evasive HTTP/3 C2 implants."""

    # Format: q<version>_<alpn>_<transport_params_hash>_<ext_hash>
    JA4Q_PATTERN = re.compile(r"^q[0-9a-f]{2}_[a-z0-9]{2,4}_[0-9a-f]{8,12}_[0-9a-f]{8,12}$", re.IGNORECASE)

    KNOWN_MALICIOUS_JA4Q: Dict[str, Tuple[float, str]] = {
        "q13_h3_8f1a2b3c4d5e_9a0b1c2d3e4f": (35.0, "Custom Go quic-go Sliver/Merlin HTTP/3 C2 implant"),
        "q13_h3_112233445566_aabbccddeeff": (30.0, "Cobalt Strike Malleable QUIC reverse proxy stager"),
        "q29_hq_001122334455_ffeeddccbbaa": (28.0, "Draft-29 legacy QUIC covert tunnel binary"),
    }

    @classmethod
    def is_valid_ja4q(cls, fingerprint: str) -> bool:
        """Validates format of a QUIC JA4Q fingerprint."""
        if not fingerprint:
            return False
        return bool(cls.JA4Q_PATTERN.match(fingerprint.strip()))

    @classmethod
    def evaluate(cls, fingerprint: Optional[str]) -> Tuple[float, str]:
        """Evaluates threat penalty and classification for a QUIC JA4Q fingerprint."""
        if not fingerprint:
            return 0.0, "missing_ja4q"

        clean = fingerprint.strip().lower()
        if not cls.is_valid_ja4q(clean):
            return 0.0, "invalid_ja4q_format"

        if clean in cls.KNOWN_MALICIOUS_JA4Q:
            penalty, desc = cls.KNOWN_MALICIOUS_JA4Q[clean]
            return penalty, f"malicious_ja4q: {desc}"

        if clean.startswith("q29_"):
            return 15.0, "anomalous_draft_quic_version"

        return 0.0, "benign_or_unknown_ja4q"
