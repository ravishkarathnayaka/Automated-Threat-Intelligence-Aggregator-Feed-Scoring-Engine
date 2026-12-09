"""JWT Header Algorithm Confusion (`alg:none`, `kid` injection, JKU SSRF) detector."""

import base64
import json
from typing import Optional, Tuple


class JWTAlgorithmConfusionProcessor:
    """Inspects JSON Web Token (JWT) headers for signature bypass and algorithm confusion exploits."""

    @classmethod
    def _decode_header(cls, token: str) -> Optional[dict]:
        parts = token.strip().split(".")
        if len(parts) < 2:
            return None
        header_b64 = parts[0]
        padding = "=" * (-len(header_b64) % 4)
        try:
            raw = base64.urlsafe_b64decode(header_b64 + padding)
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    @classmethod
    def evaluate(cls, token: Optional[str]) -> Tuple[bool, float, str]:
        """Analyzes JWT header for `alg:none`, path traversal in `kid`, or external `jku` injection."""
        if not token:
            return False, 0.0, "missing_jwt_token"

        header = cls._decode_header(token)
        if not isinstance(header, dict):
            return False, 0.0, "malformed_jwt_header"

        alg = str(header.get("alg", "")).strip().lower()
        kid = str(header.get("kid", ""))
        jku = str(header.get("jku", ""))

        if alg == "none":
            return True, 40.0, "critical_jwt_alg_none_signature_bypass"

        if "../" in kid or "..\\" in kid or ";" in kid or "'" in kid:
            return True, 35.0, "jwt_kid_header_traversal_or_sqli_injection"

        if jku.startswith("http://") or ("169.254.169.254" in jku) or ("localhost" in jku):
            return True, 35.0, "jwt_jku_ssrf_or_untrusted_jwks_injection"

        if alg in ("rs256", "es256", "eddsa", "ps256"):
            return False, 0.0, f"valid_asymmetric_jwt_alg: {alg}"

        return False, 5.0, f"symmetric_or_other_jwt_alg: {alg}"
