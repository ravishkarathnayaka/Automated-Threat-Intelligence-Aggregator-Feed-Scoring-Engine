"""Unit tests for JWTAlgorithmConfusionProcessor."""

import base64
import json

from cti_core.processors.jwt_algorithm_confusion_processor import JWTAlgorithmConfusionProcessor


def _make_jwt(header: dict) -> str:
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    p = base64.urlsafe_b64encode(b'{"sub":"admin"}').decode().rstrip("=")
    return f"{h}.{p}.sig"


def test_jwt_confusion_detection():
    tok_none = _make_jwt({"alg": "none", "typ": "JWT"})
    flagged, pen, desc = JWTAlgorithmConfusionProcessor.evaluate(tok_none)
    assert flagged is True
    assert pen == 40.0
    assert "alg_none" in desc

    tok_kid = _make_jwt({"alg": "HS256", "kid": "../../../../dev/null"})
    flagged, pen, desc = JWTAlgorithmConfusionProcessor.evaluate(tok_kid)
    assert flagged is True
    assert pen == 35.0

    tok_ok = _make_jwt({"alg": "ES256", "typ": "JWT"})
    flagged, pen, _ = JWTAlgorithmConfusionProcessor.evaluate(tok_ok)
    assert flagged is False
    assert pen == 0.0
