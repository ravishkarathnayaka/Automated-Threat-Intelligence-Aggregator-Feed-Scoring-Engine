"""Unit tests for ContainerImageDigestProcessor."""

from cti_core.processors.container_image_digest_processor import ContainerImageDigestProcessor


def test_container_image_digest_risk():
    risky, pen, desc = ContainerImageDigestProcessor.evaluate("evil-registry.xyz/miner:latest")
    assert risky is True
    assert pen == 30.0
    assert "mutable" in desc

    good_digest = "gcr.io/corp-prod/api@sha256:" + ("a" * 64)
    risky, pen, desc = ContainerImageDigestProcessor.evaluate(good_digest)
    assert risky is False
    assert pen == 0.0
    assert "verified" in desc
