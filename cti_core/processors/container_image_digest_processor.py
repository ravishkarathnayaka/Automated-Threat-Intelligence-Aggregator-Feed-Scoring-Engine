"""OCI / Docker Container Image Digest & Supply-Chain Registry Validator."""

import re
from typing import Optional, Tuple


class ContainerImageDigestProcessor:
    """Validates OCI container image references for mutable `:latest` tags and untrusted registries."""

    DIGEST_PATTERN = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
    TRUSTED_REGISTRIES = (
        "gcr.io/",
        "us-docker.pkg.dev/",
        "ghcr.io/",
        "mcr.microsoft.com/",
        "public.ecr.aws/",
        "registry.k8s.io/",
    )

    @classmethod
    def evaluate(cls, image_ref: Optional[str]) -> Tuple[bool, float, str]:
        """Evaluates supply-chain risk of a container image reference.

        Returns:
            Tuple[bool, float, str]: (is_risky, risk_penalty, classification)
        """
        if not image_ref or not image_ref.strip():
            return False, 0.0, "missing_image_reference"

        ref = image_ref.strip()
        has_pinned_digest = bool(cls.DIGEST_PATTERN.search(ref))
        is_trusted_registry = any(ref.lower().startswith(reg) for reg in cls.TRUSTED_REGISTRIES)

        if ref.lower().endswith(":latest") or (":" not in ref and "@" not in ref):
            penalty = 20.0 if is_trusted_registry else 30.0
            return True, penalty, "mutable_unpinned_latest_container_tag_risk"

        if not has_pinned_digest and not is_trusted_registry:
            return True, 22.0, "unpinned_third_party_registry_image"

        if has_pinned_digest and is_trusted_registry:
            return False, 0.0, "verified_digest_pinned_trusted_registry"

        return False, 5.0, "pinned_or_tagged_registry_image"
