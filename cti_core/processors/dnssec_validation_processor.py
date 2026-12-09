"""DNSSEC RRSIG / DS / NSEC3 validation state and downgrade anomaly processor."""

from typing import Optional, Tuple


class DNSSECValidationProcessor:
    """Evaluates DNSSEC validation status and detects DNS spoofing or cryptographic downgrade risks."""

    WEAK_ALGORITHMS = {"rsamd5", "dsa", "rsasha1", "dsa-nsec3-sha1"}
    STRONG_ALGORITHMS = {"ecdsap256sha256", "ecdsap384sha384", "ed25519", "ed448", "rsasha256", "rsasha512"}

    @classmethod
    def evaluate(
        cls,
        status: Optional[str],
        algorithm: Optional[str] = None,
        has_ds_record: bool = False,
    ) -> Tuple[bool, float, str]:
        """Evaluates DNSSEC validation telemetry.

        Args:
            status: Validation state ('secure', 'insecure', 'bogus', 'indeterminate').
            algorithm: Signing algorithm name (e.g., 'ecdsap256sha256', 'rsasha1').
            has_ds_record: Whether parent zone publishes a Delegation Signer (DS) record.

        Returns:
            Tuple[bool, float, str]: (is_anomalous, risk_penalty, description)
        """
        if not status:
            return False, 0.0, "missing_dnssec_status"

        st = status.strip().lower()
        alg = (algorithm or "").strip().lower()

        if st == "bogus":
            return True, 35.0, "dnssec_bogus_signature_or_mitm_spoofing"

        if has_ds_record and st == "insecure":
            return True, 28.0, "dnssec_downgrade_stripping_detected"

        if alg in cls.WEAK_ALGORITHMS:
            return True, 18.0, f"deprecated_dnssec_algorithm: {alg}"

        if st == "secure" and (not alg or alg in cls.STRONG_ALGORITHMS):
            return False, 0.0, "dnssec_valid_secure_chain"

        return False, 5.0, f"dnssec_unsigned_or_neutral: {st}"
