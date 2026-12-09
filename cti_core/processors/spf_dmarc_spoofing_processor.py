"""Email authentication SPF/DKIM/DMARC domain spoofing risk analyzer."""

from typing import Optional, Tuple


class SPFDMARCSpoofingProcessor:
    """Evaluates SPF and DMARC policy strength to score phishing and BEC domain spoofing risk."""

    @classmethod
    def evaluate(
        cls,
        spf_record: Optional[str],
        dmarc_record: Optional[str],
    ) -> Tuple[bool, float, str]:
        """Evaluates SPF and DMARC TXT records for spoofing exposure or permissive bypasses.

        Returns:
            Tuple[bool, float, str]: (is_high_spoof_risk, risk_penalty, classification)
        """
        spf = (spf_record or "").strip().lower()
        dmarc = (dmarc_record or "").strip().lower()

        if "+all" in spf:
            return True, 35.0, "critical_spf_plus_all_open_relay_spoofing"

        if not spf and not dmarc:
            return True, 25.0, "missing_both_spf_and_dmarc_records"

        if "p=none" in dmarc or not dmarc:
            if "~all" in spf or "?all" in spf or not spf:
                return True, 20.0, "weak_dmarc_monitoring_only_or_missing_enforcement"

        if "p=reject" in dmarc and "-all" in spf:
            return False, 0.0, "strict_spf_dmarc_reject_enforced"

        return False, 8.0, "moderate_email_auth_posture"
