"""LSB Steganography Bit-Plane Chi-Square Bias Anomaly Detector."""

from typing import List, Tuple


class StegoLSBPayloadDetector:
    """Evaluates least-significant-bit (LSB) distribution uniformity to detect steganographic payload embedding."""

    @classmethod
    def evaluate(cls, byte_stream: List[int]) -> Tuple[bool, float, str]:
        """Computes LSB 0/1 parity balance and pair-of-values (PoV) chi-square uniformity score.

        Encrypted steganographic LSB embedding drives adjacent byte pairs (2k, 2k+1) toward equal frequencies
        and forces the LSB bit-plane entropy toward 50/50 uniformity.
        """
        if not byte_stream or len(byte_stream) < 16:
            return False, 0.0, "insufficient_byte_sample"

        ones = sum(b & 1 for b in byte_stream)
        n = len(byte_stream)
        lsb_ratio = ones / n

        # Count adjacent pair-of-values (2k vs 2k+1) across 0..255
        freq = [0] * 256
        for b in byte_stream:
            freq[b & 0xFF] += 1

        chi_sq = 0.0
        active_pairs = 0
        for k in range(128):
            c_even = freq[2 * k]
            c_odd = freq[2 * k + 1]
            expected = (c_even + c_odd) / 2.0
            if expected >= 1.0:
                chi_sq += ((c_even - expected) ** 2) / expected
                active_pairs += 1

        if active_pairs == 0:
            return False, 0.0, "uniform_constant_payload"

        normalized_chi = chi_sq / active_pairs

        # Very low normalized chi-square (< 0.15) with near-exact 50/50 LSB split indicates LSB PoV equalization
        if 0.46 <= lsb_ratio <= 0.54 and normalized_chi < 0.15:
            return True, 30.0, f"suspected_lsb_steganography_pov_equalization (chi={normalized_chi:.3f})"

        return False, 0.0, f"natural_lsb_distribution (chi={normalized_chi:.3f})"
