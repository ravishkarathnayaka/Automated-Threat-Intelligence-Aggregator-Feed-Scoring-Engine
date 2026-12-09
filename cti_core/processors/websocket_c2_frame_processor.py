"""WebSocket covert C2 channel frame periodicity and opcode anomaly processor."""

from typing import List, Tuple


class WebSocketC2FrameProcessor:
    """Detects WebSocket-based command-and-control covert channels via frame sizing and masking anomalies."""

    @classmethod
    def evaluate(
        cls,
        frame_sizes: List[int],
        binary_ratio: float = 0.0,
        unmasked_client_frames: int = 0,
    ) -> Tuple[bool, float, str]:
        """Evaluates WebSocket session telemetry for C2 tunneling signatures.

        Returns:
            Tuple[bool, float, str]: (is_c2_suspect, risk_penalty, classification)
        """
        if unmasked_client_frames > 0:
            return True, 30.0, "rfc6455_violation_unmasked_client_websocket_frames"

        if not frame_sizes:
            return False, 0.0, "empty_websocket_telemetry"

        if len(frame_sizes) >= 5:
            mean_sz = sum(frame_sizes) / len(frame_sizes)
            variance = sum((s - mean_sz) ** 2 for s in frame_sizes) / len(frame_sizes)
            std_dev = variance ** 0.5
            cv = std_dev / max(1.0, mean_sz)

            # Fixed-size encrypted binary heartbeats (low variance + high binary opcode ratio)
            if binary_ratio >= 0.85 and cv < 0.08:
                return True, 32.0, "high_confidence_binary_websocket_c2_beaconing"

        if binary_ratio >= 0.90 and max(frame_sizes) > 65536:
            return True, 22.0, "large_binary_websocket_exfiltration_tunnel"

        return False, 0.0, "normal_interactive_websocket_stream"
