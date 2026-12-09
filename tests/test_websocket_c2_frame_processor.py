"""Unit tests for WebSocketC2FrameProcessor."""

from cti_core.processors.websocket_c2_frame_processor import WebSocketC2FrameProcessor


def test_websocket_c2_frame_detection():
    suspect, pen, desc = WebSocketC2FrameProcessor.evaluate([128, 128, 130, 128, 129], binary_ratio=0.95)
    assert suspect is True
    assert pen == 32.0
    assert "beaconing" in desc

    suspect, pen, desc = WebSocketC2FrameProcessor.evaluate([64, 512], unmasked_client_frames=2)
    assert suspect is True
    assert pen == 30.0

    suspect, pen, _ = WebSocketC2FrameProcessor.evaluate([42, 310, 1200, 15, 890], binary_ratio=0.1)
    assert suspect is False
    assert pen == 0.0
