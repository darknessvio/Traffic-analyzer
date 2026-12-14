"""Flow-based anomaly and threat detection modules."""

from __future__ import annotations

from detections.flow.beaconing import detect as detect_beaconing
from detections.flow.exfiltration import detect as detect_exfiltration
from detections.flow.port_scan import detect as detect_port_scan
from detections.flow.exfil import detect as detect_exfil

__all__ = [
    "detect_port_scan",
    "detect_beaconing",
    "detect_exfiltration",
    "detect_exfil",
]