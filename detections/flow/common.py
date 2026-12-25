"""Shared helpers for flow-based detections."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Mapping

import pandas as pd

from contracts import Alert, Severity, VALID_SEVERITIES


def cfg_value(cfg: Mapping[str, Any] | None, detector: str, key: str, default: Any) -> Any:
    """Resolve a detector threshold from its section, top level, or default."""
    if not cfg:
        return default
    detections = cfg.get("detections")
    if isinstance(detections, Mapping):
        section = detections.get(detector)
        if isinstance(section, Mapping) and key in section and section[key] is not None:
            return section[key]
    section = cfg.get(detector)
    if isinstance(section, Mapping) and key in section and section[key] is not None:
        return section[key]
    return cfg.get(key, default)


def severity_for_score(score: float) -> Severity:
    """Map a 0-100 score to a contract-valid severity."""
    if score < 40:
        return "low"
    if score < 60:
        return "med"
    if score < 80:
        return "high"
    return "critical"


def deterministic_id(prefix: str, src: str, dst: str, ts_start: float, ts_end: float) -> str:
    """Create a stable alert ID from the alert identity and time span."""
    seed = f"{prefix}|{src}|{dst}|{ts_start:.6f}|{ts_end:.6f}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}-{digest}"


def score(value: float) -> float:
    """Clamp and round a detector score to the Alert contract range."""
    return round(min(100.0, max(0.0, float(value))), 2)


def utc_hour(timestamp: float) -> int:
    """Return the UTC hour for an epoch timestamp."""
    return datetime.fromtimestamp(float(timestamp), tz=timezone.utc).hour
