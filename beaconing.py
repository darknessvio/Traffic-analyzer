"""Periodic C2 beaconing detector using inter-arrival time Coefficient of Variation (CV)."""

from __future__ import annotations

import uuid
from typing import Any

import numpy as np
import pandas as pd

from contracts import (
    COL_DIRECTION,
    COL_DST_IP,
    COL_DST_PORT,
    COL_END_TS,
    COL_FLOW_ID,
    COL_SRC_IP,
    COL_START_TS,
    Alert,
    PacketStore,
    Severity,
)


def _get_threshold(cfg: dict[str, Any], key: str, default: Any) -> Any:
    if not cfg:
        return default
    det_sec = cfg.get("detections", {})
    if isinstance(det_sec, dict):
        b_sec = det_sec.get("beaconing", {})
        if isinstance(b_sec, dict) and key in b_sec and b_sec[key] is not None:
            return b_sec[key]
    b_top = cfg.get("beaconing", {})
    if isinstance(b_top, dict) and key in b_top and b_top[key] is not None:
        return b_top[key]
    return cfg.get(key, default)


def _score_to_severity(score: float) -> Severity:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 50:
        return "med"
    return "low"


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Detect periodic outbound communications with low inter-arrival jitter (CV)."""
    if flows is None or flows.empty:
        return []

    min_connections = int(_get_threshold(cfg, "min_connections", 8))
    max_cv = float(_get_threshold(cfg, "max_cv", 0.20))
    min_interval_sec = float(_get_threshold(cfg, "min_interval_seconds", 1.0))
    outbound_only = bool(_get_threshold(cfg, "outbound_only", True))

    df = flows.copy()
    if outbound_only and COL_DIRECTION in df.columns:
        df = df[df[COL_DIRECTION] == "outbound"]

    if df.empty:
        return []

    alerts: list[Alert] = []

    for (src_ip, dst_ip, dst_port), group in df.groupby(
        [COL_SRC_IP, COL_DST_IP, COL_DST_PORT], sort=False
    ):
        if len(group) < min_connections:
            continue

        ordered = group.sort_values(COL_START_TS)
        timestamps = ordered[COL_START_TS].to_numpy(dtype=float)
        intervals = np.diff(timestamps)

        if len(intervals) < (min_connections - 1):
            continue

        mean_interval = float(np.mean(intervals))
        if mean_interval < min_interval_sec:
            continue

        std_interval = float(np.std(intervals, ddof=0))
        cv = std_interval / mean_interval

        if cv <= max_cv:
            regularity_bonus = (1.0 - (cv / max(1e-6, max_cv))) * 35.0
            count_bonus = min(20.0, (len(ordered) - min_connections) * 1.5)
            score = round(min(100.0, max(0.0, 45.0 + regularity_bonus + count_bonus)), 2)

            related_ids = ordered[COL_FLOW_ID].astype(str).tolist()

            alerts.append(
                Alert(
                    id=f"bcn-{uuid.uuid4().hex[:12]}",
                    type="beaconing",
                    severity=_score_to_severity(score),
                    score=score,
                    ts_start=float(ordered[COL_START_TS].min()),
                    ts_end=float(ordered[COL_END_TS].max()),
                    src=str(src_ip),
                    dst=f"{dst_ip}:{int(dst_port)}",
                    evidence={
                        "dst_port": int(dst_port),
                        "connection_count": int(len(ordered)),
                        "mean_interval_sec": round(mean_interval, 3),
                        "std_interval_sec": round(std_interval, 3),
                        "cv": round(cv, 4),
                        "max_cv_threshold": max_cv,
                    },
                    description=(
                        f"Periodic C2 beaconing suspected from {src_ip} to {dst_ip}:{int(dst_port)} "
                        f"({len(ordered)} flows, mean interval {mean_interval:.2f}s, CV={cv:.3f})."
                    ),
                    related_flow_ids=related_ids,
                )
            )

    return alerts