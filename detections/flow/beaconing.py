"""Periodic beaconing detection."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from contracts import Alert, PacketStore
from detections.flow.common import cfg_value, deterministic_id, score, severity_for_score


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Detect low-jitter, bounded-interval outbound connections."""
    required = {"start_ts", "end_ts", "src_ip", "dst_ip", "dst_port"}
    if flows is None or not isinstance(flows, pd.DataFrame) or flows.empty:
        return []
    if not required.issubset(flows.columns):
        return []

    df = flows.copy()
    df["start_ts"] = pd.to_numeric(df["start_ts"], errors="coerce")
    df["end_ts"] = pd.to_numeric(df["end_ts"], errors="coerce")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype(int)
    df = df.dropna(subset=["start_ts", "end_ts", "src_ip", "dst_ip"])
    if df.empty:
        return []
    if "direction" in df.columns:
        df = df[df["direction"].astype(str) == "outbound"]
    if df.empty:
        return []

    min_connections = int(cfg_value(cfg, "beaconing", "min_connections", 8))
    max_cv = float(cfg_value(cfg, "beaconing", "max_cv", 0.20))
    min_interval = float(cfg_value(cfg, "beaconing", "min_interval", cfg_value(cfg, "beaconing", "min_interval_seconds", 5.0)))
    max_interval = float(cfg_value(cfg, "beaconing", "max_interval", cfg_value(cfg, "beaconing", "max_interval_seconds", 3600.0)))
    whitelist = cfg_value(cfg, "beaconing", "whitelist", [])
    if isinstance(whitelist, str):
        whitelist = [whitelist]
    whitelist = {str(item) for item in (whitelist or [])}

    alerts: list[Alert] = []
    for (src, dst, port), group in df.groupby(["src_ip", "dst_ip", "dst_port"], sort=False):
        if str(dst) in whitelist or str(port) in whitelist or f"{dst}:{port}" in whitelist:
            continue
        if len(group) < min_connections:
            continue

        ordered = group.sort_values("start_ts")
        intervals = np.diff(ordered["start_ts"].to_numpy(dtype=float))
        if len(intervals) == 0:
            continue
        mean = float(np.mean(intervals))
        median = float(np.median(intervals))
        std = float(np.std(intervals, ddof=0))
        cv = std / mean if mean > 0 else float("inf")
        mad = float(np.median(np.abs(intervals - median)))
        jitter = mad / median if median > 0 else float("inf")
        effective_cv = min(cv, jitter)
        if not (min_interval <= mean <= max_interval and effective_cv < max_cv):
            continue

        if "bytes_fwd" in ordered:
            byte_values = pd.to_numeric(ordered["bytes_fwd"], errors="coerce").fillna(0).to_numpy(dtype=float)
        else:
            byte_values = np.array([0.0])
        bytes_mean = float(np.mean(byte_values))
        bytes_std = float(np.std(byte_values, ddof=0))
        bytes_cv = bytes_std / bytes_mean if bytes_mean > 0 else float("inf")
        bonus = max(0.0, 10.0 * (1.0 - min(bytes_cv, 1.0)))
        alarm_score = score(
            45.0
            + min(35.0, (1.0 - effective_cv / max(max_cv, 1e-9)) * 35.0)
            + min(20.0, (len(group) - min_connections) * 2.0)
            + bonus
        )

        ts_start = float(ordered["start_ts"].min())
        ts_end = float(ordered["end_ts"].max())
        dst_label = f"{dst}:{int(port)}"
        related = ordered["flow_id"].astype(str).tolist() if "flow_id" in ordered else ordered.index.astype(str).tolist()
        alerts.append(Alert(
            id=deterministic_id("beaconing", str(src), dst_label, ts_start, ts_end),
            type="beaconing",
            severity=severity_for_score(alarm_score),
            score=alarm_score,
            ts_start=ts_start,
            ts_end=ts_end,
            src=str(src),
            dst=dst_label,
            evidence={
                "n_connections": int(len(group)),
                "mean_interval": round(mean, 4),
                "cv": round(cv, 4),
                "jitter": round(jitter, 4),
                "bytes_std": round(bytes_std, 4),
                "first_seen": ts_start,
                "last_seen": ts_end,
            },
            description=f"Periodic beaconing detected from {src} to {dst_label}.",
            related_flow_ids=related,
        ))
    return alerts
