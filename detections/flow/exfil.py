"""Outbound data-exfiltration flow detection."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from contracts import Alert, PacketStore
from detections.flow.common import cfg_value, deterministic_id, score, severity_for_score, utc_hour


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Detect abnormal outbound volume, out/in ratio, or host-relative z-score."""
    required = {"start_ts", "end_ts", "src_ip", "dst_ip", "bytes_fwd", "bytes_rev"}
    if flows is None or not isinstance(flows, pd.DataFrame) or flows.empty:
        return []
    if not required.issubset(flows.columns):
        return []

    df = flows.copy()
    df["start_ts"] = pd.to_numeric(df["start_ts"], errors="coerce")
    df["end_ts"] = pd.to_numeric(df["end_ts"], errors="coerce")
    df["bytes_fwd"] = pd.to_numeric(df["bytes_fwd"], errors="coerce").fillna(0).clip(lower=0)
    df["bytes_rev"] = pd.to_numeric(df["bytes_rev"], errors="coerce").fillna(0).clip(lower=0)
    df = df.dropna(subset=["start_ts", "end_ts", "src_ip", "dst_ip"])
    if "direction" in df.columns:
        df = df[df["direction"].astype(str) == "outbound"]
    if df.empty:
        return []

    min_bytes = int(cfg_value(cfg, "exfiltration", "min_bytes", cfg_value(cfg, "exfiltration", "min_upload_bytes", 50 * 1024 * 1024)))
    min_ratio = float(cfg_value(cfg, "exfiltration", "min_ratio", cfg_value(cfg, "exfiltration", "min_out_in_ratio", 10.0)))
    z_threshold = float(cfg_value(cfg, "exfiltration", "zscore", cfg_value(cfg, "exfiltration", "zscore_threshold", 3.0)))
    work_hours = cfg_value(cfg, "exfiltration", "work_hours", None)
    if isinstance(work_hours, dict):
        work_start = int(work_hours.get("start", cfg_value(cfg, "exfiltration", "work_start_hour", 8)))
        work_end = int(work_hours.get("end", cfg_value(cfg, "exfiltration", "work_end_hour", 19)))
    else:
        work_start = int(cfg_value(cfg, "exfiltration", "work_start_hour", 8))
        work_end = int(cfg_value(cfg, "exfiltration", "work_end_hour", 19))

    host_dest_counts = df.groupby("src_ip")["dst_ip"].nunique()
    pair_totals = df.groupby(["src_ip", "dst_ip"], sort=False).agg(
        bytes_out=("bytes_fwd", "sum"),
        bytes_in=("bytes_rev", "sum"),
        ts_start=("start_ts", "min"),
        ts_end=("end_ts", "max"),
    )

    alerts: list[Alert] = []
    for (src, dst), aggregate in pair_totals.iterrows():
        group = df[(df["src_ip"] == src) & (df["dst_ip"] == dst)]
        bytes_out = int(aggregate["bytes_out"])
        bytes_in = int(aggregate["bytes_in"])
        ratio = bytes_out / max(bytes_in, 1)

        host_pair_values = df[df["src_ip"] == src].groupby("dst_ip")["bytes_fwd"].sum().to_numpy(dtype=float)
        zscore = 0.0
        if len(host_pair_values) >= 2:
            mean = float(np.mean(host_pair_values))
            std = float(np.std(host_pair_values, ddof=0))
            zscore = (bytes_out - mean) / std if std > 0 else 0.0

        if not (bytes_out >= min_bytes or ratio >= min_ratio or zscore >= z_threshold):
            continue

        ts_start = float(aggregate["ts_start"])
        ts_end = float(aggregate["ts_end"])
        hour = utc_hour(ts_start)
        off_hours = hour < work_start or hour >= work_end
        rare = int(host_dest_counts.get(src, 0)) <= 1

        alarm_score = 45.0
        alarm_score += min(25.0, bytes_out / max(min_bytes, 1) * 12.5)
        alarm_score += min(20.0, ratio / max(min_ratio, 1) * 8.0)
        if zscore >= z_threshold:
            alarm_score += min(15.0, zscore * 3.0)
        if off_hours:
            alarm_score += 10.0
        if rare:
            alarm_score += 10.0
        alarm_score = score(alarm_score)

        related = group["flow_id"].astype(str).tolist() if "flow_id" in group else group.index.astype(str).tolist()
        top_destinations = (
            df[df["src_ip"] == src].groupby("dst_ip")["bytes_fwd"].sum()
            .sort_values(ascending=False).head(5).index.astype(str).tolist()
        )
        alerts.append(Alert(
            id=deterministic_id("exfiltration", str(src), str(dst), ts_start, ts_end),
            type="exfiltration",
            severity=severity_for_score(alarm_score),
            score=alarm_score,
            ts_start=ts_start,
            ts_end=ts_end,
            src=str(src),
            dst=str(dst),
            evidence={
                "bytes_out": bytes_out,
                "bytes_in": bytes_in,
                "ratio": round(ratio, 4),
                "zscore": round(zscore, 4),
                "off_hours": off_hours,
                "top destinations": top_destinations,
                "rare_destination": rare,
            },
            description=f"Potential exfiltration from {src} to {dst}.",
            related_flow_ids=related,
        ))
    return alerts
