"""Data exfiltration detector based on upload volume, out/in byte ratio, off-hours, and rare destinations."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

import numpy as np
import pandas as pd

from contracts import (
    COL_BYTES_FWD,
    COL_BYTES_REV,
    COL_DIRECTION,
    COL_DST_IP,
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
        ex_sec = det_sec.get("exfiltration", {})
        if isinstance(ex_sec, dict) and key in ex_sec and ex_sec[key] is not None:
            return ex_sec[key]
    ex_top = cfg.get("exfiltration", {})
    if isinstance(ex_top, dict) and key in ex_top and ex_top[key] is not None:
        return ex_top[key]
    return cfg.get(key, default)


def _score_to_severity(score: float) -> Severity:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 50:
        return "med"
    return "low"


def _is_off_hours(ts: float, work_start_hour: int, work_end_hour: int) -> bool:
    """Return True if UTC timestamp falls outside configured working hours."""
    hour = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).hour
    if work_start_hour <= work_end_hour:
        return hour < work_start_hour or hour >= work_end_hour
    return work_end_hour <= hour < work_start_hour


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Detect abnormal outbound data transfers using volume/z-score and upload/download ratios."""
    if flows is None or flows.empty:
        return []

    min_upload_bytes = int(_get_threshold(cfg, "min_upload_bytes", 10 * 1024 * 1024))  # 10 MB
    min_out_in_ratio = float(_get_threshold(cfg, "min_out_in_ratio", 5.0))
    zscore_threshold = float(_get_threshold(cfg, "zscore_threshold", 3.0))
    work_start = int(_get_threshold(cfg, "work_start_hour", 8))
    work_end = int(_get_threshold(cfg, "work_end_hour", 19))
    off_hours_boost = float(_get_threshold(cfg, "off_hours_score_boost", 10.0))
    rare_dst_boost = float(_get_threshold(cfg, "rare_dst_score_boost", 10.0))

    df = flows.copy()
    if COL_DIRECTION in df.columns:
        df = df[df[COL_DIRECTION] == "outbound"]

    if df.empty:
        return []

    host_stats: dict[str, tuple[float, float]] = {}
    for src_ip, h_group in df.groupby(COL_SRC_IP, sort=False):
        pair_totals = h_group.groupby(COL_DST_IP)[COL_BYTES_FWD].sum().to_numpy(dtype=float)
        mean_val = float(np.mean(pair_totals))
        std_val = float(np.std(pair_totals, ddof=0))
        host_stats[str(src_ip)] = (mean_val, std_val)

    dst_source_counts = df.groupby(COL_DST_IP)[COL_SRC_IP].nunique().to_dict()

    alerts: list[Alert] = []

    for (src_ip, dst_ip), group in df.groupby([COL_SRC_IP, COL_DST_IP], sort=False):
        total_fwd = int(group[COL_BYTES_FWD].sum())
        total_rev = int(group[COL_BYTES_REV].sum())
        out_in_ratio = total_fwd / max(1, total_rev)

        mean_fwd, std_fwd = host_stats.get(str(src_ip), (0.0, 0.0))
        z_score = ((total_fwd - mean_fwd) / std_fwd) if std_fwd > 0 else 0.0

        volume_trigger = (total_fwd >= min_upload_bytes) or (
            z_score >= zscore_threshold and total_fwd >= (min_upload_bytes * 0.25)
        )
        ratio_trigger = out_in_ratio >= min_out_in_ratio

        if volume_trigger and ratio_trigger:
            ts_start = float(group[COL_START_TS].min())
            ts_end = float(group[COL_END_TS].max())

            off_hours = _is_off_hours(ts_start, work_start, work_end)
            rare_dst = int(dst_source_counts.get(dst_ip, 1)) == 1

            vol_factor = min(25.0, (total_fwd / max(1, min_upload_bytes)) * 10.0)
            ratio_factor = min(20.0, (out_in_ratio / max(1.0, min_out_in_ratio)) * 8.0)
            raw_score = 45.0 + vol_factor + ratio_factor
            if off_hours:
                raw_score += off_hours_boost
            if rare_dst:
                raw_score += rare_dst_boost

            score = round(min(100.0, max(0.0, raw_score)), 2)
            related_ids = group[COL_FLOW_ID].astype(str).tolist()

            alerts.append(
                Alert(
                    id=f"exf-{uuid.uuid4().hex[:12]}",
                    type="exfiltration",
                    severity=_score_to_severity(score),
                    score=score,
                    ts_start=ts_start,
                    ts_end=ts_end,
                    src=str(src_ip),
                    dst=str(dst_ip),
                    evidence={
                        "bytes_uploaded": total_fwd,
                        "bytes_downloaded": total_rev,
                        "out_in_ratio": round(out_in_ratio, 2),
                        "host_z_score": round(z_score, 2),
                        "off_hours": off_hours,
                        "rare_destination": rare_dst,
                        "flow_count": int(len(group)),
                    },
                    description=(
                        f"Potential data exfiltration from {src_ip} to {dst_ip}: "
                        f"uploaded {total_fwd / (1024 * 1024):.2f} MB (out/in ratio {out_in_ratio:.1f}x)."
                    ),
                    related_flow_ids=related_ids,
                )
            )

    return alerts