"""Port scan (vertical) and host sweep (horizontal) flow-based detector."""

from __future__ import annotations

import uuid
from typing import Any

import pandas as pd

from contracts import (
    COL_BYTES_REV,
    COL_DST_IP,
    COL_DST_PORT,
    COL_END_TS,
    COL_FLOW_ID,
    COL_PACKETS,
    COL_SRC_IP,
    COL_START_TS,
    COL_TCP_FLAGS,
    Alert,
    PacketStore,
    Severity,
)


def _get_threshold(cfg: dict[str, Any], key: str, default: Any) -> Any:
    """Safely lookup configuration keys under detections.port_scan or top-level."""
    if not cfg:
        return default
    det_sec = cfg.get("detections", {})
    if isinstance(det_sec, dict):
        ps_sec = det_sec.get("port_scan", {})
        if isinstance(ps_sec, dict) and key in ps_sec and ps_sec[key] is not None:
            return ps_sec[key]
    ps_top = cfg.get("port_scan", {})
    if isinstance(ps_top, dict) and key in ps_top and ps_top[key] is not None:
        return ps_top[key]
    return cfg.get(key, default)


def _is_failed_flow(row: pd.Series) -> bool:
    """Identify failed/unanswered connection attempts (RST, ACK without SYN, or 1-pkt no-reply)."""
    flags = str(row.get(COL_TCP_FLAGS, "")).upper()
    if "R" in flags:
        return True
    if "A" in flags and "S" not in flags:
        return True
    if int(row.get(COL_PACKETS, 0)) <= 1 and int(row.get(COL_BYTES_REV, 0)) == 0:
        return True
    return False


def _score_to_severity(score: float) -> Severity:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 50:
        return "med"
    return "low"


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Detect vertical port scans and horizontal host sweeps within time windows."""
    if flows is None or flows.empty:
        return []

    window_sec = float(_get_threshold(cfg, "window_seconds", 60.0))
    port_threshold = int(_get_threshold(cfg, "distinct_ports_threshold", 20))
    host_threshold = int(_get_threshold(cfg, "distinct_hosts_threshold", 15))
    failed_ratio_min = float(_get_threshold(cfg, "failed_ratio_min", 0.5))

    df = flows.copy()
    df["_time_bucket"] = (df[COL_START_TS] // window_sec) * window_sec
    df["_is_failed"] = df.apply(_is_failed_flow, axis=1)

    alerts: list[Alert] = []

    for (src_ip, _), group in df.groupby([COL_SRC_IP, "_time_bucket"], sort=False):
        distinct_ports = int(group[COL_DST_PORT].nunique())
        distinct_hosts = int(group[COL_DST_IP].nunique())
        total_flows = len(group)
        failed_flows = int(group["_is_failed"].sum())
        failed_ratio = failed_flows / total_flows if total_flows > 0 else 0.0

        is_vertical = distinct_ports >= port_threshold
        is_horizontal = distinct_hosts >= host_threshold

        high_volume = total_flows >= max(port_threshold, host_threshold) * 1.5
        if (is_vertical or is_horizontal) and (failed_ratio >= failed_ratio_min or high_volume):
            if is_vertical and is_horizontal:
                scan_subtype = "Vertical & Horizontal Scan"
            elif is_vertical:
                scan_subtype = "Vertical Port Scan"
            else:
                scan_subtype = "Horizontal Host Sweep"

            ratio_factor = max(
                distinct_ports / max(1, port_threshold),
                distinct_hosts / max(1, host_threshold),
            )
            raw_score = 45.0 + min(30.0, ratio_factor * 15.0) + (failed_ratio * 25.0)
            score = round(min(100.0, max(0.0, raw_score)), 2)

            unique_targets = group[COL_DST_IP].unique().tolist()
            dst_label = str(unique_targets[0]) if len(unique_targets) == 1 else f"{len(unique_targets)} hosts"
            related_ids = group[COL_FLOW_ID].astype(str).tolist()

            alerts.append(
                Alert(
                    id=f"ps-{uuid.uuid4().hex[:12]}",
                    type="port_scan",
                    severity=_score_to_severity(score),
                    score=score,
                    ts_start=float(group[COL_START_TS].min()),
                    ts_end=float(group[COL_END_TS].max()),
                    src=str(src_ip),
                    dst=dst_label,
                    evidence={
                        "scan_subtype": scan_subtype,
                        "distinct_ports": distinct_ports,
                        "distinct_hosts": distinct_hosts,
                        "total_flows": total_flows,
                        "failed_flows": failed_flows,
                        "failed_ratio": round(failed_ratio, 3),
                        "sample_ports": sorted(group[COL_DST_PORT].unique().tolist())[:15],
                        "sample_hosts": [str(ip) for ip in unique_targets[:10]],
                    },
                    description=(
                        f"{scan_subtype} detected from {src_ip}: probed {distinct_ports} distinct "
                        f"ports across {distinct_hosts} hosts ({failed_flows}/{total_flows} failed flows)."
                    ),
                    related_flow_ids=related_ids,
                )
            )

    return alerts