"""Vertical and horizontal port-scan flow detection."""

from __future__ import annotations

from typing import Any

import pandas as pd

from contracts import Alert, PacketStore
from detections.flow.common import cfg_value, deterministic_id, score, severity_for_score


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Detect one source scanning many ports or hosts within a rolling window."""
    required = {"start_ts", "end_ts", "src_ip", "dst_ip", "dst_port", "packets"}
    if flows is None or not isinstance(flows, pd.DataFrame) or flows.empty:
        return []
    if not required.issubset(flows.columns):
        return []

    df = flows.copy()
    if "bytes_rev" not in df.columns:
        df["bytes_rev"] = 0
    if "tcp_flags" not in df.columns:
        df["tcp_flags"] = ""

    df["start_ts"] = pd.to_numeric(df["start_ts"], errors="coerce")
    df["end_ts"] = pd.to_numeric(df["end_ts"], errors="coerce")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype(int)
    df["packets"] = pd.to_numeric(df["packets"], errors="coerce").fillna(0).astype(int)
    df["bytes_rev"] = pd.to_numeric(df["bytes_rev"], errors="coerce").fillna(0)
    df = df.dropna(subset=["start_ts", "end_ts", "src_ip", "dst_ip"])
    if df.empty:
        return []

    window = float(cfg_value(
        cfg,
        "port_scan",
        "window_sec",
        cfg_value(cfg, "port_scan", "window_seconds", 60.0),
    ))
    vertical_ports = int(cfg_value(cfg, "port_scan", "vertical_ports", cfg_value(cfg, "port_scan", "distinct_ports_threshold", 20)))
    horizontal_hosts = int(cfg_value(cfg, "port_scan", "horizontal_hosts", cfg_value(cfg, "port_scan", "distinct_hosts_threshold", 20)))
    failed_ratio_min = float(cfg_value(cfg, "port_scan", "min_failed_ratio", cfg_value(cfg, "port_scan", "failed_ratio_min", 0.7)))
    window = max(window, 0.001)

    flags = df["tcp_flags"].fillna("").astype(str).str.upper()
    df["_failed"] = (
        flags.str.contains("R", regex=False)
        | (flags.str.contains("A", regex=False) & ~flags.str.contains("S", regex=False))
        | ((df["packets"] <= 1) & (df["bytes_rev"] == 0))
    )

    alerts: list[Alert] = []
    seen: set[tuple[str, str, str]] = set()
    for src, src_group in df.groupby("src_ip", sort=False):
        ordered = src_group.sort_values("start_ts")
        timestamps = ordered["start_ts"].to_numpy(dtype=float)
        left = 0
        for right, ts in enumerate(timestamps):
            while left <= right and ts - timestamps[left] > window:
                left += 1
            window_group = ordered.iloc[left:right + 1]

            for dst, target in window_group.groupby("dst_ip", sort=False):
                distinct_ports = int(target["dst_port"].nunique())
                if right == len(timestamps) - 1 and distinct_ports >= vertical_ports:
                    failed_ratio = float(target["_failed"].mean())
                    if failed_ratio >= failed_ratio_min:
                        ts_start = float(target["start_ts"].min())
                        ts_end = float(target["end_ts"].max())
                        identity = (str(src), "vertical", str(dst))
                        if identity not in seen:
                            seen.add(identity)
                            related = target["flow_id"].astype(str).tolist() if "flow_id" in target else target.index.astype(str).tolist()
                            alarm_score = score(45.0 + min(30.0, distinct_ports / vertical_ports * 15.0) + failed_ratio * 25.0)
                            alerts.append(Alert(
                                id=deterministic_id("port_scan", str(src), str(dst), ts_start, ts_end),
                                type="port_scan",
                                severity=severity_for_score(alarm_score),
                                score=alarm_score,
                                ts_start=ts_start,
                                ts_end=ts_end,
                                src=str(src),
                                dst=str(dst),
                                evidence={
                                    "scan_type": "vertical",
                                    "distinct_ports": distinct_ports,
                                    "distinct_hosts": 1,
                                    "window": window,
                                    "failed_ratio": round(failed_ratio, 4),
                                    "sample targets": [str(dst)],
                                },
                                description=f"Vertical port scan detected from {src} against {dst}.",
                                related_flow_ids=related,
                            ))

            for port, target in window_group.groupby("dst_port", sort=False):
                distinct_hosts = int(target["dst_ip"].nunique())
                if right == len(timestamps) - 1 and distinct_hosts >= horizontal_hosts:
                    failed_ratio = float(target["_failed"].mean())
                    if failed_ratio >= failed_ratio_min:
                        ts_start = float(target["start_ts"].min())
                        ts_end = float(target["end_ts"].max())
                        hosts = sorted(target["dst_ip"].astype(str).unique().tolist())
                        identity = (str(src), "horizontal", str(port))
                        if identity not in seen:
                            seen.add(identity)
                            related = target["flow_id"].astype(str).tolist() if "flow_id" in target else target.index.astype(str).tolist()
                            alarm_score = score(45.0 + min(30.0, distinct_hosts / horizontal_hosts * 15.0) + failed_ratio * 25.0)
                            alerts.append(Alert(
                                id=deterministic_id("port_scan", str(src), f"{len(hosts)} hosts", ts_start, ts_end),
                                type="port_scan",
                                severity=severity_for_score(alarm_score),
                                score=alarm_score,
                                ts_start=ts_start,
                                ts_end=ts_end,
                                src=str(src),
                                dst=f"{len(hosts)} hosts",
                                evidence={
                                    "scan_type": "horizontal",
                                    "distinct_ports": 1,
                                    "distinct_hosts": distinct_hosts,
                                    "window": window,
                                    "failed_ratio": round(failed_ratio, 4),
                                    "sample targets": hosts[:10],
                                },
                                description=f"Horizontal port scan detected from {src} on port {int(port)}.",
                                related_flow_ids=related,
                            ))
    return alerts
