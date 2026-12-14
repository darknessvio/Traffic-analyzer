"""Unit tests for flow-based detectors (port_scan, beaconing, exfiltration)."""

from __future__ import annotations

import pandas as pd
import pytest
import importlib
from pathlib import Path

from contracts import (
    COL_BYTES_FWD,
    COL_BYTES_REV,
    COL_DIRECTION,
    COL_DST_IP,
    COL_DST_PORT,
    COL_END_TS,
    COL_FLOW_ID,
    COL_PACKETS,
    COL_PROTO,
    COL_SRC_IP,
    COL_SRC_PORT,
    COL_START_TS,
    COL_TCP_FLAGS,
    FLOW_COLS,
    PacketStore,
)
from detections.flow import detect_beaconing, detect_exfiltration, detect_port_scan


def _make_flow(
    flow_id: str,
    start_ts: float,
    end_ts: float,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "93.184.216.34",
    src_port: int = 50000,
    dst_port: int = 443,
    proto: str = "TCP",
    bytes_fwd: int = 500,
    bytes_rev: int = 2500,
    packets: int = 10,
    tcp_flags: str = "SPA",
    direction: str = "outbound",
) -> dict:
    return {
        COL_FLOW_ID: flow_id,
        COL_START_TS: start_ts,
        COL_END_TS: end_ts,
        COL_SRC_IP: src_ip,
        COL_DST_IP: dst_ip,
        COL_SRC_PORT: src_port,
        COL_DST_PORT: dst_port,
        COL_PROTO: proto,
        COL_BYTES_FWD: bytes_fwd,
        COL_BYTES_REV: bytes_rev,
        COL_PACKETS: packets,
        COL_TCP_FLAGS: tcp_flags,
        COL_DIRECTION: direction,
    }


def test_port_scan_vertical_and_normal_traffic() -> None:
    cfg = {
        "detections": {
            "port_scan": {
                "window_seconds": 60,
                "distinct_ports_threshold": 15,
                "distinct_hosts_threshold": 10,
                "failed_ratio_min": 0.5,
            }
        }
    }
    rows = []
    # Vertical scan: 25 ports probed on one target with RST/SYN-only failures
    for i in range(25):
        rows.append(
            _make_flow(
                flow_id=f"scan-{i}",
                start_ts=1700000000.0 + i * 0.2,
                end_ts=1700000000.1 + i * 0.2,
                src_ip="10.0.0.99",
                dst_ip="10.0.0.10",
                dst_port=1000 + i,
                bytes_fwd=60,
                bytes_rev=0,
                packets=1,
                tcp_flags="SR",
                direction="internal",
            )
        )
    # Normal browsing traffic (should NOT alert)
    for i in range(5):
        rows.append(
            _make_flow(
                flow_id=f"norm-{i}",
                start_ts=1700000000.0 + i * 2.0,
                end_ts=1700000001.0 + i * 2.0,
                src_ip="10.0.0.20",
                dst_ip="8.8.8.8",
                dst_port=443,
            )
        )

    df = pd.DataFrame(rows, columns=FLOW_COLS)
    alerts = detect_port_scan(df, PacketStore(), cfg)

    assert len(alerts) == 1
    assert alerts[0].type == "port_scan"
    assert alerts[0].src == "10.0.0.99"
    assert alerts[0].evidence["distinct_ports"] == 25


def test_beaconing_detection() -> None:
    cfg = {
        "detections": {
            "beaconing": {
                "min_connections": 8,
                "max_cv": 0.2,
                "min_interval_seconds": 1.0,
            }
        }
    }
    rows = []
    # Regular 10-second C2 heartbeat with tiny jitter
    jitters = [0.0, 0.1, -0.1, 0.05, -0.05, 0.0, 0.1, -0.05, 0.02, 0.0]
    for i, jit in enumerate(jitters):
        ts = 1700001000.0 + (i * 10.0) + jit
        rows.append(
            _make_flow(
                flow_id=f"bcn-{i}",
                start_ts=ts,
                end_ts=ts + 0.3,
                src_ip="10.0.0.42",
                dst_ip="198.51.100.77",
                dst_port=8443,
                bytes_fwd=120,
                bytes_rev=140,
            )
        )

    df = pd.DataFrame(rows, columns=FLOW_COLS)
    alerts = detect_beaconing(df, PacketStore(), cfg)

    assert len(alerts) == 1
    assert alerts[0].type == "beaconing"
    assert alerts[0].src == "10.0.0.42"
    assert alerts[0].evidence["cv"] < 0.05


def test_exfiltration_detection() -> None:
    cfg = {
        "detections": {
            "exfiltration": {
                "min_upload_bytes": 10 * 1024 * 1024,
                "min_out_in_ratio": 5.0,
                "work_start_hour": 8,
                "work_end_hour": 19,
            }
        }
    }
    # 03:00 UTC (off-hours) massive upload of 50 MB with minimal download
    off_hours_ts = 1700017200.0  # 2023-11-15 03:00:00 UTC
    rows = [
        _make_flow(
            flow_id="exf-1",
            start_ts=off_hours_ts,
            end_ts=off_hours_ts + 45.0,
            src_ip="10.0.0.55",
            dst_ip="203.0.113.200",
            dst_port=443,
            bytes_fwd=50 * 1024 * 1024,
            bytes_rev=2048,
            packets=35000,
        ),
        # Normal download-heavy flow
        _make_flow(
            flow_id="dl-1",
            start_ts=off_hours_ts + 10.0,
            end_ts=off_hours_ts + 20.0,
            src_ip="10.0.0.12",
            dst_ip="93.184.216.34",
            bytes_fwd=1500,
            bytes_rev=25 * 1024 * 1024,
        ),
    ]

    df = pd.DataFrame(rows, columns=FLOW_COLS)
    alerts = detect_exfiltration(df, PacketStore(), cfg)

    assert len(alerts) == 1
    assert alerts[0].type == "exfiltration"
    assert alerts[0].src == "10.0.0.55"
    assert alerts[0].evidence["off_hours"] is True
    assert alerts[0].evidence["rare_destination"] is True


def test_port_scan_horizontal_boundary_empty_and_single() -> None:
    cfg = {
        "port_scan": {
            "window_sec": 60,
            "horizontal_hosts": 2,
            "vertical_ports": 20,
            "min_failed_ratio": 1.0,
        }
    }
    rows = [
        _make_flow(
            flow_id=f"h-{i}",
            start_ts=1700002000.0 + i,
            end_ts=1700002000.5 + i,
            src_ip="10.0.0.77",
            dst_ip=f"10.0.0.{i + 1}",
            dst_port=22,
            packets=1,
            bytes_rev=0,
            tcp_flags="S",
        )
        for i in range(2)
    ]
    alerts = detect_port_scan(pd.DataFrame(rows, columns=FLOW_COLS), PacketStore(), cfg)
    assert len(alerts) == 1
    assert alerts[0].evidence["scan_type"] == "horizontal"
    assert alerts[0].evidence["distinct_hosts"] == 2
    assert alerts[0].evidence["failed_ratio"] == 1.0

    assert detect_port_scan(pd.DataFrame(columns=FLOW_COLS), PacketStore(), cfg) == []
    assert detect_port_scan(pd.DataFrame([rows[0]], columns=FLOW_COLS), PacketStore(), cfg) == []


def test_beaconing_boundary_whitelist_and_empty() -> None:
    cfg = {
        "beaconing": {
            "min_connections": 8,
            "max_cv": 0.2,
            "min_interval": 5,
            "max_interval": 3600,
            "whitelist": ["129.6.15.28", "123"],
        }
    }
    rows = []
    for i in range(8):
        ts = 1700003000.0 + i * 5.0 + (0.8 if i % 2 else -0.8)
        rows.append(
            _make_flow(
                flow_id=f"b-{i}",
                start_ts=ts,
                end_ts=ts + 0.2,
                src_ip="10.0.0.8",
                dst_ip="198.51.100.8",
                dst_port=443,
                bytes_fwd=100,
                bytes_rev=100,
            )
        )
    alerts = detect_beaconing(pd.DataFrame(rows, columns=FLOW_COLS), PacketStore(), cfg)
    assert len(alerts) == 1
    assert alerts[0].evidence["n_connections"] == 8
    assert alerts[0].evidence["mean_interval"] >= 5.0

    whitelist_rows = [
        _make_flow(
            flow_id=f"ntp-{i}",
            start_ts=1700004000.0 + i * 60,
            end_ts=1700004000.2 + i * 60,
            src_ip="10.0.0.20",
            dst_ip="129.6.15.28",
            dst_port=123,
            proto="UDP",
        )
        for i in range(8)
    ]
    assert detect_beaconing(
        pd.DataFrame(whitelist_rows, columns=FLOW_COLS), PacketStore(), cfg
    ) == []
    assert detect_beaconing(pd.DataFrame(columns=FLOW_COLS), PacketStore(), cfg) == []
    assert detect_beaconing(
        pd.DataFrame([whitelist_rows[0]], columns=FLOW_COLS), PacketStore(), cfg
    ) == []


def test_exfiltration_threshold_empty_single_and_normal_browsing() -> None:
    cfg = {
        "exfiltration": {
            "min_bytes": 50 * 1024 * 1024,
            "min_ratio": 10,
            "zscore": 3,
            "work_hours": {"start": 8, "end": 19},
        }
    }
    boundary_ts = 1700001000.0
    boundary = [
        _make_flow(
            flow_id="exfil-boundary",
            start_ts=boundary_ts,
            end_ts=boundary_ts + 60,
            src_ip="10.0.0.55",
            dst_ip="203.0.113.55",
            bytes_fwd=50 * 1024 * 1024,
            bytes_rev=5 * 1024 * 1024,
        )
    ]
    alerts = detect_exfiltration(pd.DataFrame(boundary, columns=FLOW_COLS), PacketStore(), cfg)
    assert len(alerts) == 1
    assert alerts[0].evidence["bytes_out"] == 50 * 1024 * 1024
    assert alerts[0].evidence["ratio"] == 10

    normal = [
        _make_flow(
            flow_id=f"browse-{i}",
            start_ts=boundary_ts + i * 10,
            end_ts=boundary_ts + i * 10 + 5,
            src_ip="10.0.0.12",
            dst_ip="93.184.216.34",
            bytes_fwd=1000,
            bytes_rev=5000,
        )
        for i in range(5)
    ]
    assert detect_exfiltration(
        pd.DataFrame(normal, columns=FLOW_COLS), PacketStore(), cfg
    ) == []
    assert detect_exfiltration(pd.DataFrame(columns=FLOW_COLS), PacketStore(), cfg) == []
    assert detect_exfiltration(
        pd.DataFrame([normal[0]], columns=FLOW_COLS), PacketStore(), cfg
    ) == []


def test_flow_alerts_end_to_end_manager_contract() -> None:
    candidate_modules = [
        "alerts.alert_manager",
        "alerts",
        "detections.alerts",
    ]
    manager = None
    for module_name in candidate_modules:
        try:
            module = importlib.import_module(module_name)
        except (ImportError, ModuleNotFoundError):
            continue
        for function_name in (
            "process_alerts",
            "manage_alerts",
            "deduplicate_and_sort",
            "add_alerts",
        ):
            if callable(getattr(module, function_name, None)):
                manager = getattr(module, function_name)
                break
        if manager is not None:
            break
    if manager is None:
        pytest.skip("Member 3 alert manager module is not present")

    alert = detect_exfiltration(
        pd.DataFrame(
            [
                _make_flow(
                    flow_id="e2e",
                    start_ts=1700017200.0,
                    end_ts=1700017260.0,
                    src_ip="10.0.0.55",
                    dst_ip="203.0.113.200",
                    bytes_fwd=50 * 1024 * 1024,
                    bytes_rev=100,
                )
            ],
            columns=FLOW_COLS,
        ),
        PacketStore(),
        {"exfiltration": {"min_bytes": 10 * 1024 * 1024, "min_ratio": 10}},
    )
    processed = manager(alert)
    assert isinstance(processed, list)