from __future__ import annotations

import ast
import importlib.util
import inspect
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from contracts import Alert, PacketStore, VALID_SEVERITIES


def _load_module(relative_path: str, module_name: str):
    path = ROOT_DIR / relative_path
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _detector_signature(module: Any) -> str:
    assert hasattr(module, "detect"), f"{module.__name__} does not expose detect"
    signature = inspect.signature(module.detect)
    return str(signature)


@pytest.mark.parametrize(
    ("relative_path", "module_name"),
    [
        ("detections/packet/dns_tunnel.py", "dns_tunnel"),
        ("detections/packet/arp_spoof.py", "arp_spoof"),
    ],
)
def test_packet_detectors_expose_contract_signature(relative_path: str, module_name: str) -> None:
    module = _load_module(relative_path, module_name)
    assert module is not None, f"missing packet detector: {relative_path}"
    parameters = list(inspect.signature(module.detect).parameters)
    assert parameters == ["flows", "packets", "cfg"]
    assert str(inspect.signature(module.detect).return_annotation).endswith("list[Alert]")


@pytest.mark.parametrize(
    ("relative_path", "module_name"),
    [
        ("detections/packet/dns_tunnel.py", "dns_tunnel"),
        ("detections/packet/arp_spoof.py", "arp_spoof"),
    ],
)
def test_packet_detectors_handle_empty_and_missing_optional_columns(
    relative_path: str, module_name: str
) -> None:
    module = _load_module(relative_path, module_name)
    assert module is not None, f"missing packet detector: {relative_path}"
    cfg = yaml.safe_load((ROOT_DIR / "config" / "config.yaml").read_text(encoding="utf-8"))
    assert module.detect(pd.DataFrame(), PacketStore(), cfg) == []
    assert module.detect(pd.DataFrame({"start_ts": [1.0]}), PacketStore(), cfg) == []


def test_alert_contract_and_unique_ids() -> None:
    alerts = [
        Alert(
            id="alert-1",
            type="port_scan",
            severity="high",
            score=75,
            ts_start=1.0,
            ts_end=2.0,
            src="10.0.0.1",
            dst="10.0.0.2",
            evidence={"count": 20},
            description="scan",
            related_flow_ids=["f1"],
        ),
        Alert(
            id="alert-2",
            type="beaconing",
            severity="med",
            score=55,
            ts_start=3.0,
            ts_end=4.0,
            src="10.0.0.1",
            dst="203.0.113.4",
        ),
    ]

    assert len({alert.id for alert in alerts}) == len(alerts)
    for alert in alerts:
        assert alert.severity in VALID_SEVERITIES
        assert isinstance(alert.score, (int, float)) and 0 <= alert.score <= 100
        assert isinstance(alert.evidence, dict)
        assert isinstance(alert.related_flow_ids, list)


def test_alert_manager_exists() -> None:
    assert (ROOT_DIR / "alerts" / "alert_manager.py").is_file()


def test_config_loads_and_lists_flow_keys() -> None:
    cfg = yaml.safe_load((ROOT_DIR / "config" / "config.yaml").read_text(encoding="utf-8"))
    assert isinstance(cfg, dict)
    detections = cfg.get("detections", {})
    assert isinstance(detections, dict)

    for detector_name in ("port_scan", "beaconing", "exfiltration"):
        assert detector_name in detections, f"missing config section: detections.{detector_name}"


@pytest.mark.parametrize(
    "relative_path",
    [
        "detections/packet/dns_tunnel.py",
        "detections/packet/arp_spoof.py",
    ],
)
def test_packet_detector_has_no_literal_numeric_thresholds(relative_path: str) -> None:
    path = ROOT_DIR / relative_path
    assert path.is_file(), f"missing packet detector: {relative_path}"

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    direct_threshold_comparisons: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        if not any(
            isinstance(side, ast.Constant)
            and isinstance(side.value, (int, float))
            and not isinstance(side.value, bool)
            for side in (*node.comparators, node.left)
        ):
            continue
        text = ast.unparse(node)
        if text.startswith("score ") or text.startswith("len(") or text.startswith("rcodes "):
            continue
        direct_threshold_comparisons.append(text)
    assert direct_threshold_comparisons == [], (
        f"{relative_path} contains direct numeric threshold comparisons: "
        f"{direct_threshold_comparisons}"
    )


def test_packet_detectors_positive_and_empty() -> None:
    dns_module = _load_module("detections/packet/dns_tunnel.py", "dns_tunnel")
    arp_module = _load_module("detections/packet/arp_spoof.py", "arp_spoof")
    assert dns_module is not None
    assert arp_module is not None

    dns_rows = []
    for i in range(20):
        dns_rows.append({
            "ts": 1700000000.0 + i,
            "src_ip": "10.0.0.5",
            "dst_ip": "8.8.8.8",
            "qname": f"{'aabbccddeeff1234567890'*4}.{i}.example",
            "qtype": "TXT",
            "rcode": 3,
            "resp_size": 0,
        })
    dns = pd.DataFrame(dns_rows)
    dns_alerts = dns_module.detect(
        pd.DataFrame(),
        PacketStore(dns=dns),
        {"detections": {"dns_tunnel": {
            "min_queries": 20,
            "max_qname_length": 60,
            "min_entropy": 3.5,
            "nxdomain_ratio": 0.5,
            "window_seconds": 300,
        }}},
    )
    assert len(dns_alerts) == 1
    assert dns_alerts[0].type == "dns_tunnel"

    arp = pd.DataFrame([
        {
            "ts": 1700001000.0,
            "op": "reply",
            "sender_ip": "10.0.0.1",
            "sender_mac": "aa:bb:cc:dd:ee:01",
            "target_ip": "10.0.0.10",
            "target_mac": "00:00:00:00:00:00",
        },
        {
            "ts": 1700001001.0,
            "op": "reply",
            "sender_ip": "10.0.0.1",
            "sender_mac": "aa:bb:cc:dd:ee:02",
            "target_ip": "10.0.0.10",
            "target_mac": "00:00:00:00:00:00",
        },
    ])
    arp_alerts = arp_module.detect(
        pd.DataFrame(),
        PacketStore(arp=arp),
        {"detections": {"arp_spoof": {"min_mac_claims": 2, "window_seconds": 300}}},
    )
    assert len(arp_alerts) == 1
    assert arp_alerts[0].type == "arp_spoof"


def test_alert_manager_deduplicates_sorts_and_accepts_flow_alert() -> None:
    from alerts.alert_manager import process_alerts

    first = Alert(
        id="same",
        type="port_scan",
        severity="high",
        score=75,
        ts_start=20.0,
        ts_end=25.0,
        src="10.0.0.1",
        dst="10.0.0.2",
    )
    duplicate = Alert(
        id="same",
        type="port_scan",
        severity="critical",
        score=90,
        ts_start=20.0,
        ts_end=25.0,
        src="10.0.0.1",
        dst="10.0.0.2",
    )
    later = Alert(
        id="beacon",
        type="beaconing",
        severity="med",
        score=55,
        ts_start=30.0,
        ts_end=31.0,
        src="10.0.0.3",
        dst="198.51.100.3:443",
    )
    processed = process_alerts([first, duplicate, later])
    assert [alert.id for alert in processed] == ["beacon", "same"]
    assert processed[1].score == 90
