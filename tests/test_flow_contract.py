from __future__ import annotations

import sys
from numbers import Real
from pathlib import Path

import pandas as pd
import pytest
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, ARP, wrpcap

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from contracts import ARP_COLS, DNS_COLS, FLOW_COLS
from ingest import parse_netflow, parse_pcap
from ingest.flows import clean_flows_df


CONTRACT_FLOW_COLUMNS = [
    "start_ts",
    "end_ts",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "bytes_fwd",
    "bytes_rev",
    "packets",
    "tcp_flags",
    "direction",
]


def _timestamp_packet(timestamp: float, src: str, dst: str, dport: int, tcp: bool = True):
    pkt = Ether() / IP(src=src, dst=dst)
    if tcp:
        pkt = pkt / TCP(sport=40000, dport=dport, flags="S")
    else:
        pkt = pkt / UDP(sport=40000, dport=dport)
    pkt.time = timestamp
    return pkt


@pytest.fixture()
def synthetic_pcap(tmp_path: Path) -> Path:
    path = tmp_path / "flow_contract.pcap"
    packets = [
        _timestamp_packet(100.0, "10.0.0.1", "8.8.8.8", 443),
        _timestamp_packet(100.1, "10.0.0.1", "8.8.8.8", 443),
        _timestamp_packet(101.0, "10.0.0.2", "1.1.1.1", 53, tcp=False),
    ]
    wrpcap(str(path), packets)
    return path


def _assert_flow_contract(flows: pd.DataFrame) -> None:
    assert isinstance(flows, pd.DataFrame)
    for column in CONTRACT_FLOW_COLUMNS:
        assert column in flows.columns, f"missing flow contract column: {column}"
    assert set(FLOW_COLS).issubset(set(flows.columns))

    if flows.empty:
        assert list(flows.columns) == FLOW_COLS
        return

    assert pd.to_numeric(flows["start_ts"], errors="coerce").notna().all()
    assert pd.to_numeric(flows["end_ts"], errors="coerce").notna().all()
    assert flows["src_ip"].map(lambda value: isinstance(value, str)).all()
    assert flows["dst_ip"].map(lambda value: isinstance(value, str)).all()

    for column in ("src_port", "dst_port", "bytes_fwd", "bytes_rev", "packets"):
        assert pd.to_numeric(flows[column], errors="coerce").notna().all()
        assert flows[column].map(lambda value: isinstance(value, (int, float)) and not isinstance(value, bool)).all()

    assert flows["start_ts"].notna().all() and flows["end_ts"].notna().all()
    assert flows["src_ip"].notna().all() and flows["dst_ip"].notna().all()
    assert (flows["start_ts"] <= flows["end_ts"]).all()
    assert (flows["bytes_fwd"] >= 0).all() and (flows["bytes_rev"] >= 0).all()
    assert (flows["packets"] >= 1).all()

    assert set(flows["direction"]).issubset(
        {"internal", "outbound", "inbound", "external"}
    )
    for value in flows["tcp_flags"]:
        assert isinstance(value, (int, str))
        if isinstance(value, int):
            assert value >= 0
        else:
            assert set(str(value).upper()).issubset(set("FSRPAUECN"))


def test_pcap_flow_contract(synthetic_pcap: Path) -> None:
    flows, store = parse_pcap(str(synthetic_pcap), {})
    _assert_flow_contract(flows)
    assert len(flows) == 2
    assert flows["packets"].sum() == 3


def test_netflow_schema_and_csv_contract(tmp_path: Path) -> None:
    csv_path = tmp_path / "flows.csv"
    csv_path.write_text(
        "ts,te,sa,da,sp,dp,pr,flg,ipkt,ibyt,obyt\n"
        "1700000000,1700000001,10.0.0.1,8.8.8.8,40000,443,TCP,.S.,2,100,0\n",
        encoding="utf-8",
    )
    flows = parse_netflow(str(csv_path), {})
    _assert_flow_contract(flows)
    assert list(flows.columns) == FLOW_COLS


def test_pcap_aggregates_5_tuple_and_not_packets(synthetic_pcap: Path) -> None:
    flows, _ = parse_pcap(str(synthetic_pcap), {})
    assert len(flows) == 2
    rows = flows[
        (flows["src_ip"] == "10.0.0.1")
        & (flows["dst_ip"] == "8.8.8.8")
        & (flows["src_port"] == 40000)
        & (flows["dst_port"] == 443)
    ]
    assert len(rows) == 1
    assert int(rows.iloc[0]["packets"]) == 2


def test_clean_flows_rejects_missing_contract_columns() -> None:
    with pytest.raises(ValueError):
        clean_flows_df(pd.DataFrame({"start_ts": [1.0]}))


def test_packet_records_match_dns_arp_contract(tmp_path: Path) -> None:
    pcap_path = tmp_path / "packets.pcap"
    dns_query = Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=53000, dport=53) / DNS(
        qr=0,
        qd=DNSQR(qname="example.com", qtype=1),
    )
    dns_query.time = 200.0
    arp_reply = Ether() / ARP(
        op=2,
        psrc="10.0.0.1",
        hwsrc="aa:bb:cc:dd:ee:01",
        pdst="10.0.0.254",
        hwdst="aa:bb:cc:dd:ee:02",
    )
    arp_reply.time = 200.1
    wrpcap(str(pcap_path), [dns_query, arp_reply])

    _, store = parse_pcap(str(pcap_path), {})

    assert list(store.dns.columns) == DNS_COLS
    assert list(store.arp.columns) == ARP_COLS
    assert len(store.dns) == 1
    assert len(store.arp) == 1

    dns = store.dns.iloc[0]
    assert isinstance(dns["ts"], Real)
    assert all(isinstance(dns[column], str) for column in ("src_ip", "dst_ip", "qname", "qtype"))
    assert isinstance(dns["rcode"], Real)
    assert isinstance(dns["resp_size"], Real)

    arp = store.arp.iloc[0]
    assert isinstance(arp["ts"], Real)
    assert arp["op"] in {"request", "reply"}
    assert all(
        isinstance(arp[column], str)
        for column in ("sender_ip", "sender_mac", "target_ip", "target_mac")
    )
