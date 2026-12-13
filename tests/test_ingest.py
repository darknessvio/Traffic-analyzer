"""Comprehensive pytest unit test suite for contracts and ingest/."""

from __future__ import annotations

import ipaddress
import queue
import struct
import sys
import threading
from pathlib import Path

import pandas as pd
import pytest
import yaml
from scapy.all import wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from contracts import (
    ARP_COLS,
    ARPRecord,
    Alert,
    DNS_COLS,
    DNSRecord,
    FLOW_COLS,
    PacketStore,
)
from ingest import live_capture, parse_netflow, parse_pcap, replay_pcap_live
from ingest.flows import FlowAggregator
from samples.generate_sample import generate_sample_pcap


def _ts_pkt(pkt, ts: float):
    pkt.time = ts
    return pkt


@pytest.fixture()
def base_cfg() -> dict:
    return {
        "internal_subnets": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
        "flows": {"active_timeout": 120.0, "idle_timeout": 30.0},
        "ingest": {"chunk_size": 5, "flush_interval": 0.1},
    }


def test_contracts_and_packet_store() -> None:
    dns_rec = DNSRecord(
        ts=100.0,
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        qname="example.com",
        qtype="A",
        rcode=0,
        resp_size=64,
    )
    arp_rec = ARPRecord(
        ts=101.0,
        op="request",
        sender_ip="192.168.1.10",
        sender_mac="aa:bb:cc:dd:ee:01",
        target_ip="192.168.1.1",
        target_mac="00:00:00:00:00:00",
    )

    store_a = PacketStore(dns=[dns_rec], arp=[arp_rec])
    assert list(store_a.dns.columns) == DNS_COLS
    assert list(store_a.arp.columns) == ARP_COLS
    assert len(store_a.dns) == 1
    assert len(store_a.arp) == 1

    store_b = PacketStore()
    store_b.append_dns([dns_rec])
    store_b.append_arp([arp_rec])
    store_a.merge(store_b)
    assert len(store_a.dns) == 2
    assert len(store_a.arp) == 2

    combined = PacketStore.concat([store_a, store_b])
    assert len(combined.dns) == 3
    assert len(combined.arp) == 3

    alert = Alert(
        id="a1",
        type="port_scan",
        severity="high",
        score=85.0,
        ts_start=100.0,
        ts_end=110.0,
        src="10.0.0.2",
        dst="10.0.0.5",
        related_flow_ids=["f1"],
    )
    assert alert.score == 85.0

    with pytest.raises(ValueError):
        Alert(
            id="bad",
            type="x",
            severity="invalid",  # type: ignore[arg-type]
            score=10,
            ts_start=1.0,
            ts_end=2.0,
            src="1.1.1.1",
            dst="2.2.2.2",
        )


def test_bidirectional_flow_merging(tmp_path: Path, base_cfg: dict) -> None:
    pcap_path = tmp_path / "bidir.pcap"
    t0 = 1000.0
    p1 = _ts_pkt(Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="S"), t0)
    p2 = _ts_pkt(Ether() / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=443, dport=50000, flags="SA") / Raw(b"synack"), t0 + 0.1)
    p3 = _ts_pkt(Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="PA") / Raw(b"hello_server"), t0 + 0.2)
    p4 = _ts_pkt(Ether() / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=443, dport=50000, flags="FA") / Raw(b"bye"), t0 + 0.3)

    wrpcap(str(pcap_path), [p1, p2, p3, p4])
    flows, _ = parse_pcap(str(pcap_path), base_cfg)

    assert list(flows.columns) == FLOW_COLS
    assert len(flows) == 1

    row = flows.iloc[0]
    assert row["src_ip"] == "192.168.1.10"
    assert row["dst_ip"] == "93.184.216.34"
    assert row["src_port"] == 50000
    assert row["dst_port"] == 443
    assert row["proto"] == "TCP"
    assert row["packets"] == 4
    assert row["bytes_fwd"] == len(p1) + len(p3)
    assert row["bytes_rev"] == len(p2) + len(p4)
    assert set(row["tcp_flags"]) == {"S", "A", "P", "F"}
    assert row["direction"] == "outbound"


def test_active_and_idle_timeout_splitting(tmp_path: Path) -> None:
    # 1. Active timeout splitting (active_timeout=5.0, idle_timeout=30.0)
    active_cfg = {"active_timeout": 5.0, "idle_timeout": 30.0}
    active_pcap = tmp_path / "active_split.pcap"
    pkts_active = [
        _ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=9999) / Raw(b"a"), 100.0),
        _ts_pkt(Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=9999, dport=1234) / Raw(b"b"), 103.0),
        # 106.0 - 100.0 = 6.0 > 5.0 -> triggers active timeout split
        _ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=9999) / Raw(b"c"), 106.0),
    ]
    wrpcap(str(active_pcap), pkts_active)
    flows_active, _ = parse_pcap(str(active_pcap), active_cfg)
    assert len(flows_active) == 2
    assert flows_active.iloc[0]["packets"] == 2
    assert flows_active.iloc[1]["packets"] == 1

    # 2. Idle timeout splitting (active_timeout=120.0, idle_timeout=4.0)
    idle_cfg = {"active_timeout": 120.0, "idle_timeout": 4.0}
    idle_pcap = tmp_path / "idle_split.pcap"
    pkts_idle = [
        _ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=8888) / Raw(b"1"), 200.0),
        _ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=8888) / Raw(b"2"), 202.0),
        # 207.0 - 202.0 = 5.0 > 4.0 -> triggers idle timeout split
        _ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=8888) / Raw(b"3"), 207.0),
    ]
    wrpcap(str(idle_pcap), pkts_idle)
    flows_idle, _ = parse_pcap(str(idle_pcap), idle_cfg)
    assert len(flows_idle) == 2
    assert flows_idle.iloc[0]["packets"] == 2
    assert flows_idle.iloc[1]["packets"] == 1


def test_direction_classification(tmp_path: Path, base_cfg: dict) -> None:
    pcap_path = tmp_path / "directions.pcap"
    pkts = [
        _ts_pkt(Ether() / IP(src="192.168.1.5", dst="10.1.2.3") / UDP(sport=1000, dport=53), 10.0),
        _ts_pkt(Ether() / IP(src="192.168.1.5", dst="8.8.8.8") / UDP(sport=1001, dport=53), 11.0),
        _ts_pkt(Ether() / IP(src="203.0.113.9", dst="172.16.0.10") / TCP(sport=40000, dport=443), 12.0),
        _ts_pkt(Ether() / IP(src="198.51.100.1", dst="203.0.113.2") / UDP(sport=2000, dport=80), 13.0),
        _ts_pkt(Ether() / IPv6(src="fc00::1", dst="fc00::2") / UDP(sport=3000, dport=3001), 14.0),
        _ts_pkt(Ether() / IPv6(src="fc00::1", dst="2001:4860:4860::8888") / UDP(sport=3002, dport=53), 15.0),
    ]
    wrpcap(str(pcap_path), pkts)
    flows, _ = parse_pcap(str(pcap_path), base_cfg)

    by_pair = {(r["src_ip"], r["dst_ip"]): r["direction"] for _, r in flows.iterrows()}
    assert by_pair[("192.168.1.5", "10.1.2.3")] == "internal"
    assert by_pair[("192.168.1.5", "8.8.8.8")] == "outbound"
    assert by_pair[("203.0.113.9", "172.16.0.10")] == "inbound"
    assert by_pair[("198.51.100.1", "203.0.113.2")] == "external"
    assert by_pair[("fc00::1", "fc00::2")] == "internal"
    assert by_pair[("fc00::1", "2001:4860:4860::8888")] == "outbound"


def test_dns_and_arp_extraction(tmp_path: Path, base_cfg: dict) -> None:
    pcap_path = tmp_path / "dns_arp.pcap"
    t0 = 500.0
    dns_q = _ts_pkt(
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=54321, dport=53)
        / DNS(id=1, rd=1, qd=DNSQR(qname="openai.com", qtype=1)),
        t0,
    )
    dns_r = _ts_pkt(
        Ether()
        / IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=54321)
        / DNS(
            id=1,
            qr=1,
            rcode=0,
            qd=DNSQR(qname="openai.com", qtype=1),
            an=DNSRR(rrname="openai.com", type=1, rdata="104.18.32.47"),
        ),
        t0 + 0.05,
    )
    dns_nx = _ts_pkt(
        Ether()
        / IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=54322)
        / DNS(id=2, qr=1, rcode=3, qd=DNSQR(qname="nonexistent.invalid", qtype=28)),
        t0 + 0.1,
    )
    arp_req = _ts_pkt(
        Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, psrc="192.168.1.10", hwsrc="aa:bb:cc:dd:ee:01", pdst="192.168.1.1"),
        t0 + 0.2,
    )
    arp_rep = _ts_pkt(
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:01")
        / ARP(
            op=2,
            psrc="192.168.1.1",
            hwsrc="00:11:22:33:44:55",
            pdst="192.168.1.10",
            hwdst="aa:bb:cc:dd:ee:01",
        ),
        t0 + 0.25,
    )

    wrpcap(str(pcap_path), [dns_q, dns_r, dns_nx, arp_req, arp_rep])
    flows, store = parse_pcap(str(pcap_path), base_cfg)

    assert len(flows) == 2  # Two DNS UDP flows (ARP has no IP layer)
    assert list(store.dns.columns) == DNS_COLS
    assert list(store.arp.columns) == ARP_COLS
    assert len(store.dns) == 3
    assert len(store.arp) == 2

    assert store.dns.iloc[0]["qname"] == "openai.com"
    assert store.dns.iloc[0]["qtype"] == "A"
    assert store.dns.iloc[0]["resp_size"] == 0
    assert store.dns.iloc[1]["rcode"] == 0
    assert store.dns.iloc[1]["resp_size"] > 0
    assert store.dns.iloc[2]["qtype"] == "AAAA"
    assert store.dns.iloc[2]["rcode"] == 3

    assert store.arp.iloc[0]["op"] == "request"
    assert store.arp.iloc[0]["sender_ip"] == "192.168.1.10"
    assert store.arp.iloc[1]["op"] == "reply"
    assert store.arp.iloc[1]["sender_mac"] == "00:11:22:33:44:55"


def test_malformed_and_ipv6_fragment_resilience(tmp_path: Path, base_cfg: dict) -> None:
    agg = FlowAggregator(base_cfg)

    assert agg.add_packet(None) is False
    assert agg.add_packet(_ts_pkt(Ether() / Raw(b"not-ip"), 10.0)) is False
    assert agg.add_packet(_ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2), -1.0)) is False
    assert agg.add_packet(_ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2), float("nan"))) is False

    # IPv6 first fragment + subsequent fragment (no UDP header in second fragment)
    frag1 = _ts_pkt(
        Ether()
        / IPv6(src="fc00::10", dst="fc00::20")
        / IPv6ExtHdrFragment(nh=17, offset=0, m=1, id=77)
        / UDP(sport=4444, dport=5555)
        / Raw(b"part1"),
        20.0,
    )
    frag2 = _ts_pkt(
        Ether()
        / IPv6(src="fc00::10", dst="fc00::20")
        / IPv6ExtHdrFragment(nh=17, offset=2, m=0, id=77)
        / Raw(b"part2"),
        20.1,
    )
    assert agg.add_packet(frag1) is True
    assert agg.add_packet(frag2) is True

    df = agg.flush_all()
    assert len(df) == 2
    assert set(df["proto"]) == {"UDP"}

    # Truncated PCAP tail after a valid packet should not crash parse_pcap
    corrupt_pcap = tmp_path / "corrupt.pcap"
    valid_pkt = _ts_pkt(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=123, dport=80, flags="S"), 50.0)
    wrpcap(str(corrupt_pcap), [valid_pkt])
    with corrupt_pcap.open("ab") as fh:
        fh.write(b"\xff\x00\x00\x00\x10\x00\x00\x00\x99")

    parsed_flows, _ = parse_pcap(str(corrupt_pcap), base_cfg)
    assert len(parsed_flows) == 1


def test_netflow_csv_and_binary_v5(tmp_path: Path, base_cfg: dict) -> None:
    # 1. nfdump CSV export
    csv_path = tmp_path / "nfdump.csv"
    csv_path.write_text(
        "ts,te,sa,da,sp,dp,pr,flg,ipkt,ibyt,opkt,obyt\n"
        "2026-12-12 10:00:00,2026-12-12 10:00:05,192.168.1.10,8.8.8.8,51234,443,TCP,.AP.SF,10,1500,8,4200\n"
        "1700000100.5,1700000101.0,198.51.100.5,203.0.113.9,123,123,UDP,......,2,152,0,0\n"
        "Summary,total flows: 2\n",
        encoding="utf-8",
    )
    csv_flows = parse_netflow(str(csv_path), base_cfg)
    assert list(csv_flows.columns) == FLOW_COLS
    assert len(csv_flows) == 2
    assert csv_flows.iloc[0]["proto"] == "TCP"
    assert csv_flows.iloc[0]["tcp_flags"] == "APSF"
    assert csv_flows.iloc[0]["bytes_fwd"] == 1500
    assert csv_flows.iloc[0]["bytes_rev"] == 4200
    assert csv_flows.iloc[0]["packets"] == 18
    assert csv_flows.iloc[0]["direction"] == "outbound"
    assert csv_flows.iloc[1]["direction"] == "external"

    # 2. Binary NetFlow v5 (24-byte header + two 48-byte records)
    nf5_path = tmp_path / "netflow_v5.bin"
    sys_uptime = 100_000  # ms
    unix_secs = 1_700_000_000
    unix_nsecs = 500_000_000
    header = struct.pack(
        "!HHIIIIBBH",
        5,  # version
        2,  # count
        sys_uptime,
        unix_secs,
        unix_nsecs,
        1,  # flow_sequence
        0,  # engine_type
        0,  # engine_id
        0,  # sampling_interval
    )
    rec1 = struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH",
        ipaddress.IPv4Address("192.168.1.50").packed,
        ipaddress.IPv4Address("10.0.0.10").packed,
        ipaddress.IPv4Address("192.168.1.1").packed,
        1,
        2,
        12,  # dPkts
        2400,  # dOctets
        95_000,  # first (ms)
        99_000,  # last (ms)
        54321,
        22,
        0,
        0x12,  # SYN + ACK
        6,  # TCP
        0,
        0,
        0,
        24,
        8,
        0,
    )
    rec2 = struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH",
        ipaddress.IPv4Address("203.0.113.77").packed,
        ipaddress.IPv4Address("172.16.1.5").packed,
        ipaddress.IPv4Address("172.16.0.1").packed,
        3,
        4,
        3,  # dPkts
        210,  # dOctets
        98_000,
        98_500,
        55555,
        53,
        0,
        0,
        17,  # UDP
        0,
        0,
        0,
        24,
        16,
        0,
    )
    nf5_path.write_bytes(header + rec1 + rec2)

    bin_flows = parse_netflow(str(nf5_path), base_cfg)
    assert list(bin_flows.columns) == FLOW_COLS
    assert len(bin_flows) == 2

    assert bin_flows.iloc[0]["src_ip"] == "192.168.1.50"
    assert bin_flows.iloc[0]["dst_ip"] == "10.0.0.10"
    assert bin_flows.iloc[0]["proto"] == "TCP"
    assert set(bin_flows.iloc[0]["tcp_flags"]) == {"S", "A"}
    assert bin_flows.iloc[0]["bytes_fwd"] == 2400
    assert bin_flows.iloc[0]["packets"] == 12
    assert bin_flows.iloc[0]["direction"] == "internal"
    assert bin_flows.iloc[0]["start_ts"] == pytest.approx(1_700_000_000.5 - 5.0)
    assert bin_flows.iloc[0]["end_ts"] == pytest.approx(1_700_000_000.5 - 1.0)

    assert bin_flows.iloc[1]["proto"] == "UDP"
    assert bin_flows.iloc[1]["direction"] == "inbound"


def test_live_capture_and_replay_queue(tmp_path: Path, base_cfg: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Replay PCAP live into out_queue
    pcap_path = tmp_path / "replay.pcap"
    t0 = 1700000000.0
    pkts = [
        _ts_pkt(Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=4000, dport=53) / DNS(rd=1, qd=DNSQR(qname="a.com")), t0),
        _ts_pkt(Ether() / IP(src="8.8.8.8", dst="192.168.1.10") / UDP(sport=53, dport=4000) / DNS(qr=1, rcode=0, qd=DNSQR(qname="a.com")), t0 + 0.1),
        _ts_pkt(Ether() / ARP(op=1, psrc="192.168.1.10", hwsrc="aa:bb:cc:dd:ee:01", pdst="192.168.1.1"), t0 + 1.0),
    ]
    wrpcap(str(pcap_path), pkts)

    replay_q: queue.Queue = queue.Queue()
    replay_pcap_live(str(pcap_path), base_cfg, replay_q, speed=0.0)

    batches = []
    while not replay_q.empty():
        batches.append(replay_q.get_nowait())

    assert len(batches) >= 1
    total_flows = pd.concat([f for f, _ in batches if not f.empty], ignore_index=True)
    total_store = PacketStore.concat([s for _, s in batches])
    assert len(total_flows) == 1
    assert len(total_store.dns) == 2
    assert len(total_store.arp) == 1

    # 2. Mocked live_capture with scapy.all.sniff
    def fake_sniff(**kwargs):
        prn = kwargs["prn"]
        for p in pkts:
            prn(p)

    monkeypatch.setattr("scapy.all.sniff", fake_sniff)

    live_q: queue.Queue = queue.Queue()
    stop_evt = threading.Event()
    thread = live_capture("lo", duration=1, cfg=base_cfg, out_queue=live_q, stop_event=stop_evt)
    assert thread.daemon is True
    thread.join(timeout=3.0)
    assert not thread.is_alive()

    live_batches = []
    while not live_q.empty():
        live_batches.append(live_q.get_nowait())

    assert len(live_batches) >= 1
    live_flows = pd.concat([f for f, _ in live_batches if not f.empty], ignore_index=True)
    live_store = PacketStore.concat([s for _, s in live_batches])
    assert len(live_flows) == 1
    assert len(live_store.dns) == 2
    assert len(live_store.arp) == 1


def test_sample_generator_and_config(tmp_path: Path) -> None:
    cfg_path = ROOT_DIR / "config" / "config.yaml"
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))

    sample_pcap = generate_sample_pcap(tmp_path / "normal_traffic.pcap")
    assert sample_pcap.is_file()

    flows, store = parse_pcap(str(sample_pcap), cfg)
    assert list(flows.columns) == FLOW_COLS
    assert len(flows) >= 6
    assert {"internal", "outbound", "inbound"}.issubset(set(flows["direction"]))
    assert len(store.dns) == 6
    assert len(store.arp) == 4
