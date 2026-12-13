"""Generate a realistic normal-traffic sample PCAP for testing and demos."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import wrpcap
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

DEFAULT_OUTPUT_PATH = Path(__file__).resolve().parent / "normal_traffic.pcap"


def _with_ts(pkt: Any, ts: float) -> Any:
    pkt.time = ts
    return pkt


def _build_tcp_session(
    base_ts: float,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    src_mac: str,
    dst_mac: str,
    req_payload: bytes,
    resp_payload: bytes,
) -> list[Any]:
    """Build a realistic 5-packet bidirectional TCP session."""
    pkts: list[Any] = [
        _with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags="S", seq=1000),
            base_ts,
        ),
        _with_ts(
            Ether(src=dst_mac, dst=src_mac)
            / IP(src=dst_ip, dst=src_ip)
            / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001),
            base_ts + 0.02,
        ),
        _with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001),
            base_ts + 0.03,
        ),
        _with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=2001)
            / Raw(load=req_payload),
            base_ts + 0.05,
        ),
        _with_ts(
            Ether(src=dst_mac, dst=src_mac)
            / IP(src=dst_ip, dst=src_ip)
            / TCP(sport=dport, dport=sport, flags="PA", seq=2001, ack=1001 + len(req_payload))
            / Raw(load=resp_payload),
            base_ts + 0.12,
        ),
        _with_ts(
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(
                sport=sport,
                dport=dport,
                flags="FA",
                seq=1001 + len(req_payload),
                ack=2001 + len(resp_payload),
            ),
            base_ts + 0.20,
        ),
    ]
    return pkts


def generate_sample_pcap(output_path: str | Path = DEFAULT_OUTPUT_PATH) -> Path:
    """Create a realistic normal-traffic ``.pcap`` file and return its path."""
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    base_ts = 1700000000.0
    gw_mac = "00:11:22:33:44:01"
    ws1_mac = "aa:bb:cc:dd:ee:10"
    ws2_mac = "aa:bb:cc:dd:ee:20"
    srv_mac = "aa:bb:cc:dd:ee:99"

    packets: list[Any] = []

    # 1. Normal ARP resolution on the local LAN
    packets.append(
        _with_ts(
            Ether(src=ws1_mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op="who-has", psrc="192.168.1.10", hwsrc=ws1_mac, pdst="192.168.1.1"),
            base_ts + 0.1,
        )
    )
    packets.append(
        _with_ts(
            Ether(src=gw_mac, dst=ws1_mac)
            / ARP(
                op="is-at",
                psrc="192.168.1.1",
                hwsrc=gw_mac,
                pdst="192.168.1.10",
                hwdst=ws1_mac,
            ),
            base_ts + 0.11,
        )
    )
    packets.append(
        _with_ts(
            Ether(src=ws2_mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op="who-has", psrc="192.168.1.20", hwsrc=ws2_mac, pdst="192.168.1.10"),
            base_ts + 0.2,
        )
    )
    packets.append(
        _with_ts(
            Ether(src=ws1_mac, dst=ws2_mac)
            / ARP(
                op="is-at",
                psrc="192.168.1.10",
                hwsrc=ws1_mac,
                pdst="192.168.1.20",
                hwdst=ws2_mac,
            ),
            base_ts + 0.21,
        )
    )

    # 2. Normal DNS lookups (outbound to 8.8.8.8)
    dns_domains = [
        ("github.com", "140.82.121.4", 1, 53001),
        ("pypi.org", "151.101.0.223", 1, 53002),
        ("wikipedia.org", "2620:0:861:ed1a::1", 28, 53003),
    ]
    for idx, (domain, answer_ip, qtype, sport) in enumerate(dns_domains):
        t = base_ts + 1.0 + idx * 0.5
        packets.append(
            _with_ts(
                Ether(src=ws1_mac, dst=gw_mac)
                / IP(src="192.168.1.10", dst="8.8.8.8")
                / UDP(sport=sport, dport=53)
                / DNS(id=100 + idx, rd=1, qd=DNSQR(qname=domain, qtype=qtype)),
                t,
            )
        )
        packets.append(
            _with_ts(
                Ether(src=gw_mac, dst=ws1_mac)
                / IP(src="8.8.8.8", dst="192.168.1.10")
                / UDP(sport=53, dport=sport)
                / DNS(
                    id=100 + idx,
                    qr=1,
                    aa=0,
                    rd=1,
                    ra=1,
                    rcode=0,
                    qd=DNSQR(qname=domain, qtype=qtype),
                    an=DNSRR(rrname=domain, type=qtype, ttl=300, rdata=answer_ip),
                ),
                t + 0.03,
            )
        )

    # 3. Outbound HTTPS/HTTP browsing sessions
    packets.extend(
        _build_tcp_session(
            base_ts=base_ts + 3.0,
            src_ip="192.168.1.10",
            dst_ip="140.82.121.4",
            sport=49152,
            dport=443,
            src_mac=ws1_mac,
            dst_mac=gw_mac,
            req_payload=b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n",
            resp_payload=b"HTTP/1.1 200 OK\r\nContent-Length: 512\r\n\r\n" + b"x" * 256,
        )
    )
    packets.extend(
        _build_tcp_session(
            base_ts=base_ts + 4.0,
            src_ip="192.168.1.20",
            dst_ip="151.101.0.223",
            sport=49200,
            dport=80,
            src_mac=ws2_mac,
            dst_mac=gw_mac,
            req_payload=b"GET /simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
            resp_payload=b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + b"y" * 180,
        )
    )

    # 4. Internal workstation -> internal server SSH traffic
    packets.extend(
        _build_tcp_session(
            base_ts=base_ts + 5.5,
            src_ip="192.168.1.10",
            dst_ip="10.0.0.5",
            sport=51000,
            dport=22,
            src_mac=ws1_mac,
            dst_mac=srv_mac,
            req_payload=b"SSH-2.0-OpenSSH_9.6\r\n",
            resp_payload=b"SSH-2.0-OpenSSH_9.6\r\n" + b"\x00" * 64,
        )
    )

    # 5. Inbound HTTPS request to internal DMZ host
    packets.extend(
        _build_tcp_session(
            base_ts=base_ts + 7.0,
            src_ip="203.0.113.50",
            dst_ip="172.16.10.20",
            sport=55000,
            dport=443,
            src_mac=gw_mac,
            dst_mac=srv_mac,
            req_payload=b"\x16\x03\x01\x00\x40ClientHello",
            resp_payload=b"\x16\x03\x03\x00\x80ServerHello" + b"\x00" * 96,
        )
    )

    # 6. Outbound NTP UDP exchange
    packets.append(
        _with_ts(
            Ether(src=ws2_mac, dst=gw_mac)
            / IP(src="192.168.1.20", dst="129.6.15.28")
            / UDP(sport=123, dport=123)
            / Raw(load=b"\x1b" + b"\x00" * 47),
            base_ts + 8.0,
        )
    )
    packets.append(
        _with_ts(
            Ether(src=gw_mac, dst=ws2_mac)
            / IP(src="129.6.15.28", dst="192.168.1.20")
            / UDP(sport=123, dport=123)
            / Raw(load=b"\x1c" + b"\x00" * 47),
            base_ts + 8.04,
        )
    )

    packets.sort(key=lambda p: float(p.time))
    wrpcap(str(out_path), packets)
    return out_path


if __name__ == "__main__":
    written = generate_sample_pcap()
    print(f"Generated sample PCAP at: {written}")
