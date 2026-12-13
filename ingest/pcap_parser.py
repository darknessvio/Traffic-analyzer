"""Memory-safe streaming PCAP parser with chunked flow flushing and DNS/ARP extraction."""

from __future__ import annotations

import ipaddress
import logging
from pathlib import Path
from typing import Any, Mapping

import pandas as pd
from scapy.all import PcapReader
from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

from contracts import (
    ARPRecord,
    DNSRecord,
    FLOW_COLS,
    PacketStore,
    empty_flows_df,
)
from ingest.flows import (
    DEFAULT_CHUNK_SIZE,
    FlowAggregator,
    clean_flows_df,
    get_cfg_value,
    parse_valid_ts,
)

logger = logging.getLogger(__name__)

_DNS_QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}


def _extract_ip_pair(pkt: Any) -> tuple[str, str] | None:
    """Extract validated (src_ip, dst_ip) strings from IPv4 or IPv6 layer."""
    try:
        if IP in pkt:
            src_raw = pkt[IP].src
            dst_raw = pkt[IP].dst
        elif IPv6 in pkt:
            src_raw = pkt[IPv6].src
            dst_raw = pkt[IPv6].dst
        else:
            return None
        return (
            str(ipaddress.ip_address(str(src_raw))),
            str(ipaddress.ip_address(str(dst_raw))),
        )
    except Exception:
        return None


def _decode_dns_name(raw_name: Any) -> str:
    """Decode a Scapy DNS qname/rrname into a clean string without trailing dot."""
    if raw_name is None:
        return ""
    if isinstance(raw_name, bytes):
        text = raw_name.decode("utf-8", errors="replace")
    else:
        text = str(raw_name)
    if text == ".":
        return "."
    return text.rstrip(".")


def extract_dns_record(pkt: Any) -> DNSRecord | None:
    """Extract a ``DNSRecord`` from a Scapy packet, or return None if invalid/absent."""
    if pkt is None or DNS not in pkt:
        return None

    try:
        ts = parse_valid_ts(getattr(pkt, "time", None))
        if ts is None:
            return None

        ip_pair = _extract_ip_pair(pkt)
        if ip_pair is None:
            return None
        src_ip, dst_ip = ip_pair

        dns = pkt[DNS]
        qd = getattr(dns, "qd", None)
        an = getattr(dns, "an", None)

        if qd is not None:
            qname = _decode_dns_name(getattr(qd, "qname", b""))
            qtype_num = getattr(qd, "qtype", 0)
        elif an is not None:
            qname = _decode_dns_name(getattr(an, "rrname", b""))
            qtype_num = getattr(an, "type", 0)
        else:
            qname = ""
            qtype_num = 0

        try:
            qtype = _DNS_QTYPE_MAP.get(int(qtype_num), str(qtype_num))
        except (TypeError, ValueError):
            qtype = str(qtype_num)

        rcode = int(getattr(dns, "rcode", 0))
        qr = int(getattr(dns, "qr", 0))

        if qr == 1:
            try:
                resp_size = len(bytes(dns))
            except Exception:
                resp_size = len(dns) if hasattr(dns, "__len__") else 0
        else:
            resp_size = 0

        return DNSRecord(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            qname=qname,
            qtype=qtype,
            rcode=rcode,
            resp_size=max(0, int(resp_size)),
        )
    except Exception:
        return None


def extract_arp_record(pkt: Any) -> ARPRecord | None:
    """Extract an ``ARPRecord`` from a Scapy packet, or return None if invalid/absent."""
    if pkt is None or ARP not in pkt:
        return None

    try:
        ts = parse_valid_ts(getattr(pkt, "time", None))
        if ts is None:
            return None

        arp = pkt[ARP]
        raw_op = getattr(arp, "op", None)
        if raw_op in (1, "who-has", "request"):
            op = "request"
        elif raw_op in (2, "is-at", "reply"):
            op = "reply"
        else:
            return None

        sender_ip = str(ipaddress.ip_address(str(getattr(arp, "psrc", ""))))
        target_ip = str(ipaddress.ip_address(str(getattr(arp, "pdst", ""))))
        sender_mac = str(getattr(arp, "hwsrc", "")).strip().lower()
        target_mac = str(getattr(arp, "hwdst", "")).strip().lower()

        return ARPRecord(
            ts=ts,
            op=op,
            sender_ip=sender_ip,
            sender_mac=sender_mac,
            target_ip=target_ip,
            target_mac=target_mac,
        )
    except Exception:
        return None


def parse_pcap(
    path: str | Path,
    cfg: Mapping[str, Any] | None = None,
) -> tuple[pd.DataFrame, PacketStore]:
    """Stream a PCAP file with ``PcapReader``, returning aggregated flows and DNS/ARP store.

    Expired flows and buffered DNS/ARP records are flushed every ``chunk_size``
    packets so large captures do not exhaust RAM.
    """
    pcap_path = Path(path)
    if not pcap_path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    chunk_size = max(1, int(get_cfg_value(cfg, "chunk_size", "ingest", DEFAULT_CHUNK_SIZE)))

    aggregator = FlowAggregator(cfg)
    packet_store = PacketStore()
    flow_chunks: list[pd.DataFrame] = []
    dns_buf: list[DNSRecord] = []
    arp_buf: list[ARPRecord] = []

    pkt_count = 0
    max_ts = 0.0

    with PcapReader(str(pcap_path)) as reader:
        iterator = iter(reader)
        while True:
            try:
                pkt = next(iterator)
            except StopIteration:
                break
            except (EOFError, Scapy_Exception) as exc:
                logger.warning("Stopping PCAP read after malformed/truncated packet: %s", exc)
                break
            except Exception as exc:
                logger.warning("Unexpected error reading PCAP packet: %s", exc)
                break

            pkt_count += 1
            try:
                pkt_ts = parse_valid_ts(getattr(pkt, "time", None))
                if pkt_ts is not None and pkt_ts > max_ts:
                    max_ts = pkt_ts

                aggregator.add_packet(pkt)

                dns_rec = extract_dns_record(pkt)
                if dns_rec is not None:
                    dns_buf.append(dns_rec)

                arp_rec = extract_arp_record(pkt)
                if arp_rec is not None:
                    arp_buf.append(arp_rec)
            except Exception as exc:
                logger.debug("Dropped corrupted packet #%d: %s", pkt_count, exc)

            if pkt_count % chunk_size == 0:
                expired_df = aggregator.flush_expired(max_ts)
                if not expired_df.empty:
                    flow_chunks.append(expired_df)
                if dns_buf or arp_buf:
                    packet_store.append(dns_records=dns_buf, arp_records=arp_buf)
                    dns_buf.clear()
                    arp_buf.clear()

    if dns_buf or arp_buf:
        packet_store.append(dns_records=dns_buf, arp_records=arp_buf)

    remaining_df = aggregator.flush_all()
    if not remaining_df.empty:
        flow_chunks.append(remaining_df)

    if not flow_chunks:
        return empty_flows_df(), packet_store

    all_flows = pd.concat(flow_chunks, ignore_index=True)
    return clean_flows_df(all_flows[FLOW_COLS]), packet_store
