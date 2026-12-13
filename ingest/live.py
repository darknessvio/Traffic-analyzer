"""Live threaded packet capture and PCAP live-replay fallback."""

from __future__ import annotations

import logging
import math
import queue
import threading
import time
from pathlib import Path
from typing import Any, Mapping

import scapy.all
from scapy.all import PcapReader
from scapy.error import Scapy_Exception

from contracts import ARPRecord, DNSRecord, PacketStore
from ingest.flows import (
    DEFAULT_FLUSH_INTERVAL,
    FlowAggregator,
    get_cfg_value,
    parse_valid_ts,
)
from ingest.pcap_parser import extract_arp_record, extract_dns_record

logger = logging.getLogger(__name__)


def _emit_batch(
    out_queue: queue.Queue[Any],
    flows_df: Any,
    dns_buf: list[DNSRecord],
    arp_buf: list[ARPRecord],
) -> None:
    """Push a non-empty ``(flows_df, PacketStore)`` batch onto ``out_queue``."""
    pkt_store = PacketStore(dns=list(dns_buf), arp=list(arp_buf))
    dns_buf.clear()
    arp_buf.clear()
    if not flows_df.empty or not pkt_store.is_empty():
        out_queue.put((flows_df, pkt_store))


def live_capture(
    iface: str,
    duration: int,
    cfg: Mapping[str, Any] | None,
    out_queue: queue.Queue[Any],
    stop_event: threading.Event | None = None,
) -> threading.Thread:
    """Start threaded ``scapy.all.sniff`` capture pushing batches into ``out_queue``.

    Returns the started daemon ``threading.Thread``. Periodic flushes occur every
    ``flush_interval`` seconds (from ``cfg``) and remaining active flows are
    flushed when capture finishes or ``stop_event`` is set.
    """
    flush_interval = max(
        0.05, float(get_cfg_value(cfg, "flush_interval", "ingest", DEFAULT_FLUSH_INTERVAL))
    )
    effective_stop = stop_event if stop_event is not None else threading.Event()

    lock = threading.Lock()
    aggregator = FlowAggregator(cfg)
    dns_buf: list[DNSRecord] = []
    arp_buf: list[ARPRecord] = []
    last_pkt_ts = 0.0

    def _on_packet(pkt: Any) -> None:
        nonlocal last_pkt_ts
        try:
            pkt_ts = parse_valid_ts(getattr(pkt, "time", None))
            dns_rec = extract_dns_record(pkt)
            arp_rec = extract_arp_record(pkt)

            with lock:
                aggregator.add_packet(pkt)
                if pkt_ts is not None and pkt_ts > last_pkt_ts:
                    last_pkt_ts = pkt_ts
                if dns_rec is not None:
                    dns_buf.append(dns_rec)
                if arp_rec is not None:
                    arp_buf.append(arp_rec)
        except Exception as exc:
            logger.debug("Dropped malformed live packet: %s", exc)

    def _flush(flush_all: bool = False) -> None:
        with lock:
            if flush_all:
                flows_df = aggregator.flush_all()
            else:
                ref_ts = last_pkt_ts if last_pkt_ts > 0.0 else time.time()
                flows_df = aggregator.flush_expired(ref_ts)
            dns_copy = list(dns_buf)
            arp_copy = list(arp_buf)
            dns_buf.clear()
            arp_buf.clear()

        pkt_store = PacketStore(dns=dns_copy, arp=arp_copy)
        if not flows_df.empty or not pkt_store.is_empty():
            out_queue.put((flows_df, pkt_store))

    def _capture_runner() -> None:
        sniff_done = threading.Event()

        def _periodic_flusher() -> None:
            poll_step = min(0.2, flush_interval / 2.0)
            last_flush = time.monotonic()
            while not sniff_done.is_set() and not effective_stop.is_set():
                if sniff_done.wait(timeout=poll_step):
                    break
                now = time.monotonic()
                if now - last_flush >= flush_interval:
                    _flush(flush_all=False)
                    last_flush = now

        flusher = threading.Thread(target=_periodic_flusher, daemon=True)
        flusher.start()

        try:
            sniff_kwargs: dict[str, Any] = {
                "iface": iface,
                "prn": _on_packet,
                "store": False,
                "stop_filter": lambda _pkt: effective_stop.is_set(),
            }
            if duration is not None and duration > 0:
                sniff_kwargs["timeout"] = duration
            scapy.all.sniff(**sniff_kwargs)
        except Exception as exc:
            logger.warning("Live capture on %r terminated with error: %s", iface, exc)
        finally:
            sniff_done.set()
            flusher.join(timeout=1.0)
            _flush(flush_all=True)

    thread = threading.Thread(
        target=_capture_runner,
        name=f"live-capture-{iface}",
        daemon=True,
    )
    thread.start()
    return thread


def replay_pcap_live(
    pcap_path: str | Path,
    cfg: Mapping[str, Any] | None,
    out_queue: queue.Queue[Any],
    speed: float = 1.0,
    stop_event: threading.Event | None = None,
) -> None:
    """Replay a PCAP file into ``out_queue`` to simulate live capture without root/Npcap.

    Args:
        pcap_path: Path to source ``.pcap`` file.
        cfg: Configuration dictionary (uses ``flush_interval``, flow timeouts, subnets).
        out_queue: Queue receiving ``(flows_df, PacketStore)`` tuples.
        speed: Replay speed multiplier (``1.0`` = real-time, ``<= 0`` or ``inf`` = no sleep).
        stop_event: Optional event to interrupt replay early.
    """
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    flush_interval = max(
        0.05, float(get_cfg_value(cfg, "flush_interval", "ingest", DEFAULT_FLUSH_INTERVAL))
    )

    aggregator = FlowAggregator(cfg)
    dns_buf: list[DNSRecord] = []
    arp_buf: list[ARPRecord] = []

    prev_pkt_ts: float | None = None
    last_flush_pkt_ts: float | None = None
    last_flush_wall = time.monotonic()
    max_ts = 0.0

    with PcapReader(str(path)) as reader:
        iterator = iter(reader)
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                pkt = next(iterator)
            except StopIteration:
                break
            except (EOFError, Scapy_Exception) as exc:
                logger.warning("Stopping PCAP replay after malformed/truncated packet: %s", exc)
                break
            except Exception as exc:
                logger.warning("Unexpected error during PCAP replay: %s", exc)
                break

            pkt_ts = parse_valid_ts(getattr(pkt, "time", None))

            if (
                speed > 0.0
                and math.isfinite(speed)
                and prev_pkt_ts is not None
                and pkt_ts is not None
            ):
                delta = pkt_ts - prev_pkt_ts
                if delta > 0.0:
                    delay = delta / speed
                    if stop_event is not None:
                        if stop_event.wait(timeout=delay):
                            break
                    else:
                        time.sleep(delay)

            if pkt_ts is not None:
                prev_pkt_ts = pkt_ts
                if pkt_ts > max_ts:
                    max_ts = pkt_ts
                if last_flush_pkt_ts is None:
                    last_flush_pkt_ts = pkt_ts

            try:
                aggregator.add_packet(pkt)
                dns_rec = extract_dns_record(pkt)
                if dns_rec is not None:
                    dns_buf.append(dns_rec)
                arp_rec = extract_arp_record(pkt)
                if arp_rec is not None:
                    arp_buf.append(arp_rec)
            except Exception as exc:
                logger.debug("Dropped malformed replay packet: %s", exc)

            wall_now = time.monotonic()
            wall_due = (wall_now - last_flush_wall) >= flush_interval
            pkt_due = (
                pkt_ts is not None
                and last_flush_pkt_ts is not None
                and (pkt_ts - last_flush_pkt_ts) >= flush_interval
            )
            if wall_due or pkt_due:
                expired_df = aggregator.flush_expired(max_ts)
                _emit_batch(out_queue, expired_df, dns_buf, arp_buf)
                last_flush_wall = wall_now
                if pkt_ts is not None:
                    last_flush_pkt_ts = pkt_ts

    remaining_df = aggregator.flush_all()
    _emit_batch(out_queue, remaining_df, dns_buf, arp_buf)
