"""Bidirectional 5-tuple flow aggregation, timeout splitting, and data cleaning."""

from __future__ import annotations

import ipaddress
import logging
import math
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

import pandas as pd
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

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
    empty_flows_df,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Default Configuration Fallbacks
# ---------------------------------------------------------------------------

DEFAULT_INTERNAL_SUBNETS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
)
DEFAULT_ACTIVE_TIMEOUT: float = 120.0
DEFAULT_IDLE_TIMEOUT: float = 30.0
DEFAULT_CHUNK_SIZE: int = 10000
DEFAULT_FLUSH_INTERVAL: float = 2.0
DEFAULT_MAX_ACTIVE_FLOWS: int = 100000

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
CanonKey = tuple[tuple[str, int], tuple[str, int], str]

_PROTO_MAP: dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}

_TCP_FLAG_CHARS = frozenset("FSRPAUECN")


# ---------------------------------------------------------------------------
# Shared Configuration & Cleaning Utilities
# ---------------------------------------------------------------------------


def get_cfg_value(
    cfg: Mapping[str, Any] | None,
    key: str,
    section: str | None = None,
    default: Any = None,
) -> Any:
    """Resolve a configuration key from top-level ``cfg`` or ``cfg[section]``."""
    if not cfg:
        return default
    if key in cfg and cfg[key] is not None:
        return cfg[key]
    if section is not None:
        sec_val = cfg.get(section)
        if isinstance(sec_val, Mapping) and key in sec_val and sec_val[key] is not None:
            return sec_val[key]
    return default


def parse_subnets(subnets: Sequence[str] | None) -> list[IPNetwork]:
    """Parse CIDR strings into ``ipaddress`` network objects, skipping invalid entries."""
    raw_list = subnets if subnets is not None else DEFAULT_INTERNAL_SUBNETS
    parsed: list[IPNetwork] = []
    for cidr in raw_list:
        try:
            parsed.append(ipaddress.ip_network(str(cidr).strip(), strict=False))
        except ValueError:
            logger.warning("Ignoring invalid internal subnet CIDR: %r", cidr)
    return parsed


def is_internal_ip(ip_obj: IPAddress, networks: Sequence[IPNetwork]) -> bool:
    """Return True if ``ip_obj`` belongs to any configured internal network."""
    return any(ip_obj.version == net.version and ip_obj in net for net in networks)


def classify_direction(src_ip: str, dst_ip: str, networks: Sequence[IPNetwork]) -> str:
    """Classify traffic direction as internal, outbound, inbound, or external."""
    try:
        src_obj = ipaddress.ip_address(src_ip)
        dst_obj = ipaddress.ip_address(dst_ip)
    except ValueError:
        return "external"

    src_internal = is_internal_ip(src_obj, networks)
    dst_internal = is_internal_ip(dst_obj, networks)

    if src_internal and dst_internal:
        return "internal"
    if src_internal and not dst_internal:
        return "outbound"
    if not src_internal and dst_internal:
        return "inbound"
    return "external"


def normalize_proto(proto: int | str | None) -> str:
    """Normalize IP protocol numbers or names into canonical strings."""
    if proto is None:
        return "UNKNOWN"
    if isinstance(proto, int) and not isinstance(proto, bool):
        return _PROTO_MAP.get(proto, str(proto))

    text = str(proto).strip().upper()
    if not text:
        return "UNKNOWN"
    if text.isdigit():
        return _PROTO_MAP.get(int(text), text)
    if text in ("ICMPV6", "IPV6-ICMP", "ICMP6"):
        return "ICMPv6"
    return text


def parse_valid_ts(raw_ts: Any) -> float | None:
    """Parse a packet/flow timestamp into a non-negative finite float, or None."""
    if raw_ts is None or isinstance(raw_ts, bool):
        return None
    try:
        ts = float(raw_ts)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(ts) or ts < 0.0:
        return None
    return ts


def _extract_tcp_flags(raw_flags: Any) -> str:
    """Extract unique TCP flag characters from Scapy FlagValue or string."""
    if raw_flags is None:
        return ""
    out: list[str] = []
    for ch in str(raw_flags).upper():
        if ch in _TCP_FLAG_CHARS and ch not in out:
            out.append(ch)
    return "".join(out)


def _merge_tcp_flags(existing: str, incoming: str) -> str:
    """Append any unseen TCP flag characters while preserving order."""
    if not incoming:
        return existing
    if not existing:
        return incoming
    merged = list(existing)
    for ch in incoming:
        if ch not in merged:
            merged.append(ch)
    return "".join(merged)


def _safe_packet_len(pkt: Any) -> int:
    """Return non-negative byte length of a Scapy packet."""
    try:
        length = len(pkt)
        return max(0, int(length))
    except Exception:
        try:
            return len(bytes(pkt))
        except Exception:
            return 0


def extract_packet_tuple(
    pkt: Any,
) -> tuple[float, str, str, int, int, str, int, str] | None:
    """Extract normalized 5-tuple + metadata from a Scapy packet.

    Returns ``(ts, src_ip, dst_ip, src_port, dst_port, proto, nbytes, tcp_flags)``
    or ``None`` if the packet lacks an IP/IPv6 layer, has an invalid timestamp,
    or is otherwise corrupted.
    """
    if pkt is None:
        return None

    try:
        ts = parse_valid_ts(getattr(pkt, "time", None))
        if ts is None:
            return None

        if IP in pkt:
            ip_layer = pkt[IP]
            src_raw = getattr(ip_layer, "src", None)
            dst_raw = getattr(ip_layer, "dst", None)
            proto_num = getattr(ip_layer, "proto", None)
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
            src_raw = getattr(ip_layer, "src", None)
            dst_raw = getattr(ip_layer, "dst", None)
            proto_num = getattr(ip_layer, "nh", None)
            if IPv6ExtHdrFragment in pkt:
                frag_nh = getattr(pkt[IPv6ExtHdrFragment], "nh", None)
                if frag_nh is not None:
                    proto_num = frag_nh
        else:
            return None

        if src_raw is None or dst_raw is None:
            return None

        src_ip = str(ipaddress.ip_address(str(src_raw)))
        dst_ip = str(ipaddress.ip_address(str(dst_raw)))

        if TCP in pkt:
            tcp_layer = pkt[TCP]
            src_port = int(getattr(tcp_layer, "sport", 0))
            dst_port = int(getattr(tcp_layer, "dport", 0))
            proto = "TCP"
            tcp_flags = _extract_tcp_flags(getattr(tcp_layer, "flags", ""))
        elif UDP in pkt:
            udp_layer = pkt[UDP]
            src_port = int(getattr(udp_layer, "sport", 0))
            dst_port = int(getattr(udp_layer, "dport", 0))
            proto = "UDP"
            tcp_flags = ""
        else:
            src_port = 0
            dst_port = 0
            proto = normalize_proto(proto_num)
            tcp_flags = ""

        if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535):
            return None

        nbytes = _safe_packet_len(pkt)
        return (ts, src_ip, dst_ip, src_port, dst_port, proto, nbytes, tcp_flags)
    except Exception:
        return None


def clean_flows_df(df: pd.DataFrame) -> pd.DataFrame:
    """Validate, clean, and coerce a DataFrame to the exact ``FLOW_COLS`` schema."""
    if df is None or df.empty:
        return empty_flows_df()

    cleaned = df.copy()
    for col in FLOW_COLS:
        if col not in cleaned.columns:
            raise ValueError(f"Flows DataFrame missing required column: {col!r}")

    cleaned = cleaned[FLOW_COLS]

    # Coerce numeric columns and drop rows with invalid timestamps.
    cleaned[COL_START_TS] = pd.to_numeric(cleaned[COL_START_TS], errors="coerce")
    cleaned[COL_END_TS] = pd.to_numeric(cleaned[COL_END_TS], errors="coerce")
    cleaned = cleaned.dropna(subset=[COL_START_TS, COL_END_TS, COL_SRC_IP, COL_DST_IP])
    cleaned = cleaned[(cleaned[COL_START_TS] >= 0.0) & (cleaned[COL_END_TS] >= 0.0)]

    if cleaned.empty:
        return empty_flows_df()

    for int_col in (COL_SRC_PORT, COL_DST_PORT, COL_BYTES_FWD, COL_BYTES_REV, COL_PACKETS):
        cleaned[int_col] = (
            pd.to_numeric(cleaned[int_col], errors="coerce")
            .fillna(0)
            .clip(lower=0)
            .astype("int64")
        )

    for str_col in (COL_FLOW_ID, COL_SRC_IP, COL_DST_IP, COL_PROTO, COL_TCP_FLAGS, COL_DIRECTION):
        cleaned[str_col] = cleaned[str_col].fillna("").astype(str)

    cleaned[COL_START_TS] = cleaned[COL_START_TS].astype("float64")
    cleaned[COL_END_TS] = cleaned[COL_END_TS].astype("float64")

    return cleaned.reset_index(drop=True)


# ---------------------------------------------------------------------------
# Bidirectional Flow Aggregator
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _ActiveFlow:
    """Mutable state for an in-progress bidirectional 5-tuple flow."""

    flow_id: str
    start_ts: float
    last_ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    bytes_fwd: int
    bytes_rev: int = 0
    packets: int = 1
    tcp_flags: str = ""
    direction: str = "external"

    def to_dict(self) -> dict[str, Any]:
        """Serialize active flow state into a ``FLOW_COLS``-compatible row."""
        return {
            COL_FLOW_ID: self.flow_id,
            COL_START_TS: self.start_ts,
            COL_END_TS: self.last_ts,
            COL_SRC_IP: self.src_ip,
            COL_DST_IP: self.dst_ip,
            COL_SRC_PORT: self.src_port,
            COL_DST_PORT: self.dst_port,
            COL_PROTO: self.proto,
            COL_BYTES_FWD: self.bytes_fwd,
            COL_BYTES_REV: self.bytes_rev,
            COL_PACKETS: self.packets,
            COL_TCP_FLAGS: self.tcp_flags,
            COL_DIRECTION: self.direction,
        }


class FlowAggregator:
    """Stateful bidirectional 5-tuple flow aggregator with active/idle splitting."""

    def __init__(self, cfg: Mapping[str, Any] | None = None) -> None:
        self.active_timeout: float = float(
            get_cfg_value(cfg, "active_timeout", "flows", DEFAULT_ACTIVE_TIMEOUT)
        )
        self.idle_timeout: float = float(
            get_cfg_value(cfg, "idle_timeout", "flows", DEFAULT_IDLE_TIMEOUT)
        )
        self.max_active_flows: int = int(
            get_cfg_value(cfg, "max_active_flows", "ingest", DEFAULT_MAX_ACTIVE_FLOWS)
        )
        raw_subnets = get_cfg_value(cfg, "internal_subnets", "network", DEFAULT_INTERNAL_SUBNETS)
        self.internal_networks: list[IPNetwork] = parse_subnets(raw_subnets)

        self._active: dict[CanonKey, _ActiveFlow] = {}
        self._completed: list[dict[str, Any]] = []

    @staticmethod
    def _canonical_key(
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
    ) -> CanonKey:
        ep_a = (src_ip, src_port)
        ep_b = (dst_ip, dst_port)
        if ep_a <= ep_b:
            return (ep_a, ep_b, proto)
        return (ep_b, ep_a, proto)

    def _new_flow(
        self,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        nbytes: int,
        tcp_flags: str,
    ) -> _ActiveFlow:
        return _ActiveFlow(
            flow_id=uuid.uuid4().hex[:16],
            start_ts=ts,
            last_ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            bytes_fwd=nbytes,
            bytes_rev=0,
            packets=1,
            tcp_flags=_extract_tcp_flags(tcp_flags),
            direction=classify_direction(src_ip, dst_ip, self.internal_networks),
        )

    def _evict_if_full(self, current_ts: float) -> None:
        if self.max_active_flows <= 0 or len(self._active) <= self.max_active_flows:
            return
        self._expire_into_completed(current_ts)
        if len(self._active) > self.max_active_flows:
            oldest_key = min(self._active, key=lambda k: self._active[k].last_ts)
            self._completed.append(self._active.pop(oldest_key).to_dict())

    def _expire_into_completed(self, current_ts: float) -> None:
        expired_keys = [
            key
            for key, flow in self._active.items()
            if (current_ts - flow.last_ts > self.idle_timeout)
            or (current_ts - flow.start_ts > self.active_timeout)
        ]
        for key in expired_keys:
            self._completed.append(self._active.pop(key).to_dict())

    def add_record(
        self,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        nbytes: int,
        tcp_flags: str = "",
    ) -> None:
        """Ingest one cleaned packet metadata record into the active flow table."""
        canon_key = self._canonical_key(src_ip, dst_ip, src_port, dst_port, proto)
        existing = self._active.get(canon_key)

        if existing is not None:
            active_exceeded = (ts - existing.start_ts) > self.active_timeout
            idle_exceeded = (ts - existing.last_ts) > self.idle_timeout
            if active_exceeded or idle_exceeded:
                self._completed.append(existing.to_dict())
                self._active[canon_key] = self._new_flow(
                    ts, src_ip, dst_ip, src_port, dst_port, proto, nbytes, tcp_flags
                )
                return

            is_forward = (
                src_ip == existing.src_ip
                and dst_ip == existing.dst_ip
                and src_port == existing.src_port
                and dst_port == existing.dst_port
            )
            if is_forward:
                existing.bytes_fwd += nbytes
            else:
                existing.bytes_rev += nbytes

            existing.packets += 1
            if ts > existing.last_ts:
                existing.last_ts = ts
            if ts < existing.start_ts:
                existing.start_ts = ts
            existing.tcp_flags = _merge_tcp_flags(
                existing.tcp_flags, _extract_tcp_flags(tcp_flags)
            )
            return

        self._active[canon_key] = self._new_flow(
            ts, src_ip, dst_ip, src_port, dst_port, proto, nbytes, tcp_flags
        )
        self._evict_if_full(ts)

    def add_packet(self, pkt: Any) -> bool:
        """Extract and aggregate a Scapy packet; return True if accepted."""
        extracted = extract_packet_tuple(pkt)
        if extracted is None:
            return False
        self.add_record(*extracted)
        return True

    def pop_completed(self) -> pd.DataFrame:
        """Return and clear already-completed flows as a cleaned DataFrame."""
        if not self._completed:
            return empty_flows_df()
        rows = self._completed
        self._completed = []
        return clean_flows_df(pd.DataFrame(rows, columns=FLOW_COLS))

    def flush_expired(self, current_ts: float) -> pd.DataFrame:
        """Expire timed-out active flows at ``current_ts`` and return completed chunk."""
        valid_ts = parse_valid_ts(current_ts)
        if valid_ts is not None:
            self._expire_into_completed(valid_ts)
        return self.pop_completed()

    def flush_all(self) -> pd.DataFrame:
        """Flush every remaining active flow and return all completed flows."""
        for flow in self._active.values():
            self._completed.append(flow.to_dict())
        self._active.clear()
        return self.pop_completed()
