"""Shared data contracts, column constants, dataclasses, and detector interface.

All modules in the Network Traffic Analyzer import schemas and column names
from this module so there are no duplicated or hardcoded string literals.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any, Iterable, Literal, Protocol, Sequence, runtime_checkable

import pandas as pd

# ---------------------------------------------------------------------------
# Column Name Constants
# ---------------------------------------------------------------------------

COL_FLOW_ID = "flow_id"
COL_START_TS = "start_ts"
COL_END_TS = "end_ts"
COL_SRC_IP = "src_ip"
COL_DST_IP = "dst_ip"
COL_SRC_PORT = "src_port"
COL_DST_PORT = "dst_port"
COL_PROTO = "proto"
COL_BYTES_FWD = "bytes_fwd"
COL_BYTES_REV = "bytes_rev"
COL_PACKETS = "packets"
COL_TCP_FLAGS = "tcp_flags"
COL_DIRECTION = "direction"

FLOW_COLS: list[str] = [
    COL_FLOW_ID,
    COL_START_TS,
    COL_END_TS,
    COL_SRC_IP,
    COL_DST_IP,
    COL_SRC_PORT,
    COL_DST_PORT,
    COL_PROTO,
    COL_BYTES_FWD,
    COL_BYTES_REV,
    COL_PACKETS,
    COL_TCP_FLAGS,
    COL_DIRECTION,
]

COL_TS = "ts"
COL_QNAME = "qname"
COL_QTYPE = "qtype"
COL_RCODE = "rcode"
COL_RESP_SIZE = "resp_size"

DNS_COLS: list[str] = [
    COL_TS,
    COL_SRC_IP,
    COL_DST_IP,
    COL_QNAME,
    COL_QTYPE,
    COL_RCODE,
    COL_RESP_SIZE,
]

COL_OP = "op"
COL_SENDER_IP = "sender_ip"
COL_SENDER_MAC = "sender_mac"
COL_TARGET_IP = "target_ip"
COL_TARGET_MAC = "target_mac"

ARP_COLS: list[str] = [
    COL_TS,
    COL_OP,
    COL_SENDER_IP,
    COL_SENDER_MAC,
    COL_TARGET_IP,
    COL_TARGET_MAC,
]

# ---------------------------------------------------------------------------
# Domain Enumerations / Literals
# ---------------------------------------------------------------------------

Direction = Literal["internal", "outbound", "inbound", "external"]
VALID_DIRECTIONS: tuple[str, ...] = ("internal", "outbound", "inbound", "external")

ARPOp = Literal["request", "reply"]
VALID_ARP_OPS: tuple[str, ...] = ("request", "reply")

Severity = Literal["low", "med", "high", "critical"]
VALID_SEVERITIES: tuple[str, ...] = ("low", "med", "high", "critical")


# ---------------------------------------------------------------------------
# Helper Constructors
# ---------------------------------------------------------------------------


def empty_flows_df() -> pd.DataFrame:
    """Return an empty DataFrame adhering strictly to ``FLOW_COLS``."""
    return pd.DataFrame(columns=FLOW_COLS)


def empty_dns_df() -> pd.DataFrame:
    """Return an empty DataFrame adhering strictly to ``DNS_COLS``."""
    return pd.DataFrame(columns=DNS_COLS)


def empty_arp_df() -> pd.DataFrame:
    """Return an empty DataFrame adhering strictly to ``ARP_COLS``."""
    return pd.DataFrame(columns=ARP_COLS)


def _records_to_df(
    records: Sequence[Any] | pd.DataFrame,
    columns: list[str],
) -> pd.DataFrame:
    """Convert a sequence of dataclass/dict records or a DataFrame to schema."""
    if isinstance(records, pd.DataFrame):
        if records.empty:
            return pd.DataFrame(columns=columns)
        missing = [col for col in columns if col not in records.columns]
        if missing:
            raise ValueError(f"DataFrame missing required columns: {missing}")
        return records[columns].reset_index(drop=True)

    rows = [
        asdict(item) if is_dataclass(item) and not isinstance(item, type) else dict(item)
        for item in records
    ]
    if not rows:
        return pd.DataFrame(columns=columns)
    return pd.DataFrame(rows, columns=columns)


def _concat_schema_dfs(
    left: pd.DataFrame,
    right: pd.DataFrame,
    columns: list[str],
) -> pd.DataFrame:
    """Concatenate two schema-aligned DataFrames without empty-frame warnings."""
    if left.empty and right.empty:
        return pd.DataFrame(columns=columns)
    if left.empty:
        return right[columns].reset_index(drop=True)
    if right.empty:
        return left[columns].reset_index(drop=True)
    return pd.concat([left[columns], right[columns]], ignore_index=True)


# ---------------------------------------------------------------------------
# Packet & Alert Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class DNSRecord:
    """Normalized DNS query or response packet metadata."""

    ts: float
    src_ip: str
    dst_ip: str
    qname: str
    qtype: str
    rcode: int
    resp_size: int


@dataclass(slots=True)
class ARPRecord:
    """Normalized ARP request or reply packet metadata."""

    ts: float
    op: ARPOp
    sender_ip: str
    sender_mac: str
    target_ip: str
    target_mac: str

    def __post_init__(self) -> None:
        if self.op not in VALID_ARP_OPS:
            raise ValueError(f"Invalid ARP op {self.op!r}; expected one of {VALID_ARP_OPS}")


@dataclass
class PacketStore:
    """Container for extracted DNS and ARP packet DataFrames.

    Accepts either DataFrames or sequences of ``DNSRecord``/``ARPRecord``
    on initialization and provides helper methods to append or merge chunks.
    """

    dns: pd.DataFrame = field(default_factory=empty_dns_df)
    arp: pd.DataFrame = field(default_factory=empty_arp_df)

    def __post_init__(self) -> None:
        self.dns = _records_to_df(self.dns, DNS_COLS)
        self.arp = _records_to_df(self.arp, ARP_COLS)

    def append_dns(self, records: Sequence[DNSRecord] | pd.DataFrame) -> None:
        """Append DNS records or a DNS DataFrame to ``self.dns``."""
        incoming = _records_to_df(records, DNS_COLS)
        self.dns = _concat_schema_dfs(self.dns, incoming, DNS_COLS)

    def append_arp(self, records: Sequence[ARPRecord] | pd.DataFrame) -> None:
        """Append ARP records or an ARP DataFrame to ``self.arp``."""
        incoming = _records_to_df(records, ARP_COLS)
        self.arp = _concat_schema_dfs(self.arp, incoming, ARP_COLS)

    def append(
        self,
        dns_records: Sequence[DNSRecord] | pd.DataFrame = (),
        arp_records: Sequence[ARPRecord] | pd.DataFrame = (),
    ) -> None:
        """Append batches of DNS and/or ARP records."""
        if not isinstance(dns_records, pd.DataFrame) and len(dns_records) > 0:
            self.append_dns(dns_records)
        elif isinstance(dns_records, pd.DataFrame) and not dns_records.empty:
            self.append_dns(dns_records)

        if not isinstance(arp_records, pd.DataFrame) and len(arp_records) > 0:
            self.append_arp(arp_records)
        elif isinstance(arp_records, pd.DataFrame) and not arp_records.empty:
            self.append_arp(arp_records)

    def merge(self, other: PacketStore) -> PacketStore:
        """Merge another ``PacketStore`` chunk into this instance and return self."""
        self.dns = _concat_schema_dfs(self.dns, other.dns, DNS_COLS)
        self.arp = _concat_schema_dfs(self.arp, other.arp, ARP_COLS)
        return self

    @classmethod
    def concat(cls, stores: Iterable[PacketStore]) -> PacketStore:
        """Combine multiple ``PacketStore`` instances into a new ``PacketStore``."""
        store_list = list(stores) if not isinstance(stores, list) else stores
        dns_frames = [s.dns[DNS_COLS] for s in store_list if not s.dns.empty]
        arp_frames = [s.arp[ARP_COLS] for s in store_list if not s.arp.empty]
        dns_df = pd.concat(dns_frames, ignore_index=True) if dns_frames else empty_dns_df()
        arp_df = pd.concat(arp_frames, ignore_index=True) if arp_frames else empty_arp_df()
        return cls(dns=dns_df, arp=arp_df)

    def is_empty(self) -> bool:
        """Return True if neither DNS nor ARP records are stored."""
        return self.dns.empty and self.arp.empty


@dataclass(slots=True)
class Alert:
    """Detection alert produced by anomaly/threat detector modules."""

    id: str
    type: str
    severity: Severity
    score: float
    ts_start: float
    ts_end: float
    src: str
    dst: str
    evidence: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    related_flow_ids: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity {self.severity!r}; expected one of {VALID_SEVERITIES}"
            )
        if not (0 <= self.score <= 100):
            raise ValueError(f"Alert score must be within [0, 100], got {self.score}")


# ---------------------------------------------------------------------------
# Detector Interface
# ---------------------------------------------------------------------------


@runtime_checkable
class Detector(Protocol):
    """Protocol for detector callables/functions implemented by detection modules."""

    def __call__(
        self,
        flows: pd.DataFrame,
        packets: PacketStore,
        cfg: dict[str, Any],
    ) -> list[Alert]: ...


def detect(flows: pd.DataFrame, packets: PacketStore, cfg: dict[str, Any]) -> list[Alert]:
    """Reference signature for detector modules.

    Concrete detector modules should implement a top-level ``detect`` function
    with this exact signature.
    """
    raise NotImplementedError("Detector modules must implement detect(flows, packets, cfg)")
