"""Parser for nfdump CSV exports and binary NetFlow v5 files."""

from __future__ import annotations

import csv
import ipaddress
import logging
import struct
import uuid
from pathlib import Path
from typing import Any, Mapping, Sequence

import pandas as pd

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
from ingest.flows import (
    DEFAULT_INTERNAL_SUBNETS,
    IPNetwork,
    classify_direction,
    clean_flows_df,
    get_cfg_value,
    normalize_proto,
    parse_subnets,
    parse_valid_ts,
)

logger = logging.getLogger(__name__)

# NetFlow v5 binary wire formats (big-endian / network byte order)
_NF5_HEADER_STRUCT = struct.Struct("!HHIIIIBBH")  # 24 bytes
_NF5_RECORD_STRUCT = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")  # 48 bytes
_NF5_VERSION = 5

_TCP_FLAG_BITMASK: tuple[tuple[int, str], ...] = (
    (0x01, "F"),
    (0x02, "S"),
    (0x04, "R"),
    (0x08, "P"),
    (0x10, "A"),
    (0x20, "U"),
    (0x40, "E"),
    (0x80, "C"),
)


def _decode_tcp_flags_byte(flags_byte: int) -> str:
    """Decode an 8-bit NetFlow v5 TCP flags bitmask into flag characters."""
    return "".join(ch for mask, ch in _TCP_FLAG_BITMASK if flags_byte & mask)


def _clean_csv_tcp_flags(raw_flags: str) -> str:
    """Normalize nfdump flag strings such as '.AP.SF' into 'APSF'."""
    if not raw_flags:
        return ""
    valid = set("FSRPAUECN")
    out: list[str] = []
    for ch in raw_flags.strip().upper():
        if ch in valid and ch not in out:
            out.append(ch)
    return "".join(out)


def _parse_csv_timestamp(raw_val: str) -> float | None:
    """Parse epoch float/int or ISO/nfdump datetime string into UTC epoch seconds."""
    text = raw_val.strip()
    if not text:
        return None
    numeric = parse_valid_ts(text)
    if numeric is not None:
        return numeric
    try:
        dt = pd.to_datetime(text, utc=True, errors="coerce")
        if pd.isna(dt):
            return None
        ts = float(dt.timestamp())
        return ts if ts >= 0.0 else None
    except Exception:
        return None


def _parse_non_neg_int(raw_val: str | None, default: int = 0) -> int:
    if raw_val is None:
        return default
    text = raw_val.strip()
    if not text:
        return default
    try:
        return max(0, int(float(text)))
    except (TypeError, ValueError):
        return default


def _first_present(row: Mapping[str, str], keys: Sequence[str]) -> str:
    for key in keys:
        if key in row and row[key] != "":
            return row[key]
    return ""


def _parse_netflow_v5_bytes(data: bytes, networks: Sequence[IPNetwork]) -> pd.DataFrame:
    """Parse one or more concatenated binary NetFlow v5 datagrams."""
    rows: list[dict[str, Any]] = []
    offset = 0
    total_len = len(data)

    while offset + _NF5_HEADER_STRUCT.size <= total_len:
        (
            version,
            count,
            sys_uptime,
            unix_secs,
            unix_nsecs,
            _flow_seq,
            _engine_type,
            _engine_id,
            _sampling,
        ) = _NF5_HEADER_STRUCT.unpack_from(data, offset)

        if version != _NF5_VERSION:
            if offset == 0:
                raise ValueError(f"Unsupported NetFlow binary version: {version}")
            logger.warning("Stopping NetFlow v5 parse at unexpected version %s", version)
            break

        offset += _NF5_HEADER_STRUCT.size
        base_ts = float(unix_secs) + float(unix_nsecs) / 1_000_000_000.0

        for _ in range(count):
            if offset + _NF5_RECORD_STRUCT.size > total_len:
                logger.warning("Truncated NetFlow v5 record at offset %d", offset)
                return clean_flows_df(pd.DataFrame(rows, columns=FLOW_COLS))

            (
                src_raw,
                dst_raw,
                _nexthop_raw,
                _input_iface,
                _output_iface,
                d_pkts,
                d_octets,
                first_ms,
                last_ms,
                src_port,
                dst_port,
                _pad1,
                tcp_flags_byte,
                prot,
                _tos,
                _src_as,
                _dst_as,
                _src_mask,
                _dst_mask,
                _pad2,
            ) = _NF5_RECORD_STRUCT.unpack_from(data, offset)
            offset += _NF5_RECORD_STRUCT.size

            src_ip = str(ipaddress.IPv4Address(src_raw))
            dst_ip = str(ipaddress.IPv4Address(dst_raw))

            start_ts = base_ts + (float(first_ms) - float(sys_uptime)) / 1000.0
            end_ts = base_ts + (float(last_ms) - float(sys_uptime)) / 1000.0
            if start_ts < 0.0 or end_ts < 0.0:
                continue
            if end_ts < start_ts:
                end_ts = start_ts

            proto = normalize_proto(prot)
            tcp_flags = _decode_tcp_flags_byte(tcp_flags_byte) if proto == "TCP" else ""

            rows.append(
                {
                    COL_FLOW_ID: uuid.uuid4().hex[:16],
                    COL_START_TS: start_ts,
                    COL_END_TS: end_ts,
                    COL_SRC_IP: src_ip,
                    COL_DST_IP: dst_ip,
                    COL_SRC_PORT: int(src_port),
                    COL_DST_PORT: int(dst_port),
                    COL_PROTO: proto,
                    COL_BYTES_FWD: int(d_octets),
                    COL_BYTES_REV: 0,
                    COL_PACKETS: int(d_pkts),
                    COL_TCP_FLAGS: tcp_flags,
                    COL_DIRECTION: classify_direction(src_ip, dst_ip, networks),
                }
            )

    if not rows:
        return empty_flows_df()
    return clean_flows_df(pd.DataFrame(rows, columns=FLOW_COLS))


def _parse_nfdump_csv(path: Path, networks: Sequence[IPNetwork]) -> pd.DataFrame:
    """Parse an nfdump CSV export (or normalized flow CSV) into ``FLOW_COLS``."""
    rows: list[dict[str, Any]] = []

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            return empty_flows_df()

        # Normalize header keys to lowercase stripped names for tolerant lookups.
        normalized_fields = [name.strip().lower() for name in reader.fieldnames if name is not None]
        reader.fieldnames = normalized_fields

        for raw_row in reader:
            if not raw_row:
                continue
            row = {
                k.strip().lower(): (v.strip() if isinstance(v, str) else "")
                for k, v in raw_row.items()
                if k is not None
            }

            start_raw = _first_present(row, ("ts", "start_ts", "first", "date first seen"))
            end_raw = _first_present(row, ("te", "end_ts", "last")) or start_raw
            start_ts = _parse_csv_timestamp(start_raw)
            end_ts = _parse_csv_timestamp(end_raw)
            if start_ts is None or end_ts is None:
                continue
            if end_ts < start_ts:
                end_ts = start_ts

            src_raw = _first_present(row, ("sa", "src_ip", "src ip addr"))
            dst_raw = _first_present(row, ("da", "dst_ip", "dst ip addr"))
            try:
                src_ip = str(ipaddress.ip_address(src_raw))
                dst_ip = str(ipaddress.ip_address(dst_raw))
            except ValueError:
                continue

            src_port = _parse_non_neg_int(_first_present(row, ("sp", "src_port", "src pt")))
            dst_port = _parse_non_neg_int(_first_present(row, ("dp", "dst_port", "dst pt")))
            if src_port > 65535 or dst_port > 65535:
                continue

            proto = normalize_proto(_first_present(row, ("pr", "proto")))

            if "packets" in row and row["packets"] != "":
                packets = _parse_non_neg_int(row["packets"])
            else:
                ipkt = _parse_non_neg_int(row.get("ipkt"))
                opkt = _parse_non_neg_int(row.get("opkt"))
                packets = ipkt + opkt if (ipkt or opkt) else _parse_non_neg_int(row.get("pkt"))

            bytes_fwd = _parse_non_neg_int(
                _first_present(row, ("ibyt", "bytes_fwd", "bytes", "byt"))
            )
            bytes_rev = _parse_non_neg_int(_first_present(row, ("obyt", "bytes_rev")))

            raw_flags = _first_present(row, ("flg", "tcp_flags", "flags"))
            tcp_flags = _clean_csv_tcp_flags(raw_flags) if proto == "TCP" else ""

            flow_id = _first_present(row, ("flow_id",)) or uuid.uuid4().hex[:16]

            rows.append(
                {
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
                    COL_DIRECTION: classify_direction(src_ip, dst_ip, networks),
                }
            )

    if not rows:
        return empty_flows_df()
    return clean_flows_df(pd.DataFrame(rows, columns=FLOW_COLS))


def _is_netflow_v5_binary(data_prefix: bytes) -> bool:
    """Detect binary NetFlow v5 by checking the 2-byte big-endian version header."""
    if len(data_prefix) < _NF5_HEADER_STRUCT.size:
        return False
    version, count = struct.unpack_from("!HH", data_prefix, 0)
    return version == _NF5_VERSION and count > 0


def parse_netflow(
    path: str | Path,
    cfg: Mapping[str, Any] | None = None,
) -> pd.DataFrame:
    """Parse an nfdump CSV export or binary NetFlow v5 file into ``FLOW_COLS``."""
    nf_path = Path(path)
    if not nf_path.is_file():
        raise FileNotFoundError(f"NetFlow file not found: {nf_path}")

    raw_subnets = get_cfg_value(cfg, "internal_subnets", "network", DEFAULT_INTERNAL_SUBNETS)
    networks = parse_subnets(raw_subnets)

    file_size = nf_path.stat().st_size
    if file_size == 0:
        return empty_flows_df()

    with nf_path.open("rb") as handle:
        head = handle.read(_NF5_HEADER_STRUCT.size)

    if _is_netflow_v5_binary(head):
        return _parse_netflow_v5_bytes(nf_path.read_bytes(), networks)

    return _parse_nfdump_csv(nf_path, networks)
