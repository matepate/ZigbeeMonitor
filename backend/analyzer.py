#!/usr/bin/env python3
"""Normalize TShark EK packets, resolve devices, and persist packet statistics."""
from __future__ import annotations

import csv
import datetime as dt
import re
import sqlite3
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SPECIAL_NWK = {
    0xFFFB: "Broadcast to low-power routers",
    0xFFFC: "Broadcast to routers",
    0xFFFD: "Broadcast to non-sleepy devices",
    0xFFFE: "Reserved NWK address",
    0xFFFF: "Broadcast to all devices",
}


def first(value: Any) -> Any:
    if isinstance(value, list):
        return first(value[0]) if value else None
    if isinstance(value, dict):
        for key in ("show", "value", "raw"):
            if key in value:
                return first(value[key])
    return value


def get_field(layers: dict, *names: str) -> Any:
    """Find a field in EK's nested protocol objects or older flat layouts."""
    wanted = set(names)

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            # Prefer exact field keys at the current nesting level.
            for key, value in node.items():
                if key in wanted:
                    found = first(value)
                    if found not in (None, ""):
                        return found
            # EK commonly nests e.g. layers["frame"]["frame_frame_number"].
            for value in node.values():
                found = walk(value)
                if found not in (None, ""):
                    return found
        elif isinstance(node, list):
            for value in node:
                found = walk(value)
                if found not in (None, ""):
                    return found
        return None

    return walk(layers)


def optional_text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def parse_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    match = re.search(r"0x([0-9a-fA-F]+)", text)
    if match:
        return int(match.group(1), 16)
    if re.fullmatch(r"[0-9a-fA-F]+", text) and re.search(r"[a-fA-F]", text):
        return int(text, 16)
    try:
        return int(text, 10)
    except ValueError:
        return None


def parse_timestamp(value: Any) -> float | None:
    """Return Unix seconds; EK frame.time_epoch may be an ISO timestamp."""
    if value is None:
        return None
    try:
        numeric = float(value)
        # Some TShark/export variants encode epoch time in milliseconds.
        return numeric / 1000.0 if numeric > 100_000_000_000 else numeric
    except (TypeError, ValueError):
        pass
    text = str(value).strip()
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def normalize_packet(packet: dict, channel: int) -> dict | None:
    """Normalize a TShark EK packet, whose protocol layers are nested."""
    layers = packet.get("layers")
    if layers is None:
        layers = packet.get("_source", {}).get("layers")
    if not isinstance(layers, dict):
        return None

    frame_len = parse_int(get_field(layers, "frame_frame_len", "frame.len"))
    cap_len = parse_int(get_field(layers, "frame_frame_cap_len", "frame.cap_len"))
    timestamp = parse_timestamp(
        get_field(layers, "frame_frame_time_epoch", "frame.time_epoch")
        or packet.get("timestamp")
    )

    src_pan = parse_int(get_field(layers, "wpan_wpan_src_pan", "wpan.src_pan"))
    dst_pan = parse_int(get_field(layers, "wpan_wpan_dst_pan", "wpan.dst_pan"))
    # With PAN-ID compression, the source PAN field is omitted from the frame.
    pan_id = src_pan if src_pan is not None else dst_pan

    src_nwk = parse_int(get_field(layers, "zbee_nwk_zbee_nwk_src", "zbee_nwk.src"))
    dst_nwk = parse_int(get_field(layers, "zbee_nwk_zbee_nwk_dst", "zbee_nwk.dst"))
    src_mac16 = parse_int(get_field(layers, "wpan_wpan_src16", "wpan.src16"))
    dst_mac16 = parse_int(get_field(layers, "wpan_wpan_dst16", "wpan.dst16"))

    expert = get_field(layers, "_ws_expert", "_ws.expert")
    fcs_ok = get_field(layers, "wpan_wpan_fcs_ok", "wpan.fcs_ok")
    fcs_status = optional_text(fcs_ok)
    if fcs_status is None:
        fcs_status = optional_text(get_field(
            layers, "wpan_wpan_fcs_status", "wpan.fcs.status",
            "wpan_wpan_fcs_valid", "wpan.fcs_valid"
        ))

    return {
        "timestamp": timestamp if timestamp is not None else time.time(),
        "frame_number": parse_int(get_field(layers, "frame_frame_number", "frame.number")),
        "frame_length": frame_len,
        "captured_length": cap_len,
        "protocols": optional_text(get_field(layers, "frame_frame_protocols", "frame.protocols")),
        "channel": channel,
        "pan_id": pan_id,
        "src_pan_id": src_pan,
        "dst_pan_id": dst_pan,
        "src_nwk": src_nwk,
        "dst_nwk": dst_nwk,
        "src_mac16": src_mac16,
        "dst_mac16": dst_mac16,
        "nwk_frame_type": optional_text(get_field(
            layers, "zbee_nwk_zbee_nwk_fc_type", "zbee_nwk.fc.type",
            "zbee_nwk_zbee_nwk_frame_type", "zbee_nwk.frame_type"
        )),
        "aps_cluster": optional_text(get_field(layers, "zbee_aps_zbee_aps_cluster", "zbee_aps.cluster")),
        "zcl_cluster": optional_text(get_field(layers, "zbee_zcl_zbee_zcl_cluster", "zbee_zcl.cluster")),
        "lqi": parse_int(get_field(layers, "wpan_wpan_lqi", "wpan.lqi")),
        "rssi": optional_text(get_field(layers, "wpan_wpan_rssi", "wpan.rssi")),
        "fcs_status": fcs_status,
        "has_expert_info": bool(expert),
        "is_truncated": bool(frame_len is not None and cap_len is not None and cap_len < frame_len),
        "is_malformed": bool(frame_len is not None and cap_len is not None and cap_len < frame_len),
    }


class DeviceResolver:
    """Resolve PAN/NWK pairs from the exporter's EPID/PAN/NWK/name TSV."""

    def __init__(self, map_path: Path | None):
        self.networks_by_pan = defaultdict(set)
        self.names = defaultdict(list)
        if map_path:
            self.load(map_path)

    @staticmethod
    def parse_hex(value: str, bits: int) -> int:
        value = value.strip().lower().removeprefix("0x")
        number = int(value, 16)
        if not 0 <= number < (1 << bits):
            raise ValueError(f"hex value out of range: {value}")
        return number

    def load(self, path: Path) -> None:
        if not path.is_file():
            raise FileNotFoundError(f"Device map not found: {path}")
        with path.open("r", encoding="utf-8", newline="") as handle:
            for line_no, row in enumerate(csv.reader(handle, delimiter="\t"), 1):
                if len(row) < 4:
                    continue
                epid, pan_text, nwk_text, name = row[:4]
                epid = epid.strip().lower().removeprefix("0x")
                try:
                    if not re.fullmatch(r"[0-9a-f]{16}", epid):
                        raise ValueError("EPID must be 16 hex digits")
                    pan = self.parse_hex(pan_text, 16)
                    nwk = self.parse_hex(nwk_text, 16)
                except ValueError as exc:
                    raise ValueError(f"{path}:{line_no}: {exc}") from exc
                self.networks_by_pan[pan].add(epid)
                self.names[(epid, pan, nwk)].append(name.strip())

    def resolve(self, pan_id: int | None, nwk: int | None) -> dict:
        if nwk is None:
            return {"status": "unresolved", "name": None, "epid": None, "pan_id": pan_id}
        if nwk in SPECIAL_NWK:
            status = "reserved" if nwk == 0xFFFE else "broadcast"
            return {"status": status, "name": SPECIAL_NWK[nwk], "epid": None, "pan_id": pan_id}
        if pan_id is None:
            return {"status": "unresolved", "name": None, "epid": None, "pan_id": None}
        epids = self.networks_by_pan.get(pan_id, set())
        if not epids:
            return {"status": "foreign", "name": None, "epid": None, "pan_id": pan_id}
        if len(epids) > 1:
            return {"status": "ambiguous_network", "name": None, "epid": None, "pan_id": pan_id}
        epid = next(iter(epids))
        names = self.names.get((epid, pan_id, nwk), [])
        unique_names = sorted(set(names))
        if not unique_names:
            return {"status": "unknown_device", "name": None, "epid": epid, "pan_id": pan_id}
        if len(unique_names) > 1:
            return {
                "status": "ambiguous_device", "name": " | ".join(unique_names),
                "epid": epid, "pan_id": pan_id,
            }
        return {"status": "known", "name": unique_names[0], "epid": epid, "pan_id": pan_id}

    def resolve_packet(self, packet: dict) -> dict:
        pan = packet.get("pan_id")
        epids = self.networks_by_pan.get(pan, set()) if pan is not None else set()
        if pan is None:
            network = {"status": "unresolved", "name": None, "epid": None, "pan_id": None}
        elif not epids:
            network = {"status": "foreign", "name": None, "epid": None, "pan_id": pan}
        elif len(epids) > 1:
            network = {"status": "ambiguous_network", "name": None, "epid": None, "pan_id": pan}
        else:
            network = {"status": "known", "name": None, "epid": next(iter(epids)), "pan_id": pan}

        def endpoint(nwk_key: str, mac_key: str) -> dict:
            nwk = packet.get(nwk_key)
            short = packet.get(mac_key)
            # The short MAC address in an 802.15.4 header is the same
            # 16-bit network address used by the Zigbee NWK layer in this
            # capture. Prefer NWK when present, otherwise use WPAN short.
            address = nwk if nwk is not None else short
            layer = "nwk" if nwk is not None else ("wpan_short" if short is not None else None)
            result = self.resolve(pan, address)
            result["address_layer"] = layer
            result["canonical_nwk"] = address
            # Only create a stable identity when the PAN maps to exactly one
            # EPID. Never merge devices across ambiguous/foreign networks.
            if result.get("epid") and address is not None and result["status"] in (
                "known", "unknown_device", "ambiguous_device"
            ):
                result["device_key"] = f'{result["epid"]}:{pan:04x}:{address:04x}'
            else:
                result["device_key"] = None
            return result

        return {
            "network": network,
            "source": endpoint("src_nwk", "src_mac16"),
            "destination": endpoint("dst_nwk", "dst_mac16"),
        }


SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS capture_sessions (
  id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL,
  channel INTEGER NOT NULL, pcap_path TEXT, device_map_path TEXT
);
CREATE TABLE IF NOT EXISTS packets (
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL REFERENCES capture_sessions(id),
  timestamp REAL NOT NULL, frame_number INTEGER, channel INTEGER NOT NULL,
  pan_id INTEGER, epid TEXT, frame_length INTEGER, protocols TEXT,
  nwk_frame_type TEXT, aps_cluster TEXT, zcl_cluster TEXT,
  src_nwk INTEGER, src_mac16 INTEGER, src_address_layer TEXT, src_device_key TEXT, src_status TEXT, src_name TEXT,
  dst_nwk INTEGER, dst_mac16 INTEGER, dst_address_layer TEXT, dst_device_key TEXT, dst_status TEXT, dst_name TEXT,
  lqi INTEGER, rssi TEXT, fcs_status TEXT,
  has_expert_info INTEGER NOT NULL, is_truncated INTEGER NOT NULL,
  is_malformed INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_packets_time ON packets(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_pan_time ON packets(pan_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_src_time ON packets(src_nwk, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_dst_time ON packets(dst_nwk, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id);
"""


class StatsStore:
    def __init__(self, db_path: Path, channel: int, pcap_path: Path, map_path: Path | None):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path))
        self.db.executescript(SCHEMA)
        self._ensure_column("src_mac16", "INTEGER")
        self._ensure_column("dst_mac16", "INTEGER")
        self._ensure_column("src_address_layer", "TEXT")
        self._ensure_column("dst_address_layer", "TEXT")
        self._ensure_column("src_device_key", "TEXT")
        self._ensure_column("dst_device_key", "TEXT")
        self.db.execute(
            "INSERT INTO capture_sessions(started_at,channel,pcap_path,device_map_path) VALUES (?,?,?,?)",
            (time.time(), channel, str(pcap_path), str(map_path) if map_path else None),
        )
        self.session_id = self.db.execute("SELECT last_insert_rowid()").fetchone()[0]
        self.db.commit()
        self.counters = Counter()

    def _ensure_column(self, name: str, sql_type: str) -> None:
        columns = {
            row[1] for row in self.db.execute("PRAGMA table_info(packets)").fetchall()
        }
        if name not in columns:
            self.db.execute(f"ALTER TABLE packets ADD COLUMN {name} {sql_type}")
            self.db.commit()

    def add(self, packet: dict, resolved: dict) -> None:
        net, src, dst = resolved["network"], resolved["source"], resolved["destination"]
        epid = net.get("epid") or src.get("epid") or dst.get("epid")
        self.db.execute(
            """INSERT INTO packets (
              session_id,timestamp,frame_number,channel,pan_id,epid,frame_length,protocols,
              nwk_frame_type,aps_cluster,zcl_cluster,src_nwk,src_mac16,src_address_layer,src_device_key,
              src_status,src_name,dst_nwk,dst_mac16,dst_address_layer,dst_device_key,dst_status,dst_name,
              lqi,rssi,fcs_status,has_expert_info,is_truncated,is_malformed
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                self.session_id, packet["timestamp"], packet["frame_number"], packet["channel"],
                packet["pan_id"], epid, packet["frame_length"], packet["protocols"],
                packet["nwk_frame_type"], packet["aps_cluster"], packet["zcl_cluster"],
                packet["src_nwk"], packet["src_mac16"], src.get("address_layer"), src.get("device_key"),
                src["status"], src["name"], packet["dst_nwk"], packet["dst_mac16"],
                dst.get("address_layer"), dst.get("device_key"), dst["status"], dst["name"],
                packet["lqi"], packet["rssi"], packet["fcs_status"], int(packet["has_expert_info"]),
                int(packet["is_truncated"]), int(packet["is_malformed"]),
            ),
        )
        self.counters["packets"] += 1
        self.counters[f"source_{src['status']}"] += 1
        if packet["is_malformed"]:
            self.counters["malformed"] += 1
        if packet["is_truncated"]:
            self.counters["truncated"] += 1
        if packet["has_expert_info"]:
            self.counters["expert"] += 1
        if packet["fcs_status"]:
            self.counters["fcs_status_present"] += 1

    def flush(self) -> None:
        self.db.commit()

    def snapshot(self) -> dict:
        self.flush()
        # Count both source and destination endpoints. A frame can have a
        # resolved destination even when its source has no NWK address.
        status_rows = self.db.execute(
            """SELECT status, COUNT(*) FROM (
                 SELECT src_status AS status FROM packets WHERE session_id=?
                 UNION ALL
                 SELECT dst_status AS status FROM packets WHERE session_id=?
               )
               WHERE status IS NOT NULL
               GROUP BY status""",
            (self.session_id, self.session_id),
        ).fetchall()
        packet_coverage = self.db.execute(
            """SELECT
                 COUNT(*) AS packets,
                 SUM(CASE WHEN pan_id IS NOT NULL THEN 1 ELSE 0 END),
                 SUM(CASE WHEN src_nwk IS NOT NULL THEN 1 ELSE 0 END),
                 SUM(CASE WHEN dst_nwk IS NOT NULL THEN 1 ELSE 0 END),
                 SUM(CASE WHEN protocols LIKE '%zbee_nwk%' OR protocols LIKE '%zigbee%' THEN 1 ELSE 0 END),
                 SUM(CASE WHEN frame_number IS NOT NULL THEN 1 ELSE 0 END),
                 SUM(CASE WHEN frame_length IS NOT NULL THEN 1 ELSE 0 END)
               FROM packets WHERE session_id=?""",
            (self.session_id,),
        ).fetchone()
        networks = self.db.execute(
            """SELECT pan_id,epid,COUNT(*) FROM packets WHERE session_id=?
               GROUP BY pan_id,epid ORDER BY COUNT(*) DESC LIMIT 10""",
            (self.session_id,),
        ).fetchall()
        devices = self.db.execute(
            """SELECT src_device_key,
                      COALESCE(src_nwk,src_mac16),src_name,src_status,
                      COUNT(*),
                      SUM(CASE WHEN src_address_layer='nwk' THEN 1 ELSE 0 END),
                      SUM(CASE WHEN src_address_layer='wpan_short' THEN 1 ELSE 0 END)
               FROM packets
               WHERE session_id=? AND src_device_key IS NOT NULL
               GROUP BY src_device_key,src_name,src_status
               ORDER BY COUNT(*) DESC LIMIT 10""",
            (self.session_id,),
        ).fetchall()
        return {
            "session_id": self.session_id,
            "packet_count": self.counters["packets"],
            "endpoint_status": dict(status_rows),
            "coverage": {
                "packets": packet_coverage[0] or 0,
                "with_pan_id": packet_coverage[1] or 0,
                "with_source_nwk": packet_coverage[2] or 0,
                "with_destination_nwk": packet_coverage[3] or 0,
                "with_zigbee_protocol": packet_coverage[4] or 0,
                "with_frame_number": packet_coverage[5] or 0,
                "with_frame_length": packet_coverage[6] or 0,
            },
            "networks": [
                {"pan_id": row[0], "epid": row[1], "packets": row[2]} for row in networks
            ],
            "top_sources": [
                {"device_key": row[0], "address": row[1], "name": row[2],
                 "status": row[3], "packets": row[4],
                 "nwk_packets": row[5], "wpan_short_packets": row[6]}
                for row in devices
            ],
            "errors": {
                "malformed": self.counters["malformed"],
                "truncated": self.counters["truncated"],
                "expert": self.counters["expert"],
                "fcs_status_present": self.counters["fcs_status_present"],
            },
        }

    def close(self) -> None:
        self.db.execute(
            "UPDATE capture_sessions SET ended_at=? WHERE id=?",
            (time.time(), self.session_id),
        )
        self.db.commit()
        self.db.close()
