#!/usr/bin/env python3
"""Normalize TShark EK packets, resolve devices, and persist packet statistics."""
from __future__ import annotations

import csv
import datetime as dt
import json
import re
import sqlite3
import time
from collections import Counter, defaultdict, OrderedDict
from pathlib import Path
from typing import Any

if __package__:
    from .inventory import load_metadata, normalize_ieee
    from .foreign_devices import FOREIGN_COLUMNS, normalized_foreign_evidence, stored_evidence
    from .activity_history import endpoint_history_key
    from .battery_decoders import DecoderRegistry, legacy_battery
    from .retention import ensure_schema
    from .device_monitor import extract_battery, ensure_activity_schema, initialize_inventory, update_activity
    from .message_types import MESSAGE_COLUMNS, classify_message, Fields
    from .topology_metadata import extract_topology
    from .retry_metadata import RETRY_COLUMNS, extract_retry_metadata
else:
    from inventory import load_metadata, normalize_ieee
    from foreign_devices import FOREIGN_COLUMNS, normalized_foreign_evidence, stored_evidence
    from activity_history import endpoint_history_key
    from battery_decoders import DecoderRegistry, legacy_battery
    from retention import ensure_schema
    from device_monitor import extract_battery, ensure_activity_schema, initialize_inventory, update_activity
    from message_types import MESSAGE_COLUMNS, classify_message, Fields
    from topology_metadata import extract_topology
    from retry_metadata import RETRY_COLUMNS, extract_retry_metadata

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


def normalize_packet(packet: dict, channel: int, resolver=None, decoder_registry=None) -> dict | None:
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

    result = {
        **classify_message(layers),
        **extract_retry_metadata(layers),
        "topology_metadata": extract_topology(layers, parse_int),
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
        "src_nwk_ieee": normalize_ieee(get_field(layers, "zbee_nwk_zbee_nwk_src64", "zbee_nwk.src64")),
        "src_mac_ieee": normalize_ieee(get_field(layers, "wpan_wpan_src64", "wpan.src64")),
        "dst_mac16": dst_mac16,
        "dst_nwk_ieee": normalize_ieee(get_field(layers, "zbee_nwk_zbee_nwk_dst64", "zbee_nwk.dst64")),
        "dst_mac_ieee": normalize_ieee(get_field(layers, "wpan_wpan_dst64", "wpan.dst64")),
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
        "is_malformed": bool(frame_len is not None and cap_len is not None and cap_len < frame_len) or Fields(layers).protocol("_ws.malformed"),
    }
 
    resolution = resolver.resolve_packet(result) if resolver else None
    metadata = resolution["source"].get("metadata") if resolution else None
    if resolution is None or resolution["network"].get("status") == "foreign":
        result.update(normalized_foreign_evidence(layers, result))
    invalid_battery_frame = result["is_malformed"] or result["is_truncated"] or str(result["fcs_status"]).lower().strip() in ("false","0","bad","invalid","incorrect")
    result["battery_events"] = [] if invalid_battery_frame else (decoder_registry or DecoderRegistry()).decode(layers,metadata)
    result["battery"] = legacy_battery(result["battery_events"])
    return result


class DeviceResolver:
    """Resolve PAN/NWK pairs from the exporter's EPID/PAN/NWK/name TSV."""

    def __init__(self, map_path: Path | None):
        self.networks_by_pan = defaultdict(set)
        self.names = defaultdict(list)
        self.device_types = defaultdict(set)
        self.power_sources = defaultdict(set)
        self.metadata = {}
        if map_path:
            self.load(map_path)
            self.load_types(Path(str(map_path) + ".types.tsv"))
            self.load_power(Path(str(map_path) + ".power.tsv"))
            self.metadata = load_metadata(Path(str(map_path) + ".metadata.json"), self.names)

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

    def load_types(self, path: Path) -> None:
        """Optional companion file; the Wireshark name map is unchanged."""
        if not path.is_file():
            return
        with path.open("r", encoding="utf-8", newline="") as handle:
            for line_no, row in enumerate(csv.reader(handle, delimiter="\t"), 1):
                if not row:
                    continue
                try:
                    epid, pan, nwk, value = row
                    epid = epid.strip().lower().removeprefix("0x")
                    key = (epid, self.parse_hex(pan,16), self.parse_hex(nwk,16))
                    kind = re.sub(r"[ _-]", "", value.lower().strip())
                    if kind not in ("coordinator", "router", "enddevice"):
                        raise ValueError("unrecognized device type")
                    # Do not let a stale sidecar add devices/networks to the
                    # existing map. A new export should use the current names.
                    if key in self.names:
                        self.device_types[key].add("end_device" if kind=="enddevice" else kind)
                except ValueError as exc:
                    raise ValueError(f"{path}:{line_no}: {exc}") from exc

    def load_power(self, path: Path) -> None:
        if not path.is_file():
            return
        with path.open(encoding="utf-8", newline="") as handle:
            for i,row in enumerate(csv.reader(handle,delimiter="\t"),1):
                if not row:
                    continue
                try:
                    epid,pan,nwk,source=row
                    key=(epid.strip().lower().removeprefix("0x"),self.parse_hex(pan,16),self.parse_hex(nwk,16))
                    if source not in ("battery","mains"):
                        raise ValueError("invalid power source")
                    if key in self.names:
                        self.power_sources[key].add(source)
                except ValueError as exc:
                    raise ValueError(f"{path}:{i}: {exc}") from exc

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
            coordinator_epid = next(iter(epids))
            coordinator_names = sorted(set(self.names.get((coordinator_epid, pan, 0x0000), [])))
            coordinator_name = " | ".join(coordinator_names) if coordinator_names else None
            network = {
                "status": "known", "name": coordinator_name,
                "coordinator_name": coordinator_name,
                "epid": coordinator_epid, "pan_id": pan,
            }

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
            if result["status"] == "known":
                metadata = self.metadata.get((result["epid"],pan,address))
                if metadata and nwk_key == "src_nwk":
                    observed_ieee = (packet.get("src_nwk_ieee") or (packet.get("src_mac_ieee") if nwk==short else None)) if nwk is not None else packet.get("src_mac_ieee")
                    if observed_ieee and observed_ieee != metadata["ieee"]:
                        metadata = None
                        result["identity_conflict"] = True
                if metadata:
                    result["metadata"] = metadata
                    result["stable_key"] = metadata["stable_key"]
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
  channel INTEGER NOT NULL, pcap_path TEXT, device_map_path TEXT, heartbeat_at REAL
);
CREATE TABLE IF NOT EXISTS topology_device_names (
  session_id INTEGER NOT NULL REFERENCES capture_sessions(id),
  epid TEXT NOT NULL, pan_id INTEGER NOT NULL, address INTEGER NOT NULL, name TEXT, status TEXT NOT NULL,
  PRIMARY KEY(session_id,epid,pan_id,address)
);
CREATE TABLE IF NOT EXISTS topology_device_types (
  session_id INTEGER NOT NULL REFERENCES capture_sessions(id),
  epid TEXT NOT NULL, pan_id INTEGER NOT NULL, address INTEGER NOT NULL, device_type TEXT NOT NULL,
  PRIMARY KEY(session_id,epid,pan_id,address,device_type)
);
CREATE TABLE IF NOT EXISTS activity_identity_inventory (
  session_id INTEGER NOT NULL REFERENCES capture_sessions(id), stable_key TEXT NOT NULL,
  name TEXT NOT NULL, PRIMARY KEY(session_id,stable_key)
);
CREATE TABLE IF NOT EXISTS packets (
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL REFERENCES capture_sessions(id),
  timestamp REAL NOT NULL, frame_number INTEGER, channel INTEGER NOT NULL,
  pan_id INTEGER, epid TEXT, frame_length INTEGER, protocols TEXT,
  nwk_frame_type TEXT, aps_cluster TEXT, zcl_cluster TEXT,
  src_nwk INTEGER, src_mac16 INTEGER, src_address_layer TEXT, src_device_key TEXT, src_status TEXT, src_name TEXT,
  dst_nwk INTEGER, dst_mac16 INTEGER, dst_address_layer TEXT, dst_device_key TEXT, dst_status TEXT, dst_name TEXT,
  lqi INTEGER, rssi TEXT, fcs_status TEXT, coordinator_name TEXT,
  has_expert_info INTEGER NOT NULL, is_truncated INTEGER NOT NULL,
  is_malformed INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_packets_time ON packets(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_pan_time ON packets(pan_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_src_time ON packets(src_nwk, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_dst_time ON packets(dst_nwk, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id);
CREATE INDEX IF NOT EXISTS idx_packets_session_timestamp ON packets(session_id,timestamp);
"""


class StatsStore:
    def __init__(self, db_path: Path, channel: int, pcap_path: Path | None, map_path: Path | None, resolver: DeviceResolver | None = None, *, recover_abandoned: bool = False, retention_settings: dict | None = None):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path))
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' LIMIT 1").fetchone():
            self.db.execute("PRAGMA auto_vacuum=INCREMENTAL")
        self.db.executescript(SCHEMA)
        ensure_schema(self.db)
        ensure_activity_schema(self.db)
        self.heartbeat_enabled = recover_abandoned
        self.last_heartbeat = time.time()
        if "heartbeat_at" not in {row[1] for row in self.db.execute("PRAGMA table_info(capture_sessions)")}:
            self.db.execute("ALTER TABLE capture_sessions ADD COLUMN heartbeat_at REAL")
        self._ensure_column("src_mac16", "INTEGER")
        self._ensure_column("dst_mac16", "INTEGER")
        self._ensure_column("src_address_layer", "TEXT")
        self._ensure_column("dst_address_layer", "TEXT")
        self._ensure_column("src_device_key", "TEXT")
        self._ensure_column("dst_device_key", "TEXT")
        self._ensure_column("coordinator_name", "TEXT")
        self._ensure_column("src_pan_id", "INTEGER")
        self._ensure_column("dst_pan_id", "INTEGER")
        self._ensure_column("topology_metadata", "TEXT")
        # NULL identifies legacy packets; new excluded endpoints use empty strings.
        self._ensure_column("src_activity_key", "TEXT")
        self._ensure_column("dst_activity_key", "TEXT")
        for column, sql_type in {**MESSAGE_COLUMNS,**RETRY_COLUMNS,**FOREIGN_COLUMNS}.items():
            self._ensure_column(column, sql_type)
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_packets_session_src_key ON packets(session_id,src_device_key,timestamp)")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_packets_session_dst_key ON packets(session_id,dst_device_key,timestamp)")
        if recover_abandoned:
            # Called only by the supervisor holding the exclusive writer lock.
            # Last committed evidence is a conservative end after an unclean exit.
            self.db.execute("""UPDATE capture_sessions SET ended_at=MAX(started_at,
                COALESCE((SELECT MAX(timestamp) FROM packets WHERE session_id=capture_sessions.id), started_at))
                WHERE ended_at IS NULL""")
        self.db.execute(
            "INSERT INTO capture_sessions(started_at,channel,pcap_path,device_map_path,heartbeat_at,retention_settings,activity_observed_since) VALUES (?,?,?,?,?,?,?)",
            (time.time(), channel, str(pcap_path) if pcap_path else None, str(map_path) if map_path else None,
             time.time() if self.heartbeat_enabled else None,
             json.dumps(retention_settings) if retention_settings is not None else None, self.last_heartbeat),
        )
        self.session_id = self.db.execute("SELECT last_insert_rowid()").fetchone()[0]
        # Freeze the device map for this capture. MAC relay names and addresses
        # advertised only in routing reports may never appear as NWK endpoints.
        resolver = resolver if resolver is not None else DeviceResolver(map_path)
        self.db.executemany("INSERT INTO topology_device_names VALUES (?,?,?,?,?,?)",
            ((self.session_id, epid, pan, address, result["name"], result["status"])
             for (epid, pan, address) in resolver.names
             if (result := resolver.resolve(pan, address))["epid"] == epid))
        self.db.executemany("INSERT INTO topology_device_types VALUES (?,?,?,?,?)",
            ((self.session_id, epid, pan, address, kind)
             for (epid, pan, address), kinds in resolver.device_types.items()
             if resolver.networks_by_pan[pan] == {epid}
             for kind in sorted(kinds)))
        self.db.executemany("INSERT INTO activity_identity_inventory VALUES (?,?,?)",
            ((self.session_id,meta["stable_key"],meta.get("name") or meta["stable_key"])
             for (epid,pan,address),meta in resolver.metadata.items()
             if resolver.resolve(pan,address)["status"]=="known" and resolver.networks_by_pan[pan]=={epid}))
        initialize_inventory(self.db,self.session_id,resolver)
        self.db.commit()
        self.counters = Counter()
        self.recent_activity_frames = OrderedDict()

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
        foreign = stored_evidence(packet,resolved)
        self.db.execute(
            f"""INSERT INTO packets (
              id,session_id,timestamp,frame_number,channel,pan_id,epid,frame_length,protocols,
              nwk_frame_type,aps_cluster,zcl_cluster,src_nwk,src_mac16,src_address_layer,src_device_key,
              src_status,src_name,dst_nwk,dst_mac16,dst_address_layer,dst_device_key,dst_status,dst_name,
              lqi,rssi,fcs_status,coordinator_name,has_expert_info,is_truncated,is_malformed,
              src_pan_id,dst_pan_id,topology_metadata,src_activity_key,dst_activity_key,{",".join(MESSAGE_COLUMNS)},{",".join(RETRY_COLUMNS)},{",".join(FOREIGN_COLUMNS)}
            ) VALUES (MAX(COALESCE((SELECT MAX(id) FROM packets),0),
                  COALESCE((SELECT value FROM capture_retention_meta WHERE key='packet_highwater'),0))+1,
                  {",".join("?" for _ in range(35 + len(MESSAGE_COLUMNS) + len(RETRY_COLUMNS) + len(FOREIGN_COLUMNS)))})""",
            (
                self.session_id, packet["timestamp"], packet["frame_number"], packet["channel"],
                packet["pan_id"], epid, packet["frame_length"], packet["protocols"],
                packet["nwk_frame_type"], packet["aps_cluster"], packet["zcl_cluster"],
                packet["src_nwk"], packet["src_mac16"], src.get("address_layer"), src.get("device_key"),
                src["status"], src["name"], packet["dst_nwk"], packet["dst_mac16"],
                dst.get("address_layer"), dst.get("device_key"), dst["status"], dst["name"],
                packet["lqi"], packet["rssi"], packet["fcs_status"], net.get("coordinator_name") or net.get("name"), int(packet["has_expert_info"]),
                int(packet["is_truncated"]), int(packet["is_malformed"]),
                packet.get("src_pan_id"), packet.get("dst_pan_id"),
                json.dumps(packet.get("topology_metadata") or {},separators=(",",":")),
                endpoint_history_key(packet,src,"src",self.session_id),
                endpoint_history_key(packet,dst,"dst",self.session_id),
                *(packet.get(column) for column in MESSAGE_COLUMNS),
                *(packet.get(column) for column in RETRY_COLUMNS),
                *(foreign.get(column) for column in FOREIGN_COLUMNS),
            ),
        )
        # A strong MAC fingerprint identifies likely repeats only within one
        # second; retain all packets for existing retry and airtime metrics.
        duplicate=False
        if packet.get("mac_fcs") and packet.get("mac_seq") is not None and packet.get("src_mac16") is not None:
            fingerprint=(epid,packet.get("pan_id"),packet["src_mac16"],packet.get("dst_mac16"),
                         packet["mac_seq"],packet.get("frame_length"),packet["mac_fcs"])
            ts=packet["timestamp"]
            prev=self.recent_activity_frames.get(fingerprint)
            duplicate=prev is not None and 0<=ts-prev<=1
            if prev is None or ts>prev:
                self.recent_activity_frames[fingerprint]=ts
                self.recent_activity_frames.move_to_end(fingerprint)
            while len(self.recent_activity_frames)>2048:
                self.recent_activity_frames.popitem(last=False)
        if not duplicate:
            if self.heartbeat_enabled and time.time()-self.last_heartbeat>30:
                self.flush()
            update_activity(self.db,self.session_id,packet,src,net)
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
        if self.heartbeat_enabled:
            now=time.time()
            if now-self.last_heartbeat>30 or now<self.last_heartbeat:
                self.db.execute("UPDATE capture_sessions SET activity_observed_since=? WHERE id=?", (now,self.session_id))
            self.db.execute("UPDATE capture_sessions SET heartbeat_at=? WHERE id=?", (now, self.session_id))
            self.last_heartbeat=now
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
