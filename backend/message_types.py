"""Conservative message metadata from Wireshark EK output; no payloads or keys.

Each frame has one primary classification (deepest decoded layer). The
security state describes dissector evidence, not whether a key was configured.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

# Shared by the SQLite migration and the API's historical-schema fallback.
MESSAGE_COLUMNS = {
    "message_layer": "TEXT", "message_type": "TEXT", "cluster_id": "INTEGER",
    "cluster_name": "TEXT", "command_id": "INTEGER", "attribute_ids": "TEXT",
    "security_state": "TEXT",
}

MAC_TYPES = {0: "Beacon", 1: "Data", 2: "ACK", 3: "Command"}
MAC_COMMANDS = {1: "Association Request", 2: "Association Response", 3: "Disassociation Notification",
                4: "Data Request", 5: "PAN ID Conflict", 6: "Orphan Notification",
                7: "Beacon Request", 8: "Coordinator Realignment", 9: "GTS Request"}
NWK_TYPES = {0: "Data", 1: "Command", 3: "Inter-PAN"}
NWK_COMMANDS = {1: "Route Request", 2: "Route Reply", 3: "Network Status", 4: "Leave",
                5: "Route Record", 6: "Rejoin Request", 7: "Rejoin Response", 8: "Link Status",
                9: "Network Report", 10: "Network Update", 11: "End Device Timeout Request",
                12: "End Device Timeout Response"}
APS_TYPES = {0: "Data", 1: "Command", 2: "ACK", 3: "Inter-PAN"}
APS_COMMANDS = {5: "Transport Key", 6: "Update Device", 7: "Remove Device", 8: "Request Key",
                9: "Switch Key", 14: "Tunnel", 15: "Verify Key", 16: "Confirm Key"}
ZCL_GLOBAL = {0: "Read Attributes", 1: "Read Attributes Response", 2: "Write Attributes",
              3: "Write Attributes Undivided", 4: "Write Attributes Response", 5: "Write Attributes No Response",
              6: "Configure Reporting", 7: "Configure Reporting Response", 8: "Read Reporting Configuration",
              9: "Read Reporting Configuration Response", 10: "Report Attributes", 11: "Default Response",
              12: "Discover Attributes", 13: "Discover Attributes Response", 14: "Read Attributes Structured",
              15: "Write Attributes Structured", 16: "Write Attributes Structured Response",
              17: "Discover Commands Received", 18: "Discover Commands Received Response",
              19: "Discover Commands Generated", 20: "Discover Commands Generated Response",
              21: "Discover Attributes Extended", 22: "Discover Attributes Extended Response"}
ZCL_CLUSTERS = {0x0000: "Basic", 0x0001: "Power Configuration", 0x0003: "Identify", 0x0004: "Groups",
                0x0005: "Scenes", 0x0006: "On/Off", 0x0008: "Level Control", 0x000A: "Time",
                0x0019: "OTA Upgrade", 0x0020: "Poll Control", 0x0101: "Door Lock", 0x0102: "Window Covering",
                0x0201: "Thermostat", 0x0300: "Color Control", 0x0400: "Illuminance Measurement",
                0x0402: "Temperature Measurement", 0x0403: "Pressure Measurement", 0x0405: "Relative Humidity",
                0x0406: "Occupancy Sensing", 0x0500: "IAS Zone", 0x0702: "Metering", 0x0B04: "Electrical Measurement"}
# Only unambiguous standard client-to-server commands get friendly names.
ZCL_SERVER_COMMANDS = {
    0x0006: {0: "Off", 1: "On", 2: "Toggle", 0x40: "Off with Effect",
             0x41: "On with Recall Global Scene", 0x42: "On with Timed Off"},
    0x0008: {0: "Move to Level", 1: "Move", 2: "Step", 3: "Stop", 4: "Move to Level with On/Off",
             5: "Move with On/Off", 6: "Step with On/Off", 7: "Stop with On/Off"},
    0x0300: {0: "Move to Hue", 1: "Move Hue", 2: "Step Hue", 3: "Move to Saturation",
             4: "Move Saturation", 5: "Step Saturation", 6: "Move to Hue and Saturation",
             7: "Move to Color", 8: "Move Color", 9: "Step Color", 10: "Move to Color Temperature"},
}
ZDP_COMMANDS = {0x0000: "NWK Address", 0x0001: "IEEE Address", 0x0002: "Node Descriptor",
                0x0003: "Power Descriptor", 0x0004: "Simple Descriptor", 0x0005: "Active Endpoints",
                0x0006: "Match Descriptor", 0x0013: "Device Announcement", 0x0021: "Bind", 0x0022: "Unbind",
                0x0031: "Management LQI", 0x0032: "Management Routing", 0x0033: "Management Bind",
                0x0034: "Management Leave", 0x0036: "Management Permit Joining", 0x0038: "Management NWK Update"}


def walk_fields(node: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from walk_fields(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk_fields(v)


def scalars(value: Any) -> Iterator[Any]:
    if isinstance(value, list):
        for v in value:
            yield from scalars(v)
    elif isinstance(value, dict):
        for k in ("show", "value", "raw"):
            if k in value:
                yield from scalars(value[k])
                break
    elif value is not None:
        yield value


def number(value: Any) -> int | None:
    if isinstance(value, (int, bool)):
        return int(value)
    if isinstance(value, str):
        value = value.strip()
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", value):
            return int(value, 16)
        if re.fullmatch(r"[0-9]+", value):
            return int(value, 10)
    return None


class Fields:
    def __init__(self, layers: dict):
        self.fields = list(walk_fields(layers))
        self.by_name: dict[str, list[Any]] = {}
        for name, value in self.fields:
            self.by_name.setdefault(name, []).append(value)

    @staticmethod
    def aliases(name: str) -> tuple[str, ...]:
        # EK duplicates the protocol prefix and replaces dots with underscores.
        simple = name.replace(".", "_")
        proto = name.split(".", 1)[0]
        aliases = [name, simple, f"{proto}_{simple}"]
        if name.startswith("zbee.sec."):
            aliases.extend([f"zbee_nwk_{simple}", f"zbee_aps_{simple}", f"zbee_sec_{simple}"])
        if name.startswith("zbee_sec."):
            aliases.extend([f"zbee_nwk_{simple}", f"zbee_aps_{simple}"])
        return tuple(dict.fromkeys(aliases))

    def values(self, name: str) -> Iterator[Any]:
        for key in self.aliases(name):
            for v in self.by_name.get(key, []):
                yield from scalars(v)

    def has(self, name: str) -> bool:
        # Wireshark label-only fields may have a null EK value.
        return any(key in self.by_name for key in self.aliases(name))

    def integer(self, *names: str, maximum: int = 0xff) -> int | None:
        for name in names:
            for v in self.values(name):
                n = number(v)
                if n is not None and 0 <= n <= maximum:
                    return n
        return None

    def flag(self, name: str) -> bool | None:
        vals = [str(x).strip().lower() for x in self.values(name)]
        if any(v in ("true", "yes") or number(v) == 1 for v in vals):
            return True
        if any(v in ("false", "no") or number(v) == 0 for v in vals):
            return False
        return None

    def protocol(self, name: str) -> bool:
        return name in self.by_name or any(
            name in str(v).split(":") for v in self.values("frame.protocols")
        )

    def specialized_zcl_command(self) -> tuple[int | None, bool]:
        # On/off, level, color and other cluster dissectors expose their own
        # command field. Exclude command-response IDs and embedded payload data.
        matches = []
        for key, value in self.fields:
            canonical = key.replace(".", "_")
            if not canonical.startswith("zbee_zcl_"):
                continue
            if re.search(r"_(?:cmd_(?:srv|cli)_(?:rx|tx)_id|(?:client|server)_cmd_id)$", canonical):
                matches.extend((n, bool(re.search(r"_cmd_srv_rx_id$", canonical)))
                               for x in scalars(value) if (n := number(x)) is not None and 0 <= n <= 255)
        values = {n for n, _ in matches}
        if len(values) != 1:
            return None, False
        return next(iter(values)), any(server_rx for _, server_rx in matches)


def hex_label(value: int | None, width: int = 2) -> str:
    return f"0x{value:0{width}X}" if value is not None else "unknown ID"


def command_label(mapping: dict[int, str], command: int | None) -> str:
    return mapping.get(command, f"Command {hex_label(command)}" if command is not None else "Command (ID unavailable)")


def classify_message(layers: dict) -> dict:
    f = Fields(layers)
    nwk_type = f.integer("zbee_nwk.frame_type", "zbee_nwk.fc.type")
    aps_type = f.integer("zbee_aps.type")
    mac_type = f.integer("wpan.frame_type")
    cluster = f.integer("zbee_aps.cluster", "zbee_aps.zdp_cluster", "zbee_zcl.cluster", maximum=0xffff)
    profile = f.integer("zbee_aps.profile", maximum=0xffff)
    zcl_type = f.integer("zbee_zcl.type")
    global_id = f.integer("zbee_zcl.cmd.id")
    generic_cs = f.integer("zbee_zcl.cs.cmd.id")
    specific_id, server_rx = f.specialized_zcl_command()
    has_zcl = f.protocol("zbee_zcl") or zcl_type is not None or global_id is not None or generic_cs is not None or specific_id is not None
    has_zdp = f.protocol("zbee_zdp")
    has_aps = f.protocol("zbee_aps") or aps_type is not None or f.has("zbee_aps.cluster") or f.has("zbee_aps.zdp_cluster")
    has_nwk = f.protocol("zbee_nwk") or nwk_type is not None
    # A decryption marker is not itself a key value: never return it.
    decrypted = any(f.has(name) for name in ("zbee.sec.decryption_key", "zbee.sec.key", "zbee.sec.key.origin"))
    encrypted = any(f.has(name) for name in ("zbee_sec.encrypted_payload", "zbee_sec.encrypted_payload_sliced"))
    flags = [f.flag(name) for name in ("zbee_nwk.security", "zbee_aps.security", "wpan.security")]
    if encrypted:
        security = "partially_decrypted" if decrypted else "encrypted"
    elif decrypted:
        security = "decryption_observed"
    elif True in flags:
        security = "secured_unknown"
    elif False in flags:
        security = "no_security_flag"
    else:
        security = "unknown"

    command = None
    cluster_name = None
    attrs = None
    if has_zcl:
        layer = "ZCL"
        cluster_name = ZCL_CLUSTERS.get(cluster, f"Cluster {hex_label(cluster, 4)}") if cluster is not None else None
        if zcl_type == 0 or (zcl_type is None and global_id is not None and generic_cs is None and specific_id is None):
            command = global_id
            label = ZCL_GLOBAL.get(command, f"Global command {hex_label(command)}")
        elif zcl_type == 1 or (zcl_type is None and (generic_cs is not None or specific_id is not None)):
            command = generic_cs if generic_cs is not None else (specific_id if specific_id is not None else global_id)
            manufacturer_specific = f.flag("zbee_zcl.ms") is True or f.has("zbee_zcl.cmd.mc")
            toward_server = f.flag("zbee_zcl.dir") is False or (f.flag("zbee_zcl.dir") is None and server_rx)
            names = ZCL_SERVER_COMMANDS.get(cluster, {}) if toward_server and not manufacturer_specific else {}
            label = names.get(command, f"{'Manufacturer-specific' if manufacturer_specific else 'Cluster'} command {hex_label(command)}")
        else:
            label = "Frame (command unavailable)"
        # Attribute IDs are useful without storing sensor values or payloads.
        ids = set()
        for key, value in f.fields:
            canonical = key.replace(".", "_")
            if canonical.startswith("zbee_zcl_") and (canonical.endswith("_attr_id") or canonical.endswith("_attr_id_id")):
                ids.update(n for v in scalars(value) if (n := number(v)) is not None and 0 <= n <= 0xffff)
        attrs = ", ".join(hex_label(n, 4) for n in sorted(ids)) or None
    elif has_zdp:
        layer = "ZDP"
        if cluster is not None:
            base = cluster & 0x7fff
            name = ZDP_COMMANDS.get(base)
            label = f"{name} {'Response' if cluster & 0x8000 else 'Request'}" if name and base != 0x0013 else name or f"Cluster {hex_label(cluster, 4)}"
            cluster_name = f"ZDP {hex_label(cluster, 4)}"
        else:
            label = "Message (cluster unavailable)"
    elif has_aps:
        layer = "APS"
        command = f.integer("zbee_aps.cmd.id")
        label = command_label(APS_COMMANDS, command) if aps_type == 1 or command is not None else APS_TYPES.get(aps_type, f"Frame type {hex_label(aps_type)}")
        if cluster is not None:
            cluster_name = (f"ZDP {hex_label(cluster, 4)}" if profile == 0 else
                            ZCL_CLUSTERS.get(cluster, f"Cluster {hex_label(cluster, 4)}"))
    elif has_nwk:
        layer = "NWK"
        command = f.integer("zbee_nwk.cmd.id")
        label = command_label(NWK_COMMANDS, command) if nwk_type == 1 or command is not None else NWK_TYPES.get(nwk_type, f"Frame type {hex_label(nwk_type)}")
        cluster = None
    elif f.protocol("zbee_beacon"):
        layer, label, cluster = "MAC", "Beacon", None
    elif mac_type is not None or f.protocol("wpan"):
        layer = "MAC"
        command = f.integer("wpan.cmd")
        label = command_label(MAC_COMMANDS, command) if mac_type == 3 else MAC_TYPES.get(mac_type, f"Frame type {hex_label(mac_type)}")
        cluster = None
    else:
        layer, label, cluster = "Other", "Undecoded frame", None
    return {"message_layer": layer, "message_type": f"{layer}: {label}",
            "cluster_id": cluster, "cluster_name": cluster_name, "command_id": command,
            "attribute_ids": attrs, "security_state": security}
