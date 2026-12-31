#!/usr/bin/env python3
"""Offline verification of ZigbeeMonitor battery decoders.

Place in the release candidate's scripts/ directory, or run from the project
root. Reads exactly one saved PCAP, a corresponding exported inventory and the
existing JSON decoder/key definitions. Never writes the live database, sends
Zigbee traffic or publishes MQTT. JSONL on stdout; diagnostic summary on stderr.
"""
from __future__ import annotations

import argparse
from collections import Counter
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = next((p for p in (Path.cwd(), Path(__file__).resolve().parent.parent)
             if (p / "backend" / "battery_decoders.py").is_file()), None)
if ROOT is None:
    sys.exit("Run this script from the ZigbeeMonitor release candidate root, or place it in scripts/.")
sys.path.insert(0, str(ROOT))

from backend.analyzer import DeviceResolver, normalize_packet
from backend.battery_decoders import DecoderRegistry, load_definitions, matches, field_values, attr_ids
from backend.message_types import Fields
from backend.zigbee_keys import load_network_keys, create_tshark_key_config, key_redactor

FIELDS = (
    "zbee_zcl.attr.ostr", "zbee_zcl.attr.str_raw", "zbee_zcl_raw",
    "zbee_zcl.attr.struct.elements_num", "zbee_zcl.attr.bytes", "zbee_zcl.attr.uint8",
    "zbee_zcl.attr.uint16", "zbee_zcl.attr.uint32", "zbee_zcl.attr.data.type",
    "zbee_zcl.attr.status", "zbee_zcl_general.power_config.attr.batt_percentage",
    "zbee_zcl_general.power_config.attr.batt_voltage",
    "zbee_zcl_ias.zone.status", "zbee_zcl_ias.zone.status.battery",
    "data.data",
)
BATTERY_CLUSTERS = {0, 1, 0x500, 0xFCC0, 0xEF00}


def output(row, redact):
    print(redact(json.dumps(row, ensure_ascii=False, allow_nan=False)), flush=True)


def utc(ts):
    try:
        return dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat()
    except (ValueError, OverflowError, TypeError, OSError):
        return None


def battery_measurement_counts(events, counts):
    """Count decoded frame events, not distinct reports or battery changes."""
    for e in events:
        if "battery_pct" in e:
            if e["battery_pct"] is None:
                counts["percentage_unknown"] += 1
            elif e.get("percentage_source") == "estimated":
                counts["percentage_estimated"] += 1
            else:
                counts["percentage_reported"] += 1
        if "battery_voltage_mv" in e:
            counts["voltage_unknown" if e["battery_voltage_mv"] is None else "voltage"] += 1
        if e.get("battery_low") is True:
            counts["low_alarm_asserted"] += 1
        elif e.get("battery_low") is False:
            counts["low_alarm_clear"] += 1
        if e.get("battery_state") is not None:
            counts["battery_state"] += 1


def fingerprint_diagnostics(meta, rules, selected):
    keys = ("manufacturer", "model_id", "firmware", "software_build_id")
    lines = ["Inventory fingerprint: " + json.dumps({k: meta.get(k) for k in keys}, ensure_ascii=False)]
    if not selected:
        related = [{k: r[k] for k in ("name", *keys, "software_build_id_min", "software_build_id_before", "enabled") if k in r}
                   for r in rules if r.get("model_id") == meta.get("model_id")]
        lines.append("Same-model definitions: " + json.dumps(related, ensure_ascii=False))
        lines.append("No custom match: check the definitions file, exact manufacturer/model spelling, firmware/build and enabled status. Standard ZCL and IAS remain available.")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, help="Local PCAP/PCAPNG; required unless listing devices")
    parser.add_argument("--device-map", type=Path, default=ROOT / "data/zigbee_devices.tsv")
    parser.add_argument("--device-key", help="Exact stable identity: 16-hex ExtPANID:16-hex IEEE")
    parser.add_argument("--list-devices", action="store_true", help="List stable identities in export and exit")
    parser.add_argument("--definitions", type=Path, default=ROOT / "config/battery_decoders.json")
    parser.add_argument("--keys-file", type=Path, default=ROOT / "config/zigbee_keys.json")
    parser.add_argument("--try-disabled", action="store_true", help="Try matching disabled rules in memory only; never edit config")
    parser.add_argument("--show-payloads", action="store_true", help="Show selected decoded ZCL fields; may expose private sensor data")
    parser.add_argument("--channel", type=int, default=11, choices=range(11, 27))
    parser.add_argument("--tshark", default="tshark")
    args = parser.parse_args()
    resolver = DeviceResolver(args.device_map)
    inventory = {m["stable_key"]: (key, m) for key, m in resolver.metadata.items()}
    if args.list_devices:
        for (_, m) in sorted(inventory.values(), key=lambda item: item[1]["stable_key"]):
            print(json.dumps({k:m.get(k) for k in ("stable_key","name","manufacturer","model_id","firmware","software_build_id","pan_id","nwk")}, ensure_ascii=False))
        return 0
    if not args.pcap or not args.pcap.is_file():
        parser.error("--pcap must point to a readable capture file")
    if not args.device_key or not re.fullmatch(r"[a-fA-F0-9]{16}:[a-fA-F0-9]{16}",args.device_key):
        parser.error("--device-key must be ExtPANID:IEEE; use --list-devices")
    device_key = args.device_key.lower()
    if device_key not in inventory:
        parser.error("Stable device identity not found in metadata sidecar; rerun the exporter or use the inventory saved at capture time")
    (epid, pan, nwk), meta = inventory[device_key]
    if resolver.networks_by_pan[pan] != {epid}:
        parser.error("PAN matches more than one exported network. Cannot attribute this capture safely.")
    if not args.definitions.is_file():
        parser.error("Decoder definitions file not found (use config/battery_decoders.json or a candidate copy)")
    tshark = shutil.which(args.tshark)
    if not tshark:
        parser.error("TShark not found; install it or supply --tshark")
    rules = load_definitions(args.definitions)
    selected = []
    for rule in rules:
        r = dict(rule)
        if args.try_disabled:
            r["enabled"] = True
        if matches(r, meta):
            selected.append(r)
    registry = DecoderRegistry(selected)
    standard = DecoderRegistry()
    clusters = BATTERY_CLUSTERS | {r["cluster"] for r in selected}
    fields = (*FIELDS, *(r["field"] for r in selected if "field" in r and (r["field"].startswith("zbee_zcl.") or r["field"].startswith("zbee_zcl_"))))
    records = load_network_keys(args.keys_file) if args.keys_file.is_file() else []
    redact = key_redactor(records)
    env = os.environ.copy()
    temp_config = create_tshark_key_config(records)
    if temp_config:
        env["WIRESHARK_CONFIG_DIR"] = temp_config.name
    else:
        print("No keys loaded from the JSON file; TShark may use its normal profile. Check security summary.", file=sys.stderr)
    print(f"Testing {device_key}, PAN 0x{pan:04x}, NWK 0x{nwk:04x}", file=sys.stderr)
    print("Definitions: " + redact(str(args.definitions.resolve())), file=sys.stderr)
    print("Matching custom definitions: " + (", ".join(r["name"] for r in selected) or "(none)"), file=sys.stderr)
    for line in fingerprint_diagnostics(meta, rules, selected):
        print(redact(line), file=sys.stderr)
    filters = f"zbee_nwk.src == 0x{nwk:04x} && (wpan.src_pan == 0x{pan:04x} || wpan.dst_pan == 0x{pan:04x})"
    cmd = [tshark, "-n", "-r", str(args.pcap.resolve()), "-Y", filters, "-T", "ek"]
    if registry.requires_raw_ek or args.show_payloads:
        cmd.append("-x")
    counts = Counter()
    seen_clusters = Counter()
    decoded = Counter()
    measurements = Counter({k: 0 for k in ("percentage_reported", "percentage_estimated", "percentage_unknown",
                                         "voltage", "voltage_unknown", "low_alarm_asserted", "low_alarm_clear", "battery_state")})
    proc = None
    try:
        with tempfile.TemporaryFile(mode="w+b") as stderr:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=stderr, env=env, text=True, encoding="utf-8", errors="replace")
            assert proc.stdout is not None
            for line in proc.stdout:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    counts["invalid_ek_lines"] += 1
                    continue
                if not isinstance(record, dict):
                    continue
                layers = record.get("layers")
                if not isinstance(layers, dict):
                    layers = record.get("_source", {}).get("layers") if isinstance(record.get("_source"),dict) else None
                if not isinstance(layers, dict):
                    continue
                packet = normalize_packet(record, args.channel, resolver, registry)
                if packet is None:
                    continue
                resolution = resolver.resolve_packet(packet)["source"]
                counts["source_frames"] += 1
                if resolution.get("stable_key") != device_key or resolution.get("address_layer") != "nwk":
                    counts["unresolved_or_conflicting_identity"] += 1
                    continue
                security = packet.get("security_state","unknown")
                counts["security:" + security] += 1
                f = Fields(layers)
                cluster = f.integer("zbee_aps.cluster","zbee_zcl.cluster",maximum=65535)
                if cluster is None:
                    counts["no_decoded_cluster"] += 1
                    continue
                seen_clusters[f"0x{cluster:04x}"] += 1
                if cluster not in clusters:
                    continue
                if packet["is_malformed"] or packet["is_truncated"] or str(packet["fcs_status"]).lower() in ("false","0","bad","invalid","incorrect"):
                    counts["invalid_candidate_frame"] += 1
                    continue
                if security in ("encrypted","partially_decrypted"):
                    counts["encrypted_candidate_frame"] += 1
                    continue
                events = packet["battery_events"]
                for e in events:
                    decoded[e["decoder"]] += 1
                battery_measurement_counts(events, measurements)
                # Baseline is the same registry with no optional definitions.
                baseline = standard.decode(layers)
                found = {}
                for name in dict.fromkeys(fields):
                    values = field_values(f,name)
                    if values:
                        found[name] = values if args.show_payloads else len(values)
                row = {
                    "frame": packet["frame_number"],
                    "timestamp_utc": utc(packet["timestamp"]),
                    "device_key": device_key,
                    "cluster": f"0x{cluster:04x}",
                    "attribute_ids": [f"0x{x:04x}" for x in sorted(x for x in attr_ids(f) if isinstance(x,int))],
                    "command_id": packet.get("command_id"),
                    "security": security,
                    "fcs_status": packet["fcs_status"],
                    "standard_events": baseline,
                    "candidate_events": events,
                    "payload_fields" if args.show_payloads else "field_value_counts": found,
                }
                output(row, redact)
                counts["candidate_frames"] += 1
            status = proc.wait()
            if status:
                stderr.seek(0)
                msg = stderr.read(4096).decode("utf-8","replace")
                print("TShark failed: "+redact(msg), file=sys.stderr)
                return status
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            proc.wait()
        if temp_config:
            temp_config.cleanup()
    print(json.dumps({"summary":dict(counts), "clusters":dict(seen_clusters),
                      "decoded_events_by_decoder":dict(decoded),
                      "battery_measurements":dict(measurements)}, indent=2), file=sys.stderr)
    if not counts["candidate_frames"]:
        print("No valid candidate cluster frames. Confirm PCAP duration, source address, PAN and decryption.", file=sys.stderr)
    elif not decoded:
        print("Candidate frames found but no readings. Inspect fields locally; the payload may not be exposed or match the configured format.", file=sys.stderr)
    elif not (measurements["percentage_reported"] or measurements["percentage_estimated"] or measurements["voltage"]):
        print("No valid numerical battery readings decoded. Alarm clear/asserted and battery state are not numerical readings; missing or undecoded frames cannot rule out other reports.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as e:
        print(f"Verification failed: {e}",file=sys.stderr)
        raise SystemExit(2)
