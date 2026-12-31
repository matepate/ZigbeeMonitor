#!/usr/bin/env python3
"""Export ioBroker Zigbee device names and network identities for Wireshark."""

import argparse
import json
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path

if __package__:
    from .iobroker_names import load_object_names
else:
    from iobroker_names import load_object_names

SCRIPT_DIR = Path(__file__).resolve().parent
LUA_PLUGIN_SOURCE = SCRIPT_DIR / "zigbee_names_epid.lua"

# Optional custom names, based on stable IEEE addresses.
# Use lowercase, separator-free 16-digit IEEE addresses as keys.
CUSTOM_NAMES = {
    # "00158d0001ef5edd": "Living Room Motion Sensor",
    # "7cb03eaa00ad2bc9": "Kitchen Plug",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Export device names from one or more ioBroker shepherd.db files. "
            "Each network also needs its matching nvbackup.json."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Example:\n"
            "  python3 export_zigbee_epid.py \\\n"
            "    --network zigbee.0 /path/zigbee.0/shepherd.db /path/zigbee.0/nvbackup.json \\\n"
            "    --network zigbee.2 /path/zigbee.2/shepherd.db /path/zigbee.2/nvbackup.json \\\n"
            "    --output zigbee_devices.tsv --install\n"
        ),
    )
    parser.add_argument(
        "--network",
        action="append",
        nargs=3,
        metavar=("NAME", "SHEPHERD_DB", "NVBACKUP_JSON"),
        required=True,
        help="Network label, shepherd.db path, and matching nvbackup.json path; repeat per network.",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("zigbee_devices.tsv"),
        help="Output TSV path (default: ./zigbee_devices.tsv).",
    )
    parser.add_argument(
        "--objects", type=Path,
        help="ioBroker objects.jsonl or objects.json snapshot containing device common.name values.",
    )
    parser.add_argument(
        "--name-language", default="de",
        help="Preferred language for localized ioBroker device names (default de, then en).",
    )
    parser.add_argument(
        "--instance", action="append", nargs=2, default=[], metavar=("NAME", "ZIGBEE_INSTANCE"),
        help="Map a custom --network label to its actual ioBroker instance, e.g. --instance Home zigbee.0.",
    )
    parser.add_argument(
        "--types-only", action="store_true",
        help="Write only the companion .types.tsv file; preserve the existing device-name TSV.",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="Also install the Lua plugin and generated TSV in Wireshark's personal plugin directory.",
    )
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        help=(
            "Override the Wireshark plugin directory. Default on Linux: "
            "~/.local/lib/wireshark/plugins."
        ),
    )
    args = parser.parse_args()
    if args.types_only and args.install:
        parser.error("--types-only cannot be combined with --install")
    if args.types_only and args.objects:
        parser.error("--objects updates names; omit --types-only")
    labels = {n[0] for n in args.network}
    for label, instance in args.instance:
        if label not in labels or not re.fullmatch(r"zigbee\.\d+", instance, re.I):
            parser.error("--instance requires an existing --network label and zigbee.N")
    if len(dict(args.instance)) != len(args.instance):
        parser.error("Duplicate --instance mapping")
    return args


def clean_name(value):
    return re.sub(r"[\t\r\n]", " ", str(value)).strip()


def normalize_ieee(value):
    """Return a 16-digit lowercase IEEE address without separators."""
    if value is None:
        return None
    text = str(value).strip().lower()
    text = re.sub(r"^0x", "", text)
    text = re.sub(r"[^0-9a-f]", "", text)
    return text if len(text) == 16 else None


def parse_pan_id(value):
    """nvbackup.json stores PAN ID as hexadecimal, even if digits-only."""
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    return int(text, 16)


def find_key_recursive(obj, wanted_names):
    wanted = {name.lower().replace("_", "") for name in wanted_names}
    if isinstance(obj, dict):
        for key, value in obj.items():
            normalized_key = str(key).lower().replace("_", "")
            if normalized_key in wanted:
                return value
        for value in obj.values():
            found = find_key_recursive(value, wanted_names)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = find_key_recursive(value, wanted_names)
            if found is not None:
                return found
    return None


def parse_extended_pan_id(value):
    """Accept an 8-byte hex string or an array of eight byte values."""
    if value is None:
        raise ValueError("Extended PAN ID is missing")
    if isinstance(value, list):
        if len(value) != 8:
            raise ValueError(
                f"Extended PAN ID byte array must contain 8 bytes, got {len(value)}"
            )
        try:
            result = "".join(f"{int(byte):02x}" for byte in value)
        except (TypeError, ValueError) as error:
            raise ValueError("Extended PAN ID contains an invalid byte") from error
    else:
        result = str(value).strip().lower()
        result = result.removeprefix("0x")
        result = re.sub(r"[^0-9a-f]", "", result)
    if len(result) != 16:
        raise ValueError(f"Extended PAN ID must be 16 hex digits, got {value!r}")
    return result


def load_network_info(backup_path):
    """Read PAN ID and Extended PAN ID from the ioBroker nvbackup.json."""
    backup_path = Path(backup_path).expanduser()
    if not backup_path.is_file():
        raise FileNotFoundError(f"Network backup not found: {backup_path}")
    with backup_path.open("r", encoding="utf-8") as backup_file:
        backup = json.load(backup_file)

    pan_value = find_key_recursive(backup, {"pan_id", "panID", "panId"})
    epid_value = find_key_recursive(
        backup,
        {"extended_pan_id", "extendedPanID", "extPanId", "extendedPanId"},
    )
    if pan_value is None:
        raise ValueError(f"PAN ID not found in {backup_path}")
    if epid_value is None:
        raise ValueError(f"Extended PAN ID not found in {backup_path}")

    pan_id = parse_pan_id(pan_value)
    epid = parse_extended_pan_id(epid_value)
    if not 0 <= pan_id <= 0xFFFF:
        raise ValueError(f"PAN ID out of range in {backup_path}: {pan_value!r}")
    return pan_id, epid


def get_nwk(value):
    """Parse a device NWK address from shepherd.db."""
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if text.startswith("0x"):
        return int(text, 16)
    if re.search(r"[a-f]", text):
        return int(text, 16)
    return int(text, 10)


def get_device_name(device, ieee_raw, ieee_normalized, assigned_name=None, include_model=False):
    model = " ".join(clean_name(v) for v in (device.get("manufName"), device.get("modelId")) if v)
    custom = CUSTOM_NAMES.get(ieee_normalized)
    old_name = custom or device.get("friendlyName") or device.get("name") or model or ieee_raw
    if not include_model:
        return clean_name(old_name)
    # Keep explicitly customized labels, and include the actual ioBroker name
    # rather than silently replacing either with the hardware identifier.
    primary = []
    for value in (custom, assigned_name, None if custom or assigned_name else old_name):
        if value:
            value = clean_name(value)
            if value and value.casefold() not in {x.casefold() for x in primary}:
                primary.append(value)
    if model and model.casefold() not in {x.casefold() for x in primary}:
        return " / ".join(primary) + " — " + model if primary else model
    return " / ".join(primary) or model or clean_name(ieee_raw)


def device_metadata(device, epid, pan, nwk, ieee, instance, assigned, display_name):
    """Export inventory facts and the documented 3RDS17BZ power-source correction; never infer chemistry or firmware."""
    def value(*keys):
        for key in keys:
            v = device.get(key)
            if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip():
                return clean_name(v)
        return None
    return {
        "extpanid": epid, "ieee": ieee, "pan_id": f"{pan:04x}", "nwk": f"{nwk:04x}",
        "name": display_name, "coordinator": instance, "iobroker_name": assigned,
        "manufacturer": value("manufName", "manufacturerName", "manufacturer"),
        "model_id": value("modelId", "modelID"),
        "commercial_model": value("commercialModel", "commercialModelName"),
        "firmware": value("firmwareVersion", "firmware"),
        "software_build_id": value("softwareBuildID", "softwareBuildId"),
        "power_source": "Battery" if value("modelId", "modelID")=="3RDS17BZ" else value("powerSource"),
        "battery_type": value("batteryType", "batteryChemistry"),
    }


def default_plugin_dir():
    # Wireshark's usual per-user Linux plugin directory.
    return Path.home() / ".local" / "lib" / "wireshark" / "plugins"


def install_plugin(tsv_path, plugin_dir):
    if not LUA_PLUGIN_SOURCE.is_file():
        raise FileNotFoundError(
            f"Lua plugin source not found next to exporter: {LUA_PLUGIN_SOURCE}"
        )
    plugin_dir.mkdir(parents=True, exist_ok=True)
    lua_target = plugin_dir / LUA_PLUGIN_SOURCE.name
    tsv_target = plugin_dir / "zigbee_devices.tsv"
    if LUA_PLUGIN_SOURCE.resolve() != lua_target.resolve():
        shutil.copy2(LUA_PLUGIN_SOURCE, lua_target)
    if tsv_path.resolve() != tsv_target.resolve():
        shutil.copy2(tsv_path, tsv_target)
    source_types = Path(str(tsv_path) + ".types.tsv")
    target_types = Path(str(tsv_target) + ".types.tsv")
    if source_types.is_file() and source_types.resolve() != target_types.resolve():
        shutil.copy2(source_types, target_types)
    source_power = Path(str(tsv_path) + ".power.tsv")
    target_power = Path(str(tsv_target) + ".power.tsv")
    if source_power.is_file() and source_power.resolve() != target_power.resolve():
        shutil.copy2(source_power,target_power)
    print(f"Installed Lua plugin: {lua_target}")
    print(f"Installed device map: {tsv_target}")
    print("Restart Wireshark to load the installed plugin.")


def main():
    args = parse_args()
    try:
        object_names = load_object_names(args.objects, args.name_language) if args.objects else {}
    except (OSError, ValueError) as error:
        print(f"ERROR: Cannot read ioBroker object names: {error}", file=sys.stderr)
        return 1
    instances = dict(args.instance)
    devices = defaultdict(list)
    device_types = defaultdict(set)
    power_sources = defaultdict(set)
    metadata = []
    total_devices = 0
    network_count = 0

    for source, db_arg, backup_arg in args.network:
        db_path = Path(db_arg).expanduser()
        backup_path = Path(backup_arg).expanduser()
        if not db_path.is_file():
            print(f"WARNING: Database not found for {source}: {db_path}", file=sys.stderr)
            continue
        try:
            pan_id, epid = load_network_info(backup_path)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(f"ERROR: Cannot read network identity for {source}: {error}", file=sys.stderr)
            continue

        print(
            f"Reading {source}: {db_path}\n"
            f"  PAN ID: 0x{pan_id:04X}\n"
            f"  Extended PAN ID: 0x{epid}"
        )
        source_count = 0
        named_count = 0
        instance = instances.get(source, source).lower()
        network_count += 1
        with db_path.open("r", encoding="utf-8") as db:
            for line_number, line in enumerate(db, start=1):
                try:
                    device = json.loads(line)
                    ieee_raw = str(device.get("ieeeAddr", "")).lower()
                    ieee = normalize_ieee(ieee_raw)
                    nwk = get_nwk(device["nwkAddr"])
                    if not ieee or not 0 <= nwk <= 0xFFFF:
                        continue
                    assigned = object_names.get((instance, ieee))
                    named_count += bool(assigned)
                    # NWK 0x0000 is the coordinator, independent of missing or
                    # conflicting model/friendlyName/type fields. Use the actual
                    # instance when --instance was given; otherwise the label.
                    role = re.sub(r"[ _-]", "", str(device.get("type", "")).lower())
                    if nwk == 0:
                        display_name = f"Coordinator [{clean_name(instances.get(source, source))}]"
                        role = "coordinator"
                    else:
                        name = get_device_name(device, ieee_raw, ieee, assigned, include_model=bool(args.objects))
                        display_name = f"{name} [{source}]"
                    entries = devices[(epid, pan_id, nwk)]
                    if display_name not in entries:
                        entries.append(display_name)
                    if role in ("coordinator", "router", "enddevice"):
                        device_types[(epid, pan_id, nwk)].add("end_device" if role == "enddevice" else role)
                    # Upstream model definition explicitly corrects the
                    # 3RDS17BZ's misreported mains power source.
                    power = "battery" if (device.get("modelId") or device.get("modelID"))=="3RDS17BZ" else str(device.get("powerSource","")).strip().casefold()
                    if power == "battery":
                        power_sources[(epid,pan_id,nwk)].add("battery")
                    elif power.startswith("mains") or power in ("dc source","dc"):
                        power_sources[(epid,pan_id,nwk)].add("mains")
                    if nwk < 0xfff8:
                        metadata.append(device_metadata(device, epid, pan_id, nwk, ieee,
                                                        instances.get(source, source), assigned, display_name))
                    source_count += 1
                    total_devices += 1
                except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                    continue
        coordinator_name = f"Coordinator [{clean_name(instances.get(source, source))}]"
        if coordinator_name not in devices[(epid, pan_id, 0)]:
            devices[(epid, pan_id, 0)].append(coordinator_name)
        device_types[(epid, pan_id, 0)].add("coordinator")
        print(f"  Found {source_count} devices")
        if args.objects:
            print(f"  Matched {named_count}/{source_count} ioBroker object names ({instance})")
            if not named_count and source_count:
                print(f"  WARNING: No object names for {source}; verify instance mapping and object snapshot.", file=sys.stderr)

    if network_count == 0:
        print("ERROR: No network databases were successfully processed.", file=sys.stderr)
        return 1

    output_path = args.output.expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not args.types_only:
        with output_path.open("w", encoding="utf-8") as out:
            for (epid, pan_id, nwk), entries in sorted(devices.items()):
                if len(entries) > 1:
                    print(
                        f"WARNING: EPID 0x{epid}, PAN 0x{pan_id:04X}, "
                        f"NWK 0x{nwk:04X}: " + ", ".join(entries)
                    )
                for name in entries:
                    out.write(f"{epid}\t{pan_id:04x}\t{nwk:04x}\t{name}\n")
    elif not output_path.is_file():
        print(f"ERROR: Existing name map not found: {output_path}", file=sys.stderr)
        return 1
    # Keep the original four-column TSV and Lua parser byte-compatible.
    type_path = Path(str(output_path) + ".types.tsv")
    with type_path.open("w", encoding="utf-8") as out:
        for (epid, pan_id, nwk), types in sorted(device_types.items()):
            # Preserve conflicting candidates; the monitor will flag them.
            for role in sorted(types):
                out.write(f"{epid}\t{pan_id:04x}\t{nwk:04x}\t{role}\n")
    print(f"Device types: {type_path} ({len(device_types)} addresses)")
    power_path = Path(str(output_path) + ".power.tsv")
    with power_path.open("w",encoding="utf-8") as out:
        for (epid,pan,nwk),sources in sorted(power_sources.items()):
            for source in sorted(sources):
                out.write(f"{epid}\t{pan:04x}\t{nwk:04x}\t{source}\n")
    print(f"Power sources: {power_path} ({len(power_sources)} addresses)")
    metadata_path = Path(str(output_path) + ".metadata.json")
    if not args.types_only:
        metadata_path.write_text(json.dumps({"schema_version": 1, "devices": metadata},
                                            ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Device metadata: {metadata_path} ({len(metadata)} records)")

    print()
    print(f"Exported {total_devices} devices")
    print(f"Unique EPID/PAN/NWK combinations: {len(devices)}")
    print(f"Networks processed: {network_count}")
    print(f"Name map: {output_path}" + (" (unchanged)" if args.types_only else ""))

    if args.install:
        plugin_dir = (args.plugin_dir or default_plugin_dir()).expanduser()
        try:
            install_plugin(output_path, plugin_dir)
        except OSError as error:
            print(f"ERROR: Plugin installation failed: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
