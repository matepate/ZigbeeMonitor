"""Optional metadata companion for the existing Wireshark-compatible TSV.

Short addresses are a capture-local lookup, never a persistent identity.
Conflicting or stale records are ignored rather than merged.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

HEX64 = re.compile(r"[0-9a-f]{16}\Z")
HEX16 = re.compile(r"[0-9a-f]{4}\Z")
TEXT_FIELDS = ("manufacturer", "model_id", "commercial_model", "firmware", "software_build_id",
               "power_source", "battery_type", "coordinator", "iobroker_name", "name")


def normalize_ieee(value):
    if not isinstance(value, str):
        return None
    s = value.strip().lower().removeprefix("0x").replace(":", "").replace("-", "")
    return s if HEX64.fullmatch(s) and s not in ("0000000000000000", "ffffffffffffffff") else None


def load_metadata(path, names):
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != 1 or not isinstance(raw.get("devices"), list):
        raise ValueError(f"{path}: invalid metadata schema")
    candidates = defaultdict(list)
    for row in raw["devices"]:
        if not isinstance(row, dict):
            raise ValueError(f"{path}: device must be an object")
        epid, pan, nwk, ieee = (row.get(k) for k in ("extpanid", "pan_id", "nwk", "ieee"))
        if not (isinstance(epid,str) and HEX64.fullmatch(epid) and isinstance(pan,str)
                and HEX16.fullmatch(pan) and isinstance(nwk,str) and HEX16.fullmatch(nwk)
                and normalize_ieee(ieee) == ieee and ieee is not None):
            raise ValueError(f"{path}: invalid device address")
        key = (epid, int(pan,16), int(nwk,16))
        if key not in names or key[2] >= 0xfff8:
            continue
        if row.get("name") not in names[key]:
            continue  # stale sidecar or unrelated TSV
        if any(row.get(k) is not None and not isinstance(row[k],str) for k in TEXT_FIELDS):
            raise ValueError(f"{path}: metadata values must be strings or null")
        item = {k: row.get(k) for k in TEXT_FIELDS}
        item.update(extpanid=epid, ieee=ieee, pan_id=pan, nwk=nwk, stable_key=f"{epid}:{ieee}")
        if item not in candidates[key]:
            candidates[key].append(item)
    # Reject even same-name conflicting device records; also reject duplicate
    # stable IDs at multiple addresses in the frozen inventory.
    result = {k: v[0] for k,v in candidates.items() if len(v)==1}
    aliases = defaultdict(list)
    for key,item in result.items():
        aliases[item["stable_key"]].append(key)
    return {k:v for k,v in result.items() if len(aliases[v["stable_key"]]) == 1}
