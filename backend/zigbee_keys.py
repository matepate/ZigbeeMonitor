"""Load per-network Zigbee keys and prepare an isolated TShark config directory."""
from __future__ import annotations

import csv
import json
import re
import tempfile
from pathlib import Path
from typing import Any


def _epid(value: Any, where: str) -> str:
    text = str(value or "").strip().lower().removeprefix("0x").replace(":", "").replace("-", "")
    if not re.fullmatch(r"[0-9a-f]{16}", text):
        raise ValueError(f"{where}: EPID must be exactly 16 hexadecimal digits")
    return text


def _key(value: Any, where: str) -> str:
    text = str(value or "").strip().replace(":", "").replace("-", "").replace(" ", "")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", text):
        raise ValueError(f"{where}: key must be exactly 16 bytes (32 hexadecimal digits)")
    return ":".join(text[i:i + 2].upper() for i in range(0, 32, 2))


def load_network_keys(path: Path) -> list[dict[str, str]]:
    """Return unique TShark key records, retaining EPID in labels for traceability."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}:{exc.lineno}: invalid JSON: {exc.msg}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("networks", []), list):
        raise ValueError(f"{path}: expected an object containing a 'networks' array")

    records: list[dict[str, str]] = []
    seen: set[str] = set()
    for network_index, network in enumerate(data.get("networks", []), 1):
        where = f"{path}: networks[{network_index - 1}]"
        if not isinstance(network, dict):
            raise ValueError(f"{where}: expected an object")
        epid = _epid(network.get("epid"), where)
        network_name = str(network.get("name") or epid).strip()
        for key_group in ("network_keys", "link_keys"):
            values = network.get(key_group, [])
            if not isinstance(values, list):
                raise ValueError(f"{where}.{key_group}: expected an array")
            for key_index, entry in enumerate(values, 1):
                item_where = f"{where}.{key_group}[{key_index - 1}]"
                if isinstance(entry, str):
                    key_value, label = entry, f"{network_name} {key_group[:-1]} {key_index}"
                elif isinstance(entry, dict):
                    key_value = entry.get("key")
                    label = str(entry.get("label") or f"{network_name} {key_group[:-1]} {key_index}").strip()
                else:
                    raise ValueError(f"{item_where}: expected a key string or object")
                normalized = _key(key_value, item_where)
                if normalized not in seen:
                    seen.add(normalized)
                    records.append({
                        "epid": epid,
                        "key": normalized,
                        "label": f"{network_name} [{epid}] - {label}"[:120],
                        "kind": "network" if key_group == "network_keys" else "link",
                    })
    return records


def create_tshark_key_config(records: list[dict[str, str]]) -> tempfile.TemporaryDirectory | None:
    """Create a private, disposable WIRESHARK_CONFIG_DIR containing zigbee_pc_keys."""
    if not records:
        return None
    temp = tempfile.TemporaryDirectory(prefix="zigbee-monitor-wireshark-")
    config_dir = Path(temp.name)
    os_chmod = __import__("os").chmod
    os_chmod(config_dir, 0o700)
    key_file = config_dir / "zigbee_pc_keys"
    with key_file.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL, lineterminator="\n")
        for record in records:
            writer.writerow((record["key"], "Normal", record["label"]))
    os_chmod(key_file, 0o600)
    return temp


def key_redactor(records: list[dict[str, str]]):
    """Hide configured key representations if TShark echoes a UAT error."""
    patterns = []
    for record in records:
        key = record["key"].replace(":", "")
        patterns.append(r"[:\-\s]*".join(re.escape(key[i:i+2]) for i in range(0, len(key), 2)))
    pattern = re.compile("|".join(patterns), re.IGNORECASE) if patterns else None
    return lambda text: pattern.sub("[REDACTED KEY]", text) if pattern else text
