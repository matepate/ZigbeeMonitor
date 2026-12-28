"""Read ioBroker object snapshots without importing states, credentials or native data."""
import json
import re
from pathlib import Path

DEVICE_ID = re.compile(r"^(zigbee\.\d+)\.(?:0x)?([0-9a-f]{16})$", re.I)


def device_key(key):
    if not isinstance(key, str):
        return None
    match = DEVICE_ID.fullmatch(key.removeprefix("cfg.o."))
    return tuple(part.lower() for part in match.groups()) if match else None


def localized_name(value, language):
    if isinstance(value, dict):
        value = next((v for v in [value.get(language), value.get("en"), *value.values()]
                      if isinstance(v, str) and v.strip()), None)
    return re.sub(r"[\t\r\n]", " ", value).strip() if isinstance(value, str) else ""


def load_object_names(path, language="de"):
    """Read JSONL append-log or JSON object export; last record wins, incl. deletes."""
    path = Path(path).expanduser()
    names = {}

    def record(key, value):
        ident = device_key(key)
        if ident is None:
            return
        if isinstance(value, str):
            value = json.loads(value)
        # Clear an earlier name even if the latest object was deleted or renamed.
        names.pop(ident, None)
        if not isinstance(value, dict) or value.get("type") != "device":
            return
        if "_id" in value and device_key(value["_id"]) != ident:
            return
        common = value.get("common")
        name = localized_name(common.get("name"), language) if isinstance(common, dict) else ""
        if name:
            names[ident] = name

    def visit(value):
        if isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, dict):
            if "k" in value:
                record(value["k"], value.get("v"))
            elif "_id" in value:
                record(value["_id"], value)
            elif "id" in value and ("value" in value or "doc" in value):
                record(value["id"], value.get("doc", value.get("value")))
            elif isinstance(value.get("rows"), list):
                visit(value["rows"])
            elif isinstance(value.get("objects"), (dict,list)):
                visit(value["objects"])
            else:
                for key, obj in value.items():
                    record(key, obj)

    with path.open(encoding="utf-8-sig") as f:
        if path.suffix.lower() == ".jsonl":
            for line_number, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                    if not isinstance(value, dict):
                        raise ValueError("expected an object record")
                    visit(value)
                except (ValueError, TypeError) as error:
                    # Do not echo raw object content (may contain unrelated secrets).
                    raise ValueError(f"Invalid object record at line {line_number}") from error
        else:
            try:
                visit(json.load(f))
            except (ValueError, TypeError) as error:
                raise ValueError("Invalid ioBroker JSON object export") from error
    return names
