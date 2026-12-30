"""Persistent battery state and normalized event history.

Stable state is keyed by ExtPANID + IEEE. Legacy TSV-only inventory receives
session-local readings, never a cross-session identity. No payloads are saved.
"""
from __future__ import annotations

import json
import math
if __package__:
    from . import learning
    from .battery_decoders import legacy_verification
else:
    import learning
    from battery_decoders import legacy_verification


STATE_COLUMNS = {
    "stable_key":"TEXT", "ieee":"TEXT", "manufacturer":"TEXT", "model_id":"TEXT",
    "metadata_json":"TEXT", "last_battery_report":"REAL", "last_battery_change":"REAL",
    "battery_low":"INTEGER", "battery_low_at":"REAL", "battery_state":"TEXT",
    "battery_state_at":"REAL", "percentage_source":"TEXT", "percentage_decoder":"TEXT",
    "voltage_decoder":"TEXT", "low_decoder":"TEXT", "last_decoder":"TEXT",
    "percentage_experimental":"INTEGER", "voltage_experimental":"INTEGER",
    "last_decode_failure":"REAL",
    "preferred_voltage_v":"REAL", "preferred_voltage_at":"REAL",
    "preferred_voltage_decoder":"TEXT", "preferred_voltage_experimental":"INTEGER",
    "preferred_voltage_preference_seconds":"INTEGER",
    "fallback_voltage_v":"REAL", "fallback_voltage_at":"REAL",
    "fallback_voltage_decoder":"TEXT", "fallback_voltage_experimental":"INTEGER",
    "percentage_verification_level":"TEXT", "voltage_verification_level":"TEXT",
    "preferred_voltage_verification_level":"TEXT", "fallback_voltage_verification_level":"TEXT",
    "low_verification_level":"TEXT", "state_verification_level":"TEXT",
    "state_decoder":"TEXT", "last_decoder_verification_level":"TEXT",
}
PERSIST_FIELDS = (
    "last_tx","battery_pct","battery_pct_at","battery_voltage_v","battery_voltage_at",
    "last_battery_report","last_battery_change","battery_low","battery_low_at","battery_state",
    "battery_state_at","percentage_source","percentage_decoder","voltage_decoder",
    "low_decoder","last_decoder","last_decode_failure","percentage_experimental","voltage_experimental",
    "preferred_voltage_v","preferred_voltage_at","preferred_voltage_decoder","preferred_voltage_experimental",
    "preferred_voltage_preference_seconds","fallback_voltage_v","fallback_voltage_at",
    "fallback_voltage_decoder","fallback_voltage_experimental",
    "percentage_verification_level","voltage_verification_level",
    "preferred_voltage_verification_level","fallback_voltage_verification_level",
    "low_verification_level","state_verification_level","state_decoder","last_decoder_verification_level",
)


def ensure_schema(db):
    existing={r[1] for r in db.execute("PRAGMA table_info(device_activity)")}
    for name,kind in STATE_COLUMNS.items():
        if name not in existing:
            db.execute(f"ALTER TABLE device_activity ADD COLUMN {name} {kind}")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS persistent_device_state(
        stable_key TEXT PRIMARY KEY, state_json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS battery_events(
        id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, device_key TEXT NOT NULL,
        stable_key TEXT, timestamp REAL NOT NULL, extpanid TEXT, ieee TEXT,
        manufacturer TEXT, model_id TEXT, decoder TEXT NOT NULL,
        source_cluster INTEGER NOT NULL, source_attribute INTEGER,
        source_datapoint INTEGER, source_command INTEGER,
        battery_pct REAL, battery_voltage_mv REAL, battery_low INTEGER,
        battery_state TEXT, percentage_source TEXT, experimental INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_battery_stable_time ON battery_events(stable_key,timestamp,id);
    CREATE INDEX IF NOT EXISTS idx_battery_session_time ON battery_events(session_id,device_key,timestamp,id);
    CREATE INDEX IF NOT EXISTS idx_battery_time ON battery_events(timestamp,id);
    """)
    if "voltage_preference_seconds" not in {r[1] for r in db.execute("PRAGMA table_info(battery_events)")}:
        db.execute("ALTER TABLE battery_events ADD COLUMN voltage_preference_seconds INTEGER")
    for column in ("verification_level","software_build_id"):
        if column not in {r[1] for r in db.execute("PRAGMA table_info(battery_events)")}:
            db.execute(f"ALTER TABLE battery_events ADD COLUMN {column} TEXT")
    learning.ensure_schema(db)
    db.commit()


# Exact shipped IKEA fingerprints for which an old generic ZCL percentage is
# not proof of correct scaling. This list concerns historical provenance only;
# actual decoding and firmware cutovers are entirely in external definitions.
IKEA_SCALING_MODELS=frozenset((
    "TRADFRI motion sensor", "TRADFRI remote control", "Remote Control N2",
    "TRADFRI on/off switch", "KNYCKLAN Open/Close remote",
    "TRADFRI SHORTCUT Button", "SYMFONISK Sound Controller",
    "TRADFRI open/close remote", "TRADFRI wireless dimmer",
    "FYRTUR block-out roller blind", "KADRILJ roller blind",
    "PRAKTLYSING cellular blind", "TREDANSEN block-out cellul blind",
))


def historical_level(decoder,experimental,manufacturer,model_id,percentage=False,stored_level=None):
    # Some earlier releases labelled generic Zigbee percentages as verified
    # without accounting for this model's scaling. Retain the stored value,
    # timestamps and explicit capture-verified evidence, but flag the generic
    # interpretation as experimental at read time (including old upstream labels).
    if (percentage and decoder=="standard_zcl" and
            manufacturer=="IKEA of Sweden" and model_id in IKEA_SCALING_MODELS
            and stored_level!="capture_verified"):
        return "experimental"
    return stored_level or legacy_verification(decoder,experimental,manufacturer,model_id)


def fill_verification(row):
    """Resolve effective provenance without recalculating historical values."""
    for prefix,value_field in (("percentage","battery_pct_at"),("voltage","battery_voltage_at"),
            ("preferred_voltage","preferred_voltage_at"),("fallback_voltage","fallback_voltage_at"),
            ("low","battery_low_at"),("state","battery_state_at"),("last_decoder","last_battery_report")):
        field=prefix+"_verification_level"
        decoder=row.get("last_decoder" if prefix=="last_decoder" else prefix+"_decoder")
        if row.get(field) is None and prefix=="last_decoder":
            # The old event may be identifiable via its most recent dimension.
            for dim,at in (("percentage","battery_pct_at"),("voltage","battery_voltage_at"),
                           ("preferred_voltage","preferred_voltage_at"),("fallback_voltage","fallback_voltage_at"),
                           ("low","battery_low_at"),("state","battery_state_at")):
                if decoder and row.get(dim+"_decoder")==decoder and row.get(at)==row.get(value_field):
                    row[field]=row.get(dim+"_verification_level")
                    if row[field] is not None:
                        break
        # A corresponding generic percentage, unlike a voltage, can be
        # mis-scaled on these IKEA fingerprints even with an older explicit
        # upstream label. The newest event may also be that percentage alone.
        percentage=(prefix=="percentage" or (prefix=="last_decoder" and
            decoder==row.get("percentage_decoder") and row.get("battery_pct_at") is not None
            and row.get(value_field)==row.get("battery_pct_at")
            and not (decoder==row.get("voltage_decoder") and row.get(value_field)==row.get("battery_voltage_at"))))
        row[field]=historical_level(decoder,row.get(prefix+"_experimental"),
            row.get("manufacturer"),row.get("model_id"),percentage,row.get(field))
        if row[field] is None and row.get(value_field) is not None:
            row[field]="experimental"
        if prefix in ("percentage","voltage","preferred_voltage","fallback_voltage") and row[field] is not None:
            row[prefix+"_experimental"]=int(row[field]=="experimental")


def event_verification(e,row):
    return historical_level(e.get("decoder"),e.get("experimental"),
                    row.get("manufacturer"),row.get("model_id"),"battery_pct" in e,e.get("verification_level")) or "experimental"


def new_inventory(db,sid,resolver):
    for (epid,pan,addr),meta in resolver.metadata.items():
        key=f"{epid}:{pan:04x}:{addr:04x}"
        stable=meta["stable_key"]
        cursor=db.execute("""UPDATE device_activity SET stable_key=?,ieee=?,manufacturer=?,model_id=?,metadata_json=?
                             WHERE session_id=? AND device_key=?""",
                          (stable,meta["ieee"],meta["manufacturer"],meta["model_id"],json.dumps(meta),sid,key))
        if not cursor.rowcount:
            continue
        row=db.execute("SELECT state_json FROM persistent_device_state WHERE stable_key=?",(stable,)).fetchone()
        if row:
            values=json.loads(row[0])
            values.update(manufacturer=meta["manufacturer"],model_id=meta["model_id"])
            fill_verification(values)
            db.execute(f"UPDATE device_activity SET {','.join(k+'=?' for k in PERSIST_FIELDS)} WHERE session_id=? AND device_key=?",
                       (*(values.get(k) for k in PERSIST_FIELDS),sid,key))


def get_row(db,sid,key):
    cursor=db.execute("SELECT * FROM device_activity WHERE session_id=? AND device_key=?",(sid,key))
    row=cursor.fetchone()
    if row is None:
        return None
    result=dict(zip((x[0] for x in cursor.description),row))
    fill_verification(result)
    return result


def persist(db,row):
    stable=row.get("stable_key")
    if stable:
        db.execute("""INSERT INTO persistent_device_state VALUES (?,?)
                      ON CONFLICT(stable_key) DO UPDATE SET state_json=excluded.state_json""",
                   (stable,json.dumps({k:row.get(k) for k in PERSIST_FIELDS},allow_nan=False)))


def update_transmission(db,sid,key,ts,identity=None):
    row=get_row(db,sid,key)
    if not row or (identity is not None and row["stable_key"] and row["stable_key"]!=identity):
        return
    db.execute("""UPDATE device_activity SET first_tx=MIN(COALESCE(first_tx,?),?),
                  last_tx=MAX(COALESCE(last_tx,?),?) WHERE session_id=? AND device_key=?""",
               (ts,ts,ts,ts,sid,key))
    if row["last_tx"] is None or ts>row["last_tx"]:
        row["last_tx"]=ts
        learning.observe(db,row["stable_key"],"transmission",sid,ts)
        persist(db,row)


def apply_voltage_selection(row, as_of):
    """Select the latest usable voltage without erasing either source.

    A preferred reading wins during its freshness window. After that, a
    newer valid nonpreferred report can take over; otherwise the preferred
    value remains last-known, with its original timestamp and a stale label.
    Also usable on old rows that have only the legacy voltage columns.
    """
    preferred_at=row.get("preferred_voltage_at")
    if preferred_at is None:
        row["voltage_source_status"]="standard_or_other" if row.get("battery_voltage_v") is not None else "unknown"
        return
    fallback_at=row.get("fallback_voltage_at")
    if as_of-preferred_at<=row["preferred_voltage_preference_seconds"]:
        prefix,status="preferred","preferred"
    elif fallback_at is not None and fallback_at>preferred_at and row.get("fallback_voltage_v") is not None:
        prefix,status="fallback","fallback"
    else:
        prefix,status="preferred","last_known_preferred"
    for field in ("v","at","decoder","experimental","verification_level"):
        target="battery_voltage_"+field if field in ("v","at") else "voltage_"+field
        row[target]=row.get(prefix+"_voltage_"+field)
    row["voltage_source_status"]=status


def update_voltage(row,e,ts):
    """Record source-specific observations and return a real selected-value change."""
    apply_voltage_selection(row,ts)
    old_value=row.get("battery_voltage_v")
    old_decoder=row.get("voltage_decoder")
    val=e["battery_voltage_mv"]
    val=val/1000 if val is not None else None
    level=event_verification(e,row)
    hold=e.get("voltage_preference_seconds")
    if hold and val is not None:
        prefix="preferred"
        row["preferred_voltage_preference_seconds"]=hold
    else:
        prefix="fallback"
        # Preserve a valid fallback for preferred-source devices on an
        # unknown report; ordinary devices retain legacy unknown handling.
        if val is None and row.get("preferred_voltage_at") is not None:
            return False
    if row.get(prefix+"_voltage_at") is not None and ts<row[prefix+"_voltage_at"]:
        return False
    previous_source_value=row.get(prefix+"_voltage_v")
    previous_source_decoder=row.get(prefix+"_voltage_decoder")
    row.update({prefix+"_voltage_v":val,prefix+"_voltage_at":ts,
                prefix+"_voltage_decoder":e["decoder"],
                prefix+"_voltage_experimental":int(level=="experimental"),
                prefix+"_voltage_verification_level":level})
    if row.get("preferred_voltage_at") is None:
        row.update(battery_voltage_v=val,battery_voltage_at=ts,voltage_decoder=e["decoder"],
                   voltage_experimental=int(level=="experimental"),voltage_verification_level=level)
    apply_voltage_selection(row,ts)
    # A source change (coarse vs precise) alone is not a battery-value
    # change. Compare against the previous measurement from the same
    # source even when it was not selected at the time.
    if row.get("preferred_voltage_at") is None:
        return old_value!=row["battery_voltage_v"]
    if row["voltage_source_status"]=="preferred" and prefix!="preferred":
        return False
    if row["voltage_decoder"]!=e["decoder"] or row["battery_voltage_at"]!=ts:
        return False
    if previous_source_decoder==e["decoder"]:
        return previous_source_value!=val
    return old_value is None or (old_decoder==e["decoder"] and old_value!=val)


def update_battery(db,sid,key,source,packet):
    row=get_row(db,sid,key)
    if not row or source.get("identity_conflict"):
        return
    # Stable state must agree with the source resolution, not only the NWK.
    if row["stable_key"] and row["stable_key"]!=source.get("stable_key"):
        return
    ts=packet["timestamp"]
    events=packet.get("battery_events",[])
    if packet.get("security_state") in ("encrypted","partially_decrypted"):
        if row["last_decode_failure"] is None or ts>row["last_decode_failure"]:
            row["last_decode_failure"]=ts
            db.execute("UPDATE device_activity SET last_decode_failure=? WHERE session_id=? AND device_key=?",(ts,sid,key))
            persist(db,row)
        return
    if not events:
        return
    # Suppress duplicate reports with the same normalized source and timestamp,
    # including short MAC retransmissions of the exact frame (checked upstream).
    changed=False
    accepted=False
    software_build_id=json.loads(row.get("metadata_json") or "{}").get("software_build_id")
    for e in events:
        if row["last_battery_report"] is not None and ts<row["last_battery_report"]:
            continue
        dimensions=[("battery_pct","battery_pct_at","percentage_decoder"),
                    ("battery_voltage_mv","battery_voltage_at","voltage_decoder"),
                    ("battery_low","battery_low_at","low_decoder"),
                    ("battery_state","battery_state_at","state_decoder")]
        if not any(k in e for k,_,_ in dimensions):
            continue
        old=db.execute("""SELECT 1 FROM battery_events WHERE session_id=? AND device_key=?
                   AND timestamp=? AND decoder=? AND source_attribute IS ? AND source_datapoint IS ?
                   AND battery_pct IS ? AND battery_voltage_mv IS ? AND battery_low IS ? AND battery_state IS ?
                   LIMIT 1""",(sid,key,ts,e["decoder"],e.get("source_attribute"),e.get("source_datapoint"),
                                e.get("battery_pct"),e.get("battery_voltage_mv"),e.get("battery_low"),e.get("battery_state"))).fetchone()
        if old:
            continue
        level=event_verification(e,row)
        db.execute("""INSERT INTO battery_events(session_id,device_key,stable_key,timestamp,extpanid,ieee,
                   manufacturer,model_id,decoder,source_cluster,source_attribute,source_datapoint,source_command,
                   battery_pct,battery_voltage_mv,battery_low,battery_state,percentage_source,experimental,voltage_preference_seconds,verification_level,software_build_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (sid,key,row["stable_key"],ts,source.get("epid"),row["ieee"],row["manufacturer"],row["model_id"],
                    e["decoder"],e["source_cluster"],e.get("source_attribute"),e.get("source_datapoint"),e.get("source_command"),
                    e.get("battery_pct"),e.get("battery_voltage_mv"),e.get("battery_low"),e.get("battery_state"),
                    e.get("percentage_source"),int(level=="experimental"),e.get("voltage_preference_seconds"),level,software_build_id))
        accepted=True
        for field,at,decoder in dimensions:
            if field not in e or (row[at] is not None and ts<row[at]):
                continue
            if field=="battery_voltage_mv":
                changed=update_voltage(row,e,ts) or changed
                continue
            storage=field
            val=e[field]
            # Voltage-derived estimates never replace an existing reported
            # percentage. Keep the estimate as its own historical event.
            if field=="battery_pct" and e.get("percentage_source")=="estimated" and row["percentage_source"]=="reported" and row["battery_pct"] is not None:
                continue
            if row[storage]!=val:
                changed=True
            row[storage]=val
            row[at]=ts
            if decoder:
                row[decoder]=e["decoder"]
                row[decoder.removesuffix("_decoder")+"_verification_level"]=level
            if field=="battery_pct":
                row["percentage_source"]=e.get("percentage_source")
                row["percentage_experimental"]=int(level=="experimental")
        row["last_decoder"]=e["decoder"]
        row["last_decoder_verification_level"]=level
    if accepted:
        learning.observe(db,row["stable_key"],"battery",sid,ts,row.get("last_decode_failure"))
        row["last_battery_report"]=ts
        if changed:
            row["last_battery_change"]=ts
        db.execute(f"UPDATE device_activity SET {','.join(k+'=?' for k in PERSIST_FIELDS)} WHERE session_id=? AND device_key=?",
                   (*(row.get(k) for k in PERSIST_FIELDS),sid,key))
        persist(db,row)


def history(db,key,session_id,limit=500,*,start=None,end=None):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='battery_events'").fetchone():
        return []
    if key.count(":")==1:
        where="stable_key=?"
        args=(key,)
    else:
        where="device_key=? AND session_id=?"
        args=(key,session_id)
    if start is not None:
        where+=" AND timestamp>=?"
        args+= (start,)
    if end is not None:
        where+=" AND timestamp<=?"
        args+= (end,)
    cur=db.execute(f"SELECT * FROM battery_events WHERE {where} ORDER BY timestamp DESC,id DESC LIMIT ?",(*args,limit))
    rows=[dict(zip((x[0] for x in cur.description),r)) for r in reversed(cur.fetchall())]
    for e in rows:
        e["verification_level"]=historical_level(e["decoder"],e.get("experimental"),
            e.get("manufacturer"),e.get("model_id"),e.get("source_cluster")==1 and e.get("source_attribute")==33,
            e.get("verification_level")) or "experimental"
        # Expose the compatibility flag consistently, including legacy history.
        e["experimental"]=int(e["verification_level"]=="experimental")
    return rows
