"""Bounded current-session device telemetry, independent of packet retention."""
from __future__ import annotations

import copy
import math
import re
from contextlib import closing
import sqlite3

if __package__:
    from .message_types import Fields, number, scalars
else:
    from message_types import Fields, number, scalars

DEFAULT_DEVICE_RULES = {
    "battery_low_pct": 20,
    "battery_recovery_margin_pct": 5,
    "battery_max_age_hours": 168,
    "inactivity_hours": 24,
    "inactivity_scope": "all",
    "devices": {},
}
KEY = re.compile(r"[0-9a-f]{16}:[0-9a-f]{4}:[0-9a-f]{4}\Z")


def validate_device_rules(raw):
    if not isinstance(raw, dict) or set(raw)-set(DEFAULT_DEVICE_RULES):
        raise ValueError("Invalid device_monitoring configuration")
    cfg = {**copy.deepcopy(DEFAULT_DEVICE_RULES), **raw}
    def limit(v, lo, hi, name, nullable=False):
        if nullable and v is None:
            return
        if type(v) not in (int,float) or not math.isfinite(v) or not lo <= v <= hi:
            raise ValueError(f"{name} must be {lo}..{hi}" + " or null"*nullable)
    limit(cfg["battery_low_pct"],0,99,"battery_low_pct",True)
    limit(cfg["battery_recovery_margin_pct"],.5,100,"battery_recovery_margin_pct")
    limit(cfg["battery_max_age_hours"],.01,8760,"battery_max_age_hours")
    limit(cfg["inactivity_hours"],.01,8760,"inactivity_hours",True)
    if cfg["inactivity_scope"] not in ("all","battery","end_device"):
        raise ValueError("inactivity_scope must be all, battery or end_device")
    if not isinstance(cfg["devices"],dict):
        raise ValueError("devices must be an object keyed by EPID:PAN:NWK")
    for key, rule in cfg["devices"].items():
        if not KEY.fullmatch(key) or not isinstance(rule,dict) or set(rule)-{"battery_low_pct","inactivity_hours","battery_powered"}:
            raise ValueError("Invalid device override: use lowercase EPID:PAN:NWK and supported settings")
        if "battery_low_pct" in rule:
            limit(rule["battery_low_pct"],0,99,"battery_low_pct",True)
        if "inactivity_hours" in rule:
            limit(rule["inactivity_hours"],.01,8760,"inactivity_hours",True)
        if "battery_powered" in rule and type(rule["battery_powered"]) is not bool:
            raise ValueError("battery_powered must be boolean")
    return cfg


def extract_battery(layers):
    """Read only typed, cluster-specific dissector values, never positional EK arrays."""
    # Avoid building a Fields index for unrelated frames.
    f = Fields(layers)
    if f.integer("zbee_aps.cluster","zbee_zcl.cluster",maximum=65535)!=1:
        return {}
    if f.integer("zbee_zcl.cmd.id") not in (1,10) or f.integer("zbee_zcl.type") not in (None,0):
        return {}
    if f.flag("zbee_zcl.dir") is False or f.flag("zbee_zcl.ms") is True or f.has("zbee_zcl.cmd.mc"):
        return {}
    if f.has("zbee_sec.encrypted_payload") or f.has("zbee_sec.encrypted_payload_sliced") or f.protocol("_ws.malformed"):
        return {}
    result={}
    for suffix,out,maximum,divisor in (("batt_percentage","battery_pct",200,2),("batt_voltage","battery_voltage_v",254,10)):
        field="zbee_zcl_general.power_config.attr."+suffix
        canonical=field.replace(".","_")
        keys={field,canonical,"zbee_zcl_general_"+canonical,"zbee_zcl_general_power_config_"+canonical,
              "zbee_zcl_"+canonical}
        values=[number(v) for key,value in f.fields if key in keys for v in scalars(value)]
        if not values:
            continue
        # Reject ambiguous duplicates, sentinel values and invalid encodings.
        # Explicit unknown is stored with its own timestamp, replacing old data.
        if len(set(values))==1 and values[0] is not None:
            n=values[0]
            result[out]=n/divisor if 0<=n<=maximum else None
    return result


def ensure_activity_schema(db):
    columns={r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}
    for name,kind in (("retention_settings","TEXT"),("activity_observed_since","REAL")):
        if name not in columns:
            db.execute(f"ALTER TABLE capture_sessions ADD COLUMN {name} {kind}")
    db.execute("""CREATE TABLE IF NOT EXISTS device_activity (
        session_id INTEGER NOT NULL, device_key TEXT NOT NULL, network_id TEXT NOT NULL,
        name TEXT NOT NULL, device_type TEXT NOT NULL, power_source TEXT,
        first_tx REAL, last_tx REAL, battery_pct REAL, battery_pct_at REAL,
        battery_voltage_v REAL, battery_voltage_at REAL,
        PRIMARY KEY(session_id,device_key))""")
    db.commit()


def initialize_inventory(db,sid,resolver):
    # Current-session only: no indefinite per-address state, and never transfer
    # short-address observations across re-joins/capture restarts.
    db.execute("DELETE FROM device_activity")
    for (epid,pan,addr),names in resolver.names.items():
        resolved=resolver.resolve(pan,addr)
        if resolved["status"]!="known" or not 0<=addr<0xfff8:
            continue
        key=(epid,pan,addr)
        kinds=resolver.device_types.get(key,set())
        kind="coordinator" if addr==0 else next(iter(kinds)) if len(kinds)==1 else "unknown"
        powers=resolver.power_sources.get(key,set())
        power=next(iter(powers)) if len(powers)==1 else None
        db.execute("""INSERT INTO device_activity(session_id,device_key,network_id,name,device_type,power_source)
                      VALUES(?,?,?,?,?,?)""",
                   (sid,f"{epid}:{pan:04x}:{addr:04x}",f"{epid}:{pan:04x}",resolved["name"] or f"0x{addr:04x}",kind,power))


def update_activity(db,sid,packet,source,network):
    if packet.get("is_malformed") or packet.get("is_truncated") or str(packet.get("fcs_status","")).lower().strip() in ("false","0","bad","invalid","incorrect"):
        return
    ts=packet.get("timestamp")
    if type(ts) not in (int,float) or not math.isfinite(ts):
        return
    key=source.get("device_key") if source.get("status")=="known" else None
    # Inactivity concerns observed transmissions. A routed packet is
    # evidence both of its logical NWK origin and of the physical short MAC
    # transmitter. Never count the destination, nor add unknown inventory.
    keys={key} if key else set()
    mac=packet.get("src_mac16")
    epid,pan=network.get("epid"),network.get("pan_id")
    if network.get("status")=="known" and epid and type(pan) is int and type(mac) is int and 0<=mac<0xfff8:
        keys.add(f"{epid}:{pan:04x}:{mac:04x}")
    for tx_key in keys:
        db.execute("""UPDATE device_activity SET first_tx=MIN(COALESCE(first_tx,?),?),
            last_tx=MAX(COALESCE(last_tx,?),?) WHERE session_id=? AND device_key=?""",
            (ts,ts,ts,ts,sid,tx_key))
    # Battery data belongs to the decoded logical source, not a relay.
    if not key or source.get("address_layer")!="nwk":
        return
    battery=packet.get("battery",{})
    for field,timestamp in (("battery_pct","battery_pct_at"),("battery_voltage_v","battery_voltage_at")):
        if field in battery:
            db.execute(f"""UPDATE device_activity SET {field}=?,{timestamp}=?
               WHERE session_id=? AND device_key=? AND ({timestamp} IS NULL OR {timestamp}<=?)""",
               (battery[field],ts,sid,key,ts))


def activity_view(db,session,rules,now):
    """Current bounded state with explicit observation coverage and separate ages."""
    info={"available":False,"status":"waiting_for_capture","session":session,"as_of":now,
          "settings":rules,"devices":[],"networks":[]}
    if not session:
        return info
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_activity'").fetchone():
        info["status"]="upgrade_capture"
        return info
    since=session.get("activity_observed_since")
    if since is None:
        info["status"]="upgrade_capture"
        return info
    heartbeat=session.get("heartbeat_at")
    live=session.get("ended_at") is None and heartbeat is not None and -5<=now-heartbeat<=30
    as_of=min(now,session["ended_at"]) if session.get("ended_at") is not None else now
    info.update(available=True,status="monitoring" if live else "capture_unavailable",as_of=as_of,observing_since=since)
    rows=[dict(r) for r in db.execute("SELECT * FROM device_activity WHERE session_id=? ORDER BY name,device_key",(session["id"],))]
    names={r["network_id"]:r["name"] for r in rows if r["device_type"]=="coordinator"}
    first={}
    for r in rows:
        if r["first_tx"] is not None and r["first_tx"]<=as_of:
            net=r["network_id"]
            first[net]=min(first.get(net,as_of),r["first_tx"])
    for r in rows:
        key=r["device_key"]
        net=r["network_id"]
        over=rules["devices"].get(key,{})
        has_battery_report=r["battery_pct_at"] is not None or r["battery_voltage_at"] is not None
        battery=over.get("battery_powered",r["power_source"]=="battery" or has_battery_report)
        # Report evidence can be from a battery-backup mains device; don't
        # mislabel explicitly mains-powered devices unless overridden.
        if r["power_source"]=="mains" and "battery_powered" not in over:
            battery=False
        battery_limit=over.get("battery_low_pct",rules["battery_low_pct"])
        idle_hours=over.get("inactivity_hours",rules["inactivity_hours"])
        in_scope=rules["inactivity_scope"]=="all" or battery or (
            rules["inactivity_scope"]=="end_device" and r["device_type"]=="end_device")
        if "inactivity_hours" in over:
            in_scope=True
        idle_limit=idle_hours*3600 if in_scope and idle_hours is not None else None
        last=r["last_tx"]
        tx_age=max(0,as_of-last) if last is not None and last<=as_of else None
        report_age=as_of-r["battery_pct_at"] if r["battery_pct_at"] is not None else None
        fresh=report_age is not None and -5<=report_age<=rules["battery_max_age_hours"]*3600 and r["battery_pct"] is not None
        low=battery and battery_limit is not None and fresh and r["battery_pct"]<=battery_limit
        # Inactivity evidence must cover the entire configured interval.
        # A network must itself have been seen on this capture's channel.
        base=max(since,first[net]) if net in first else None
        coverage=max(0,as_of-base) if base is not None else 0
        # Current transmission during warmup is useful positive evidence,
        # but do not claim a negative result before full coverage.
        idle_age=max(0,as_of-max(base,last if last is not None else base)) if base is not None else None
        idle_ready=live and idle_limit is not None and base is not None and coverage>=idle_limit
        idle_status=("disabled" if idle_limit is None else "capture_unavailable" if not live else
                     "network_unobserved" if base is None else "warming_up" if not idle_ready else
                     "inactive" if idle_age>=idle_limit else "active")
        battery_status=("not_identified" if not battery else "unknown" if r["battery_pct"] is None else
                        "stale" if not fresh else "low" if low else "ok")
        r.update(network_name=names.get(net,net),battery_powered=battery,
                 battery_evidence="configured" if "battery_powered" in over else "exporter" if r["power_source"] else "observed" if has_battery_report else "unknown",
                 battery_status=battery_status,battery_age_seconds=report_age,battery_fresh=fresh,
                 battery_threshold_pct=battery_limit,inactivity_threshold_seconds=idle_limit,
                 last_tx_age_seconds=tx_age,inactivity_seconds=idle_age,inactivity_status=idle_status,
                 coverage_seconds=coverage,inactivity_ready=idle_ready)
        info["devices"].append(r)
    info["networks"]=[{"id":n,"name":names.get(n,n),"observed":n in first}
                      for n in sorted({r["network_id"] for r in rows})]
    return info


def read_activity(path,rules,now):
    from pathlib import Path
    info={"available":False,"status":"waiting_for_capture","session":None,"as_of":now,"settings":rules,"devices":[],"networks":[]}
    if not Path(path).exists():
        return info
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        cols={r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}
        if not cols:
            return info
        fields=",".join(n if n in cols else "NULL AS "+n for n in ("heartbeat_at","activity_observed_since"))
        row=db.execute(f"SELECT id,started_at,ended_at,channel,{fields} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
        return activity_view(db,dict(row) if row else None,rules,now)
