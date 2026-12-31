"""Bounded current-session device telemetry, independent of packet retention."""
from __future__ import annotations

import copy
import json
import math
import re
from contextlib import closing
import sqlite3

if __package__:
    from .battery_decoders import DecoderRegistry, legacy_battery
    from . import battery_history, learning, battery_analytics
else:
    from battery_decoders import DecoderRegistry, legacy_battery
    import battery_history, learning, battery_analytics

DEFAULT_DEVICE_RULES = {
    "battery_low_pct": 20,
    "battery_recovery_margin_pct": 5,
    "battery_max_age_hours": 168,
    "inactivity_hours": 24,
    "inactivity_scope": "all",
    "learning_days": 14,
    "minimum_interval_samples": 8,
    "interval_multiplier": 3,
    "battery_critical_pct": 10,
    "battery_missing_hours": 72,
    "battery_very_missing_hours": 168,
    "extended_inactivity_hours": 72,
    "rapid_discharge_pct_per_day": 10,
    "networks": {},
    "devices": {},
}
KEY = re.compile(r"[0-9a-f]{16}:(?:[0-9a-f]{16}|[0-9a-f]{4}:[0-9a-f]{4})\Z")
NETWORK = re.compile(r"[0-9a-f]{16}(?::[0-9a-f]{4})?\Z")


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
    limit(cfg["learning_days"],.01,365,"learning_days")
    if type(cfg["minimum_interval_samples"]) is not int or not 3<=cfg["minimum_interval_samples"]<=512:
        raise ValueError("minimum_interval_samples must be 3..512")
    limit(cfg["interval_multiplier"],2,20,"interval_multiplier")
    thresholds={"battery_low_pct":(0,99,True),"battery_critical_pct":(0,99,True),
                "inactivity_hours":(.01,8760,True),"extended_inactivity_hours":(.01,8760,True),
                "battery_missing_hours":(.01,8760,True),"battery_very_missing_hours":(.01,8760,True),
                "rapid_discharge_pct_per_day":(.01,1000,True)}
    for k,(lo,hi,nullable) in thresholds.items():
        limit(cfg[k],lo,hi,k,nullable)
    for section,pattern in (("devices",KEY),("networks",NETWORK)):
        if not isinstance(cfg[section],dict):
            raise ValueError(f"{section} must be an object")
        for key,rule in cfg[section].items():
            if not isinstance(key,str) or not pattern.fullmatch(key) or not isinstance(rule,dict) or set(rule)-set(thresholds)-{"battery_powered","event_driven"}:
                raise ValueError(f"Invalid {section} override")
            for k,(lo,hi,nullable) in thresholds.items():
                if k in rule:
                    limit(rule[k],lo,hi,k,nullable)
            for k in ("battery_powered","event_driven"):
                if k in rule and type(rule[k]) is not bool:
                    raise ValueError(f"{k} must be boolean")
    return cfg


def extract_battery(layers):
    """Compatibility view of the standard battery registry."""
    return legacy_battery(DecoderRegistry().decode(layers))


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
    battery_history.ensure_schema(db)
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
        # The upstream 3RDS17BZ model is battery-powered even when older
        # coordinator databases declare mains. Do not generalize to others.
        if resolver.metadata.get(key,{}).get("model_id")=="3RDS17BZ":
            power="battery"
        db.execute("""INSERT INTO device_activity(session_id,device_key,network_id,name,device_type,power_source)
                      VALUES(?,?,?,?,?,?)""",
                   (sid,f"{epid}:{pan:04x}:{addr:04x}",f"{epid}:{pan:04x}",resolved["name"] or f"0x{addr:04x}",kind,power))
    battery_history.new_inventory(db,sid,resolver)


def update_activity(db,sid,packet,source,network):
    if packet.get("is_malformed") or packet.get("is_truncated") or str(packet.get("fcs_status","")).lower().strip() in ("false","0","bad","invalid","incorrect"):
        return
    ts=packet.get("timestamp")
    if type(ts) not in (int,float) or not math.isfinite(ts):
        return
    key=source.get("device_key") if source.get("status")=="known" and not source.get("identity_conflict") else None
    # Inactivity concerns observed transmissions. A routed packet is
    # evidence both of its logical NWK origin and of the physical short MAC
    # transmitter. Never count the destination, nor add unknown inventory.
    keys={key} if key else set()
    mac=packet.get("src_mac16")
    epid,pan=network.get("epid"),network.get("pan_id")
    if network.get("status")=="known" and epid and type(pan) is int and type(mac) is int and 0<=mac<0xfff8 and not (source.get("identity_conflict") and mac==source.get("canonical_nwk")):
        keys.add(f"{epid}:{pan:04x}:{mac:04x}")
    for tx_key in keys:
        observed_ieee = packet.get("src_mac_ieee") if tx_key != key else packet.get("src_nwk_ieee") or (
            packet.get("src_mac_ieee") if source.get("address_layer")=="wpan_short" or mac==source.get("canonical_nwk") else None)
        identity=f"{epid}:{observed_ieee}" if epid and observed_ieee else None
        battery_history.update_transmission(db,sid,tx_key,ts,identity)
    # Battery readings belong to the decoded logical source, not a relay.
    if not key or source.get("address_layer")!="nwk":
        return
    battery_history.update_battery(db,sid,key,source,packet)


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
    latest={}
    for r in rows:
        if r["first_tx"] is not None and r["first_tx"]<=as_of:
            net=r["network_id"]
            first[net]=min(first.get(net,as_of),r["first_tx"])
            if r["last_tx"] is not None and r["last_tx"]<=as_of:
                latest[net]=max(latest.get(net,0),r["last_tx"])
    for r in rows:
        battery_history.fill_verification(r)
        battery_history.apply_voltage_selection(r,as_of)
        key=r["device_key"]
        net=r["network_id"]
        stable=r.get("stable_key")
        over={**rules["networks"].get(net.split(":")[0],{}),**rules["networks"].get(net,{}),
              **rules["devices"].get(key,{}),**rules["devices"].get(stable,{})}
        tx_stats=learning.stats(db,stable,"transmission",rules) if stable else {"status":"identity_unavailable","progress":0}
        battery_stats=learning.stats(db,stable,"battery",rules) if stable else {"status":"identity_unavailable","progress":0}
        has_battery_report=r.get("last_battery_report") is not None or r["battery_pct_at"] is not None or r["battery_voltage_at"] is not None
        if r.get("model_id")=="3RDS17BZ":
            r["power_source"]="battery"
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
        # On an IEEE-identified device, defaults are conservative until
        # regularity is demonstrated. Explicit network/device overrides
        # retain fixed-threshold semantics. Legacy maps retain old behavior.
        adaptive_wait=False
        if stable and "inactivity_hours" not in over and idle_limit is not None:
            if over.get("event_driven") is True or (battery or r["device_type"]=="end_device") and tx_stats["status"]!="learned":
                adaptive_wait=True
            elif tx_stats["status"]=="learned":
                idle_limit=tx_stats["alert_interval_seconds"]
        if over.get("event_driven") is True and "inactivity_hours" not in over:
            adaptive_wait=True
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
        net_recent=not stable or (net in latest and idle_limit is not None and as_of-latest[net]<=idle_limit)
        idle_ready=live and net_recent and not adaptive_wait and idle_limit is not None and base is not None and coverage>=idle_limit
        idle_status=("disabled" if idle_limit is None else "capture_unavailable" if not live else
                     "network_unobserved" if base is None else "learning" if adaptive_wait else "network_unobserved" if not net_recent else "warming_up" if not idle_ready else
                     "inactive" if idle_age>=idle_limit else "active")
        battery_status=("not_identified" if not battery else "unknown" if r["battery_pct"] is None else
                        "stale" if not fresh else "low" if low else "ok")
        r["battery_report_age_seconds"]=max(0,as_of-r["last_battery_report"]) if r.get("last_battery_report") is not None else None
        rpt=r.get("last_battery_report")
        r["transmission_learning"]=tx_stats
        r["battery_learning"]=battery_stats
        r["expected_next_transmission"]=last+tx_stats["expected_interval_seconds"] if last is not None and tx_stats.get("expected_interval_seconds") else None
        r["expected_next_battery_report"]=rpt+battery_stats["expected_interval_seconds"] if rpt is not None and battery_stats.get("expected_interval_seconds") else None
        report_limit=over.get("battery_missing_hours",rules["battery_missing_hours"])
        if "battery_missing_hours" not in over and battery_stats.get("alert_interval_seconds") is not None and report_limit is not None:
            report_limit=battery_stats["alert_interval_seconds"]/3600
        report_limit=report_limit*3600 if report_limit is not None else None
        failure=r.get("last_decode_failure")
        report_base=max(base,rpt or base) if base is not None else None
        if report_base is not None and failure is not None:
            report_base=max(report_base,failure)
        r["battery_missing_threshold_seconds"]=report_limit
        r["battery_missing_seconds"]=max(0,as_of-report_base) if report_base is not None else None
        r["battery_missing_ready"]=bool(stable and battery and live and report_limit is not None and rpt is not None
            and report_base is not None and coverage>=report_limit and over.get("event_driven") is not True
            and net in latest and as_of-latest[net]<=report_limit
            and (battery_stats["status"]=="learned" or "battery_missing_hours" in over))
        r["battery_critical_threshold_pct"]=over.get("battery_critical_pct",rules["battery_critical_pct"])
        r["battery_very_missing_threshold_seconds"]=(over.get("battery_very_missing_hours",rules["battery_very_missing_hours"]) or 0)*3600 or None
        r["extended_inactivity_threshold_seconds"]=(over.get("extended_inactivity_hours",rules["extended_inactivity_hours"]) or 0)*3600 or None

        r["analytics"]=battery_analytics.analyze(db,stable,key,session["id"],as_of)
        r["rapid_discharge_threshold"]=over.get("rapid_discharge_pct_per_day",rules["rapid_discharge_pct_per_day"])
        r["battery_low_fresh"]=r.get("battery_low_at") is not None and 0<=as_of-r["battery_low_at"]<=rules["battery_max_age_hours"]*3600
        if r.get("battery_low")==1 and r["battery_low_fresh"]:
            battery_status="low"
        r["metadata"]=json.loads(r.pop("metadata_json",None) or "{}")
        r.update(network_name=names.get(net,net),battery_powered=battery,
                 battery_evidence="configured" if "battery_powered" in over else "upstream model" if r.get("model_id")=="3RDS17BZ" else "exporter" if r["power_source"] else "observed" if has_battery_report else "unknown",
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
