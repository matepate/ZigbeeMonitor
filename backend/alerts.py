"""Persistent, passive alert monitoring. Writes only the separate alert DB."""
from __future__ import annotations

import asyncio
from contextlib import closing
import copy
import json
import logging
import math
from pathlib import Path
import sqlite3
import time
import uuid

if __package__:
    from .retention import retained_column, retained_start
    from .device_monitor import DEFAULT_DEVICE_RULES, validate_device_rules, activity_view
    from .network_health import network_health
else:
    from retention import retained_column, retained_start
    from device_monitor import DEFAULT_DEVICE_RULES, validate_device_rules, activity_view
    from network_health import network_health

LOG = logging.getLogger("uvicorn.error")
DEFAULT_CONFIG = {
    "enabled": True, "window_seconds": 60, "settle_seconds": 5,
    "raise_after": 2, "clear_after": 2, "recovery_ratio": .8, "cooldown_seconds": 0,
    "min_retry_frames": 20, "min_route_comparisons": 5, "min_airtime_frames": 20,
    "device_monitoring": DEFAULT_DEVICE_RULES,
    "thresholds": {"channel_airtime_pct": 10, "network_retry_pct": 10,
        "device_retry_pct": 10,"network_hop_changes": 15,"device_hop_changes": 3,
        "network_advertised_changes": 15,"device_advertised_changes": 3}
}
METRIC_NAMES = {"retry_pct":"Suspected MAC repeat rate","hop_changes":"Observed hop changes",
                "advertised_changes":"Advertised path changes","airtime_pct":"Captured channel airtime",
                "battery_pct":"Low battery","inactivity_seconds":"No observed device transmissions",
                "battery_critical_pct":"Critical battery","ias_battery_low":"Battery low flag (IAS or configured)",
                "battery_missing_seconds":"Missing battery reports","battery_very_missing_seconds":"Very outdated battery report",
                "extended_inactivity_seconds":"Extended device inactivity","rapid_discharge":"Rapid battery discharge","battery_replacement":"Possible battery replacement"}


def validate_config(raw):
    if not isinstance(raw,dict) or set(raw)-set(DEFAULT_CONFIG):
        raise ValueError("Unknown or invalid alert settings")
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg.update({k:v for k,v in raw.items() if k not in ("thresholds","device_monitoring")})
    thresholds = raw.get("thresholds",{})
    if not isinstance(thresholds,dict) or set(thresholds)-set(cfg["thresholds"]):
        raise ValueError("Unknown or invalid alert threshold")
    cfg["thresholds"].update(thresholds)
    cfg["device_monitoring"]=validate_device_rules(raw.get("device_monitoring",{}))
    if type(cfg["enabled"]) is not bool:
        raise ValueError("enabled must be true or false")
    for key,lo,hi in (
        ("window_seconds",10,3600),("settle_seconds",0,120),("raise_after",1,100),
        ("clear_after",1,100),("cooldown_seconds",0,604800),("min_retry_frames",1,1000000),
        ("min_route_comparisons",1,1000000),("min_airtime_frames",1,1000000)):
        v=cfg[key]
        if type(v) is not int or not lo<=v<=hi:
            raise ValueError(f"{key} must be an integer from {lo} to {hi}")
    ratio=cfg["recovery_ratio"]
    if type(ratio) not in (int,float) or not math.isfinite(ratio) or not 0<ratio<=1:
        raise ValueError("recovery_ratio must be >0 and <=1")
    for key,v in cfg["thresholds"].items():
        if v is None:
            continue
        if key.endswith("_pct"):
            if type(v) not in (int,float) or not math.isfinite(v) or not 0<v<=100:
                raise ValueError(f"{key} must be null or a percentage >0 and <=100")
        elif type(v) is not int or not 1<=v<=1000000:
            raise ValueError(f"{key} must be null or a positive integer")
    return cfg


def read_config(path):
    if path is None:
        return copy.deepcopy(DEFAULT_CONFIG)
    # A missing explicit/configured file is an error, not silently enabled.
    return validate_config(json.loads(path.read_text(encoding="utf-8")))


def capture_snapshot(db_path, cfg, now):
    """Single read-only snapshot, latest session only, with one warmup window.

    The alert bucket is [start,end), unlike the inclusive public history API.
    Use the previous bucket as route/retry state context, but never its counts.
    """
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro",uri=True,timeout=2)) as db:
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        cols={r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}
        hb="heartbeat_at" if "heartbeat_at" in cols else "NULL AS heartbeat_at"
        activity_since="activity_observed_since" if "activity_observed_since" in cols else "NULL AS activity_observed_since"
        row=db.execute(f"SELECT id,started_at,ended_at,channel,{hb},{retained_column(db)},{activity_since} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return {"status":"waiting_for_capture","session":None}
        session=dict(row)
        if session["ended_at"] is not None:
            return {"status":"capture_ended","session":session}
        if session["heartbeat_at"] is not None and now-session["heartbeat_at"]>30:
            return {"status":"capture_stale","session":session}
        step=cfg["window_seconds"]
        end=math.floor((now-cfg["settle_seconds"])/step)*step
        start=end-step
        if start<session["started_at"]:
            return {"status":"warming_up","session":session,"window_end":end}
        if start<retained_start(session):
            return {"status":"capture_retention_gap","session":session,"window_start":start,"window_end":end,
                    "activity":activity_view(db,session,cfg["device_monitoring"],now)}
        before=max(retained_start(session),start-step)
        # Exclude exact end from this window, so counts cannot recur next time.
        result=network_health(db,session["id"],before,math.nextafter(float(end),-math.inf),
            include_timeline=True,timeline_bin_seconds=step,timeline_all_devices=True,
            min_retry_frames=cfg["min_retry_frames"])
        return {"status":"monitoring","session":session,"window_start":start,"window_end":end,
                "timeline":result["timeline"],
                "activity":activity_view(db,session,cfg["device_monitoring"],now)}


def measurements(snapshot,cfg):
    """Threshold-ready measurements, including explicit insufficient evidence."""
    end=snapshot["window_end"]
    start=snapshot["window_start"]
    session=snapshot["session"]
    timeline=snapshot["timeline"]
    thresholds=cfg["thresholds"]
    index=timeline["buckets"].index(start)
    out={}
    def add(scope,key,name,metric,value,count,denominator,reason=None,network_id=None):
        rule=f"{scope}_{metric}"
        threshold=thresholds.get(rule)
        if threshold is None:
            return
        ident=f"{scope}|{key}|{metric}"
        out[ident]={"key":ident,"scope":scope,"scope_id":key,"name":name,
            "network_id":network_id,"metric":metric,"label":METRIC_NAMES[metric],
            "threshold":threshold,"recovery_threshold":threshold*cfg["recovery_ratio"],
            "value":value if not reason else None,"count":count,"denominator":denominator,
            "unavailable_reason":reason,"session_id":session["id"],"channel":session["channel"],
            "window_start":start,"window_end":end}
    c=timeline["airtime"]["points"][index]
    value=c["airtime_ms"]/((end-start)*10) if end>start else None
    reason=("Insufficient captured frames" if c["packets"]<cfg["min_airtime_frames"] else
            "Incomplete frame lengths" if not c["length_coverage_complete"] else
            "Invalid airtime estimate" if value is None or value>100 else None)
    add("channel",str(session["channel"]),f'Channel {session["channel"]}',"airtime_pct",value,
        c["length_packets"],c["packets"],reason)
    for s in timeline["series"]:
        p=s["points"][index]
        n=p["retry_eligible"]
        add(s["scope"],s["id"],s["name"],"retry_pct",100*p["suspected_retries"]/n if n else None,
            p["suspected_retries"],n,"Insufficient eligible MAC frames" if n<cfg["min_retry_frames"] else None,s["network_id"])
        for metric,comp in (("hop_changes","hop_comparisons"),("advertised_changes","advertised_comparisons")):
            n=p[comp]
            add(s["scope"],s["id"],s["name"],metric,p[metric],p[metric],n,
                "Insufficient comparable route observations" if n<cfg["min_route_comparisons"] else None,s["network_id"])
    out.update(activity_measurements(snapshot,cfg))
    return out


def activity_measurements(snapshot,cfg):
    """State-based telemetry needs no retained packet history."""
    start,end,session=snapshot["window_start"],snapshot["window_end"],snapshot["session"]
    out={}
    activity=snapshot.get("activity",{})
    for device in activity.get("devices",[]):
        key=device["device_key"]
        def add_device(metric,value,threshold,recovery,reason,direction="high",observed_at=None):
            ident=f"device|{key}|{metric}"
            provenance=("low" if metric=="ias_battery_low" else "percentage" if metric in
                ("battery_pct","battery_critical_pct","rapid_discharge","battery_replacement") else None)
            verification=device.get(provenance+"_verification_level") if provenance else None
            out[ident]={"key":ident,"scope":"device","scope_id":key,"name":device["name"],
                "network_id":device["network_id"],"metric":metric,"label":METRIC_NAMES[metric],
                "threshold":threshold,"recovery_threshold":recovery,"direction":direction,
                "value":value if not reason else None,"count":int(not reason),"denominator":1,
                "unavailable_reason":reason,"session_id":session["id"],"channel":session["channel"],
                "window_start":start,"window_end":end,"observed_at":observed_at,
                "evaluated_at":activity.get("as_of"),"stable_key":device.get("stable_key"),
                "percentage_source":device.get("percentage_source") if provenance=="percentage" else None,
                "decoder":device.get(provenance+"_decoder") if provenance else None,
                "experimental":verification=="experimental" if verification is not None else bool(device.get("percentage_experimental")) if provenance=="percentage" else False,
                "verification_level":verification}
        limit=device["battery_threshold_pct"]
        if device["battery_powered"] and limit is not None:
            reason=("Capture not live" if activity.get("status")!="monitoring" else
                    "No current valid battery percentage" if not device["battery_fresh"] else None)
            add_device("battery_pct",device["battery_pct"],limit,
                min(100,limit+cfg["device_monitoring"]["battery_recovery_margin_pct"]),reason,"low",device["battery_pct_at"])
        if device.get("battery_low_at") is not None:
            reason=None if activity.get("status")=="monitoring" and device.get("battery_low_fresh") else "No current valid battery low flag (IAS or configured)"
            add_device("ias_battery_low",device.get("battery_low"),1,0,reason,observed_at=device.get("battery_low_at"))
        if device.get("stable_key") and device["battery_powered"]:
            critical=device.get("battery_critical_threshold_pct")
            if critical is not None:
                reason=None if activity.get("status")=="monitoring" and device["battery_fresh"] else "No current valid battery percentage"
                add_device("battery_critical_pct",device["battery_pct"],critical,
                           min(100,critical+cfg["device_monitoring"]["battery_recovery_margin_pct"]),reason,"low",device["battery_pct_at"])
            for metric,threshold in (("battery_missing_seconds",device.get("battery_missing_threshold_seconds")),
                    ("battery_very_missing_seconds",device.get("battery_very_missing_threshold_seconds"))):
                if threshold is not None:
                    threshold=max(threshold,device.get("battery_missing_threshold_seconds") or threshold)
                    reason=None if device.get("battery_missing_ready") and device["coverage_seconds"]>=threshold else "Battery report cadence or continuous coverage unavailable"
                    add_device(metric,device.get("battery_missing_seconds"),threshold,threshold*cfg["recovery_ratio"],reason,
                               observed_at=device.get("last_battery_report"))
        if device.get("stable_key") and device["battery_powered"]:
            analytics=device.get("analytics",{})
            rapid=device.get("rapid_discharge_threshold")
            if rapid is not None:
                rate=analytics.get("rapid_discharge_pct_per_day")
                reason=None if rate is not None and activity.get("status")=="monitoring" else "Insufficient comparable battery history"
                add_device("rapid_discharge",rate,rapid,rapid*cfg["recovery_ratio"],reason,observed_at=device.get("last_battery_report"))
            replacement=analytics.get("replacement_at")
            if replacement is not None:
                age=activity["as_of"]-replacement
                add_device("battery_replacement",int(0<=age<=86400),1,0,
                           None if activity.get("status")=="monitoring" else "Capture not live",observed_at=replacement)
        limit=device["inactivity_threshold_seconds"]
        if limit is not None:
            reason=None if device["inactivity_ready"] else {
                "capture_unavailable":"Capture not live","network_unobserved":"Network not observed on channel",
                "warming_up":"Inactivity observation window not yet covered"}.get(device["inactivity_status"],"No activity evidence")
            add_device("inactivity_seconds",device["inactivity_seconds"],limit,limit*cfg["recovery_ratio"],reason,
                       observed_at=device["last_tx"])
        if device.get("stable_key") and device.get("extended_inactivity_threshold_seconds") is not None:
            extended=device["extended_inactivity_threshold_seconds"]
            if limit is not None:
                extended=max(extended,limit)
                reason=None if device["inactivity_ready"] and device["coverage_seconds"]>=extended else "Insufficient periodic or continuous observation"
                add_device("extended_inactivity_seconds",device["inactivity_seconds"],extended,extended*cfg["recovery_ratio"],reason,observed_at=device["last_tx"])
    return out


class AlertStore:
    """One transactional state document plus immutable incident IDs/history.

    Active incident details update in place; a recovery/administrative close
    finishes the same incident rather than emitting duplicate rows.
    """
    def __init__(self,path):
        self.path=Path(path)
        self.error=None
        self.mqtt_destination=None
        self.mqtt_source_id=None

    def _connect(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        db=sqlite3.connect(self.path,timeout=5)
        db.row_factory=sqlite3.Row
        db.execute("CREATE TABLE IF NOT EXISTS monitor_state (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, status TEXT NOT NULL, data TEXT NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS incident_status ON incidents(status,id)")
        db.execute("""CREATE TABLE IF NOT EXISTS mqtt_outbox (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, destination TEXT NOT NULL,
            event_id TEXT NOT NULL UNIQUE, payload TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS mqtt_destination_seq ON mqtt_outbox(destination,seq)")
        db.commit()
        return db

    @staticmethod
    def _read_state(db):
        row=db.execute("SELECT data FROM monitor_state WHERE id=1").fetchone()
        return json.loads(row[0]) if row else {"rules":{},"last_window_end":None,"session_key":None,"config":None,"status":"starting"}

    @staticmethod
    def _write_state(db,state):
        db.execute("INSERT INTO monitor_state VALUES(1,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",(json.dumps(state,allow_nan=False),))

    @staticmethod
    def _incident(db,i):
        return json.loads(db.execute("SELECT data FROM incidents WHERE id=?",(i,)).fetchone()[0])

    @staticmethod
    def _write_incident(db,i,data):
        db.execute("UPDATE incidents SET status=?,data=? WHERE id=?",(data["status"],json.dumps(data,allow_nan=False),i))

    def _close(self,db,i,now,reason,events):
        a=self._incident(db,i)
        a.update(status="recovered" if reason=="threshold_cleared" else "closed",
                 ended_at=now,end_reason=reason)
        self._write_incident(db,i,a)
        events.append((a["status"],i,a))

    def apply(self,cfg,snapshot,now):
        events=[]
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            state=self._read_state(db)
            session=snapshot.get("session")
            session_key=[session["id"],session["started_at"],session["channel"]] if session else None
            reason=None
            if state["config"]!=cfg and state["config"] is not None:
                reason="configuration_changed" if cfg["enabled"] else "disabled"
            elif not cfg["enabled"]:
                reason="disabled"
            elif snapshot["status"]=="capture_ended":
                reason="capture_ended"
            elif state["session_key"]!=session_key:
                reason="capture_changed"
            if reason:
                for rule in state["rules"].values():
                    if rule.get("active_id"):
                        self._close(db,rule["active_id"],now,reason,events)
                state["rules"]={}
                state["last_window_end"]=None
                for field in ("last_window_start","evaluated_rules","usable_rules"):
                    state.pop(field,None)
            state.update(config=cfg,session_key=session_key,session=session,status=snapshot["status"],
                         checked_at=now,config_error=None)
            if snapshot["status"] in ("capture_stale","capture_retention_gap"):
                for key,rule in state["rules"].items():
                    if snapshot["status"]=="capture_retention_gap" and snapshot.get("activity",{}).get("status")=="monitoring" and key.rsplit("|",1)[-1] in ("battery_pct","inactivity_seconds","battery_critical_pct","ias_battery_low","battery_missing_seconds","battery_very_missing_seconds","extended_inactivity_seconds","rapid_discharge","battery_replacement"):
                        continue
                    rule.update(high=0,low=0)
                    if rule.get("active_id"):
                        a=self._incident(db,rule["active_id"])
                        a.update(evidence_available=False,last_checked_at=now,
                                 unavailable_reason="Capture heartbeat is stale" if snapshot["status"]=="capture_stale" else "Alert window was pruned by retention")
                        self._write_incident(db,rule["active_id"],a)
            retained_state_only=snapshot["status"]=="capture_retention_gap" and snapshot.get("activity",{}).get("status")=="monitoring"
            if (snapshot["status"]=="monitoring" or retained_state_only) and cfg["enabled"]:
                end=snapshot["window_end"]
                previous=state["last_window_end"]
                if previous is None or end>previous:
                    contiguous=previous is not None and end-previous==cfg["window_seconds"]
                    observed=activity_measurements(snapshot,cfg) if retained_state_only else measurements(snapshot,cfg)
                    old_rules=state["rules"]
                    new_rules={}
                    usable=0
                    for key in set(old_rules)|set(observed):
                        old=old_rules.get(key,{})
                        active=old.get("active_id")
                        cooldown_until=old.get("cooldown_until",0)
                        m=observed.get(key)
                        available=m is not None and m["value"] is not None
                        usable+=int(available)
                        high=old.get("high",0) if contiguous else 0
                        low=old.get("low",0) if contiguous else 0
                        if not available:
                            high=low=0
                            if active:
                                a=self._incident(db,active)
                                a.update(evidence_available=False,last_checked_at=now,
                                    unavailable_reason=m["unavailable_reason"] if m else "Alert window was pruned by retention" if retained_state_only else "Scope not observed in window")
                                self._write_incident(db,active,a)
                        elif active:
                            a=self._incident(db,active)
                            lower=m.get("direction")=="low"
                            a.update(last_value=m["value"],last_measurement=m,last_checked_at=now,
                                last_observed_at=end,peak_value=(min if lower else max)(a["peak_value"],m["value"]),
                                evidence_available=True,unavailable_reason=None)
                            # Inclusive recovery at the configured hysteresis
                            # boundary (for integer metrics it may be fractional).
                            recovered=(m["value"]>=m["recovery_threshold"] and m["value"]>m["threshold"]) if lower else (
                                m["value"]<=m["recovery_threshold"] and m["value"]<m["threshold"])
                            low=low+1 if recovered else 0
                            self._write_incident(db,active,a)
                            if low>=cfg["clear_after"]:
                                self._close(db,active,now,"threshold_cleared",events)
                                active=None;low=high=0
                                cooldown_until=now+cfg["cooldown_seconds"]
                        else:
                            breached=m["value"]<=m["threshold"] if m.get("direction")=="low" else m["value"]>=m["threshold"]
                            high=high+1 if breached and now>=cooldown_until else 0
                            if high>=cfg["raise_after"]:
                                a={**m,"status":"active","opened_at":now,"ended_at":None,"end_reason":None,
                                   "first_breach_window_end":end-(high-1)*cfg["window_seconds"],
                                   "last_checked_at":now,"last_observed_at":end,"last_value":m["value"],
                                   "peak_value":m["value"],"last_measurement":m,"evidence_available":True}
                                cur=db.execute("INSERT INTO incidents(status,data) VALUES('active',?)",(json.dumps(a,allow_nan=False),))
                                active=cur.lastrowid
                                events.append(("active",active,a))
                                high=low=0
                        if active or high or now<cooldown_until:
                            new_rules[key]={"active_id":active,"high":high,"low":low,"cooldown_until":cooldown_until}
                    state.update(rules=new_rules,last_window_end=end,last_window_start=snapshot["window_start"],
                         evaluated_rules=len(observed),usable_rules=usable)
            self._write_state(db,state)
            # Queue the event within the same transaction that persists the
            # incident. No broker connection is attempted in this code path.
            if self.mqtt_destination:
                for kind,i,a in events:
                    event_id=uuid.uuid4().hex
                    payload={"schema_version":1,"source_id":self.mqtt_source_id,
                             "event_id":event_id,"event":"raised" if kind=="active" else kind,
                             "timestamp":now,"incident":{"id":i,**a}}
                    db.execute("INSERT INTO mqtt_outbox(destination,event_id,payload) VALUES(?,?,?)",
                               (self.mqtt_destination,event_id,json.dumps(payload,ensure_ascii=False,allow_nan=False)))
        self.error=None
        for kind,i,a in events:
            log=LOG.warning if kind=="active" else LOG.info
            log("Zigbee alert %s #%s %s %r (session %s): %s=%s, threshold=%s, reason=%s",kind,i,a["scope"],a["name"],
                a["session_id"],a["metric"],a["last_value"],a["threshold"],a["end_reason"])
        return events

    def mqtt_counts(self,destination):
        with closing(self._connect()) as db:
            rows=db.execute("SELECT destination,COUNT(*) FROM mqtt_outbox GROUP BY destination").fetchall()
            counts={r[0]:r[1] for r in rows}
            return counts.get(destination,0),sum(v for k,v in counts.items() if k!=destination)

    def mqtt_pending(self,destination,limit=10):
        with closing(self._connect()) as db:
            return [(r[0],r[1]) for r in db.execute(
                "SELECT event_id,payload FROM mqtt_outbox WHERE destination=? ORDER BY seq LIMIT ?",
                (destination,limit))]

    def mqtt_ack(self,destination,event_id):
        with closing(self._connect()) as db,db:
            db.execute("DELETE FROM mqtt_outbox WHERE destination=? AND event_id=?",(destination,event_id))

    def view(self,limit=100):
        if not self.path.exists():
            return {"monitor":{"status":"error" if self.error else "starting","error":self.error},
                    "active":[],"history":[],"active_count":0}
        try:
            with closing(sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro",uri=True,timeout=2)) as db:
                db.execute("BEGIN")
                s=self._read_state(db)
                def rows(where,params=()):
                    return [{"id":i,**json.loads(data)} for i,data in db.execute(where,params)]
                active=rows("SELECT id,data FROM incidents WHERE status='active' ORDER BY id DESC")
                history=rows("SELECT id,data FROM incidents WHERE status!='active' ORDER BY id DESC LIMIT ?",(limit,))
                pending=sum(1 for r in s.pop("rules",{}).values() if r.get("high",0))
                s.update(pending_count=pending,error=self.error)
                if self.error:s["status"]="error"
                return {"monitor":s,"active":active,"history":history,"active_count":len(active)}
        except (sqlite3.Error,OSError,ValueError) as exc:
            return {"monitor":{"status":"error","error":str(exc)},"active":[],"history":[],"active_count":0}


class AlertMonitor:
    def __init__(self,db_path,store,config_path):
        self.db_path=Path(db_path)
        self.store=store
        self.config_path=config_path
        self._last_scan=None

    def tick(self,now=None):
        now=time.time() if now is None else now
        try:
            cfg=read_config(self.config_path)
            if not cfg["enabled"]:
                return self.store.apply(cfg,{"status":"disabled","session":None},now)
            if not self.db_path.exists():
                # Do not close durable incidents just because storage disappears.
                self.store.error="Capture database not ready"
                return []
            # Cheap session poll avoids re-running the analysis every two seconds.
            with closing(sqlite3.connect(f"{self.db_path.resolve().as_uri()}?mode=ro",uri=True,timeout=2)) as db:
                cols={r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}
                hb="heartbeat_at" if "heartbeat_at" in cols else "NULL AS heartbeat_at"
                row=db.execute(f"SELECT id,started_at,ended_at,channel,{hb},{retained_column(db)} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
            if row:
                row=(*row[:4], row[4] is not None and now-row[4]>30, row[5])
            end=math.floor((now-cfg["settle_seconds"])/cfg["window_seconds"])*cfg["window_seconds"]
            token=(row,end,json.dumps(cfg,sort_keys=True))
            if token==self._last_scan and not self.store.error:
                return []
            snapshot=capture_snapshot(self.db_path,cfg,now)
            events=self.store.apply(cfg,snapshot,now)
            self._last_scan=token
            return events
        except (sqlite3.Error,OSError,ValueError,TypeError) as exc:
            error=str(exc)
            if error!=self.store.error:
                LOG.warning("Zigbee alert monitoring unavailable: %s",error)
            self.store.error=error
            return []

    async def run(self,stop):
        while not stop.is_set():
            try:
                await asyncio.to_thread(self.tick)
            except Exception as exc:
                self.store.error=str(exc)
                LOG.exception("Unexpected alert monitor failure")
            try:
                await asyncio.wait_for(stop.wait(),timeout=2)
            except asyncio.TimeoutError:
                pass
