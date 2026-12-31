"""Read-only incident lifecycle history. Does not publish or re-evaluate alerts."""
from __future__ import annotations

import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path

if __package__:
    from .traffic_history import STEPS
else:
    from traffic_history import STEPS

MAX_INCIDENT_WINDOW=365*86400
INCIDENT_STEPS=(*STEPS,172800,432000,604800)


def incident_history(path,window_seconds,scope,metric,outcome,network_id,search,limit,offset,now):
    if not 60<=window_seconds<=MAX_INCIDENT_WINDOW:
        raise ValueError("Invalid incident history window")
    start=now-window_seconds
    step=next(s for s in INCIDENT_STEPS if math.ceil(window_seconds/s)<=180)
    count=math.ceil(window_seconds/step)
    bins=[{"timestamp":start+i*step,"end":min(now,start+(i+1)*step),
           "raised":0,"recovered":0,"closed":0} for i in range(count)]
    totals={"raised":0,"recovered":0,"closed":0,"active_at_start":0,"active_at_end":0,"overlapping":0}
    result={"window_start":start,"window_end":now,"window_seconds":window_seconds,"bucket_seconds":step,
            "buckets":bins,"totals":totals,"incidents":[],"total_incidents":0,"limit":limit,"offset":offset,
            "metrics":[],"networks":[],"invalid_records":0,"available":False}
    path=Path(path)
    if not path.exists():
        return result
    def number(x):
        return type(x) in (int,float) and math.isfinite(x)
    def event(t,kind):
        if start<=t<=now:
            bins[min(count-1,int((t-start)/step))][kind]+=1
            totals[kind]+=1
    metrics={}
    networks={}
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='incidents'").fetchone():
            return result
        result["available"]=True
        # The existing incident store retains both lifecycle timestamps in its
        # immutable-ID JSON document. Iterate rows, not MQTT outbox entries;
        # recovery/close remains attached to the original incident ID.
        for i,status,raw in db.execute("SELECT id,status,data FROM incidents ORDER BY id DESC"):
            try:
                a=json.loads(raw)
                opened,ended=a.get("opened_at"),a.get("ended_at")
                if (not number(opened) or (ended is not None and (not number(ended) or ended<opened))
                    or status not in ("active","recovered","closed") or (status=="active")!=(ended is None)):
                    raise ValueError("Invalid incident timestamps/status")
            except (ValueError,TypeError,AttributeError):
                result["invalid_records"]+=1
                continue
            recorded_status=status
            # The stored engine writes threshold_cleared for true recovery.
            # Be conservative about an inconsistent/imported legacy label.
            if status=="recovered" and a.get("end_reason")!="threshold_cleared":
                status="closed"
            if opened>now or (ended is not None and ended<start):
                continue
            nid=a.get("network_id") or ""
            epid=nid.split(":")[0] if isinstance(nid,str) else ""
            if epid:
                networks.setdefault(epid,epid)
                if a.get("scope")=="network" and a.get("name") and networks[epid]==epid:
                    networks[epid]=a["name"]
            m=a.get("metric")
            if m:
                metrics.setdefault(m,a.get("label") or m)
            if ((scope!="all" and a.get("scope")!=scope) or (metric and m!=metric)
                or (outcome!="all" and status!=outcome) or (network_id and epid!=network_id)):
                continue
            hay=" ".join(str(a.get(k) or "") for k in ("name","scope_id","network_id","stable_key","label","metric","end_reason","session_id","channel"))+f" {i}"
            if search.casefold() not in hay.casefold():
                continue
            totals["overlapping"]+=1
            totals["active_at_start"]+=int(opened<start and (ended is None or ended>=start))
            totals["active_at_end"]+=int(opened<=now and (ended is None or ended>now))
            event(opened,"raised")
            if ended is not None:
                # A non-threshold closure is never a recovery.
                event(ended,"recovered" if status=="recovered" else "closed")
            index=result["total_incidents"]
            result["total_incidents"]+=1
            if offset<=index<offset+limit:
                result["incidents"].append({**a,"id":i,"status":status,
                    "duration_seconds":max(0,min(now,ended if ended is not None else now)-opened),
                    "window_duration_seconds":max(0,min(now,ended if ended is not None else now)-max(start,opened)),
                    **({"recorded_status":recorded_status,"end_reason":a.get("end_reason") or "recovery_unverified"} if status!=recorded_status else {}),
                    "opened_before_window":opened<start})
    result["metrics"]=[{"metric":k,"label":v} for k,v in sorted(metrics.items())]
    result["networks"]=[{"epid":k,"name":v} for k,v in sorted(networks.items())]
    return result
