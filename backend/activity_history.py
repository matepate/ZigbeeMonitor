"""Read-only network and device activity history across retained capture sessions.

Logical NWK endpoints (or short MAC endpoints if NWK absent), not proof of
reception. Only per-packet, capture-time stable keys are merged across sessions.
NULL history keys on older rows are deliberately session-local.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

if __package__:
    from .traffic_history import BAD_FCS, history_window, bucket_coverage
    from .inventory import normalize_ieee
else:
    from traffic_history import BAD_FCS, history_window, bucket_coverage
    from inventory import normalize_ieee

EPID_RE=re.compile(r"[0-9a-f]{16}\Z")
STABLE_RE=re.compile(r"[0-9a-f]{16}:[0-9a-f]{16}\Z")
SHORT_RE=re.compile(r"[0-9a-f]{16}:[0-9a-f]{4}:[0-9a-f]{4}\Z")
LOCAL_RE=re.compile(r"session:([0-9]+):[0-9a-f]{16}:[0-9a-f]{4}:[0-9a-f]{4}\Z")


def endpoint_history_key(packet, endpoint, direction, session_id):
    """Empty string = deliberately excluded; NULL reserved for legacy rows."""
    key=endpoint.get("device_key")
    if (not key or not SHORT_RE.fullmatch(key) or endpoint.get("status") not in ("known","unknown_device")
            or endpoint.get("identity_conflict") or packet.get("is_malformed") or packet.get("is_truncated")
            or str(packet.get("fcs_status","")).strip().lower() in ("false","0","bad","invalid","incorrect")):
        return ""
    if direction=="dst" and packet.get("src_pan_id") is not None and packet.get("dst_pan_id") is not None and packet["src_pan_id"]!=packet["dst_pan_id"]:
        return ""
    address=int(key.rsplit(":",1)[1],16)
    if address>=0xfff8:
        return ""
    nwk,mac=packet.get(direction+"_nwk"),packet.get(direction+"_mac16")
    observed=(packet.get(direction+"_nwk_ieee") or (packet.get(direction+"_mac_ieee") if nwk==mac else None)) if nwk is not None else packet.get(direction+"_mac_ieee")
    stable=endpoint.get("stable_key")
    if stable and STABLE_RE.fullmatch(stable) and stable.split(":")[0]==key.split(":")[0]:
        if observed and normalize_ieee(observed)!=stable.split(":")[1]:
            return ""
        return stable
    return f"session:{session_id}:{key}"


def _legacy_key(cols, direction):
    """Never infer IEEE from the current inventory, including old rows of a
    migrated table. Missing legacy endpoint fields are handled conservatively."""
    short=direction+"_device_key"
    status=direction+"_status"
    if short not in cols or status not in cols:
        fallback="NULL"
    else:
        fallback=f"""CASE WHEN {short} IS NOT NULL AND {status} IN ('known','unknown_device')
            AND length({short})=26 AND substr({short},1,16)=epid AND substr({short},-4)<'fff8'
            THEN 'session:'||session_id||':'||{short} END"""
    col=direction+"_activity_key"
    return f"CASE WHEN {col} IS NULL THEN ({fallback}) ELSE NULLIF({col},'') END" if col in cols else fallback


def _sql_context(db,window):
    # JSON bounds avoid SQLite's bind-variable ceiling after many restarts.
    # CROSS JOIN bounds first permits the session/timestamp index scan.
    bounds=json.dumps([[s["id"],s["start"],s["end"]] for s in window["sessions"]])
    cols={r[1] for r in db.execute("PRAGMA table_info(packets)")}
    valid=["COALESCE("+c+",0)=0" for c in ("is_malformed","is_truncated") if c in cols]
    if "fcs_status" in cols:
        valid.append("NOT ("+BAD_FCS+")")
    predicate=" AND ".join(valid) or "1"
    def col(c):
        return c if c in cols else "NULL"
    dst=_legacy_key(cols,"dst")
    if {"src_pan_id","dst_pan_id"}<=cols:
        dst=f"CASE WHEN src_pan_id IS NOT NULL AND dst_pan_id IS NOT NULL AND src_pan_id!=dst_pan_id THEN NULL ELSE ({dst}) END"
    base=f"""WITH bounds AS (
      SELECT json_extract(value,'$[0]') AS sid,json_extract(value,'$[1]') AS left_at,
             json_extract(value,'$[2]') AS right_at FROM json_each(?)
    ), frames AS (
      SELECT p.session_id,p.timestamp,p.epid,{col('coordinator_name')} AS coordinator_name,
             {col('frame_length')} AS frame_length,{col('pan_id')} AS pan_id,
             {col('src_pan_id')} AS src_pan_id,{col('src_mac16')} AS src_mac16,
             CASE WHEN {predicate} THEN 1 ELSE 0 END AS eligible,
             CASE WHEN {predicate} THEN ({_legacy_key(cols,'src')}) END AS skey,
             CASE WHEN {predicate} THEN ({dst}) END AS dkey,
             {col('src_name')} AS sname,{col('dst_name')} AS dname
      FROM bounds b CROSS JOIN packets p
      WHERE p.session_id=b.sid AND p.timestamp>=b.left_at AND p.timestamp<=b.right_at AND p.channel=?
    )"""
    endpoints=""", endpoints AS (
      SELECT session_id,timestamp,epid, CASE dir WHEN 1 THEN skey ELSE dkey END AS entity_key,
             CASE dir WHEN 1 THEN sname ELSE dname END AS name,
             CASE WHEN dir=1 OR skey IS NOT dkey THEN 1 ELSE 0 END AS packets,
             CASE dir WHEN 1 THEN 1 ELSE 0 END AS source,
             CASE dir WHEN 2 THEN 1 ELSE 0 END AS destination
      FROM frames CROSS JOIN (SELECT 1 AS dir UNION ALL SELECT 2)
      WHERE eligible=1 AND epid IS NOT NULL AND (CASE dir WHEN 1 THEN skey ELSE dkey END) IS NOT NULL
    )"""
    return base,endpoints,(bounds,window["channel"])


def _identity(key):
    return "coordinator" if EPID_RE.fullmatch(key) else "stable_ieee" if STABLE_RE.fullmatch(key) else "session_address"


def _row(r):
    d=dict(r)
    d["identity"]=_identity(d["entity_key"])
    d["name"]=d.get("name") or d["entity_key"]
    return d


def activity_history(db,window_seconds,channel,scope,network_id,keys,search,limit,offset,now):
    if scope not in ("coordinator","device"):
        raise ValueError("Invalid history scope")
    if network_id and not EPID_RE.fullmatch(network_id):
        raise ValueError("Invalid ExtPANID")
    pattern=EPID_RE if scope=="coordinator" else None
    if len(keys)>5 or any(not (pattern.fullmatch(k) if pattern else STABLE_RE.fullmatch(k) or LOCAL_RE.fullmatch(k)) for k in keys):
        raise ValueError("Select up to five valid entity keys")
    window=history_window(db,window_seconds,channel,now)
    start,step,count=window["window_start"],window["bucket_seconds"],window["bucket_count"]
    base,ends,args=_sql_context(db,window)
    has_inventory=bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='activity_identity_inventory'").fetchone())
    inventory={}
    if scope=="device" and has_inventory:
        for i in db.execute("""SELECT stable_key,name,session_id FROM json_each(?) j
             CROSS JOIN activity_identity_inventory a WHERE a.session_id=json_extract(j.value,'$[0]') ORDER BY session_id""",(args[0],)):
            value=inventory.setdefault(i["stable_key"],{"sessions":set(),"name":i["name"]})
            value["sessions"].add(i["session_id"])
            value["name"]=i["name"]
    # Use most recent observation's name (SQLite bare columns with one MAX).
    groups=db.execute(base+"""
        SELECT CASE WHEN eligible=1 THEN epid END AS entity_key,coordinator_name AS name,
               COUNT(*) AS packets,COUNT(DISTINCT session_id) AS session_count,MAX(timestamp) AS last_seen
        FROM frames GROUP BY CASE WHEN eligible=1 THEN epid END
        ORDER BY packets DESC,entity_key""",args).fetchall()
    networks=[_row({**dict(r),"epid":r["entity_key"],"source":None,"destination":None}) for r in groups if r["entity_key"] and EPID_RE.fullmatch(r["entity_key"])]
    unassigned=sum(r["packets"] for r in groups if not r["entity_key"] or not EPID_RE.fullmatch(r["entity_key"]))
    total_packets=sum(r["packets"] for r in groups)
    # Include frozen known coordinator names even when no frames were seen.
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_device_names'").fetchone():
        observed={n["epid"] for n in networks}
        for n in db.execute("""SELECT epid,name,MAX(session_id) FROM json_each(?) j
            CROSS JOIN topology_device_names a WHERE a.session_id=json_extract(j.value,'$[0]')
            AND address=0 AND status='known' GROUP BY epid ORDER BY epid""",(args[0],)):
            if n["epid"] not in observed and EPID_RE.fullmatch(n["epid"]):
                networks.append(_row({"entity_key":n["epid"],"epid":n["epid"],"name":n["name"],"packets":0,
                                      "source":None,"destination":None,"session_count":0,"last_seen":None}))
    if scope=="coordinator":
        rows=[n for n in networks if (not network_id or n["epid"]==network_id) and
              search.casefold() in (n["name"]+" "+n["entity_key"]).casefold()]
        total=len(rows)
        rows=rows[offset:offset+limit]
        from_sql="""SELECT epid AS entity_key,coordinator_name AS name,timestamp,1 AS packets,
                       0 AS source,0 AS destination FROM frames WHERE eligible=1 AND epid IS NOT NULL"""
        series_base=base
    else:
        # Count endpoint appearances but count a self-addressed frame only
        # once in the involved-frame total. All filtering precedes paging.
        # A mapped-but-silent device can be investigated without first
        # selecting a longer period. Do not invent a last-observed timestamp.
        silent_union=("""
          UNION ALL SELECT stable_key,substr(stable_key,1,16),name,0,0,0,0,NULL
          FROM (SELECT stable_key,name,MAX(a.session_id) FROM bounds b
                JOIN activity_identity_inventory a ON a.session_id=b.sid GROUP BY stable_key)
          WHERE (? IS NULL OR substr(stable_key,1,16)=?) AND stable_key NOT IN (SELECT entity_key FROM observed)
        """ if has_inventory else "")
        qry=base+ends+""", observed AS (
          SELECT entity_key,epid,name,SUM(packets) AS packets,SUM(source) AS source,SUM(destination) AS destination,
                 COUNT(DISTINCT session_id) AS session_count,MAX(timestamp) AS last_seen
          FROM endpoints WHERE (? IS NULL OR epid=?) GROUP BY entity_key
        ), grouped AS (SELECT * FROM observed """+silent_union+"""), filtered AS (
          SELECT * FROM grouped WHERE instr(lower(COALESCE(name,'')||' '||entity_key),lower(?))>0 OR ?=''
        )
        SELECT *,COUNT(*) OVER() AS total_entities FROM filtered ORDER BY packets DESC,entity_key LIMIT ? OFFSET ?"""
        group_args=(*args,network_id,network_id,*((network_id,network_id) if has_inventory else ()),search,search)
        rows=[_row(r) for r in db.execute(qry,(*group_args,limit,offset))]
        total=rows[0].pop("total_entities") if rows else 0
        if not rows and offset:
            total=db.execute(qry.rsplit("SELECT *,COUNT(*) OVER()",1)[0]+"SELECT COUNT(*) FROM filtered",
                             group_args).fetchone()[0]
        for row in rows:
            row.pop("total_entities",None)
        from_sql="SELECT entity_key,name,timestamp,packets,source,destination FROM endpoints WHERE (? IS NULL OR epid=?)"
        series_base=base+ends
    selected=list(dict.fromkeys(keys)) if keys else [r["entity_key"] for r in rows[:3 if scope=="coordinator" else 1]]
    # Do not let an out-of-scope selection silently render unrelated data.
    selected=[k for k in selected if not network_id or (k==network_id if scope=="coordinator" else (k.split(":")[2] if k.startswith("session:") else k.split(":")[0])==network_id)]
    results=defaultdict(dict)
    names={}
    if selected:
        params=(*args,network_id,network_id) if scope=="device" else args
        qry=series_base+f""", observations AS ({from_sql})
          SELECT entity_key,name,MIN(?,CAST((timestamp-?)/? AS INTEGER)) AS bin,
                 SUM(packets) AS packets,SUM(source) AS source,SUM(destination) AS destination,MAX(timestamp) AS last_seen
          FROM observations WHERE entity_key IN ({','.join('?' for _ in selected)})
          GROUP BY entity_key,bin"""
        for r in db.execute(qry,(*params,count-1,start,step,*selected)):
            results[r["entity_key"]][r["bin"]]=dict(r)
            prior=names.get(r["entity_key"])
            if prior is None or r["last_seen"]>=prior[0]:
                names[r["entity_key"]]=(r["last_seen"],r["name"])
    common=list(bucket_coverage(window))
    series=[]
    for key in selected:
        local=LOCAL_RE.fullmatch(key)
        if local:
            covered=list(bucket_coverage(window,[s for s in window["sessions"] if s["id"]==int(local[1])]))
        elif scope=="device":
            # Never render legacy or unmapped sessions as a false zero for
            # an IEEE identity. Actual packets can still establish positive
            # activity in a bin even if a snapshot table is absent.
            mapped=inventory.get(key,{}).get("sessions",set())
            covered=list(bucket_coverage(window,[s for s in window["sessions"] if s["id"] in mapped]))
        else:
            covered=common
        bins=[]
        for i,b in enumerate(covered):
            r=results[key].get(i)
            observed=bool(b["coverage_seconds"] or r)
            bins.append({**b,**{f:(r[f] if r else 0) if observed else None for f in ("packets","source","destination")}})
        series.append({"entity_key":key,"name":names.get(key,(None,None))[1] or inventory.get(key,{}).get("name") or next((r["name"] for r in networks if r["entity_key"]==key),key),"identity":_identity(key),
                       "buckets":bins,"packets":sum(b["packets"] or 0 for b in bins),
                       "source":sum(b["source"] or 0 for b in bins) if scope=="device" else None,
                       "destination":sum(b["destination"] or 0 for b in bins) if scope=="device" else None})
    return {**window,"scope":scope,"network_id":network_id,"networks":networks,
            "total_packets":total_packets,"unassigned_packets":unassigned,"entities":rows,"total_entities":total,
            "limit":limit,"offset":offset,"series":series,"coverage_seconds":sum(b["coverage_seconds"] for b in common),
            "overlapping_sessions":any(b["overlapping_sessions"] for b in common),"coverage":common}
