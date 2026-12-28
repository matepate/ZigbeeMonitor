"""Session-scoped passive link-quality and routing history.

Never infer a full route from MAC peers or treat silence as a lost link.
Only normalized metadata and addressed unicast observations are used.
"""
from __future__ import annotations

import json
import math
import re
from collections import defaultdict, deque

if __package__:
    from .communication import BAD_FCS
    from .topology import valid_address
    from .topology_quality import link_quality
else:
    from communication import BAD_FCS
    from topology import valid_address
    from topology_quality import link_quality

DEVICE_KEY = re.compile(r"^[0-9a-f]{16}:[0-9a-f]{4}:[0-9a-f]{4}$")
INTERVALS = (1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400)


def parse_device_key(key):
    key = key.lower()
    if not DEVICE_KEY.fullmatch(key):
        raise ValueError("Expected EPID:PAN:NWK device identity")
    epid, pan, address = key.split(":")
    pan, address = int(pan,16), int(address,16)
    if pan == 0xffff or not valid_address(address):
        raise ValueError("Broadcast/reserved address is not a device")
    return epid, pan, address


def bucket_interval(start, end):
    needed = max(1, math.ceil((end-start)/299))
    return next((i for i in INTERVALS if i >= needed), math.ceil(needed/86400)*86400)


def _scoped(db, extra_columns=()):
    columns = {r[1] for r in db.execute("PRAGMA table_info(packets)")}
    def col(name):
        return name if name in columns else f"NULL AS {name}"
    extra = ",".join(col(n) for n in ("src_pan_id","dst_pan_id","topology_metadata",*extra_columns))
    cte = f"""WITH window AS (
        SELECT id,epid,pan_id,timestamp,src_mac16,dst_mac16,src_nwk,dst_nwk,
        src_name,dst_name,src_device_key,dst_device_key,lqi,fcs_status,is_malformed,is_truncated,{extra}
        FROM packets WHERE session_id=? AND timestamp>=? AND timestamp<=?
      ), scoped AS (
        SELECT * FROM window WHERE NOT ({BAD_FCS})
        AND COALESCE(is_malformed,0)=0 AND COALESCE(is_truncated,0)=0
        AND epid IS NOT NULL AND epid<>'' AND pan_id BETWEEN 0 AND 65534
        AND (src_pan_id IS NULL OR src_pan_id=pan_id)
        AND (dst_pan_id IS NULL OR dst_pan_id=pan_id)
      )"""
    return cte, columns


def _snapshot_names(db, session_id):
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "topology_device_names" not in tables:
        return {}
    return {(r["epid"].lower(),r["pan_id"],r["address"]):r["name"] for r in db.execute(
        "SELECT epid,pan_id,address,name FROM topology_device_names WHERE session_id=?",(session_id,))}


def history_devices(db, session):
    """Include MAC relays, known but silent devices, and historical NWK endpoints."""
    sid = session["id"]
    names = _snapshot_names(db,sid)
    cte,_ = _scoped(db)
    args = (sid,session["started_at"],session["ended_at"] if session["ended_at"] is not None else session["now"])
    # Group in SQL rather than fetching raw packet rows. Never attach a logical
    # source's name to its unrelated MAC relay.
    for r in db.execute(cte+""" SELECT lower(epid) AS epid,pan_id,address,MAX(name) AS name FROM (
      SELECT epid,pan_id,src_mac16 AS address,CASE WHEN src_nwk IS NULL OR src_nwk=src_mac16 THEN src_name END AS name FROM scoped
      UNION ALL SELECT epid,pan_id,dst_mac16,CASE WHEN dst_nwk IS NULL OR dst_nwk=dst_mac16 THEN dst_name END FROM scoped
      UNION ALL SELECT epid,pan_id,src_nwk,src_name FROM scoped
      UNION ALL SELECT epid,pan_id,dst_nwk,dst_name FROM scoped
      ) WHERE address BETWEEN 0 AND 65527 GROUP BY lower(epid),pan_id,address""",args):
        ident=(r["epid"],r["pan_id"],r["address"])
        if not names.get(ident):
            names[ident]=r["name"]
    return sorted(({"device_key":f"{e}:{p:04x}:{a:04x}","name":n or f"Unknown 0x{a:04X}","pan_id":p,"epid":e,"address":a}
                   for (e,p,a),n in names.items() if valid_address(a) and isinstance(p,int) and 0<=p<65535 and re.fullmatch(r"[0-9a-f]{16}",e)),
                  key=lambda r:(r["pan_id"],r["epid"],r["name"].casefold(),r["address"]))


# These helpers are shared by the device-history and network-health scans.
# Keep flow-specific route comparisons identical in both views.
def hop_observations(row):
    s,d,ms,md=(row[k] for k in ("src_nwk","dst_nwk","src_mac16","dst_mac16"))
    if not (valid_address(s) and valid_address(d) and s!=d and valid_address(ms) and valid_address(md) and ms!=md):
        return
    yield ms, "outgoing_next_hop" if s==ms else "forwarded_next_hop", (s,d), (md,)
    if md==d:
        yield md,"incoming_last_hop",(s,d),(ms,)


def advertised_observations(row, meta):
    s,d=row["src_nwk"],row["dst_nwk"]
    if not valid_address(s) or not valid_address(d) or s==d:
        return
    path=meta.get("source_route")
    if isinstance(path,list) and path and all(valid_address(a) for a in path) and len(set([s,*path,d]))==len(path)+2:
        for endpoint in (s,d):
            yield endpoint,"advertised_route",(s,d),tuple([s,*path,d])


def device_history(db, session_id, start, end, device_key, *, peer_address=None, max_peers=12):
    epid,pan,address=parse_device_key(device_key)
    device_key=f"{epid}:{pan:04x}:{address:04x}"
    names=_snapshot_names(db,session_id)
    cte,columns=_scoped(db)
    step=bucket_interval(start,end)
    first=math.floor(start/step)*step
    last=math.floor(end/step)*step
    bucket_starts=list(range(first,last+1,step))
    args=(session_id,start,end,epid,pan)
    net=" AND lower(epid)=? AND pan_id=?"
    def bucket(ts):
        return math.floor(ts/step)*step
    def name(a):
        return names.get((epid,pan,a)) or ("Coordinator" if a==0 else f"Unknown 0x{a:04X}")
    def key(a):
        return f"{epid}:{pan:04x}:{a:04x}"
    peers={}
    points=defaultdict(dict)
    def peer(a):
        return peers.setdefault(a,{"address":a,"device_key":key(a),"name":name(a),"incoming_frames":0,
            "outgoing_frames":0,"cost_reports":0,"neighbor_lqi_reports":0,"last_seen":None})
    def point(a,t):
        return points[a].setdefault(t,{"timestamp":t,"incoming_frames":0,"outgoing_frames":0,
            "incoming_sniffer_lqi":None,"outgoing_sniffer_lqi":None,"incoming_sniffer_samples":0,
            "outgoing_sniffer_samples":0,"incoming_cost":None,"outgoing_cost":None,
            "incoming_neighbor_lqi":None,"outgoing_neighbor_lqi":None,
            "incoming_cost_source":None,"outgoing_cost_source":None,"cost_reports":0,"neighbor_lqi_reports":0,
            "reports":{},"lqi_reports":{}})
    # Historic maps are preferred; canonical packet names are fallback only.
    if not any(e==epid and p==pan for e,p,_ in names):
        for r in db.execute(cte+f""" SELECT address,MAX(name) AS name FROM (
          SELECT src_nwk AS address,src_name AS name FROM scoped WHERE lower(epid)=? AND pan_id=? AND src_nwk IS NOT NULL
          UNION ALL SELECT dst_nwk,dst_name FROM scoped WHERE lower(epid)=? AND pan_id=? AND dst_nwk IS NOT NULL
          UNION ALL SELECT src_mac16,src_name FROM scoped WHERE lower(epid)=? AND pan_id=? AND src_nwk IS NULL
          UNION ALL SELECT dst_mac16,dst_name FROM scoped WHERE lower(epid)=? AND pan_id=? AND dst_nwk IS NULL
          ) WHERE address BETWEEN 0 AND 65527 GROUP BY address""",(session_id,start,end,*([epid,pan]*4))):
            if not names.get((epid,pan,r["address"])):
                names[(epid,pan,r["address"])]=r["name"]
    legacy_frames=0
    # Group directly in SQLite by physical peer, direction and bucket. LQI
    # is what the sniffer received from the transmitting radio, not the peer.
    for r in db.execute(cte+f""" SELECT CAST(timestamp/? AS INTEGER)*? AS bucket,
      CASE WHEN src_mac16=? THEN dst_mac16 ELSE src_mac16 END AS peer,
      CASE WHEN src_mac16=? THEN 'outgoing' ELSE 'incoming' END AS direction,
      COUNT(*) AS frames,AVG(CASE WHEN lqi BETWEEN 0 AND 255 THEN lqi END) AS lqi,
      SUM(CASE WHEN lqi BETWEEN 0 AND 255 THEN 1 ELSE 0 END) AS samples,
      MAX(timestamp) AS last_seen,
      SUM(CASE WHEN topology_metadata IS NULL THEN 1 ELSE 0 END) AS legacy
      FROM scoped WHERE 1=1 {net}
      AND src_mac16 BETWEEN 0 AND 65527 AND dst_mac16 BETWEEN 0 AND 65527
      AND src_mac16<>dst_mac16 AND (src_mac16=? OR dst_mac16=?)
      GROUP BY bucket,peer,direction""",(session_id,start,end,step,step,address,address,epid,pan,address,address)):
        a,t,d=r["peer"],r["bucket"],r["direction"]
        p=peer(a);b=point(a,t)
        p[d+"_frames"]+=r["frames"];b[d+"_frames"]+=r["frames"]
        b[d+"_sniffer_lqi"]=round(r["lqi"],1) if r["lqi"] is not None else None
        b[d+"_sniffer_samples"]=r["samples"]
        p["last_seen"]=max(p["last_seen"] or 0,r["last_seen"])
        legacy_frames+=r["legacy"]
    # Record distinct observed changes per logical flow. Repeated same hop
    # adds observations but does not generate an event. No carry-in baseline
    # from outside the selected window; never call a first observation a change.
    events=deque(maxlen=400)
    transitions=defaultdict(int)
    change_buckets=defaultdict(lambda:defaultdict(int))
    states={}
    observations=defaultdict(int)
    def observe(kind,flow,value,ts):
        ident=(kind,*flow)
        previous=states.get(ident)
        observations[kind]+=1
        if previous is not None and previous[0]!=value:
            transitions[kind]+=1
            change_buckets[bucket(ts)][kind]+=1
            events.append({"kind":kind,"timestamp":ts,"source":flow[0],"destination":flow[1],
                "previous":list(previous[0]),"current":list(value),"previous_seen":previous[1]})
        states[ident]=(value,ts)

    # Metadata from other routers can describe the selected device. Limit the
    # scan to this network and route-bearing/neighbor-bearing records, plus
    # physical endpoint frames; iterate in capture timestamp/id order.
    metadata_packets=0
    records=deque(maxlen=100)
    for r in db.execute(cte+f""" SELECT id,timestamp,src_nwk,dst_nwk,src_mac16,dst_mac16,topology_metadata
      FROM scoped WHERE 1=1 {net}
      AND ((src_mac16=? OR dst_mac16=?) OR (topology_metadata IS NOT NULL AND topology_metadata<>'{{}}'))
      ORDER BY timestamp,id""",(*args,address,address)):
        ts=r["timestamp"];t=bucket(ts);s,d=r["src_nwk"],r["dst_nwk"];ms,md=r["src_mac16"],r["dst_mac16"]
        for who,kind,flow,path in hop_observations(r):
            if who==address:
                observe(kind,flow,path,ts)
        if not r["topology_metadata"] or r["topology_metadata"]=="{}":
            continue
        try:
            meta=json.loads(r["topology_metadata"])
        except (ValueError,TypeError):
            continue
        if not isinstance(meta,dict) or not valid_address(s):
            continue
        relevant=False
        if ms in (None,s) and isinstance(meta.get("neighbors"),list):
            for entry in meta["neighbors"]:
                if not isinstance(entry,list) or len(entry)!=3:
                    continue
                a,inc,out=entry
                if not valid_address(a) or a==s or address not in (s,a) or not all(isinstance(c,int) and 0<=c<=7 for c in (inc,out)):
                    continue
                relevant=True
                other=a if s==address else s
                p=peer(other);b=point(other,t)
                p["cost_reports"]+=1;b["cost_reports"]+=1
                b["reports"][s]={"reporter":s,"incoming_cost":inc,"outgoing_cost":out,"last_seen":ts}
                p["last_seen"]=max(p["last_seen"] or 0,ts)
        if isinstance(meta.get("neighbor_lqi"),list):
            for entry in meta["neighbor_lqi"]:
                if not isinstance(entry,list) or len(entry)!=4:
                    continue
                e,a,kind,lqi=entry
                if e!=epid or not valid_address(a) or a==s or address not in (s,a) or kind not in (0,1,2,3) or not isinstance(lqi,int) or not 0<=lqi<=255:
                    continue
                relevant=True
                other=a if s==address else s
                p=peer(other);b=point(other,t)
                p["neighbor_lqi_reports"]+=1;b["neighbor_lqi_reports"]+=1
                b["lqi_reports"][s]={"reporter":s,"lqi":lqi,"last_seen":ts}
                p["last_seen"]=max(p["last_seen"] or 0,ts)
        if valid_address(d) and s!=d and address in (s,d):
            for who,kind,flow,path in advertised_observations(r,meta):
                if who==address:
                    relevant=True
                    observe(kind,flow,path,ts)
            path=meta.get("route_record")
            if isinstance(path,list) and all(valid_address(a) for a in path) and len(set([s,*path]))==len(path)+1 and d not in path:
                relevant=True
                # Appended prefix can grow as a frame is forwarded; do not
                # mistake that growth for a route change.
                sequence=[s,*path]
                if ms==sequence[-1] and valid_address(md) and md not in sequence:
                    sequence.append(md)
                observations["route_record"]+=1
                records.append({"timestamp":ts,"source":s,"destination":d,"path":sequence,"reaches_destination":sequence[-1]==d})
        metadata_packets+=int(relevant)
    # Compute receiver-preferred directional cost, exactly as the topology API.
    for a,by_time in points.items():
        p=peers[a]
        for t,b in by_time.items():
            q=link_quality({"source":address,"target":a,"reports":list(b.pop("reports").values()),"lqi_reports":list(b.pop("lqi_reports").values())})
            for direction,d in (("outgoing","a_to_b"),("incoming","b_to_a")):
                c=q["cost"][d];l=q["neighbor_lqi"][d]
                b[direction+"_cost"]=c["value"] if c else None
                b[direction+"_cost_source"]=c["source"] if c else None
                b[direction+"_neighbor_lqi"]=l["value"] if l else None
    ranked=sorted(peers.values(),key=lambda p:(-p["incoming_frames"]-p["outgoing_frames"],-p["cost_reports"]-p["neighbor_lqi_reports"],p["address"]))
    series_peers=[p["address"] for p in ranked[:max_peers]]
    if peer_address is not None and peer_address in peers and peer_address not in series_peers:
        series_peers.append(peer_address)
    # Disclose observed baselines separately from actual transitions.
    flow_labels={"outgoing_next_hop","incoming_last_hop","forwarded_next_hop","advertised_route"}
    baselines=defaultdict(int)
    for ident in states:
        baselines[ident[0]]+=1
    used={address,*peers}
    for ev in events:
        used.update([ev["source"],ev["destination"],*ev["previous"],*ev["current"]])
    for rec in records:
        used.update([rec["source"],rec["destination"],*rec["path"]])
    return {"device_key":device_key,"device_name":name(address),"address":address,"epid":epid,"pan_id":pan,
        "window_start":start,"window_end":end,"bucket_seconds":step,"buckets":bucket_starts,
        "peers":ranked,"series":[{"address":a,"points":[points[a][t] for t in sorted(points[a])]} for a in series_peers],
        "observed_frames":sum(p["incoming_frames"]+p["outgoing_frames"] for p in ranked),
        "legacy_frames":legacy_frames,"metadata_packets":metadata_packets,"metadata_supported":"topology_metadata" in columns,
        "observations":dict(observations),"route_changes":{k:transitions[k] for k in sorted(flow_labels)},
        "flow_baselines":{k:baselines[k] for k in sorted(flow_labels)},
        "events":list(reversed(events)),"event_count":sum(transitions.values()),
        "change_timeline":[{"timestamp":t,**dict(counts)} for t,counts in sorted(change_buckets.items())],
        "route_records":list(reversed(records)),"route_record_count":observations["route_record"],
        "names":{str(a):name(a) for a in used}}
