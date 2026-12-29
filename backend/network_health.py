"""One session-wide health aggregation, not one history query per device.

Quality thresholds are those of the topology. Retransmissions are suspected
MAC repeats based on valid CRC and header metadata, not confirmed failures.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

if __package__:
    from .device_history import _scoped, _snapshot_names, hop_observations, advertised_observations
    from .topology import topology_graph, valid_address
    from .topology_quality import VALID_TYPES
    from .health_timeline import HealthTimeline
    from .airtime_history import add_airtime_history
    from .retry_metadata import RETRY_COLUMNS, RETRY_WINDOW_SECONDS, retry_signature
else:
    from device_history import _scoped, _snapshot_names, hop_observations, advertised_observations
    from topology import topology_graph, valid_address
    from topology_quality import VALID_TYPES
    from health_timeline import HealthTimeline
    from airtime_history import add_airtime_history
    from retry_metadata import RETRY_COLUMNS, RETRY_WINDOW_SECONDS, retry_signature

KINDS=("outgoing_next_hop","incoming_last_hop","forwarded_next_hop","advertised_route")
BAND_ORDER={"poor":0,"moderate":1,"good":2,"unknown":3}


def network_health(db, session_id, start, end, *, quality_mode="auto",
                   change_threshold=3, retry_threshold_pct=10.0, min_retry_frames=20,
                   include_timeline=False, timeline_device_keys=(), timeline_bin_seconds=0, timeline_all_devices=False):
    timeline = HealthTimeline(start,end,quality_mode,min_retry_frames,timeline_device_keys,timeline_bin_seconds,all_devices=timeline_all_devices) if include_timeline else None
    # Reuse the exact current graph evidence and link-quality assessment, but
    # do not cap at the dashboard's visible link limit.
    graph=topology_graph(db,session_id,start,end,network_id=None,focus=None,
                         evidence="all",max_links=None,quality_mode=quality_mode)
    nets={n["id"]:{"id":n["id"],"name":n["name"],"epid":n["epid"],"pan_id":n["pan_id"]} for n in graph["networks"]}
    names=_snapshot_names(db,session_id)
    nodes={n["id"]:n for n in graph["device_options"]}
    types=defaultdict(set)
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_device_types'").fetchone():
        for r in db.execute("SELECT epid,pan_id,address,device_type FROM topology_device_types WHERE session_id=?",(session_id,)):
            if r["device_type"] in VALID_TYPES:
                types[(r["epid"].lower(),r["pan_id"],r["address"])].add(r["device_type"])
    devices={}
    def ensure(epid,pan,addr,fallback=None,coordinator=None):
        net_id=f"{epid}:{pan:04x}"
        device_key=f"{net_id}:{addr:04x}"
        if device_key in devices:
            obj=devices[device_key]
            if obj["name"]==f"Unknown 0x{addr:04X}" and fallback:
                obj["name"]=fallback
            return obj
        net=nets.setdefault(net_id,{"id":net_id,"name":coordinator or names.get((epid,pan,0)) or f"PAN 0x{pan:04X}","epid":epid,"pan_id":pan})
        node=nodes.get(device_key,{})
        kinds=types[(epid,pan,addr)]
        kind="coordinator" if addr==0 else next(iter(kinds)) if len(kinds)==1 and "coordinator" not in kinds else "unknown"
        name=names.get((epid,pan,addr)) or node.get("name") or fallback or (net["name"] if addr==0 else f"Unknown 0x{addr:04X}")
        obj={"device_key":device_key,"network_id":net_id,"address":addr,"name":name,
             "device_type":node.get("device_type",kind),"type_conflict":node.get("type_conflict",len(kinds)>1 or (addr!=0 and "coordinator" in kinds)),
             "configured":(epid,pan,addr) in names,"observed_unicast_tx":0,"observed_unicast_rx":0,
             "quality_links":0,"poor_links":0,"unknown_links":0,"worst_link":None,
             "worst_neighbor_lqi":None,"worst_cost":None,
             "sniffer_tx_samples":0,"sniffer_tx_sum":0,"last_seen":None,
             "route_changes":dict.fromkeys(KINDS,0),"route_observations":0,"route_flows":0,
             "mac_header_frames":0,"retry_eligible":0,"suspected_retries":0,
             "retry_peers":{}}
        devices[device_key]=obj
        return obj

    for epid,pan,addr in names:
        if valid_address(addr) and isinstance(pan,int) and 0<=pan<=65534 and re.fullmatch(r"[a-f0-9]{16}",epid):
            ensure(epid,pan,addr)
    for n in nodes.values():
        if re.fullmatch(r"[a-f0-9]{16}",n["epid"]):
            ensure(n["epid"],n["pan_id"],n["address"])

    def quality_rank(q):
        # Compare the quality band first; within a band prefer displayed
        # neighbor LQI, then cost. Never compare raw LQI to raw cost.
        return (BAND_ORDER[q["band"]],0 if q["metric"]=="neighbor_lqi" else 1,
                q["value"] if q["metric"]=="neighbor_lqi" else -q["value"],q["peer_key"])
    for edge in graph["links"]:
        if edge["source"] not in devices or edge["target"] not in devices:
            continue
        a,b=(devices[edge[k]] for k in ("source","target"))
        q=edge["quality_assessment"]
        for dev,other in ((a,b),(b,a)):
            last=max(edge["last_observed"] or 0,edge["last_reported"] or 0)
            if last:
                dev["last_seen"]=max(dev["last_seen"] or 0,last)
            if q["value"] is None:
                dev["unknown_links"]+=1
                continue
            dev["quality_links"]+=1
            if q["band"]=="poor":
                dev["poor_links"]+=1
            w={**q,"peer_key":other["device_key"],"peer_address":other["address"],"peer_name":other["name"],
               "observed_frames":edge["observed_frames"],"last_reported":edge["last_reported"]}
            if dev["worst_link"] is None or quality_rank(w)<quality_rank(dev["worst_link"]):
                dev["worst_link"]=w
            # Also expose the original metrics, irrespective of selected mode.
        for metric,field,fn in (("neighbor_lqi","worst_neighbor_lqi",min),("cost","worst_cost",max)):
            val=edge["link_quality"][metric]["worst"]
            if val is not None:
                for dev in (a,b):
                    old=dev[field]
                    dev[field]=val if old is None else fn(old,val)

    cte,cols=_scoped(db,("frame_length","coordinator_name",*RETRY_COLUMNS))
    states={}
    previous_tx={}
    def observe(epid,pan,who,kind,flow,path,ts):
        dev=ensure(epid,pan,who)
        ident=(dev["device_key"],kind,*flow)
        last=states.get(ident)
        dev["route_observations"]+=1
        if last is None:
            dev["route_flows"]+=1
        else:
            changed = last!=path
            if changed:
                dev["route_changes"][kind]+=1
            if timeline is not None:
                timeline.route(dev["network_id"],dev["device_key"],ts,kind,changed)
        states[ident]=path
        dev["last_seen"]=max(dev["last_seen"] or 0,ts)

    # All rows are scoped and ordered once, so the analysis scales with
    # capture length rather than number of devices. Non-eligible transmissions
    # from the same radio break the repeat chain.
    for r in db.execute(cte+""" SELECT epid,pan_id,timestamp,src_mac16,dst_mac16,src_nwk,dst_nwk,
        src_name,dst_name,lqi,topology_metadata,frame_length,coordinator_name,
        mac_seq,mac_frame_type,mac_ack_request,mac_fcs
        FROM scoped ORDER BY timestamp,id""",(session_id,start,end)):
        epid,pan,ts=r["epid"].lower(),r["pan_id"],r["timestamp"]
        if not re.fullmatch(r"[a-f0-9]{16}",epid):
            continue
        ms,md,s,d=(r[k] for k in ("src_mac16","dst_mac16","src_nwk","dst_nwk"))
        coordinator=r["coordinator_name"]
        for addr,alias in ((s,r["src_name"]),(d,r["dst_name"]),(ms,r["src_name"] if s in (None,ms) else None),(md,r["dst_name"] if d in (None,md) else None)):
            if valid_address(addr):
                obj=ensure(epid,pan,addr,alias,coordinator)
                obj["last_seen"]=max(obj["last_seen"] or 0,ts)
        if valid_address(ms):
            tx=ensure(epid,pan,ms,coordinator=coordinator)
            tx_id=tx["device_key"]
            unicast=valid_address(md) and ms!=md
            if unicast:
                tx["observed_unicast_tx"]+=1
                rx=ensure(epid,pan,md)
                rx["observed_unicast_rx"]+=1
                if isinstance(r["lqi"],(int,float)) and 0<=r["lqi"]<=255:
                    tx["sniffer_tx_samples"]+=1
                    tx["sniffer_tx_sum"]+=r["lqi"]
                header = r["mac_frame_type"] is not None and r["mac_ack_request"] is not None and r["mac_seq"] is not None
                if header:
                    tx["mac_header_frames"]+=1
                repeat = False
                sig=retry_signature(r)
                if sig is not None:
                    tx["retry_eligible"]+=1
                    old=previous_tx.get(tx_id)
                    if old is not None and old[0]==sig and 0<=ts-old[1]<=RETRY_WINDOW_SECONDS:
                        repeat = True
                        tx["suspected_retries"]+=1
                        tx["retry_peers"][md]=tx["retry_peers"].get(md,0)+1
                    previous_tx[tx_id]=(sig,ts)
                else:
                    previous_tx.pop(tx_id,None)
                if timeline is not None:
                    timeline.transmission(tx["network_id"],tx_id,ts,header,sig is not None,repeat)
            else:
                previous_tx.pop(tx_id,None)
        for who,kind,flow,path in hop_observations(r):
            observe(epid,pan,who,kind,flow,path,ts)
        if r["topology_metadata"] and r["topology_metadata"]!="{}":
            try:
                meta=json.loads(r["topology_metadata"])
            except (TypeError,ValueError):
                continue
            if isinstance(meta,dict):
                if timeline is not None:
                    timeline.report(f"{epid}:{pan:04x}",epid,r,meta)
                for who,kind,flow,path in advertised_observations(r,meta):
                    observe(epid,pan,who,kind,flow,path,ts)

    def summary():
        return dict(devices=0,flagged_devices=0,poor_devices=0,route_devices=0,retry_devices=0,
                    limited_devices=0,quality_covered_devices=0,routing_covered_devices=0,retry_covered_devices=0,
                    observed_unicast_tx=0,mac_header_frames=0,retry_eligible=0,suspected_retries=0)
    total=summary()
    for net in nets.values():
        net.update(summary())
    for dev in devices.values():
        counts=dev["route_changes"]
        dev["hop_changes"]=sum(counts[k] for k in KINDS if k!="advertised_route")
        dev["advertised_changes"]=counts["advertised_route"]
        eligible=dev["retry_eligible"]
        rate=100*dev["suspected_retries"]/eligible if eligible else None
        dev["retry_pct"]=round(rate,2) if rate is not None else None
        dev["route_comparisons"]=dev["route_observations"]-dev["route_flows"]
        dev["coverage"]={"quality":dev["quality_links"]>0,"routing":dev["route_comparisons"]>0,"retries":eligible>=min_retry_frames}
        flags=[]
        if dev["poor_links"]:
            flags.append("poor_link")
        if max(dev["hop_changes"],dev["advertised_changes"])>=change_threshold:
            flags.append("frequent_routes")
        if eligible>=min_retry_frames and rate is not None and rate>=retry_threshold_pct and dev["suspected_retries"]:
            flags.append("retransmissions")
        dev["flags"]=flags
        dev["status"]="attention" if flags else "no_flags" if all(dev["coverage"].values()) else "limited"
        v=dev.pop("sniffer_tx_sum")
        dev["mean_sniffer_tx_lqi"]=round(v/dev["sniffer_tx_samples"],1) if dev["sniffer_tx_samples"] else None
        retry_peers=dev.pop("retry_peers")
        dev["retry_top_peer"]=None
        if retry_peers:
            addr=min(retry_peers,key=lambda a:(-retry_peers[a],a))
            peer=devices[f'{dev["network_id"]}:{addr:04x}']
            dev["retry_top_peer"]={"address":addr,"name":peer["name"],"device_key":peer["device_key"],"count":retry_peers[addr]}
        for stats in (total,nets[dev["network_id"]]):
            stats["devices"]+=1
            stats["flagged_devices"]+=bool(flags)
            stats["poor_devices"]+="poor_link" in flags
            stats["route_devices"]+="frequent_routes" in flags
            stats["retry_devices"]+="retransmissions" in flags
            stats["limited_devices"]+=not all(dev["coverage"].values())
            for key,metric in (("quality_covered_devices","quality"),("routing_covered_devices","routing"),("retry_covered_devices","retries")):
                stats[key]+=dev["coverage"][metric]
            for key in ("observed_unicast_tx","mac_header_frames","retry_eligible","suspected_retries"):
                stats[key]+=dev[key]
    for stats in [total,*nets.values()]:
        stats["retry_pct"]=round(100*stats["suspected_retries"]/stats["retry_eligible"],2) if stats["retry_eligible"] else None
    ranked=sorted(devices.values(),key=lambda d:(-len(d["flags"]),-d["poor_links"],-max(d["hop_changes"],d["advertised_changes"]),-d["suspected_retries"],d["name"].casefold(),d["device_key"]))
    history = timeline.finish(nets,devices) if timeline is not None else None
    if history is not None:
        add_airtime_history(db,session_id,history)
    return {**({"timeline":history} if history is not None else {}),
            "window_start":start,"window_end":end,"quality_mode":quality_mode,
            "thresholds":{"changes":change_threshold,"retry_pct":retry_threshold_pct,"min_retry_frames":min_retry_frames,"retry_window_seconds":RETRY_WINDOW_SECONDS},
            "retry_schema_available":set(RETRY_COLUMNS)<=cols,"window_packets":graph["window_packets"],
            "incorrect_fcs_packets":graph["incorrect_fcs_packets"],"summary":total,
            "networks":sorted(nets.values(),key=lambda n:n["id"]),"devices":ranked}
