"""Passive mesh topology: observed MAC hops, reported neighbors, advertised paths.

Never convert a logical NWK pair into a physical link. A reported neighbor
is evidence from its reporting router, not an observed unicast transmission.
Source route headers and route-record prefixes stay separate from links.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict

if __package__:
    from .communication import BAD_FCS
    from .topology_quality import DEVICE_TYPES, VALID_TYPES, classify_type, link_quality, assess_quality
else:
    from communication import BAD_FCS
    from topology_quality import DEVICE_TYPES, VALID_TYPES, classify_type, link_quality, assess_quality


def valid_address(a):
    return isinstance(a, int) and 0 <= a <= 0xFFF7


def topology_graph(db: sqlite3.Connection, session_id: int, start: float, end: float,
                   *, network_id: str | None, focus: str | None,
                   evidence: str, max_links: int | None, device_types: tuple[str, ...] = (),
                   device_match: str = "any", quality_mode: str = "auto",
                   quality_band: str = "all", per_network: bool = False) -> dict:
    columns = {row[1] for row in db.execute("PRAGMA table_info(packets)")}
    def col(name):
        return name if name in columns else f"NULL AS {name}"
    parameters = (session_id, start, end)
    extras = ",".join(col(n) for n in ("src_pan_id", "dst_pan_id", "topology_metadata", "message_type", "coordinator_name"))
    # Old records do not retain the individual PAN fields. Retain their
    # already-resolved PAN attribution but disclose the unverified scope.
    cte = f"""WITH window AS (
      SELECT epid,pan_id,src_mac16,dst_mac16,src_nwk,dst_nwk,timestamp,lqi,
         is_malformed,is_truncated,fcs_status,{extras}
      FROM packets WHERE session_id=? AND timestamp>=? AND timestamp<=?
    ), scoped AS (
      SELECT *, lower(epid)||':'||printf('%04x',pan_id) AS network_id FROM window
      WHERE NOT ({BAD_FCS}) AND COALESCE(is_malformed,0)=0 AND COALESCE(is_truncated,0)=0
        AND epid IS NOT NULL AND epid<>'' AND pan_id BETWEEN 0 AND 65534
        AND (src_pan_id IS NULL OR src_pan_id=pan_id)
        AND (dst_pan_id IS NULL OR dst_pan_id=pan_id)
    )"""
    totals = db.execute(cte+f""" SELECT COUNT(*) AS window_packets,
      COALESCE(SUM(CASE WHEN {BAD_FCS} THEN 1 ELSE 0 END),0) AS incorrect_fcs_packets,
      COALESCE(SUM(CASE WHEN topology_metadata IS NOT NULL THEN 1 ELSE 0 END),0) AS metadata_packets
      FROM window""", parameters).fetchone()
    networks = {}
    nodes = {}
    links = {}
    paths = {}
    identities = {}
    type_evidence = defaultdict(set)
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "topology_device_names" in tables:
        identities = {(r["epid"].lower(),r["pan_id"],r["address"]):(r["name"],r["status"])
                      for r in db.execute("SELECT epid,pan_id,address,name,status FROM topology_device_names WHERE session_id=?", (session_id,))}
    if "topology_device_types" in tables:
        for r in db.execute("SELECT epid,pan_id,address,device_type FROM topology_device_types WHERE session_id=?", (session_id,)):
            if r["device_type"] in VALID_TYPES:
                nid = f"{r['epid'].lower()}:{r['pan_id']:04x}:{r['address']:04x}"
                type_evidence[nid].add((r["device_type"],"device_map"))
    # Show configured coordinators even if they have no links in this window.
    # Only use the historical session's own name-map snapshot for this.
    for (epid, pan, address), (name, status) in identities.items():
        if address == 0:
            nid = f"{epid}:{pan:04x}"
            networks[nid] = {"id":nid, "epid":epid, "pan_id":pan,
                "name":name or f"PAN 0x{pan:04X}", "observed_frames":0,
                "reported_neighbors":0}
    # Sessions from earlier releases have no map snapshot. Recover only names
    # actually recorded for a canonical endpoint in that same capture session.
    # Do not silently use today's TSV for a historical, possibly re-used NWK.
    if not identities:
        for r in db.execute("""SELECT epid,pan_id,address,MAX(name) AS name,MAX(status) AS status FROM (
          SELECT epid,pan_id,COALESCE(src_nwk,src_mac16) AS address,src_name AS name,src_status AS status
           FROM packets WHERE session_id=? AND src_device_key IS NOT NULL
          UNION ALL
          SELECT epid,pan_id,COALESCE(dst_nwk,dst_mac16),dst_name,dst_status
           FROM packets WHERE session_id=? AND dst_device_key IS NOT NULL
        ) WHERE epid IS NOT NULL GROUP BY epid,pan_id,address""", (session_id,session_id)):
            identities[(r["epid"].lower(),r["pan_id"],r["address"])] = (r["name"],r["status"])

    def ensure_network(row):
        nid = row["network_id"]
        return networks.setdefault(nid, {"id":nid, "epid":row["epid"].lower(), "pan_id":row["pan_id"],
            "name":row["coordinator_name"] or f"PAN 0x{row['pan_id']:04X}", "observed_frames":0,
            "reported_neighbors":0})

    def endpoint(net, address):
        nid = f"{net['id']}:{address:04x}"
        name, status = identities.get((net["epid"],net["pan_id"],address), (None,"unknown_device"))
        if address == 0 and not name:
            name = net["name"] if net["name"] != f"PAN 0x{net['pan_id']:04X}" else "Coordinator"
        return nodes.setdefault(nid, {"id":nid,"device_key":nid,"address":address,"name":name or f"Unknown 0x{address:04X}",
            "network_id":net["id"],"pan_id":net["pan_id"],"epid":net["epid"],"status":status or "unknown_device",
            "role":"coordinator" if address==0 else "unknown", "forwarded_frames":0, "observed_frames":0, "link_status_reporter":False})

    def pair(net, source, target):
        a,b = sorted((source["id"],target["id"]))
        return links.setdefault(f"{a}|{b}", {"id":f"{a}|{b}","source":a,"target":b,"network_id":net["id"],
            "observed_frames":0,"a_to_b":0,"b_to_a":0,"forwarded_frames":0,"next_hop_frames":0,
            "mac_data_requests":0,"legacy_frames":0,"lqi_samples":0,"lqi_sum":0,"last_observed":None,
            "reports":{},"lqi_reports":{},"last_reported":None})

    observed = legacy_frames = 0
    for row in db.execute(cte+""" SELECT network_id,epid,pan_id,MAX(coordinator_name) AS coordinator_name,
      src_mac16,dst_mac16,COUNT(*) AS frames,MAX(timestamp) AS last_seen,
      SUM(CASE WHEN src_nwk BETWEEN 0 AND 65527 AND src_nwk<>src_mac16 THEN 1 ELSE 0 END) AS forwarded,
      SUM(CASE WHEN dst_nwk BETWEEN 0 AND 65527 AND dst_nwk<>dst_mac16 THEN 1 ELSE 0 END) AS next_hop,
      SUM(CASE WHEN message_type='MAC: Data Request' THEN 1 ELSE 0 END) AS polls,
      SUM(CASE WHEN topology_metadata IS NULL THEN 1 ELSE 0 END) AS legacy,
      SUM(CASE WHEN lqi BETWEEN 0 AND 255 THEN 1 ELSE 0 END) AS lqi_samples,
      SUM(CASE WHEN lqi BETWEEN 0 AND 255 THEN lqi ELSE 0 END) AS lqi_sum
      FROM scoped WHERE src_mac16 BETWEEN 0 AND 65527 AND dst_mac16 BETWEEN 0 AND 65527
      AND src_mac16<>dst_mac16 GROUP BY network_id,epid,pan_id,src_mac16,dst_mac16""", parameters):
        net = ensure_network(row)
        s,t = endpoint(net,row["src_mac16"]),endpoint(net,row["dst_mac16"])
        edge = pair(net,s,t)
        count = row["frames"]
        edge["observed_frames"] += count
        edge["a_to_b" if s["id"]==edge["source"] else "b_to_a"] += count
        for key, field in (("forwarded_frames","forwarded"),("next_hop_frames","next_hop"),
                           ("mac_data_requests","polls"),("legacy_frames","legacy"),("lqi_samples","lqi_samples"),("lqi_sum","lqi_sum")):
            edge[key] += row[field]
        edge["last_observed"] = max(edge["last_observed"] or 0,row["last_seen"])
        s["forwarded_frames"] += row["forwarded"]
        s["observed_frames"] += count
        t["observed_frames"] += count
        net["observed_frames"] += count
        observed += count
        legacy_frames += row["legacy"]

    # Process normalized, validated routing metadata only. Group repeated
    # identical reports/headers before returning to Python.
    for row in db.execute(cte+""" SELECT network_id,epid,pan_id,MAX(coordinator_name) AS coordinator_name,
      src_nwk,dst_nwk,src_mac16,dst_mac16,topology_metadata,COUNT(*) AS frames,MAX(timestamp) AS last_seen
      FROM scoped WHERE topology_metadata IS NOT NULL AND topology_metadata<>'{}'
      AND src_nwk BETWEEN 0 AND 65527
      GROUP BY network_id,epid,pan_id,src_nwk,dst_nwk,src_mac16,dst_mac16,topology_metadata
      ORDER BY last_seen""", parameters):
        try:
            meta = json.loads(row["topology_metadata"])
        except (ValueError,TypeError):
            continue
        if not isinstance(meta,dict):
            continue
        net = ensure_network(row)
        src,dst = row["src_nwk"],row["dst_nwk"]
        if row["src_mac16"] in (None,src) and isinstance(meta.get("neighbors"),list):
            reporter = endpoint(net,src)
            reporter["link_status_reporter"] = True
            for entry in meta["neighbors"]:
                if not isinstance(entry,list) or len(entry)!=3:
                    continue
                addr,inc,out = entry
                if not valid_address(addr) or addr==src or not all(isinstance(c,int) and 0<=c<=7 for c in (inc,out)):
                    continue
                neighbor = endpoint(net,addr)
                edge = pair(net,reporter,neighbor)
                old = edge["reports"].get(reporter["id"])
                edge["reports"][reporter["id"]] = {"reporter":reporter["id"],"neighbor":neighbor["id"],
                    "incoming_cost":inc,"outgoing_cost":out,"last_seen":row["last_seen"],
                    "reports":row["frames"]+(old["reports"] if old else 0)}
                edge["last_reported"] = max(edge["last_reported"] or 0,row["last_seen"])
        descriptor = meta.get("node_descriptor")
        if isinstance(descriptor,list) and len(descriptor)==2:
            addr,kind = descriptor
            if valid_address(addr) and isinstance(kind,int) and kind in DEVICE_TYPES:
                subject = endpoint(net,addr)
                type_evidence[subject["id"]].add((DEVICE_TYPES[kind],"node_descriptor"))
        if isinstance(meta.get("neighbor_lqi"),list):
            reporter = endpoint(net,src)
            for entry in meta["neighbor_lqi"]:
                if not isinstance(entry,list) or len(entry)!=4:
                    continue
                epid,addr,kind,lqi = entry
                if epid!=net["epid"] or not valid_address(addr) or addr==src or not isinstance(kind,int) or not 0<=kind<=3 or not isinstance(lqi,int) or not 0<=lqi<=255:
                    continue
                neighbor = endpoint(net,addr)
                if kind in DEVICE_TYPES:
                    type_evidence[neighbor["id"]].add((DEVICE_TYPES[kind],"neighbor_table"))
                edge = pair(net,reporter,neighbor)
                old = edge["lqi_reports"].get(reporter["id"])
                edge["lqi_reports"][reporter["id"]] = {"reporter":reporter["id"],"neighbor":neighbor["id"],
                    "lqi":lqi,"last_seen":row["last_seen"],
                    "reports":row["frames"]+(old["reports"] if old else 0)}
                edge["last_reported"] = max(edge["last_reported"] or 0,row["last_seen"])
        if not valid_address(dst) or src==dst:
            continue
        for kind in ("source_route","route_record"):
            relays = meta.get(kind)
            if not isinstance(relays,list) or not all(valid_address(a) for a in relays):
                continue
            if src in relays or dst in relays:
                continue
            sequence = [src,*relays]
            if kind=="source_route":
                if not relays:
                    continue
                sequence.append(dst)
            else:
                # The record contains only relays that have appended their
                # addresses. Only append the observed immediate receiver when
                # the captured transmitter is consistent with the final entry.
                if row["src_mac16"]==sequence[-1] and valid_address(row["dst_mac16"]) and row["dst_mac16"] not in sequence:
                    sequence.append(row["dst_mac16"])
            if len(set(sequence))!=len(sequence) or (kind=="route_record" and dst in sequence[:-1]):
                continue
            ids = [endpoint(net,a)["id"] for a in sequence]
            intended = endpoint(net,dst)["id"]
            ident = f"{kind}:{'>'.join(ids)}:{intended}"
            path = paths.setdefault(ident,{"id":ident,"kind":kind,"network_id":net["id"],"nodes":ids,
                "destination":intended,"packet_count":0,"last_seen":0,"reaches_destination":kind=="route_record" and sequence[-1]==dst})
            path["packet_count"] += row["frames"]
            path["last_seen"] = max(path["last_seen"],row["last_seen"])

    for n in nodes.values():
        if n["role"]!="coordinator":
            n["role"] = "relay_observed" if n["forwarded_frames"] else "router_reported" if n["link_status_reporter"] else "unknown"
        classify_type(n,type_evidence[n["id"]])
    for edge in links.values():
        edge["reports"] = sorted(edge["reports"].values(),key=lambda r:r["reporter"])
        edge["lqi_reports"] = sorted(edge["lqi_reports"].values(),key=lambda r:r["reporter"])
        edge["link_quality"] = link_quality(edge)
        edge["mean_sniffer_lqi"] = round(edge.pop("lqi_sum")/edge["lqi_samples"],1) if edge["lqi_samples"] else None
        edge.pop("lqi_sum",None)
        edge["quality_assessment"] = assess_quality(edge, quality_mode)
        reported = bool(edge["reports"] or edge["lqi_reports"])
        if reported:
            networks[edge["network_id"]]["reported_neighbors"] += 1
        edge["evidence"] = "both" if edge["observed_frames"] and reported else "observed" if edge["observed_frames"] else "reported"

    def in_network(obj):
        return not network_id or obj["network_id"]==network_id

    options = sorted((n for n in nodes.values() if in_network(n)),key=lambda n:(n["network_id"],n["name"].lower(),n["id"]))
    wanted = set(device_types)

    def matches_types(ids):
        if not wanted:
            return True
        matches = [nodes[i]["device_type"] in wanted for i in ids]
        return all(matches) if device_match=="both" else any(matches)

    matching = [l for l in links.values() if in_network(l) and (not focus or focus in (l["source"],l["target"]))
                and (evidence=="all" or (evidence=="observed" and l["observed_frames"]) or (evidence=="reported" and (l["reports"] or l["lqi_reports"])))
                and matches_types((l["source"],l["target"]))
                and (quality_band=="all" or l["quality_assessment"]["band"]==quality_band)]
    matching.sort(key=lambda l:(-l["observed_frames"],-len(l["reports"])-len(l["lqi_reports"]),l["id"]))
    for net in networks.values():
        net.update(matching_links=0, shown_links=0, shown_frames=0, visible_endpoints=0)
    for l in matching:
        networks[l["network_id"]]["matching_links"] += 1
    shown = []
    for l in matching:
        net = networks[l["network_id"]]
        if max_links is not None and (net["shown_links"] if per_network else len(shown)) >= max_links:
            continue
        shown.append(l)
        net["shown_links"] += 1
        net["shown_frames"] += l["observed_frames"]
    shown_ids = {l[side] for l in shown for side in ("source","target")}
    for nid in shown_ids:
        networks[nodes[nid]["network_id"]]["visible_endpoints"] += 1
    matching_paths = sorted((p for p in paths.values() if in_network(p) and (not focus or focus in p["nodes"] or focus==p["destination"]) and matches_types([*p["nodes"],p["destination"]])),
                            key=lambda p:(-p["last_seen"],p["id"]))
    # Paths remain separate; no advertised path creates an observed hop.
    visible_paths = matching_paths[:50]
    path_ids = {i for p in visible_paths for i in [*p["nodes"],p["destination"]]}
    return {"window_packets":totals["window_packets"],"incorrect_fcs_packets":totals["incorrect_fcs_packets"],
            "metadata_packets":totals["metadata_packets"],"observed_frames":observed,"legacy_hop_frames":legacy_frames,
            "unassigned_frames":totals["window_packets"]-totals["incorrect_fcs_packets"]-observed,
            "observed_links":sum(l["observed_frames"]>0 for l in links.values()),
            "reported_links":sum(bool(l["reports"] or l["lqi_reports"]) for l in links.values()),
            "matching_links":len(matching),"shown_links":len(shown),"shown_frames":sum(l["observed_frames"] for l in shown),
            "networks":sorted(networks.values(),key=lambda n:n["id"]),"device_options":options,
            "nodes":[nodes[n] for n in sorted(shown_ids)],"links":shown,
            "filters":{"device_types":sorted(wanted),"device_match":device_match,"quality_mode":quality_mode,"quality_band":quality_band,"per_network":per_network},
            "paths":visible_paths,"matching_paths":len(matching_paths),"path_nodes":[nodes[n] for n in sorted(path_ids)]}
