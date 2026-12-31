"""Read-only historical top talkers and coverage-aware local calendar activity.

Logical source rankings use the identity captured with each packet. Physical
MAC short transmitters are deliberately session-local: the historical source
identity describes the NWK origin, not necessarily the forwarding router.
"""
from __future__ import annotations

import math
from bisect import bisect_right
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

if __package__:
    from .activity_history import _sql_context, _identity, EPID_RE
    from .traffic_history import history_window, _coverage
else:
    from activity_history import _sql_context, _identity, EPID_RE
    from traffic_history import history_window, _coverage


RANK_FIELDS={"packets":"packets", "bytes":"recorded_bytes", "airtime":"phy_bytes"}
VALID_NETWORK="epid IS NOT NULL AND length(epid)=16 AND epid NOT GLOB '*[^0-9a-f]*'"
VALID_LENGTH="typeof(frame_length) IN ('integer','real') AND frame_length>0"


def _zone(key):
    try:
        # Absolute paths/relative traversal are rejected by ZoneInfo.
        return ZoneInfo(key)
    except (ZoneInfoNotFoundError,ValueError,TypeError):
        raise ValueError("Unknown IANA time zone; try UTC or Europe/Vienna") from None


def _slot(timestamp, zone):
    dt=datetime.fromtimestamp(timestamp,zone)
    return dt.weekday()*24+dt.hour


def _offset(timestamp, zone):
    return datetime.fromtimestamp(timestamp,zone).utcoffset().total_seconds()


def calendar_segments(start, end, zone):
    """Split UTC time at real local-hour boundaries and offset changes.

    A repeated fall-back hour maps to the same calendar cell twice, accumulating
    two actual hours. A skipped spring-forward hour has no requested duration.
    Half-hour offsets and DST shifts are supported. Zoneinfo transitions are
    integer UTC seconds; find an offset change within the current hour by
    binary search. No fixed 24-hour day assumption.
    """
    t=start
    while t<end:
        off=_offset(t,zone)
        boundary=(math.floor((t+off)/3600)+1)*3600-off
        right=min(end,boundary)
        # datetime rounds timestamps to microsecond precision, so probe just
        # inside the segment (not the next instant's civil hour).
        probe=right-min(0.001,(right-t)/2)
        if _offset(probe,zone)!=off:
            lo,hi=math.floor(t)+1,math.floor(right)
            if lo<=hi:
                while lo<hi:
                    mid=(lo+hi)//2
                    if _offset(mid,zone)==off:
                        lo=mid+1
                    else:
                        hi=mid
                if t<lo<right:
                    right=float(lo)
        # Floating point edge safety; boundaries should always advance.
        if right<=t:
            right=min(end,t+1)
        yield t,right,_slot(t,zone)
        t=right


def _calendar(window, zone, counts):
    start,end=window["window_start"],window["window_end"]
    sessions=[(s["start"],s["end"]) for s in window["sessions"]]
    cells=[{"weekday":i//24,"hour":i%24,"requested_seconds":0.0,"coverage_seconds":0.0,
            "overlapping_sessions":False,"count":counts.get(i,0)} for i in range(168)]
    for left,right,slot in calendar_segments(start,end,zone):
        c=cells[slot]
        c["requested_seconds"]+=right-left
        covered,overlap=_coverage(sessions,left,right)
        c["coverage_seconds"]+=covered
        c["overlapping_sessions"]|=overlap

    def summarize(items, **key):
        requested=sum(c["requested_seconds"] for c in items)
        covered=sum(c["coverage_seconds"] for c in items)
        count=sum(c["count"] for c in items)
        overlap=any(c["overlapping_sessions"] for c in items)
        return {**key,"requested_seconds":round(requested,6),"coverage_seconds":round(covered,6),
                "packets":count if covered>0 or count else None,
                "packets_per_hour":round(count*3600/covered,6) if covered>0 and not overlap else None,
                "overlapping_sessions":overlap}
    return {
        "cells":[summarize([c],weekday=c["weekday"],hour=c["hour"]) for c in cells],
        "hours":[summarize(cells[h::24],hour=h) for h in range(24)],
        "weekdays":[summarize(cells[d*24:(d+1)*24],weekday=d) for d in range(7)],
        "total":summarize(cells),
    }


def traffic_patterns(db, window_seconds, channel, network_id, attribution, rank_by, limit, timezone, now):
    if attribution not in ("source","mac") or rank_by not in RANK_FIELDS or not 1<=limit<=100:
        raise ValueError("Invalid talker ranking")
    if network_id and not EPID_RE.fullmatch(network_id):
        raise ValueError("Invalid ExtPANID")
    zone=_zone(timezone)
    window=history_window(db,window_seconds,channel,now)
    base,_,args=_sql_context(db,window)
    # Scope is one channel. The all-channel heatmap includes every recorded
    # frame; a selected coordinator requires eligible frame attribution.
    selected_scope=f"eligible=1 AND {VALID_NETWORK} AND epid=?" if network_id else "1=1"
    scope_args=(*args,network_id) if network_id else args
    segments=list(calendar_segments(window["window_start"],window["window_end"],zone))
    starts=[s[0] for s in segments]
    slots=[s[2] for s in segments]
    def calendar_slot(t):
        # Indexed intervals constrain packet timestamps. At exact end the
        # frame may sit on the next local-hour boundary (zero time covered).
        if t==window["window_end"]:
            return _slot(t,zone)
        i=bisect_right(starts,t)-1
        return slots[i] if 0<=i<len(slots) else _slot(t,zone)
    db.create_function("historical_calendar_slot",1,calendar_slot,deterministic=True)
    try:
        counts={r["slot"]:r["packets"] for r in db.execute(base+f"""
             SELECT historical_calendar_slot(timestamp) AS slot,COUNT(*) AS packets
             FROM frames WHERE {selected_scope} GROUP BY slot""",scope_args)}
    finally:
        db.create_function("historical_calendar_slot",1,None)
    calendar=_calendar(window,zone,counts)
    scope_count=sum(counts.values())

    # Known coordinator options include frozen, silent coordinators. No
    # inferred name from a later short-address mapping is used.
    networks={r["epid"]:{"epid":r["epid"],"name":r["name"] or r["epid"]}
              for r in db.execute(base+f""" SELECT epid,coordinator_name AS name,MAX(timestamp)
                FROM frames WHERE eligible=1 AND {VALID_NETWORK} GROUP BY epid""",args)}
    has_names=bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_device_names'").fetchone())
    if has_names:
        for r in db.execute("""SELECT epid,name,MAX(session_id) FROM json_each(?) j
              CROSS JOIN topology_device_names a WHERE a.session_id=json_extract(j.value,'$[0]')
              AND address=0 AND status='known' GROUP BY epid""",(args[0],)):
            if EPID_RE.fullmatch(r["epid"]):
                networks.setdefault(r["epid"],{"epid":r["epid"],"name":r["name"] or r["epid"]})

    restriction=f"eligible=1 AND {VALID_NETWORK}"+(" AND epid=?" if network_id else "")
    if attribution=="source":
        candidates=f"""SELECT skey AS entity_key,sname AS name,epid,session_id,timestamp,frame_length,
                         NULL AS pan_id,NULL AS address FROM frames
                         WHERE {restriction} AND skey IS NOT NULL"""
    else:
        # Never charge a forwarded frame to the NWK origin in MAC mode.
        # Short addresses scoped to the original PAN and capture session.
        candidates=f"""SELECT 'session:'||session_id||':'||epid||':'||printf('%04x',pan_id)||':'||printf('%04x',src_mac16) AS entity_key,
                         NULL AS name,epid,session_id,timestamp,frame_length,pan_id,src_mac16 AS address
                       FROM frames WHERE {restriction} AND typeof(src_mac16)='integer'
                         AND src_mac16 BETWEEN 0 AND 65527 AND typeof(pan_id)='integer'
                         AND pan_id BETWEEN 0 AND 65535 AND (src_pan_id IS NULL OR src_pan_id=pan_id)"""
    label="ranked.name"
    join=""
    if attribution=="mac" and has_names:
        join="""LEFT JOIN topology_device_names n ON n.session_id=ranked.session_id AND n.epid=ranked.epid
                AND n.pan_id=ranked.pan_id AND n.address=ranked.address AND n.status='known'"""
        label="n.name"
    rank_field=RANK_FIELDS[rank_by]  # allowlisted SQL identifier
    qry=base+f""", candidates AS ({candidates}), grouped AS (
          SELECT entity_key,name,epid,session_id,pan_id,address,COUNT(*) AS packets,
             COUNT(DISTINCT session_id) AS session_count,MAX(timestamp) AS last_seen,
             SUM(CASE WHEN {VALID_LENGTH} THEN 1 ELSE 0 END) AS length_packets,
             SUM(CASE WHEN {VALID_LENGTH} THEN CAST(frame_length AS INTEGER) END) AS recorded_bytes,
             SUM(CASE WHEN {VALID_LENGTH} THEN CAST(frame_length AS INTEGER)+6 END) AS phy_bytes
          FROM candidates GROUP BY entity_key
        ), ranked AS (
          SELECT *,COUNT(*) OVER() AS total_talkers,SUM(packets) OVER() AS attributed_packets
          FROM grouped ORDER BY {rank_field} DESC,packets DESC,entity_key LIMIT ?
        )
        SELECT ranked.*,{label} AS display_name FROM ranked {join}
        ORDER BY ranked.{rank_field} DESC,ranked.packets DESC,ranked.entity_key"""
    rows=list(db.execute(qry,(*scope_args,limit)))
    attributed=rows[0]["attributed_packets"] if rows else 0
    talkers=[]
    for i,r in enumerate(rows,1):
        key=r["entity_key"]
        name=r["display_name"] or (f"0x{r['address']:04x}" if r["address"] is not None else key)
        talkers.append({"rank":i,"entity_key":key,"identity":_identity(key),"name":name,
                        "epid":r["epid"],"packets":r["packets"],"length_packets":r["length_packets"],
                        "recorded_bytes":r["recorded_bytes"],"airtime_ms":round(r["phy_bytes"]*.032,6) if r["phy_bytes"] is not None else None,
                        "share_pct":round(100*r["packets"]/scope_count,6) if scope_count else None,
                        "session_count":r["session_count"],"last_seen":r["last_seen"]})
    return {**window,"network_id":network_id,"timezone":timezone,"attribution":attribution,"rank_by":rank_by,"limit":limit,
            "networks":sorted(networks.values(),key=lambda n:(n["name"].casefold(),n["epid"])),
            "scope_packets":scope_count,"attributed_packets":attributed,"unattributed_packets":scope_count-attributed,
            "total_talkers":rows[0]["total_talkers"] if rows else 0,"talkers":talkers,"calendar":calendar}
