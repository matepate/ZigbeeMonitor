"""Read-only, bounded-resolution traffic history across retained capture sessions.

Session coverage is a conservative proxy, not a radio-loss measurement. Never
combine different channels into one utilization rate or report missing capture
time as zero observed traffic.
"""
from __future__ import annotations

import math
from collections import defaultdict

if __package__:
    from .retention import retained_column, retained_start
else:
    from retention import retained_column, retained_start

MAX_WINDOW_SECONDS = 30 * 86400
STEPS = (1, 5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400)
FIELDS = ("packets", "length_packets", "phy_bytes", "malformed", "truncated", "expert",
          "fcs_present", "incorrect_fcs")
BAD_FCS = "lower(trim(COALESCE(fcs_status,''))) IN ('false','0','bad','invalid','incorrect')"


def _coverage(intervals, start, end):
    """Union of declared intervals and whether multiple captures overlap."""
    spans = sorted((max(a, start), min(b, end)) for a, b in intervals if a < end and b > start)
    total = 0.0
    right = start
    overlap = False
    for a, b in spans:
        if b <= a:
            continue
        overlap |= a < right
        total += max(0.0, b - max(a, right))
        right = max(right, b)
    return total, overlap


def history_window(db, window_seconds: int, channel: int | None, now: float) -> dict:
    if not 60 <= window_seconds <= MAX_WINDOW_SECONDS:
        raise ValueError("Traffic history range must be 60 seconds to 30 days")
    start = now - window_seconds
    step = next(s for s in STEPS if math.ceil(window_seconds/s) <= 180)
    count = math.ceil(window_seconds/step)
    session_cols = {r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}
    heartbeat = "heartbeat_at" if "heartbeat_at" in session_cols else "NULL AS heartbeat_at"
    channels = [r[0] for r in db.execute("SELECT DISTINCT channel FROM capture_sessions ORDER BY channel")]
    if channel is None:
        latest = db.execute("SELECT channel FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
        channel = latest[0] if latest else None
    sessions = []
    for row in db.execute(f"""SELECT id,started_at,ended_at,channel,{heartbeat},{retained_column(db)}
          FROM capture_sessions WHERE channel=? AND started_at<=?
          AND (ended_at IS NULL OR ended_at>=?) ORDER BY started_at,id""", (channel,now,start)):
        session = dict(row)
        # A stopped/abandoned session ends at its recorded endpoint. A running
        # session is covered only through the last persisted heartbeat. For old
        # captures without heartbeat, use the last actual packet, not wall time.
        end = session["ended_at"]
        if end is None:
            end = session["heartbeat_at"]
            if end is None:
                end = db.execute("SELECT MAX(timestamp) FROM packets WHERE session_id=?", (session["id"],)).fetchone()[0]
        if end is None:
            continue
        left, right = max(start, retained_start(session)), min(now, float(end))
        if right < left:
            continue
        sessions.append({"id":session["id"], "start":left, "end":right,
                         "retained_from":session["retained_from"], "ended_at":session["ended_at"]})
    return {"window_start":start,"window_end":now,"window_seconds":window_seconds,
            "bucket_seconds":step,"bucket_count":count,"channel":channel,"channels":channels,"sessions":sessions}


def bucket_coverage(window, sessions=None):
    intervals=[(s["start"],s["end"]) for s in (window["sessions"] if sessions is None else sessions)]
    start,now,step=window["window_start"],window["window_end"],window["bucket_seconds"]
    for i in range(window["bucket_count"]):
        a,b=start+i*step,min(now,start+(i+1)*step)
        covered,overlap=_coverage(intervals,a,b)
        yield {"timestamp":a,"end":b,"duration_seconds":b-a,
               "coverage_seconds":round(covered,6),"overlapping_sessions":overlap}


def traffic_history(db, window_seconds: int, channel: int | None, now: float) -> dict:
    window=history_window(db,window_seconds,channel,now)
    start,step,count=window["window_start"],window["bucket_seconds"],window["bucket_count"]
    channel,channels,sessions=window["channel"],window["channels"],window["sessions"]
    intervals=[(s["start"],s["end"]) for s in sessions]
    counts = defaultdict(lambda: {k: 0 for k in FIELDS})
    packet_cols = {r[1] for r in db.execute("PRAGMA table_info(packets)")}
    fcs_avail = "fcs_status" in packet_cols
    fcs_present = "SUM(CASE WHEN fcs_status IS NOT NULL AND trim(fcs_status)!='' THEN 1 ELSE 0 END)" if fcs_avail else "0"
    incorrect_fcs = f"SUM(CASE WHEN {BAD_FCS} THEN 1 ELSE 0 END)" if fcs_avail else "0"
    optional = [f"SUM(CASE WHEN {col}=1 THEN 1 ELSE 0 END)" if col in packet_cols else "0"
                for col in ("is_malformed","is_truncated","has_expert_info")]
    length = "typeof(frame_length) IN ('integer','real') AND frame_length>0" if "frame_length" in packet_cols else "0"
    phy_bytes = f"SUM(CASE WHEN {length} THEN CAST(frame_length AS INTEGER)+6 ELSE 0 END)" if "frame_length" in packet_cols else "0"

    for session in sessions:
        left,right=session["start"],session["end"]
        # One indexed scan per session; SQLite does the aggregation. Timestamp
        # of an abandoned session's last packet may equal ended_at exactly.
        for bucket in db.execute(f"""SELECT MIN(?,CAST((timestamp-?)/? AS INTEGER)) AS bin,
            COUNT(*) AS packets,SUM(CASE WHEN {length} THEN 1 ELSE 0 END) AS length_packets,
            {phy_bytes} AS phy_bytes,
            {optional[0]} AS malformed,{optional[1]} AS truncated,{optional[2]} AS expert,
            {fcs_present} AS fcs_present,{incorrect_fcs} AS incorrect_fcs
          FROM packets WHERE session_id=? AND timestamp>=? AND timestamp<=? AND channel=?
          GROUP BY bin""", (count-1,start,step,session["id"],left,right,channel)):
            for k in FIELDS:
                counts[bucket["bin"]][k] += bucket[k] or 0
    result = []
    total = {k:0 for k in FIELDS}
    captured_seconds = 0.0
    overlap = False
    for i in range(count):
        a,b = start+i*step,min(now,start+(i+1)*step)
        covered, overlapping = _coverage(intervals,a,b)
        overlap |= overlapping
        captured_seconds += covered
        c = counts[i]
        for k in FIELDS:
            total[k] += c[k]
        observed = covered > 0 or c["packets"] > 0
        complete_lengths = c["length_packets"] == c["packets"]
        ms = c["phy_bytes"] * .032
        # Do not publish misleading rates when multiple capture sessions
        # overlap or packet lengths are unavailable.
        utilization = ms/(covered*10) if covered>0 and not overlapping and complete_lengths else None
        result.append({"timestamp":a, "end":b, "duration_seconds":b-a,
                       "coverage_seconds":round(covered,6), "overlapping_sessions":overlapping,
                       "packets":c["packets"] if observed else None,
                       "packets_per_second":round(c["packets"]/covered,6) if covered>0 and not overlapping else None,
                       "length_packets":c["length_packets"], "airtime_ms":round(ms,6) if observed and complete_lengths else None,
                       "utilization_pct":round(utilization,8) if utilization is not None else None,
                       "malformed":c["malformed"] if observed and "is_malformed" in packet_cols else None,
                       "truncated":c["truncated"] if observed and "is_truncated" in packet_cols else None,
                       "expert":c["expert"] if observed and "has_expert_info" in packet_cols else None,
                       "fcs_present":c["fcs_present"], "incorrect_fcs":c["incorrect_fcs"] if c["fcs_present"] else None})
    return {"window_start":start,"window_end":now,"window_seconds":window_seconds,
            "bucket_seconds":step,"channel":channel,"channels":channels,"sessions":sessions,
            "coverage_seconds":round(captured_seconds,6),"overlapping_sessions":overlap,
            "totals":{"packets":total["packets"],"length_packets":total["length_packets"],
                      "airtime_ms":round(total["phy_bytes"]*.032,6),
                      "malformed":total["malformed"] if "is_malformed" in packet_cols else None,
                      "truncated":total["truncated"] if "is_truncated" in packet_cols else None,
                      "expert":total["expert"] if "has_expert_info" in packet_cols else None,
                      "fcs_present":total["fcs_present"],
                      "incorrect_fcs":total["incorrect_fcs"] if total["fcs_present"] else None},
            "buckets":result}
