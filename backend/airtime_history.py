"""Estimate captured channel airtime on the exact health timeline grid.

The channel total intentionally includes undecoded, foreign, truncated and
bad-FCS frames with a recorded positive length. Attribution is more
conservative and device attribution is physical MAC TX, not logical NWK.
"""
from __future__ import annotations

from collections import defaultdict
import math
import re

if __package__:
    from .communication import BAD_FCS
    from .device_history import _scoped
    from .topology import valid_address
else:
    from communication import BAD_FCS
    from device_history import _scoped
    from topology import valid_address

PHY_BYTES = 6
BIT_RATE = 250000


def frame_airtime_ms(length):
    return (int(length) + PHY_BYTES) * 8 / BIT_RATE * 1000


def add_airtime_history(db, session_id, timeline):
    """Populate aligned total channel points and per-scope airtime fields.

    Use the caller's read transaction. Group raw packets in SQLite in one
    additional scan; do not make a per-device or per-bucket query. All bytes
    are assigned to the timestamp bucket (not a reconstructed PHY start/end).
    """
    step = timeline["bucket_seconds"]
    start, end = timeline["window_start"], timeline["window_end"]
    buckets = timeline["buckets"]
    if not buckets:
        return
    first, last = buckets[0], buckets[-1]
    nets = {s["id"] for s in timeline["series"] if s["scope"] == "network"}
    devices = {s["id"] for s in timeline["series"] if s["scope"] == "device"}
    # [captured packets, packets with a length, PHY bytes including overhead]
    def counts():
        return [0, 0, 0]
    total = defaultdict(counts)
    attributed = defaultdict(counts)
    scoped = defaultdict(counts)
    def add(target, row):
        target[0] += row["packets"]
        target[1] += row["length_packets"]
        target[2] += row["phy_bytes"]

    cte, _ = _scoped(db, ("frame_length",))
    # floor for ordinary positive epoch timestamps; clamp the exact final
    # boundary just like HealthTimeline.bucket. Attribution is identical to
    # the scoped-health validity test, but the total comes from raw window.
    valid_length = "typeof(frame_length) IN ('integer','real') AND frame_length>0"
    query = cte + f""",
    airtime_rows AS (
        SELECT MIN(?, MAX(?, CAST(timestamp / ? AS INTEGER)*?)) AS bucket,
            CASE WHEN NOT ({BAD_FCS}) AND COALESCE(is_malformed,0)=0
                AND COALESCE(is_truncated,0)=0 AND pan_id BETWEEN 0 AND 65534
                AND (src_pan_id IS NULL OR src_pan_id=pan_id)
                AND (dst_pan_id IS NULL OR dst_pan_id=pan_id)
                THEN lower(epid) ELSE NULL END AS resolved_epid,
            pan_id, src_mac16,
            CASE WHEN {valid_length} THEN CAST(frame_length AS INTEGER)+{PHY_BYTES}
                ELSE NULL END AS phy_bytes
        FROM window
    )
    SELECT bucket,resolved_epid,pan_id,src_mac16,COUNT(*) AS packets,
        COUNT(phy_bytes) AS length_packets,COALESCE(SUM(phy_bytes),0) AS phy_bytes
    FROM airtime_rows GROUP BY bucket,resolved_epid,pan_id,src_mac16
    """
    for row in db.execute(query, (session_id,start,end,last,first,step,step)):
        t = row["bucket"]
        add(total[t], row)
        epid, pan = row["resolved_epid"], row["pan_id"]
        if not isinstance(epid,str) or not re.fullmatch(r"[a-f0-9]{16}",epid):
            continue
        if not isinstance(pan,int) or not 0 <= pan <= 65534:
            continue
        net = f"{epid}:{pan:04x}"
        if net not in nets:
            continue
        add(attributed[t], row)
        add(scoped[net,t], row)
        if valid_address(row["src_mac16"]):
            key = f'{net}:{row["src_mac16"]:04x}'
            if key in devices:
                add(scoped[key,t], row)

    def measures(c, seconds):
        packets, sized, size = c
        ms = size * 8 / BIT_RATE * 1000
        # A silent bucket means zero captured airtime, not proof the medium
        # was idle. Frames but no lengths mean unavailable, never zero.
        pct = ms / (seconds*10) if seconds>0 and (sized or not packets) and session_id!=-1 else None
        return {"packets":packets, "length_packets":sized,
                "airtime_ms":round(ms, 6), "utilization_pct":round(pct,8) if pct is not None else None}

    points = []
    for t in buckets:
        seconds = max(0.0, min(t+step,end)-max(t,start))
        all_counts = total[t]
        other = [a-b for a,b in zip(all_counts,attributed[t])]
        channel = measures(all_counts, seconds)
        points.append({"timestamp":t,"duration_seconds":seconds,
            "full_bucket":math.isclose(seconds,step,rel_tol=0,abs_tol=1e-6),
            "length_coverage_complete":all_counts[0]==all_counts[1],
            **channel, "unattributed":measures(other,seconds)})
    # Attach each scope to the same bucket as its matching health point.
    # Network and device scope values overlap by design; do not sum them.
    for series in timeline["series"]:
        for p,channel in zip(series["points"], points):
            p["airtime"] = measures(scoped[series["id"],p["timestamp"]],channel["duration_seconds"])
    timeline["airtime"] = {"bit_rate":BIT_RATE,"phy_overhead_bytes":PHY_BYTES,
                           "device_attribution":"physical_mac_tx", "points":points}
