"""Conservative trend estimates from retained device-reported percentages."""
from __future__ import annotations

from collections import defaultdict
import statistics
if __package__:
    from .battery_history import historical_level
else:
    from battery_history import historical_level

DAY=86400


def analyze(db,stable,key,sid,now):
    result={"reported_samples":0,"days":0,"discharge_pct_per_day":None,
            "rapid_discharge_pct_per_day":None,"replacement_at":None,
            "remaining_days":None,"confidence":"insufficient",
            "reason":"Insufficient comparable reported percentages"}
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='battery_events'").fetchone():
        return result
    where,args=("stable_key=?",(stable,)) if stable else ("session_id=? AND device_key=?",(sid,key))
    level_column="verification_level" if "verification_level" in {r[1] for r in db.execute("PRAGMA table_info(battery_events)")} else "NULL"
    rows=db.execute(f"""SELECT timestamp,battery_pct,decoder,{level_column},experimental,manufacturer,model_id
                       FROM battery_events WHERE {where}
                       AND timestamp BETWEEN ? AND ? AND battery_pct IS NOT NULL AND percentage_source='reported'
                       ORDER BY timestamp DESC,id DESC LIMIT 2000""",
                    (*args,now-90*DAY,now)).fetchall()
    rows=list(reversed(rows))
    if not rows:
        return result
    # Compare one decoder at a time; a changed scaling/decoder isn't a
    # replacement event. A jump is evidence of a possible replacement only.
    decoder=rows[-1][2]
    segment=[]
    for ts,pct,source,level,experimental,manufacturer,model_id in rows:
        level=level or historical_level(source,experimental,manufacturer,model_id,True)
        if source!=decoder or level not in ("capture_verified","upstream_verified"):
            segment=[]
            result["replacement_at"]=None
            continue
        if segment and pct-segment[-1][1]>=20 and ts>segment[-1][0]:
            result["replacement_at"]=ts
            segment=[]
        segment.append((ts,pct))
    result["reported_samples"]=len(segment)
    daily=defaultdict(list)
    for ts,pct in segment:
        daily[int(ts//DAY)].append(pct)
    points=sorted((d,statistics.median(v)) for d,v in daily.items())
    result["days"]=len(points)
    if len(points)<2:
        return result
    if len(segment)>=2:
        latest_t,latest_p=segment[-1]
        previous=[(ts,p) for ts,p in segment[:-1] if 6*3600<=latest_t-ts<=2*DAY]
        if previous:
            prev_t,prev_p=previous[0]
            if latest_t>=now-2*DAY:
                result["rapid_discharge_pct_per_day"]=round(max(0,(prev_p-latest_p)/(latest_t-prev_t)*DAY),2)
    span=points[-1][0]-points[0][0]
    slopes=[(p1-p0)/(d1-d0) for i,(d0,p0) in enumerate(points) for d1,p1 in points[i+1:]]
    slope=statistics.median(slopes)
    result["discharge_pct_per_day"]=round(-slope,3)
    recent_fresh=now-segment[-1][0]<=7*DAY
    if len(points)<5 or span<7 or points[0][1]-points[-1][1]<5 or slope>=0 or not recent_fresh:
        return result
    # Reject flat/rebounding/noisy sequences and implausibly distant forecasts;
    # linear projections are deliberately not expressed as exact dates.
    agreement=sum(v<0 for v in slopes)/len(slopes)
    remaining=segment[-1][1]/-slope
    if agreement<.75 or remaining>3650 or remaining<0:
        result["reason"]="Discharge curve does not support a reliable linear estimate"
        return result
    result.update(remaining_days=round(remaining,1),confidence="medium" if len(points)>=10 and span>=21 and agreement>=.9 else "low",
                  reason="Linear estimate from comparable reported percentages; chemistry and load may change the trend")
    return result
