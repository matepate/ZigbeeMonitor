"""Bounded interval learning, independent of packet history retention."""
from __future__ import annotations

import json
import statistics

MAX_SAMPLES=512


def ensure_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS device_interval_learning(
        stable_key TEXT NOT NULL, kind TEXT NOT NULL, session_id INTEGER,
        anchor REAL, observed_seconds REAL NOT NULL DEFAULT 0,
        samples_json TEXT NOT NULL DEFAULT '[]', sample_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(stable_key,kind))""")


def observe(db,key,kind,sid,ts,barrier=None):
    if not key:
        return
    row=db.execute("""SELECT session_id,anchor,observed_seconds,samples_json,sample_count
                       FROM device_interval_learning WHERE stable_key=? AND kind=?""",(key,kind)).fetchone()
    since=db.execute("SELECT activity_observed_since FROM capture_sessions WHERE id=?",(sid,)).fetchone()
    since=since[0] if since else None
    if since is None or ts<since:
        return
    old_sid,anchor,coverage,raw,count=row or (None,None,0,"[]",0)
    if anchor is not None and ts<=anchor:
        return
    samples=json.loads(raw)
    if old_sid==sid and anchor is not None and anchor>=since and (barrier is None or barrier<=anchor):
        interval=ts-anchor
        # Treat closely spaced frames within one activity burst as one sample.
        # Last seen itself is still updated for every valid frame.
        if interval<(5 if kind=="transmission" else 1):
            return
        samples=(samples+[interval])[-MAX_SAMPLES:]
        coverage+=interval
        count+=1
    db.execute("""INSERT INTO device_interval_learning VALUES(?,?,?,?,?,?,?)
                  ON CONFLICT(stable_key,kind) DO UPDATE SET session_id=excluded.session_id,
                  anchor=excluded.anchor,observed_seconds=excluded.observed_seconds,
                  samples_json=excluded.samples_json,sample_count=excluded.sample_count""",
               (key,kind,sid,ts,coverage,json.dumps(samples),count))


def stats(db,key,kind,rules):
    result={"count":0,"sample_count":0,"observed_seconds":0,"median_seconds":None,
            "average_seconds":None,"maximum_seconds":None,"progress":0,"status":"learning",
            "expected_interval_seconds":None,"alert_interval_seconds":None}
    if not key:
        result["status"]="identity_unavailable"
        return result
    row=db.execute("SELECT observed_seconds,samples_json,sample_count FROM device_interval_learning WHERE stable_key=? AND kind=?",(key,kind)).fetchone()
    if not row:
        return result
    coverage,raw,count=row
    samples=json.loads(raw)
    target=rules["learning_days"]*86400
    result.update(count=count,sample_count=len(samples),observed_seconds=coverage,
                  progress=min(1,coverage/target,count/rules["minimum_interval_samples"]))
    if not samples:
        return result
    med=statistics.median(samples)
    avg=statistics.mean(samples)
    maximum=max(samples)
    result.update(median_seconds=med,average_seconds=avg,maximum_seconds=maximum)
    if result["progress"]<1:
        return result
    # Conservative periodicity test: highly irregular/event-driven data
    # cannot justify negative alerts. Allow missing a few periodic reports.
    if maximum>4*med or min(samples)<med/4 or avg>2*med:
        result["status"]="irregular"
        return result
    result.update(status="learned",expected_interval_seconds=med,
                  alert_interval_seconds=max(300,med*rules["interval_multiplier"],maximum*1.25))
    return result
