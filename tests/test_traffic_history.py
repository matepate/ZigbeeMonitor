"""Regression coverage for retained traffic history (synthetic SQLite fixtures)."""
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from fastapi.testclient import TestClient
from backend.api import create_app
from backend.traffic_history import traffic_history


class TrafficHistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE capture_sessions (id INTEGER PRIMARY KEY,started_at REAL,ended_at REAL,
                channel INTEGER,heartbeat_at REAL,retained_from REAL);
            CREATE TABLE packets (session_id INTEGER,timestamp REAL,channel INTEGER,frame_length INTEGER,
                is_malformed INTEGER,is_truncated INTEGER,has_expert_info INTEGER,fcs_status TEXT);
            CREATE INDEX idx_packets_session_timestamp ON packets(session_id,timestamp);
        """)
        self.now=10000

    def session(self,id,start,end,channel=11,heartbeat=None,retained=None):
        self.db.execute("INSERT INTO capture_sessions VALUES(?,?,?,?,?,?)",(id,start,end,channel,heartbeat,retained))

    def packet(self,id,ts,channel=11,length=40,malformed=0,truncated=0,expert=0,fcs="True"):
        self.db.execute("INSERT INTO packets VALUES(?,?,?,?,?,?,?,?)",(id,ts,channel,length,malformed,truncated,expert,fcs))

    def test_retention_multiple_sessions_channel_coverage_and_errors(self):
        self.session(1,9300,9600,retained=9450)
        self.session(2,9800,None,heartbeat=9940)
        self.session(3,9400,10000,channel=15)
        self.packet(1,9449)
        self.packet(1,9450,fcs="False",malformed=1)
        self.packet(1,9600,fcs=None,expert=1)
        self.packet(2,9801,fcs=None,truncated=1)
        self.packet(2,9939)
        self.packet(2,9950)
        self.packet(3,9500,channel=15)
        r=traffic_history(self.db,600,11,self.now)
        self.assertEqual(r["totals"]["packets"],4)
        self.assertEqual(r["totals"]["incorrect_fcs"],1)
        self.assertEqual(r["totals"]["fcs_present"],2)
        self.assertAlmostEqual(r["totals"]["airtime_ms"],4*46*.032)
        self.assertEqual(r["coverage_seconds"],290)
        self.assertEqual(r["channels"],[11,15])
        self.assertEqual([s["id"] for s in r["sessions"]],[1,2])
        self.assertEqual(sum(b["packets"] or 0 for b in r["buckets"]),4)
        self.assertTrue(any(b["packets"] is None and b["coverage_seconds"]==0 for b in r["buckets"]))
        self.assertTrue(any(b["packets"]==0 and b["coverage_seconds"]>0 for b in r["buckets"]))
        self.assertTrue(any(b["packets"] and b["incorrect_fcs"] is None for b in r["buckets"]))
        self.assertTrue(any(b["timestamp"]<=9600<b["end"] and b["packets"]==1 for b in r["buckets"]))
        self.assertEqual(traffic_history(self.db,600,None,self.now)["channel"],15)

    def test_overlap_missing_length_and_legacy_running_end(self):
        self.session(1,9940,9990)
        self.session(2,9950,None)
        self.packet(1,9970,length=None)
        self.packet(2,9975)
        self.packet(2,9985)
        r=traffic_history(self.db,60,11,self.now)
        self.assertEqual(r["coverage_seconds"],50)
        self.assertTrue(r["overlapping_sessions"])
        self.assertTrue(all(b["utilization_pct"] is None and b["packets_per_second"] is None for b in r["buckets"] if b["overlapping_sessions"]))
        self.assertTrue(all(b["airtime_ms"] is None for b in r["buckets"] if b["packets"] and not b["length_packets"]))
        self.assertEqual(r["sessions"][1]["end"],9985)

    def test_empty_and_bounded_resolution(self):
        r=traffic_history(self.db,30*86400,None,self.now)
        self.assertLessEqual(len(r["buckets"]),180)
        self.assertEqual(r["coverage_seconds"],0)
        self.assertTrue(all(b["packets"] is None for b in r["buckets"]))
        for n in (59,30*86400+1):
            with self.assertRaises(ValueError):
                traffic_history(self.db,n,None,self.now)

    def test_api_query_validation(self):
        now=time.time()
        self.session(1,now-60,None,heartbeat=now)
        self.packet(1,now-20)
        with TemporaryDirectory() as td:
            path=Path(td)/"test.db"
            self.db.commit()
            with sqlite3.connect(path) as out:
                self.db.backup(out)
            with TestClient(create_app(path,enable_alert_monitor=False)) as client:
                r=client.get("/api/traffic-history",params={"window_seconds":60,"channel":11})
                self.assertEqual(r.status_code,200)
                self.assertEqual(r.json()["totals"]["packets"],1)
                for params in ({"window_seconds":0},{"window_seconds":2592001},{"channel":10}):
                    self.assertEqual(client.get("/api/traffic-history",params=params).status_code,422)


if __name__=="__main__":
    unittest.main()
