"""Calendar activity and historical talker ranking regressions."""
from datetime import datetime
import sqlite3
import time
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zoneinfo import ZoneInfo
from fastapi.testclient import TestClient
from backend.api import create_app
from backend.traffic_patterns import traffic_patterns,calendar_segments

A="00124b0000000001"
B="00124b0000000002"
IEEE="00158d0000000011"
K=A+":"+IEEE
KB=B+":"+IEEE
UTC=ZoneInfo("UTC")

class TrafficPatternsTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory=sqlite3.Row
        self.db.executescript("""CREATE TABLE capture_sessions(id INTEGER PRIMARY KEY,started_at REAL,ended_at REAL,
          channel INTEGER,heartbeat_at REAL,retained_from REAL);
          CREATE TABLE packets(session_id INTEGER,timestamp REAL,channel INTEGER,epid TEXT,coordinator_name TEXT,
          src_device_key TEXT,src_status TEXT,src_name TEXT,src_activity_key TEXT,pan_id INTEGER,src_pan_id INTEGER,
          src_mac16 INTEGER,frame_length INTEGER,fcs_status TEXT,is_malformed INTEGER,is_truncated INTEGER);
          CREATE TABLE topology_device_names(session_id INTEGER,epid TEXT,pan_id INTEGER,address INTEGER,name TEXT,status TEXT);
          CREATE INDEX idx_packets_session_timestamp ON packets(session_id,timestamp);""")
        self.start=datetime(2026,12,28,tzinfo=UTC).timestamp()

    def session(self,sid,left,right,channel=11,retained=None):
        self.db.execute("INSERT INTO capture_sessions VALUES(?,?,?,?,?,?)",(sid,left,right,channel,right,retained))

    def packet(self,sid,ts,epid=A,key=K,pan=0x1234,mac=0x1111,length=40,fcs="True",
               malformed=0,truncated=0,channel=11,src_pan=None):
        short=f"{epid}:{pan:04x}:1111" if epid else None
        self.db.execute("INSERT INTO packets VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (sid,ts,channel,epid,"Coordinator "+epid[-1] if epid else None,short,"known","Sensor",
                         key,pan,src_pan,mac,length,fcs,malformed,truncated))

    def result(self,seconds=14400,now=None,network=None,attribution="source",rank="packets",limit=25,channel=11,zone="UTC"):
        return traffic_patterns(self.db,seconds,channel,network,attribution,rank,limit,zone,self.start+seconds if now is None else now)

    def test_identity_filters_ranking_and_attribution(self):
        t=self.start
        self.session(1,t,t+3600)
        self.session(2,t+7200,t+10800)
        self.session(3,t,t+10800,channel=15)
        self.db.executemany("INSERT INTO topology_device_names VALUES(?,?,?,?,?,?)",[
            (1,A,0x1234,0,"Coordinator A","known"),(1,A,0x1234,0x2222,"Relay","known"),
            (1,B,0x1235,0,"Coordinator B","known")])
        self.packet(1,t+100,length=20)
        self.packet(1,t+101,mac=0x2222,length=30) # forwarding router, same logical source
        self.packet(1,t+102,epid=B,key=KB,pan=0x1235,length=100)
        self.packet(1,t+103,key=None,length=None) # legacy address
        self.packet(1,t+104,fcs="False")
        self.packet(1,t+105,epid=None,key=None)
        self.packet(1,t+106,malformed=1)
        self.packet(1,t+107,truncated=1)
        self.packet(2,t+7300,mac=0x3333)
        self.packet(3,t+200,channel=15)
        r=self.result(limit=1)
        self.assertEqual((r["scope_packets"],r["attributed_packets"],r["unattributed_packets"],r["total_talkers"]),(9,5,4,3))
        self.assertEqual(r["talkers"][0]["entity_key"],K)
        self.assertEqual(r["talkers"][0]["packets"],3)
        self.assertEqual(r["talkers"][0]["session_count"],2)
        self.assertEqual(r["talkers"][0]["recorded_bytes"],90)
        self.assertAlmostEqual(r["talkers"][0]["airtime_ms"],108*.032)
        self.assertAlmostEqual(r["talkers"][0]["share_pct"],100/3,places=5)
        self.assertEqual(self.result(rank="bytes")["talkers"][0]["entity_key"],KB)
        self.assertEqual(self.result(rank="airtime")["talkers"][0]["entity_key"],K)
        selected=self.result(network=A)
        self.assertEqual(selected["scope_packets"],4)
        self.assertEqual(selected["calendar"]["total"]["packets"],4)
        self.assertEqual({x["epid"] for x in selected["talkers"]},{A})
        legacy=next(x for x in selected["talkers"] if x["identity"]=="session_address")
        self.assertIsNone(legacy["recorded_bytes"])
        self.assertIsNone(legacy["airtime_ms"])
        mac=self.result(attribution="mac")
        relay=next(x for x in mac["talkers"] if x["entity_key"].endswith(":2222"))
        self.assertEqual(relay["name"],"Relay")
        self.assertEqual(relay["packets"],1)
        self.assertEqual(relay["identity"],"session_address")
        self.assertEqual(mac["attributed_packets"],5)
        self.assertEqual({x["epid"] for x in r["networks"]},{A,B})
        self.assertEqual(self.result(channel=None)["channel"],15)
        self.assertEqual(self.result(channel=15)["scope_packets"],1)

    def test_retention_coverage_and_weighted_rates(self):
        t=self.start
        self.session(1,t,t+7200,retained=t+1800)
        self.packet(1,t+100) # pruned boundary, even if row remains
        self.packet(1,t+1900)
        self.session(2,t+3*3600,t+3*3600+900)
        self.packet(2,t+3*3600+100)
        r=self.result()
        h=r["calendar"]["hours"]
        self.assertEqual((h[0]["coverage_seconds"],h[0]["packets"],h[0]["packets_per_hour"]),(1800,1,2))
        self.assertEqual((h[1]["coverage_seconds"],h[1]["packets"],h[1]["packets_per_hour"]),(3600,0,0))
        self.assertIsNone(h[2]["packets"])
        self.assertIsNone(h[2]["packets_per_hour"])
        self.assertEqual(h[3]["packets_per_hour"],4)
        self.assertAlmostEqual(r["calendar"]["weekdays"][0]["packets_per_hour"],2*3600/6300,places=5)
        self.assertEqual(r["calendar"]["total"]["requested_seconds"],14400)
        self.assertEqual(sum(c["packets"] or 0 for c in r["calendar"]["cells"]),2)
        self.session(3,t+1900,t+2000)
        self.packet(3,t+1950)
        overlapping=self.result()["calendar"]
        self.assertIsNone(overlapping["hours"][0]["packets_per_hour"])
        self.assertEqual(overlapping["hours"][0]["packets"],2)
        self.assertEqual(overlapping["hours"][0]["coverage_seconds"],1800)
        self.assertTrue(overlapping["total"]["overlapping_sessions"])
        self.assertEqual(overlapping["hours"][3]["packets_per_hour"],4)

    def test_calendar_dst_and_fractional_offsets(self):
        z=ZoneInfo("Europe/Vienna")
        for date,duration,expected in [((2026,3,29),4*3600,0),((2026,10,25),6*3600,7200)]:
            with self.subTest(date=date):
                self.db.execute("DELETE FROM packets")
                self.db.execute("DELETE FROM capture_sessions")
                a=datetime(*date,tzinfo=z).timestamp()
                b=datetime(*date,5,tzinfo=z).timestamp()
                self.assertEqual(b-a,duration)
                self.session(1,a,b)
                for l,r,slot in calendar_segments(a,b,z):
                    self.packet(1,(l+r)/2)
                cal=self.result(seconds=duration,now=b,zone="Europe/Vienna")["calendar"]
                self.assertEqual(cal["cells"][6*24+2]["coverage_seconds"],expected)
                self.assertEqual(cal["total"]["coverage_seconds"],duration)
                self.assertEqual(cal["total"]["packets"],duration/3600)
        kathmandu=ZoneInfo("Asia/Kathmandu")
        t=datetime(2026,12,28,0,0,tzinfo=UTC).timestamp()
        s=list(calendar_segments(t,t+3600,kathmandu))
        self.assertEqual([(r-l,i) for l,r,i in s],[(900,5),(2700,6)])
        # Half-hour spring DST shift occurs within a local hour.
        lord_howe=ZoneInfo("Australia/Lord_Howe")
        a=datetime(2026,10,4,1,tzinfo=lord_howe).timestamp()
        b=datetime(2026,10,4,4,tzinfo=lord_howe).timestamp()
        self.assertEqual([(r-l,i%24) for l,r,i in calendar_segments(a,b,lord_howe)],[(3600,1),(1800,2),(3600,3)])

    def test_legacy_columns_and_api_validation(self):
        t=time.time()
        self.session(1,t-3600,t)
        self.packet(1,t-1)
        self.db.commit()
        with TemporaryDirectory() as td:
            path=Path(td)/"test.db"
            with sqlite3.connect(path) as out:self.db.backup(out)
            with TestClient(create_app(path,enable_alert_monitor=False)) as client:
                response=client.get("/api/traffic-patterns",params={"window_seconds":3600,"timezone":"Europe/Vienna"})
                self.assertEqual(response.status_code,200,response.text)
                self.assertEqual(response.json()["scope_packets"],1)
                for params in ({"timezone":"Not/AZone"},{"rank_by":"other"},{"limit":101},{"channel":1},{"network_id":"invalid"},{"attribution":"other"}):
                    self.assertEqual(client.get("/api/traffic-patterns",params=params).status_code,422)
        self.db.execute("ALTER TABLE packets DROP COLUMN frame_length")
        self.db.execute("ALTER TABLE packets DROP COLUMN src_mac16")
        legacy=self.result(now=t,seconds=3600)
        self.assertEqual(legacy["talkers"][0]["packets"],1)
        self.assertIsNone(legacy["talkers"][0]["recorded_bytes"])
        self.assertEqual(self.result(now=t,seconds=3600,attribution="mac")["attributed_packets"],0)

if __name__=="__main__":
    unittest.main()
