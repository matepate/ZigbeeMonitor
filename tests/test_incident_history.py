import json
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from fastapi.testclient import TestClient

from backend.alerts import AlertStore
from backend.api import create_app
from backend.incident_history import incident_history

E="00124b0000000001"
OTHER="00124b0000000002"


class IncidentTests(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        self.path=self.root/"alerts.sqlite3"
        self.store=AlertStore(self.path)
        self.now=time.time()

    def insert(self,opened,ended,status="recovered",scope="device",metric="retry_pct",epid=E,**kw):
        a={"opened_at":self.now+opened,"ended_at":self.now+ended if ended is not None else None,
             "status":status,"end_reason":"threshold_cleared" if status=="recovered" else "capture_changed" if status=="closed" else None,
             "scope":scope,"metric":metric,"label":metric,"network_id":epid+":1234","scope_id":epid+":1234:1111",
             "name":"Sensor A","session_id":1,"channel":11,**kw}
        with self.store._connect() as db:
            return db.execute("INSERT INTO incidents(status,data) VALUES (?,?)",(status,json.dumps(a))).lastrowid

    def history(self,scope="all",metric=None,outcome="all",network=None,search="",limit=100,offset=0,seconds=600):
        return incident_history(self.path,seconds,scope,metric,outcome,network,search,limit,offset,self.now)

    def test_overlap_events_durations_administrative_close_and_paging(self):
        old=self.insert(-1000,-500)
        active=self.insert(-100,None,status="active")
        closed=self.insert(-200,-50,status="closed",scope="network",epid=OTHER)
        self.insert(-2000,-1000)  # outside range
        self.insert(-20,-10)
        before=self.insert(-800,None,status="active",metric="battery_pct",name="Battery")
        r=self.history()
        self.assertEqual(r["totals"],{"raised":3,"recovered":2,"closed":1,"active_at_start":2,"active_at_end":2,"overlapping":5})
        self.assertEqual(sum(b["raised"] for b in r["buckets"]),3)
        self.assertEqual(sum(b["recovered"] for b in r["buckets"]),2)
        self.assertEqual(sum(b["closed"] for b in r["buckets"]),1)
        rows={a["id"]:a for a in r["incidents"]}
        self.assertEqual(rows[old]["duration_seconds"],500)
        self.assertEqual(rows[old]["window_duration_seconds"],100)
        self.assertTrue(rows[old]["opened_before_window"])
        self.assertEqual(rows[active]["duration_seconds"],100)
        self.assertEqual(rows[before]["window_duration_seconds"],600)
        self.assertEqual(rows[closed]["status"],"closed")
        self.assertEqual(self.history(network=OTHER)["totals"]["closed"],1)
        self.assertEqual(self.history(outcome="recovered")["total_incidents"],2)
        self.assertEqual(self.history(scope="network")["total_incidents"],1)
        self.assertEqual(self.history(search="Battery")["incidents"][0]["id"],before)
        self.assertEqual(self.history(metric="battery_pct")["total_incidents"],1)
        p=self.history(limit=1,offset=1)
        self.assertEqual(p["total_incidents"],5)
        self.assertEqual(p["totals"],r["totals"])
        self.assertEqual(len(p["incidents"]),1)
        # No writes to the alert or MQTT stores occur during historical reads.
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],6)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM mqtt_outbox").fetchone()[0],0)

    def test_empty_api_and_year_window(self):
        self.assertFalse(self.history()["available"])
        self.assertFalse(self.path.exists())
        self.insert(-100,-50)
        self.assertLessEqual(len(self.history(seconds=365*86400)["buckets"]),180)
        with TestClient(create_app(self.root/"missing.db",alerts_database=self.path,enable_alert_monitor=False)) as client:
            r=client.get("/api/alert-history",params={"window_seconds":600})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()["totals"]["recovered"],1)
            self.assertEqual(client.get("/api/alert-history",params={"window_seconds":31536001}).status_code,422)
            self.assertEqual(client.get("/api/alert-history",params={"outcome":"unknown"}).status_code,422)

    def test_existing_alert_engine_lifecycle(self):
        from tests.test_alerts import config,snapshot
        cfg=config(raise_after=1,clear_after=1)
        opened=self.now-120
        raised=self.store.apply(cfg,snapshot(opened,repeat=4),opened)
        self.assertEqual(raised[0][0],"active")
        closed=self.store.apply(cfg,snapshot(opened+60,repeat=0),opened+60)
        self.assertEqual(closed[0][0],"recovered")
        r=self.history()
        self.assertEqual(r["totals"]["raised"],1)
        self.assertEqual(r["totals"]["recovered"],1)
        self.assertEqual(r["incidents"][0]["id"],raised[0][1])
        self.assertEqual(r["incidents"][0]["duration_seconds"],60)
        self.assertEqual(r["incidents"][0]["end_reason"],"threshold_cleared")

    def test_exact_boundaries_and_malformed_records(self):
        self.insert(-600,-600)
        self.insert(-100,0)
        bad_recovery=self.insert(-100,-50,end_reason="configuration_changed")
        with self.store._connect() as db:
            db.execute("INSERT INTO incidents(status,data) VALUES ('active','{}')")
        r=self.history()
        self.assertEqual(r["totals"]["raised"],3)
        self.assertEqual(r["totals"]["recovered"],2)
        self.assertEqual(r["totals"]["closed"],1)
        self.assertEqual(r["invalid_records"],1)
        self.assertEqual(next(a for a in r["incidents"] if a["id"]==bad_recovery)["status"],"closed")
        self.assertEqual(self.history(outcome="closed")["total_incidents"],1)
        self.assertEqual(r["buckets"][-1]["recovered"],1)


if __name__=="__main__":
    unittest.main()
