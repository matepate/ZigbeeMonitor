import copy
import json
from pathlib import Path
import tempfile
import time
import unittest

from backend.alerts import AlertMonitor, AlertStore, DEFAULT_CONFIG, capture_snapshot, measurements, validate_config
from backend.api import create_app
from tests import test_network_health, test_topology


def config(**kwargs):
    cfg=copy.deepcopy(DEFAULT_CONFIG)
    cfg.update(kwargs)
    cfg["thresholds"]={k:None for k in DEFAULT_CONFIG["thresholds"]}
    cfg["thresholds"]["device_retry_pct"]=10
    return validate_config(cfg)


def snapshot(end,*,repeat=4,eligible=20,sid=1,started=0,channel=11,step=60,status="monitoring"):
    sess={"id":sid,"started_at":started,"ended_at":None,"channel":channel}
    p={"timestamp":end-step,"retry_eligible":eligible,"suspected_retries":repeat,
       "hop_comparisons":10,"hop_changes":2,"advertised_comparisons":0,"advertised_changes":0}
    point={"packets":200,"length_packets":200,"length_coverage_complete":True,
           "airtime_ms":60,"duration_seconds":step}
    return {"status":status,"session":sess,"window_start":end-step,"window_end":end,
            "timeline":{"buckets":[end-step],"series":[{"scope":"device","id":"00124b0000000001:1a62:1111",
               "network_id":"00124b0000000001:1a62","name":"Sensor A","points":[p]}],
               "airtime":{"points":[point]}}}


class AlertStateTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path=Path(td.name)/"alerts.sqlite3"
        self.store=AlertStore(self.path)
        self.cfg=config()

    def apply(self,end,**kw):
        return self.store.apply(self.cfg,snapshot(end,**kw),end+5)

    def test_raise_deduplicate_recover_and_restart(self):
        self.assertEqual(self.apply(60),[])
        self.assertEqual(self.store.view()["monitor"]["pending_count"],1)
        self.assertEqual(self.apply(60),[]) # identical window no persistence
        self.store=AlertStore(self.path) # persisted streak
        events=self.apply(120)
        self.assertEqual(len(events),1)
        self.assertEqual(events[0][0],"active")
        first=self.store.view()["active"][0]
        self.assertEqual(first["first_breach_window_end"],60)
        self.assertEqual(first["last_value"],20)
        self.assertEqual(self.apply(180,repeat=5),[])
        self.assertEqual(self.store.view()["active"][0]["id"],first["id"])
        self.assertEqual(self.store.view()["active"][0]["peak_value"],25)
        # 9% < 10% trigger, but > 8% recovery, does not clear
        self.apply(240,repeat=9,eligible=100)
        self.assertEqual(self.apply(300,repeat=0),[])
        self.apply(360,repeat=0,eligible=0) # unavailable resets recovery streak
        self.assertFalse(self.store.view()["active"][0]["evidence_available"])
        self.apply(420,repeat=0)
        self.assertEqual(self.store.view()["active_count"],1)
        self.assertEqual(self.apply(480,repeat=0)[0][0],"recovered")
        v=self.store.view()
        self.assertEqual(v["active_count"],0)
        self.assertEqual(v["history"][0]["id"],first["id"])
        self.assertEqual(v["history"][0]["end_reason"],"threshold_cleared")
        self.apply(540);self.apply(600)
        self.assertNotEqual(self.store.view()["active"][0]["id"],first["id"])

    def test_gap_resets_pending_and_does_not_close_active(self):
        self.apply(60)
        self.apply(180)
        self.assertEqual(self.store.view()["active_count"],0)
        self.apply(240)
        self.apply(300,repeat=0)
        self.apply(420,repeat=0)
        self.assertEqual(self.store.view()["active_count"],1)
        self.apply(480,repeat=0)
        self.assertEqual(self.store.view()["active_count"],0)

    def test_threshold_equality_and_missing_scope(self):
        self.apply(60,repeat=2)
        self.apply(120,repeat=2)
        self.assertEqual(self.store.view()["active_count"],1)
        s=snapshot(180);s["timeline"]["series"]=[]
        self.store.apply(self.cfg,s,185)
        a=self.store.view()["active"][0]
        self.assertFalse(a["evidence_available"])
        self.assertEqual(a["last_value"],10)
        self.assertEqual(a["unavailable_reason"],"Scope not observed in window")

    def test_config_session_and_disabled_close_not_recover(self):
        self.apply(60);self.apply(120)
        self.cfg["thresholds"]["device_retry_pct"]=25
        self.apply(180)
        self.assertEqual(self.store.view()["history"][0]["end_reason"],"configuration_changed")
        self.cfg["thresholds"]["device_retry_pct"]=10
        self.apply(240);self.apply(300)
        self.apply(360,sid=2)
        self.assertEqual(self.store.view()["history"][0]["end_reason"],"capture_changed")
        self.apply(420,sid=2)
        self.cfg["enabled"]=False
        self.store.apply(self.cfg,{"status":"disabled","session":None},425)
        self.assertEqual(self.store.view()["history"][0]["end_reason"],"disabled")
        self.assertEqual(self.store.view()["active_count"],0)

    def test_ended_capture_closes_active(self):
        self.apply(60);self.apply(120)
        s=snapshot(180,status="capture_ended")
        s["session"]["ended_at"]=175
        self.store.apply(self.cfg,s,185)
        self.assertEqual(self.store.view()["history"][0]["end_reason"],"capture_ended")
        self.assertEqual(self.store.view()["monitor"]["status"],"capture_ended")

    def test_airtime_and_route_coverage(self):
        cfg=validate_config({})
        s=snapshot(60)
        m=measurements(s,cfg)
        channel=next(a for a in m.values() if a["scope"]=="channel")
        self.assertAlmostEqual(channel["value"],.1)
        hop=next(a for a in m.values() if a["metric"]=="hop_changes")
        self.assertEqual(hop["value"],2)
        adv=next(a for a in m.values() if a["metric"]=="advertised_changes")
        self.assertIsNone(adv["value"])
        s["timeline"]["airtime"]["points"][0]["length_coverage_complete"]=False
        self.assertIsNone(next(a for a in measurements(s,cfg).values() if a["scope"]=="channel")["value"])

    def test_invalid_config(self):
        for bad in [{"window_seconds":0},{"raise_after":True},{"recovery_ratio":float("nan")},
                    {"min_retry_frames":0},{"thresholds":{"device_retry_pct":101}},
                    {"thresholds":{"device_hop_changes":1.5}},{"extra":1},{"enabled":"false"}]:
            with self.assertRaises(ValueError):
                validate_config(bad)
        self.assertIsNone(validate_config({"thresholds":{"device_retry_pct":None}})["thresholds"]["device_retry_pct"])


class AlertIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.h=test_network_health.NetworkHealthTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.base=(self.h.base//60)*60
        self.base=self.h.base
        self.db_path=self.h.repo.db_path
        self.store=AlertStore(self.db_path.with_name("alerts.sqlite3"))
        self.cfg=validate_config({"raise_after":1,"clear_after":1,"min_retry_frames":1,
                                  "min_route_comparisons":1,"min_airtime_frames":1,
                                  "thresholds":{"channel_airtime_pct":.00001,"device_hop_changes":1}})
        db=self.h.f.store.db
        db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?",(self.base-60,self.h.f.store.session_id))
        self.h.f.store.flush()

    def test_real_capture_boundary_retry_route_and_airtime(self):
        # Warmup frame before first boundary, then repeat across boundary.
        self.h.add(59.8)
        self.h.add(60.1)
        self.h.add(61,mac=(0x1111,0x3333),nwk=(0x1111,0),dsn=9)
        self.h.add(120,pan=0x1a63) # exact end belongs next window
        s=capture_snapshot(self.db_path,self.cfg,self.base+125)
        self.assertEqual(s["window_start"],self.base+60)
        m=measurements(s,self.cfg)
        key=self.h.net+":1111"
        retry=m[f"device|{key}|retry_pct"]
        self.assertEqual((retry["count"],retry["denominator"],retry["value"]),(1,2,50))
        self.assertEqual(m[f"device|{key}|hop_changes"]["value"],1)
        self.assertEqual(m["channel|11|airtime_pct"]["denominator"],2)
        self.assertEqual(m[f"network|{self.h.net}|retry_pct"]["value"],50)
        self.assertEqual(m[f"network|{self.h.net}|hop_changes"]["value"],1)
        self.store.apply(self.cfg,s,self.base+125)
        self.assertGreaterEqual(self.store.view()["active_count"],3)
        s2=capture_snapshot(self.db_path,self.cfg,self.base+185)
        self.assertEqual(measurements(s2,self.cfg)["channel|11|airtime_pct"]["denominator"],1)
        # No writes to the capture DB from the alert store.
        with self.h.f.store.db as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],4)
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='incidents'").fetchone())

    def test_monitor_config_reload_duplicate_and_invalid_file(self):
        self.h.add(59.8);self.h.add(60.1)
        p=self.db_path.with_name("alerts.json")
        p.write_text(json.dumps(self.cfg))
        monitor=AlertMonitor(self.db_path,self.store,p)
        self.assertTrue(monitor.tick(self.base+125))
        self.assertEqual(monitor.tick(self.base+126),[])
        active_count=self.store.view()["active_count"]
        p.write_text("{bad json")
        monitor.tick(self.base+127)
        self.assertEqual(self.store.view()["monitor"]["status"],"error")
        self.assertEqual(self.store.view()["active_count"],active_count)
        p.write_text(json.dumps({**self.cfg,"enabled":False}))
        monitor.tick(self.base+128)
        self.assertEqual(self.store.view()["active_count"],0)
        self.assertEqual(self.store.view()["monitor"]["status"],"disabled")

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_background_monitor_starts_with_lifespan_without_browser(self):
        import math
        end=math.floor((time.time()-self.cfg["settle_seconds"])/60)*60
        self.h.base=end-60
        db=self.h.f.store.db
        db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?",(end-120,self.h.f.store.session_id))
        self.h.f.store.flush()
        self.h.add(1);self.h.add(1.1)
        p=self.db_path.with_name("alerts.json")
        p.write_text(json.dumps(self.cfg))
        app=create_app(self.db_path,alerts_config=p,alerts_database=self.store.path)
        with test_topology.TestClient(app):
            # No HTTP request initiates evaluation; it runs on app startup.
            deadline=time.monotonic()+4
            while time.monotonic()<deadline and self.store.view()["active_count"]==0:
                time.sleep(.025)
            self.assertGreater(self.store.view()["active_count"],0)

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_api_read_only_history(self):
        self.h.add(59.8); self.h.add(60.1)
        s=capture_snapshot(self.db_path,self.cfg,self.base+125)
        self.store.apply(self.cfg,s,self.base+125)
        app=create_app(self.db_path,alerts_database=self.store.path,enable_alert_monitor=False)
        with test_topology.TestClient(app) as client:
            response=client.get("/api/alerts?limit=1")
            self.assertEqual(response.status_code,200)
            self.assertTrue(response.json()["active"])
            self.assertEqual(client.post("/api/alerts",json={}).status_code,405)
            self.assertEqual(client.get("/api/alerts?limit=0").status_code,422)
            self.assertEqual(client.get("/api/network-health").status_code,200)
        with self.assertRaises(ValueError):
            create_app(self.db_path,alerts_database=self.db_path)


if __name__=="__main__":
    unittest.main()
