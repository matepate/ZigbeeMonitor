import unittest

from backend.api import create_app
from backend.airtime_history import frame_airtime_ms
from tests import test_network_health, test_topology


class HistoricalAirtimeTests(unittest.TestCase):
    def setUp(self):
        self.h=test_network_health.NetworkHealthTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.base=(self.h.base//30)*30
        self.base=self.h.base
        self.net,self.other=self.h.net,self.h.other
        self.sensor,self.router=self.net+":1111",self.net+":2222"

    def health(self, **kw):
        return self.h.health(include_timeline=True,timeline_bin_seconds=30,**kw)

    def channel(self,r,offset):
        return next(p for p in r["timeline"]["airtime"]["points"] if p["timestamp"]==self.base+offset)

    def scope(self,r,key,offset):
        s=next(s for s in r["timeline"]["series"] if s["id"]==key)
        return next(p for p in s["points"] if p["timestamp"]==self.base+offset)["airtime"]

    def test_channel_includes_bad_fcs_foreign_and_unresolved_frames(self):
        # Logical sensor -> coordinator, but physical radio is the relay.
        self.h.add(1,mac=(0x2222,0),nwk=(0x1111,0))
        self.h.add(2,pan=0x1a63)
        self.h.add(3,pan=0x7abc)
        self.h.add(4,extra={"wpan.fcs_ok":False})
        self.h.add(5,extra={"wpan.src_pan":0x1a63})
        self.h.f.add(mac=None,nwk=None,pan=0x1a62,timestamp=self.base+6)
        r=self.health(timeline_devices=f"{self.sensor},{self.router}")
        c=self.channel(r,0)
        ms=frame_airtime_ms(48)
        self.assertEqual((c["packets"],c["length_packets"]),(6,6))
        self.assertAlmostEqual(c["airtime_ms"],6*ms)
        self.assertAlmostEqual(c["utilization_pct"],6*ms/(30*10),places=7)
        self.assertEqual(c["unattributed"]["packets"],3)
        self.assertEqual(self.scope(r,self.net,0)["packets"],2)
        self.assertEqual(self.scope(r,self.other,0)["packets"],1)
        self.assertEqual(self.scope(r,self.sensor,0)["packets"],0)
        self.assertEqual(self.scope(r,self.router,0)["packets"],1)
        self.assertEqual(r["timeline"]["airtime"]["device_attribution"],"physical_mac_tx")

    def test_missing_frame_lengths_not_zero_and_partial_bucket(self):
        self.h.add(1)
        self.h.add(2)
        self.h.add(31)
        db=self.h.f.store.db
        db.execute("UPDATE packets SET frame_length=NULL WHERE timestamp IN (?,?)",(self.base+2,self.base+31))
        db.execute("UPDATE capture_sessions SET started_at=?,ended_at=? WHERE id=?",
                   (self.base+.5,self.base+33,self.h.f.store.session_id))
        self.h.f.store.flush()
        r=self.health()
        a,b=self.channel(r,0),self.channel(r,30)
        self.assertEqual(a["duration_seconds"],29.5)
        self.assertFalse(a["full_bucket"])
        self.assertFalse(a["length_coverage_complete"])
        self.assertEqual((a["packets"],a["length_packets"]),(2,1))
        self.assertAlmostEqual(a["utilization_pct"],frame_airtime_ms(48)/295,places=7)
        self.assertEqual(b["duration_seconds"],3)
        self.assertIsNone(b["utilization_pct"])
        self.assertIsNone(self.scope(r,self.net,30)["utilization_pct"])

    def test_exact_boundary_and_silent_bucket(self):
        self.h.add(30)
        db=self.h.f.store.db
        db.execute("UPDATE capture_sessions SET started_at=?,ended_at=? WHERE id=?",
                   (self.base-30,self.base+30,self.h.f.store.session_id))
        self.h.f.store.flush()
        r=self.health()
        self.assertEqual(r["timeline"]["buckets"],[self.base-30,self.base])
        before,last=self.channel(r,-30),self.channel(r,0)
        self.assertEqual((before["packets"],before["utilization_pct"]),(0,0))
        self.assertEqual((last["packets"],last["full_bucket"]),(1,True))
        self.assertEqual(self.scope(r,self.net,0)["airtime_ms"],last["airtime_ms"])

    def test_all_series_aligned_and_total_does_not_double_count(self):
        self.h.add(29.8)
        self.h.add(30.1)
        self.h.add(30.2,mac=(0x2222,0),nwk=(0x1111,0))
        r=self.health(timeline_devices=f"{self.sensor},{self.router}",min_retry_frames=1)
        t=r["timeline"]
        self.assertEqual(t["buckets"],[p["timestamp"] for p in t["airtime"]["points"]])
        for series in t["series"]:
            self.assertEqual(t["buckets"],[p["timestamp"] for p in series["points"]])
        for i,c in enumerate(t["airtime"]["points"]):
            attributed=sum(s["points"][i]["airtime"]["airtime_ms"] for s in t["series"] if s["scope"]=="network")
            self.assertAlmostEqual(attributed+c["unattributed"]["airtime_ms"],c["airtime_ms"])
        # Frame and repeat attribution crosses the same bucket boundary.
        p=next(p for s in t["series"] if s["id"]==self.sensor for p in s["points"] if p["timestamp"]==self.base+30)
        self.assertEqual((p["suspected_retries"],p["airtime"]["packets"]),(1,1))
        self.assertEqual(sum(p["packets"] for p in t["airtime"]["points"]),r["window_packets"])

    def test_legacy_lengths_without_retry_columns(self):
        self.h.add(1)
        db=self.h.f.store.db
        db.execute("ALTER TABLE packets DROP COLUMN mac_fcs")
        self.h.f.store.flush()
        r=self.health(timeline_devices=self.sensor)
        self.assertGreater(self.channel(r,0)["utilization_pct"],0)
        self.assertFalse(r["retry_schema_available"])
        self.assertNotIn("timeline",self.h.health())

    def test_selected_other_session_not_mixed(self):
        self.h.add(1)
        db=self.h.f.store.db
        sid=self.h.f.store.session_id
        db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(self.base+30,sid))
        db.execute("INSERT INTO capture_sessions(started_at,channel) VALUES(?,11)",(self.base+31,))
        self.h.f.store.flush()
        self.assertEqual(sum(c["packets"] for c in self.health(session_id=sid)["timeline"]["airtime"]["points"]),1)
        self.assertEqual(sum(c["packets"] for c in self.health()["timeline"]["airtime"]["points"]),0)

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_api_response_compatibility(self):
        self.h.add(1)
        with test_topology.TestClient(create_app(self.h.repo.db_path)) as client:
            response=client.get("/api/network-health?window_seconds=0&include_timeline=true&timeline_bin_seconds=30")
            self.assertEqual(response.status_code,200)
            result=response.json()
            self.assertEqual(self.channel(result,0)["packets"],1)
            live=client.get("/api/airtime?window_seconds=3600")
            self.assertEqual(live.status_code,200)
            self.assertAlmostEqual(live.json()["total_airtime_ms"],frame_airtime_ms(48),places=3)


if __name__=="__main__":
    unittest.main()
