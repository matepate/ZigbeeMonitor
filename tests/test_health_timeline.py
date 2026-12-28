import unittest

from backend.api import create_app
from backend.health_timeline import HealthTimeline
from tests import test_network_health, test_topology


class HealthTimelineTests(unittest.TestCase):
    def setUp(self):
        self.h = test_network_health.NetworkHealthTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.base = (self.h.base//30)*30
        self.base = self.h.base
        self.net, self.other = self.h.net, self.h.other
        self.a, self.b = self.net+":1111", self.net+":2222"

    def health(self, **kw):
        return self.h.health(include_timeline=True, timeline_bin_seconds=30, **kw)

    def series(self, result, key):
        return next(s for s in result["timeline"]["series"] if s["id"]==key)

    def point(self,result,key,offset):
        return next(p for p in self.series(result,key)["points"] if p["timestamp"]==self.base+offset)

    def test_cross_bucket_repeat_and_weighted_network(self):
        self.h.add(29.8)
        self.h.add(30.1)
        self.h.add(30.2,mac=(0x2222,0),dsn=20)
        self.h.add(30.3,mac=(0x2222,0),dsn=21)
        self.h.add(30.4,pan=0x1a63)
        r=self.health(timeline_devices=f"{self.a},{self.b}",min_retry_frames=2)
        a,b,n,o=(self.point(r,key,30) for key in (self.a,self.b,self.net,self.other))
        self.assertEqual((a["retry_eligible"],a["suspected_retries"],a["retry_pct"],a["retry_sample_sufficient"]),(1,1,100,False))
        self.assertEqual((b["retry_eligible"],b["retry_pct"]),(2,0))
        self.assertEqual((n["retry_eligible"],n["suspected_retries"],n["retry_pct"],n["retry_sample_sufficient"]),(3,1,33.33,True))
        self.assertEqual((o["retry_eligible"],o["retry_pct"]),(1,0))
        self.assertEqual(self.point(r,self.net,60)["retry_pct"],None)
        self.assertEqual(self.point(r,self.net,0)["retry_pct"],0)
        for network in r["networks"]:
            points=self.series(r,network["id"])["points"]
            for field in ("observed_unicast_tx","mac_header_frames","retry_eligible","suspected_retries"):
                self.assertEqual(sum(p[field] for p in points),network[field])
        for dev in (self.a,self.b):
            points=self.series(r,dev)["points"]
            diag=next(d for d in r["devices"] if d["device_key"]==dev)
            for field in ("observed_unicast_tx","mac_header_frames","retry_eligible","suspected_retries"):
                self.assertEqual(sum(p[field] for p in points),diag[field])

    def test_cross_bucket_routes_and_baselines(self):
        for offset,hop in [(1,0x2222),(31,0x3333),(32,0x3333),(61,0x2222)]:
            self.h.add(offset,mac=(0,hop),nwk=(0,0x1111),dsn=offset,
                       extra={"zbee_nwk.relay.count":1,"zbee_nwk.relay":[hop]})
        coordinator=self.net+":0000"
        r=self.health(timeline_devices=f"{coordinator},{self.a}")
        first=self.point(r,coordinator,0)
        self.assertEqual((first["hop_comparisons"],first["advertised_comparisons"]),(0,0))
        second=self.point(r,coordinator,30)
        self.assertEqual((second["hop_changes"],second["advertised_changes"],second["hop_comparisons"],second["advertised_comparisons"]),(1,1,2,2))
        self.assertEqual(self.point(r,coordinator,60)["hop_changes"],1)
        self.assertEqual(self.point(r,self.net,30)["advertised_changes"],2) # both endpoints
        for key in (coordinator,self.a,self.net):
            devs=[d for d in r["devices"] if (d["network_id"]==key if key==self.net else d["device_key"]==key)]
            pts=self.series(r,key)["points"]
            self.assertEqual(sum(p["hop_comparisons"]+p["advertised_comparisons"] for p in pts),sum(d["route_comparisons"] for d in devs))
            for field in ("hop_changes","advertised_changes"):
                self.assertEqual(sum(p[field] for p in pts),sum(d[field] for d in devs))

    def test_quality_latest_per_pair_and_no_carry(self):
        self.h.f.report(reporter=0x2222,neighbors=(0x1111,),costs=(6,),out=(2,),timestamp=self.base+1)
        self.h.f.report(reporter=0x1111,neighbors=(0x2222,),costs=(2,),out=(6,),timestamp=self.base+2)
        self.h.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(30,),timestamp=self.base+3)
        self.h.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(210,),timestamp=self.base+4)
        self.h.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(0,),timestamp=self.base+31)
        self.h.f.report(reporter=0x3333,neighbors=(0x1111,),costs=(0,),out=(0,),timestamp=self.base+32)
        r=self.health(timeline_devices=f"{self.a},{self.b}")
        for key in (self.net,self.a,self.b):
            self.assertEqual((self.point(r,key,0)["quality_links"],self.point(r,key,0)["poor_link_pct"]),(1,0))
            self.assertEqual((self.point(r,key,30)["quality_links"],self.point(r,key,30)["poor_link_pct"]),(1,100))
            self.assertIsNone(self.point(r,key,60)["poor_link_pct"])
        self.assertEqual(self.point(self.health(quality_mode="cost"),self.net,0)["poor_link_pct"],100)
        self.assertIsNone(self.point(self.health(quality_mode="cost"),self.net,30)["poor_link_pct"])
        self.assertIsNone(self.point(r,self.other,0)["poor_link_pct"])

    def test_missing_legacy_and_opt_in(self):
        self.h.add(0)
        self.assertNotIn("timeline",self.h.health())
        self.h.f.store.db.execute("ALTER TABLE packets DROP COLUMN mac_fcs")
        self.h.f.store.flush()
        missing=self.net+":5555"
        r=self.health(timeline_devices=f"{self.a},{missing}")
        self.assertFalse(r["retry_schema_available"])
        self.assertIsNone(self.point(r,self.a,0)["retry_pct"])
        self.assertEqual(r["timeline"]["missing_device_keys"],[missing])

    def test_bounded_buckets_and_exact_end(self):
        t=HealthTimeline(29.9,90,"auto",20,[self.a],30)
        t.transmission(self.net,self.a,90,True,True,False)
        r=t.finish({self.net:{"id":self.net,"name":"A"}},{self.a:{"name":"Sensor","network_id":self.net}})
        self.assertEqual(r["buckets"],[0,30,60])
        self.assertEqual(r["series"][0]["points"][-1]["retry_eligible"],1)
        t=HealthTimeline(1,86400*90,"auto",20,(),1)
        self.assertLessEqual(len(t.buckets),300)
        self.assertGreater(t.step,1)

    def test_session_window_clamps_and_no_pre_window_state(self):
        self.h.add(29.8)
        self.h.add(30.1)
        db=self.h.f.store.db
        db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(self.base+60,self.h.f.store.session_id))
        self.h.f.store.flush()
        r=self.h.repo.network_health(30,session_id=self.h.f.store.session_id,include_timeline=True,timeline_bin_seconds=30)
        self.assertEqual(r["timeline"]["buckets"],[self.base+30])
        self.assertEqual(self.point(r,self.net,30)["retry_pct"],0)
        self.assertEqual(self.point(r,self.net,30)["hop_comparisons"],0)

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_api_validation(self):
        with test_topology.TestClient(create_app(self.h.repo.db_path)) as client:
            base="/api/network-health?"
            r=client.get(base+"include_timeline=true&timeline_bin_seconds=30&timeline_devices="+self.a.upper())
            self.assertEqual(r.status_code,200)
            self.assertEqual(self.series(r.json(),self.a)["scope"],"device")
            for params in ["timeline_devices=nope","timeline_devices="+self.net+":ffff","timeline_bin_seconds=-1",
                           "timeline_devices="+",".join(f"{self.net}:{i:04x}" for i in range(5))]:
                self.assertEqual(client.get(base+params).status_code,422)


if __name__=="__main__":
    unittest.main()
