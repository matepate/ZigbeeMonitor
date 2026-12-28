import json
import time
import unittest

from backend.api import create_app
from backend.device_history import bucket_interval
from tests import test_topology, test_topology_quality


class DeviceHistoryTests(unittest.TestCase):
    def setUp(self):
        self.q=test_topology_quality.QualityTests()
        self.q.setUp()
        self.addCleanup(self.q.tearDown)
        self.f=self.q.fixture
        self.repo=self.q.repo
        self.net=self.q.net
        self.start=int(self.f.now)-300
        self.device=self.net+":1111"

    def add(self, offset, mac=(0x1111,0x2222), nwk=(0x1111,0), pan=0x1a62, extra=None):
        return self.f.add(mac=mac,nwk=nwk,pan=pan,extra=extra,timestamp=self.start+offset)

    def history(self,device=None,**kwargs):
        return self.repo.device_history(device or self.device,0,**kwargs)

    def test_scoped_directional_reports_and_no_fabricated_quality(self):
        self.add(0,extra={"wpan.lqi":100})
        self.add(1,mac=(0x2222,0x1111),nwk=(0,0x1111),extra={"wpan.lqi":0})
        self.add(2,extra={"wpan.lqi":200})
        self.add(3,pan=0x1a63,extra={"wpan.lqi":250})
        self.add(4,extra={"wpan.fcs_ok":False})
        self.add(5,extra={"wpan.src_pan":0x1a63})
        self.add(6,extra={"frame.cap_len":12})
        self.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(210,),timestamp=self.start+20)
        self.q.mgmt(reporter=0x1111,neighbors=(0x2222,),kinds=(1,),lqis=(0,),timestamp=self.start+21)
        self.f.report(reporter=0x2222,neighbors=(0x1111,),costs=(2,),out=(4,),timestamp=self.start+32)
        self.f.report(reporter=0x1111,neighbors=(0x2222,),costs=(6,),out=(7,),timestamp=self.start+33)
        r=self.history()
        p=next(x for x in r["peers"] if x["address"]==0x2222)
        pts=next(s["points"] for s in r["series"] if s["address"]==0x2222)
        self.assertEqual((p["outgoing_frames"],p["incoming_frames"]),(2,1))
        self.assertEqual(sum(b["outgoing_sniffer_samples"] for b in pts),2)
        self.assertIn(0,[b["incoming_sniffer_lqi"] for b in pts])
        self.assertIn(210,[b["outgoing_neighbor_lqi"] for b in pts])
        self.assertIn(0,[b["incoming_neighbor_lqi"] for b in pts])
        self.assertIn(2,[b["outgoing_cost"] for b in pts])
        self.assertIn(6,[b["incoming_cost"] for b in pts])
        self.assertTrue(any(b["outgoing_cost"] is None for b in pts))
        self.assertTrue(any(b["outgoing_neighbor_lqi"] is None for b in pts))
        self.assertEqual(r["device_name"],"Sensor A")
        self.assertLessEqual(len(r["buckets"]),301)
        self.assertEqual(r["event_count"],1)
        self.assertEqual(r["route_changes"]["outgoing_next_hop"],1)

    def test_latest_reports_within_bucket_unknown_cost_and_zero_lqi(self):
        base=(self.start//10)*10
        self.f.report(reporter=0x2222,neighbors=(0x1111,),costs=(2,),out=(3,),timestamp=base+1)
        self.f.report(reporter=0x2222,neighbors=(0x1111,),costs=(0,),out=(0,),timestamp=base+2)
        self.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(155,),timestamp=base+3)
        self.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(0,),timestamp=base+4)
        r=self.history()
        b=next(s["points"][0] for s in r["series"] if s["address"]==0x2222)
        self.assertEqual((b["cost_reports"],b["neighbor_lqi_reports"]),(2,2))
        self.assertIsNone(b["outgoing_cost"])
        self.assertIsNone(b["incoming_cost"])
        self.assertEqual(b["outgoing_neighbor_lqi"],0)
        self.assertIsNone(b["incoming_neighbor_lqi"])

    def test_changes_per_flow_and_direction_not_peer_switches_between_destinations(self):
        self.add(0)
        self.add(1,mac=(0x1111,0x3333),nwk=(0x1111,0x4444))
        self.add(2)
        self.add(3,mac=(0x1111,0x3333)) # same origin and destination, new hop
        self.add(4,mac=(0x1111,0x3333))
        self.add(5,mac=(0x2222,0x1111),nwk=(0,0x1111))
        self.add(6,mac=(0x3333,0x1111),nwk=(0,0x1111))
        self.add(7,mac=(0x4444,0x1111),nwk=(0x4444,0x1111))
        self.add(8,mac=(0x1111,0x2222),nwk=(0x4444,0))
        self.add(9,mac=(0x1111,0x3333),nwk=(0x4444,0))
        self.add(10,mac=(0x1111,0x2222),pan=0x1a63)
        r=self.history()
        self.assertEqual(r["route_changes"],{"advertised_route":0,"forwarded_next_hop":1,"incoming_last_hop":1,"outgoing_next_hop":1})
        self.assertEqual(r["flow_baselines"]["outgoing_next_hop"],2)
        self.assertEqual(r["event_count"],3)
        self.assertEqual(sum(sum(v for k,v in b.items() if k!="timestamp") for b in r["change_timeline"]),3)
        out=next(e for e in r["events"] if e["kind"]=="outgoing_next_hop")
        self.assertEqual((out["previous"],out["current"],out["destination"]),([0x2222],[0x3333],0))
        self.assertEqual(out["timestamp"],self.start+3)

    def test_source_routes_vs_record_prefix_and_selection(self):
        for offset,relay in [(0,0x2222),(1,0x2222),(2,0x3333)]:
            self.add(offset,mac=(0,relay),nwk=(0,0x1111),extra={"zbee_nwk.relay.count":1,"zbee_nwk.relay":[relay]})
        self.add(3,mac=(0x1111,0x2222),nwk=(0x1111,0),extra={"zbee_nwk.cmd.id":5,"zbee_nwk.cmd.relay_count":0})
        self.add(4,mac=(0x2222,0x3333),nwk=(0x1111,0),extra={"zbee_nwk.cmd.id":5,"zbee_nwk.cmd.relay_count":1,"zbee_nwk.cmd.relay_device":0x2222})
        r=self.history()
        self.assertEqual(r["route_changes"]["advertised_route"],1)
        ev=next(e for e in r["events"] if e["kind"]=="advertised_route")
        self.assertEqual((ev["previous"],ev["current"]),([0,0x2222,0x1111],[0,0x3333,0x1111]))
        self.assertGreaterEqual(r["route_record_count"],1)
        self.assertNotIn("route_record",r["route_changes"])
        # A logical destination is not falsely assigned the transmitter's LQI.
        self.assertNotIn(0,[p["address"] for p in r["peers"]])

    def test_report_only_and_peer_beyond_limit(self):
        self.add(0)
        self.add(1)
        self.add(2,mac=(0x1111,0x3333))
        self.q.mgmt(reporter=0x4444,neighbors=(0x1111,),kinds=(2,),lqis=(70,),timestamp=self.start+3)
        r=self.history(max_peers=1,peer_address=0x4444)
        self.assertEqual(len(r["peers"]),3)
        self.assertEqual({p["address"] for p in r["series"]},{0x2222,0x4444})
        p=next(p for p in r["peers"] if p["address"]==0x4444)
        self.assertEqual((p["incoming_frames"],p["outgoing_frames"],p["neighbor_lqi_reports"]),(0,0,1))
        self.assertEqual(next(p["points"][0]["outgoing_neighbor_lqi"] for p in r["series"] if p["address"]==0x4444),70)

    def test_old_capture_and_stopped_session_no_cross_session_merge(self):
        self.add(0)
        self.add(1,mac=(0x1111,0x3333))
        db=self.f.store.db;s1=self.f.store.session_id;stop=self.start+10
        db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(stop,s1))
        db.execute("INSERT INTO capture_sessions(started_at,ended_at,channel) VALUES(?,?,?)",(stop+1,stop+3,11))
        new=db.execute("SELECT last_insert_rowid()").fetchone()[0]
        self.f.store.flush()
        self.assertEqual(self.history()["observed_frames"],0)
        r=self.history(session_id=s1)
        self.assertEqual((r["observed_frames"],r["window_end"],r["event_count"]),(2,stop,1))
        old=self.repo.history_devices(s1)
        self.assertTrue(any(d["name"]=="Sensor A" for d in old))
        self.assertEqual(self.repo.history_devices(new),[])
        db.execute("ALTER TABLE packets DROP COLUMN topology_metadata")
        db.execute("ALTER TABLE packets DROP COLUMN src_pan_id")
        db.execute("ALTER TABLE packets DROP COLUMN dst_pan_id")
        self.f.store.flush()
        legacy=self.history(session_id=s1)
        self.assertEqual(legacy["legacy_frames"],2)
        self.assertFalse(legacy["metadata_supported"])
        self.assertEqual(legacy["event_count"],1)

    def test_event_limit_does_not_limit_chart_counts(self):
        for i in range(402):
            self.add(i*.1,mac=(0x1111,0x2222 if i%2==0 else 0x3333))
        r=self.history()
        self.assertEqual(r["event_count"],401)
        self.assertEqual(len(r["events"]),400)
        self.assertEqual(sum(b.get("outgoing_next_hop",0) for b in r["change_timeline"]),401)

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_api_routes_and_validation(self):
        self.add(0)
        with test_topology.TestClient(create_app(self.repo.db_path)) as client:
            sessions=client.get("/api/history/sessions").json()
            self.assertEqual(sessions[0]["id"],self.f.store.session_id)
            self.assertNotIn("pcap_path",sessions[0])
            self.assertTrue(client.get("/api/history/devices").json())
            r=client.get("/api/device-history",params={"device_key":self.device,"window_seconds":0})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()["observed_frames"],1)
            for params in [{"device_key":"foo"},{"device_key":self.net+":ffff"},{"device_key":self.device,"peer_address":65535}]:
                self.assertEqual(client.get("/api/device-history",params=params).status_code,422)
            self.assertEqual(client.get("/api/device-history",params={"device_key":self.device,"session_id":999}).status_code,404)
            self.assertEqual(client.get("/api/history/devices?session_id=999").status_code,404)

    def test_bucket_interval_bounded_even_for_long_session(self):
        for seconds in (0,59,3600,86400,86400*400):
            self.assertLessEqual(seconds/bucket_interval(0,seconds),299)


if __name__=="__main__":
    unittest.main()
