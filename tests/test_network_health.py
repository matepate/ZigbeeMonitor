import unittest

from backend.analyzer import normalize_packet, StatsStore
from backend.api import create_app
from backend.retry_metadata import extract_retry_metadata
from tests import test_topology, test_topology_quality


class RetryMetadataTests(unittest.TestCase):
    def test_nested_ek_fields_and_zero_dsn(self):
        layers={"wpan":{"wpan_wpan_seq_no":"0","wpan_wpan_frame_type":"0x0001",
                        "wpan_wpan_ack_request":True,"wpan_wpan_fcs":"0x2dec","wpan_wpan_fcs_ok":True}}
        p=normalize_packet({"layers":layers},11)
        self.assertEqual((p["mac_seq"],p["mac_frame_type"],p["mac_ack_request"],p["mac_fcs"]),(0,1,1,"16:2dec"))
        layers["wpan"]["wpan_wpan_seqno_suppression"]=True
        self.assertIsNone(extract_retry_metadata(layers)["mac_seq"])

    def test_no_guessing_from_invalid_or_missing_fcs(self):
        base={"wpan.seq_no":12,"wpan.frame_type":3,"wpan.ack_request":True,"wpan.fcs":"0x0000"}
        self.assertIsNone(extract_retry_metadata(base)["mac_fcs"])
        self.assertIsNone(extract_retry_metadata({**base,"wpan.fcs_ok":False})["mac_fcs"])
        self.assertEqual(extract_retry_metadata({**base,"wpan.fcs_ok":True})["mac_fcs"],"16:0000")
        self.assertEqual(extract_retry_metadata({"wpan.fcs32":"0x12345678","wpan.fcs_ok":True})["mac_fcs"],"32:12345678")
        self.assertIsNone(extract_retry_metadata({**base,"wpan.fcs_ok":True,"wpan.seq_no":[1,2]})["mac_seq"])


class NetworkHealthTests(unittest.TestCase):
    def setUp(self):
        self.q=test_topology_quality.QualityTests()
        self.q.setUp()
        self.addCleanup(self.q.tearDown)
        self.f=self.q.fixture
        self.repo=self.q.repo
        self.net=self.q.net
        self.other="00124b0000000002:1a63"
        self.base=int(self.f.now)-100

    def add(self,offset,mac=(0x1111,0x2222),nwk=(0x1111,0),pan=0x1a62,dsn=8,crc="0xabcd",ack=True,kind=1,extra=None):
        data={"wpan.seq_no":dsn,"wpan.frame_type":kind,"wpan.ack_request":ack,"wpan.fcs":crc}
        data.update(extra or {})
        return self.f.add(mac=mac,nwk=nwk,pan=pan,extra=data,timestamp=self.base+offset)

    def health(self,**kwargs):
        return self.repo.network_health(0,**kwargs)

    def dev(self,result,addr,network=None):
        return next(d for d in result["devices"] if d["device_key"]==f"{network or self.net}:{addr:04x}")

    def test_repeat_identity_window_and_transmitter_attribution(self):
        # Same physical relay forwarding data from logical sensor.
        self.add(0,mac=(0x2222,0),nwk=(0x1111,0))
        self.add(.1,mac=(0x2222,0),nwk=(0x1111,0))
        self.add(.2,mac=(0x2222,0),nwk=(0x1111,0))
        self.add(.3,mac=(0x2222,0),nwk=(0x1111,0),crc="0xbbbb")
        self.add(.4,mac=(0x2222,0),nwk=(0x1111,0))
        self.add(2,mac=(0x2222,0),nwk=(0x1111,0))  # too late
        self.add(2.1,mac=(0x2222,0x3333),nwk=(0x1111,0)) # different hop
        self.add(2.2,mac=(0x2222,0),nwk=(0x1111,0))
        self.add(2.3,mac=(0x2222,0),nwk=(0x1111,0),dsn=9)
        self.add(2.4,mac=(0x2222,0),nwk=(0x1111,0),pan=0x1a63,dsn=9) # different network
        self.add(2.5,mac=(0x2222,0),nwk=(0x1111,0),dsn=9,extra={"wpan.fcs_ok":False})
        r=self.health(min_retry_frames=5,retry_threshold_pct=20)
        a=self.dev(r,0x2222)
        b=self.dev(r,0x2222,self.other)
        sensor=self.dev(r,0x1111)
        self.assertEqual((a["suspected_retries"],a["retry_eligible"],a["retry_pct"]),(2,9,22.22))
        self.assertIn("retransmissions",a["flags"])
        self.assertEqual((sensor["retry_eligible"],sensor["suspected_retries"]),(0,0))
        self.assertEqual((b["retry_eligible"],b["suspected_retries"]),(1,0))
        self.assertEqual(a["retry_top_peer"]["address"],0)
        self.assertEqual(r["summary"]["suspected_retries"],2)
        self.assertEqual(r["summary"]["retry_eligible"],10)
        self.assertEqual(r["summary"]["retry_pct"],20.0)

    def test_noneligible_breaks_chain_and_missing_data_is_not_zero(self):
        self.add(0)
        self.add(.05,ack=False)
        self.add(.10)
        self.add(.15,kind=2)
        self.add(.20)
        self.add(.25,extra={"wpan.fcs":None})
        self.add(.30)
        self.add(.35,extra={"wpan.seqno_suppression":True})
        self.add(.40)
        self.add(.45,extra={"frame.len":49,"frame.cap_len":49})
        self.add(.50,mac=(0x1111,0xffff))
        self.add(.55)
        self.add(.60,extra={"wpan.src_pan":0x1a63}) # invalid mixed PAN
        a=self.dev(self.health(),0x1111)
        self.assertEqual(a["suspected_retries"],0)
        self.assertEqual(a["retry_eligible"],7)
        self.assertFalse(a["coverage"]["retries"])
        self.assertIsNone(self.dev(self.health(),0x3333)["retry_pct"])

    def test_low_sample_rate_flag_threshold_and_cte_legacy(self):
        self.add(0);self.add(.1)
        a=self.dev(self.health(),0x1111)
        self.assertEqual(a["retry_pct"],50.0)
        self.assertNotIn("retransmissions",a["flags"])
        self.assertIn("retransmissions",self.dev(self.health(min_retry_frames=2,retry_threshold_pct=50),0x1111)["flags"])
        db=self.f.store.db
        for c in ("mac_seq","mac_frame_type","mac_ack_request","mac_fcs"):
            db.execute(f"ALTER TABLE packets DROP COLUMN {c}")
        self.f.store.flush()
        r=self.health()
        self.assertFalse(r["retry_schema_available"])
        self.assertIsNone(self.dev(r,0x1111)["retry_pct"])
        self.assertEqual(r["summary"]["retry_eligible"],0)

    def test_restart_migrates_existing_database_without_rewriting_old_rows(self):
        self.add(0)
        db=self.f.store.db
        old=self.f.store.session_id
        for c in ("mac_seq","mac_frame_type","mac_ack_request","mac_fcs"):
            db.execute(f"ALTER TABLE packets DROP COLUMN {c}")
        self.f.store.flush()
        # Open another writer over the same file, exactly as capture startup.
        writer=StatsStore(self.repo.db_path,11,self.repo.db_path.with_suffix(".pcap"),None,self.f.resolver)
        try:
            p=normalize_packet({"layers":{"wpan.src16":0x1111,"wpan.dst16":0x2222,"wpan.dst_pan":0x1a62,
                "frame.len":48,"wpan.seq_no":0,"wpan.frame_type":1,"wpan.ack_request":True,"wpan.fcs":"0x0000","wpan.fcs_ok":True}},11)
            writer.add(p,self.f.resolver.resolve_packet(p));writer.flush()
            old_row=writer.db.execute("SELECT mac_seq,mac_fcs FROM packets WHERE session_id=?",(old,)).fetchone()
            self.assertEqual(tuple(old_row),(None,None))
            new_row=writer.db.execute("SELECT mac_seq,mac_fcs FROM packets WHERE session_id=?",(writer.session_id,)).fetchone()
            self.assertEqual(tuple(new_row),(0,"16:0000"))
            self.assertEqual(self.repo.packets(session_id=writer.session_id)[0]["mac_fcs"],"16:0000")
            self.assertEqual(self.health()["summary"]["retry_eligible"],1)
        finally:
            writer.close()

    def test_quality_and_routes_match_history_never_flag_sniffer_only(self):
        for i,hop in enumerate([0x2222,0x3333,0x2222,0x3333]):
            self.add(i+1,mac=(0x1111,hop),dsn=10+i)
        # Different destination is its own baseline.
        self.add(5,mac=(0x1111,0x4444),nwk=(0x1111,0x4444),dsn=44,extra={"wpan.lqi":1})
        self.q.mgmt(reporter=0x2222,neighbors=(0x1111,),kinds=(2,),lqis=(30,),timestamp=self.base+6)
        self.f.report(reporter=0x3333,neighbors=(0x1111,),costs=(6,),out=(2,),timestamp=self.base+7)
        r=self.health()
        a=self.dev(r,0x1111)
        self.assertEqual((a["poor_links"],a["quality_links"]),(2,2))
        self.assertEqual(a["worst_link"]["metric"],"neighbor_lqi")
        self.assertEqual(a["worst_link"]["value"],30)
        self.assertIn("poor_link",a["flags"])
        self.assertIn("frequent_routes",a["flags"])
        self.assertEqual(a["hop_changes"],3)
        self.assertEqual(a["route_changes"],self.repo.device_history(a["device_key"],0)["route_changes"])
        only=self.dev(r,0x4444)
        self.assertNotIn("poor_link",only["flags"])
        self.assertFalse(only["coverage"]["quality"])
        cost=self.dev(self.health(quality_mode="cost"),0x1111)
        self.assertEqual((cost["poor_links"],cost["worst_link"]["metric"],cost["worst_link"]["value"]),(1,"cost",6))
        self.assertEqual(self.dev(self.health(quality_mode="neighbor_lqi"),0x1111)["poor_links"],1)

    def test_advertised_independent_threshold_and_idle_network(self):
        for i,hop in enumerate([0x2222,0x3333,0x2222]):
            self.add(i,mac=(0,hop),nwk=(0,0x1111),dsn=30+i,
                     extra={"zbee_nwk.relay.count":1,"zbee_nwk.relay":[hop]})
        a=self.dev(self.health(change_threshold=3),0)
        self.assertEqual((a["hop_changes"],a["advertised_changes"]),(2,2))
        self.assertNotIn("frequent_routes",a["flags"])
        self.assertIn("frequent_routes",self.dev(self.health(change_threshold=2),0)["flags"])
        r=self.health()
        self.assertEqual(self.dev(r,0x2222,self.other)["status"],"limited")
        net=next(n for n in r["networks"] if n["id"]==self.other)
        self.assertEqual((net["flagged_devices"],net["devices"],net["limited_devices"]),(0,2,2))

    def test_old_session_stops_at_end_and_excludes_new_session(self):
        self.add(0);self.add(.1)
        db=self.f.store.db;old=self.f.store.session_id;stop=self.base+2
        db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(stop,old))
        db.execute("INSERT INTO capture_sessions(started_at,channel) VALUES(?,11)",(stop+1,))
        self.f.store.flush()
        r=self.health(session_id=old,min_retry_frames=2)
        self.assertEqual(r["window_end"],stop)
        self.assertEqual(r["summary"]["suspected_retries"],1)
        self.assertEqual(self.health()["summary"]["suspected_retries"],0)

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_api_query_validation(self):
        self.add(0);self.add(.1)
        with test_topology.TestClient(create_app(self.repo.db_path)) as client:
            response=client.get("/api/network-health?window_seconds=0&min_retry_frames=2&retry_threshold_pct=30")
            self.assertEqual(response.status_code,200)
            result=response.json()
            self.assertEqual(result["summary"]["retry_devices"],1)
            for q in ["quality_mode=sniffer_lqi","change_threshold=0","retry_threshold_pct=101","min_retry_frames=0","window_seconds=-1"]:
                self.assertEqual(client.get("/api/network-health?"+q).status_code,422)
            self.assertEqual(client.get("/api/network-health?session_id=999").status_code,404)


if __name__=="__main__":
    unittest.main()
