import json
import tempfile
import time
import unittest
from pathlib import Path

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import DashboardRepository, create_app

try:
    from fastapi.testclient import TestClient
except (ImportError, RuntimeError):
    TestClient = None


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        mapping = root / "devices.tsv"
        mapping.write_text(
            "00124b0000000001\t1a62\t0000\tCoordinator A\n"
            "00124b0000000001\t1a62\t1111\tSensor A\n"
            "00124b0000000001\t1a62\t2222\tRouter A\n"
            "00124b0000000001\t1a62\t3333\tRouter C\n"
            "00124b0000000001\t1a62\t4444\tReported only\n"
            "00124b0000000002\t1a63\t0000\tCoordinator B\n"
            "00124b0000000002\t1a63\t2222\tRouter B\n"
            "00124b0000000003\t1a64\t0000\tAmbiguous A\n"
            "00124b0000000004\t1a64\t0000\tAmbiguous B\n", encoding="utf-8")
        self.resolver = DeviceResolver(mapping)
        self.store = StatsStore(root/"test.sqlite",11,root/"test.pcap",mapping,self.resolver)
        self.repo = DashboardRepository(root/"test.sqlite")
        self.net = "00124b0000000001:1a62"
        self.now = time.time()
        self.store.db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?",(self.now-2000,self.store.session_id))
        self.store.flush()

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def add(self, mac=(0x1111,0x2222), nwk=(0x1111,0), pan=0x1a62, extra=None, timestamp=None):
        fields={"frame.time_epoch":timestamp or time.time(),"frame.len":48,"frame.cap_len":48,
                "wpan.dst_pan":pan,"wpan.fcs_ok":True,"wpan.lqi":100}
        if mac:
            fields.update({"wpan.src16":mac[0],"wpan.dst16":mac[1]})
        if nwk:
            fields.update({"zbee_nwk.src":nwk[0],"zbee_nwk.dst":nwk[1],"zbee_nwk.frame_type":0})
        fields.update(extra or {})
        packet=normalize_packet({"layers":fields},11)
        self.store.add(packet,self.resolver.resolve_packet(packet))
        self.store.flush()
        return packet

    def report(self, reporter=0x2222, neighbors=(0,0x4444), costs=(2,3), out=(4,0), timestamp=None):
        return self.add(mac=(reporter,0xffff),nwk=(reporter,0xfffc),extra={
            "zbee_nwk":{"zbee_nwk_zbee_nwk_cmd_id":"0x08",
                        "zbee_nwk_zbee_nwk_cmd_link_count":len(neighbors),
                        "zbee_nwk_zbee_nwk_cmd_link_address":list(neighbors),
                        "zbee_nwk_zbee_nwk_cmd_link_incoming_cost":list(costs),
                        "zbee_nwk_zbee_nwk_cmd_link_outgoing_cost":list(out)}},timestamp=timestamp)

    def test_actual_hops_not_logical_pair_and_map_snapshot(self):
        self.add()
        self.add(mac=(0x2222,0),nwk=(0x1111,0))
        self.add(mac=(0,0x2222),nwk=(0,0x1111))
        self.add(mac=(0x2222,0),nwk=(0x2222,0),pan=0x1a63)
        r=self.repo.topology(0)
        self.assertEqual(r["observed_frames"],4)
        self.assertEqual(r["observed_links"],3)
        main=[l for l in r["links"] if l["network_id"]==self.net]
        self.assertEqual(len(main),2)
        self.assertFalse(any({l["source"],l["target"]}=={self.net+":1111",self.net+":0000"} for l in main))
        hop=next(l for l in main if {l["source"],l["target"]}=={self.net+":2222",self.net+":0000"})
        self.assertEqual((hop["a_to_b"],hop["b_to_a"],hop["forwarded_frames"]), (1,1,1))
        self.assertEqual(hop["mean_sniffer_lqi"],100)
        nodes={n["id"]:n for n in r["nodes"]}
        self.assertEqual(nodes[self.net+":2222"]["name"],"Router A")
        self.assertEqual(nodes[self.net+":2222"]["role"],"relay_observed")
        self.assertEqual(nodes["00124b0000000002:1a63:2222"]["name"],"Router B")

    def test_link_status_latest_neighbor_costs_and_missing_fields(self):
        self.add(mac=(0x2222,0),nwk=(0x1111,0))
        self.report(timestamp=self.now-10)
        self.report(costs=(3,5),out=(2,1))
        self.report(reporter=0,neighbors=(0x2222,),costs=(6,),out=(3,))
        malformed=self.report(neighbors=(0,0x4444),costs=(1,),out=(2,3))
        self.assertNotIn("neighbors",malformed["topology_metadata"])
        r=self.repo.topology(0)
        self.assertEqual((r["observed_links"],r["reported_links"]),(1,2))
        edge=next(l for l in r["links"] if l["evidence"]=="both")
        report=next(x for x in edge["reports"] if x["reporter"].endswith(":2222"))
        self.assertEqual((report["incoming_cost"],report["outgoing_cost"],report["reports"]),(3,2,2))
        self.assertEqual(len(edge["reports"]),2)
        only=next(l for l in r["links"] if l["evidence"]=="reported")
        self.assertEqual(only["observed_frames"],0)
        self.assertTrue(any(n["name"]=="Reported only" for n in r["nodes"]))
        self.assertEqual(self.repo.topology(0,evidence="observed")["shown_links"],1)
        self.assertEqual(self.repo.topology(0,evidence="reported")["shown_links"],2)

    def test_source_routes_and_route_record_prefix_are_not_hops(self):
        p=self.add(mac=(0,0x2222),nwk=(0,0x1111),extra={
            "zbee_nwk.relay.count":2,"zbee_nwk.relay":[0x3333,0x2222]})
        self.assertEqual(p["topology_metadata"]["source_route"],[0x2222,0x3333])
        self.add(mac=(0x2222,0x3333),nwk=(0x1111,0),extra={
            "zbee_nwk.cmd.id":5,"zbee_nwk.cmd.relay_count":1,"zbee_nwk.cmd.relay_device":0x2222})
        r=self.repo.topology(0)
        self.assertEqual(r["observed_links"],2)
        route=next(p for p in r["paths"] if p["kind"]=="source_route")
        self.assertEqual(route["nodes"],[self.net+":"+a for a in ("0000","2222","3333","1111")])
        record=next(p for p in r["paths"] if p["kind"]=="route_record")
        self.assertEqual(record["nodes"],[self.net+":"+a for a in ("1111","2222","3333")])
        self.assertFalse(record["reaches_destination"])
        self.assertEqual(record["destination"],self.net+":0000")
        self.assertEqual(len(self.repo.topology(0,focus=self.net+":1111")["paths"]),2)

    def test_reject_invalid_ambiguous_mixed_pan_broadcast_and_no_mac(self):
        self.add()
        self.add(mac=(0x1111,0xffff))
        self.add(mac=(0,0))
        self.add(mac=None)
        self.add(pan=0x1a64)
        self.add(pan=0x9999)
        self.add(extra={"wpan.src_pan":0x1a62,"wpan.dst_pan":0x1a63})
        self.add(extra={"wpan.fcs_ok":False})
        self.add(extra={"frame.cap_len":12})
        r=self.repo.topology(0)
        self.assertEqual((r["window_packets"],r["observed_frames"],r["incorrect_fcs_packets"],r["unassigned_frames"]),(9,1,1,7))
        self.assertEqual(r["shown_links"],1)

    def test_legacy_and_stopped_session(self):
        self.add(timestamp=self.now-1000)
        self.add()
        self.assertEqual(self.repo.topology(900)["observed_frames"],1)
        self.store.db.execute("DROP TABLE topology_device_names")
        for column in ("topology_metadata","src_pan_id","dst_pan_id"):
            self.store.db.execute(f"ALTER TABLE packets DROP COLUMN {column}")
        stop=time.time()
        self.store.db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(stop,self.store.session_id))
        self.store.flush()
        r=self.repo.topology(0)
        self.assertEqual((r["observed_frames"],r["legacy_hop_frames"],r["metadata_packets"]),(2,2,0))
        self.assertEqual(r["window_end"],stop)
        self.assertEqual(r["paths"],[])
        self.assertTrue(any(n["name"]=="Sensor A" for n in r["nodes"]))

    @unittest.skipIf(TestClient is None,"Install requirements-test.txt")
    def test_route_and_filters(self):
        self.add()
        self.add(mac=(0x2222,0),nwk=(0x1111,0))
        self.add(pan=0x1a63)
        with TestClient(create_app(self.repo.db_path)) as client:
            response=client.get("/api/topology",params={"network_id":self.net,"focus":self.net+":2222","window_seconds":0,"max_links":1})
            self.assertEqual(response.status_code,200)
            result=response.json()
            self.assertEqual((result["matching_links"],result["shown_links"]),(2,1))
            self.assertEqual(client.get("/api/topology?evidence=fiction").status_code,422)
            self.assertEqual(client.get("/api/topology?max_links=201").status_code,422)
            self.assertEqual(client.get("/api/communication").status_code,200)
            self.assertNotIn("PRIVATE",json.dumps(result))
