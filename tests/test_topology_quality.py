import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import DashboardRepository
from tests import test_topology


class QualityTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_topology.TopologyTests()
        self.fixture.setUp()
        self.net = self.fixture.net
        self.repo = self.fixture.repo
        self.add = self.fixture.add

    def tearDown(self):
        self.fixture.tearDown()

    def node(self, result, addr, net=None):
        return next(n for n in result["device_options"] if n["id"]==f"{net or self.net}:{addr:04x}")

    def edge(self, result, a,b,net=None):
        return next(e for e in result["links"] if {e["source"],e["target"]}=={f"{net or self.net}:{a:04x}",f"{net or self.net}:{b:04x}"})

    def mgmt(self, reporter=0x2222, neighbors=(0x1111,0x4444), kinds=(2,1), lqis=(210,0), epids=None, mac=None, timestamp=None, extra=None):
        epids = list(epids) if epids is not None else ["00:12:4b:00:00:00:00:01"]*len(neighbors)
        fields={"zbee_aps":{"zbee_aps_zbee_aps_cluster":"0x8031"},"zbee_zdp":{
            "zbee_zdp_zbee_zdp_status":"0",
            "zbee_zdp_zbee_zdp_table_count":len(neighbors),
            "zbee_zdp_zbee_zdp_addr":list(neighbors),
            "zbee_zdp_zbee_zdp_extended_pan":epids,
            "zbee_zdp_zbee_zdp_table_entry_type":list(kinds),
            "zbee_zdp_zbee_zdp_lqi":list(lqis),
        }}
        if extra:fields["zbee_zdp"].update(extra)
        return self.add(mac=mac or (reporter,0),nwk=(reporter,0),timestamp=timestamp,extra=fields)

    def test_device_types_from_map_and_conflicts(self):
        self.add()
        self.add(mac=(0x2222,0),nwk=(0x1111,0))
        self.add(mac=(0x3333,0))
        self.add(mac=(0x2222,0),pan=0x1a63)
        r=self.repo.topology(0)
        self.assertEqual(self.node(r,0)["device_type"],"coordinator")
        self.assertEqual(self.node(r,0x2222)["device_type"],"router")
        self.assertEqual(self.node(r,0x1111)["device_type"],"unknown")
        db=self.fixture.store.db
        sid=self.fixture.store.session_id
        for epid,pan,addr,kind in [("00124b0000000001",0x1a62,0x1111,"end_device"),
            ("00124b0000000001",0x1a62,0x2222,"end_device"),("00124b0000000002",0x1a63,0x2222,"router")]:
            db.execute("INSERT INTO topology_device_types VALUES (?,?,?,?,?)",(sid,epid,pan,addr,kind))
        self.fixture.store.flush()
        r=self.repo.topology(0)
        self.assertEqual(self.node(r,0x1111)["device_type"],"end_device")
        self.assertEqual(self.node(r,0x2222)["device_type"],"unknown")
        self.assertTrue(self.node(r,0x2222)["type_conflict"])
        self.assertEqual(self.node(r,0x2222,"00124b0000000002:1a63")["device_type"],"router")

    def test_cost_direction_receiver_preferred_and_zero_not_measurement(self):
        self.fixture.report(reporter=0x2222,neighbors=(0,0x4444),costs=(2,0),out=(4,0))
        self.fixture.report(reporter=0,neighbors=(0x2222,),costs=(6,),out=(7,))
        r=self.repo.topology(0)
        q=self.edge(r,0,0x2222)["link_quality"]["cost"]
        self.assertEqual((q["a_to_b"]["value"],q["b_to_a"]["value"],q["worst"],q["directions"]),(2,6,6,2))
        self.assertEqual(q["a_to_b"]["reporter"],self.net+":2222")
        self.assertEqual(q["b_to_a"]["source"],"incoming_cost")
        unknown=self.edge(r,0x2222,0x4444)["link_quality"]["cost"]
        self.assertEqual((unknown["worst"],unknown["directions"]),(None,0))
        # Latest receiver has no incoming cost; fallback uses sender outgoing.
        self.fixture.report(reporter=0x2222,neighbors=(0,),costs=(0,),out=(1,))
        q=self.edge(self.repo.topology(0),0,0x2222)["link_quality"]["cost"]
        self.assertEqual(q["a_to_b"]["value"],7)
        self.assertEqual(q["a_to_b"]["source"],"outgoing_cost")

    def test_neighbor_lqi_and_type_directed_separate_from_sniffer(self):
        self.add() # sensor->router observed, mean sniffer LQI 100
        p=self.mgmt()
        self.assertEqual(p["topology_metadata"]["neighbor_lqi"][1],["00124b0000000001",0x4444,1,0])
        r=self.repo.topology(0)
        link=self.edge(r,0x1111,0x2222)
        q=link["link_quality"]["neighbor_lqi"]
        self.assertEqual((q["a_to_b"]["value"],q["b_to_a"],q["worst"],q["directions"]),(210,None,210,1))
        self.assertEqual(link["mean_sniffer_lqi"],100)
        self.assertEqual(link["link_quality"]["cost"]["worst"],None)
        self.assertEqual(self.node(r,0x1111)["device_type"],"end_device")
        self.assertEqual(self.node(r,0x4444)["device_type"],"router")
        reported=self.edge(r,0x2222,0x4444)
        self.assertEqual(reported["observed_frames"],0)
        self.assertEqual(reported["evidence"],"reported")
        self.assertEqual(reported["link_quality"]["neighbor_lqi"]["b_to_a"]["value"],0)
        self.assertIn(reported["id"],[l["id"] for l in self.repo.topology(0,evidence="reported")["links"]])
        # A newer neighbor table replaces only this reporter's value.
        self.mgmt(lqis=(42,10))
        self.assertEqual(self.edge(self.repo.topology(0),0x1111,0x2222)["link_quality"]["neighbor_lqi"]["worst"],42)

    def test_other_epid_mismatched_lists_unsuccessful_and_forwarded_report(self):
        bad=self.mgmt(kinds=(2,))
        self.assertNotIn("neighbor_lqi",bad["topology_metadata"])
        bad=self.mgmt(extra={"zbee_zdp_zbee_zdp_status":"1"})
        self.assertNotIn("neighbor_lqi",bad["topology_metadata"])
        self.mgmt(neighbors=(0x1111,0x5555),kinds=(2,1),epids=("00124b0000000001","00124b0000000002"),mac=(0x3333,0))
        r=self.repo.topology(0)
        self.assertFalse(any(n["address"]==0x5555 for n in r["device_options"]))
        # The response's logical source owns its table, not MAC relay.
        q=self.edge(r,0x1111,0x2222)["link_quality"]["neighbor_lqi"]
        self.assertEqual(q["a_to_b"]["reporter"],self.net+":2222")

    def test_node_descriptor_subject_and_bad_fcs(self):
        fields={"zbee_aps.cluster":0x8002,"zbee_zdp.status":0,"zbee_zdp.nwk_addr":0x1111,"zbee_zdp.node.type":2}
        self.add()
        self.add(mac=(0x2222,0),nwk=(0x2222,0),extra={**fields,"wpan.fcs_ok":False})
        self.assertEqual(self.node(self.repo.topology(0),0x1111)["device_type"],"unknown")
        self.add(mac=(0x2222,0),nwk=(0x2222,0),extra=fields)
        self.assertEqual(self.node(self.repo.topology(0),0x1111)["device_type"],"end_device")
        self.assertEqual(self.node(self.repo.topology(0),0x2222)["device_type"],"unknown")

    def test_legacy_table_absent_and_unknown_lqi(self):
        self.add(extra={"wpan.lqi":None})
        self.fixture.store.db.execute("DROP TABLE topology_device_types")
        self.fixture.store.flush()
        r=self.repo.topology(0)
        link=self.edge(r,0x1111,0x2222)
        self.assertIsNone(link["mean_sniffer_lqi"])
        self.assertIsNone(link["link_quality"]["cost"]["worst"])
        self.assertIsNone(link["link_quality"]["neighbor_lqi"]["worst"])


class TypeExporterTests(unittest.TestCase):
    def test_types_only_preserves_names_and_snapshot_network_scope(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);db=root/"shepherd.db";backup=root/"nvbackup.json";mapping=root/"zigbee_devices.tsv"
            db.write_text("\n".join(json.dumps({"ieeeAddr":f"0x00124b00000000{i:02x}","nwkAddr":addr,"type":kind,"name":kind}) for i,(addr,kind) in enumerate([(0,"Coordinator"),(0x1111,"EndDevice"),(0x2222,"Router"),(0x3333,"Unknown")])))
            backup.write_text(json.dumps({"pan_id":"1a62","extended_pan_id":"00124b0000000001"}))
            existing="00124b0000000001\t1a62\t0000\tMy coordinator\n00124b0000000001\t1a62\t1111\tMy sensor\n00124b0000000001\t1a62\t2222\tMy router\n"
            mapping.write_text(existing)
            exporter=Path(__file__).resolve().parents[1]/"exporter"/"export_zigbee_epid.py"
            subprocess.run([sys.executable,str(exporter),"--network","zigbee.0",str(db),str(backup),"--output",str(mapping),"--types-only"],check=True,capture_output=True)
            self.assertEqual(mapping.read_text(),existing)
            sidecar=Path(str(mapping)+".types.tsv")
            self.assertIn("1111\tend_device",sidecar.read_text())
            self.assertNotIn("3333",sidecar.read_text())
            resolver=DeviceResolver(mapping)
            store=StatsStore(root/"test.sqlite",11,root/"test.pcap",mapping,resolver)
            try:
                # The map is frozen at the session's start, not read on API refresh.
                sidecar.unlink()
                p=normalize_packet({"layers":{"wpan.src16":0x1111,"wpan.dst16":0x2222,"wpan.dst_pan":0x1a62}},11)
                store.add(p,resolver.resolve_packet(p));store.flush()
                result=DashboardRepository(root/"test.sqlite").topology(0)
                self.assertEqual({n["name"]:n["device_type"] for n in result["nodes"]},{"My sensor":"end_device","My router":"router"})
            finally:
                store.close()
