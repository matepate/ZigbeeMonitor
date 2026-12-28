import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from backend.api import create_app
from tests import test_topology_quality, test_topology

class FilterTests(unittest.TestCase):
    def setUp(self):
        self.q = test_topology_quality.QualityTests()
        self.q.setUp()
        self.addCleanup(self.q.tearDown)
        self.f = self.q.fixture
        self.repo = self.q.repo
        self.net = self.q.net
        self.other = "00124b0000000002:1a63"
        for _ in range(5):
            self.q.add()
        self.q.add(mac=(0x2222,0),nwk=(0x1111,0))
        self.q.add(mac=(0x2222,0),nwk=(0x2222,0),pan=0x1a63,extra={"wpan.lqi":None})
        self.q.mgmt(neighbors=(0x1111,0x4444),kinds=(2,1),lqis=(210,0))
        self.f.report(reporter=0x2222,neighbors=(0,),costs=(2,),out=(2,))

    def test_limit_applied_per_network(self):
        a=self.repo.topology(0,max_links=1)
        self.assertEqual(a["shown_links"],1)
        b=self.repo.topology(0,max_links=1,per_network=True)
        self.assertEqual({l["network_id"] for l in b["links"]},{self.net,self.other})
        self.assertEqual(b["shown_links"],2)
        stats={n["id"]:n for n in b["networks"]}
        self.assertEqual(stats[self.net]["matching_links"],3)
        self.assertEqual(stats[self.net]["shown_links"],1)
        self.assertEqual(stats[self.other]["visible_endpoints"],2)
        self.assertEqual(stats[self.other]["shown_frames"],1)
        self.assertEqual(self.repo.topology(0,network_id=self.other,per_network=True)["shown_links"],1)

    def test_device_type_matching_keeps_peers_or_requires_both(self):
        r=self.repo.topology(0,device_types=("end_device",))
        self.assertEqual(r["matching_links"],1)
        self.assertEqual({n["device_type"] for n in r["nodes"]},{"router","end_device"})
        self.assertEqual(self.repo.topology(0,device_types=("end_device",),device_match="both")["shown_links"],0)
        self.assertEqual(self.repo.topology(0,device_types=("router",),device_match="both")["shown_links"],1)
        self.assertEqual(self.repo.topology(0,device_types=("unknown",))["shown_links"],1)
        self.assertEqual(self.repo.topology(0,device_types=("router","end_device"),device_match="both")["shown_links"],2)

    def test_quality_filter_before_limit_and_zero_lqi(self):
        r=self.repo.topology(0,quality_band="poor",max_links=1)
        self.assertEqual(r["matching_links"],1)
        self.assertEqual(r["links"][0]["quality_assessment"],{"metric":"neighbor_lqi","value":0,"band":"poor","partial":True})
        r=self.repo.topology(0,quality_band="good")
        self.assertEqual({l["quality_assessment"]["metric"] for l in r["links"]},{"neighbor_lqi","cost"})
        r=self.repo.topology(0,quality_mode="cost",quality_band="good")
        self.assertEqual(len(r["links"]),1)
        r=self.repo.topology(0,quality_mode="sniffer_lqi",quality_band="moderate")
        self.assertEqual(len(r["links"]),2)
        r=self.repo.topology(0,quality_mode="neighbor_lqi",quality_band="unknown")
        self.assertEqual(len(r["links"]),2)
        r=self.repo.topology(0,quality_band="unknown")
        self.assertEqual(r["links"][0]["network_id"],self.other)
        r=self.repo.topology(0,quality_band="good",device_types=("end_device",),network_id=self.net,focus=self.net+":1111")
        self.assertEqual(len(r["links"]),1)
        self.assertEqual(r["observed_frames"],8)

    def test_configured_network_without_traffic(self):
        db=self.f.store.db
        db.execute("INSERT INTO topology_device_names VALUES (?,?,?,?,?,?)",(self.f.store.session_id,"0000000000000005",0x9999,0,"Idle coordinator","known"))
        self.f.store.flush()
        r=self.repo.topology(0,per_network=True)
        empty=next(n for n in r["networks"] if n["pan_id"]==0x9999)
        self.assertEqual((empty["name"],empty["shown_links"],empty["visible_endpoints"]),("Idle coordinator",0,0))
        self.assertFalse(any(n["network_id"]==empty["id"] for n in r["nodes"]))

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_api_query_validation(self):
        with test_topology.TestClient(create_app(self.repo.db_path)) as client:
            response=client.get("/api/topology?window_seconds=0&per_network=true&device_types=end_device,router&quality_band=poor")
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()["shown_links"],1)
            for q in ["device_types=potato","device_types=router,","quality_band=bad","quality_mode=invalid","device_match=none"]:
                self.assertEqual(client.get("/api/topology?"+q).status_code,422)

class ObjectNameExporterTests(unittest.TestCase):
    def test_export_two_instances_and_rename_delete(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            ieee="00124b0000000042"; deleted="00124b0000000043"
            def obj(key,name,kind="device"):
                return {"k":key,"v":{"_id":key,"type":kind,"common":{"name":name},"native":{"secret":"PRIVATE"}}}
            key="zigbee.0."+ieee
            records=[obj(key,"Old name"),obj(key,{"en":"Living sensor","de":"Wohnzimmer Sensor"}),
                     obj("zigbee.2."+ieee,"Garden sensor"),obj("zigbee.0."+deleted,"Deleted name"),
                     {"k":"zigbee.0."+deleted},obj("zigbee.0."+ieee+".state","Wrong state","state")]
            objects=root/"objects.jsonl"
            objects.write_text("\n".join(json.dumps(r) for r in records))
            arguments=[]
            for idx,label in [(0,"zigbee.0"),(2,"Garden")]:
                db=root/f"shepherd{idx}.db"
                db.write_text("\n".join(json.dumps({"ieeeAddr":"0x"+addr,"nwkAddr":nwk,"type":"EndDevice","manufName":"Aqara","modelId":"lumi.sensor"}) for addr,nwk in [(ieee,0x1111),(deleted,0x2222)]))
                backup=root/f"backup{idx}.json"
                backup.write_text(json.dumps({"pan_id":f"1a6{idx}","extended_pan_id":f"00124b000000000{idx}"}))
                arguments+=["--network",label,str(db),str(backup)]
            output=root/"devices.tsv"
            exporter=Path(__file__).resolve().parents[1]/"exporter"/"export_zigbee_epid.py"
            result=subprocess.run([sys.executable,str(exporter),*arguments,"--objects",str(objects),"--instance","Garden","zigbee.2","--output",str(output)],check=True,capture_output=True,text=True)
            data=output.read_text()
            self.assertIn("1111\tWohnzimmer Sensor — Aqara lumi.sensor [zigbee.0]",data)
            self.assertIn("1111\tGarden sensor — Aqara lumi.sensor [Garden]",data)
            self.assertIn("2222\tAqara lumi.sensor [zigbee.0]",data)
            self.assertEqual(sum("Matched 1/2" in line for line in result.stdout.splitlines()),2)
            self.assertTrue(all(len(line.split("\t"))==4 for line in data.splitlines()))
            self.assertNotIn("PRIVATE",data)
            self.assertNotIn("Deleted name",data)
            self.assertNotIn("Old name",data)
            self.assertNotIn("Wrong state",data)
            self.assertEqual(len(Path(str(output)+".types.tsv").read_text().splitlines()),4)

    def test_json_export_localized_and_deleted_records(self):
        from exporter.iobroker_names import load_object_names
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"objects.json"
            key="zigbee.4.00124B0000000042"
            p.write_text(json.dumps({"rows":[{"id":key,"value":{"type":"device","common":{"name":{"en":"Kitchen","de":"Küche"}}}}]}))
            self.assertEqual(load_object_names(p,"fr"),{("zigbee.4","00124b0000000042"):"Kitchen"})

if __name__=="__main__":
    unittest.main()
