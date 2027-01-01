"""Passive foreign inventory, identity evidence and old-schema compatibility."""
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import create_app
from backend.foreign_devices import ManufacturerDB, foreign_devices

EUI="0011223344556677"
PAN=0x4567
OWN=0x1234

class ForeignTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.map=self.root/"devices.tsv"
        self.map.write_text("0000000000000001\t1234\t0000\tCoordinator\n")
        self.resolver=DeviceResolver(self.map)
        self.path=self.root/"capture.sqlite3"
        self.manuf=self.root/"manuf"
        self.manuf.write_text("00:11:22\tGeneric\tGeneric assignee\n00:11:22:30:00:00/28\tSpecific\tMore specific assignee\n00:11:22:33:40:00/36\tLongest\tLongest assignee\n")
        self.store=StatsStore(self.path,11,None,self.map,self.resolver)
        self.addCleanup(self.close)
        self.sid=self.store.session_id
        self.t=time.time()-100
        self.store.db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?",(self.t-100,self.sid))
    def close(self):
        if self.store is not None:
            self.store.close()
            self.store=None
    def add(self,extra=None,pan=PAN,src=0x1111,mac=0x1111,**kw):
        fields={"frame.time_epoch":self.t,"frame.number":1,"frame.len":80,"frame.cap_len":80,
                "frame.protocols":"wpan:zbee_nwk","wpan.src_pan":pan,"wpan.dst_pan":pan,
                "wpan.src16":mac,"wpan.dst16":0,"zbee_nwk.src":src,"zbee_nwk.dst":0,
                "wpan.lqi":155,"wpan.fcs_ok":True,"zbee_nwk.security":False}
        fields.update(extra or {});fields.update(kw)
        self.t+=.1
        p=normalize_packet({"layers":fields},11,self.resolver)
        self.store.add(p,self.resolver.resolve_packet(p))
        return p
    def basic(self,**changes):
        f={"frame.protocols":"wpan:zbee_nwk:zbee_aps:zbee_zcl","zbee_aps.cluster":0,
           "zbee_zcl.type":0,"zbee_zcl.dir":True,"zbee_zcl.cmd.id":1,
           "zbee_zcl_general.basic.attr_id":[0,4,5],"zbee_zcl.attr.data.type":[0x20,0x42,0x42],
           "zbee_zcl.attr.status":[0,0,0],"zbee_zcl.attr.str":["Demo manufacturer","Demo model"],
           "zbee_nwk.src64":EUI}
        f.update(changes)
        return f
    def result(self,**kwargs):
        self.store.flush()
        self.store.db.row_factory=sqlite3.Row
        return foreign_devices(self.store.db,3600,11,now=time.time(),manufacturers_path=self.manuf,**kwargs)
    def test_metadata_and_validity_and_search(self):
        p=self.add(self.basic())
        self.assertEqual(p["foreign_manufacturer"],"Demo manufacturer")
        self.assertEqual(p["foreign_model"],"Demo model")
        self.add({"zbee_nwk.src64":EUI},mac=0x2222) # relay, LQI not attributed
        self.add({"frame.protocols":"wpan:zbee_beacon","wpan.frame_type":0,"zbee_beacon.ext_panid":"abcdef0123456789"},src=None,mac=0)
        self.add(self.basic(),pan=OWN)
        self.add({"wpan.fcs_ok":False})
        self.add({"frame.cap_len":20})
        self.add(src=0xffff,mac=0xffff)
        self.add(src=None,mac=None)
        r=self.result()
        self.assertEqual((r["total_devices"],r["source_frames"]),(2,3))
        row=r["devices"][0]
        self.assertEqual((row["address"],row["ieee"],row["manufacturer"],row["model"]),(0x1111,EUI,"Demo manufacturer","Demo model"))
        self.assertEqual(row["oui_vendor"]["name"],"Longest assignee")
        self.assertEqual(row["mean_direct_lqi"],155)
        self.assertEqual(row["direct_lqi_samples"],1)
        self.assertEqual(row["advertised_extpanid"],"abcdef0123456789")
        self.assertEqual(self.result(search="longest")["total_devices"],1)
        self.assertEqual(self.result(pan_id=0x8888)["total_devices"],0)
        self.assertEqual(len(self.result(limit=1)["devices"]),1)
    def test_wrong_direction_failed_status_and_ambiguous_values(self):
        for changes in ({"zbee_zcl.dir":False},{"zbee_zcl.attr.status":[0,1,0]},
                        {"zbee_zcl.attr.str":["only one"]},{"zbee_nwk.security":True},
                        {"zbee_zcl_general.basic.attr_id":[0,4,4]}):
            p=self.add(self.basic(**changes))
            self.assertNotIn("foreign_manufacturer",p)
        self.assertIsNone(self.result()["devices"][0]["manufacturer"])
    def test_eui_only_and_relay_and_nonce(self):
        self.add({"wpan.src64":EUI},src=None,mac=None)
        self.add({"wpan.src64":"001122aabbccddee"},src=0x2222,mac=0x3333)
        self.add({"zbee_nwk.security":True,"zbee.sec.ext_nonce":True,"zbee.sec.src64":EUI},src=0x4444,mac=0x4444)
        self.add({"zbee_nwk.security":True,"zbee.sec.ext_nonce":True,"zbee.sec.src64":EUI},src=0x5555,mac=0x3333)
        rows=self.result()["devices"]
        byaddr={r["address"]:r for r in rows}
        self.assertEqual(byaddr[None]["ieee"],EUI)
        self.assertIsNone(byaddr[0x2222]["ieee"])
        self.assertEqual(byaddr[0x4444]["ieee_evidence"],["direct_security_nonce"])
        self.assertIsNone(byaddr[0x5555]["ieee"])
        self.assertEqual(len(rows),4)
    def test_conflict_and_reused_pan(self):
        self.add(self.basic())
        self.add({"zbee_nwk.src64":"0011223344556688"})
        r=self.result()["devices"][0]
        self.assertEqual(r["identity_status"],"conflicting")
        self.assertIsNone(r["ieee"]);self.assertIsNone(r["manufacturer"]);self.assertIsNone(r["oui_vendor"])
        # Multiple advertised EPIDs: same PAN scope is not a reliable device identity.
        for epid in ("1111111111111111","2222222222222222"):
            self.add({"frame.protocols":"wpan:zbee_beacon","wpan.frame_type":0,"zbee_beacon.ext_panid":epid},src=None,mac=0)
        self.assertTrue(all(r["extpanid_conflict"] for r in self.result()["devices"]))
    def test_cross_session_no_merge_and_old_schema(self):
        self.add(self.basic())
        self.close()
        self.store=StatsStore(self.path,11,None,self.map,self.resolver)
        self.store.db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?",(self.t-100,self.store.session_id))
        self.add(self.basic())
        rows=self.result()["devices"]
        self.assertEqual(len(rows),2)
        self.assertNotEqual(rows[0]["device_key"],rows[1]["device_key"])
        # API can read previously stored packet tables without migration.
        for column in ("foreign_src_ieee","foreign_ieee_evidence","foreign_manufacturer","foreign_model","foreign_beacon_epid"):
            self.store.db.execute("ALTER TABLE packets DROP COLUMN "+column)
        r=self.result()
        self.assertFalse(r["ieee_metadata_available"])
        self.assertEqual(r["total_devices"],2)
        self.assertTrue(all(x["ieee"] is None for x in r["devices"]))
    def test_vendor_longest_prefix_and_local_addresses(self):
        db=ManufacturerDB(self.manuf)
        self.assertEqual(db.status,"loaded")
        self.assertEqual(db.lookup(EUI)["name"],"Longest assignee")
        self.assertEqual(db.lookup("0011223a00000000")["name"],"More specific assignee")
        self.assertEqual(db.lookup("0011220000000001")["name"],"Generic assignee")
        self.assertIsNone(db.lookup("0211223344556677"))
        self.assertIsNone(db.lookup(None))
        self.assertEqual(ManufacturerDB(self.root/"missing").status,"not_configured")
    def test_retention_and_pan_isolation(self):
        self.add(self.basic(),pan=PAN)
        self.t+=20
        self.add(self.basic(),pan=PAN+1)
        self.add(src=0x1111,mac=0x1111,pan=PAN)
        self.assertEqual(self.result()["total_devices"],2)
        self.store.db.execute("UPDATE capture_sessions SET retained_from=? WHERE id=?",(self.t-1,self.sid))
        r=self.result()
        self.assertEqual(r["source_frames"],2)
        self.assertEqual(r["total_devices"],2)
        self.assertIsNone(self.result(pan_id=PAN)["devices"][0]["ieee"])
        self.assertEqual(self.result(search="0x4568")["total_devices"],1)
        self.assertEqual(self.result(search="00:11:22:33:44:55:66:77")["total_devices"],1)

    def test_api(self):
        self.add(self.basic())
        self.store.flush()
        with TestClient(create_app(self.path,enable_alert_monitor=False,manufacturers_path=self.manuf)) as client:
            response=client.get("/api/foreign-devices?channel=11&window_seconds=3600")
            self.assertEqual(response.status_code,200,response.text)
            self.assertEqual(response.json()["devices"][0]["manufacturer"],"Demo manufacturer")
            self.assertEqual(client.get("/api/foreign-devices?channel=2").status_code,422)
            self.assertEqual(client.get("/api/foreign-devices?window_seconds=1").status_code,422)
            self.assertEqual(client.get("/api/devices").json(),[]) # no foreign fake stable key

if __name__=="__main__":
    unittest.main()
