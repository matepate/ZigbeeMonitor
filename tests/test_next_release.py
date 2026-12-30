"""Synthetic EK and inventory regression tests; not a substitute for PCAP validation."""
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import time
import unittest

from fastapi.testclient import TestClient
from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.battery_decoders import DecoderRegistry, validate_definitions, xiaomi_tagged, xiaomi_struct, tuya_values
from backend.device_monitor import read_activity, validate_device_rules
from backend.battery_history import history
from backend.battery_analytics import analyze
from backend.retention import prune_database
from backend.alerts import activity_measurements, validate_config
from backend.api import create_app

EPID="00124b0000000001"
IEEE="00158d0000000011"
STABLE=EPID+":"+IEEE
KEY=EPID+":1234:1111"
META={"manufacturer":"LUMI","model_id":"lumi.weather"}
POWER="zbee_zcl_general.power_config.attr."


def frame(cluster=1,**extra):
    return {"zbee_aps.cluster":cluster,"zbee_zcl.type":0,"zbee_zcl.cmd.id":10,
            "zbee_zcl.dir":True,**extra}


def definition(**kw):
    d=dict(name="weather",kind="xiaomi_tagged",manufacturer="LUMI",model_id="lumi.weather",
           cluster=0,attribute=0xff01,field="zbee_zcl.attr.ostr",tag=1,
           output="battery_voltage_mv",raw_min=1500,raw_max=4500)
    d.update(kw)
    return d


def registry(*defs):
    return DecoderRegistry(validate_definitions({"schema_version":1,"definitions":list(defs)}))


class Decoders(unittest.TestCase):
    def test_standard_unknown_and_ias(self):
        r=DecoderRegistry()
        out=r.decode(frame(**{POWER+"batt_percentage":200,POWER+"batt_voltage":30}))
        self.assertEqual(out[0]["battery_pct"],100)
        self.assertEqual(out[1]["battery_voltage_mv"],3000)
        self.assertIsNone(r.decode(frame(**{POWER+"batt_percentage":255}))[0]["battery_pct"])
        for status in (0,8,9):
            e=r.decode(frame(0x500,**{"zbee_zcl_ias_zone_zbee_zcl_ias_zone_attr_id":"0x0002",
                "zbee_zcl_ias_zone_zbee_zcl_ias_zone_status":status}))[0]
            self.assertEqual(e["battery_low"],bool(status&8))
        notify=frame(0x500,**{"zbee_zcl.type":1,"zbee_zcl_ias.zone.cmd.srv_tx.id":0,"zbee_zcl_ias.zone.status":8})
        self.assertEqual(r.decode(notify)[0]["source_command"],0)

    def test_xiaomi_exact_fingerprint_malformed_and_ambiguous(self):
        r=registry(definition())
        f=frame(0,**{"zbee_zcl_general.basic.attr_id":"0xff01","zbee_zcl.attr.ostr":"01:21:b8:0b:03:28:10"})
        self.assertEqual(r.decode(f,META)[0]["battery_voltage_mv"],3000)
        self.assertEqual(r.decode(f,{"manufacturer":"LUMI","model_id":"other"}),[])
        self.assertEqual(r.decode(f,None),[])
        self.assertEqual(r.decode({**f,"zbee_zcl.attr.ostr":"01:21:b8"},META),[])
        self.assertEqual(r.decode({**f,"zbee_zcl_general.basic.attr_id":[0xff01,5]},META),[])
        self.assertEqual(r.decode({**f,"zbee_sec.encrypted_payload":"00"},META),[])
        self.assertEqual(xiaomi_tagged(bytes.fromhex("0121b80b0121b80b")),None)
        self.assertEqual(xiaomi_struct(bytes.fromhex("0200100121b80b")),3000)
        self.assertIsNone(xiaomi_struct(bytes.fromhex("0200100121b8")))

    def test_fcc0_ff02(self):
        for kind,cluster,attr,blob in (("xiaomi_tagged",0xfcc0,0xf7,"0121b80b"),
                                      ("xiaomi_struct",0,0xff02,"0200100121b80b")):
            r=registry(definition(kind=kind,cluster=cluster,attribute=attr))
            f=frame(cluster,**{"zbee_zcl.attr.id":attr,"zbee_zcl.attr.ostr":blob})
            self.assertEqual(r.decode(f,META)[0]["battery_voltage_mv"],3000)

    def test_tuya_fingerprint_and_state(self):
        d=definition(name="dp4",kind="tuya",manufacturer="_TZE200_test",model_id="TS0601",
            cluster=0xef00,field="data.data",datapoint=4,dp_type=2,commands=[2],output="battery_pct",raw_min=0,raw_max=100)
        r=registry(d)
        f=frame(0xef00,**{"zbee_zcl.type":1,"zbee_zcl.cs.cmd.id":2,"data.data":"00010402000400000051"})
        f.pop("zbee_zcl.cmd.id")  # cluster-specific commands have their own ID
        meta={"manufacturer":"_TZE200_test","model_id":"TS0601"}
        self.assertEqual(r.decode(f,meta)[0]["battery_pct"],81)
        self.assertEqual(r.decode(f,{"manufacturer":"_TZE200_other","model_id":"TS0601"}),[])
        self.assertIsNone(tuya_values(bytes.fromhex("000104020004000000")))
        e=definition(name="state",kind="tuya",manufacturer="_TZE200_test",model_id="TS0601",cluster=0xef00,
                field="data.data",datapoint=7,dp_type=4,commands=[2],output="battery_state",enum={"0":"low","1":"normal"},raw_min=0,raw_max=2)
        self.assertEqual(registry(e).decode({**f,"data.data":"00010704000100"},meta)[0]["battery_state"],"low")

    def test_scale_and_voltage_curve(self):
        rule=dict(name="ikea",kind="standard_scale",manufacturer="IKEA",model_id="remote",software_build_id="2.2.010",
            cluster=1,attribute=33,output="battery_pct",scale=1,raw_max=100)
        r=registry(rule)
        f=frame(**{POWER+"batt_percentage":80})
        self.assertEqual(r.decode(f,{"manufacturer":"IKEA","model_id":"remote","software_build_id":"2.2.010"})[0]["battery_pct"],80)
        self.assertEqual(r.decode(f,{"manufacturer":"IKEA","model_id":"remote","software_build_id":"3.0.0"})[0]["battery_pct"],40)
        r=registry(definition(voltage_curve=[[2800,0],[3200,100]]))
        events=r.decode(frame(0,**{"zbee_zcl.attr.id":0xff01,"zbee_zcl.attr.ostr":"0121b80b"}),META)
        self.assertEqual({e["percentage_source"] for e in events if "battery_pct" in e},{"estimated"})
        self.assertEqual(next(e["battery_pct"] for e in events if "battery_pct" in e),50)
        self.assertEqual(next(e["battery_voltage_mv"] for e in events if "battery_voltage_mv" in e),3000)

    def test_reject_invalid_configs(self):
        for d in (definition(manufacturer=""),definition(scale=0),definition(voltage_curve=[[3000,70],[2800,20]]),
                  definition(kind="standard_scale"),definition(kind="tuya")):
            with self.assertRaises(ValueError):
                registry(d)
        with self.assertRaises(ValueError):
            registry(definition(),definition())


class PersistentTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base=Path(td.name);self.path=self.base/"capture.db";self.map=self.base/"devices.tsv"
        self.now=time.time()
        self.inventory()
        self.start()
        self.addCleanup(lambda:self.store.close())

    def inventory(self,nwk="1111",ieee=IEEE):
        self.map.write_text(f"{EPID}\t1234\t{nwk}\tSensor\n")
        Path(str(self.map)+".types.tsv").write_text(f"{EPID}\t1234\t{nwk}\tend_device\n")
        Path(str(self.map)+".power.tsv").write_text(f"{EPID}\t1234\t{nwk}\tbattery\n")
        Path(str(self.map)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":[
            dict(name="Sensor",extpanid=EPID,pan_id="1234",nwk=nwk,ieee=ieee,**META)]}))

    def start(self):
        self.resolver=DeviceResolver(self.map)
        self.store=StatsStore(self.path,11,None,self.map,self.resolver,recover_abandoned=True)
        self.store.db.execute("UPDATE capture_sessions SET activity_observed_since=?,heartbeat_at=? WHERE id=?",
                              (self.now-20*86400,self.now,self.store.session_id))
        self.store.db.commit()

    def packet(self,ts,nwk=0x1111,cluster=1,raw=None,voltage=None,**extra):
        data=frame(cluster,**{"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":0x1234,
                "wpan.src16":nwk,"wpan.dst16":0,"wpan.fcs_ok":True,"zbee_nwk.src":nwk,"zbee_nwk.dst":0})
        if raw is not None:data[POWER+"batt_percentage"]=raw
        if voltage is not None:data[POWER+"batt_voltage"]=voltage
        data.update(extra)
        p=normalize_packet({"layers":data},11,self.resolver)
        self.store.add(p,self.resolver.resolve_packet(p))
        self.store.db.commit()

    def row(self,**rules):
        view=read_activity(self.path,validate_device_rules(rules),self.now)
        return view["devices"][0]

    def test_exporter_metadata_and_network_scope(self):
        db=self.base/"shepherd.db"
        db.write_text(json.dumps({"ieeeAddr":"0x"+IEEE,"nwkAddr":0x1111,"type":"EndDevice","manufName":"LUMI",
            "modelId":"lumi.weather","softwareBuildID":"1.0.4","powerSource":"Battery","batteryType":"CR2032"})+"\n")
        backup=self.base/"nvbackup.json"
        backup.write_text(json.dumps({"pan_id":"1234","extended_pan_id":EPID}))
        out=self.base/"export.tsv"
        root=Path(__file__).resolve().parents[1]
        subprocess.run([sys.executable,str(root/"exporter/export_zigbee_epid.py"),"--network","zigbee.0",str(db),str(backup),
                        "--output",str(out)],check=True,capture_output=True)
        meta=DeviceResolver(out).metadata[(EPID,0x1234,0x1111)]
        self.assertEqual(meta["stable_key"],STABLE)
        self.assertEqual(meta["software_build_id"],"1.0.4")
        self.assertEqual(meta["battery_type"],"CR2032")
        self.assertIsNone(meta["firmware"])
        # Another network can have the same IEEE and NWK without sharing state.
        other="00124b0000000002"
        with self.map.open("a") as f:f.write(f"{other}\t1235\t1111\tOther\n")
        path=Path(str(self.map)+".metadata.json")
        raw=json.loads(path.read_text())
        raw["devices"].append(dict(name="Other",extpanid=other,pan_id="1235",nwk="1111",ieee=IEEE,**META))
        path.write_text(json.dumps(raw))
        self.store.close();self.start()
        self.packet(self.now-120,raw=160)
        self.packet(self.now-100,raw=20,**{"wpan.dst_pan":0x1235})
        rows=read_activity(self.path,validate_device_rules({}),self.now)["devices"]
        self.assertEqual({r["stable_key"]:r["battery_pct"] for r in rows},{STABLE:80,other+":"+IEEE:10})

    def test_report_value_change_and_restart_after_rejoin(self):
        t=self.now-1000
        self.packet(t,raw=160,voltage=30)
        self.packet(t+10,raw=160)
        self.assertEqual(self.row()["last_battery_change"],t)
        self.assertEqual(self.row()["last_battery_report"],t+10)
        self.packet(t+20,voltage=29)
        self.assertEqual(self.row()["battery_pct"],80)
        self.assertEqual(self.row()["last_battery_change"],t+20)
        self.store.close()
        self.inventory("2222")
        self.start()
        self.assertEqual(self.row()["stable_key"],STABLE)
        self.assertEqual(self.row()["battery_pct"],80)
        self.packet(t+30,nwk=0x2222,raw=120)
        events=history(self.store.db,STABLE,None)
        self.assertEqual(len(events),5)
        self.assertEqual(events[-1]["battery_pct"],60)

    def test_identity_conflict_and_reuse(self):
        self.packet(self.now-200,raw=160)
        self.packet(self.now-100,raw=10,**{"zbee_nwk.src64":"00158d0000000099"})
        self.assertEqual(self.row()["battery_pct"],80)
        self.store.close();self.inventory(ieee="00158d0000000099");self.start()
        self.assertIsNone(self.row()["battery_pct"])

    def test_learning_and_capture_gap(self):
        for i in range(16):
            self.packet(self.now-15*86400+i*86400-60,raw=160)
        r=self.row()
        self.assertEqual(r["battery_learning"]["status"],"learned")
        self.assertEqual(r["battery_learning"]["median_seconds"],86400)
        n=r["battery_learning"]["count"]
        self.store.close();self.start()
        self.packet(self.now-30,raw=156)
        self.assertEqual(self.row()["battery_learning"]["count"],n)
        self.assertEqual(self.row()["transmission_learning"]["status"],"learned")

    def test_decryption_failure_and_duplicates(self):
        self.packet(self.now-90,raw=140,**{"wpan.seq_no":11,"wpan.fcs":"0x12ab"})
        self.packet(self.now-89.5,raw=140,**{"wpan.seq_no":11,"wpan.fcs":"0x12ab"})
        self.packet(self.now-60,**{"zbee_sec.encrypted_payload":"00"})
        self.packet(self.now-30,raw=140)
        r=self.row()
        self.assertEqual(r["last_decode_failure"],self.now-60)
        self.assertEqual(r["battery_learning"]["count"],0)
        self.assertEqual(len(history(self.store.db,STABLE,None)),2)

    def test_ias_alert_history_api_and_retention(self):
        self.packet(self.now-100,cluster=0x500,**{"zbee_zcl.type":1,"zbee_zcl_ias.zone.cmd.srv_tx.id":0,"zbee_zcl_ias.zone.status":8})
        r=self.row()
        self.assertEqual(r["battery_low"],1)
        cfg=validate_config({})
        snap={"window_start":self.now-60,"window_end":self.now,"session":{"id":self.store.session_id,"channel":11},
              "activity":{"devices":[r],"status":"monitoring","as_of":self.now}}
        m=activity_measurements(snap,cfg)
        self.assertEqual(m[f"device|{KEY}|ias_battery_low"]["value"],1)
        app=create_app(self.path,enable_alert_monitor=False)
        with TestClient(app) as client:
            response=client.get("/api/battery-history",params={"device_key":STABLE})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()["events"][0]["battery_low"],1)
        prune_database(self.store.db,{"max_age_days":1,"max_rows":0,"max_size_mib":0},now=self.now+2*86400)
        self.assertEqual(history(self.store.db,STABLE,None),[])
        self.assertEqual(self.row()["battery_low"],1)

    def test_battery_history_relative_window_and_limit(self):
        self.packet(self.now-2*86400,raw=160)
        self.packet(self.now-600,raw=140)
        self.packet(self.now-300,raw=120)
        with TestClient(create_app(self.path,enable_alert_monitor=False)) as client:
            params={"device_key":STABLE,"window_seconds":86400}
            r=client.get("/api/battery-history",params=params).json()
            self.assertEqual([e["battery_pct"] for e in r["events"]],[70,60])
            self.assertFalse(r["truncated"])
            r=client.get("/api/battery-history",params={**params,"limit":1}).json()
            self.assertEqual([e["battery_pct"] for e in r["events"]],[60])
            self.assertTrue(r["truncated"])
            self.assertEqual(len(client.get("/api/battery-history",params={"device_key":STABLE}).json()["events"]),3)
            self.assertEqual(client.get("/api/battery-history",params={**params,"window_seconds":2592001}).status_code,422)

    def test_analytics_and_replacement(self):
        for i in range(9):
            self.packet(self.now-(8-i)*86400-10,raw=160-i*4)
        a=analyze(self.store.db,STABLE,KEY,self.store.session_id,self.now)
        self.assertEqual(a["discharge_pct_per_day"],2)
        self.assertIsNotNone(a["remaining_days"])
        self.packet(self.now-1,raw=200)
        a=analyze(self.store.db,STABLE,KEY,self.store.session_id,self.now)
        self.assertEqual(a["replacement_at"],self.now-1)
        self.assertIsNone(a["remaining_days"])

if __name__=="__main__":
    unittest.main()
