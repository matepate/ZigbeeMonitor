"""Synthetic EF00 fixtures for upstream mappings; no RF-capture claims."""
import json
from pathlib import Path
import tempfile
import time
import unittest

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.battery_decoders import DecoderRegistry, load_definitions, validate_definitions
from backend.battery_history import history
from backend.device_monitor import read_activity, validate_device_rules
from backend.alerts import activity_measurements, validate_config

ROOT=Path(__file__).resolve().parents[1]
DEFS=load_definitions(ROOT/"config/battery_decoders.json")
TUYA=[r for r in DEFS if r["kind"]=="tuya"]
REGISTRY=DecoderRegistry(DEFS)

def dp(identifier,raw,kind=2):
    b=raw.to_bytes({1:1,2:4,4:1}[kind],"big")
    return bytes([identifier,kind])+len(b).to_bytes(2,"big")+b

def packet(body,command=2,*,raw=True,decoded=False,manufacturer=False):
    fc=0x1d if manufacturer else 0x19
    pdu=bytes([fc])+(bytes.fromhex("5f11") if manufacturer else b"")+bytes([0xa3,command])+body
    fields={"zbee_aps.cluster":"0xef00",
            "zbee_zcl.type":"0x01","zbee_zcl.dir":"True",
            "zbee_zcl.cs.cmd.id":command}
    if raw: fields["zbee_zcl_raw"]=pdu.hex()
    if decoded: fields["data.data"]=body.hex(":")
    return fields

def meta(r):
    return {"manufacturer":r["manufacturer"],"model_id":r["model_id"]}

class TuyaUpstream(unittest.TestCase):
    def test_every_enabled_definition(self):
        self.assertEqual(len(TUYA),79)
        self.assertEqual(len({(r["manufacturer"],r["model_id"]) for r in TUYA}),75)
        self.assertTrue(REGISTRY.requires_raw_ek)
        self.assertEqual([r for r in load_definitions(ROOT/"config/battery_decoders.example.json") if r["kind"]=="tuya" and r["enabled"]],TUYA)
        for r in TUYA:
            with self.subTest(rule=r["name"]):
                self.assertEqual(r["verification_level"],"upstream_verified")
                self.assertFalse(r["experimental"])
                raw_value=73 if r["output"]=="battery_pct" else 0
                expected=73 if r["output"]=="battery_pct" else r["enum"]["0"]
                f=packet(b"\x00\x2a"+dp(r["datapoint"],raw_value,r["dp_type"]),decoded=True)
                events=REGISTRY.decode(f,meta(r))
                e=next(e for e in events if e["decoder"]==r["name"])
                self.assertEqual(e[r["output"]],expected)
                self.assertEqual(e["source_datapoint"],r["datapoint"])
                self.assertEqual(e["source_command"],2)
                self.assertEqual(e["verification_level"],"upstream_verified")
                self.assertFalse(e["experimental"])
                self.assertEqual(REGISTRY.decode(f,{**meta(r),"manufacturer":r["manufacturer"]+"_other"}),[])
                self.assertEqual(REGISTRY.decode(f,{**meta(r),"model_id":r["model_id"]+"_other"}),[])
                if r["output"]=="battery_pct":
                    self.assertEqual(e["percentage_source"],"reported")

    def test_same_model_different_dps(self):
        f=packet(b"\x00\x03"+dp(4,22)+dp(6,84)+dp(13,57)+dp(15,76))
        for manufacturer,expected in (("_TZE204_s139roas",22),("_TZE200_ybsqljjg",84),
                                      ("_TZE284_koxaopnk",57),("_TZE284_uqzwwjas",76)):
            with self.subTest(manufacturer=manufacturer):
                e=REGISTRY.decode(f,{"manufacturer":manufacturer,"model_id":"TS0601"})
                self.assertEqual(len(e),1)
                self.assertEqual(e[0]["battery_pct"],expected)
        self.assertEqual(REGISTRY.decode(f,{"manufacturer":"_TZE200_unknown","model_id":"TS0601"}),[])
        self.assertEqual(REGISTRY.decode(f,None),[])

    def test_direction_command_fields_and_lossless_bytes(self):
        m={"manufacturer":"_TZE200_ybsqljjg","model_id":"TS0601"}
        body=b"\x00\x2a"+dp(6,81)
        for c in (1,2,6):
            for raw,decoded in ((True,False),(False,True),(True,True)):
                for mc in (False,True):
                    f=packet(body,c,raw=raw,decoded=decoded,manufacturer=mc)
                    self.assertEqual(REGISTRY.decode(f,m)[0]["battery_pct"],81)
        f=packet(body,decoded=True)
        for patch in ({"zbee_zcl.dir":False},{"zbee_zcl.type":0},{"zbee_zcl.cmd.id":1},
                      {"zbee_zcl.cs.cmd.id":3},{"zbee_zcl.dir":[True,False]},
                      {"zbee_zcl_raw":"11"+f["zbee_zcl_raw"][2:]},
                      {"zbee_zcl_raw":"19a301"+body.hex()},
                      {"data.data":(b"\x00\x2a"+dp(6,7)).hex()},
                      {"zbee_sec.encrypted_payload":"deadbeef"},{"_ws.malformed":{}}):
            with self.subTest(patch=patch):
                self.assertEqual(REGISTRY.decode({**f,**patch},m),[])
        # Standard EK duplicated protocol names; raw bytes are never exposed in events.
        nested={"zbee_aps":{"zbee_aps_zbee_aps_cluster":"0xef00"},
                "zbee_zcl":{"zbee_zcl_zbee_zcl_type":"1","zbee_zcl_zbee_zcl_dir":"1",
                            "zbee_zcl_zbee_zcl_cs_cmd_id":"0x02"},
                "zbee_zcl_raw":f["zbee_zcl_raw"]}
        self.assertEqual(REGISTRY.decode(nested,m)[0]["battery_pct"],81)
        self.assertNotIn(f["zbee_zcl_raw"],json.dumps(REGISTRY.decode(f,m)))

    def test_reject_bad_dp_and_unknown_battery(self):
        m={"manufacturer":"_TZE200_ybsqljjg","model_id":"TS0601"}
        good=dp(6,81)
        for body in (good[:-1],good+good,good+b"\x02",dp(6,81,4),dp(6,101),dp(6,0xffffffff),
                     good+bytes.fromhex("0701000102"),good+bytes.fromhex("0702000101"),
                     good+bytes.fromhex("0709000101"),good+bytes.fromhex("070400020001")):
            with self.subTest(body=body.hex()):
                self.assertEqual(REGISTRY.decode(packet(b"\x00\x01"+body),m),[])
        # Real zero is a valid percentage, unknown data is not zero.
        self.assertEqual(REGISTRY.decode(packet(b"\x00\x01"+dp(6,0)),m)[0]["battery_pct"],0)
        # Standard ZCL remains unmodified for Tuya and unknown devices.
        standard={"zbee_aps.cluster":1,"zbee_zcl.cmd.id":10,"zbee_zcl.type":0,
                  "zbee_zcl.dir":True,"zbee_zcl_general.power_config.attr.batt_percentage":120}
        self.assertEqual(REGISTRY.decode(standard,m)[0]["battery_pct"],60)

    def test_enum_keeps_state_and_low_not_fake_percentage(self):
        m={"manufacturer":"_TZE284_0ints6wl","model_id":"TS0601"}
        for n,state in enumerate(("low","medium","high")):
            events=REGISTRY.decode(packet(b"\x00\x01"+dp(14,n,4)),m)
            self.assertEqual(len(events),2)
            self.assertEqual(next(e["battery_state"] for e in events if "battery_state" in e),state)
            self.assertEqual(next(e["battery_low"] for e in events if "battery_low" in e),n==0)
            self.assertTrue(all("battery_pct" not in e for e in events))
        self.assertEqual(REGISTRY.decode(packet(b"\x00\x01"+dp(14,255,4)),m),[])
        self.assertEqual(REGISTRY.decode(packet(b"\x00\x01"+dp(15,81)),m),[])

    def test_custom_voltage_with_firmware_guard(self):
        r=dict(TUYA[0],name="test-voltage-only",datapoint=101,output="battery_voltage_mv",
               raw_min=15,raw_max=45,scale=100,software_build_id="1.0.0",
               verification_level="experimental",experimental=True)
        registry=DecoderRegistry(validate_definitions({"schema_version":1,"definitions":[r]}))
        f=packet(b"\x00\x01"+dp(101,31))
        self.assertEqual(registry.decode(f,meta(r)),[])
        events=registry.decode(f,{**meta(r),"software_build_id":"1.0.0"})
        self.assertEqual(events[0]["battery_voltage_mv"],3100)
        self.assertNotIn("battery_pct",events[0])

    def test_normalization_storage_alert_and_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); devmap=base/"devices.tsv"; db=base/"capture.db"
            epid="00124b0000000001"; ieee="00158d0000000011"; key=epid+":"+ieee
            devmap.write_text(f"{epid}\t1234\t1111\tSmoke\n")
            Path(str(devmap)+".power.tsv").write_text(f"{epid}\t1234\t1111\tbattery\n")
            Path(str(devmap)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":[dict(
                name="Smoke",extpanid=epid,pan_id="1234",nwk="1111",ieee=ieee,
                manufacturer="_TZE200_0zaf1cr8",model_id="TS0601")]}))
            resolver=DeviceResolver(devmap)
            store=StatsStore(db,11,None,devmap,resolver,recover_abandoned=True)
            try:
                now=time.time()
                def ingest(body,ts,**extra):
                    f=packet(b"\x00\x01"+body)
                    f.update({"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":0x1234,
                              "wpan.src16":0x1111,"wpan.dst16":0,"wpan.fcs_ok":True,"zbee_nwk.src":0x1111,
                              "zbee_nwk.dst":0,**extra})
                    p=normalize_packet({"layers":f},11,resolver,REGISTRY)
                    store.add(p,resolver.resolve_packet(p))
                    store.db.commit()
                    return p
                ingest(dp(15,81)+dp(14,1,1),now-20)
                bad=ingest(dp(15,1),now-15,**{"wpan.fcs_ok":False})
                self.assertEqual(bad["battery_events"],[])
                cfg=validate_config({"device_monitoring":{}})
                def current(ts):
                    a=read_activity(db,validate_device_rules({}),ts)
                    row=a["devices"][0]
                    self.assertEqual(row["battery_pct"],81)
                    self.assertEqual(row["low_verification_level"],"upstream_verified")
                    snapshot=dict(window_start=ts-60,window_end=ts,session={"id":store.session_id,"channel":11},activity=a)
                    measurements=activity_measurements(snapshot,cfg)
                    alarm=next(x for x in measurements.values() if x["metric"]=="ias_battery_low")
                    self.assertEqual(alarm["verification_level"],"upstream_verified")
                    self.assertTrue(alarm["decoder"].startswith("tuya-"))
                    return row,alarm
                row,alarm=current(now)
                self.assertEqual(alarm["value"],1)
                self.assertEqual(row["battery_status"],"low")
                ingest(dp(14,0,1),now-5)
                row,alarm=current(now)
                self.assertEqual(alarm["value"],0)
                self.assertNotEqual(row["battery_status"],"low")
                events=history(store.db,key,None)
                self.assertEqual(len(events),3)
                self.assertTrue(all(e["source_cluster"]==0xef00 and e["source_command"]==2 for e in events))
                self.assertEqual({e["source_datapoint"] for e in events},{14,15})
            finally:
                store.close()

if __name__=="__main__":
    unittest.main()
