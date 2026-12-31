"""3RDS17BZ: upstream numeric mapping; IAS-only user evidence.

The EK shapes below are synthetic regressions matching the supplied
decoded fields, not reconstructions of the actual PCAP.
"""
import json
from pathlib import Path
import tempfile
import time
import unittest

from backend.analyzer import DeviceResolver,StatsStore,normalize_packet
from backend.battery_decoders import DecoderRegistry,load_definitions,matches
from backend.battery_history import history
from backend.device_monitor import read_activity,validate_device_rules
from exporter.export_zigbee_epid import device_metadata
from tests.test_next_release import frame,POWER

ROOT=Path(__file__).resolve().parents[1]
RULES=load_definitions(ROOT/"config/battery_decoders.json")
REG=DecoderRegistry(RULES)
LEGACY_MFG="ThridReality Inc."
MFG="Third Reality, Inc"
MODEL="3RDS17BZ"
META={"manufacturer":MFG,"model_id":MODEL,"firmware":None,"software_build_id":None}
LEGACY_NAME="third-reality-3rds17bz-standard-battery"
NAME=LEGACY_NAME+"-third-reality-inc"
EPID="656ea33c5df184ea"
IEEE="b40e060fffe9766c"
KEY=EPID+":"+IEEE


def zone(low=False):
    return {"zbee_aps.cluster":0x500,"zbee_zcl.type":1,"zbee_zcl.dir":True,
            "zbee_zcl_ias.zone.cmd.srv_tx.id":0,"zbee_zcl_ias.zone.status":8 if low else 0,
            "zbee_zcl_ias.zone.status.battery":low}


class ThirdRealityTests(unittest.TestCase):
    def test_exact_exported_and_legacy_fingerprints(self):
        for config in ("battery_decoders.json","battery_decoders.example.json"):
            rules=load_definitions(ROOT/"config"/config)
            for manufacturer,expected in ((MFG,NAME),(LEGACY_MFG,LEGACY_NAME)):
                with self.subTest(config=config,manufacturer=manufacturer):
                    meta={**META,"manufacturer":manufacturer}
                    selected=[r for r in rules if matches(r,meta)]
                    self.assertEqual([r["name"] for r in selected],[expected])
                    events=DecoderRegistry(selected).decode(frame(**{POWER+"batt_percentage":160,POWER+"batt_voltage":30}),meta)
                    self.assertEqual(len(events),2)
                    self.assertEqual(next(e for e in events if "battery_pct" in e)["decoder"],expected)
                    self.assertEqual(next(e for e in events if "battery_pct" in e)["battery_pct"],80)
                    self.assertEqual(next(e for e in events if "battery_voltage_mv" in e)["battery_voltage_mv"],3000)
            for meta in ({**META,"manufacturer":"Third Reality, Inc."},{**META,"manufacturer":"Other"},{**META,"model_id":"Other"}):
                self.assertFalse(any(matches(r,meta) for r in rules))
        # The alias is a model-specific rule, not a new battery encoding.
        legacy_meta={**META,"manufacturer":LEGACY_MFG}
        self.assertEqual(REG.decode(frame(**{POWER+"batt_percentage":160}),legacy_meta)[0]["decoder"],LEGACY_NAME)
        self.assertEqual(REG.decode(zone(False),legacy_meta),REG.decode(zone(False),META))

    def test_numeric_report_read_response_bounds_and_generic_voltage(self):
        for command in (1,10):
            for raw,pct in ((0,0),(1,.5),(160,80),(200,100),(201,None),(254,None),(255,None)):
                with self.subTest(command=command,raw=raw):
                    events=REG.decode(frame(**{"zbee_zcl.cmd.id":command,POWER+"batt_percentage":raw,POWER+"batt_voltage":30}),META)
                    percent=next(e for e in events if "battery_pct" in e)
                    volts=next(e for e in events if "battery_voltage_mv" in e)
                    self.assertEqual((percent["decoder"],percent["battery_pct"],percent["verification_level"]),(NAME,pct,"upstream_verified"))
                    self.assertEqual((volts["decoder"],volts["battery_voltage_mv"]),("standard_zcl",3000))
                    self.assertEqual(len(events),2)
        self.assertEqual(REG.decode(frame(**{"zbee_zcl.cmd.id":0,POWER+"batt_percentage":160}),META),[])
        self.assertEqual(REG.decode(frame(**{"zbee_zcl.cmd.id":1,"zbee_zcl.attr.status":0x86,POWER+"batt_percentage":160}),META),[])
        self.assertEqual(REG.decode(frame(**{POWER+"batt_percentage":160}),{"manufacturer":"Other","model_id":MODEL})[0]["decoder"],"standard_zcl")
        self.assertEqual(REG.decode(frame(**{POWER+"batt_percentage":160}),{"manufacturer":MFG,"model_id":"Other"})[0]["decoder"],"standard_zcl")

    def test_capture_ias_clear_and_low_flag_are_not_percentage(self):
        for is_low in (False,True):
            e=REG.decode(zone(is_low),META)
            self.assertEqual(len(e),1)
            self.assertEqual(e[0]["decoder"],"ias_zone")
            self.assertIs(e[0]["battery_low"],is_low)
            self.assertEqual(e[0]["source_command"],0)
            self.assertNotIn("battery_pct",e[0])
            self.assertNotIn("battery_voltage_mv",e[0])
            self.assertEqual(e[0]["verification_level"],"upstream_verified")
        self.assertEqual(REG.decode({**zone(False),"zbee_zcl_ias.zone.status":8},META),[])

    def test_persistent_flag_keeps_unknown_or_previous_numeric_reading_and_power_fix(self):
        now=time.time()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);mapping=root/"devices.tsv";path=root/"capture.db"
            mapping.write_text(f"{EPID}\t1b14\tc7ad\tSensor\n")
            Path(str(mapping)+".types.tsv").write_text(f"{EPID}\t1b14\tc7ad\tend_device\n")
            Path(str(mapping)+".power.tsv").write_text(f"{EPID}\t1b14\tc7ad\tmains\n")
            Path(str(mapping)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":[dict(extpanid=EPID,pan_id="1b14",nwk="c7ad",ieee=IEEE,name="Sensor",power_source="Mains",**META)]}))
            resolver=DeviceResolver(mapping)
            self.assertEqual([r["name"] for r in RULES if matches(r,next(iter(resolver.metadata.values())))],[NAME])
            store=StatsStore(path,11,None,mapping,resolver,recover_abandoned=True)
            try:
                def put(fields,ts):
                    p=normalize_packet({"layers":{**fields,"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":0x1b14,"wpan.src16":0xc7ad,"wpan.dst16":0,"wpan.fcs_ok":True,"zbee_nwk.src":0xc7ad,"zbee_nwk.dst":0}},11,resolver,REG)
                    store.add(p,resolver.resolve_packet(p));store.db.commit()
                def row():
                    return read_activity(path,validate_device_rules({}),now)["devices"][0]
                put(zone(False),now-60)
                self.assertEqual(row()["battery_low"],0)
                self.assertIsNone(row()["battery_pct"])
                self.assertIsNone(row()["battery_voltage_v"])
                self.assertTrue(row()["battery_powered"])
                self.assertEqual(row()["battery_status"],"unknown")
                put(frame(**{POWER+"batt_percentage":160,POWER+"batt_voltage":30}),now-50)
                put(zone(False),now-40)
                self.assertEqual(row()["battery_pct"],80)
                self.assertEqual(row()["battery_pct_at"],now-50)
                self.assertEqual(row()["battery_voltage_v"],3)
                self.assertEqual(row()["last_battery_report"],now-40)
                put(zone(True),now-30)
                self.assertEqual(row()["battery_status"],"low")
                self.assertEqual(row()["battery_pct"],80)
                self.assertEqual(len(history(store.db,KEY,None)),5)
            finally:store.close()
        self.assertEqual(device_metadata({"modelId":MODEL,"manufName":MFG,"powerSource":"Mains"},EPID,0x1b14,0xc7ad,IEEE,"zigbee.0",None,"Sensor")["power_source"],"Battery")

if __name__=="__main__":
    unittest.main()
