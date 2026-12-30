"""Model-specific IKEA battery scaling, based on upstream converter rules.

The packets in these tests are synthetic normalized EK. No personal PCAP or
hardware replay is implied. Source: zigbee-herdsman-converters src/devices/ikea.ts
and src/lib/ikea.ts (ikeaBattery).
"""
import json
from pathlib import Path
import tempfile
import time
import unittest

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.battery_analytics import analyze
from backend.battery_decoders import DecoderRegistry, load_definitions, validate_definitions
from backend.battery_history import IKEA_SCALING_MODELS, fill_verification, history
from backend.device_monitor import read_activity, validate_device_rules
from tests.test_ikea_verification import report, POWER

ROOT=Path(__file__).resolve().parents[1]
RULES=load_definitions(ROOT/"config/battery_decoders.json")
REGISTRY=DecoderRegistry(RULES)
MFG="IKEA of Sweden"
MODEL_BOUNDARIES={
    "TRADFRI motion sensor": ("tradfri-motion", "2.4.0"),
    "TRADFRI remote control": ("tradfri-remote", "2.4.0"),
    "Remote Control N2": ("styrbar-remote", "2.4.0"),
    "TRADFRI on/off switch": ("tradfri-on-off", "2.4.0"),
    "KNYCKLAN Open/Close remote": ("knycklan-remote", "2.4.0"),
    "TRADFRI SHORTCUT Button": ("tradfri-shortcut", "2.4.0"),
    "SYMFONISK Sound Controller": ("symfonisk-gen1", "2.4.0"),
    "TRADFRI open/close remote": ("tradfri-open-close", "2.4.0"),
    "FYRTUR block-out roller blind": ("fyrtur-blind", "2.4.0"),
    "KADRILJ roller blind": ("kadrilj-blind", "2.4.0"),
    "PRAKTLYSING cellular blind": ("praktlysing-blind", "2.4.0"),
    "TREDANSEN block-out cellul blind": ("tredansen-blind", "24.4.13"),
}
DIMMER="TRADFRI wireless dimmer"
STANDARD_MODELS=(
    "RODRET Dimmer", "RODRET wireless dimmer", "SOMRIG shortcut button",
    "SYMFONISK sound remote gen2", "VALLHORN Wireless Motion Sensor",
    "PARASOLL Door/Window Sensor", "BADRING Water Leakage Sensor", "09B9", "09BA",
)


def meta(model,build=None,manufacturer=MFG):
    return {"manufacturer":manufacturer,"model_id":model,"software_build_id":build}


def registry(*rules):
    return DecoderRegistry(validate_definitions({"schema_version":1,"definitions":list(rules)}))


class IKEAUpstreamMatrix(unittest.TestCase):
    def assert_percentage(self,frame,metadata,expected,name,level="upstream_verified",reg=REGISTRY):
        events=[e for e in reg.decode(frame,metadata) if "battery_pct" in e]
        self.assertEqual(len(events),1)
        e=events[0]
        self.assertEqual(e["battery_pct"],expected)
        self.assertEqual(e["decoder"],name)
        self.assertEqual(e["verification_level"],level)
        self.assertEqual(e["experimental"],level=="experimental")
        self.assertEqual(e.get("percentage_source"),None if expected is None else "reported")
        self.assertEqual((e["source_cluster"],e["source_attribute"]),(1,33))
        return e

    def test_exact_matrix_and_example_config(self):
        ikea=[r for r in RULES if r["manufacturer"]==MFG]
        self.assertEqual(len(ikea),25)
        self.assertTrue(all(r["enabled"] and r["verification_level"]=="upstream_verified" for r in ikea))
        self.assertEqual({r["model_id"] for r in ikea},set(MODEL_BOUNDARIES)|{DIMMER})
        self.assertEqual(set(IKEA_SCALING_MODELS),{r["model_id"] for r in ikea})
        for model,(slug,bound) in MODEL_BOUNDARIES.items():
            rules=[r for r in ikea if r["model_id"]==model]
            self.assertEqual(len(rules),2)
            self.assertEqual({(r.get("software_build_id_before"),r.get("software_build_id_min"),r["scale"])
                              for r in rules},{(bound,None,1),(None,bound,.5)})
        example=load_definitions(ROOT/"config/battery_decoders.example.json")
        self.assertEqual([r for r in example if r["enabled"]],RULES)

    def test_each_model_old_and_new_firmware_boundaries(self):
        for model,(slug,bound) in MODEL_BOUNDARIES.items():
            versions=(("24.4.12",True),("24.4.013",False),("24.4.14",False)) if bound=="24.4.13" else (
                ("2.0.022",True),("2.3.999",True),("2.4.000",False),("2.4.1",False),("24.4.5",False))
            for build,legacy in versions:
                name=f"ikea-{slug}-{'legacy' if legacy else 'standard'}-battery"
                for raw in (0,1,80,100,101,200,201,254,255):
                    expected=raw*(1 if legacy else .5) if raw<=(100 if legacy else 200) else None
                    with self.subTest(model=model,build=build,raw=raw):
                        self.assert_percentage(report(raw),meta(model,build),expected,name)

    def test_specific_tredansen_cutover_not_generalized_to_other_blinds(self):
        for raw in (80,100,200):
            self.assert_percentage(report(raw),meta("TREDANSEN block-out cellul blind","24.4.11"),
                                   raw if raw<=100 else None,"ikea-tredansen-blind-legacy-battery")
            for model,slug in (("FYRTUR block-out roller blind","fyrtur-blind"),
                               ("KADRILJ roller blind","kadrilj-blind"),
                               ("PRAKTLYSING cellular blind","praktlysing-blind")):
                self.assert_percentage(report(raw),meta(model,"24.4.11"),raw/2,
                                       f"ikea-{slug}-standard-battery")

    def test_unknown_build_is_explicitly_experimental(self):
        for model in MODEL_BOUNDARIES:
            for build in (None,"","unknown","2.4","2.4.0-beta","24040013","1.1.1.0-5.7.2.0"):
                with self.subTest(model=model,build=build):
                    self.assert_percentage(report(80),meta(model,build),40,"standard_zcl","experimental")
            self.assert_percentage(report(255),meta(model),None,"standard_zcl","experimental")

    def test_dimmer_firmware_independent_and_sentinels(self):
        name="ikea-tradfri-wireless-dimmer-battery"
        for build in (None,"2.3.028","2.4.0","24.4.5","other"):
            for raw in (0,70,100,101,200,255):
                with self.subTest(build=build,raw=raw):
                    self.assert_percentage(report(raw),meta(DIMMER,build),raw if raw<=100 else None,name)

    def test_modern_standard_devices_wrong_fingerprints_and_mains_devices(self):
        for model in (*STANDARD_MODELS,"TRADFRI control outlet","unknown device","TRADFRI SHORTCUT button","E1812"):
            for build in (None,"1.0.021","2.0.022","24.4.5"):
                self.assert_percentage(report(80),meta(model,build),40,"standard_zcl")
        for model in (*MODEL_BOUNDARIES,DIMMER):
            self.assert_percentage(report(80),meta(model,"2.3.079","Other manufacturer"),40,"standard_zcl")

    def test_standard_voltage_read_responses_and_packet_guards(self):
        for model in (*MODEL_BOUNDARIES,DIMMER):
            m=meta(model,"2.0.022")
            e=REGISTRY.decode(report(80,**{"zbee_zcl.cmd.id":1,"zbee_zcl.attr.status":0,POWER+"batt_voltage":30}),m)
            self.assertEqual([r["battery_pct"] for r in e if "battery_pct" in r],[80])
            self.assertEqual([r["battery_voltage_mv"] for r in e if "battery_voltage_mv" in r],[3000])
            self.assertTrue(all(r["verification_level"]=="upstream_verified" for r in e))
            for bad in ({"zbee_zcl.cmd.id":1,"zbee_zcl.attr.status":1},{"zbee_zcl.cmd.id":2},
                        {"zbee_zcl.dir":False},{"zbee_sec.encrypted_payload":"deadbeef"},{"_ws.malformed":{}}):
                self.assertEqual(REGISTRY.decode(report(80,**bad),m),[])
            e=REGISTRY.decode({"zbee_aps.cluster":1,"zbee_zcl.cmd.id":10,POWER+"batt_voltage":29},m)
            self.assertEqual([(r["decoder"],r["battery_voltage_mv"]) for r in e],[("standard_zcl",2900)])

    def test_firmware_independent_must_be_explicit_and_specific(self):
        base=next(r for r in RULES if r["model_id"]==DIMMER)
        for changes in ({"firmware_independent":False},{"firmware_independent":"true"},
                        {"software_build_id":"2.3.028"},{"software_build_id_min":"2.4.0"},
                        {"firmware":"123"},{"attribute":32},{"kind":"attribute"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                registry({**base,**changes})
        without_flag={k:v for k,v in base.items() if k!="firmware_independent"}
        with self.assertRaises(ValueError):
            registry(without_flag)
        exact=dict(without_flag,name="capture-override",software_build_id="2.3.028",
                   scale=.5,verification_level="capture_verified",raw_max=200)
        self.assert_percentage(report(80),meta(DIMMER,"2.3.028"),40,"capture-override",
                               "capture_verified",reg=registry(base,exact))
        self.assert_percentage(report(80),meta(DIMMER,"2.3.029"),80,base["name"],reg=registry(base,exact))
        self.assert_percentage(report(80),meta(DIMMER,"2.3.028"),40,"standard_zcl","experimental",
                               reg=registry(base,{**base,"name":"conflict","scale":.5}))

    def test_previous_generic_state_is_not_verified_by_default(self):
        for model in (*MODEL_BOUNDARIES,DIMMER):
            r={**meta(model),"battery_pct":40,"battery_pct_at":10,
               "percentage_decoder":"standard_zcl","percentage_verification_level":"upstream_verified",
               "voltage_decoder":"standard_zcl","battery_voltage_at":12,"voltage_verification_level":"upstream_verified"}
            fill_verification(r)
            self.assertEqual((r["battery_pct"],r["percentage_verification_level"],r["voltage_verification_level"]),
                             (40,"experimental","upstream_verified"))
            r["percentage_verification_level"]="capture_verified"
            fill_verification(r)
            self.assertEqual(r["percentage_verification_level"],"capture_verified")


class IKEABlindHistory(unittest.TestCase):
    def test_upgrade_preserves_old_value_but_downgrades_unverified_generic_history(self):
        epid,ieee="00124b0000000001","00158d0000000011"
        stable=epid+":"+ieee
        key=epid+":1234:1111"
        model="TREDANSEN block-out cellul blind"
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); device_map=root/"devices.tsv"; db=root/"capture.db"
            device_map.write_text(f"{epid}\t1234\t1111\tBlind\n")
            def open_store(build):
                Path(str(device_map)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":[
                    dict(name="Blind",extpanid=epid,pan_id="1234",nwk="1111",ieee=ieee,**meta(model,build))]}))
                resolver=DeviceResolver(device_map)
                return resolver,StatsStore(db,11,None,device_map,resolver,recover_abandoned=True)
            now=time.time()
            def packet(store,resolver,ts,raw,reg):
                layers={"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":0x1234,
                        "wpan.src16":0x1111,"wpan.dst16":0,"wpan.fcs_ok":True,
                        "zbee_nwk.src":0x1111,"zbee_nwk.dst":0,**report(raw)}
                p=normalize_packet({"layers":layers},11,resolver,reg)
                store.add(p,resolver.resolve_packet(p)); store.db.commit()
            resolver,store=open_store("24.4.11")
            try:
                # Simulate the old generic decoder and previously stored explicit
                # upstream labels before this release knew TREDANSEN's scaling.
                for i in range(9):
                    packet(store,resolver,now-(9-i)*86400,100-i*2,DecoderRegistry())
                store.db.execute("UPDATE battery_events SET verification_level='upstream_verified',experimental=0")
                store.db.commit()
                rows=history(store.db,stable,None)
                self.assertEqual(len(rows),9)
                self.assertTrue(all(r["verification_level"]=="experimental" for r in rows))
                self.assertEqual(rows[-1]["battery_pct"],42)
                self.assertIsNone(analyze(store.db,stable,key,store.session_id,now)["remaining_days"])
                packet(store,resolver,now-30,80,REGISTRY)
                self.assertEqual(history(store.db,stable,None)[-1]["battery_pct"],80)
            finally:
                store.close()
            resolver,store=open_store("24.4.13")
            try:
                packet(store,resolver,now-10,80,REGISTRY)
                rows=history(store.db,stable,None)
                self.assertEqual([(e["battery_pct"],e["verification_level"],e["software_build_id"]) for e in rows[-2:]],
                                 [(80,"upstream_verified","24.4.11"),(40,"upstream_verified","24.4.13")])
                self.assertIsNone(analyze(store.db,stable,key,store.session_id,now)["discharge_pct_per_day"])
                store.db.execute("UPDATE capture_sessions SET activity_observed_since=?,heartbeat_at=? WHERE id=?",
                                 (now-100,now,store.session_id))
                store.db.commit()
                current=read_activity(db,validate_device_rules({}),now)["devices"][0]
                self.assertEqual((current["battery_pct"],current["percentage_decoder"],current["percentage_verification_level"]),
                                 (40,"ikea-tredansen-blind-standard-battery","upstream_verified"))
            finally:
                store.close()


if __name__=="__main__":
    unittest.main()
