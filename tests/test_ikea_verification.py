"""Upstream-derived IKEA scaling and provenance regressions; no local IKEA PCAP."""
import json
from pathlib import Path
import tempfile
import time
import unittest

from fastapi.testclient import TestClient
from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import create_app
from backend.alerts import AlertStore, activity_measurements, validate_config
from backend.battery_analytics import analyze
from backend.battery_decoders import DecoderRegistry, load_definitions, validate_definitions
from backend.battery_history import fill_verification, history
from backend.device_monitor import read_activity, validate_device_rules
from backend.mqtt_alerts import MQTTPublisher
from tests.test_mqtt_alerts import FakeTransport

ROOT = Path(__file__).resolve().parents[1]
META = {"manufacturer": "IKEA of Sweden", "model_id": "TRADFRI motion sensor",
        "software_build_id": "2.0.022"}
OLD = "ikea-tradfri-motion-legacy-battery"
NEW = "ikea-tradfri-motion-standard-battery"
POWER = "zbee_zcl_general.power_config.attr."
EPID, IEEE = "00124b0000000001", "00158d0000000011"
STABLE = EPID + ":" + IEEE
KEY = EPID + ":1234:1111"


def definitions():
    return load_definitions(ROOT / "config/battery_decoders.json")


def registry(*rules):
    return DecoderRegistry(validate_definitions({"schema_version": 1, "definitions": list(rules)}))


def report(raw, **extra):
    return {"zbee_aps.cluster": 1, "zbee_zcl.type": 0, "zbee_zcl.dir": True,
            "zbee_zcl.cmd.id": 10, POWER + "batt_percentage": raw, **extra}


class FirmwareScalingTests(unittest.TestCase):
    def setUp(self):
        self.rules = definitions()
        self.registry = DecoderRegistry(self.rules)

    def decode(self, raw, build="2.0.022", **extra):
        return self.registry.decode(report(raw, **extra), {**META, "software_build_id": build})[0]

    def test_numeric_version_boundaries_and_reported_values(self):
        for build, name, scale in (("2.0.022", OLD, 1), ("2.3.079", OLD, 1), ("2.4.0", NEW, .5),
                                   ("2.4.000", NEW, .5), ("2.10.0", NEW, .5), ("24.4.5", NEW, .5)):
            for raw in (0, 20, 80, 100):
                with self.subTest(build=build, raw=raw):
                    event = self.decode(raw, build)
                    self.assertEqual(event["battery_pct"], raw*scale)
                    self.assertEqual(event["decoder"], name)
                    self.assertEqual(event["verification_level"], "upstream_verified")
                    self.assertFalse(event["experimental"])
                    self.assertEqual(event["percentage_source"], "reported")
        self.assertEqual(self.decode(200, "24.4.5")["battery_pct"], 100)

    def test_invalid_values_do_not_fall_back_to_wrong_scale(self):
        for value in (101, 200, 201, 254, 255):
            e = self.decode(value)
            self.assertIsNone(e["battery_pct"])
            self.assertEqual(e["decoder"], OLD)
            self.assertIsNone(e["percentage_source"])
        for value in (201, 254, 255):
            self.assertIsNone(self.decode(value, "24.4.5")["battery_pct"])
        self.assertEqual(self.registry.decode(report(80, **{"zbee_sec.encrypted_payload":"aa"}), META), [])

    def test_unknown_build_is_experimental_and_other_models_unchanged(self):
        for build in (None, "", "unknown", "2.4", "2.4.0-beta", "20240101"):
            e = self.decode(80, build)
            self.assertEqual(e["battery_pct"], 40)
            self.assertEqual(e["decoder"], "standard_zcl")
            self.assertEqual(e["verification_level"], "experimental")
            self.assertTrue(e["experimental"])
        for meta in ({"manufacturer": "Other", "model_id": META["model_id"], "software_build_id": "2.0.022"},
                     {**META, "model_id": "TRADFRI control outlet"}, None):
            e = self.registry.decode(report(80), meta)[0]
            self.assertEqual(e["battery_pct"], 40)
            self.assertEqual(e["verification_level"], "upstream_verified")
        voltage = self.registry.decode({"zbee_aps.cluster": 1, "zbee_zcl.cmd.id": 10,
                                        POWER+"batt_voltage": 30}, META)[0]
        self.assertEqual(voltage["battery_voltage_mv"], 3000)
        self.assertEqual(voltage["verification_level"], "upstream_verified")

    def test_read_response_and_exact_override_priority(self):
        e = self.decode(80, **{"zbee_zcl.cmd.id":1, "zbee_zcl.attr.status":0})
        self.assertEqual(e["battery_pct"], 80)
        self.assertEqual(self.registry.decode(report(80, **{"zbee_zcl.cmd.id":1,
                         "zbee_zcl.attr.status": 1}), META), [])
        rule = next(r.copy() for r in self.rules if r["name"] == OLD)
        rule.pop("software_build_id_before")
        rule.update(name="exact", software_build_id="2.0.022", scale=.5, verification_level="capture_verified")
        e = registry(*self.rules, rule).decode(report(80), META)[0]
        self.assertEqual((e["decoder"], e["battery_pct"], e["verification_level"]), ("exact", 40, "capture_verified"))
        conflicting = {**rule, "name":"exact2"}
        e = registry(*self.rules, rule, conflicting).decode(report(80), META)[0]
        self.assertEqual((e["decoder"], e["verification_level"]), ("standard_zcl", "experimental"))

    def test_validation_and_legacy_definitions(self):
        rule = next(r.copy() for r in self.rules if r["name"] == OLD)
        for changes in ({"verification_level":"verified"}, {"verification_level":[]},
                        {"experimental":True}, {"software_build_id_before":"bad"},
                        {"software_build_id_min":"2.4.0"}, {"software_build_id":"2.0.022"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                registry({**rule, **changes})
        rule.pop("verification_level")
        rule["name"]="unclassified"
        e = registry(rule).decode(report(80), META)[0]
        self.assertEqual(e["verification_level"], "experimental")
        self.assertTrue(e["experimental"])
        # Explicit labels work even without the deprecated boolean.
        rule.pop("experimental")
        for level in ("capture_verified", "upstream_verified", "experimental"):
            e = registry({**rule, "verification_level":level}).decode(report(80), META)[0]
            self.assertEqual(e["verification_level"], level)
            self.assertEqual(e["experimental"], level == "experimental")

    def test_legacy_state_classification_is_conservative(self):
        old = {**META, "percentage_decoder":"standard_zcl", "percentage_experimental":0,
               "battery_pct_at":10, "voltage_decoder":"standard_zcl", "voltage_experimental":0,
               "battery_voltage_at":12}
        fill_verification(old)
        self.assertEqual(old["percentage_verification_level"], "experimental")
        self.assertEqual(old["voltage_verification_level"], "upstream_verified")
        self.assertEqual(old["percentage_experimental"], 1)
        old["percentage_verification_level"]="capture_verified"
        fill_verification(old)
        self.assertEqual(old["percentage_verification_level"], "capture_verified")


class VerificationPersistence(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.db = self.root / "capture.db"
        self.map = self.root / "devices.tsv"
        self.now = time.time()
        self.start("2.0.022")
        self.addCleanup(lambda: self.store.close())

    def start(self, build):
        self.map.write_text(f"{EPID}\t1234\t1111\tMotion\n")
        Path(str(self.map)+".types.tsv").write_text(f"{EPID}\t1234\t1111\tend_device\n")
        Path(str(self.map)+".power.tsv").write_text(f"{EPID}\t1234\t1111\tbattery\n")
        Path(str(self.map)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":[
            dict(name="Motion",extpanid=EPID,pan_id="1234",nwk="1111",ieee=IEEE,
                 **{**META,"software_build_id":build})]}))
        self.resolver = DeviceResolver(self.map)
        self.store = StatsStore(self.db, 11, None, self.map, self.resolver, recover_abandoned=True)

    def packet(self, ts, layers):
        data = {"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":0x1234,
                "wpan.src16":0x1111,"wpan.dst16":0,"wpan.fcs_ok":True,
                "zbee_nwk.src":0x1111,"zbee_nwk.dst":0,**layers}
        p = normalize_packet({"layers":data},11,self.resolver,DecoderRegistry(definitions()))
        self.store.add(p,self.resolver.resolve_packet(p))
        self.store.db.commit()

    def view(self, now):
        self.store.db.execute("UPDATE capture_sessions SET activity_observed_since=?,heartbeat_at=? WHERE id=?",
                              (self.now-10*86400,now,self.store.session_id))
        self.store.db.commit()
        return read_activity(self.db,validate_device_rules({}),now)

    def test_current_history_and_api_across_firmware_update(self):
        self.packet(self.now-100,report(80,**{POWER+"batt_voltage":30}))
        row = self.view(self.now)["devices"][0]
        self.assertEqual(row["battery_pct"],80)
        self.assertEqual(row["percentage_verification_level"],"upstream_verified")
        self.assertEqual(row["voltage_verification_level"],"upstream_verified")
        self.store.close()
        self.start("24.4.5")
        self.assertEqual(self.view(self.now)["devices"][0]["percentage_verification_level"],"upstream_verified")
        self.packet(self.now-50,report(80))
        row = self.view(self.now)["devices"][0]
        self.assertEqual((row["battery_pct"],row["percentage_decoder"]),(40,NEW))
        app = create_app(self.db,enable_alert_monitor=False)
        with TestClient(app) as client:
            response = client.get("/api/battery-history",params={"device_key":STABLE})
            self.assertEqual(response.status_code,200)
            events = response.json()["events"]
            self.assertEqual([(e["battery_pct"],e["verification_level"],e["software_build_id"]) for e in events if e["battery_pct"] is not None],
                             [(80,"upstream_verified","2.0.022"),(40,"upstream_verified","24.4.5")])
            self.assertEqual(client.get("/api/device-monitoring").json()["devices"][0]["percentage_verification_level"],
                             "upstream_verified")

    def test_analytics_excludes_experimental_and_breaks_decoder_history(self):
        t = self.now
        for i in range(9):
            self.packet(t-(8-i)*86400-10,report(80-i*2))
        a = analyze(self.store.db,STABLE,KEY,self.store.session_id,t)
        self.assertEqual(a["discharge_pct_per_day"],2)
        self.assertIsNotNone(a["remaining_days"])
        self.store.close()
        self.start(None)
        self.packet(t-1,report(60))
        self.assertEqual(self.view(t)["devices"][0]["percentage_verification_level"],"experimental")
        a = analyze(self.store.db,STABLE,KEY,self.store.session_id,t)
        self.assertIsNone(a["remaining_days"])
        self.assertIsNone(a["rapid_discharge_pct_per_day"])

    def test_mqtt_raise_and_recovery_carry_correct_provenance(self):
        t = self.now
        self.packet(t-1,report(15))
        cfg = validate_config({"raise_after":1,"clear_after":1})
        alert_store = AlertStore(self.root/"alerts.db")
        mqtt_path = self.root/"mqtt.json"
        mqtt_path.write_text(json.dumps({"enabled":True}))
        transports = []
        def factory(config,will):
            trans = FakeTransport(config,will)
            transports.append(trans)
            return trans
        publisher = MQTTPublisher(alert_store,mqtt_path,transport_factory=factory)
        self.addCleanup(publisher.close)
        def snapshot(end):
            activity = self.view(end)
            session = activity["session"]
            return {"status":"capture_retention_gap","window_start":end-cfg["window_seconds"],
                    "window_end":end,"session":session,"activity":activity}
        first = snapshot(t)
        m = activity_measurements(first,cfg)[f"device|{KEY}|battery_pct"]
        self.assertEqual((m["value"],m["verification_level"],m["decoder"]),(15,"upstream_verified",OLD))
        alert_store.apply(cfg,first,t)
        end = t+cfg["window_seconds"]
        self.packet(end-1,report(80))
        alert_store.apply(cfg,snapshot(end),end)
        publisher.tick(end)
        messages = [m for topic,m,retained in transports[0].messages
                    if topic.endswith("/events") and m["incident"]["metric"]=="battery_pct"]
        self.assertEqual([m["event"] for m in messages],["raised","recovered"])
        self.assertTrue(all(m["incident"]["last_measurement"]["verification_level"]=="upstream_verified" for m in messages))

    def test_legacy_history_not_relabelled_as_verified_without_evidence(self):
        self.packet(self.now-100,report(80))
        self.store.db.execute("UPDATE battery_events SET verification_level=NULL,decoder='standard_zcl',experimental=0")
        self.store.db.commit()
        self.assertEqual(history(self.store.db,STABLE,None)[0]["verification_level"],"experimental")
