"""Regression with five distinct real payloads embedded in reconstructed EK records."""
import json
from pathlib import Path
import tempfile
import sqlite3
import time
import unittest

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.battery_decoders import DecoderRegistry, load_definitions, validate_definitions
from backend.battery_history import history, ensure_schema, apply_voltage_selection
from backend.device_monitor import read_activity, validate_device_rules

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = json.loads((ROOT / "tests/fixtures/lumi_sen_ill_mgl01_fcc0.json").read_text())
META = {k: FIXTURE[k] for k in ("manufacturer", "model_id")}
REPORTS = FIXTURE["reports"]
NAME = "lumi-sen-ill-mgl01-fcc0"
EPID, IEEE = "00124b0000000001", "00158d0000000011"
STABLE = EPID + ":" + IEEE
HOLD = 10800
POWER = "zbee_zcl_general.power_config.attr."


def registry():
    return DecoderRegistry(load_definitions(ROOT / "config/battery_decoders.json"))


def fcc0(report):
    return {"zbee_aps.cluster": FIXTURE["cluster"], "zbee_zcl.type": 0,
            "zbee_zcl.cmd.id": FIXTURE["command_id"], "zbee_zcl.dir": True,
            "zbee_zcl.attr.id": FIXTURE["attribute"], "zbee_zcl.attr.data.type": FIXTURE["data_type"],
            "zbee_zcl.attr.ostr": report["payload"]}


def standard(voltage=31, **extra):
    return {"zbee_aps.cluster": 1, "zbee_zcl.type": 0, "zbee_zcl.cmd.id": 10,
            "zbee_zcl.dir": True, POWER+"batt_voltage": voltage, **extra}


class CapturePayloads(unittest.TestCase):
    def test_all_five_captured_payloads(self):
        r = registry()
        self.assertEqual(sum(f["frame_count"] for f in REPORTS), 12)
        for report in REPORTS:
            with self.subTest(payload=report["payload"]):
                self.assertEqual(r.decode(fcc0(report), META), [
                    {"decoder": NAME, "source_cluster": 0xfcc0, "source_attribute": 0xf7,
                     "battery_voltage_mv": report["expected_mv"], "experimental": False, "verification_level": "capture_verified",
                     "voltage_preference_seconds": HOLD}])

    def test_strict_fingerprint_and_bad_frames(self):
        r = registry()
        frame = fcc0(REPORTS[0])
        for meta in (None, {"manufacturer": "LUMI", "model_id": "lumi.weather"},
                     {"manufacturer": "Other", "model_id": META["model_id"]}):
            self.assertEqual(r.decode(frame, meta), [])
        for extra in ({"zbee_zcl.attr.ostr": REPORTS[0]["payload"][:-3]},
                      {"zbee_zcl.attr.id": [0xf7, 0xf8]},
                      {"zbee_sec.encrypted_payload": "00"},
                      {"zbee_zcl.attr.ostr": "01:21:00:00"},
                      {"zbee_zcl.attr.ostr": "01:21:ff:ff"},
                      {"zbee_zcl.attr.ostr": "01:21:3c:0c:01:21:3c:0c"}):
            self.assertEqual(r.decode({**frame, **extra}, META), [])
        self.assertEqual(r.decode(standard(), META)[0]["battery_voltage_mv"], 3100)
        self.assertNotIn("voltage_preference_seconds", r.decode(standard(), META)[0])

    def test_preference_validation(self):
        rule = next(r for r in registry().definitions if r["name"] == NAME)
        for bad in (0, -1, True, 1.5, 604801, "10800"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_definitions({"schema_version": 1, "definitions": [{**rule, "voltage_preference_seconds": bad}]})
        with self.assertRaises(ValueError):
            validate_definitions({"schema_version": 1, "definitions": [{**rule, "output": "battery_pct"}]})


class SchemaMigration(unittest.TestCase):
    def test_existing_database_keeps_legacy_voltage_and_history(self):
        with sqlite3.connect(":memory:") as db:
            db.row_factory = sqlite3.Row
            db.executescript("""
            CREATE TABLE device_activity(session_id INTEGER, device_key TEXT,
                battery_voltage_v REAL, battery_voltage_at REAL, voltage_decoder TEXT,
                voltage_experimental INTEGER);
            INSERT INTO device_activity VALUES (1, 'legacy', 3.1, 100, 'standard_zcl', 0);
            CREATE TABLE battery_events(
                id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, device_key TEXT NOT NULL,
                stable_key TEXT, timestamp REAL NOT NULL, extpanid TEXT, ieee TEXT,
                manufacturer TEXT, model_id TEXT, decoder TEXT NOT NULL,
                source_cluster INTEGER NOT NULL, source_attribute INTEGER,
                source_datapoint INTEGER, source_command INTEGER,
                battery_pct REAL, battery_voltage_mv REAL, battery_low INTEGER,
                battery_state TEXT, percentage_source TEXT, experimental INTEGER NOT NULL DEFAULT 0);
            INSERT INTO battery_events(session_id,device_key,timestamp,decoder,source_cluster,
                source_attribute,battery_voltage_mv) VALUES (1,'legacy',100,'standard_zcl',1,32,3100);
            """)
            ensure_schema(db)
            ensure_schema(db)  # Restart: migration is idempotent.
            row = dict(db.execute("SELECT * FROM device_activity").fetchone())
            apply_voltage_selection(row, 200)
            self.assertEqual(row["battery_voltage_v"], 3.1)
            self.assertEqual(row["battery_voltage_at"], 100)
            self.assertEqual(row["voltage_source_status"], "standard_or_other")
            event = db.execute("SELECT * FROM battery_events").fetchone()
            self.assertEqual(event["battery_voltage_mv"], 3100)
            self.assertIsNone(event["voltage_preference_seconds"])


class SourcePreference(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.db = self.root / "capture.db"
        self.map = self.root / "devices.tsv"
        self.now = time.time()
        self.t = self.now - HOLD - 300
        self.nwk = 0x1111
        self.start()
        self.addCleanup(lambda: self.store.close())

    def start(self):
        nwk = f"{self.nwk:04x}"
        self.map.write_text(f"{EPID}\t1234\t{nwk}\tSensor\n")
        Path(str(self.map)+".types.tsv").write_text(f"{EPID}\t1234\t{nwk}\tend_device\n")
        Path(str(self.map)+".power.tsv").write_text(f"{EPID}\t1234\t{nwk}\tbattery\n")
        Path(str(self.map)+".metadata.json").write_text(json.dumps({"schema_version": 1, "devices": [
            dict(name="Sensor", extpanid=EPID, pan_id="1234", nwk=nwk, ieee=IEEE, **META)]}))
        self.resolver = DeviceResolver(self.map)
        self.store = StatsStore(self.db, 11, None, self.map, self.resolver, recover_abandoned=True)

    def packet(self, ts, layers):
        data = {"frame.time_epoch": ts, "frame.len": 40, "frame.cap_len": 40, "wpan.dst_pan": 0x1234,
                "wpan.src16": self.nwk, "wpan.dst16": 0, "wpan.fcs_ok": True,
                "zbee_nwk.src": self.nwk, "zbee_nwk.dst": 0, **layers}
        p = normalize_packet({"layers": data}, 11, self.resolver, registry())
        self.store.add(p, self.resolver.resolve_packet(p))
        self.store.db.commit()

    def row(self, as_of):
        # Keep the simulated capture live for the read-only activity view.
        self.store.db.execute("UPDATE capture_sessions SET activity_observed_since=?,heartbeat_at=? WHERE id=?",
                              (self.t-100, as_of, self.store.session_id))
        self.store.db.commit()
        return read_activity(self.db, validate_device_rules({}), as_of)["devices"][0]

    def assert_voltage(self, row, mv, decoder, timestamp, status):
        self.assertAlmostEqual(row["battery_voltage_v"]*1000, mv)
        self.assertEqual(row["voltage_decoder"], decoder)
        self.assertEqual(row["battery_voltage_at"], timestamp)
        self.assertEqual(row["voltage_source_status"], status)
        self.assertEqual(row["voltage_verification_level"], "capture_verified" if decoder==NAME else "upstream_verified")

    def test_preference_fallback_recovery_and_history(self):
        t = self.t
        self.packet(t-1, standard(**{POWER+"batt_percentage": 160}))
        self.assert_voltage(self.row(t-1), 3100, "standard_zcl", t-1, "standard_or_other")
        self.packet(t, fcc0(REPORTS[0]))
        self.assert_voltage(self.row(t), 3132, NAME, t, "preferred")
        self.packet(t+1, fcc0(REPORTS[1]))
        self.packet(t+10, standard())
        self.packet(t+20, standard(255))
        row = self.row(t+20)
        self.assert_voltage(row, 3134, NAME, t+1, "preferred")
        self.assertEqual(row["last_battery_report"], t+20)
        self.assertEqual(row["last_battery_change"], t+1)
        self.assertEqual(row["battery_pct"], 80)
        self.assert_voltage(self.row(t+1+HOLD), 3134, NAME, t+1, "preferred")
        self.assert_voltage(self.row(t+2+HOLD), 3100, "standard_zcl", t+10, "fallback")
        self.packet(t+HOLD+3, fcc0(REPORTS[-1]))
        self.assert_voltage(self.row(t+HOLD+3), 3138, NAME, t+HOLD+3, "preferred")
        self.assertEqual(self.row(t+HOLD+3)["last_battery_change"], t+HOLD+3)
        events = history(self.store.db, STABLE, None)
        self.assertEqual([e["battery_voltage_mv"] for e in events if e["battery_voltage_mv"] is not None],
                         [3100, 3132, 3134, 3100, 3138])
        self.assertEqual([e["voltage_preference_seconds"] for e in events if e["decoder"] == NAME], [HOLD]*3)

    def test_restart_rejoin_and_history_pruning(self):
        t = self.t
        self.packet(t, fcc0(REPORTS[0]))
        self.packet(t+10, standard())
        # Retention is independent of the persistent source state.
        self.store.db.execute("DELETE FROM battery_events")
        self.store.db.commit()
        self.store.close()
        self.nwk = 0x2222
        self.start()
        self.assert_voltage(self.row(t+20), 3132, NAME, t, "preferred")
        self.assert_voltage(self.row(t+HOLD+1), 3100, "standard_zcl", t+10, "fallback")
        self.packet(t+HOLD+2, fcc0(REPORTS[-1]))
        self.assert_voltage(self.row(t+HOLD+2), 3138, NAME, t+HOLD+2, "preferred")

    def test_expired_preferred_without_newer_valid_fallback(self):
        t = self.t
        self.packet(t-1, standard())
        self.packet(t, fcc0(REPORTS[0]))
        self.packet(t+10, standard(255))
        self.assert_voltage(self.row(t+HOLD+1), 3132, NAME, t, "last_known_preferred")
