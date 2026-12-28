import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import DashboardRepository, create_app
from backend.message_types import classify_message

try:
    from fastapi.testclient import TestClient
except (ImportError, RuntimeError):
    TestClient = None


class MessageClassifierTests(unittest.TestCase):
    def test_global_report_with_encapsulated_security_and_attribute_ids(self):
        layers = {
            "frame": {"frame_frame_protocols": "wpan:zbee_nwk:zbee_aps:zbee_zcl"},
            "zbee_nwk": {"zbee_nwk_zbee_nwk_security": True, "zbee_nwk_zbee_sec_decryption_key": "private label", "zbee_nwk_zbee_sec_key": "SECRET_NOT_PERSISTED"},
            "zbee_aps": {"zbee_aps_zbee_aps_type": "0", "zbee_aps_zbee_aps_cluster": "0x0402"},
            "zbee_zcl": {"zbee_zcl_zbee_zcl_type": "0", "zbee_zcl_zbee_zcl_cmd_id": "0x0a", "zbee_zcl_zbee_zcl_attr_id": ["0x0000", "0x0000", "0x0001"]},
        }
        result = normalize_packet({"layers": layers}, 11)
        self.assertEqual(result["message_type"], "ZCL: Report Attributes")
        self.assertEqual(result["cluster_name"], "Temperature Measurement")
        self.assertEqual(result["attribute_ids"], "0x0000, 0x0001")
        self.assertEqual(result["security_state"], "decryption_observed")
        self.assertNotIn("SECRET_NOT_PERSISTED", json.dumps(result))
        self.assertNotIn("private label", json.dumps(result))

    def test_cluster_specific_on_and_global_read_are_not_confused(self):
        fields = {"zbee_aps.cluster": "0x0006", "zbee_zcl.type": 1, "zbee_zcl.dir": False,
                  "zbee_zcl_general_onoff_zbee_zcl_general_onoff_cmd_srv_rx_id": "0x01"}
        self.assertEqual(classify_message(fields)["message_type"], "ZCL: On")
        fields = {"zbee_aps.cluster": "0x0006", "zbee_zcl.type": 0, "zbee_zcl.cmd.id": "0x01"}
        self.assertEqual(classify_message(fields)["message_type"], "ZCL: Read Attributes Response")
        fields = {"zbee_aps.cluster": "0x0006", "zbee_zcl.type": 1, "zbee_zcl.dir": True, "zbee_zcl.cs.cmd.id": "0x01"}
        self.assertEqual(classify_message(fields)["message_type"], "ZCL: Cluster command 0x01")
        fields.update({"zbee_zcl.dir": False, "zbee_zcl.cmd.mc": "0x1234"})
        self.assertEqual(classify_message(fields)["message_type"], "ZCL: Manufacturer-specific command 0x01")

    def test_fallbacks_and_zero_command(self):
        cases = [
            ({"wpan": {"wpan_wpan_frame_type": "0x0003", "wpan_wpan_cmd": "0x04"}}, "MAC: Data Request"),
            ({"wpan.frame_type": 2}, "MAC: ACK"),
            ({"zbee_nwk.frame_type": 1, "zbee_nwk.cmd.id": 8}, "NWK: Link Status"),
            ({"zbee_aps.type": 1, "zbee_aps.cmd.id": 5}, "APS: Transport Key"),
            ({"zbee_aps.type": 2}, "APS: ACK"),
            ({"zbee_zdp": {}, "zbee_aps.zdp_cluster": "0x8002"}, "ZDP: Node Descriptor Response"),
            ({"zbee_zcl.type": 0, "zbee_zcl.cmd.id": 0}, "ZCL: Read Attributes"),
            ({"zbee_zcl.type": 1, "zbee_zcl.dir": False, "zbee_aps.cluster": "0x0006", "zbee_zcl.cs.cmd.id": 0}, "ZCL: Off"),
            ({"zbee_zcl.type": 0, "zbee_zcl.cmd.id.rsp": 0}, "ZCL: Global command unknown ID"),
            ({"zbee_nwk.frame_type": 0, "zbee_nwk.security": True}, "NWK: Data"),
            ({}, "Other: Undecoded frame"),
        ]
        for fields, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(classify_message(fields)["message_type"], expected)

    def test_security_evidence_not_guessed_from_aps(self):
        self.assertEqual(classify_message({"zbee_aps.type": 0, "zbee_nwk.security": True})["security_state"], "secured_unknown")
        marker = {"zbee_nwk": {"zbee_nwk_zbee_sec_encrypted_payload": None}}
        self.assertEqual(classify_message(marker)["security_state"], "encrypted")
        marker["zbee_nwk"]["zbee_nwk_zbee_sec_decryption_key"] = "key label"
        self.assertEqual(classify_message(marker)["security_state"], "partially_decrypted")
        self.assertEqual(classify_message({"wpan.security": False})["security_state"], "no_security_flag")
        self.assertEqual(classify_message({})["security_state"], "unknown")


class DeviceMessagesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.path = self.root / "db.sqlite3"
        mapping = self.root / "devices.tsv"
        mapping.write_text("00124b0000000001\t1a62\t1234\tSensor A\n00124b0000000001\t1a62\t0000\tCoordinator A\n00124b0000000002\t1a63\t1234\tSensor B\n", encoding="utf-8")
        self.resolver = DeviceResolver(mapping)
        self.store = StatsStore(self.path, 11, Path("example.pcap"), mapping)
        self.key = "00124b0000000001:1a62:1234"
        self.repo = DashboardRepository(self.path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def add(self, pan, src, dst, layer_fields, mac_only=False, length=100):
        layers = {"frame.frame_time_epoch": str(time.time()), "frame.len": length, "frame.cap_len": length,
                  "wpan.dst_pan": pan, **layer_fields}
        layers.update({"wpan.src16": src, "wpan.dst16": dst} if mac_only else {"zbee_nwk.src": src, "zbee_nwk.dst": dst})
        normalized = normalize_packet({"layers": layers}, 11)
        self.store.add(normalized, self.resolver.resolve_packet(normalized))
        self.store.flush()

    def fill(self):
        self.add(0x1a62, 0x1234, 0, {"zbee_aps.cluster": 0x0402,"zbee_zcl.type": 0,"zbee_zcl.cmd.id": 10,"zbee.sec.decryption_key": "PRIVATE_LABEL"})
        self.add(0x1a62, 0, 0x1234, {"zbee_aps.cluster": 0x0402,"zbee_zcl.type": 0,"zbee_zcl.cmd.id": 0})
        self.add(0x1a62, 0x1234, 0, {"wpan.frame_type": 3,"wpan.cmd": 4}, mac_only=True)
        self.add(0x1a63, 0x1234, 0, {"zbee_aps.cluster": 6,"zbee_zcl.type": 0,"zbee_zcl.cmd.id": 10})

    def test_aggregation_direction_network_scope_and_airtime(self):
        self.fill()
        detail = self.repo.device_messages(self.key, 0)
        self.assertEqual((detail["outgoing"], detail["incoming"], detail["classified_endpoints"]), (2,1,3))
        self.assertEqual({r["message_type"] for r in detail["messages"]}, {"ZCL: Report Attributes", "ZCL: Read Attributes", "MAC: Data Request"})
        self.assertEqual(len(detail["clusters"]), 1)
        self.assertEqual(detail["clusters"][0]["cluster_id"], 0x0402)
        self.assertAlmostEqual(detail["outgoing_airtime_ms"], 6.784)
        self.assertEqual(sum(r["incoming"] for r in detail["timeline"]), 1)
        self.assertEqual(sum(r["outgoing"] for r in detail["timeline"]), 2)
        self.assertNotIn("PRIVATE_LABEL", json.dumps(detail))
        self.assertEqual(self.repo.device_messages("unknown", 60)["outgoing"], 0)

    def test_window_excludes_old_frames_and_unknown_lengths(self):
        self.fill()
        self.store.db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?", (time.time()-400,self.store.session_id))
        self.store.db.execute("UPDATE packets SET timestamp=?,frame_length=NULL WHERE id=1", (time.time()-120,))
        self.store.db.execute("UPDATE packets SET frame_length=NULL WHERE id=3")
        self.store.flush()
        detail = self.repo.device_messages(self.key, 60)
        self.assertEqual((detail["outgoing"], detail["incoming"]), (1,1))
        self.assertEqual(detail["outgoing_airtime_ms"], 0)
        self.assertEqual(next(r for r in detail["messages"] if r["outgoing"])["outgoing_length_available"], 0)

    @unittest.skipIf(TestClient is None, "Install requirements-test.txt for HTTP/WebSocket integration tests")
    def test_http_and_websocket_routes(self):
        self.fill()
        with TestClient(create_app(self.path)) as client:
            res = client.get("/api/device-messages", params={"device_key": self.key, "window_seconds": 0})
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json()["outgoing"], 2)
            self.assertEqual(client.get("/api/device-messages").status_code, 422)
            self.assertEqual(client.get("/api/airtime").status_code, 200)
            packets = client.get("/api/packets").json()
            self.assertTrue(any(p["message_type"] == "ZCL: Report Attributes" for p in packets))
            self.assertTrue(all("security_state" in p for p in packets))
            self.assertNotIn("PRIVATE_LABEL", json.dumps(packets))
            with client.websocket_connect("/ws/live") as ws:
                snapshot = ws.receive_json()
                self.assertEqual(snapshot["type"], "snapshot")
                self.assertTrue(any(p["message_type"] == "ZCL: Report Attributes" for p in snapshot["recent_packets"]))

    def test_migration_preserves_existing_packet_rows(self):
        self.fill()
        # Emulate a database from the previous release before starting a new session.
        from backend.message_types import MESSAGE_COLUMNS
        for column in MESSAGE_COLUMNS:
            self.store.db.execute(f"ALTER TABLE packets DROP COLUMN {column}")
        self.store.flush()
        self.assertIsNone(self.repo.packets(1)[0]["message_type"])
        self.assertEqual(self.repo.device_messages(self.key, 0)["classified_endpoints"], 0)
        old_session = self.store.session_id
        second = StatsStore(self.path, 11, Path("new.pcap"), None)
        try:
            columns = {r[1] for r in second.db.execute("PRAGMA table_info(packets)")}
            self.assertTrue(set(MESSAGE_COLUMNS) <= columns)
            self.assertEqual(second.db.execute("SELECT COUNT(*) FROM packets WHERE session_id=?", (old_session,)).fetchone()[0], 4)
            self.assertEqual(second.db.execute("SELECT COUNT(message_type) FROM packets WHERE session_id=?", (old_session,)).fetchone()[0], 0)
        finally:
            second.close()
