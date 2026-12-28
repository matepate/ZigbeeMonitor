import json
import tempfile
import time
import unittest
from pathlib import Path

from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import DashboardRepository, create_app
from backend.message_types import MESSAGE_COLUMNS

try:
    from fastapi.testclient import TestClient
except (ImportError, RuntimeError):
    TestClient = None


class CommunicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.path = root / "db.sqlite3"
        mapping = root / "devices.tsv"
        mapping.write_text(
            "00124b0000000001\t1a62\t1234\tSensor A\n"
            "00124b0000000001\t1a62\t0000\tCoordinator A\n"
            "00124b0000000002\t1a63\t1234\tSensor B\n"
            "00124b0000000002\t1a63\t0000\tCoordinator B\n"
            "00124b0000000003\t1a64\t1234\tAmbiguous A\n"
            "00124b0000000004\t1a64\t1234\tAmbiguous B\n", encoding="utf-8")
        self.resolver = DeviceResolver(mapping)
        self.store = StatsStore(self.path, 11, root / "sample.pcap", mapping)
        self.repo = DashboardRepository(self.path)
        self.a = "00124b0000000001:1a62:1234"
        self.coordinator = "00124b0000000001:1a62:0000"
        self.b = "00124b0000000002:1a63:1234"
        self.net = "00124b0000000001:1a62"
        self.start = time.time() - 600
        self.store.db.execute("UPDATE capture_sessions SET started_at=? WHERE id=?", (self.start, self.store.session_id))
        self.store.flush()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def add(self, pan=0x1a62, source=0x1234, target=0, layer="nwk", kind="report", timestamp=None, bad=False):
        fields = {"frame.time_epoch": str(timestamp if timestamp is not None else time.time()),
                  "frame.len": 48, "frame.cap_len": 48, "wpan.dst_pan": pan, "wpan.fcs_ok": not bad}
        if layer == "nwk":
            fields.update({"zbee_nwk.src": source, "zbee_nwk.dst": target, "zbee_nwk.frame_type": 0})
        elif layer == "mac":
            fields.update({"wpan.src16": source, "wpan.dst16": target, "wpan.frame_type": 3, "wpan.cmd": 4})
        elif layer == "mixed":
            fields.update({"zbee_nwk.src": source, "wpan.dst16": target})
        elif layer == "ack":
            fields["wpan.frame_type"] = 2
        if kind in ("report", "read") and layer == "nwk":
            fields.update({"zbee_aps.cluster": 0x0402, "zbee_zcl.type": 0,
                           "zbee_zcl.cmd.id": 10 if kind == "report" else 0,
                           "zbee.sec.decryption_key": "PRIVATE_LABEL"})
        packet = normalize_packet({"layers": fields}, 11)
        self.store.add(packet, self.resolver.resolve_packet(packet))
        self.store.flush()

    def populate(self):
        self.add(); self.add(); self.add(layer="mac", kind="mac")
        self.add(source=0, target=0x1234, kind="read")
        self.add(pan=0x1a63)
        self.add(source=0, target=0xffff, kind="data")
        self.add(pan=0x1a64) # ambiguous network
        self.add(pan=0x1a65) # foreign
        self.add(layer="ack") # no endpoints
        self.add(layer="mixed") # incompatible endpoint layers
        self.add(source=0, target=0) # self-addressed
        self.add(bad=True)

    def test_graph_counts_direction_and_network_isolation(self):
        self.populate()
        result = self.repo.communication(0)
        self.assertEqual(result["window_packets"], 12)
        self.assertEqual(result["attributed_packets"], 6)
        self.assertEqual(result["incorrect_fcs_packets"], 1)
        self.assertEqual(result["unattributed_packets"], 5)
        self.assertEqual(result["broadcast_packets"], 1)
        self.assertEqual(result["shown_packets"], 6)
        self.assertEqual(result["shown_links"], 4)
        pairs = {(x["source"], x["target"]): x for x in result["links"]}
        self.assertEqual(pairs[(self.a, self.coordinator)]["packet_count"], 3)
        self.assertEqual(pairs[(self.coordinator, self.a)]["packet_count"], 1)
        link = pairs[(self.a, self.coordinator)]
        self.assertEqual((link["nwk_packets"], link["wpan_packets"]), (2,1))
        self.assertEqual(link["top_message_type"], "ZCL: Report Attributes")
        self.assertEqual({m["message_type"]: m["packet_count"] for m in link["messages"]}, {"ZCL: Report Attributes": 2, "MAC: Data Request": 1})
        nodes = {x["id"]:x for x in result["nodes"]}
        self.assertIn(self.b, nodes)
        self.assertEqual((nodes[self.a]["outgoing"],nodes[self.a]["incoming"]), (3,1))
        self.assertTrue(any(x["is_broadcast"] and x["device_key"] is None for x in result["nodes"]))
        self.assertTrue(all(x["source"] in nodes and x["target"] in nodes for x in result["links"]))
        self.assertNotIn("PRIVATE_LABEL", json.dumps(result))

    def test_filters_before_rank_and_link_limit(self):
        self.populate()
        result = self.repo.communication(0, network_id=self.net, focus=self.a, include_broadcasts=False, max_links=1)
        self.assertEqual((result["matching_packets"],result["shown_packets"]), (4,3))
        self.assertEqual((result["matching_links"],result["shown_links"]),(2,1))
        self.assertEqual(len(result["networks"]),2)
        self.assertTrue(all(n["network_id"] == self.net for n in result["device_options"]))
        # A low-volume message should not disappear because its pair would've
        # lost the top-link ranking without the message filter.
        filtered = self.repo.communication(0, network_id=self.net, focus=self.a,
                    message_type="ZCL: Read Attributes", max_links=1)
        self.assertEqual(filtered["shown_packets"], 1)
        self.assertEqual(filtered["links"][0]["source"], self.coordinator)
        threshold = self.repo.communication(0, min_packets=2)
        self.assertEqual(threshold["matching_links"],4)
        self.assertEqual(threshold["shown_links"],1)
        self.assertEqual(threshold["shown_packets"],3)
        self.assertEqual(self.repo.communication(0, include_broadcasts=False)["shown_packets"],5)

    def test_rolling_window_and_stopped_session(self):
        self.add(timestamp=time.time()-100)
        self.add()
        self.assertEqual(self.repo.communication(60)["shown_packets"],1)
        self.assertEqual(self.repo.communication(0)["shown_packets"],2)
        stopped = time.time()
        self.store.db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?", (stopped,self.store.session_id))
        self.store.flush()
        self.assertEqual(self.repo.communication(60)["window_end"],stopped)
        self.assertEqual(self.repo.communication(60)["shown_packets"],1)

    def test_unknown_device_inside_known_network_and_legacy_classification(self):
        self.add(target=0x9999)
        graph = self.repo.communication(0)
        self.assertEqual(graph["shown_packets"], 1)
        self.assertTrue(any(n["status"]=="unknown_device" and n["address"]==0x9999 for n in graph["nodes"]))
        for column in MESSAGE_COLUMNS:
            self.store.db.execute(f"ALTER TABLE packets DROP COLUMN {column}")
        self.store.flush()
        legacy = self.repo.communication(0)
        self.assertEqual(legacy["shown_packets"],1)
        self.assertEqual(legacy["links"][0]["messages"][0]["message_type"],"Not classified (older capture)")

    def test_empty_window_no_phantom_nodes(self):
        result = self.repo.communication(60)
        self.assertEqual(result["window_packets"],0)
        self.assertEqual(result["nodes"],[])
        self.assertEqual(result["links"],[])

    @unittest.skipIf(TestClient is None, "Install requirements-test.txt for HTTP integration")
    def test_http_route_and_query_validation(self):
        self.populate()
        with TestClient(create_app(self.path)) as client:
            response = client.get("/api/communication",params={"window_seconds":0,"network_id":self.net,"focus":self.a})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()["matching_packets"],4)
            self.assertEqual(client.get("/api/communication?max_links=101").status_code,422)
            self.assertEqual(client.get("/api/communication?window_seconds=-1").status_code,422)
            self.assertEqual(client.get("/api/device-messages", params={"device_key":self.a}).status_code,200)
            self.assertEqual(client.get("/api/airtime").status_code,200)
