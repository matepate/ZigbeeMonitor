import tempfile
import unittest
from pathlib import Path

from backend.analyzer import DeviceResolver, normalize_packet, StatsStore


class AnalyzerTests(unittest.TestCase):
    def test_resolution_statuses(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.tsv"
            path.write_text(
                "00124b0000000001\t1a62\t1234\tKitchen Sensor\n"
                "00124b0000000002\t1a63\t1234\tOther Sensor\n",
                encoding="utf-8",
            )
            resolver = DeviceResolver(path)
            self.assertEqual(resolver.resolve(0x1A62, 0x1234)["status"], "known")
            self.assertEqual(resolver.resolve(0x1A62, 0x2222)["status"], "unknown_device")
            self.assertEqual(resolver.resolve(0x9999, 0x1234)["status"], "foreign")
            self.assertEqual(resolver.resolve(0x1A62, 0xFFFD)["status"], "broadcast")

    def test_network_identity_resolution(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.tsv"
            path.write_text("00124b0000000001\t1a62\t1234\tKitchen Sensor\n", encoding="utf-8")
            resolver = DeviceResolver(path)
            result = resolver.resolve_packet({"pan_id": 0x1A62, "src_nwk": 0x1234, "dst_nwk": None})
            self.assertEqual(result["network"]["status"], "known")
            self.assertEqual(result["network"]["epid"], "00124b0000000001")

    def test_same_pan_different_epids_is_ambiguous(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.tsv"
            path.write_text(
                "00124b0000000001\t1a62\t1234\tNetwork A\n"
                "00124b0000000002\t1a62\t1234\tNetwork B\n",
                encoding="utf-8",
            )
            self.assertEqual(
                DeviceResolver(path).resolve(0x1A62, 0x1234)["status"],
                "ambiguous_network",
            )

    def test_normalize_ek(self):
        packet = {
            "timestamp": "1798400000.5",
            "layers": {
                "frame_frame_number": "42",
                "frame_frame_len": "48",
                "frame_frame_cap_len": "48",
                "frame_frame_protocols": "wpan:zigbee:zigbee_nwk",
                "wpan_wpan_src_pan": "0x1a62",
                "zbee_nwk_zbee_nwk_src": "0x1234",
                "zbee_nwk_zbee_nwk_dst": "0x0000",
            },
        }
        result = normalize_packet(packet, 11)
        self.assertEqual(result["frame_number"], 42)
        self.assertEqual(result["pan_id"], 0x1A62)
        self.assertEqual(result["src_nwk"], 0x1234)
        self.assertEqual(result["channel"], 11)

    def test_sqlite_store(self):
        with tempfile.TemporaryDirectory() as td:
            store = StatsStore(Path(td) / "stats.sqlite", 11, Path("session.pcap"), None)
            packet = {
                "timestamp": 1.0, "frame_number": 1, "frame_length": 20,
                "channel": 11, "pan_id": 0x1A62, "protocols": "wpan",
                "nwk_frame_type": "", "aps_cluster": "", "zcl_cluster": "",
                "src_nwk": 0x1234, "dst_nwk": None, "src_mac16": None, "dst_mac16": None, "lqi": None, "rssi": "",
                "fcs_status": "", "has_expert_info": False,
                "is_truncated": False, "is_malformed": False,
            }
            resolution = {
                "network": {"epid": None},
                "source": {"status": "unknown_device", "name": None, "epid": None},
                "destination": {"status": "unresolved", "name": None, "epid": None},
            }
            store.add(packet, resolution)
            self.assertEqual(store.snapshot()["packet_count"], 1)
            self.assertEqual(store.snapshot()["endpoint_status"]["unknown_device"], 1)
            self.assertEqual(store.snapshot()["endpoint_status"]["unresolved"], 1)
            store.close()


    def test_nested_ek_packet_from_live_capture(self):
        from backend.analyzer import normalize_packet
        item = {
            "layers": {
                "wpan": {
                    "wpan_wpan_src16": "0xd5e0",
                    "wpan_wpan_dst_pan": "0x1b14",
                    "wpan_wpan_frame_length": "10",
                    "wpan_wpan_fcs_ok": True,
                    "wpan_wpan_dst16": "0xc8ff",
                    "wpan_wpan_frame_type": "0x0003",
                },
                "frame": {
                    "frame_frame_len": "12",
                    "frame_frame_number": "1",
                    "frame_frame_time_epoch": "2026-12-27T20:48:36.000000000Z",
                    "frame_frame_cap_len": "12",
                    "frame_frame_protocols": "wpan",
                },
            }
        }
        result = normalize_packet(item, 11)
        self.assertEqual(result["frame_number"], 1)
        self.assertEqual(result["frame_length"], 12)
        self.assertEqual(result["protocols"], "wpan")
        self.assertEqual(result["pan_id"], 0x1B14)
        self.assertEqual(result["src_mac16"], 0xD5E0)
        self.assertEqual(result["dst_mac16"], 0xC8FF)
        self.assertAlmostEqual(result["timestamp"], 1798404516.0, delta=1)
        self.assertEqual(result["fcs_status"], "True")
        self.assertIsNone(result["src_nwk"])
        self.assertIsNone(result["aps_cluster"])



    def test_cross_layer_device_aggregation(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "devices.tsv"
            path.write_text("\t".join(["00124b0000000001", "1a62", "d5e0", "Kitchen Sensor"]) + "\n", encoding="utf-8")
            resolver = DeviceResolver(path)
            wpan = {"pan_id": 0x1A62, "src_nwk": None, "src_mac16": 0xD5E0,
                    "dst_nwk": None, "dst_mac16": None}
            nwk = {"pan_id": 0x1A62, "src_nwk": 0xD5E0, "src_mac16": 0xD5E0,
                   "dst_nwk": None, "dst_mac16": None}
            rw = resolver.resolve_packet(wpan)
            rn = resolver.resolve_packet(nwk)
            self.assertEqual(rw["source"]["device_key"], rn["source"]["device_key"])
            self.assertEqual(rw["source"]["address_layer"], "wpan_short")
            self.assertEqual(rn["source"]["address_layer"], "nwk")

            store = StatsStore(Path(td) / "stats.sqlite", 11, Path("session.pcap"), path)
            base = {
                "timestamp": 1.0, "frame_number": 1, "frame_length": 20,
                "channel": 11, "pan_id": 0x1A62, "protocols": "wpan",
                "nwk_frame_type": None, "aps_cluster": None, "zcl_cluster": None,
                "src_nwk": None, "src_mac16": 0xD5E0, "dst_nwk": None, "dst_mac16": None,
                "lqi": None, "rssi": None, "fcs_status": None, "has_expert_info": False,
                "is_truncated": False, "is_malformed": False,
            }
            store.add(base, rw)
            store.add(dict(base, frame_number=2, protocols="wpan:zigbee_nwk", src_nwk=0xD5E0), rn)
            top = store.snapshot()["top_sources"]
            self.assertEqual(len(top), 1)
            self.assertEqual(top[0]["packets"], 2)
            self.assertEqual(top[0]["nwk_packets"], 1)
            self.assertEqual(top[0]["wpan_short_packets"], 1)
            store.close()


if __name__ == "__main__":
    unittest.main()
