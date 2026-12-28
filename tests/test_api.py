import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.api import DashboardRepository


class DashboardRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "monitor.sqlite3"
        db = sqlite3.connect(self.path)
        db.executescript("""
        CREATE TABLE capture_sessions(
          id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL,
          channel INTEGER NOT NULL, pcap_path TEXT, device_map_path TEXT
        );
        CREATE TABLE packets(
          id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, timestamp REAL NOT NULL,
          frame_number INTEGER, channel INTEGER NOT NULL, pan_id INTEGER, epid TEXT,
          frame_length INTEGER, protocols TEXT, nwk_frame_type TEXT, aps_cluster TEXT,
          zcl_cluster TEXT, src_nwk INTEGER, src_mac16 INTEGER, src_address_layer TEXT,
          src_device_key TEXT, src_status TEXT, src_name TEXT, dst_nwk INTEGER,
          dst_mac16 INTEGER, dst_address_layer TEXT, dst_device_key TEXT, dst_status TEXT,
          dst_name TEXT, lqi INTEGER, rssi TEXT, fcs_status TEXT,
          has_expert_info INTEGER NOT NULL, is_truncated INTEGER NOT NULL,
          is_malformed INTEGER NOT NULL
        );
        INSERT INTO capture_sessions VALUES(1,1000,NULL,11,'capture.pcap','devices.tsv');
        INSERT INTO packets(
          id,session_id,timestamp,channel,pan_id,epid,protocols,
          src_nwk,src_mac16,src_address_layer,src_device_key,src_status,src_name,
          dst_status,has_expert_info,is_truncated,is_malformed
        ) VALUES
          (1,1,1001,11,6940,'00124b0001abcdef','wpan',NULL,54752,'wpan_short',
           '00124b0001abcdef:1b14:d5e0','known','Sensor A','unresolved',0,0,0),
          (2,1,1002,11,6940,'00124b0001abcdef','wpan:zbee_nwk:data',54752,NULL,'nwk',
           '00124b0001abcdef:1b14:d5e0','known','Sensor A','unresolved',0,0,0);
        """)
        db.commit()
        db.close()
        self.repo = DashboardRepository(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_device_aggregation_merges_layers(self):
        devices = self.repo.devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["device_key"], "00124b0001abcdef:1b14:d5e0")
        self.assertEqual(devices[0]["packet_count"], 2)
        self.assertEqual(devices[0]["nwk_packets"], 1)
        self.assertEqual(devices[0]["wpan_short_packets"], 1)

    def test_status_and_incremental_packets(self):
        self.assertEqual(self.repo.status()["packet_count"], 2)
        self.assertEqual([p["id"] for p in self.repo.packets(10, 1, 1)], [2])
        self.assertEqual(self.repo.errors()["malformed"], 0)


    def test_airtime_aggregates_network_and_source_once(self):
        import time
        db = sqlite3.connect(self.path)
        db.execute("""INSERT INTO packets(
            id,session_id,timestamp,channel,pan_id,epid,frame_length,
            src_device_key,src_name,src_status,has_expert_info,is_truncated,is_malformed
        ) VALUES(3,1,?,11,6940,'00124b0001abcdef',100,
                 '00124b0001abcdef:1b14:d5e0','Sensor A','known',0,0,0)""",
                   (time.time(),))
        db.commit()
        db.close()
        result = self.repo.airtime(60)
        self.assertEqual(result["sampled_packets"], 1)
        self.assertAlmostEqual(result["total_airtime_ms"], 3.392, places=3)
        self.assertEqual(len(result["networks"]), 1)
        self.assertEqual(len(result["devices"]), 1)
        self.assertAlmostEqual(result["devices"][0]["utilization_pct"],
                               result["total_utilization_pct"], places=4)


if __name__ == "__main__":
    unittest.main()
