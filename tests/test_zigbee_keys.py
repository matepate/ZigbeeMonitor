import csv
import json
import tempfile
import unittest
from pathlib import Path

from backend.zigbee_keys import create_tshark_key_config, load_network_keys, key_redactor


class ZigbeeKeyConfigTests(unittest.TestCase):
    def test_loads_network_scoped_nwk_and_link_keys(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "keys.json"
            path.write_text(json.dumps({
                "networks": [{
                    "name": "Lab",
                    "epid": "0x00124b0000000001",
                    "network_keys": [{"label": "NWK active", "key": "00112233445566778899aabbccddeeff"}],
                    "link_keys": ["ffeeddccbbaa99887766554433221100"]
                }]
            }), encoding="utf-8")
            records = load_network_keys(path)
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]["epid"], "00124b0000000001")
            self.assertEqual(records[0]["kind"], "network")
            self.assertEqual(records[1]["kind"], "link")

    def test_duplicate_keys_are_written_once(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "keys.json"
            path.write_text(json.dumps({"networks": [
                {"epid": "00124b0000000001", "network_keys": ["00112233445566778899aabbccddeeff"]},
                {"epid": "00124b0000000002", "network_keys": ["00112233445566778899aabbccddeeff"]}
            ]}), encoding="utf-8")
            self.assertEqual(len(load_network_keys(path)), 1)

    def test_redacts_configured_key_format_variants(self):
        redact = key_redactor([{"key": "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"}])
        for value in ("00112233445566778899aabbccddeeff", "00-11-22-33-44-55-66-77-88-99-aa-bb-cc-dd-ee-ff", "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"):
            self.assertEqual(redact(f"invalid UAT row: {value}"), "invalid UAT row: [REDACTED KEY]")

    def test_rejects_bad_key(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "keys.json"
            path.write_text(json.dumps({"networks": [{"epid": "00124b0000000001", "network_keys": ["not-a-key"]}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_network_keys(path)

    def test_writes_private_wireshark_uat_file(self):
        records = [{"key": "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF", "label": "Lab [00124b0000000001] - NWK", "epid": "00124b0000000001", "kind": "network"}]
        temp = create_tshark_key_config(records)
        try:
            path = Path(temp.name) / "zigbee_pc_keys"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with path.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.reader(handle))
            self.assertEqual(rows[0][0], records[0]["key"])
            self.assertEqual(rows[0][1], "Normal")
            self.assertIn("00124b0000000001", rows[0][2])
        finally:
            temp.cleanup()


if __name__ == "__main__":
    unittest.main()
