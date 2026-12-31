"""Regression on the provided 3RDS17BZ summary: clear flags are not percentages."""
from collections import Counter
import unittest
from scripts.verify_battery_decoders import battery_measurement_counts,fingerprint_diagnostics
from backend.battery_decoders import load_definitions
from pathlib import Path

class VerifierDiagnosticsTests(unittest.TestCase):
    def test_ias_only_capture_shape(self):
        counts=Counter()
        battery_measurement_counts([{"decoder":"ias_zone","battery_low":False}]*38,counts)
        self.assertEqual(counts["low_alarm_clear"],38)
        self.assertEqual(counts["percentage_reported"],0)
        self.assertEqual(counts["percentage_estimated"],0)
        self.assertEqual(counts["voltage"],0)
        battery_measurement_counts([{"battery_pct":0,"percentage_source":"reported"},
                                    {"battery_pct":42,"percentage_source":"estimated"},
                                    {"battery_voltage_mv":3100},{"battery_pct":None},
                                    {"battery_voltage_mv":None},{"battery_low":True}],counts)
        self.assertEqual(counts["percentage_reported"],1)
        self.assertEqual(counts["percentage_estimated"],1)
        self.assertEqual(counts["voltage"],1)
        self.assertEqual(counts["percentage_unknown"],1)
        self.assertEqual(counts["voltage_unknown"],1)
        self.assertEqual(counts["low_alarm_asserted"],1)
    def test_exact_fingerprint_mismatch_is_visible(self):
        rules=load_definitions(Path(__file__).resolve().parents[1]/"config/battery_decoders.json")
        lines=fingerprint_diagnostics({"manufacturer":"Different spelling","model_id":"3RDS17BZ"},rules,[])
        self.assertIn("Different spelling",lines[0])
        self.assertIn("ThridReality Inc.",lines[1])
        self.assertIn("Third Reality, Inc",lines[1])
        self.assertIn("third-reality-3rds17bz-standard-battery",lines[1])
        self.assertIn("Standard ZCL and IAS remain available",lines[2])
