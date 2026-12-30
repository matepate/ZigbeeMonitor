"""Model-fingerprinted upstream battery mappings; synthetic EK, not local PCAPs."""
import copy
import json
import tempfile
from pathlib import Path
import unittest

from backend.analyzer import DeviceResolver, normalize_packet
from backend.battery_decoders import DecoderRegistry, load_definitions, validate_definitions

ROOT = Path(__file__).resolve().parents[1]
RULES = load_definitions(ROOT / "config/battery_decoders.json")
REGISTRY = DecoderRegistry(RULES)
LEGACY = (
    "lumi.sensor_ht", "lumi.weather", "lumi.sensor_magnet",
    "lumi.sensor_magnet.aq2", "lumi.sensor_motion", "lumi.sensor_motion.aq2",
    "lumi.sensor_switch", "lumi.sensor_switch.aq2", "lumi.vibration.aq1",
    "lumi.sensor_wleak.aq1",
)
P1 = ("lumi.motion.ac02", "lumi.magnet.ac01")
# Independent synthetic typed diagnostic fields, including other uint16s.
TAGGED = bytes.fromhex("03281901216d0b0421a8130521f801")
# 0x0b6d = 2925 mV. State, voltage and other uint16 are separate elements.
STRUCTURE = bytes.fromhex("06001001216d0b21a801240000000000216e002050")


def packet(cluster, attr, kind, value, *, command=10, raw=True, manufacturer=True):
    header = bytes.fromhex("1c5f11" if manufacturer else "18") + bytes((7, command))
    record = (attr.to_bytes(2, "little") + (b"\x00" if command == 1 else b"")
              + bytes((kind,)) + value)
    layers = {"zbee_aps": {"zbee_aps_zbee_aps_cluster": hex(cluster)},
              "zbee_zcl": {"zbee_zcl_zbee_zcl_cmd_id": hex(command),
                           "zbee_zcl_zbee_zcl_type": "0",
                           "zbee_zcl_zbee_zcl_dir": True,
                           "zbee_zcl_zbee_zcl_attr_id": hex(attr),
                           "zbee_zcl_zbee_zcl_attr_data_type": hex(kind)}}
    fields = layers["zbee_zcl"]
    if command == 1:
        fields["zbee_zcl_zbee_zcl_attr_status"] = "0"
    if kind == 0x41:
        fields["zbee_zcl_zbee_zcl_attr_ostr"] = value[1:].hex(":")
    if kind == 0x42:
        fields["zbee_zcl_zbee_zcl_attr_str"] = "\ufffd"
        fields["zbee_zcl_zbee_zcl_attr_str_raw"] = value.hex()
    if raw:
        layers["zbee_zcl_raw"] = (header + record).hex()
    return layers


def blob(data=TAGGED):
    return bytes((len(data),)) + data


def decode(model, layers, manufacturer="LUMI"):
    return REGISTRY.decode(layers, {"manufacturer": manufacturer, "model_id": model})


class TestXiaomiUpstream(unittest.TestCase):
    def assert_reading(self, events, mv=2925, pct=50):
        voltage = [e for e in events if "battery_voltage_mv" in e]
        self.assertEqual(len(voltage), 1)
        self.assertEqual(voltage[0]["battery_voltage_mv"], mv)
        self.assertEqual(voltage[0]["verification_level"], "upstream_verified")
        self.assertFalse(voltage[0]["experimental"])
        self.assertEqual(voltage[0]["voltage_preference_seconds"], 10800)
        percentage = [e for e in events if "battery_pct" in e]
        if pct is None:
            self.assertEqual(percentage, [])
        else:
            self.assertEqual(len(percentage), 1)
            self.assertEqual(percentage[0]["battery_pct"], pct)
            self.assertEqual(percentage[0]["percentage_source"], "estimated")
            self.assertEqual(percentage[0]["verification_level"], "upstream_verified")

    def test_exact_legacy_fingerprints_and_both_string_types(self):
        for model in LEGACY:
            for kind in (0x41, 0x42):
                with self.subTest(model=model, kind=kind):
                    self.assert_reading(decode(model, packet(0, 0xff01, kind, blob())))

    def test_exact_p1_fingerprints(self):
        for model in P1:
            with self.subTest(model=model):
                events = decode(model, packet(0xfcc0, 0xf7, 0x41, blob()))
                self.assert_reading(events, pct=None if model == "lumi.magnet.ac01" else 50)
                self.assertEqual(events[0]["source_cluster"], 0xfcc0)

    def test_ff02_known_mija_models_both_commands(self):
        for model in ("lumi.sensor_motion", "lumi.sensor_magnet"):
            for command in (1, 10):
                with self.subTest(model=model, command=command):
                    layers = packet(0, 0xff02, 0x4c, STRUCTURE, command=command)
                    layers["zbee_zcl"]["zbee_zcl_zbee_zcl_attr_data_type"] = ["0x4c","0x10","0x21","0x24","0x20"]
                    self.assert_reading(decode(model, layers))

    def test_documented_upstream_ff02_report(self):
        # Factual ZCL bytes in deCONZ issue #1069, not from the user's PCAP.
        pdu = bytes.fromhex("1c3412020a02ff4c0600100121d10b21a801240000000000216e002050")
        layers = packet(0,0xff02,0x4c,pdu[8:])
        layers["zbee_zcl_raw"] = pdu.hex()
        self.assert_reading(decode("lumi.sensor_magnet",layers),3025,100)

    def test_char_raw_without_protocol_and_protocol_without_char_raw(self):
        layers = packet(0, 0xff01, 0x42, blob(), raw=False)
        self.assert_reading(decode("lumi.weather", layers))
        del layers["zbee_zcl"]["zbee_zcl_zbee_zcl_attr_str_raw"]
        self.assertEqual(decode("lumi.weather", layers), [])
        layers = packet(0, 0xff01, 0x42, blob())
        del layers["zbee_zcl"]["zbee_zcl_zbee_zcl_attr_str_raw"]
        self.assert_reading(decode("lumi.weather", layers))
        # Prefix of the protocol-level raw field may be duplicated in EK.
        layers["zbee_zcl"]["zbee_zcl_zbee_zcl_raw"] = layers.pop("zbee_zcl_raw")
        self.assert_reading(decode("lumi.weather", layers))

    def test_standard_octet_string_no_raw_export(self):
        self.assert_reading(decode("lumi.weather", packet(0,0xff01,0x41,blob(),raw=False)))

    def test_no_assumption_for_unlisted_models_clusters_or_maker(self):
        layers = packet(0, 0xff01, 0x41, blob())
        for model in ("lumi.weather.extra", "lumi.magnet.ac01", "lumi.unknown"):
            self.assertEqual(decode(model, layers), [])
        self.assertEqual(decode("lumi.weather", layers, "OTHER"), [])
        self.assertEqual(decode("lumi.weather", packet(0xfcc0, 0xf7, 0x41, blob())), [])
        self.assertEqual(decode("lumi.sensor_magnet.aq2", packet(0,0xff02,0x4c,STRUCTURE)), [])
        self.assertEqual(decode("lumi.sensor_switch", packet(0,0xff02,0x4c,STRUCTURE)), [])

    def test_normalization_is_lossless_in_and_normalized_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"devices.tsv"
            epid, ieee = "00124b0000000001", "00158d0000000011"
            path.write_text(f"{epid}\t1234\t1806\tWeather\n")
            Path(str(path)+".metadata.json").write_text(json.dumps({
                "schema_version":1,
                "devices":[{"name":"Weather","extpanid":epid,"pan_id":"1234","nwk":"1806",
                            "ieee":ieee,"manufacturer":"LUMI","model_id":"lumi.weather"}]
            }))
            resolver = DeviceResolver(path)
            layers = packet(0,0xff01,0x42,blob())
            layers.update({"frame.time_epoch":100,"frame.len":40,"frame.cap_len":40,
                           "wpan.dst_pan":0x1234,"wpan.src16":0x1806,"wpan.dst16":0,
                           "wpan.fcs_ok":True,"zbee_nwk.src":0x1806,"zbee_nwk.dst":0})
            normalized = normalize_packet({"layers":layers},11,resolver,REGISTRY)
            self.assert_reading(normalized["battery_events"])
            out = json.dumps(normalized)
            self.assertNotIn(layers["zbee_zcl_raw"],out)
            self.assertNotIn("zbee_zcl_raw",out)
            layers["wpan.fcs_ok"]=False
            self.assertEqual(normalize_packet({"layers":layers},11,resolver,REGISTRY)["battery_events"],[])

    def test_bad_values_and_conflicting_sources(self):
        for data in (b"\x01\x21\x00\x00", b"\x01\x21\xff\xff",
                     TAGGED[:-1], TAGGED+b"\x00\x00", TAGGED+b"\x01\x21\x00\x0c",
                     b"\x01\x20\x20", b"\x01\x21\x01\x00"):
            with self.subTest(data=data.hex()):
                self.assertEqual(decode("lumi.weather", packet(0,0xff01,0x41,blob(data))), [])
        self.assert_reading(decode("lumi.weather",packet(0,0xff01,0x41,blob(TAGGED+b"\x00"))))
        layers = packet(0,0xff01,0x42,blob())
        layers["zbee_zcl"]["zbee_zcl_zbee_zcl_attr_str_raw"] = blob(TAGGED.replace(b"\x6d\x0b",b"\x6e\x0b")).hex()
        self.assertEqual(decode("lumi.weather",layers), [])

    def test_raw_structure_not_guessed_from_flattened_values(self):
        layers = packet(0,0xff02,0x4c,STRUCTURE,raw=False)
        layers["zbee_zcl"]["zbee_zcl_zbee_zcl_attr_uint16"] = [2925,424]
        self.assertEqual(decode("lumi.sensor_motion", layers), [])
        for bad in (STRUCTURE[:-1], STRUCTURE + b"\x00", b"\xff\xff" + STRUCTURE[2:]):
            self.assertEqual(decode("lumi.sensor_motion", packet(0,0xff02,0x4c,bad)), [])

    def test_bad_header_length_status_encryption_and_multiple_attributes(self):
        good = packet(0,0xff01,0x42,blob(),command=1)
        for field in ("zbee_zcl_raw",):
            for bad_pdu in (b"\x01"+bytes.fromhex(good[field])[1:],
                            bytes.fromhex(good[field])[:-1],
                            bytes.fromhex(good[field])+b"\x00",
                            bytes.fromhex(good[field])[:7]+b"\x86"+bytes.fromhex(good[field])[8:]):
                layers = copy.deepcopy(good)
                layers[field] = bad_pdu.hex()
                self.assertEqual(decode("lumi.weather", layers), [])
        layers = copy.deepcopy(good)
        layers["zbee_zcl"]["zbee_zcl_zbee_zcl_attr_id"] = ["0xff01", "0x0005"]
        self.assertEqual(decode("lumi.weather", layers), [])
        layers = packet(0,0xff01,0x41,blob(),raw=False)
        layers["zbee_zcl"]["zbee_zcl_zbee_zcl_dir"]=False
        self.assertEqual(decode("lumi.weather",layers),[])
        layers = copy.deepcopy(good)
        layers["zbee_sec"] = {"zbee_sec_zbee_sec_encrypted_payload": "1234"}
        self.assertEqual(decode("lumi.weather", layers), [])
        layers = copy.deepcopy(good)
        layers["_ws_malformed"] = {}
        self.assertEqual(decode("lumi.weather", layers), [])

    def test_curve_endpoint_saturation_only_when_configured(self):
        for mv,pct in ((2800,0),(2850,0),(2925,50),(3000,100),(3133,100)):
            with self.subTest(mv=mv):
                self.assert_reading(decode("lumi.weather",packet(0,0xff01,0x41,
                    blob(b"\x01\x21"+mv.to_bytes(2,"little")))),mv,pct)
        self.assert_reading(decode("lumi.magnet.ac01",packet(0xfcc0,0xf7,0x41,
                    blob(b"\x01\x21"+(3600).to_bytes(2,"little")))),3600,None)

    def test_raw_ek_opt_in_and_schema(self):
        self.assertTrue(REGISTRY.requires_raw_ek)
        self.assertFalse(DecoderRegistry([dict(r,enabled=False) for r in RULES]).requires_raw_ek)
        base = next(r for r in RULES if r["model_id"] == "lumi.weather")
        for patch in ({"raw_zcl":"yes"},{"field":"data.data"},{"voltage_curve_clamp":1}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                validate_definitions({"schema_version":1,"definitions":[dict(base,**patch)]})


if __name__ == "__main__":
    unittest.main()
