# Adaptive battery and device monitoring — release candidate

This candidate extends the device-monitoring release. It remains entirely passive: no messages are sent to the Zigbee network. It uses the same capture process, capture SQLite database, separate alert SQLite database, API and Docker Compose arrangement.

## Tabbed dashboard update

The dashboard now has six primary tabs and sixteen views. Every existing
panel, chart and all 24 original sortable tables remain available (25
including Foreign devices); the compact
Overview links to the full details. See the [complete panel map](HISTORICAL_DASHBOARD.md#tabbed-dashboard).
The layout-only update did not require a backend rebuild. The new
Foreign devices view adds a passive API and additive packet columns.
For the foreign-device update, restart the single capture supervisor
with the updated source so it can migrate SQLite and record IEEE and
identity evidence. Rebuild API and web (`docker compose up -d --build api web`).
Existing database and PCAP retention, decoder definitions and MQTT remain
unchanged. See [Foreign devices](../README.md#foreign-devices) for the optional
offline IEEE manufacturer lookup and limitations.

## Upgrade

1. Stop the old capture supervisor. Back up the capture and alert databases using the existing backup procedure. Keep the prior source and config files.
2. Run the existing `exporter/export_zigbee_epid.py --network ... --output data/zigbee_devices.tsv` command again (repeat `--network` and your ioBroker options as before). Use a full export, not `--types-only`.
3. Install the candidate code. Merge settings from `config/alerts.json` into your local configuration, preserving MQTT credentials, keys, retention and paths. Merge the shipped enabled definitions from `config/battery_decoders.json` into your local copy (including all new exact-model Xiaomi/Aqara, IKEA and Tuya rules), replacing earlier definitions with the same name. Remove the obsolete experimental `lumi-motion-fcc0-candidate` and any other earlier local trial of a now-shipped mapping; equally specific duplicate rules will conflict. If you manually installed the earlier suggested exact-build IKEA rule `ikea-e1525-e1745-legacy-battery`, remove it so it does not shadow the shipped upstream-verified range. Preserve your other verified custom definitions and keep unverified examples disabled.
4. Restart the capture supervisor (host or capture overlay), then rebuild/restart the API and frontend with the existing `docker compose up -d --build` workflow. The capture writer automatically adds the new tables and columns. No SQL data conversion or external dependency is required.
5. Check `GET /api/device-monitoring`, and the Battery & device activity dashboard. Confirm a known device's IEEE, ExtPANID, manufacturer and model. Allow the learning period to accumulate live evidence.

Do not run two capture writers on the same DB. The existing PCAP-disabled configuration remains supported.

## Metadata and identity

The new `zigbee_devices.tsv.metadata.json` file accompanies the original unchanged TSV, .types.tsv and .power.tsv files. It contains exact exported IEEE, network IDs, coordinator, model/manufacturer strings, ioBroker name, firmware, software build and battery type if explicitly present. Missing values are null. No firmware or battery chemistry is inferred. Commercial model is exported only if a distinct source field exists. Re-export after changes to network addresses; the capture freezes its inventory at startup. Conflicting metadata is rejected. An IEEE source address in a frame is used to reject a contradictory short-address mapping.

Persistent state uses lowercase `extpanid:ieee` (16 hex digits each). Existing API and graph short identities remain `extpanid:pan:nwk`. A short-address-only export retains the old per-session behavior and does not learn persistent intervals. A frozen map cannot detect an address reassignment if the packet has no explicit IEEE address; correct, current exports are essential. Same-PAN ambiguous networks remain unresolved.

## Decoder framework

`backend/battery_decoders.py` separates typed decoder functions from packet normalization and storage. The registry produces normalized field-level events; it does not retain proprietary payload bytes or keys. Standard ZCL 0x0001 attributes 0x0020 (100 mV units) and 0x0021 (half-percent units) and IAS 0x0500 status bit 3 are enabled without a fingerprint. Global reports and read responses are accepted; invalid, sentinel, ambiguous, malformed, encrypted and truncated reports are excluded or represented as unknown, never zero. IAS status notifications are separate from percentage readings.

| Decoder | Candidate support | Validation status |
|---|---|---|
| Standard ZCL | Voltage and percentage | Synthetic EK unit tests; official field registry |
| IAS Zone | Status attribute and status-change notification | Synthetic EK unit tests; official field registry |
| LUMI `lumi.sen_ill.mgl01` | FCC0/00F7 tag 1, unsigned 16-bit little-endian millivolts | Enabled; five distinct captured payloads, 12 frames, compared with ioBroker; firmware unspecified |
| Xiaomi/Aqara/Lumi: 12 additional exact models | Basic/FF01, selected Mija Basic/FF02, P1 FCC0/F7 | 14 enabled, upstream-verified mapping rules; synthetic regression coverage, local RF/firmware validation pending |
| Tuya/MOES/Avatto | Typed EF00 datapoint payload, exact manufacturer/model fingerprint and configured command/type | 79 enabled upstream-verified definitions for 75 exact fingerprints; synthetic tests, local RF verification pending; [model catalog](TUYA_BATTERY_DECODERS.md) |
| IKEA E1525/E1745 | Exact `IKEA of Sweden / TRADFRI motion sensor` with numerical software-build ranges | Upstream verified; synthetic regression reports for actual exported build `2.0.022`, no local RF samples |
| Other IKEA | 12 additional exact Zigbee model fingerprints: 11 firmware-dependent pairs plus wireless dimmer | 23 new upstream-verified rules; newer standard devices need no custom override; local RF samples pending |
| Custom | Explicit attribute field, scaling, enumeration, calibrated voltage curve | Configuration tested synthetically |

### Upstream-verified Xiaomi / Aqara models

All mappings require the exact inventory manufacturer `LUMI` and exact Zigbee model ID, not a marketing name or the `lumi.*` prefix. The [Zigbee2MQTT device definitions](https://github.com/Koenkk/zigbee-herdsman-converters/blob/master/src/devices/lumi.ts) explicitly select a Lumi Basic converter for the ten legacy models and a Lumi-specific converter for the P1 pair. The [ZHA common Xiaomi cluster handler](https://github.com/zigpy/zha-device-handlers/blob/dev/zhaquirks/xiaomi/__init__.py) establishes the tag-1 voltage and FF02 element-2 semantics; [ZHA tests](https://github.com/zigpy/zha-device-handlers/blob/dev/tests/test_xiaomi.py) include a Basic/FF01 binary character string for the vibration sensor and a Basic/FF02 structure for the original Mija motion sensor. The [deCONZ Xiaomi reporting notes](https://github.com/dresden-elektronik/deconz-rest-plugin/wiki/Xiaomi-manufacturer-specific-clusters,-attributes-and-attribute-reporting) also document FF01 on several Aqara legacy sensors. The [deCONZ FF02 door/window sensor report](https://github.com/dresden-elektronik/deconz-rest-plugin/issues/1069) corroborates the Mija contact sensor's layout. The [MCCGQ13LM upstream hardware report](https://github.com/Koenkk/zigbee-herdsman-converters/issues/13467) confirms F7 and standard battery reports on build 20210408, with the corresponding converter change reflected in the current device definition.

| Zigbee model ID | Commercial model | Enabled proprietary mapping |
|---|---|---|
| `lumi.sensor_ht` | WSDCGQ01LM | Basic / FF01, tag 01 |
| `lumi.weather` | WSDCGQ11LM | Basic / FF01, tag 01 |
| `lumi.sensor_magnet` | MCCGQ01LM | Basic / FF01, tag 01; FF02, element 2 |
| `lumi.sensor_magnet.aq2` | MCCGQ11LM | Basic / FF01, tag 01 |
| `lumi.sensor_motion` | RTCGQ01LM | Basic / FF01, tag 01; FF02, element 2 |
| `lumi.sensor_motion.aq2` | RTCGQ11LM | Basic / FF01, tag 01 |
| `lumi.sensor_switch` | WXKG01LM | Basic / FF01, tag 01 |
| `lumi.sensor_switch.aq2` | WXKG11LM | Basic / FF01, tag 01 |
| `lumi.vibration.aq1` | DJT11LM | Basic / FF01, tag 01 |
| `lumi.sensor_wleak.aq1` | SJCGQ11LM | Basic / FF01, tag 01; standard IAS also applies |
| `lumi.motion.ac02` | RTCGQ14LM / MS-S02 | FCC0 / 00F7, tag 01 |
| `lumi.magnet.ac01` | MCCGQ13LM | FCC0 / 00F7, tag 01, voltage only |

These are upstream converter-supported mappings, not claims that every firmware emits every listed attribute. FF02 is enabled only for the two Mija fingerprints with corroborating evidence, not all Basic-cluster devices. FF01/F7 voltage is unsigned 16-bit little-endian millivolts; FF02 is a typed ZCL structure, not a tagged string, and the second element must be an unsigned 16-bit value. Other diagnostic tags are not interpreted. The standards-based decoder remains available for valid standard voltage and percentage reports and IAS low-battery flags.

The 11 legacy/P1 motion models use the 2850–3000 mV linear percentage approximation specified for those models by Zigbee2MQTT, bounded to 0–100% (saturation below/above the range, no extrapolation). Raw voltages outside 2000–3600 mV are rejected for these rules. The result is explicitly `estimated`, never `reported`; the curve is a primary-cell heuristic, not a measured state of charge. ZHA uses a different voltage-to-percentage function, so integrations may show different estimates; this is intentionally a Zigbee2MQTT-like approximation. P1 contact (`lumi.magnet.ac01`) can use different battery chemistries, so no estimate is enabled for it by default (accepted range 1500–4500 mV). The capture-verified illuminance decoder remains voltage-only. Users can remove the model's curve or replace it with a chemistry-specific calibration. Reported percentages are not overwritten by estimates, and estimates are excluded from lifetime projections. All new proprietary voltage rules use the existing configurable three-hour preference window to avoid a coarse standard ZCL voltage overwriting the high-resolution voltage; this window is a chosen default, not a measured interval for every sensor.

### Lossless EK fields and capture verification

Legacy Xiaomi devices sometimes encode binary diagnostics in ZCL character strings (type 0x42), while newer devices may report an octet string (0x41). A rendered character string is not a reliable representation of the original bytes. Enabled definitions with `raw_zcl: true` automatically make live TShark use `-T ek -x` to expose lossless raw bytes. The decoder accepts octet field `zbee_zcl.attr.ostr`, length-prefixed raw character string `zbee_zcl.attr.str_raw`, or complete decrypted `zbee_zcl_raw` (including equivalent EK-prefixed names). Raw fields are cross-checked when more than one exists. A complete raw ZCL PDU is required for FF02. The parser checks command, attribute, direction, length, data type, read status and the full typed payload. A documented single trailing NUL in a complete tagged payload is tolerated; truncated, duplicate, ambiguous, malformed, encrypted, or conflicting data is not guessed. It never uses raw radio frame bytes or reverses a displayed string. Raw EK remains transient unless the existing sensitive diagnostic option is explicitly enabled; this adds local processing/pipe overhead, not Zigbee transmissions or PCAP dependence.

The field registry documents the base fields in Wireshark 4.2, and the [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) describes `-x` for raw EK output. Actual field exposure and decrypted PDU completeness depend on the installed dissector. We have not run TShark 4.2 or replayed real RF captures in this environment. If bytes are absent, length metadata is inconsistent, or multiple attributes can't be safely associated, no proprietary reading is emitted. Use the included offline verifier with local keys and the matching exported inventory:

```bash
python scripts/verify_battery_decoders.py --list-devices
python scripts/verify_battery_decoders.py --pcap /path/to/capture.pcap \
  --device-key EXTPANID:IEEE --channel 11
# Only for inspecting private local decoded fields:
python scripts/verify_battery_decoders.py --pcap /path/to/capture.pcap \
  --device-key EXTPANID:IEEE --channel 11 --show-payloads
```

Replace the placeholder identity with actual hexadecimal ExtPANID:IEEE. The verifier automatically requests raw EK for matched raw-byte decoders; by default it prints only field counts, normalized values and provenance. `--show-payloads` may reveal private decrypted sensor data. Compare timestamps and voltage against ioBroker; retain independent payloads (not retransmission copies) and note the firmware/build before promoting a definition to `capture_verified`. Do not upload network keys or complete diagnostic data. Regression tests exercise every new model fingerprint, both string formats, FF02 and read responses, incorrect metadata, unknown values and malformed/ambiguous inputs. The model matrix is tested using synthetic EK records, with an additional regression for the documented upstream deCONZ FF02 ZCL payload (3025 mV); neither provides new user-capture evidence.


### Verified illuminance sensor: LUMI `lumi.sen_ill.mgl01`

The delivered definition matches the exact manufacturer `LUMI` and model `lumi.sen_ill.mgl01`. The 2026-12-30 capture contains attribute reports for cluster 0xFCC0 / attribute 0x00F7 (octet string, type 0x41), exposed as `zbee_zcl.attr.ostr` by TShark. Tag 0x01 / type 0x21 contains 3132, 3134, 3134, 3134 and 3138 mV in five distinct payloads (12 frames). Standard ZCL 0x0020 reported 3100 mV; ioBroker reported 3133 mV. The five original byte strings are regression fixtures in `tests/fixtures/lumi_sen_ill_mgl01_fcc0.json` (without network or device addresses). Tests reconstruct the relevant EK fields; this is not a full PCAP replay. The actual unit's firmware was not supplied, so compatibility with every firmware is not established. Other tags are not interpreted as battery readings. No percentage or chemistry is inferred from this voltage.

The model-specific definition sets `voltage_preference_seconds: 10800` (three hours, a conservative window based on the approximately 55-minute observed reporting interval). Before the first valid proprietary report, standard voltage is used. During the window, the most recent valid proprietary voltage and its original timestamp/decoder remain selected, even when a standard report arrives later. On expiry, a newer valid nonpreferred report is selected if available; otherwise the last known proprietary voltage stays visible with a stale label. A new valid proprietary report immediately restores preference. Invalid or malformed reports do not erase a valid preferred reading. No voltage-only report clears a percentage.

Both measurements are retained in normalized history, with `voltage_preference_seconds` identifying preferred-source reports. Separate source state survives retention and restarts for IEEE-identified devices. The dashboard shows millivolts, the selected decoder and source status; the history chart distinguishes preferred and other source readings. Merely switching between coarse and precise sources is not counted as a battery-value change.

### Upstream-verified IKEA battery scaling

The [Zigbee2MQTT IKEA device definitions](https://github.com/Koenkk/zigbee-herdsman-converters/blob/master/src/devices/ikea.ts) explicitly select either the [IKEA battery converter](https://github.com/Koenkk/zigbee-herdsman-converters/blob/master/src/lib/ikea.ts) or standard battery conversion. All shipped IKEA overrides match the exact manufacturer `IKEA of Sweden` and the Zigbee Basic model ID (not the commercial product number). They interpret Power Configuration cluster 0x0001, attribute 0x0021; they do not change standard battery voltage.

| Exact Zigbee model ID | Commercial model / family (Zigbee2MQTT) | Firmware cutover | Pre-cutover scale | At/after cutover scale |
|---|---|---|---|---|
| `TRADFRI motion sensor` | E1525/E1745 TRÅDFRI motion | 2.4.0 | × 1 | × 0.5 |
| `TRADFRI remote control` | E1524/E1810 five-button remote | 2.4.0 | × 1 | × 0.5 |
| `Remote Control N2` | E2001/E2002/E2313 STYRBAR | 2.4.0 | × 1 | × 0.5 |
| `TRADFRI on/off switch` | E1743 remote | 2.4.0 | × 1 | × 0.5 |
| `KNYCKLAN Open/Close remote` | E1841 water valve remote | 2.4.0 | × 1 | × 0.5 |
| `TRADFRI SHORTCUT Button` | E1812 shortcut button | 2.4.0 | × 1 | × 0.5 |
| `SYMFONISK Sound Controller` | E1744 first generation sound remote | 2.4.0 | × 1 | × 0.5 |
| `TRADFRI open/close remote` | E1766 blind remote | 2.4.0 | × 1 | × 0.5 |
| `FYRTUR block-out roller blind` | E1757 FYRTUR | 2.4.0 | × 1 | × 0.5 |
| `KADRILJ roller blind` | E1926 KADRILJ (Z2M identifier) | 2.4.0 | × 1 | × 0.5 |
| `PRAKTLYSING cellular blind` | E2102 PRAKTLYSING | 2.4.0 | × 1 | × 0.5 |
| `TREDANSEN block-out cellul blind` | E2103 TREDANSEN | **24.4.13** | × 1 | × 0.5 |
| `TRADFRI wireless dimmer` | ICTC-G-1 rotating dimmer | None in upstream | × 1 (all builds) | × 1 (all builds) |

The two motion-sensor definitions remain unchanged; 23 new definitions cover 12 additional fingerprints. All 25 shipped IKEA rules have level `upstream_verified`. The current upstream `ikeaBattery()` converter uses the numeric threshold 2.4.0 for the listed families except model E2103, which has an explicit 24.4.13 threshold. The original rotating dimmer uses the explicit unconditional `dontDividePercentage` setting rather than `ikeaBattery()`. We therefore require the exact dimmer fingerprint with `firmware_independent: true`, not a wildcard for all IKEA products. Exact custom firmware/build rules can override it.

[ZHA's firmware-dependent correction](https://github.com/zigpy/zha-device-handlers/pull/2948), [current ZHA regression discussion](https://github.com/zigpy/zha-device-handlers/issues/5579), and [device/build comparisons](https://github.com/zigpy/zha-device-handlers/issues/2203) corroborate that old and new builds may report the same attribute with different units. ZHA's original fix and the [deCONZ blind definition](https://github.com/dresden-elektronik/deconz-rest-plugin/blob/master/devices/ikea/blind.json) use a different broad major-version test, not the precise Zigbee2MQTT cutovers. This release intentionally follows the Zigbee2MQTT device/converter mapping (consistent with the ioBroker converter ecosystem); the references do not establish unanimous agreement on all intermediate releases. A [published device observation](https://github.com/iamtrep/hubitat/blob/main/docs/hubitat-device-reference.md#firmware-build-and-battery-scale) also reports a valid raw value of 196 on TREDANSEN 24.4.13. Local captures are still required before promoting any unit to `capture_verified`.

#### Calculation and firmware handling

| Example fingerprint / build | Raw 80 | Raw 100 | Raw 200 |
|---|---:|---:|---:|
| TRÅDFRI motion, 2.0.022 | 80% | 100% | Unknown |
| TRÅDFRI five-button remote, 2.3.079 | 80% | 100% | Unknown |
| TRÅDFRI five-button remote, 2.4.0 | 40% | 50% | 100% |
| TREDANSEN, 24.4.11 | 80% | 100% | Unknown |
| TREDANSEN, 24.4.13 | 40% | 50% | 100% |
| ICTC-G-1, any build | 80% | 100% | Unknown |

Legacy raw range is 0–100; standard raw range is 0–200. Invalid or reserved values are unknown, including 255 and values 101–200 on an old build. A matched scaling rule does not fall through to generic division on an invalid value. Both successful read responses and attribute reports use the same interpretation. Percentage source remains `reported`; no battery chemistry or voltage-to-percentage estimate is inferred.

Use the actual software build ID exported from the Zigbee Basic cluster 0x4000, not OTA file version (hex), hardware version or manufactured date. Build components are compared numerically, not lexicographically; zero padding is accepted. Missing, nonnumeric or ambiguous builds (including packed eight-digit strings, prereleases and multiple-version strings) do not select a range. For a fingerprint with firmware-dependent rules, the existing standard ZCL × 0.5 fallback remains explicitly **experimental** in this case, not a confirmed percentage. Exact build/firmware overrides take priority over a range; conflicting equally specific rules are not selected. Unrecognized or missing builds do not prevent the model-only ICTC-G-1 rule from matching. Re-export inventory after firmware upgrades, then restart capture. The supplied ioBroker E1525/E1745 build `2.0.022` still selects × 1.

Previously retained generic standard-ZCL percentages for these exact fingerprints could have been decoded with the wrong scale. Their effective verification is now experimental in state, history, alerts and analytics, even if a prior release marked the generic decoder upstream-verified. Values and timestamps are preserved; no raw values are reconstructed or re-scaled. Explicit capture-verified provenance is preserved. After a fresh report, the correct selected decoder is shown. Switching decoder/scale also breaks the comparable discharge trend, avoiding a spurious replacement or rapid discharge inference from an old scale.

#### Newer models with standard ZCL reporting

The upstream definitions select standard battery decoding for the following Zigbee model IDs. Existing standard voltage/percentage decoders already cover them, so no additional correction is enabled, even if their firmware begins with 1.x or 2.x:

| Zigbee model ID | Product |
|---|---|
| `RODRET Dimmer`, `RODRET wireless dimmer` | E2201 |
| `SOMRIG shortcut button` | E2213 |
| `SYMFONISK sound remote gen2` | E2123 |
| `VALLHORN Wireless Motion Sensor` | E2134 |
| `PARASOLL Door/Window Sensor` | E2013 |
| `BADRING Water Leakage Sensor` | E2202 |
| `09B9`, `09BA` | E2489/E2490 BILRESA (where used in Zigbee mode) |

IAS alarms are still handled independently where available; the older PARASOLL raw proprietary contact report is not a battery report. Standard products, unmatched model strings, unlisted devices and mains equipment are not subject to any global IKEA correction. No new Zigbee requests, configuration or binding actions are sent. Battery reporting may still be absent in a passive capture.

### Decoder verification levels

Each normalized battery event has a `verification_level`:

| Level | Meaning |
|---|---|
| `capture_verified` | Mapping confirmed against real captured payloads for the fingerprint (LUMI illuminance sensor) |
| `upstream_verified` | Mapping supported by a specific established upstream implementation, or standard ZCL/IAS specification; not confirmation of this installation's RF captures |
| `experimental` | Unconfirmed candidate, ambiguous build fallback, or legacy custom mapping without explicit verification |

The configuration accepts these three strings only. `experimental` remains a compatibility boolean and is derived from the verification level for new events; an explicitly contradictory boolean is rejected at startup. Legacy custom definitions without a level remain loadable but are conservatively experimental unless they are the previously verified LUMI mapping. Declare a level explicitly after checking the relevant evidence. Old events and state without a level are classified at read time: known standard decoders are reference-backed; the prior nonexperimental LUMI fingerprint is capture verified; unclassified custom events are experimental. For affected IKEA fingerprints, a historical generic percentage might have used the wrong scale, so its effective level is experimental even if the previous release stored an upstream-verified standard label, unless explicit capture-verified evidence exists. Historical values and timestamps are preserved rather than recalculated.

The API exposes the per-reading percentage, voltage, low alarm and state levels independently. Preferred/fallback voltage keeps its own level. Battery history includes the event-level status and the software build recorded at event time (null for legacy rows), and dashboard rows, detail history and a verification filter use the same labels (green, blue, amber). Battery percentage/IAS alert measurements, including MQTT incident `last_measurement`, carry their source verification level. Existing low-battery thresholds are unchanged, so experimental readings may still raise explicitly marked alerts; lifetime/discharge/replacement analytics require a contiguous comparable verified percentage history and exclude experimental readings.

### Custom definitions

Copy a verified definition from `config/battery_decoders.example.json` into `config/battery_decoders.json` (schema version 1), set the actual fingerprint and field, and set `enabled: true`. JSON only; there is no YAML dependency. The capture validates definitions at startup and refuses invalid settings. The optional CLI setting is `--battery-decoders PATH`. Use `verification_level: "experimental"` until reference or real-payload evidence is available. Numeric range keys `software_build_id_min` (inclusive) and `software_build_id_before` (exclusive) are optional and cannot be combined with an exact `software_build_id`. Exact firmware/build matches take priority, then version ranges, then model-only rules; equally specific conflicting definitions are ignored rather than resolved by file ordering.

Supported kinds: `attribute` (single attribute ID and explicit numeric EK field), `xiaomi_tagged` (complete tag blob and tag), `xiaomi_struct` (complete FF02 structure bytes), `tuya` (complete decoded command payload, explicit datapoint/type/command list), and `standard_scale` (requires firmware/build fingerprint, or explicit `firmware_independent: true` on an exact manufacturer/model rule when upstream confirms a build-independent correction; cannot combine that flag with firmware constraints). Outputs are `battery_pct`, `battery_voltage_mv`, `battery_state`, or `battery_low`; enum mappings require exact values. Optional `voltage_curve` is a strictly sorted array of [millivolts, percentage] calibration points; values outside the curve return no estimate by default. Explicit `voltage_curve_clamp: true` enables endpoint saturation (still no extrapolation). For Xiaomi raw-byte or Tuya command-body definitions, `raw_zcl: true` requests lossless EK as described above. Tuya definitions use `field: "data.data"` for the complete decoded command body, with lossless ZCL PDU fallback and strict command, direction, DP type and length checks. If both byte sources exist they must agree. See the [Tuya model and datapoint catalog](TUYA_BATTERY_DECODERS.md) for all shipped exact fingerprints, provenance and limitations. A voltage-only report never clears a valid percentage. An estimated percentage never displaces a valid reported one. To prefer a verified higher-resolution voltage source, specify `voltage_preference_seconds` (integer, 1–604800; allowed only on voltage definitions). Omit it for normal latest-report behavior.

Run `scripts/check_battery_fields.sh` locally with Wireshark/TShark 4.2 to enumerate fields, then inspect complete EK records from your own private captures (including read-response status and direction). Do not feed encrypted bytes into a proprietary decoder or assume that a generic payload field is the command body. Flattened arrays of unrelated attributes are intentionally rejected. Reference sources (reviewed, no code copied): [zigbee-herdsman-converters](https://github.com/Koenkk/zigbee-herdsman-converters) (MIT), [zha-device-handlers](https://github.com/zigpy/zha-device-handlers) (Apache-2.0), [deconz-rest-plugin](https://github.com/dresden-elektronik/deconz-rest-plugin) (BSD-3-Clause). Wireshark [ZCL field reference](https://www.wireshark.org/docs/dfref/z/zbee_zcl.html) and [IAS field reference](https://www.wireshark.org/docs/dfref/z/zbee_zcl_ias.zone.html) list relevant fields introduced before 4.2.

## Learning and alerts

The capture maintains separate last transmission, last battery report, percentage/voltage timestamps, and last battery value change. Per-device samples count inter-burst transmission intervals (minimum 5 s) and report intervals (minimum 1 s); at most the latest 512 samples per kind are retained, with a cumulative valid interval count/coverage. Median, mean and maximum describe that bounded sample window. The default 14-day learning period and minimum 8 intervals require uninterrupted observed intervals, with accumulated learning across restarts but no interval crossing a session/heartbeat gap. Repeat frames with identical valid MAC FCS, sequence, endpoints and length within one second are suppressed for telemetry but kept for packet metrics.

A regular series must have bounded interval variation; highly irregular or unlearned battery/end devices do not generate default inactivity alarms. Learned alert intervals allow multiple expected reports (default 3× median, at least 1.25× maximum and a 5-minute floor). Negative alerts need continuous current capture coverage and recent network evidence. A failed decryption resets the missing-battery observation barrier, but valid header transmissions can still count for last seen. Impossible-to-observe packet loss is not measured; gaps cannot prove a device has failed. A fully unobserved network will suppress negative alerts rather than claim its devices are dead.

Global defaults include 20% low, 10% critical, 72h missing/168h very missing battery, 24h inactivity/72h extended inactivity. Critical, adaptive missing and extended inactivity require IEEE metadata; legacy fixed rules remain compatible. Adaptive report thresholds apply only after cadence is learned or explicitly configured. Additional state flags give rapid discharge and possible replacement incidents; the existing alert state machine supplies hysteresis, consecutive windows, recovery, deduplication and configurable cooldown (candidate config: 300 seconds). MQTT forwarding uses the existing durable outbox. Sessions still administratively close existing incidents; an administrative close is not evidence of physical recovery.

Example overrides in the `device_monitoring` object of `config/alerts.json`:

```json
{
  "learning_days": 14,
  "minimum_interval_samples": 8,
  "interval_multiplier": 3,
  "networks": {
    "00124b0000000001": {"battery_low_pct": 25}
  },
  "devices": {
    "00124b0000000001:00158d0000000011": {
      "event_driven": true,
      "inactivity_hours": null
    },
    "00124b0000000001:00158d0000000022": {
      "battery_missing_hours": 96,
      "inactivity_hours": 48
    }
  }
}
```

Override precedence is global, ExtPANID, ExtPANID:PAN, legacy short device key, stable IEEE key. Fixed intervals are explicit overrides; null disables the threshold. `event_driven` suppresses automatic negative alerts; an explicit inactivity threshold is still an operator choice.

MQTT's existing raised/recovered incident envelope carries e.g. `metric: "ias_battery_low"`, `value: 1`, `threshold: 1`, `stable_key`, `scope_id`, and timestamps for evaluation/observation. Percentage and IAS incidents carry relevant source and decoder metadata, including `verification_level` in the incident's `last_measurement`. Existing topics, event IDs, and QoS behavior are preserved.

## History, analytics and dashboard

`GET /api/battery-history?device_key=00124b0000000001:00158d0000000011&limit=500` returns normalized events in time order; session-local short IDs are also accepted, optionally with `session_id`. Each event includes decoder, cluster, attribute/datapoint/command, source, values, software build (when available), verification level and compatibility experimental flag, plus the optional preferred-voltage freshness window.

The existing packet age policy also deletes battery history; the row ceiling is applied independently to battery events, and the total size target may prune battery history. Compact current readings and bounded learning samples survive packet/history pruning. Lifetime projections use only comparable nonexperimental reported percentages, daily medians, robust median slope, at least five distinct observed days spanning seven days, a meaningful decline, and a consistency guard. Estimates are low/medium confidence, not guarantees. A >=20-point jump suggests a possible replacement, not proof; changing decoders resets comparable history. Rapid discharge defaults to 10 percentage points/day and requires separated comparable reports.

The battery panel filters by coordinator, manufacturer, model, battery state and search. Open **Battery detail** to see learning progress, median/mean/maximum intervals, history, decoder and a confidence-qualified lifetime estimate. The main alert panel displays current incidents independently.

## Verification and limits

Automated tests use synthetic EK records, not real RF traffic; the dashboard screenshot generator uses a synthetic SQLite database and no real device information. Test live capture on your receiver, with and without PCAP, and the installed TShark 4.2 before calling manufacturer rules production-ready. Validate actual EF00 command bodies, lossless EK string/FF02 exposure, Xiaomi length variations, exact IKEA firmware behavior (especially TREDANSEN's unusual cutover), OEM fingerprints, packet loss under load with raw EK enabled, and MQTT broker delivery in your deployment. No real capture or USB sniffer is provided in this workspace.

The previous release's screenshots are retained for context. To generate the updated screenshots including `19-adaptive-battery-detail.png`, build the frontend and run `python scripts/generate_dashboard_screenshots.py --chromium /path/to/chromium --new-panels-only`. The current workspace has a Chromium launcher but not its browser binary, so updated screenshots could not be rendered here.

### Historical traffic views and sortable tables

See [Historical dashboard](HISTORICAL_DASHBOARD.md) for cross-session packet,
airtime and diagnostic history, time selectors for the device/network
views and battery charts, and the dashboard-wide sortable tables. This
extension is read-only and requires no new database migration.

### Coordinator/device history, incident lifecycles and Third Reality

[Historical dashboard](HISTORICAL_DASHBOARD.md) now covers per-coordinator
and per-device activity, IEEE identity snapshots, and incident lifecycle
charts. Additive capture-writer migration preserves legacy history.
[3RDS17BZ battery support](THIRD_REALITY_3RDS17BZ.md) documents the
upstream-verified standard percentage/voltage mapping and captured IAS flag;
numerical PCAP validation remains pending.

### Historical top talkers and calendar activity

New read-only [historical traffic patterns](HISTORICAL_DASHBOARD.md#historical-top-talkers-and-activity-heatmaps)
provide top-N rankings by frames, bytes or estimated airtime (logical
source or physical MAC transmitter) and coverage-aware hour/day calendar
heatmaps. No new migration is needed. All dashboard tables use the same
sortable component. The battery verifier now distinguishes numeric and IAS
flag events and explains unmatched model-specific definitions; the second
3RDS17BZ capture remains IAS-clear-only evidence.

The actual exported 3RDS17BZ manufacturer fingerprint `Third Reality, Inc`
is now matched explicitly, in addition to the legacy `ThridReality Inc.`
profile. Both use the same upstream-verified mapping; numeric capture
validation remains pending.
